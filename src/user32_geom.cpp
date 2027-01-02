/* user32_geom.cpp: window text, the geometry APIs (split from user32.cpp) */
#include "user32_internal.h"
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#include "controls_ref.h"
#include "util/box_vec.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/traced.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
#include <unordered_map>
#include <unordered_set>

void tt_wl_sync_gl_children(struct tt_wl_window *ww);
bool tt_menu_valid(HMENU h);
void tt_dinput_foreground_lost(void);   /* dinput.cpp */
extern const void *const tt_comctl32_subclass_proc;
namespace tt_user32 {
void collect_owned_windows(tt_window *owner, std::vector<HWND> &out);
bool promote_topmost_owner(tt_window *ow, tt_window *topmost);
}
extern "C" void tt_user32_send_windowposchanged(tt_window *w, UINT flags);
static __attribute__((noinline)) void send_wp_changing(tt_window *w, HWND h, WINDOWPOS *wp, bool same_only = false)
{
    tt::GuestScratch<WINDOWPOS> gwp;
    if (!gwp) return;
    tt::UnwindUndo gwp_u(gwp.heap ? (void *)gwp.get() : nullptr, tt_heap_free);
    *gwp.get() = *wp;
    if (same_only || !w->thread || w->thread == tt_ensure_thread()) call_wndproc(w, WM_WINDOWPOSCHANGING, 0, (LPARAM)gwp.get());
    else send_message(h, WM_WINDOWPOSCHANGING, 0, (LPARAM)gwp.get());
    *wp = *gwp.get();
}
extern "C" void tt_gdi_window_resized(HWND hwnd);
static struct tt_wl_window *gl_ancestor_wl(tt_window *w)
{
    for (int d = 0; w && !w->wl && w->parent && d < 64; d++) w = tt_window_get(w->parent);
    return w ? w->wl : NULL;
}

/* ------------------------------------------------------------------ text */

extern "C" char *tt_user32_dup_title_utf8(tt_window *w)
{
    if (!w) return NULL;
    pthread_mutex_lock(&win_lock);
    char *u = w->title ? tt_w2u(w->title, -1) : NULL;
    pthread_mutex_unlock(&win_lock);
    return u;
}

/* the stored title (what DefWindowProc does with WM_SETTEXT) */
void tt_user32::set_title(tt_window *w, const WCHAR *t)
{
    size_t n = t ? tt_wcslen(t) : 0;
    if (n >= SIZE_MAX / sizeof(WCHAR)) return;
    WCHAR *c = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (!c) return;
    if (t) memcpy(c, t, n * sizeof(WCHAR));
    c[n] = 0;
    char *u = __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) ? tt_w2u(c, -1) : NULL;
    pthread_mutex_lock(&win_lock);
    WCHAR *old = w->title;
    w->title = c;
    struct tt_wl_window *wl = w->wl;
    if (wl && !u) u = tt_w2u(c, -1);
    pthread_mutex_unlock(&win_lock);
    free(old);
    if (wl && u) tt_wl_set_title(wl, u);
    free(u);
    window_event(EVENT_OBJECT_NAMECHANGE_, w);
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
/* Inline 2-page write probe (matches tt_mem_writable without user-max clamp so host-stack callers on
 * non-LAA i386 succeed, and emits zero external SysV calls / XMM spills). */
static inline __attribute__((always_inline)) bool geom_writable_fast(void *p, size_t n)
{
    if (__builtin_expect(!p, 0)) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (__builtin_expect(last < a, 0)) return false;
    if (__builtin_expect(!tt_touch_write_byte((void *)a), 0)) return false;
    uintptr_t next = (a | 4095u) + 1u;
    if (__builtin_expect(next <= last && next > a, 0))
        if (!tt_touch_write_byte((void *)next)) return false;
    return true;
}
/* SetWindowText sends WM_SETTEXT, as on Windows: controls repaint and subclasses see the change.
 * SendMessageA/W's translation puts the string in the procedure's kind. */
static TT_COLD_FN void trace_set_text(HWND h, LPCWSTR t)
{
    static uint32_t swt_n;
    if ((tt_debug < 2 && !tt_trace_syscalls) || !t || !*t ||
        __atomic_load_n(&swt_n, __ATOMIC_RELAXED) >= 500 ||
        __atomic_fetch_add(&swt_n, 1, __ATOMIC_RELAXED) >= 500) return;
    tt::U8 u(t);
    tt_log("SetWindowTextW(%p): \"%.240s\"\n", h, u.c_str());
}
static TT_COLD_FN bool xwin_owner_cold(HWND h) { return tt_xwin_owner(h, NULL); }
static WINAPI [[gnu::noinline, gnu::cold]] BOOL send_empty_text_cold(HWND h, int kind)
{
    tt::GuestScratch<WCHAR> empty;
    if (!empty) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo empty_u(empty.heap ? (void *)empty.get() : nullptr, tt_heap_free);
    *empty.get() = 0;
    return send_message_from(h, WM_SETTEXT, 0, (LPARAM)empty.get(), kind) != 0;
}
static WINAPI TT_NOSP BOOL tt_SetWindowTextW(HWND h, LPCWSTR t)
{
    if (__builtin_expect(!tt_window_get(h), 0) && !xwin_owner_cold(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }   /* another process's: sent there */
    if (__builtin_expect(!t, 0)) return send_empty_text_cold(h, 2);
    size_t slen = 0;
    if (!tt_peek_len(t, &slen)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    if (__builtin_expect(tt_syscall_record, 0)) trace_set_text(h, t);
    return send_message_from(h, WM_SETTEXT, 0, (LPARAM)t, 2) != 0;
}
static WINAPI TT_NOSP BOOL tt_SetWindowTextA(HWND h, LPCSTR t)
{
    if (__builtin_expect(!tt_window_get(h), 0) && !xwin_owner_cold(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (__builtin_expect(!t, 0)) return send_empty_text_cold(h, 1);
    size_t slen = 0;
    if (!tt_peek_len(t, &slen)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    return send_message_from(h, WM_SETTEXT, 0, (LPARAM)t, 1) != 0;
}
/* the stored title (DefWindowProc's WM_GETTEXT / WM_GETTEXTLENGTH) */
int tt_user32::title_text_w(HWND h, LPWSTR buf, int n)
{
    if (n == 0 || !buf) return 0;
    size_t cap = (size_t)(UINT)n;
    WCHAR small[256];
    WCHAR *heap = NULL;
    const WCHAR *src = small;
    int l = 0;
    pthread_mutex_lock(&win_lock);
    tt_window *w = tt_window_get(h);
    if (!w) { pthread_mutex_unlock(&win_lock); return 0; }
    if (w->title) {
        size_t wlen = tt_wcslen(w->title);
        l = wlen >= cap ? (int)(cap - 1) : (int)wlen;
        if (l > 0) {
            if (l <= (int)(sizeof(small) / sizeof(small[0]))) memcpy(small, w->title, (size_t)l * sizeof(WCHAR));
            else {
                heap = (WCHAR *)malloc((size_t)l * sizeof(WCHAR));
                if (!heap) { pthread_mutex_unlock(&win_lock); return 0; }
                memcpy(heap, w->title, (size_t)l * sizeof(WCHAR));
                src = heap;
            }
        }
    }
    pthread_mutex_unlock(&win_lock);
    if (!tt_mem_writable(buf, ((size_t)l + 1) * sizeof(WCHAR))) { free(heap); return 0; }
    if ((l && !tt_poke_copy(buf, src, (size_t)l * sizeof(WCHAR))) || !tt_poke_zero(buf + l, sizeof(WCHAR))) { free(heap); return 0; }
    free(heap);
    return l;
}
int tt_user32::title_text_a(HWND h, LPSTR buf, int n)
{
    if (n == 0 || !buf) return 0;
    size_t cap = (size_t)(UINT)n;
    pthread_mutex_lock(&win_lock);
    tt_window *w = tt_window_get(h);
    char *s = !w ? NULL : (w->title ? tt_w2acp(w->title, -1) : strdup(""));
    pthread_mutex_unlock(&win_lock);
    if (!s) return 0;
    size_t slen = strlen(s);
    int l = slen >= cap ? (int)(cap - 1) : (int)slen;
    if (!tt_mem_writable(buf, (size_t)l + 1)) { free(s); return 0; }
    if ((l && !tt_poke_copy(buf, s, (size_t)l)) || !tt_poke_zero(buf + l, 1)) { free(s); return 0; }
    free(s);
    return l;
}
int tt_user32::title_len_w(HWND h)
{
    pthread_mutex_lock(&win_lock);
    tt_window *w = tt_window_get(h);
    int l = w && w->title ? (int)tt_wcslen(w->title) : 0;
    pthread_mutex_unlock(&win_lock);
    return l;
}
int tt_user32::title_len_a(HWND h)
{
    pthread_mutex_lock(&win_lock);
    tt_window *w = tt_window_get(h);
    char *s = w && w->title ? tt_w2acp(w->title, -1) : NULL;
    pthread_mutex_unlock(&win_lock);
    if (!s) return 0;
    int l = (int)strlen(s);
    free(s);
    return l;
}
/* GetWindowText asks the window (WM_GETTEXT), as Windows does for windows of the calling process:
 * controls such as combo boxes keep their text elsewhere */
/* another process's window: its stored text, without asking the window (a hung program's title still
 * reads), as Windows does */
static int foreign_text(HWND h, void *buf, int n, bool ansi, bool length)
{
    std::vector<WCHAR> t;
    if (!foreign_strings(h, NULL, &t)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (length) return ansi ? tt_utf16_to_acp(t.data(), (int)t.size() - 1, NULL, 0) : (int)t.size() - 1;
    if (n == 0 || !buf) return 0;
    int cap = n < 0 ? INT_MAX : n;
    size_t need = ansi
        ? (size_t)std::min(tt_utf16_to_acp(t.data(), (int)t.size() - 1, NULL, 0), cap - 1) + 1
        : ((size_t)std::min((int)t.size() - 1, cap - 1) + 1) * sizeof(WCHAR);
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_NOACCESS_); return 0; }
    return text_back(t.data(), (int)t.size() - 1, buf, cap, ansi, true);
}
/* Win11 26100 (sweep143 cb2): GetWindowText swallows exceptions out of WM_GETTEXT and returns 0 / ERROR_INVALID_WINDOW_HANDLE */
static WINAPI __attribute__((noinline)) int send_wm_gettext_guarded(HWND h, WPARAM n, LPARAM buf, uint8_t from)
{
    struct Arg { HWND h; WPARAM n; LPARAM buf; uint8_t from; int r; } a = { h, n, buf, from, 0 };
    DWORD code = 0;
    if (!tt_seh_guard([](void *p) {
        auto *x = (Arg *)p;
        x->r = (int)send_message_from(x->h, WM_GETTEXT, x->n, x->buf, x->from);
    }, &a, nullptr, nullptr, &code)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    return a.r;
}
void tt_trace_text_a(const char *what, HWND h, const char *buf, int r, const void *ra);   /* user32.cpp */
static TT_COLD_FN void trace_get_text_a_cold(HWND h, const char *buf, int r, const void *ra)
{
    tt_trace_text_a("GetWindowTextA", h, buf, r, ra);
}
static TT_COLD_FN int get_window_text_nonlocal(HWND h, void *buf, int n, bool ansi, bool length, const void *ra)
{
    if (h == tt_GetDesktopWindow() || h == HWND_FROM_INDEX(MESSAGE_INDEX)) {   /* no title */
        if (!length && n != 0 && buf) {
            if (ansi) {
                if (geom_writable_fast(buf, 1)) ((char *)buf)[0] = 0;
            } else {
                if (geom_writable_fast(buf, sizeof(WCHAR))) ((WCHAR *)buf)[0] = 0;
            }
        }
        return 0;
    }
    if (tt_xwin_owner(h, NULL)) {
        int r = foreign_text(h, buf, n, ansi, length);
        if (ansi && !length && __builtin_expect(tt_debug >= 2, 0))
            tt_trace_text_a("GetWindowTextA", h, (const char *)buf, r, ra);
        return r;
    }
    tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    return 0;
}
static WINAPI TT_NOSP int tt_GetWindowTextW(HWND h, LPWSTR buf, int n)
{
    if (__builtin_expect(!tt_window_get(h), 0))
        return get_window_text_nonlocal(h, buf, n, false, false, nullptr);
    if (n == 0 || !buf) return 0;
    if (__builtin_expect(!geom_writable_fast(buf, sizeof(WCHAR)), 0)) { tt_set_last_error(ERROR_NOACCESS_); return 0; }
    buf[0] = 0;
    return send_wm_gettext_guarded(h, (WPARAM)(UINT)n, (LPARAM)buf, 2);
}
static WINAPI TT_NOSP int tt_GetWindowTextA(HWND h, LPSTR buf, int n)
{
    if (__builtin_expect(!tt_window_get(h), 0))
        return get_window_text_nonlocal(h, buf, n, true, false, __builtin_return_address(0));
    if (n == 0 || !buf) return 0;
    if (__builtin_expect(!geom_writable_fast(buf, 1), 0)) { tt_set_last_error(ERROR_NOACCESS_); return 0; }
    buf[0] = 0;
    int r = send_wm_gettext_guarded(h, (WPARAM)(UINT)n, (LPARAM)buf, 1);
    if (__builtin_expect(tt_debug >= 2, 0)) trace_get_text_a_cold(h, buf, r, __builtin_return_address(0));
    return r;
}
/* the A length counts bytes in the ANSI code page (bug: UTF-16 units: a Shift-JIS title was cut in half) */
static WINAPI TT_NOSP int tt_GetWindowTextLengthW(HWND h)
{
    if (__builtin_expect(!tt_window_get(h), 0)) return get_window_text_nonlocal(h, NULL, 0, false, true, nullptr);
    return (int)send_message_from(h, WM_GETTEXTLENGTH, 0, 0, 2);
}
static WINAPI TT_NOSP int tt_GetWindowTextLengthA(HWND h)
{
    if (__builtin_expect(!tt_window_get(h), 0)) return get_window_text_nonlocal(h, NULL, 0, true, true, nullptr);
    return (int)send_message_from(h, WM_GETTEXTLENGTH, 0, 0, 1);
}

/* ------------------------------------------------------------------ geometry APIs */

void tt_user32::OffsetRect_(RECT *r, int dx, int dy) { r->left += dx; r->right += dx; r->top += dy; r->bottom += dy; }
static inline __attribute__((always_inline)) bool geom_rect_out(RECT *r)
{
    if (__builtin_expect(geom_writable_fast(r, sizeof *r), 1)) return true;
    tt_set_last_error(r ? ERROR_NOACCESS_ : ERROR_INVALID_WINDOW_HANDLE);
    return false;
}
static inline __attribute__((always_inline)) bool geom_pt_out(POINT *p)
{
    if (__builtin_expect(geom_writable_fast(p, sizeof *p), 1)) return true;
    tt_set_last_error(p ? ERROR_NOACCESS_ : ERROR_INVALID_WINDOW_HANDLE);
    return false;
}
static WINAPI __attribute__((noinline, cold)) BOOL get_window_rect_cold(HWND h, RECT *r)
{
    if (h == HWND_FROM_INDEX(DESKTOP_INDEX)) {
        if (!geom_rect_out(r)) return FALSE;
        *r = monitor_rect(0); return TRUE;
    }
    if (h == HWND_FROM_INDEX(MESSAGE_INDEX)) {
        if (!geom_rect_out(r)) return FALSE;
        *r = (RECT){ 0, 0, 100, 100 }; return TRUE;
    }
    tt_xwin_info xi;
    if (!foreign(h, &xi)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!geom_rect_out(r)) return FALSE;
    *r = xi.window; return TRUE;
}
static WINAPI __attribute__((noinline, cold)) void add_foreign_parent_origin(const tt_window *w, LONG *x, LONG *y)
{
    foreign_parent_origin(w, x, y);
}
static inline __attribute__((always_inline)) bool geom_is_child(const tt_window *w)
{
    return tt_is_child_style(w->style) || ((w->style & 0x40000000u /* WS_CHILD */) && w->parent);
}
static inline __attribute__((always_inline)) RECT geom_rect_load(const RECT *r)
{
    return RECT{
        __atomic_load_n(&r->left, __ATOMIC_RELAXED),
        __atomic_load_n(&r->top, __ATOMIC_RELAXED),
        __atomic_load_n(&r->right, __ATOMIC_RELAXED),
        __atomic_load_n(&r->bottom, __ATOMIC_RELAXED),
    };
}
static WINAPI inline __attribute__((always_inline)) void client_origin_fast(const tt_window *w, LONG *x, LONG *y)
{
    RECT wr = geom_rect_load(&w->rect), wc = geom_rect_load(&w->client);
    LONG ox = wr.left + wc.left, oy = wr.top + wc.top;
    const tt_window *last = w;
    for (int d = 0; d < 64; d++) {
        if (!last->parent) break;
        const tt_window *p = tt_window_get(last->parent);
        if (!p) {
            if (__builtin_expect(geom_is_child(last), 0)) add_foreign_parent_origin(last, &ox, &oy);
            break;
        }
        RECT pr = geom_rect_load(&p->rect), pc = geom_rect_load(&p->client);
        ox += pr.left + pc.left; oy += pr.top + pc.top;
        last = p;
    }
    *x = ox; *y = oy;
}
static WINAPI __attribute__((noinline, cold)) void window_dpi_scale_rect_cold(const tt_window *w, RECT *rc, BOOL screen_coords)
{
    window_dpi_scale_rect(w, rc, screen_coords != 0);
}
static WINAPI TT_NOSP BOOL tt_GetWindowRect(HWND h, RECT *r)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return get_window_rect_cold(h, r);
    if (__builtin_expect(!geom_rect_out(r), 0)) return FALSE;
    RECT rc = geom_rect_load(&w->rect);
    if (w->parent) {
        if (tt_window *p = tt_window_get(w->parent)) {
            LONG x, y; client_origin_fast(p, &x, &y);
            rc.left += x; rc.top += y; rc.right += x; rc.bottom += y;
        } else if (__builtin_expect(geom_is_child(w), 0)) {
            LONG x = 0, y = 0; add_foreign_parent_origin(w, &x, &y);
            rc.left += x; rc.top += y; rc.right += x; rc.bottom += y;
        }
    }
    if (__builtin_expect((w->dpi_ctx & 0x1ff0fu) != (current_dpi_ctx_fast() & 0x1ff0fu), 0))
        window_dpi_scale_rect_cold(w, &rc, TRUE);
    *r = rc;
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL get_client_rect_cold(HWND h, RECT *r)
{
    if (h == HWND_FROM_INDEX(DESKTOP_INDEX)) {
        if (!geom_rect_out(r)) return FALSE;
        RECT m = monitor_rect(0); *r = (RECT){ 0, 0, m.right - m.left, m.bottom - m.top }; return TRUE;
    }
    if (h == HWND_FROM_INDEX(MESSAGE_INDEX)) {
        if (!geom_rect_out(r)) return FALSE;
        *r = (RECT){ 0, 0, 100, 100 }; return TRUE;
    }
    tt_xwin_info xi;
    if (!foreign(h, &xi)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!geom_rect_out(r)) return FALSE;
    *r = (RECT){ 0, 0, xi.client.right - xi.client.left, xi.client.bottom - xi.client.top }; return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetClientRect(HWND h, RECT *r)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return get_client_rect_cold(h, r);
    if (__builtin_expect(!geom_rect_out(r), 0)) return FALSE;
    if (__builtin_expect(__atomic_load_n(&tt_richedit_dirty_scroll_count, __ATOMIC_ACQUIRE) != 0, 0))
        tt_richedit_flush_scroll_if_dirty(h);
    RECT wc = tt_rect_load(&w->client);
    RECT rc = { 0, 0, wc.right - wc.left, wc.bottom - wc.top };
    if (__builtin_expect((w->dpi_ctx & 0x1ff0fu) != (current_dpi_ctx_fast() & 0x1ff0fu), 0))
        window_dpi_scale_rect_cold(w, &rc, FALSE);
    *r = rc;
    return TRUE;
}
/* a child whose parent is another process's window (embedded): that parent's client origin on the screen,
 * as the parent's process told it (xembed.cpp); without it the rectangles stay parent-relative */
bool tt_user32::foreign_parent_origin(const tt_window *w, LONG *x, LONG *y)
{
    if (!w->parent || !tt_is_child(w) || tt_window_get(w->parent)) return false;
    POINT o;
    if (tt_xembed_origin(w->parent, &o)) { *x += o.x; *y += o.y; return true; }
    tt_xwin_info xi;
    if (foreign(w->parent, &xi)) { *x += xi.client.left; *y += xi.client.top; return true; }
    return false;
}
void tt_user32::client_origin(tt_window *w, LONG *x, LONG *y)
{
    client_origin_fast(w, x, y);
}
static WINAPI __attribute__((noinline, cold)) BOOL client_to_screen_cold(HWND h, POINT *p)
{
    if (h == HWND_FROM_INDEX(DESKTOP_INDEX)) return geom_pt_out(p) ? TRUE : FALSE;
    tt_xwin_info xi;
    if (!foreign(h, &xi)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!geom_pt_out(p)) return FALSE;
    p->x = (xi.exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */) ? (xi.client.right - p->x) : (xi.client.left + p->x);
    p->y += xi.client.top;
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL client_to_screen_dpi_cold(const tt_window *w, POINT *p)
{
    window_dpi_client_to_screen(w, p);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_ClientToScreen(HWND h, POINT *p)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return client_to_screen_cold(h, p);
    if (__builtin_expect(!geom_pt_out(p), 0)) return FALSE;
    if (__builtin_expect((w->dpi_ctx & 0x1ff0fu) != (current_dpi_ctx_fast() & 0x1ff0fu), 0))
        return client_to_screen_dpi_cold(w, p);
    LONG x, y; client_origin_fast(w, &x, &y);
    if (w->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */) {
        RECT wc = geom_rect_load(&w->client);
        p->x = x + (wc.right - wc.left) - p->x;
    }
    else p->x += x;
    p->y += y;
    return TRUE;
}
/* xwindow.cpp, for another process (a native thread: reads the window table only) */
bool tt_xwin_local_info(HWND h, tt_xwin_info *i)
{
    tt::SysvScopedLock l(win_lock);
    tt_window *w = tt_window_get(h);
    if (!w) return false;
    memset(i, 0, sizeof *i);
    i->tid = w->thread ? (uint32_t)w->thread->tid : 1; i->style = w->style; i->exstyle = w->exstyle; i->visible = shown_on_screen(w);
    i->enabled = w->enabled; i->iconic = w->minimized; i->zoomed = w->maximized && !w->minimized; i->unicode = w->proc_unicode;
    i->window = tt_rect_load(&w->rect);
    if (tt_window *p = tt_window_get(w->parent)) { LONG x, y; client_origin(p, &x, &y); OffsetRect_(&i->window, x, y); }
    else { LONG x = 0, y = 0; if (foreign_parent_origin(w, &x, &y)) OffsetRect_(&i->window, x, y); }
    LONG x, y; client_origin(w, &x, &y);
    RECT wc = tt_rect_load(&w->client);
    i->client = (RECT){ x, y, x + (wc.right - wc.left), y + (wc.bottom - wc.top) };
    i->parent = (uint32_t)(uintptr_t)w->parent; i->owner = (uint32_t)(uintptr_t)w->owner;
    bool on_screen;
    i->monitor = window_monitor(w, &on_screen);
    i->off_screen = !on_screen;
    i->id = (uint64_t)w->id; i->userdata = (uint64_t)w->userdata; i->instance = (uint64_t)(uintptr_t)w->inst;
    return true;
}
static WINAPI __attribute__((noinline, cold)) BOOL screen_to_client_cold(HWND h, POINT *p)
{
    if (h == HWND_FROM_INDEX(DESKTOP_INDEX)) return geom_pt_out(p) ? TRUE : FALSE;
    tt_xwin_info xi;
    if (!foreign(h, &xi)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!geom_pt_out(p)) return FALSE;
    p->x = (xi.exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */) ? (xi.client.right - p->x) : (p->x - xi.client.left);
    p->y -= xi.client.top;
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL screen_to_client_dpi_cold(const tt_window *w, POINT *p)
{
    window_dpi_screen_to_client(w, p);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_ScreenToClient(HWND h, POINT *p)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return screen_to_client_cold(h, p);
    if (__builtin_expect(!geom_pt_out(p), 0)) return FALSE;
    if (__builtin_expect((w->dpi_ctx & 0x1ff0fu) != (current_dpi_ctx_fast() & 0x1ff0fu), 0))
        return screen_to_client_dpi_cold(w, p);
    LONG x, y; client_origin_fast(w, &x, &y);
    if (w->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */) {
        RECT wc = geom_rect_load(&w->client);
        p->x = x + (wc.right - wc.left) - p->x;
    }
    else p->x -= x;
    p->y -= y;
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) void map_dpi_origin_cold(const tt_window *w, LONG *x, LONG *y, LONG *cw)
{
    window_dpi_map_origin(w, x, y, cw);
}
static WINAPI __attribute__((noinline, cold)) BOOL geom_writable_many_cold(void *p, size_t n)
{
    return tt_mem_writable(p, n) ? TRUE : FALSE;
}
static WINAPI __attribute__((noinline, cold)) int map_window_points_err_cold(DWORD err)
{
    tt_set_last_error(err);
    return 0;
}
/* H8HP-4 / H8HP-5: cold foreign/invalid HWND fallback owns the 208-byte tt_xwin_info stack structs
 * so local/desktop MapWindowPoints executes with 0 XMM spills and 0 stack zero-fills. */
static WINAPI __attribute__((noinline, cold)) int map_window_points_foreign_cold(HWND from, HWND to, tt_window *wf, tt_window *wt, POINT *pts, UINT n)
{
    HWND desk = HWND_FROM_INDEX(DESKTOP_INDEX);
    tt_xwin_info xif = {}, xit = {};
    bool f_ok = !from || from == desk || wf || foreign(from, &xif);
    bool t_ok = !to || to == desk || wt || foreign(to, &xit);
    if (!f_ok || !t_ok) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    if (n && (!pts || n > SIZE_MAX / sizeof *pts || !tt_mem_writable(pts, (size_t)n * sizeof *pts))) {
        tt_set_last_error(pts ? ERROR_NOACCESS_ : ERROR_INVALID_PARAMETER);
        return 0;
    }
    LONG fx = 0, fy = 0, tx = 0, ty = 0;
    bool frtl = false, trtl = false;
    LONG fw = 0, tw = 0;
    if (wf) {
        client_origin_fast(wf, &fx, &fy);
        frtl = (wf->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */) != 0;
        RECT fc = geom_rect_load(&wf->client);
        fw = fc.right - fc.left;
        if (__builtin_expect((wf->dpi_ctx & 0x1ff0fu) != (current_dpi_ctx_fast() & 0x1ff0fu), 0))
            window_dpi_map_origin(wf, &fx, &fy, &fw);
    } else if (from && from != desk) {
        fx = xif.client.left; fy = xif.client.top;
        frtl = (xif.exstyle & 0x00400000u) != 0;
        fw = xif.client.right - xif.client.left;
    }
    if (wt) {
        client_origin_fast(wt, &tx, &ty);
        trtl = (wt->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */) != 0;
        RECT tc = geom_rect_load(&wt->client);
        tw = tc.right - tc.left;
        if (__builtin_expect((wt->dpi_ctx & 0x1ff0fu) != (current_dpi_ctx_fast() & 0x1ff0fu), 0))
            window_dpi_map_origin(wt, &tx, &ty, &tw);
    } else if (to && to != desk) {
        tx = xit.client.left; ty = xit.client.top;
        trtl = (xit.exstyle & 0x00400000u) != 0;
        tw = xit.client.right - xit.client.left;
    }
    for (UINT i = 0; i < n; i++) {
        LONG sx = frtl ? (fx + fw - pts[i].x) : (fx + pts[i].x);
        pts[i].x = trtl ? (tx + tw - sx) : (sx - tx);
        pts[i].y += fy - ty;
    }
    if (n == 2 && (frtl != trtl)) { LONG t = pts[0].x; pts[0].x = pts[1].x; pts[1].x = t; }
    return (int)((((uint32_t)(fy - ty)) << 16) | ((uint32_t)(fx - tx) & 0xFFFFu));
}
static WINAPI TT_NOSP int tt_MapWindowPoints(HWND from, HWND to, POINT *pts, UINT n)
{
    HWND desk = HWND_FROM_INDEX(DESKTOP_INDEX);
    tt_window *wf = (from && from != desk) ? tt_window_get(from) : nullptr;
    tt_window *wt = (to && to != desk) ? tt_window_get(to) : nullptr;
    if (__builtin_expect((from && from != desk && !wf) || (to && to != desk && !wt), 0))
        return map_window_points_foreign_cold(from, to, wf, wt, pts, n);
    if (n) {
        if (__builtin_expect(!pts || n > SIZE_MAX / sizeof *pts, 0))
            return map_window_points_err_cold(pts ? ERROR_NOACCESS_ : ERROR_INVALID_PARAMETER);
        size_t bytes = (size_t)n * sizeof *pts;
        bool ok = __builtin_expect(bytes <= 4096u, 1) ? geom_writable_fast(pts, bytes) : (geom_writable_many_cold(pts, bytes) != FALSE);
        if (__builtin_expect(!ok, 0)) return map_window_points_err_cold(ERROR_NOACCESS_);
    }
    LONG fx = 0, fy = 0, tx = 0, ty = 0;
    bool frtl = false, trtl = false;
    LONG fw = 0, tw = 0;
    DWORD cur_dpi = (wf || wt) ? (current_dpi_ctx_fast() & 0x1ff0fu) : 0;
    if (wf) {
        client_origin_fast(wf, &fx, &fy);
        frtl = (wf->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */) != 0;
        RECT fc = geom_rect_load(&wf->client);
        fw = fc.right - fc.left;
        if (__builtin_expect((wf->dpi_ctx & 0x1ff0fu) != cur_dpi, 0))
            map_dpi_origin_cold(wf, &fx, &fy, &fw);
    }
    if (wt) {
        client_origin_fast(wt, &tx, &ty);
        trtl = (wt->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */) != 0;
        RECT tc = geom_rect_load(&wt->client);
        tw = tc.right - tc.left;
        if (__builtin_expect((wt->dpi_ctx & 0x1ff0fu) != cur_dpi, 0))
            map_dpi_origin_cold(wt, &tx, &ty, &tw);
    }
    for (UINT i = 0; i < n; i++) {
        LONG sx = frtl ? (fx + fw - pts[i].x) : (fx + pts[i].x);
        pts[i].x = trtl ? (tx + tw - sx) : (sx - tx);
        pts[i].y += fy - ty;
    }
    if (n == 2 && (frtl != trtl)) { LONG t = pts[0].x; pts[0].x = pts[1].x; pts[1].x = t; }
    return (int)((((uint32_t)(fy - ty)) << 16) | ((uint32_t)(fx - tx) & 0xFFFFu));
}

/* Inline frame inset helpers for AdjustWindowRectEx* (0 SysV calls / 0 XMM6-15 spills; reads live PEB). */
static inline __attribute__((always_inline)) int geom_padded_border()
{
    uint8_t *peb = TEB_FIELD(uint8_t *, TEB_Peb);
    uint32_t sub = 0;
    if (__builtin_expect(!peb || !tt_peek_u32(peb + PEB_OSMajorVersion + 0x14, &sub), 0)) {
        peb = tt_peb;
        if (!peb || !tt_peek_u32(peb + PEB_OSMajorVersion + 0x14, &sub)) return 0;
    }
    return sub >= 6 ? 4 : 0;
}
static inline __attribute__((always_inline)) int geom_toplevel_border(DWORD style, DWORD ex, int border, int pad, int peb_pad)
{
    int b = 0;
    if ((ex & (0x20000 /* WS_EX_STATICEDGE */ | 0x1 /* WS_EX_DLGMODALFRAME */)) == 0x20000) b = 1;
    else if ((ex & 0x1) || (style & (WS_THICKFRAME | WS_DLGFRAME))) b = 2;
    if ((style & WS_THICKFRAME) || ((style & WS_CAPTION) == WS_CAPTION && peb_pad)) b += border + pad;
    if ((style & (WS_BORDER | WS_DLGFRAME)) || (ex & 0x1)) b++;
    return b;
}
static inline __attribute__((always_inline)) void geom_frame_insets(DWORD style, DWORD exstyle, RECT *ins, int peb_pad)
{
    int b = 0, cap = 0;
    if (tt_is_child_style(style)) {
        if (style & WS_THICKFRAME) b = 4 + peb_pad;
        else if (peb_pad && (style & WS_CAPTION) == WS_CAPTION) b = 4 + peb_pad;
        else if ((exstyle & 0x1 /* WS_EX_DLGMODALFRAME */) || (style & WS_DLGFRAME)) b = 3;
        else if (style & WS_BORDER) b = 1;
        if (exstyle & 0x20000 /* WS_EX_STATICEDGE */) b += 1;
        if ((style & WS_CAPTION) == WS_CAPTION) cap = (exstyle & 0x80 /* WS_EX_TOOLWINDOW */) ? 17 : 23;
    } else {
        if ((style & WS_CAPTION) == WS_CAPTION) cap = 23;
        b = geom_toplevel_border(style, exstyle, 1 /* SM_CXBORDER */, 4, peb_pad);
    }
    ins->left = b; ins->right = b; ins->top = b + cap; ins->bottom = b;
}
static inline __attribute__((always_inline)) int geom_muldiv96(int a, int d)
{
    uint64_t num = (uint64_t)(uint32_t)a * (uint64_t)(uint32_t)d + 48u;
    if (__builtin_expect((uint32_t)(num >> 32) >= 96u, 0)) return -1;
#ifdef __x86_64__
    uint32_t q = (uint32_t)(num / 96u);
#else
    uint32_t q, rem;
    __asm__("divl %4" : "=a"(q), "=d"(rem) : "a"((uint32_t)num), "d"((uint32_t)(num >> 32)), "r"(96u));
#endif
    return __builtin_expect(q > (uint32_t)INT32_MAX, 0) ? -1 : (int)q;
}
static WINAPI TT_NOSP BOOL tt_AdjustWindowRectEx(RECT *r, DWORD style, BOOL menu, DWORD ex)
{
    if (__builtin_expect(!geom_writable_fast(r, sizeof *r), 0)) { tt_set_last_error(r ? ERROR_NOACCESS_ : ERROR_INVALID_PARAMETER); return FALSE; }
    RECT ins; geom_frame_insets(style, ex, &ins, geom_padded_border());
    if (ex & 0x200 /* WS_EX_CLIENTEDGE */) { ins.left += 2; ins.top += 2; ins.right += 2; ins.bottom += 2; }
    r->left -= ins.left; r->top -= ins.top + (menu ? 20 : 0); r->right += ins.right; r->bottom += ins.bottom;
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_AdjustWindowRect(RECT *r, DWORD style, BOOL menu) { return tt_AdjustWindowRectEx(r, style, menu, 0); }
/* the frame at another DPI: of the borders only the sizing one scales (SM_CXBORDER 1 + SM_CXPADDEDBORDER 4, each
 * rounded by itself; Win10+ AdjustWindowRectExForDpi always includes the padded border regardless of subsystem version),
 * the caption and menu bar keep their 1-pixel line, the client edge stays 2 (SM_CXEDGE) */
static WINAPI TT_NOSP BOOL tt_AdjustWindowRectExForDpi(RECT *r, DWORD style, BOOL menu, DWORD ex, UINT dpi)
{
    if (__builtin_expect(!geom_writable_fast(r, sizeof *r), 0)) { tt_set_last_error(r ? ERROR_NOACCESS_ : ERROR_INVALID_PARAMETER); return FALSE; }
    if (__builtin_expect(!dpi, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int pad = geom_padded_border();
    RECT ins; geom_frame_insets(style, ex, &ins, pad);
    if (__builtin_expect((int)dpi < 0, 0)) {
        /* Win11: negative signed DPI fails internal GetSystemMetricsForDpi (GLE=87 -> 0 scaled border/caption/menu) */
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        int b = !tt_is_child_style(style) ? geom_toplevel_border(style, ex, 0, 0, pad) : ins.left;
        int top = b;
        if (ex & 0x200 /* WS_EX_CLIENTEDGE */) { b += 2; top += 2; }
        r->left -= b; r->top -= top; r->right += b; r->bottom += b;
        return TRUE;
    }
    int cap = ins.top - ins.bottom, d = (int)dpi, b = ins.left;
    if (!tt_is_child_style(style)) b = geom_toplevel_border(style, ex, geom_muldiv96(1, d), geom_muldiv96(4, d), pad);
    else if (b >= 4) b += geom_muldiv96(1, d) + (pad ? geom_muldiv96(pad, d) : 0) - (1 + pad);   /* a child's sizing border (frame_insets; below subsystem 6.0 not recorded) */
    int top = b + (cap > 0 ? geom_muldiv96(cap - 1, d) + 1 : 0);
    if (ex & 0x200 /* WS_EX_CLIENTEDGE */) { b += 2; top += 2; }
    r->left -= b; r->top -= top + (menu ? geom_muldiv96(19, d) + 1 : 0); r->right += b; r->bottom += b;
    return TRUE;
}

static void update_now(tt_window *w, UINT f);
static void placement_note_max_pos(tt_window *w, const RECT &wr, const RECT &mr);
static bool foreground(tt_window *w, bool flash);
static void set_paint_flags(tt_window *w, bool nc, bool ncd, bool erase, bool notify = false)
{
    pthread_mutex_lock(&upd_lock);
    if (nc) __atomic_store_n(&w->needs_ncpaint, true, __ATOMIC_RELEASE);
    if (ncd) __atomic_store_n(&w->ncpaint_dirty, true, __ATOMIC_RELEASE);
    if (erase) __atomic_store_n(&w->erase_pending, true, __ATOMIC_RELEASE);
    if (notify) upd_changed(w);
    pthread_mutex_unlock(&upd_lock);
}
static WINAPI __attribute__((noinline)) BOOL set_window_pos_core(HWND h, HWND after, int x, int y, int cx, int cy, UINT flags, bool force_move, bool check_unlinked,
                                bool skip_changing, bool pre_z_done, bool pre_z_changed, UINT pre_orig_flags)
{
    tt_window *w = tt_window_get(h);
    if (!w) {   /* another process's window: its thread moves it (SWP_ASYNCWINDOWPOS: without waiting) */
        if (!tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        LRESULT r = 0;
        bool async = flags & 0x4000 /* SWP_ASYNCWINDOWPOS */;
        if (!xcall(h, XC_SETWINDOWPOS, (uint64_t)(intptr_t)after, flags & ~0x4000u, (uint32_t)x | ((uint64_t)(uint32_t)y << 32),
                   (uint32_t)cx | ((uint64_t)(uint32_t)cy << 32), &r, async)) return FALSE;
        return async ? TRUE : (BOOL)r;
    }
    if (w->destroyed) return TRUE;
    if (!skip_changing) {
        if (check_unlinked && is_unlinked_window(w)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        /* Win11 26100 (S129-WO-51): non-special invalid hWndInsertAfter fails with
         * ERROR_INVALID_WINDOW_HANDLE even when SWP_NOZORDER is set. */
        if (after != (HWND)0 && after != (HWND)1 &&
            after != (HWND)(LONG_PTR)-1 && after != (HWND)(LONG_PTR)-2 &&
            after != h && after != tt_GetDesktopWindow() &&
            !tt_window_get(after) && !tt_xwin_owner(after, NULL)) {
            tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
        /* Validate hwndInsertAfter when changing z-order (Win11):
         * - HWND_TOPMOST/HWND_NOTOPMOST on a child or message-only window does nothing and returns TRUE.
         * - Cross-parent window handle for hwndInsertAfter does nothing and returns TRUE.
         * - hwndInsertAfter == hwnd suppresses z-order change (and skips WM_WINDOWPOSCHANGING if nothing else changes). */
        if (!(flags & SWP_NOZORDER)) {
            if (after == (HWND)(LONG_PTR)-1 || after == (HWND)(LONG_PTR)-2) {
                if (w->parent || w->message_only) return TRUE;
            } else if (after != (HWND)0 && after != (HWND)1) {
                if (after == h) {
                    flags |= SWP_NOZORDER;
                    if (!force_move && !w->frame_dirty &&
                        (flags & (SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_SHOWWINDOW | SWP_HIDEWINDOW))
                            == (SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE))
                        return TRUE;
                } else {
                    if (after == tt_GetDesktopWindow()) {
                        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
                        return FALSE;
                    }
                    tt_window *aw = tt_window_get(after);
                    if (!aw || aw->parent != w->parent || (!w->parent && aw->message_only != w->message_only))
                        return TRUE;
                }
            }
        }
        if ((flags & 0x4000 /* SWP_ASYNCWINDOWPOS */) && w->thread && w->thread != tt_ensure_thread())
            return xc_notify(w->thread, h, XC_SETWINDOWPOS, (WPARAM)(intptr_t)after, (LPARAM)(flags & ~0x4000u),
                             (uint32_t)x | ((uint64_t)(uint32_t)y << 32), (uint32_t)cx | ((uint64_t)(uint32_t)cy << 32));
    }
    RECT old = tt_rect_load(&w->rect);
    const UINT orig_flags = skip_changing ? pre_orig_flags : flags;
    bool z_changed = pre_z_done ? pre_z_changed : false;
    auto notify_owned_changing = [&](const std::vector<HWND> &list) {
        for (HWND oh : list) {
            if (tt_window *ow = tt_window_get(oh); ow && !ow->destroyed) {
                RECT owr = tt_rect_load(&ow->rect);
                WINDOWPOS owp = { oh, NULL, owr.left, owr.top, owr.right - owr.left, owr.bottom - owr.top,
                                  SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE };
                send_wp_changing(ow, oh, &owp);
            }
        }
    };
    /* Owned popups receive WM_WINDOWPOSCHANGING (top-to-bottom) before their owner, even if
     * the owner carries SWP_NOSENDCHANGING (Win11 26100). */
    bool pre_notified_owned = skip_changing;
    if (!skip_changing && !(flags & SWP_NOZORDER) && !(flags & 0x0200 /* SWP_NOOWNERZORDER */) &&
        !w->parent && !tt_is_child(w) && !w->message_only &&
        !(after == (HWND)(LONG_PTR)-2 && !(w->exstyle & 0x8u)) &&
        __atomic_load_n(&total_owned_count, __ATOMIC_ACQUIRE) != 0) {
        tt::BoxVec<HWND> owned_notified;
        if (owned_notified.v) {
            collect_owned_windows(w, *owned_notified.v);
            if (!owned_notified.v->empty()) {
                pre_notified_owned = true;
                notify_owned_changing(*owned_notified.v);
                if (!tt_window_get(h) || w->destroyed) return TRUE;
            }
        }
    }
    if (!skip_changing) {
        x = std::clamp(x, -32768, 32767);
        y = std::clamp(y, -32768, 32767);
        cx = std::clamp(cx, 0, 32767);
        cy = std::clamp(cy, 0, 32767);
    }
    WINDOWPOS wp = { h, after, x, y, cx, cy, flags };
    if (!skip_changing) {
        if (!(flags & 0x0400 /* SWP_NOSENDCHANGING */)) send_wp_changing(w, h, &wp);
        if (!tt_window_get(h) || w->destroyed) return TRUE;
        x = wp.x; y = wp.y; cx = wp.cx; cy = wp.cy; flags = wp.flags;
    }
    if (!pre_z_done && !(flags & SWP_NOZORDER)) {
        bool no_own = (flags & 0x0200 /* SWP_NOOWNERZORDER */) != 0;
        if (!no_own && !(flags & (SWP_NOACTIVATE | SWP_HIDEWINDOW)) &&
            !w->parent && !tt_is_child(w) && !w->message_only && w->owner &&
            wp.hwndInsertAfter == (HWND)0 /* HWND_TOP */ && (w->visible || (flags & SWP_SHOWWINDOW))) {
            if (tt_window *ow = tt_window_get(w->owner); ow && !ow->destroyed && ow != w) {
                WINDOWPOS owp = { ow->hwnd, NULL, ow->rect.left, ow->rect.top,
                                  ow->rect.right - ow->rect.left, ow->rect.bottom - ow->rect.top,
                                  SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE };
                send_wp_changing(ow, ow->hwnd, &owp);
                if (!tt_window_get(h) || w->destroyed) return TRUE;
            }
        }
        HWND eff_after = wp.hwndInsertAfter;
        if (!(flags & (SWP_NOACTIVATE | SWP_HIDEWINDOW)) && !w->parent && !tt_is_child(w) && !w->message_only &&
            tt_can_activate_window(w) && (w->visible || (flags & SWP_SHOWWINDOW)) &&
            __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != h &&
            eff_after != (HWND)0 && eff_after != (HWND)1 && eff_after != (HWND)(LONG_PTR)-1 && eff_after != (HWND)(LONG_PTR)-2) {
            if (tt_window *a = tt_window_get(eff_after); a && ((w->exstyle & 0x8u) != (a->exstyle & 0x8u)))
                eff_after = (HWND)0 /* HWND_TOP */;
        }
        bool want_late = !no_own && !pre_notified_owned && !w->parent && !tt_is_child(w) && !w->message_only &&
                         __atomic_load_n(&total_owned_count, __ATOMIC_ACQUIRE) != 0;
        if (want_late) {
            tt::BoxVec<HWND> late_owned;
            z_changed = set_zorder(w, eff_after, no_own, late_owned.v);
            if (late_owned.v && !late_owned.v->empty()) {
                notify_owned_changing(*late_owned.v);
                if (!tt_window_get(h) || w->destroyed) return TRUE;
            }
        } else {
            z_changed = set_zorder(w, eff_after, no_own, nullptr);
        }
    }
    RECT cur_pre = tt_rect_load(&w->rect);
    if (w->overlay && w->visible && (!(flags & SWP_NOMOVE) || !(flags & SWP_NOSIZE))
        && ((!(flags & SWP_NOMOVE) && (x != cur_pre.left || y != cur_pre.top))
            || (!(flags & SWP_NOSIZE) && (cx != cur_pre.right - cur_pre.left || cy != cur_pre.bottom - cur_pre.top))))
        overlay_uncover(w);   /* the old place shows the owner again */
    if (!(flags & SWP_NOMOVE) && (x != cur_pre.left || y != cur_pre.top) && drag_by_setwindowpos(w)) flags |= SWP_NOMOVE;   /* the compositor moves it */
    if (w->minimized && !(flags & 0x8000u /* SWP_STATECHANGED */))
        flags |= tt_is_child(w) ? SWP_NOSIZE : (SWP_NOSIZE | SWP_NOMOVE);   /* minimized top-levels stay at (-32000,-32000) */
    tt_window *rtl_pw = (tt_is_child(w) && w->parent) ? tt_window_get(w->parent) : nullptr;
    bool parent_rtl = rtl_pw && (rtl_pw->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */);
    RECT nr = tt_rect_load(&w->rect);
    if (parent_rtl) {
        int new_w = (flags & SWP_NOSIZE) ? (nr.right - nr.left) : (cx < 0 ? 0 : cx);
        int new_h = (flags & SWP_NOSIZE) ? (nr.bottom - nr.top) : (cy < 0 ? 0 : cy);
        RECT prc = tt_rect_load(&rtl_pw->client);
        int pcw = prc.right - prc.left;
        if (!(flags & SWP_NOMOVE)) {
            int px = pcw - x - new_w;
            nr = (RECT){ px, y, px + new_w, y + new_h };
        } else if (!(flags & SWP_NOSIZE)) {
            nr.left = nr.right - new_w;
            nr.bottom = nr.top + new_h;
        }
    } else {
        if (!(flags & SWP_NOMOVE)) { int ww = nr.right - nr.left, hh = nr.bottom - nr.top; nr = (RECT){ x, y, x + ww, y + hh }; }
        if (!(flags & SWP_NOSIZE)) { nr.right = nr.left + (cx < 0 ? 0 : cx); nr.bottom = nr.top + (cy < 0 ? 0 : cy); }
    }
    tt_rect_store(&w->rect, nr);
    if (!(flags & SWP_NOMOVE)) __atomic_store_n(&w->inherited_mon1, 0, __ATOMIC_RELEASE);
    bool resized = old.right - old.left != nr.right - nr.left || old.bottom - old.top != nr.bottom - nr.top;
    RECT old_client = tt_rect_load(&w->client);
    bool old_custom = __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE);
    /* SetWindowLong already recomputed the client (frame_dirty): the program has not seen that size in a WM_SIZE yet */
    const bool client_pending = w->frame_dirty;
    if (resized || (flags & SWP_FRAMECHANGED) || w->frame_dirty) {
        WINDOWPOS ncp_wp = { h, wp.hwndInsertAfter, nr.left, nr.top,
                             nr.right - nr.left, nr.bottom - nr.top, flags };
        update_client(w, true, true, &old, &old_client, &ncp_wp);
        if (w->destroyed) return TRUE;
    }
    RECT cur_r = tt_rect_load(&w->rect), cur_c = tt_rect_load(&w->client);
    if ((w->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */)) {
        LONG dw = (cur_c.right - cur_c.left) - (old_client.right - old_client.left);
        if (dw != 0) {
            pthread_mutex_lock(&win_lock);
            for (tt_window *c = w->first_child; c; c = c->next_sib) {
                if (!c->destroyed && tt_is_child(c) && c->parent == h) {
                    RECT cr = tt_rect_load(&c->rect);
                    cr.left += dw;
                    cr.right += dw;
                    tt_rect_store(&c->rect, cr);
                }
            }
            pthread_mutex_unlock(&win_lock);
        }
    }
    bool custom_changed = __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE) != old_custom;
    bool frame_changed = (flags & SWP_FRAMECHANGED) != 0 || w->frame_dirty || custom_changed;
    w->frame_dirty = false;
    bool rect_changed = memcmp(&old, &cur_r, sizeof old) != 0;
    bool client_changed = memcmp(&old_client, &cur_c, sizeof old_client) != 0;
    bool moved = force_move || old.left != cur_r.left || old.top != cur_r.top;
    bool changed = rect_changed || frame_changed || client_changed;
    bool client_resized = (old_client.right - old_client.left != cur_c.right - cur_c.left) ||
                          (old_client.bottom - old_client.top != cur_c.bottom - cur_c.top);
    bool client_moved = (old_client.left != cur_c.left || old_client.top != cur_c.top);
    if (resized || client_changed)
        tt_gdi_window_resized(h);
    bool show_size = false, was_visible = w->visible && !w->no_redraw;
    if (z_changed && !pre_z_done && tt_is_child(w) && w->parent) {
        if (tt_window *pw = tt_window_get(w->parent); pw && !pw->destroyed)
            client_event(0x8004 /* EVENT_OBJECT_REORDER */, pw);
        if (!tt_window_get(h) || w->destroyed) return TRUE;
    }
    if ((flags & SWP_HIDEWINDOW) && (!(flags & SWP_SHOWWINDOW) || was_visible))
        show_window(h, -1 /* SW_HIDE + no_activate */, true, nullptr);
    else if (flags & SWP_SHOWWINDOW)
        show_window(h, (flags & SWP_NOACTIVATE) ? 8 /* SW_SHOWNA */ : SW_SHOWNORMAL, true, &show_size);
    if (w->destroyed) return TRUE;
    bool now_visible = w->visible && !w->no_redraw;
    if (check_unlinked && now_visible && !was_visible) w->need_size = false;
    RECT post_show_c = tt_rect_load(&w->client);
    bool show_client_changed = memcmp(&old_client, &post_show_c, sizeof old_client) != 0;
    if (show_size || w->frame_dirty || show_client_changed) changed = true;
    bool loc_changed = rect_changed || frame_changed || client_changed || show_client_changed || force_move;
    bool child_activate = w->parent && tt_is_child(w) && !(flags & SWP_NOACTIVATE);
    if (child_activate) {
        send_notify(h, 0x0022 /* WM_CHILDACTIVATE */, 0, 0);
        if (!tt_window_get(h) || w->destroyed) return TRUE;
    } else if (!(flags & (SWP_NOACTIVATE | SWP_HIDEWINDOW)) &&
               (tt_can_activate_window(w) ||
                (!tt_is_child(w) && !__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE) && !w->destroying &&
                 !w->minimized && !w->overlay && !w->wl_popup &&
                 !(w->exstyle & 0x08000000u) && !(w->style & 0x08000000u) &&
                 (w->parent || w->message_only))) &&
               get_active_window() != h && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != h) {
        if (!(flags & SWP_NOZORDER) && !z_changed && wp.hwndInsertAfter == (HWND)(LONG_PTR)-2 &&
            !w->parent && !tt_is_child(w) && !w->message_only) {
            if (set_zorder(w, (HWND)0 /* HWND_TOP */, (flags & 0x0200 /* SWP_NOOWNERZORDER */) != 0, nullptr))
                z_changed = true;
        }
        foreground(w, false);
        if (!tt_window_get(h) || w->destroyed) return TRUE;
    }
    std::vector<HWND> *promoted_changed = nullptr;
    tt::UnwindUndo promoted_undo(nullptr, [](void *p) { delete static_cast<std::vector<HWND> *>(p); });
    if (!(flags & SWP_NOZORDER) && !(flags & 0x0200 /* SWP_NOOWNERZORDER */) && wp.hwndInsertAfter == (HWND)(LONG_PTR)-1 &&
        !w->parent && !tt_is_child(w) && !w->message_only && w->owner) {
        promoted_changed = new (std::nothrow) std::vector<HWND>();
        promoted_undo.held(promoted_changed);
        HWND prev_h = h;
        HWND cur_own = w->owner;
        tt::BoxVec<HWND> seen_b;
        while (cur_own && seen_b.v) {
            tt_window *ow = tt_window_get(cur_own);
            for (int d = 0; ow && ow->parent && d < 64; d++) ow = tt_window_get(ow->parent);
            if (!ow || ow == w || ow->destroyed) break;
            HWND oh = ow->hwnd;
            bool dup = false;
            for (HWND s : *seen_b.v) if (s == oh) { dup = true; break; }
            if (dup || !tt::try_vec_grow(*seen_b.v, seen_b.v->size() + 1u)) break;
            seen_b.v->push_back(oh);
            HWND next_own = ow->owner;
            WINDOWPOS owp = { oh, NULL, ow->rect.left, ow->rect.top, ow->rect.right - ow->rect.left, ow->rect.bottom - ow->rect.top,
                              SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE };
            send_wp_changing(ow, oh, &owp);
            if (!tt_window_get(h) || w->destroyed) return TRUE;
            tt_window *pw = tt_window_get(prev_h);
            if ((ow = tt_window_get(oh)) && !ow->destroyed && pw && !pw->destroyed) {
                if (promote_topmost_owner(ow, pw) && promoted_changed &&
                    tt::try_vec_grow(*promoted_changed, promoted_changed->size() + 1u))
                    promoted_changed->push_back(oh);
            }
            prev_h = oh;
            cur_own = next_own;
        }
    }
    bool erased_now = false;
    if (changed || z_changed || force_move || now_visible != was_visible) {
        if (changed) {
            if (w->visible) sync_backend(w);
            else if (w->wl && custom_changed) tt_wl_set_decorated(w->wl, tt_window_wants_ssd(w));
            if (struct tt_wl_window *aww = gl_ancestor_wl(w)) tt_wl_sync_gl_children(aww);
        }
        /* a top-level window this call showed gets its frame and background drawn now, before WM_WINDOWPOSCHANGED (Windows; a
         * child paints later); SWP_FRAMECHANGED on a visible window also erases before WM_WINDOWPOSCHANGED */
        if (now_visible && !(orig_flags & (0x2000 /* SWP_DEFERERASE */ | SWP_NOREDRAW)) && !tt_window_is_unredirected_layered(w)) {
            if (!was_visible && !tt_is_child(w) && !(orig_flags & 0x1800) && shown_on_screen(w)) {
                erase_now(h);
                erased_now = true;
                if (!tt_window_get(h) || w->destroyed) return TRUE;
            } else if ((flags & SWP_FRAMECHANGED) && !resized && was_visible && shown_on_screen(w)) {
                if (tt_is_child(w)) {
                    set_paint_flags(w, true, false, false);
                    if (tt_window *pw = tt_window_get(w->parent); pw && !(pw->style & 0x02000000u /* WS_CLIPCHILDREN */)) {
                        redraw_parent_area(w, tt_rect_load(&w->rect));
                        update_now(pw, RDW_ERASENOW_ | RDW_NOCHILDREN_);
                    }
                } else {
                    set_paint_flags(w, true, true, false);
                    update_now(w, RDW_ERASENOW_);
                    erased_now = true;
                }
                if (!tt_window_get(h) || w->destroyed) return TRUE;
            } else if ((flags & (0x8000u /* SWP_STATECHANGED */ | 0x0100u /* SWP_NOCOPYBITS */)) == (0x8000u | 0x0100u) &&
                       !w->minimized && !tt_is_child(w) && was_visible && shown_on_screen(w)) {
                set_paint_flags(w, true, true, true);
                erase_now(h);
                erased_now = true;
                if (!tt_window_get(h) || w->destroyed) return TRUE;
            } else if (was_visible && !tt_is_child(w) && (w->style & 0x02000000u /* WS_CLIPCHILDREN */) && (flags & SWP_SHOWWINDOW) && resized) {
                tt::BoxVec<tt_window *> vc;
                if (vc.v) {
                    *vc.v = visible_children(w);
                    for (tt_window *c : *vc.v) update_now(c, RDW_ERASENOW_ | RDW_NOCHILDREN_);
                }
                if (!tt_window_get(h) || w->destroyed) return TRUE;
            }
        }
        /* SWP_NOMOVE/SWP_NOSIZE: the window's rectangle; SWP_NOCLIENTMOVE/SWP_NOCLIENTSIZE: its client area, which
         * DefWindowProc's WM_MOVE and WM_SIZE follow (Windows) */
        bool parent_vis = !tt_is_child(w) || parent_shown(w);
        UINT wp_flags = flags & ~(UINT)(SWP_NOMOVE | SWP_NOSIZE | 0x1800);
        if (was_visible) wp_flags &= ~(UINT)SWP_SHOWWINDOW;
        if (!moved) wp_flags |= SWP_NOMOVE;
        if (!resized) wp_flags |= SWP_NOSIZE;
        if (!z_changed) wp_flags |= SWP_NOZORDER;
        if (!parent_vis || (!was_visible && !now_visible) || w->no_redraw) wp_flags |= SWP_NOREDRAW;
        if (!moved && !client_pending && !client_moved) wp_flags |= 0x1000 /* SWP_NOCLIENTMOVE */;
        if (!client_resized && !show_size && !client_pending) wp_flags |= 0x0800 /* SWP_NOCLIENTSIZE */;
        tt_user32_send_windowposchanged(w, wp_flags);
        if (!tt_window_get(h) || w->destroyed) return TRUE;
        if (moved && !w->parent && !tt_is_child(w) && !w->message_only && (w->dpi_ctx & 0xfu) == 2u) {
            check_window_dpi_changed(w);
            if (!tt_window_get(h) || w->destroyed) return TRUE;
        }
    }
    if (promoted_changed) {
        for (HWND oh : *promoted_changed) {
            if (tt_window *ow = tt_window_get(oh); ow && !ow->destroyed)
                tt_user32_send_windowposchanged(ow, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | 0x1800);
            if (!tt_window_get(h) || w->destroyed) return TRUE;
        }
        promoted_undo.end();
        delete promoted_changed;
        promoted_changed = nullptr;
    }
    RECT fin_r = tt_rect_load(&w->rect), fin_c = tt_rect_load(&w->client);
    if (!w->maximized && !w->minimized &&
        (!(flags & SWP_NOSIZE) || (!w->cfg_maximized && !(flags & SWP_NOMOVE)))) {
        w->normal_rect = fin_r;
        w->has_normal_rect = true;
    } else if (w->maximized && !w->minimized && !tt_is_child(w) && !(flags & 0x8000u /* SWP_STATECHANGED */) &&
               (!(flags & SWP_NOMOVE) || !(flags & SWP_NOSIZE))) {
        placement_note_max_pos(w, fin_r, monitor_rect(window_monitor(w)));
    }
    if (loc_changed) {
        window_event(EVENT_OBJECT_LOCATIONCHANGE_, w);
        if (!tt_window_get(h) || w->destroyed) return TRUE;
        fin_r = tt_rect_load(&w->rect);
        fin_c = tt_rect_load(&w->client);
    }
    if ((moved || resized) && now_visible && was_visible && !w->message_only && !w->minimized && shown_on_screen(w) &&
        !__atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE)) {
        POINT pt = cursor_pos_get();
        RECT old_s = old, new_s = fin_r;
        if (tt_is_child(w) && w->parent) {
            LONG ox = 0, oy = 0;
            if (tt_window *pw = tt_window_get(w->parent)) client_origin(pw, &ox, &oy);
            else foreign_parent_origin(w, &ox, &oy);
            old_s.left += ox; old_s.right += ox; old_s.top += oy; old_s.bottom += oy;
            new_s.left += ox; new_s.right += ox; new_s.top += oy; new_s.bottom += oy;
        }
        if (pt_in(old_s, pt) || pt_in(new_s, pt)) {
            if (HWND target = window_from_point_geom(pt)) {
                if (tt_window *tw = tt_window_get(target); tw && !tw->destroyed && tw->thread) {
                    LONG cx, cy; client_origin(tw, &cx, &cy);
                    LPARAM lp = (LPARAM)((((pt.y - cy) & 0xFFFF) << 16) | ((pt.x - cx) & 0xFFFF));
                    queue_input(tw->thread, target, WM_MOUSEMOVE, mouse_keys(), lp, true);
                }
            }
        }
    }
    LONG old_cw = old_client.right - old_client.left, old_ch = old_client.bottom - old_client.top;
    LONG new_cw = fin_c.right - fin_c.left, new_ch = fin_c.bottom - fin_c.top;
    bool full_redraw = ((new_cw != old_cw) && (w->cls->style & 0x2u /* CS_HREDRAW */)) ||
                       ((new_ch != old_ch) && (w->cls->style & 0x1u /* CS_VREDRAW */)) ||
                       (flags & 0x0100u /* SWP_NOCOPYBITS */) != 0 || !was_visible;
    bool unred_layered = tt_window_is_unredirected_layered(w);
    if (tt_is_child(w) && now_visible && !(flags & SWP_NOREDRAW)) {
        if (!was_visible) {
            if (tt_window *pw = tt_window_get(w->parent); pw && !(pw->style & 0x02000000u /* WS_CLIPCHILDREN */))
                redraw_parent_area(w, fin_r);
            if (!unred_layered) redraw_tree(w);
        } else if (changed || z_changed) {
            if (resized) {
                redraw_parent_on_child_resize(w, old);
                if (full_redraw && !unred_layered) redraw_tree(w);
            } else if (moved || z_changed) {
                propagate_child_move_update(w, old, z_changed);
            }
        }
    } else if (moved && !resized && now_visible) {
        clip_update_tree(w);
    }
    if ((frame_changed || (flags & SWP_SHOWWINDOW)) &&
        (__atomic_fetch_and(&w->lw_flags, (uint8_t)~0x80u, __ATOMIC_ACQ_REL) & 0x80u))
        tt_layered_sync_input_region(w);
    if (resized || memcmp(&old_client, &fin_c, sizeof old_client)) {   /* the frame is drawn again */
        if (!erased_now && !unred_layered) set_paint_flags(w, true, false, false);
        if (!(flags & SWP_NOREDRAW) && !unred_layered)
            invalidate_resize_update(w, old_cw, old_ch, erased_now, full_redraw);
        else
            clip_update_tree(w);
    } else if (frame_changed && !(flags & SWP_NOREDRAW) && (flags & 0x2000 /* SWP_DEFERERASE */) && !unred_layered) {
        set_paint_flags(w, true, true, false, true);
    }
    embed_sync(w);
    tt_xembed_relayout();   /* children of other processes embedded under it move along */
    if (!(flags & SWP_NOSIZE)) tt_set_last_error(0);
    return TRUE;
}
WINAPI TT_NOSP BOOL tt_user32::set_window_pos_internal(HWND h, HWND after, int x, int y, int cx, int cy, UINT flags, bool force_move, bool check_unlinked)
{
    return set_window_pos_core(h, after, x, y, cx, cy, flags, force_move, check_unlinked, false, false, false, 0);
}
namespace tt_user32 {
struct dwp_entry { HWND h, after; int x, y, cx, cy; UINT flags; };
BOOL end_defer_window_pos_batch(dwp_entry *entries, size_t count);
}
BOOL tt_user32::end_defer_window_pos_batch(dwp_entry *entries, size_t count)
{
    struct dwp_state {
        bool skip = false;
        bool changing_done = false;
        bool pre_z_done = false;
        bool z_changed = false;
        UINT orig_flags = 0;
    };
    tt::BoxVec<dwp_state> st_box;
    if (!st_box.v || !tt::try_vec_grow(*st_box.v, count)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    st_box.v->resize(count);
    auto &st = *st_box.v;
    BOOL ok = TRUE;
    /* Pass 1: validate and send WM_WINDOWPOSCHANGING to every window in the batch before mutating z-order or geometry. */
    for (size_t i = 0; i < count; i++) {
        dwp_entry &e = entries[i];
        UINT flags = e.flags;
        if (flags & 0x1800u /* SWP_NOCLIENTSIZE | SWP_NOCLIENTMOVE */) {
            tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */);
            ok = FALSE; st[i].skip = true; continue;
        }
        HWND h = e.h, after = e.after;
        tt_window *w = tt_window_get(h);
        if (!w) {
            if (!tt_xwin_owner(h, NULL)) st[i].skip = true;
            continue;
        }
        if (w->destroyed) { st[i].skip = true; continue; }
        if (is_unlinked_window(w)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            ok = FALSE; st[i].skip = true; continue;
        }
        if (__builtin_expect((w->dpi_ctx & 0x1ff0fu) != (current_dpi_ctx_fast() & 0x1ff0fu), 0))
            window_dpi_swp_in(w, &e.x, &e.y, &e.cx, &e.cy, flags);
        if ((flags & 0x4000u /* SWP_ASYNCWINDOWPOS */) && w->thread && w->thread != tt_ensure_thread())
            continue;
        if (!(flags & SWP_NOZORDER)) {
            if (after == (HWND)(LONG_PTR)-1 || after == (HWND)(LONG_PTR)-2) {
                if (w->parent || w->message_only) { st[i].skip = true; continue; }
            } else if (after != (HWND)0 && after != (HWND)1) {
                if (after == h) {
                    flags |= SWP_NOZORDER;
                    if (!w->frame_dirty &&
                        (flags & (SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_SHOWWINDOW | SWP_HIDEWINDOW))
                            == (SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE)) {
                        st[i].skip = true; continue;
                    }
                } else {
                    if (after == tt_GetDesktopWindow()) {
                        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
                        ok = FALSE; st[i].skip = true; continue;
                    }
                    tt_window *aw = tt_window_get(after);
                    if (!aw || aw->parent != w->parent || (!w->parent && aw->message_only != w->message_only)) {
                        st[i].skip = true; continue;
                    }
                }
            }
        }
        st[i].orig_flags = flags;
        if (!(flags & SWP_NOZORDER) && !(flags & 0x0200u /* SWP_NOOWNERZORDER */) &&
            !w->parent && !tt_is_child(w) && !w->message_only &&
            !(after == (HWND)(LONG_PTR)-2 && !(w->exstyle & 0x8u))) {
            tt::BoxVec<HWND> owned;
            if (owned.v) {
                collect_owned_windows(w, *owned.v);
                for (HWND oh : *owned.v) {
                    if (tt_window *ow = tt_window_get(oh); ow && !ow->destroyed) {
                        WINDOWPOS owp = { oh, NULL, ow->rect.left, ow->rect.top, ow->rect.right - ow->rect.left, ow->rect.bottom - ow->rect.top,
                                          SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE };
                        send_wp_changing(ow, oh, &owp);
                    }
                }
            }
            if (!(w = tt_window_get(h)) || w->destroyed) { st[i].skip = true; continue; }
        }
        int x = std::clamp(e.x, -32768, 32767), y = std::clamp(e.y, -32768, 32767);
        int cx = std::clamp(e.cx, 0, 32767), cy = std::clamp(e.cy, 0, 32767);
        WINDOWPOS wp = { h, after, x, y, cx, cy, flags };
        if (!(flags & 0x0400u /* SWP_NOSENDCHANGING */)) send_wp_changing(w, h, &wp);
        if (!(w = tt_window_get(h)) || w->destroyed) { st[i].skip = true; continue; }
        e.after = wp.hwndInsertAfter; e.x = wp.x; e.y = wp.y; e.cx = wp.cx; e.cy = wp.cy; e.flags = wp.flags;
        if (!(e.flags & SWP_NOZORDER) && !(e.flags & 0x0200u /* SWP_NOOWNERZORDER */) &&
            !(e.flags & (SWP_NOACTIVATE | SWP_HIDEWINDOW)) &&
            !w->parent && !tt_is_child(w) && !w->message_only && w->owner &&
            e.after == (HWND)0 /* HWND_TOP */ && (w->visible || (e.flags & SWP_SHOWWINDOW))) {
            if (tt_window *ow = tt_window_get(w->owner); ow && !ow->destroyed && ow != w) {
                WINDOWPOS owp = { ow->hwnd, NULL, ow->rect.left, ow->rect.top,
                                  ow->rect.right - ow->rect.left, ow->rect.bottom - ow->rect.top,
                                  SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE };
                send_wp_changing(ow, ow->hwnd, &owp);
                if (!(w = tt_window_get(h)) || w->destroyed) { st[i].skip = true; continue; }
            }
        }
        st[i].changing_done = true;
    }
    /* Pass 2a: apply batch z-order changes and emit a single EVENT_OBJECT_REORDER per affected parent. */
    {
        tt::BoxVec<HWND> reorder_parents;
        for (size_t i = 0; i < count; i++) {
            if (st[i].skip || !st[i].changing_done) continue;
            dwp_entry &e = entries[i];
            tt_window *w = tt_window_get(e.h);
            if (!w || w->destroyed) { st[i].skip = true; continue; }
            UINT flags = e.flags;
            if (!(flags & SWP_NOZORDER)) {
                bool no_own = (flags & 0x0200u /* SWP_NOOWNERZORDER */) != 0;
                HWND eff_after = e.after;
                bool skip_z = (eff_after == e.h) ||
                              ((eff_after == (HWND)(LONG_PTR)-1 || eff_after == (HWND)(LONG_PTR)-2) && (w->parent || w->message_only));
                if (!skip_z) {
                    if (!(flags & (SWP_NOACTIVATE | SWP_HIDEWINDOW)) && !w->parent && !tt_is_child(w) && !w->message_only &&
                        tt_can_activate_window(w) && (w->visible || (flags & SWP_SHOWWINDOW)) &&
                        __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != e.h &&
                        eff_after != (HWND)0 && eff_after != (HWND)1 && eff_after != (HWND)(LONG_PTR)-1 && eff_after != (HWND)(LONG_PTR)-2) {
                        if (tt_window *a = tt_window_get(eff_after); a && ((w->exstyle & 0x8u) != (a->exstyle & 0x8u)))
                            eff_after = (HWND)0 /* HWND_TOP */;
                    }
                    st[i].z_changed = set_zorder(w, eff_after, no_own, nullptr);
                    if (st[i].z_changed && tt_is_child(w) && w->parent && reorder_parents.v) {
                        bool seen = false;
                        for (HWND p : *reorder_parents.v) if (p == w->parent) { seen = true; break; }
                        if (!seen) reorder_parents.v->push_back(w->parent);
                    }
                }
            }
            st[i].pre_z_done = true;
        }
        if (reorder_parents.v) {
            for (HWND rp : *reorder_parents.v) {
                if (tt_window *pw = tt_window_get(rp); pw && !pw->destroyed)
                    client_event(0x8004 /* EVENT_OBJECT_REORDER */, pw);
            }
        }
    }
    /* Pass 2b: apply geometry, visibility, activation, and WM_WINDOWPOSCHANGED per entry. */
    for (size_t i = 0; i < count; i++) {
        if (st[i].skip) continue;
        dwp_entry &e = entries[i];
        if (!st[i].changing_done) {
            if (!set_window_pos_internal(e.h, e.after, e.x, e.y, e.cx, e.cy, e.flags, false, true)) ok = FALSE;
        } else {
            if (tt_window *w = tt_window_get(e.h); w && !w->destroyed) {
                if (!set_window_pos_core(e.h, e.after, e.x, e.y, e.cx, e.cy, e.flags, false, true,
                                         true, st[i].pre_z_done, st[i].z_changed, st[i].orig_flags))
                    ok = FALSE;
            }
        }
    }
    return ok;
}
static TT_COLD_FN void window_dpi_swp_in_cold(const tt_window *w, int *x, int *y, int *cx, int *cy, UINT flags)
{
    window_dpi_swp_in(w, x, y, cx, cy, flags);
}
WINAPI TT_NOSP BOOL tt_user32::tt_SetWindowPos(HWND h, HWND after, int x, int y, int cx, int cy, UINT flags)
{
    if (__builtin_expect((flags & 0x1800u /* SWP_NOCLIENTSIZE | SWP_NOCLIENTMOVE */) != 0, 0)) {
        tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */);
        return FALSE;
    }
    if (tt_window *w = tt_window_get(h)) {
        if (__builtin_expect((w->dpi_ctx & 0x1ff0fu) != (current_dpi_ctx_fast() & 0x1ff0fu), 0))
            window_dpi_swp_in_cold(w, &x, &y, &cx, &cy, flags);
    }
    return set_window_pos_internal(h, after, x, y, cx, cy, flags, false, true);
}
extern "C" {
void tt_set_window_pos_rgn(HWND h, bool redraw)
{
    tt_window *w = tt_window_get(h);
    if (!w || w->destroyed) return;
    UINT flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED | 0x1800u | (redraw ? 0u : (UINT)SWP_NOREDRAW);
    WINDOWPOS wp = { h, NULL, 0, 0, 0, 0, flags };
    send_wp_changing(w, h, &wp);
    if (!(w = tt_window_get(h)) || w->destroyed) return;
    RECT old_rect = tt_rect_load(&w->rect), old_client = tt_rect_load(&w->client);
    WINDOWPOS ncp_wp = { h, wp.hwndInsertAfter, old_rect.left, old_rect.top,
                         old_rect.right - old_rect.left, old_rect.bottom - old_rect.top, wp.flags };
    update_client(w, true, true, &old_rect, &old_client, &ncp_wp);
    if (!(w = tt_window_get(h)) || w->destroyed) return;
    UINT wp_flags = wp.flags | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | 0x1800u /* SWP_NOCLIENTSIZE | SWP_NOCLIENTMOVE */;
    if (w->visible && redraw && !(wp.flags & (0x2000u | SWP_NOREDRAW)) && shown_on_screen(w) && !tt_window_is_unredirected_layered(w)) {
        redraw_tree(w);
        set_paint_flags(w, true, true, true);
        erase_now(h);
        if (!(w = tt_window_get(h)) || w->destroyed) return;
    }
    tt_user32_send_windowposchanged(w, wp_flags);
    if ((w = tt_window_get(h)) && !w->destroyed)
        window_event(EVENT_OBJECT_LOCATIONCHANGE_, w);
}
}
void tt_window_frame_changed(HWND h) { tt_SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED); }
void tt_window_redraw_frame(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w || tt_window_is_unredirected_layered(w)) return;
    set_paint_flags(w, true, false, false);
    mark_needs_paint(w);
    if (w->thread) tt_thread_wake(w->thread);
}
void tt_window_surface_rect(tt_window *top, RECT *r)
{
    RECT s = surface_of(top);
    LONG x, y; client_origin(top, &x, &y);
    RECT tc = tt_rect_load(&top->client);
    x -= tc.left; y -= tc.top;   /* the window's origin */
    *r = (RECT){ x + s.left, y + s.top, x + s.right, y + s.bottom };
}
void tt_window_client_origin(tt_window *w, LONG *x, LONG *y) { client_origin(w, x, y); }
static WINAPI TT_NOSP BOOL tt_MoveWindow(HWND h, int x, int y, int cx, int cy, BOOL repaint)
{
    if (tt_window *w = tt_window_get(h)) {
        if (__builtin_expect((w->dpi_ctx & 0x1ff0fu) != (current_dpi_ctx_fast() & 0x1ff0fu), 0))
            window_dpi_swp_in_cold(w, &x, &y, &cx, &cy, 0);
    }
    return set_window_pos_internal(h, NULL, x, y, cx, cy, SWP_NOZORDER | SWP_NOACTIVATE | (repaint ? 0u : (UINT)SWP_NOREDRAW), false, false);
}
/* w becomes the active window and the compositor is asked to give it the keyboard focus (tt_wl_activate: with our
 * input serial while we have the focus, or the launcher's token). False: another program is in front; the foreground
 * stays there (GetForegroundWindow does not change: games compare it with their window to know whether they have the
 * focus) and SetForegroundWindow flashes the task bar button (flash), once per focus loss. */
static inline bool own_input_queue(const tt_window *w);
static void thread_active_set(DWORD tid, HWND h);
static inline void set_thread_active(tt_window *w, HWND val)
{
    if (!w || !w->thread) return;
    DWORD wtid = (DWORD)w->thread->tid;
    struct tt_msgq *tq = __atomic_load_n(&w->thread->msgq, __ATOMIC_ACQUIRE);
    if (tq && tq != &dead_queue) __atomic_store_n(&tq->active_hwnd, val, __ATOMIC_RELEASE);
    std::vector<DWORD> tids;
    attached_queue_tids(wtid, tids);
    if (tids.size() > 1) {
        for (DWORD tid : tids) if (tid != wtid) thread_active_set(tid, val);
    }
}
static HWND thread_active_get(DWORD tid);
static HWND bg_focus_get_queue(DWORD tid);
static HWND bg_focus_swap_queue(DWORD tid, HWND nh);
static WINAPI __attribute__((noinline)) void embed_capture_note(HWND o);
extern bool tt_post_thread_call(tt_thread *t, void (*fn)(void *), void *arg);
extern void tt_wnf_foreground_hwnd(bool set, HWND h);   /* wnf.cpp */
extern void tt_wnf_foreground_update(HWND h);
extern HWND tt_wnf_foreground_window(pid_t *out_pid, uint32_t *out_tid);
extern bool tt_xwin_set_foreground(pid_t pid, HWND h, const char *token);   /* xwindow.cpp */
extern "C" {
void tt_shm_fg_publish(uint32_t pid, uint32_t hwnd);   /* user32_input.cpp */
void tt_shm_fg_clear_if(uint64_t expected);
}
static HWND pending_fg_hwnd;   /* cross-thread SetForegroundWindow target waiting for its thread to pump */
HWND tt_user_fg_window(void)
{
    HWND h = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    return h ? h : __atomic_load_n(&pending_fg_hwnd, __ATOMIC_ACQUIRE);
}

struct async_fg_ctx {
    HWND hwnd;
    uint32_t gen;
    DWORD other_tid;
    bool activate;
    bool send_app;
};

static void activate_change_impl(tt_window *nw, bool click_active, bool from_async, DWORD to_tid = 0);
static void async_fg_run(void *arg)
{
    async_fg_ctx *ctx = (async_fg_ctx *)arg;
    if (!ctx) return;
    HWND h = ctx->hwnd;
    uint32_t gen = ctx->gen;
    DWORD other_tid = ctx->other_tid;
    bool act = ctx->activate;
    bool send_app = ctx->send_app;
    free(ctx);

    tt_thread *me = tt_ensure_thread();
    struct tt_msgq *mq = my_queue();
    if (!mq || mq == &dead_queue) return;
    if (gen && __atomic_load_n(&mq->fg_gen, __ATOMIC_ACQUIRE) != gen) return;

    tt_window *w = tt_window_get(h);
    if (!act) {
        __atomic_store_n(&mq->fg_deact_pending, 0u, __ATOMIC_RELEASE);
        HWND cur_a = __atomic_load_n(&mq->active_hwnd, __ATOMIC_ACQUIRE);
        /* (not if the compositor has given it the foreground back: the next thread that took it found no active window here) */
        if (cur_a == h && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != h) set_thread_active(w, NULL);
        tt_dinput_foreground_lost();
        HWND old_f = bg_focus_swap_queue((DWORD)me->tid, NULL);
        if (w && !w->destroyed) {
            send_notify(h, WM_NCACTIVATE, FALSE, 0);
            w = tt_window_get(h);
            if (w && !w->destroyed)
                send_notify(h, WM_ACTIVATE, w->minimized ? 0x10000 : 0 /* WA_INACTIVE */, 0);
            w = tt_window_get(h);
            if (w && !w->destroyed)
                send_notify(h, WM_ACTIVATEAPP, FALSE, (LPARAM)tt_win_id(other_tid));
        }
        if (old_f) {
            if (tt_window *fw = tt_window_get(old_f); fw && !fw->destroyed)
                send_notify(old_f, WM_KILLFOCUS, 0, 0);
            tt_imm_focus_changed(old_f, NULL);
        }
        return;
    }

    /* Async cross-thread activation */
    HWND exp_pfg = h;
    bool was_pending = __atomic_compare_exchange_n(&pending_fg_hwnd, &exp_pfg, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    if (!w || w->destroyed || w->thread != me) return;

    HWND cur_fg = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    bool superseded = !was_pending && exp_pfg != NULL && exp_pfg != h;
    if (!superseded && (!cur_fg || cur_fg == h || (tt_window_get(cur_fg) && tt_window_get(cur_fg)->thread == me))) {
        /* Target thread takes (or already holds) foreground: run normal activate_change. */
        if (cur_fg != h) activate_change_impl(w, false, true);
        else set_thread_active(w, h);
    } else {
        /* Foreground was stolen again before we pumped (SET_1 | STEAL_2): still deliver
         * our activation sequence locally so the queued deactivation right behind it pairs up. */
        set_thread_active(w, h);
        if (send_app) send_notify(h, WM_ACTIVATEAPP, TRUE, (LPARAM)tt_win_id(other_tid));
        w = tt_window_get(h);
        if (!w || w->destroyed) return;
        send_notify(h, WM_NCACTIVATE, TRUE, 0);
        w = tt_window_get(h);
        if (!w || w->destroyed) return;
        send_notify(h, WM_ACTIVATE, (w->minimized ? 0x10000u : 0u) | 1u, 0);
        w = tt_window_get(h);
        if (w && !w->destroyed && !w->minimized && !w->message_only && bg_focus_get_queue((DWORD)me->tid) != h) {
            bg_focus_swap_queue((DWORD)me->tid, h);
            send_notify(h, WM_SETFOCUS, 0, 0);
        }
    }
}

static void queue_async_fg(tt_window *target, bool activate, bool send_app, DWORD other_tid, bool bump_gen)
{
    if (!target || target->destroyed || !target->thread) return;
    queue_ref qr(target->thread);
    if (qr.q == &dead_queue) return;
    async_fg_ctx *ctx = (async_fg_ctx *)malloc(sizeof *ctx);
    if (!ctx) return;
    uint32_t gen = 0;
    if (bump_gen) {
        gen = __atomic_add_fetch(&qr.q->fg_gen, 1u, __ATOMIC_ACQ_REL);
        if (gen == 0) gen = __atomic_add_fetch(&qr.q->fg_gen, 1u, __ATOMIC_ACQ_REL);
    } else {
        gen = __atomic_load_n(&qr.q->fg_gen, __ATOMIC_ACQUIRE);
    }
    if (!activate) __atomic_store_n(&qr.q->fg_deact_pending, 1u, __ATOMIC_RELEASE);
    *ctx = { target->hwnd, bump_gen ? gen : 0u, other_tid, activate, send_app };
    if (!tt_post_thread_call(target->thread, async_fg_run, ctx)) {
        if (!activate) __atomic_store_n(&qr.q->fg_deact_pending, 0u, __ATOMIC_RELEASE);
        free(ctx);
    }
}

/* Synchronously transition active/foreground window with Win11 activation + focus messages (DD1/DD3). */
void tt_user32::activate_change(tt_window *nw, bool click_active)
{
    activate_change_impl(nw, click_active, false);
}
/* Thread-local active transition when this queue does not hold global foreground (never touches active_hwnd). */
void tt_user32::activate_local_change(tt_window *prev_w, tt_window *next_w)
{
    HWND prev = prev_w ? prev_w->hwnd : NULL;
    HWND nh = (next_w && !next_w->destroyed) ? next_w->hwnd : NULL;
    if (prev == nh) return;
    tt_window *ref_w = (next_w && !next_w->destroyed) ? next_w : prev_w;
    if (!ref_w || !ref_w->thread) return;
    DWORD qtid = (DWORD)ref_w->thread->tid;
    auto clear_prev_bg_focus = [&]() {
        HWND old_f = bg_focus_get_queue(qtid);
        if (!old_f) return;
        tt_window *ofw = tt_window_get(old_f);
        if (!prev || !ofw || ofw->hwnd == prev || is_descendant(ofw, prev)) {
            bg_focus_swap_queue(qtid, NULL);
            if (ofw && !ofw->destroyed) send_notify(old_f, WM_KILLFOCUS, 0, 0);
            tt_imm_focus_changed(old_f, NULL);
        }
    };
    if (prev_w && !prev_w->destroyed) {
        set_thread_active(prev_w, NULL);
        if (!prev_w->destroying || prev_w->thread != tt_current()) {
            send_notify(prev, WM_NCACTIVATE, FALSE, (LPARAM)nh);
            if (tt_window *pw2 = tt_window_get(prev); pw2 && !pw2->destroyed)
                send_notify(prev, WM_ACTIVATE, pw2->minimized ? 0x10000 : 0 /* WA_INACTIVE */, (LPARAM)nh);
        }
        /* Re-entrant activation inside WM_NCACTIVATE/WM_ACTIVATE already chose a new active window. */
        if (thread_active_get(qtid) != NULL) return;
    }
    if (!nh) {
        clear_prev_bg_focus();
        return;
    }
    next_w = tt_window_get(nh);
    if (!next_w || next_w->destroyed) { clear_prev_bg_focus(); return; }
    set_thread_active(next_w, nh);
    send_notify(nh, WM_NCACTIVATE, TRUE, (LPARAM)prev);
    next_w = tt_window_get(nh);
    if (!next_w || next_w->destroyed || __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == nh || thread_active_get(qtid) != nh) return;
    send_notify(nh, WM_ACTIVATE, (next_w->minimized ? 0x10000u : 0u) | 1u, (LPARAM)prev);
    next_w = tt_window_get(nh);
    if (!next_w || next_w->destroyed || __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == nh || thread_active_get(qtid) != nh) return;
    if (next_w->minimized || next_w->message_only || !next_w->enabled || (next_w->style & WS_DISABLED)) {
        clear_prev_bg_focus();
        return;
    }
    if (focus_within(nh)) return;
    HWND cf = bg_focus_get_queue(qtid);
    tt_window *cfw = cf ? tt_window_get(cf) : nullptr;
    if (cf != nh && (!cfw || !is_descendant(cfw, nh))) {
        HWND of = bg_focus_swap_queue(qtid, nh);
        if (of && of != nh) {
            if (tt_window *ofw = tt_window_get(of); ofw && !ofw->destroyed)
                send_notify(of, WM_KILLFOCUS, (WPARAM)nh, 0);
        }
        if (tt_window *nfw = tt_window_get(nh); nfw && !nfw->destroyed) {
            client_event(EVENT_OBJECT_FOCUS_, nfw);
            send_notify(nh, WM_SETFOCUS, (WPARAM)of, 0);
        }
        tt_imm_focus_changed(of, nh);
    }
}
/* to_tid: no window is active for now, one of this other thread of the program is next */
static void activate_change_impl(tt_window *nw, bool click_active, bool from_async, DWORD to_tid)
{
    HWND nh = nw ? nw->hwnd : NULL;
    tt_thread *me = tt_ensure_thread();
    int cas_retry = 0;
retry:
    if (nh) {
        nw = tt_window_get(nh);
        if (!nw || nw->destroyed) return;
    }
    if (nw && nw->thread == me) {
        if (struct tt_msgq *mq = my_queue()) {
            __atomic_add_fetch(&mq->fg_gen, 1u, __ATOMIC_ACQ_REL);
            __atomic_store_n(&mq->fg_deact_pending, 0u, __ATOMIC_RELEASE);
            process_sent(mq);
        }
        nw = tt_window_get(nh);
        if (!nw || nw->destroyed) return;
    }
    HWND prev = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    if (prev == nh) {
        if (nw) {
            set_thread_active(nw, nh);
            if (!nw->minimized && !nw->message_only) {
                HWND cf = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
                if (cf && !focus_within(nh))
                    __atomic_compare_exchange_n(&focus_hwnd, &cf, nh, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
            }
        }
        return;
    }
    tt_window *pw = prev ? tt_window_get(prev) : nullptr;
    bool same_thread = pw && nw && pw->thread == nw->thread;
    DWORD prev_tid = (pw && pw->thread) ? (DWORD)pw->thread->tid : 0;
    DWORD new_tid = (nw && nw->thread) ? (DWORD)nw->thread->tid : 0;

    /* Win11 releases capture on cross-queue deactivation, not when activating another window on the same input queue. */
    bool same_q = prev_tid && new_tid && same_input_queue(prev_tid, new_tid);
    bool sent_cap = false;
    HWND cur_c = __atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE);
    if (cur_c) {
        tt_window *cw = tt_window_get(cur_c);
        bool cap_in_prev = cw && pw && (cw == pw || is_descendant(cw, prev));
        if (!nw || (!same_q && cap_in_prev)) {
            if (!nw && cw && !cw->destroyed) {
                sent_cap = true;
                send_notify(cur_c, 0x001F /* WM_CANCELMODE */, 0, 0);
                cw = tt_window_get(cur_c);
            }
            HWND exp_c = cur_c;
            if (__atomic_compare_exchange_n(&capture_hwnd, &exp_c, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                if (cw && !cw->destroyed) {
                    sent_cap = true;
                    window_event(0x0009 /* EVENT_SYSTEM_CAPTUREEND */, cw);
                    send_notify(cur_c, 0x0215 /* WM_CAPTURECHANGED */, 0, 0);
                }
                embed_capture_note(cur_c);
            }
        }
    }
    pw = prev ? tt_window_get(prev) : nullptr;
    if (__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != prev) {
        if (!sent_cap && !from_async && ++cas_retry < 8) goto retry;
        return;
    }

    /* Cross-thread foreground steal (win.c:4160,11506-11635): defer previous thread's deactivation
     * so its queue keeps GetActiveWindow()/GetFocus() until it pumps messages, and deliver
     * WM_NCACTIVATE/WM_ACTIVATE/WM_ACTIVATEAPP(0)/WM_KILLFOCUS asynchronously on that thread. */
    bool had_prev = (pw && !pw->destroyed);
    bool async_deact_prev = had_prev && nw && !same_q && pw->thread && pw->thread != me && !pw->destroying;
    if (had_prev && !async_deact_prev) {
        set_thread_active(pw, NULL);
        if (!pw->destroying || pw->thread != tt_current()) {
            send_notify(prev, WM_NCACTIVATE, FALSE, same_thread ? (LPARAM)nh : 0);
            pw = tt_window_get(prev);
            if (pw && !pw->destroyed)
                send_notify(prev, WM_ACTIVATE, pw->minimized ? 0x10000 : 0 /* WA_INACTIVE */, same_thread ? (LPARAM)nh : 0);
        }
        /* If a re-entrant activation inside WM_NCACTIVATE/WM_ACTIVATE already changed foreground, stop here
         * (unless a concurrent compositor focus_event already moved active_hwnd to nh — retry into prev == nh
         * so thread-local active_hwnd and focus_hwnd are not left stranded on prev). */
        HWND after_deact = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
        if (after_deact != prev) {
            if (nh && after_deact == nh && ++cas_retry < 8) goto retry;
            return;
        }
    }

    if (nh) {
        nw = tt_window_get(nh);
        if (!nw || nw->destroyed) { nw = nullptr; nh = NULL; }
    }
    HWND nw_prev_local_act = NULL;
    if (nw && nw->thread == me) {
        if (struct tt_msgq *mq = my_queue(); mq && mq != &dead_queue)
            nw_prev_local_act = __atomic_load_n(&mq->active_hwnd, __ATOMIC_ACQUIRE);
    }
    /* Atomically commit active_hwnd from prev -> nh so an async cross-thread activation cannot
     * clobber a concurrent synchronous foreground change without deactivating it. */
    if (!set_active_cas(nw, prev)) {
        if (((!from_async && (!had_prev || async_deact_prev)) ||
             (nh && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == nh)) && ++cas_retry < 8) goto retry;
        return;
    }
    if (nw) tt_wnf_foreground_update(nh);
    HWND stolen_pending_fg = NULL;
    if (nw) {
        HWND pfg = __atomic_exchange_n(&pending_fg_hwnd, (HWND)NULL, __ATOMIC_ACQ_REL);
        if (pfg && pfg != nh && pfg != prev) {
            if (tt_window *pfw = tt_window_get(pfg); pfw && !pfw->destroyed && pfw->thread && pfw->thread != nw->thread)
                stolen_pending_fg = pfg;
        }
    }
    /* When stealing foreground across threads, preserve prev's focus in bg_focus_map until its
     * async deactivation runs so prev's thread still observes GetFocus() == old_focus. */
    if (async_deact_prev) {
        HWND fh = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
        if (fh && focus_within(prev)) {
            if (__atomic_compare_exchange_n(&focus_hwnd, &fh, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                bg_focus_swap_queue(prev_tid, fh);
        }
    }
    HWND nw_prev_bg_foc = (nw && nw->thread == me) ? bg_focus_swap_queue((DWORD)me->tid, NULL) : NULL;
    if (nw) {
        set_thread_active(nw, nh);
        tt_dinput_foreground_lost();   /* again: a window that waited for its deactivation (tt_user_deactivation_waits) does not any more */
        if (nw->thread && nw->thread != me) bg_focus_swap_queue((DWORD)nw->thread->tid, NULL);
    }
    if (!(pw && nw)) clip_cursor_reset();
    if (nw && prev != nh) {
        if (nw->thread) sync_queue_cursor_state((DWORD)nw->thread->tid);
        window_event(EVENT_SYSTEM_FOREGROUND_, nw);
    }

    if (async_deact_prev) {
        if (tt_window *pw2 = tt_window_get(prev); pw2 && !pw2->destroyed)
            queue_async_fg(pw2, false, true, new_tid, true);
    } else {
        pw = prev ? tt_window_get(prev) : nullptr;
        if (pw && !pw->destroyed && !same_thread) {
            if (!nw) {   /* another program gets the foreground: every top-level window of the thread is told (recorded) */
                if (to_tid) send_notify(prev, WM_ACTIVATEAPP, FALSE, (LPARAM)tt_win_id(to_tid));
                else activate_app(pw->thread, false, 0);
            }
            HWND fh = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
            if (fh && (!nh || focus_within(prev))) {
                if (__atomic_compare_exchange_n(&focus_hwnd, &fh, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                    if (!__atomic_load_n(&desktop_fg, __ATOMIC_ACQUIRE) && !pw->destroying && !pw->minimized && !pw->visible)
                        client_event(EVENT_OBJECT_FOCUS_, nullptr);
                    if (tt_window *fw = tt_window_get(fh); fw && !fw->destroyed) send_notify(fh, WM_KILLFOCUS, 0, 0);
                    tt_imm_focus_changed(fh, NULL);
                }
            }
        }
    }
    if (stolen_pending_fg) {
        if (tt_window *pfw = tt_window_get(stolen_pending_fg); pfw && !pfw->destroyed)
            queue_async_fg(pfw, false, true, new_tid, false);
    }

    if (!nw) {
        HWND fh = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
        if (fh && __atomic_compare_exchange_n(&focus_hwnd, &fh, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            if (!__atomic_load_n(&desktop_fg, __ATOMIC_ACQUIRE) && pw && !pw->destroying && !pw->minimized && !pw->visible)
                client_event(EVENT_OBJECT_FOCUS_, nullptr);
            if (tt_window *fw = tt_window_get(fh); fw && !fw->destroyed) send_notify(fh, WM_KILLFOCUS, 0, 0);
            tt_imm_focus_changed(fh, NULL);
        }
        return;
    }
    nw = tt_window_get(nh);
    if (!nw || nw->destroyed || __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != nh) return;
    /* Reclaiming foreground for our own already-active window (before async deactivation ran):
     * restore focus_hwnd without re-sending WM_ACTIVATEAPP/WM_ACTIVATE (win.c:4162,11637). */
    if (nw_prev_local_act == nh) {
        if (nw_prev_bg_foc && tt_window_get(nw_prev_bg_foc))
            __atomic_store_n(&focus_hwnd, nw_prev_bg_foc, __ATOMIC_RELEASE);
        else if (!focus_within(nh) && !nw->minimized && !nw->message_only)
            __atomic_store_n(&focus_hwnd, nh, __ATOMIC_RELEASE);
        return;
    }
    if (!nw->parent && !tt_is_child(nw) && !nw->message_only && !nw->minimized && (!nw->thread || nw->thread == me)) {
        WINDOWPOS nwp = { nw->hwnd, NULL, nw->rect.left, nw->rect.top,
                          nw->rect.right - nw->rect.left, nw->rect.bottom - nw->rect.top,
                          SWP_NOMOVE | SWP_NOSIZE };
        send_wp_changing(nw, nw->hwnd, &nwp, true);
        nw = tt_window_get(nh);
        if (!nw || nw->destroyed || __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != nh) return;
        if (nw->owner) {
            tt_window *ow = tt_window_get(nw->owner);
            if (ow && !ow->destroyed && ow != nw && ow->visible && (!ow->thread || ow->thread == me)) {
                WINDOWPOS owp = { ow->hwnd, NULL, ow->rect.left, ow->rect.top,
                                  ow->rect.right - ow->rect.left, ow->rect.bottom - ow->rect.top,
                                  SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE };
                send_wp_changing(ow, ow->hwnd, &owp, true);
                nw = tt_window_get(nh);
                if (!nw || nw->destroyed || __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != nh) return;
            }
        }
    }

    if (!same_q && !nw_prev_local_act && !nw->parent && !tt_is_child(nw)) {
        if (prev_tid) send_notify(nh, WM_ACTIVATEAPP, TRUE, (LPARAM)tt_win_id(prev_tid));
        else activate_app(nw->thread, true, 0);   /* the foreground comes from another program */
        nw = tt_window_get(nh);
        if (!nw || nw->destroyed || __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != nh) return;
    }
    send_notify(nh, WM_NCACTIVATE, TRUE, same_thread ? (LPARAM)prev : 0);
    nw = tt_window_get(nh);
    if (!nw || nw->destroyed || __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != nh) return;
    send_notify(nh, WM_ACTIVATE, (nw->minimized ? 0x10000u : 0u) | (click_active ? 2u : 1u), same_thread ? (LPARAM)prev : 0);
    nw = tt_window_get(nh);
    if (nw && !nw->destroyed && !nw->minimized && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == nh && !focus_within(nh)) {
        /* DefWindowProc(WM_ACTIVATE) already called SetFocus (with HCBT_SETFOCUS). If the window
         * handled WM_ACTIVATE without calling DefWindowProc (e.g. DefDlgProc), Win11 only moves
         * focus directly (without HCBT_SETFOCUS) when an old window still holds focus or the app
         * just became foreground (!had_prev); modal dialogs whose owner was already disabled leave
         * focus untouched (msg.c:6043,6073,6099,16538). */
        HWND cur_f = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
        if ((nw->thread && nw->thread != me) || cur_f != NULL || !had_prev) {
            HWND nf = nw->message_only ? NULL : nh;
            HWND of = __atomic_exchange_n(&focus_hwnd, nf, __ATOMIC_ACQ_REL);
            if (of != nf) {
                if (of) {
                    if (tt_window *ofw = tt_window_get(of); ofw && !ofw->destroyed)
                        send_notify(of, WM_KILLFOCUS, (WPARAM)nf, 0);
                }
                if (nf) {
                    if (tt_window *nfw = tt_window_get(nf); nfw && !nfw->destroyed) {
                        client_event(EVENT_OBJECT_FOCUS_, nfw);
                        send_notify(nf, WM_SETFOCUS, (WPARAM)of, 0);
                    }
                }
                tt_imm_focus_changed(of, nf);
            }
        }
    }
}
bool tt_user32::desktop_fg;   /* SetForegroundWindow(GetDesktopWindow()): SetFocus/SetActiveWindow stay thread-local until foreground returns */
namespace tt_user32 {
bool fg_locked_by_other(void);
int fg_asfw_check(bool consume, char *tok_out, size_t tok_cap);
void fg_on_foreground_taken(bool clear_own = false);
}
static bool fg_acquire_permission(bool consume_asfw, char *tok_out = nullptr, size_t tok_cap = 0)
{
    if (tok_out && tok_cap) tok_out[0] = '\0';
    if (fg_locked_by_other()) return false;
    char tok[512] = "";
    int asfw = fg_asfw_check(consume_asfw, tok, sizeof tok);
    if (asfw < 0) return false;
    if (asfw == 1 && tok[0]) {
        if (tok_out && tok_cap > 1) {
            size_t n = strlen(tok);
            if (n >= tok_cap) n = tok_cap - 1;
            memcpy(tok_out, tok, n);
            tok_out[n] = '\0';
        }
        if (tt_wl_available()) tt_wl_set_activation_token(tok);
    }
    return true;
}
static inline bool fg_allowed(void)
{
    return (!tt_wl_available() || tt_wl_may_activate()) && !__atomic_load_n(&desktop_fg, __ATOMIC_ACQUIRE);
}
static bool foreground(tt_window *w, bool flash)
{
    if (hooked(WH_CBT_) && active_hwnd != w->hwnd && (cbt_refuses_activation(w->hwnd, false) || w->destroyed)) return false;
    if (!fg_acquire_permission(true)) {
        if (flash && w->wl) tt_wl_demand_attention(w->wl);
        return false;
    }
    if (!tt_wl_available()) { activate_change(w); tt_wnf_foreground(true); fg_on_foreground_taken(); return true; }   /* no compositor to decide: the process is the foreground one */
    if (w->wl ? !tt_wl_activate(w->wl) : !tt_wl_may_activate()) {   /* (a window never shown: whether the process may) */
        if (flash && w->wl) tt_wl_demand_attention(w->wl);
        return false;
    }
    activate_change(w);
    fg_on_foreground_taken();
    return true;
}
/* WND-11: cross-process SetForegroundWindow target side (called on tt-xmsg native thread). */
bool tt_user_xproc_set_foreground(HWND h, const uint8_t *tok, size_t n)
{
    tt_window *w = tt_window_get(h);
    if (!w || w->destroyed || tt_is_child(w) || !w->enabled || (w->style & WS_DISABLED) || w->message_only || !w->thread)
        return false;
    if (desktop_window_obj(h) != get_input_desktop_obj()) return false;
    if (tok && n > 0 && n < 512) {
        char tbuf[512];
        memcpy(tbuf, tok, n);
        tbuf[n] = 0;
        tt_wl_set_activation_token(tbuf);
    }
    if (tt_wl_available()) {
        if (!(w->wl ? (tt_wl_activate(w->wl) != 0) : tt_wl_may_activate())) return false;
        __atomic_store_n(&desktop_fg, false, __ATOMIC_RELEASE);
        xproc_fg_clear();
        fg_on_foreground_taken(false);
        return true;
    }
    __atomic_store_n(&desktop_fg, false, __ATOMIC_RELEASE);
    xproc_fg_clear();
    HWND cur_fg = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    if (cur_fg == h) {
        tt_wnf_foreground_hwnd(true, h);
        tt_shm_fg_publish(tt_self_pid(), (uint32_t)(uintptr_t)h);
        fg_on_foreground_taken(false);
        return true;
    }
    if (cur_fg) {
        tt_window *cur_w = tt_window_get(cur_fg);
        if (cur_w && !cur_w->destroyed && cur_w->thread && cur_w->thread != w->thread) {
            DWORD cur_tid = (DWORD)cur_w->thread->tid;
            HWND fh = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
            if (fh && focus_within(cur_fg)) {
                if (__atomic_compare_exchange_n(&focus_hwnd, &fh, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                    bg_focus_swap_queue(cur_tid, fh);
            }
            HWND exp_fg = cur_fg;
            if (__atomic_compare_exchange_n(&active_hwnd, &exp_fg, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                queue_async_fg(cur_w, false, true, (DWORD)w->thread->tid, true);
        }
    }
    HWND old_pfg = __atomic_exchange_n(&pending_fg_hwnd, h, __ATOMIC_ACQ_REL);
    if (old_pfg && old_pfg != h && old_pfg != cur_fg) {
        if (tt_window *opfw = tt_window_get(old_pfg); opfw && !opfw->destroyed && opfw->thread && opfw->thread != w->thread)
            queue_async_fg(opfw, false, true, (DWORD)w->thread->tid, false);
    }
    queue_async_fg(w, true, true, 0, false);
    tt_wnf_foreground_hwnd(true, h);
    tt_shm_fg_publish(tt_self_pid(), (uint32_t)(uintptr_t)h);
    fg_on_foreground_taken(false);
    return true;
}
static WINAPI BOOL tt_SetForegroundWindow(HWND h)
{
    if (h == tt_GetDesktopWindow()) {
        if (fg_locked_by_other()) return FALSE;
        __atomic_store_n(&desktop_fg, true, __ATOMIC_RELEASE);
        xproc_fg_clear();
        if (HWND prev = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE))
            tt_shm_fg_clear_if(((uint64_t)tt_self_pid() << 32) | (uint32_t)(uintptr_t)prev);
        activate_change(nullptr);
        tt_wnf_foreground(false);
        return TRUE;
    }
    tt_window *w = tt_window_get(h);
    if (!w) {
        pid_t owner = tt_xwin_owner(h, NULL);
        if (!owner) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        char asfw_tok[512] = "";
        if (!thread_on_input_desktop() || !fg_acquire_permission(true, asfw_tok, sizeof asfw_tok) || !fg_allowed()) return FALSE;
        char tok[512] = "";
        if (tt_wl_available()) {
            void *ct = tt_wl_child_token_begin();
            tt_wl_child_token_end(ct, tok, sizeof tok);
            if (!tok[0] && asfw_tok[0]) memcpy(tok, asfw_tok, sizeof tok);
        }
        if (!tt_xwin_set_foreground(owner, h, tok)) return FALSE;
        fg_on_foreground_taken(true);
        if (!tt_wl_available()) {
            HWND old_pfg = __atomic_exchange_n(&pending_fg_hwnd, (HWND)NULL, __ATOMIC_ACQ_REL);
            HWND cur = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
            if (cur) {
                tt_window *cw = tt_window_get(cur);
                if (cw && !cw->destroyed && own_input_queue(cw)) activate_change(nullptr);
                else if (cw && !cw->destroyed && cw->thread) {
                    DWORD cur_tid = (DWORD)cw->thread->tid;
                    HWND fh = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
                    if (fh && focus_within(cur)) {
                        if (__atomic_compare_exchange_n(&focus_hwnd, &fh, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                            bg_focus_swap_queue(cur_tid, fh);
                    }
                    HWND exp = cur;
                    if (__atomic_compare_exchange_n(&active_hwnd, &exp, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                        queue_async_fg(cw, false, true, 0, true);
                }
            }
            if (old_pfg && old_pfg != cur) {
                if (tt_window *opfw = tt_window_get(old_pfg); opfw && !opfw->destroyed && opfw->thread)
                    queue_async_fg(opfw, false, true, 0, false);
            }
        }
        return TRUE;
    }
    if (desktop_window_obj(h) != get_input_desktop_obj()) return FALSE;
    if (tt_is_child(w) || !w->enabled || (w->style & WS_DISABLED) || w->message_only) return FALSE;
    if (!own_input_queue(w) && w->thread) {
        /* Cross-thread SetForegroundWindow (win.c:11528-11628): deactivate calling thread synchronously,
         * then cancel any pending deactivation on target's queue or queue async activation to target's thread. */
        if (!fg_acquire_permission(true)) {
            if (w->wl) tt_wl_demand_attention(w->wl);
            return FALSE;
        }
        if (tt_wl_available() && !(w->wl ? tt_wl_activate(w->wl) : tt_wl_may_activate())) {
            if (w->wl) tt_wl_demand_attention(w->wl);
            return FALSE;
        }
        fg_on_foreground_taken();
        HWND cur_fg = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
        if (cur_fg == h) {
            tt_wnf_foreground_hwnd(true, h);
            xproc_notify_foreground(h);
            return TRUE;
        }
        tt_window *cur_w = cur_fg ? tt_window_get(cur_fg) : nullptr;
        bool same_tgt_fg = (cur_w && !cur_w->destroyed && cur_w->thread == w->thread);
        DWORD my_tid = (DWORD)tt_ensure_thread()->tid;
        DWORD tgt_tid = (DWORD)w->thread->tid;
        if (cur_w && !cur_w->destroyed) {
            if (own_input_queue(cur_w)) {
                activate_change_impl(nullptr, false, false, tgt_tid);
            } else if (cur_w->thread && cur_w->thread != w->thread) {
                DWORD cur_tid = (DWORD)cur_w->thread->tid;
                HWND fh = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
                if (fh && focus_within(cur_fg)) {
                    if (__atomic_compare_exchange_n(&focus_hwnd, &fh, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                        bg_focus_swap_queue(cur_tid, fh);
                }
                HWND exp_fg = cur_fg;
                if (__atomic_compare_exchange_n(&active_hwnd, &exp_fg, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                    queue_async_fg(cur_w, false, true, tgt_tid, true);
            }
        }
        w = tt_window_get(h);
        if (!w || w->destroyed || !w->thread) return FALSE;
        queue_ref qr(w->thread, true);
        if (qr.q != &dead_queue && __atomic_load_n(&qr.q->fg_deact_pending, __ATOMIC_ACQUIRE)) {
            HWND w_act = __atomic_load_n(&qr.q->active_hwnd, __ATOMIC_ACQUIRE);
            if (tt_window *aw = w_act ? tt_window_get(w_act) : nullptr; aw && !aw->destroyed && aw->thread == w->thread) {
                HWND old_pfg = __atomic_exchange_n(&pending_fg_hwnd, (HWND)NULL, __ATOMIC_ACQ_REL);
                if (old_pfg && old_pfg != h && old_pfg != cur_fg) {
                    if (tt_window *opfw = tt_window_get(old_pfg); opfw && !opfw->destroyed && opfw->thread && opfw->thread != w->thread)
                        queue_async_fg(opfw, false, true, tgt_tid, false);
                }
                __atomic_add_fetch(&qr.q->fg_gen, 1u, __ATOMIC_ACQ_REL);
                __atomic_store_n(&qr.q->fg_deact_pending, 0u, __ATOMIC_RELEASE);
                set_active(aw);
                HWND rf = bg_focus_swap_queue((DWORD)w->thread->tid, NULL);
                if (rf && tt_window_get(rf)) __atomic_store_n(&focus_hwnd, rf, __ATOMIC_RELEASE);
                if (w_act != h) queue_async_fg(w, true, false, my_tid, false);
                if (!cur_fg) clip_cursor_reset();
                tt_wnf_foreground_hwnd(true, h);
                xproc_notify_foreground(h);
                return TRUE;
            }
        }
        HWND old_pfg = __atomic_exchange_n(&pending_fg_hwnd, h, __ATOMIC_ACQ_REL);
        if (old_pfg && old_pfg != h && old_pfg != cur_fg) {
            if (tt_window *opfw = tt_window_get(old_pfg); opfw && !opfw->destroyed && opfw->thread && opfw->thread != w->thread)
                queue_async_fg(opfw, false, true, tgt_tid, false);
        }
        queue_async_fg(w, true, !same_tgt_fg, my_tid, false);
        if (!cur_fg) clip_cursor_reset();
        tt_wnf_foreground_hwnd(true, h);
        xproc_notify_foreground(h);
        return TRUE;
    }
    if (foreground(w, true)) { xproc_notify_foreground(h); return TRUE; }
    return FALSE;
}
/* SetWindowPos(HWND_TOP, SWP_NOMOVE | SWP_NOSIZE): the top of its siblings, and activated (a child gets
 * WM_CHILDACTIVATE, a minimized top-level window stays as it is) */
static WINAPI BOOL tt_BringWindowToTop(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) return tt_SetWindowPos(h, (HWND)0 /* HWND_TOP */, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);   /* another process's, or ERROR_INVALID_WINDOW_HANDLE */
    if (tt_is_child_style(w->style))
        return tt_SetWindowPos(h, (HWND)0, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    if (!tt_SetWindowPos(h, (HWND)0, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE)) return FALSE;
    if (!(w = tt_window_get(h))) return TRUE;   /* destroyed by its WM_WINDOWPOSCHANGING */
    if (tt_can_activate_window(w) && w->visible && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != h) foreground(w, false);
    return TRUE;
}
/* SwitchToThisWindow: restores a visible minimized window when alt_tab (fUnknown) is TRUE,
 * brings to top and activates (never shows/activates a hidden window or a still-minimized one). */
static WINAPI void tt_SwitchToThisWindow(HWND h, BOOL alt_tab)
{
    tt_window *w = tt_window_get(h);
    if (!w) {
        tt_xwin_info xi;
        if (foreign(h, &xi) && xi.visible) {
            if (xi.iconic && alt_tab) tt_ShowWindow(h, SW_RESTORE);
            tt_BringWindowToTop(h);
            tt_SetForegroundWindow(h);
        } else {
            tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        }
        return;
    }
    tt_window *top = tt_is_child_style(w->style) ? tt_window_get(tt_GetAncestor(h, 2 /* GA_ROOT */)) : w;
    if (!top || !top->visible) return;
    HWND top_hwnd = top->hwnd;
    if (top->minimized && alt_tab) {
        tt_ShowWindow(top_hwnd, SW_RESTORE);
        if (!(w = tt_window_get(h)) || !(top = tt_window_get(top_hwnd))) return;
    }
    tt_SetWindowPos(h, (HWND)0 /* HWND_TOP */, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    if (!(w = tt_window_get(h)) || !(top = tt_window_get(top_hwnd))) return;
    if (tt_is_child_style(w->style)) send_notify(h, 0x0022 /* WM_CHILDACTIVATE */, 0, 0);
    if (!(top = tt_window_get(top_hwnd))) return;
    if (tt_can_activate_window(top) && top->visible && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != top_hwnd)
        foreground(top, true);
}
/* WM_SHOWWINDOW (SW_PARENTCLOSING / SW_PARENTOPENING) to every window h owns: a visible one to hide, one hidden that
 * way to show again; DefWindowProc does the hiding and showing (user32_events.cpp) */
WINAPI BOOL tt_user32::tt_ShowOwnedPopups(HWND h, BOOL show)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::BoxVec<HWND> owned;
    if (!owned.v) return FALSE;
    pthread_mutex_lock(&win_lock);
    FOR_WINDOWS(o) {
        if (o->destroyed || tt_is_child(o) || !o->owner || !(show ? o->hidden_by_owner : o->visible)) continue;
        tt_window *ow = tt_window_get(o->owner);
        for (int d = 0; ow && tt_is_child_style(ow->style) && ow->parent && d < 64; d++) ow = tt_window_get(ow->parent);
        if (ow && ow->hwnd == h && tt::try_vec_grow(*owned.v, owned.v->size() + 1)) owned.v->push_back(o->hwnd);
    }
    pthread_mutex_unlock(&win_lock);
    for (HWND o : *owned.v)
        send_notify(o, WM_SHOWWINDOW, show ? 1 /* SW_SHOWNORMAL */ : 0 /* SW_HIDE */, show ? 3 /* SW_PARENTOPENING */ : 1 /* SW_PARENTCLOSING */);
    return TRUE;
}
static inline bool own_input_queue(const tt_window *w)
{
    return w && w->thread && same_input_queue((DWORD)ensure_thread_ms()->tid, (DWORD)w->thread->tid);
}
HWND tt_user_focus_window(void) { return __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE); }
static WINAPI __attribute__((noinline, cold)) HWND get_foreground_remote(void)
{
    return tt_wnf_foreground_window(NULL, NULL);
}
static WINAPI __attribute__((noinline, cold)) HWND get_foreground_window_cold(void)
{
    if (!thread_on_input_desktop()) return NULL;
    HWND h = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    if (h) return desktop_window_obj(h) == get_input_desktop_obj() ? h : NULL;
    return get_foreground_remote();
}
static WINAPI TT_NOSP HWND tt_GetForegroundWindow(void)
{
    if (__builtin_expect(__atomic_load_n(&has_custom_desktop, __ATOMIC_ACQUIRE), 0))
        return get_foreground_window_cold();
    HWND h = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    return __builtin_expect(h != NULL, 1) ? h : get_foreground_remote();
}
static pthread_mutex_t bg_focus_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DWORD, HWND> bg_focus_map;
static int bg_focus_nonempty = 0;

static HWND bg_focus_get_queue(DWORD tid)
{
    if (!__atomic_load_n(&bg_focus_nonempty, __ATOMIC_ACQUIRE)) return NULL;
    std::vector<DWORD> tids;
    attached_queue_tids(tid, tids);
    auto in_q = [&](tt_window *tw) {
        if (!tw || tw->destroyed || !tw->thread) return false;
        DWORD wtid = (DWORD)tw->thread->tid;
        for (DWORD qt : tids) if (qt == wtid) return true;
        return false;
    };
    pthread_mutex_lock(&bg_focus_lock);
    HWND res = NULL;
    for (DWORD t : tids) {
        auto it = bg_focus_map.find(t);
        if (it != bg_focus_map.end() && it->second) {
            tt_window *tw = tt_window_get(it->second);
            if (in_q(tw)) { res = it->second; break; }
            bg_focus_map.erase(it);
        }
    }
    if (bg_focus_map.empty()) __atomic_store_n(&bg_focus_nonempty, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&bg_focus_lock);
    return res;
}
static HWND bg_focus_swap_queue(DWORD tid, HWND nh)
{
    if (!nh && !__atomic_load_n(&bg_focus_nonempty, __ATOMIC_ACQUIRE)) return NULL;
    std::vector<DWORD> tids;
    attached_queue_tids(tid, tids);
    auto in_q = [&](tt_window *tw) {
        if (!tw || tw->destroyed || !tw->thread) return false;
        DWORD wtid = (DWORD)tw->thread->tid;
        for (DWORD qt : tids) if (qt == wtid) return true;
        return false;
    };
    pthread_mutex_lock(&bg_focus_lock);
    HWND prev = NULL;
    for (DWORD t : tids) {
        auto it = bg_focus_map.find(t);
        if (it != bg_focus_map.end()) {
            if (!prev && it->second) {
                tt_window *tw = tt_window_get(it->second);
                if (in_q(tw)) prev = it->second;
            }
            if (!nh) bg_focus_map.erase(it);
            else it->second = nh;
        } else if (nh) {
            if (tt::try_hash_insert_probe(bg_focus_map))
                bg_focus_map[t] = nh;
        }
    }
    __atomic_store_n(&bg_focus_nonempty, bg_focus_map.empty() ? 0 : 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&bg_focus_lock);
    return prev;
}
namespace tt_user32 { void proc_subclass_note(HWND h, WNDPROC p, bool unicode); void proc_subclass_clear(HWND h); }
extern "C" void tt_user32_focus_window_destroyed(HWND h)
{
    if (!h) return;
    tt_user32::proc_subclass_clear(h);
    HWND exp_pfg = h;
    __atomic_compare_exchange_n(&pending_fg_hwnd, &exp_pfg, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    if (!__atomic_load_n(&bg_focus_nonempty, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&bg_focus_lock);
    for (auto it = bg_focus_map.begin(); it != bg_focus_map.end(); )
        it = (it->second == h) ? bg_focus_map.erase(it) : std::next(it);
    __atomic_store_n(&bg_focus_nonempty, bg_focus_map.empty() ? 0 : 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&bg_focus_lock);
}
extern "C" void tt_user32_focus_thread_exit(DWORD tid)
{
    if (!tid || !__atomic_load_n(&bg_focus_nonempty, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&bg_focus_lock);
    bg_focus_map.erase(tid);
    __atomic_store_n(&bg_focus_nonempty, bg_focus_map.empty() ? 0 : 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&bg_focus_lock);
}
static HWND thread_active_load_raw(DWORD tid)
{
    if (!tid) return NULL;
    HWND res = NULL;
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) {
        if ((DWORD)__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) == tid && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
            __atomic_add_fetch(&q_lookups, 1, __ATOMIC_SEQ_CST);
            struct tt_msgq *q = __atomic_load_n(&t->msgq, __ATOMIC_SEQ_CST);
            if (q && q != &dead_queue) res = __atomic_load_n(&q->active_hwnd, __ATOMIC_ACQUIRE);
            __atomic_sub_fetch(&q_lookups, 1, __ATOMIC_SEQ_CST);
            break;
        }
    }
    return res;
}
static HWND thread_active_get(DWORD tid)
{
    HWND g = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    if (g) {
        tt_window *gw = tt_window_get(g);
        if (gw && !gw->destroyed && gw->thread && (DWORD)gw->thread->tid == tid) return g;
    }
    HWND th = thread_active_load_raw(tid);
    if (th) {
        tt_window *tw = tt_window_get(th);
        if (tw && !tw->destroyed && tw->thread && same_input_queue(tid, (DWORD)tw->thread->tid)) return th;
    }
    return NULL;
}
static void thread_active_set(DWORD tid, HWND h)
{
    if (!tid) return;
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) {
        if ((DWORD)__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) == tid && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
            __atomic_add_fetch(&q_lookups, 1, __ATOMIC_SEQ_CST);
            struct tt_msgq *q = __atomic_load_n(&t->msgq, __ATOMIC_SEQ_CST);
            if (q && q != &dead_queue) __atomic_store_n(&q->active_hwnd, h, __ATOMIC_RELEASE);
            __atomic_sub_fetch(&q_lookups, 1, __ATOMIC_SEQ_CST);
            break;
        }
    }
}
extern "C" void tt_user32_on_attach_input(DWORD from, DWORD to, bool attach)
{
    if (attach) {
        /* On Win11, AttachThreadInput(from, to, TRUE) adopts `to`'s active and focus windows.
         * Never steal global foreground/focus from an unrelated foreground queue. */
        HWND to_act = thread_active_get(to);
        HWND to_foc = NULL;
        HWND gf = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
        tt_window *gfw = gf ? tt_window_get(gf) : nullptr;
        DWORD gfw_tid = (gfw && !gfw->destroyed && gfw->thread) ? (DWORD)gfw->thread->tid : 0;
        if (gfw_tid == to) to_foc = gf;
        if (!to_foc) to_foc = bg_focus_get_queue(to);
        HWND ga = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
        tt_window *gaw = ga ? tt_window_get(ga) : nullptr;
        DWORD gaw_tid = (gaw && !gaw->destroyed && gaw->thread) ? (DWORD)gaw->thread->tid : 0;
        bool ga_mine = !gaw_tid || same_input_queue(from, gaw_tid) || same_input_queue(to, gaw_tid);
        bool gf_mine = !gfw_tid || same_input_queue(from, gfw_tid) || same_input_queue(to, gfw_tid);
        if (to_act) {
            tt_window *aw = tt_window_get(to_act);
            if (ga_mine && aw && !aw->destroyed) { set_active(aw); tt_wnf_foreground_update(aw->hwnd); }
            thread_active_set(from, to_act);
            thread_active_set(to, to_act);
        }
        if (to_foc) {
            if (gf_mine) {
                __atomic_store_n(&focus_hwnd, to_foc, __ATOMIC_RELEASE);
                bg_focus_swap_queue(from, NULL);
            } else {
                bg_focus_swap_queue(from, to_foc);
            }
        }
    } else {
        /* On detach, each thread keeps only active/focus windows belonging to its own (remaining) input queue. */
        HWND ga = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
        tt_window *aw = ga ? tt_window_get(ga) : nullptr;
        DWORD aw_tid = (aw && !aw->destroyed && aw->thread) ? (DWORD)aw->thread->tid : 0;
        for (DWORD tid : { from, to }) {
            HWND ta = thread_active_load_raw(tid);
            tt_window *taw = ta ? tt_window_get(ta) : nullptr;
            DWORD taw_tid = (taw && !taw->destroyed && taw->thread) ? (DWORD)taw->thread->tid : 0;
            if (ta && (!taw_tid || !same_input_queue(tid, taw_tid))) thread_active_set(tid, NULL);
            if (aw_tid && same_input_queue(tid, aw_tid)) thread_active_set(tid, ga);
        }
        pthread_mutex_lock(&bg_focus_lock);
        for (DWORD tid : { from, to }) {
            auto it = bg_focus_map.find(tid);
            if (it != bg_focus_map.end()) {
                tt_window *bw = it->second ? tt_window_get(it->second) : nullptr;
                DWORD bw_tid = (bw && !bw->destroyed && bw->thread) ? (DWORD)bw->thread->tid : 0;
                if (!bw_tid || !same_input_queue(tid, bw_tid)) bg_focus_map.erase(it);
            }
        }
        __atomic_store_n(&bg_focus_nonempty, bg_focus_map.empty() ? 0 : 1, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&bg_focus_lock);
    }
}
static WINAPI __attribute__((noinline, cold)) HWND get_active_window_slow(HWND h, tt_window *w)
{
    if (own_input_queue(w)) return h;
    std::vector<DWORD> tids;
    attached_queue_tids((DWORD)tt_ensure_thread()->tid, tids);
    for (DWORD tid : tids) {
        HWND th = thread_active_load_raw(tid);
        if (th) {
            tt_window *tw = tt_window_get(th);
            if (tw && !tw->destroyed && own_input_queue(tw)) return th;
        }
    }
    return NULL;
}
static WINAPI TT_NOSP HWND tt_GetActiveWindow(void)
{
    HWND h = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    tt_thread *me = tt_current();
    tt_window *w = h ? tt_window_get(h) : NULL;
    if (__builtin_expect(w != NULL && me != NULL && w->thread == me, 1)) return h;
    if (__builtin_expect(w == NULL && me != NULL, 1)) {
        struct tt_msgq *q = __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE);
        if (q && q != &dead_queue) {
            HWND th = __atomic_load_n(&q->active_hwnd, __ATOMIC_ACQUIRE);
            if (!th) return NULL;
            tt_window *tw = tt_window_get(th);
            if (tw && tw->thread == me) return th;
        }
    }
    return get_active_window_slow(h, w);
}
HWND tt_user32::get_active_window(void) { return tt_GetActiveWindow(); }
HWND tt_user32::queue_active_window(tt_window *w)
{
    if (!w || !w->thread) return NULL;
    if (w->thread == tt_current()) return tt_GetActiveWindow();
    return thread_active_get((DWORD)w->thread->tid);
}
HWND tt_user32::queue_bg_focus_window(tt_window *w)
{
    if (!w || !w->thread) return NULL;
    return bg_focus_get_queue((DWORD)w->thread->tid);
}
bool tt_user32::queue_focus_within(tt_window *w, HWND top)
{
    if (focus_within(top)) return true;
    if (!w || !w->thread) return false;
    HWND x = bg_focus_get_queue((DWORD)w->thread->tid);
    for (int d = 0; d < 1024 && x; d++) {
        if (x == top) return true;
        tt_window *cw = tt_window_get(x);
        if (!cw || !tt_is_child(cw)) return false;
        x = cw->parent;
    }
    return false;
}
void tt_user32::queue_set_focus(tt_window *w, HWND to)
{
    if (!w || !w->thread) return;
    if (own_input_queue(w)) { tt_SetFocus(to); return; }
    DWORD qtid = (DWORD)w->thread->tid;
    if (to) {
        tt_window *tw = tt_window_get(to);
        if (!tw || tw->destroyed || !tw->enabled || (tw->style & WS_DISABLED) || tw->message_only) return;
    }
    HWND of = bg_focus_swap_queue(qtid, to);
    if (of == to) return;
    if (of) {
        if (tt_window *ofw = tt_window_get(of); ofw && !ofw->destroyed)
            send_notify(of, WM_KILLFOCUS, (WPARAM)to, 0);
    }
    if (to) {
        if (tt_window *nfw = tt_window_get(to); nfw && !nfw->destroyed) {
            client_event(EVENT_OBJECT_FOCUS_, nfw);
            send_notify(to, WM_SETFOCUS, (WPARAM)of, 0);
        }
    } else {
        client_event(EVENT_OBJECT_FOCUS_, nullptr);
    }
    tt_imm_focus_changed(of, to);
}
static inline bool fg_owned_by_me(HWND cur_act)
{
    if (cur_act) {
        tt_window *aw = tt_window_get(cur_act);
        if (aw && !aw->destroyed) return own_input_queue(aw);
    }
    HWND pfg = __atomic_load_n(&pending_fg_hwnd, __ATOMIC_ACQUIRE);
    if (pfg) {
        tt_window *pw = tt_window_get(pfg);
        if (pw && !pw->destroyed) return own_input_queue(pw);
    }
    return true;
}
static HWND set_focus_sysv(HWND h);
static WINAPI HWND tt_SetActiveWindow(HWND h)
{
    /* without a window nothing happens: the active window, the focus and the capture stay (Win11 26100: user32:msg 16913, own
     * tests wave_1364:373 to 388, wave_1352:891, test_wave_an_u32_win_msg_1439:502) */
    if (!h) return NULL;
    HWND o = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    bool owns_fg = fg_owned_by_me(o);
    bool fg_mine = owns_fg && fg_allowed();
    HWND prev = tt_GetActiveWindow();
    if (h == tt_GetDesktopWindow()) return NULL;
    tt_window *w = tt_window_get(h);
    if (!w) { if (!tt_xwin_owner(h, NULL)) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    if (tt_is_child(w)) return NULL;   /* Win11 26100 (S120-GSA-09): child windows are rejected, not walked to parent */
    if (!w->enabled || (w->style & WS_DISABLED) || w->message_only) return NULL;
    if (!own_input_queue(w)) return NULL;
    if (hooked(WH_CBT_) && h != prev && cbt_refuses_activation(h, false)) return NULL;
    if (!fg_mine) {
        /* DD3: SetActiveWindow from a background thread (!owns_fg) with no prior active window
         * (!prev) updates only the queue's active window without stealing global foreground or
         * pre-populating bg focus (unless activating another attached thread's window, msg.c:20225).
         * When switching from an existing active window (prev != NULL, msg.c:16941) or when no
         * other thread holds foreground (owns_fg && !fg_allowed()), deliver local activation. */
        set_thread_active(w, h);
        if (h != prev && w->thread && (owns_fg || prev || w->thread != tt_ensure_thread())) {
            if (prev) {
                if (tt_window *pw = tt_window_get(prev); pw && !pw->destroyed) {
                    send_notify(prev, WM_NCACTIVATE, FALSE, (LPARAM)h);
                    if (tt_window *pw2 = tt_window_get(prev); pw2 && !pw2->destroyed)
                        send_notify(prev, WM_ACTIVATE, pw2->minimized ? 0x10000 : 0, (LPARAM)h);
                }
            }
            if (tt_window *tw = tt_window_get(h); tw && !tw->destroyed) {
                send_notify(h, WM_NCACTIVATE, TRUE, (LPARAM)prev);
                if (tt_window *tw2 = tt_window_get(h); tw2 && !tw2->destroyed)
                    send_notify(h, WM_ACTIVATE, tw2->minimized ? 0x10001 : 1, (LPARAM)prev);
                if (tt_window *tw3 = tt_window_get(h); tw3 && !tw3->destroyed && !tw3->minimized && !tw3->message_only) {
                    HWND cf = bg_focus_get_queue((DWORD)tt_ensure_thread()->tid);
                    tt_window *cfw = cf ? tt_window_get(cf) : nullptr;
                    if (cf != h && (!cfw || !is_descendant(cfw, h))) set_focus_sysv(h);
                }
            }
        }
        return prev;
    }
    if (!w->minimized && !w->message_only && !tt_is_child(w)) set_zorder(w, (HWND)0 /* HWND_TOP */, false, nullptr);
    activate_change(w);
    return prev;
}
static WINAPI __attribute__((noinline, cold)) HWND get_focus_slow(HWND h, tt_window *w)
{
    if (w && own_input_queue(w)) return h;
    if (!w && h && tt_xembed_owns_child(h)) return h;
    if (!h) {
        HWND a = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
        if (tt_window *aw = a ? tt_window_get(a) : nullptr; aw && own_input_queue(aw)) return NULL;
    }
    return bg_focus_get_queue((DWORD)tt_ensure_thread()->tid);
}
static WINAPI TT_NOSP HWND tt_GetFocus(void)
{
    HWND h = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
    tt_thread *me = tt_current();
    if (h) {
        tt_window *w = tt_window_get(h);
        if (__builtin_expect(w != NULL && me != NULL && w->thread == me, 1)) return h;
        return get_focus_slow(h, w);
    }
    if (__builtin_expect(__atomic_load_n(&bg_focus_nonempty, __ATOMIC_ACQUIRE) != 0, 0))
        return get_focus_slow(NULL, NULL);
    return NULL;
}
HWND tt_xembed_host_focus(HWND e);   /* xembed.cpp */
/* hbroker.cpp, for the process of a child embedded under h (a native thread): the focus of h's input queue */
uint32_t tt_user_queue_focus(uint32_t h)
{
    HWND fh = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
    tt_window *w = tt_window_get((HWND)(uintptr_t)h), *f = tt_window_get(fh);
    if (!w || !w->thread || (f && (!f->thread || !same_input_queue((DWORD)w->thread->tid, (DWORD)f->thread->tid)))) return 0;
    return (uint32_t)(uintptr_t)fh;
}
/* the focus leaves this thread's queue: SetFocus(NULL), or (to) a window of the process that shows ours in its window takes it */
HWND tt_user32::drop_focus(HWND to)
{
    DWORD my_tid = (DWORD)tt_ensure_thread()->tid;
    HWND cur_act = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    bool fg_mine = fg_owned_by_me(cur_act) && fg_allowed();
    if (!fg_mine) {
        HWND o = bg_focus_get_queue(my_tid);
        if (!o) return NULL;
        if (hooked(WH_CBT_) && call_hooks(WH_CBT_, HCBT_SETFOCUS_, (WPARAM)to, (LPARAM)o)) return NULL;
        HWND prev = bg_focus_swap_queue(my_tid, NULL);
        client_event(EVENT_OBJECT_FOCUS_, nullptr);
        if (tt_window *ow = prev ? tt_window_get(prev) : nullptr; ow && !ow->destroyed)
            send_notify(prev, WM_KILLFOCUS, (WPARAM)to, 0);
        return prev;
    }
    for (;;) {
        HWND o = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
        if (!o) return NULL;
        tt_window *ow = tt_window_get(o);
        bool mine = ow ? own_input_queue(ow) : tt_xembed_owns_child(o);
        if (!mine) return NULL;
        if (hooked(WH_CBT_) && call_hooks(WH_CBT_, HCBT_SETFOCUS_, (WPARAM)to, (LPARAM)o)) return NULL;
        if (__atomic_compare_exchange_n(&focus_hwnd, &o, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            bg_focus_swap_queue(my_tid, NULL);
            if (!ow) tt_xembed_take_focus(to);
            if (HWND oe = embed_root(ow)) tt_xembed_focus(oe, NULL, false);
            client_event(EVENT_OBJECT_FOCUS_, nullptr);
            if (ow) send_notify(o, WM_KILLFOCUS, (WPARAM)to, 0);
            tt_imm_focus_changed(ow ? o : NULL, NULL);
            return o;
        }
    }
}
static HWND set_focus_sysv(HWND h)
{
    if (!h) return drop_focus(NULL);
    DWORD my_tid = (DWORD)tt_ensure_thread()->tid;
    if (h == tt_GetDesktopWindow()) { tt_set_last_error(ERROR_ACCESS_DENIED); return NULL; }
    tt_window *nw = tt_window_get(h);
    if (nw) { if (!own_input_queue(nw)) { tt_set_last_error(ERROR_ACCESS_DENIED); return NULL; } }
    else if (!tt_xembed_owns_child(h)) { tt_set_last_error(tt_xwin_owner(h, NULL) ? ERROR_ACCESS_DENIED : ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    HWND cur_act0 = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    bool fg_mine0 = fg_owned_by_me(cur_act0) && fg_allowed();
    HWND cur = fg_mine0 ? __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE) : bg_focus_get_queue(my_tid);
    if (cur == h) return h;
    bool bg_mode = false;
    if (nw) {
        /* Walk child ancestors: reject disabled or message-only chains BEFORE HCBT_SETFOCUS;
         * parentless WS_CHILD (SetParent(child, Desktop)) fires HCBT_SETFOCUS first, then fails with ERROR_INVALID_PARAMETER (msg.c:20260). */
        tt_window *top = nw;
        bool foreign_parent = false;
        bool parentless_child = false;
        for (int d = 0; d < 64; d++) {
            if (!top->enabled || (top->style & WS_DISABLED)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
            if (top->message_only) return NULL;
            if (!tt_is_child(top)) break;
            if (!top->parent) { parentless_child = true; break; }
            tt_window *p = tt_window_get(top->parent);
            if (!p) {
                if (tt_xwin_owner(top->parent, NULL)) { foreign_parent = true; break; }
                return NULL;
            }
            if (p->destroyed) return NULL;
            top = p;
        }
        if (!parentless_child) {
            if (!top->enabled || (top->style & WS_DISABLED)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
            if ((!foreign_parent && tt_is_child(top)) || top->message_only) return NULL;
        }
        if (hooked(WH_CBT_) && call_hooks(WH_CBT_, HCBT_SETFOCUS_, (WPARAM)h, (LPARAM)cur)) return NULL;
        if (parentless_child) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        nw = tt_window_get(h);
        if (!nw || nw->destroyed) return NULL;
        top = nw;
        for (int d = 0; d < 64 && tt_is_child(top) && top->parent; d++) {
            tt_window *p = tt_window_get(top->parent);
            if (!p || p->destroyed) break;
            top = p;
        }
        HWND cur_act = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
        bool fg_mine = fg_owned_by_me(cur_act) && fg_allowed();
        bg_mode = !fg_mine;
        bool can_fg = fg_mine;
        HWND prev_act = can_fg ? cur_act : tt_GetActiveWindow();
        if (top && top->hwnd != prev_act && !tt_is_child(top) && !top->message_only && !top->minimized && own_input_queue(top)) {
            HWND orig_cur = cur;
            HWND top_h = top->hwnd;
            bool refused = hooked(WH_CBT_) && cbt_refuses_activation(top_h, false);
            top = tt_window_get(top_h);
            if (!refused && top && !top->destroyed) {
                bool steal_local_fg = !can_fg && !prev_act && fg_allowed() && !xproc_other_fg_active() && cur_act &&
                    top->thread == tt_ensure_thread() && tt_window_get(cur_act) != nullptr;
                if (steal_local_fg) {
                    can_fg = true;
                    bg_mode = false;
                }
                if (prev_act && prev_act != top_h) {
                    if (tt_window *pw = tt_window_get(prev_act); pw && !pw->destroyed) {
                        set_thread_active(pw, NULL);
                        send_notify(prev_act, WM_NCACTIVATE, FALSE, (LPARAM)top_h);
                        if (tt_window *pw2 = tt_window_get(prev_act); pw2 && !pw2->destroyed)
                            send_notify(prev_act, WM_ACTIVATE, pw2->minimized ? 0x10000 : 0, (LPARAM)top_h);
                    }
                }
                top = tt_window_get(top_h);
                if (!top || top->destroyed) return NULL;
                if (steal_local_fg) {
                    if (tt_window *caw = tt_window_get(cur_act); caw && !caw->destroyed && caw->thread) {
                        HWND fh = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
                        if (fh && focus_within(cur_act) &&
                            __atomic_compare_exchange_n(&focus_hwnd, &fh, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                            bg_focus_swap_queue((DWORD)caw->thread->tid, fh);
                    }
                }
                if (can_fg) { set_active(top); tt_wnf_foreground_update(top_h); }
                set_thread_active(top, top_h);
                if (steal_local_fg) {
                    if (tt_window *caw = tt_window_get(cur_act); caw && !caw->destroyed && caw->thread)
                        queue_async_fg(caw, false, true, my_tid, true);
                }
                if (can_fg && !top->parent && !tt_is_child(top) && !top->message_only && !top->minimized) {
                    WINDOWPOS twp = { top_h, NULL, top->rect.left, top->rect.top,
                                      top->rect.right - top->rect.left, top->rect.bottom - top->rect.top,
                                      SWP_NOMOVE | SWP_NOSIZE };
                    send_wp_changing(top, top_h, &twp);
                    top = tt_window_get(top_h);
                    if (!top || top->destroyed) return NULL;
                }
                if (can_fg && !prev_act) {
                    activate_app(top->thread, true, 0);
                    top = tt_window_get(top_h);
                    if (!top || top->destroyed) return NULL;
                }
                bool xthread_act = top->thread && top->thread != tt_ensure_thread();
                if (xthread_act) send_message(top_h, WM_NCACTIVATE, TRUE, 0);
                else send_notify(top_h, WM_NCACTIVATE, TRUE, 0);
                if (tt_window *tw = tt_window_get(top_h); tw && !tw->destroyed) {
                    if (xthread_act) send_message(top_h, WM_ACTIVATE, tw->minimized ? 0x10001 : 1, (LPARAM)prev_act);
                    else send_notify(top_h, WM_ACTIVATE, tw->minimized ? 0x10001 : 1, (LPARAM)prev_act);
                }
                nw = tt_window_get(h);
                if (!nw || nw->destroyed) return NULL;
                HWND now_f = bg_mode ? bg_focus_get_queue(my_tid) : __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
                if (now_f == h) {
                    (void)orig_cur;
                    return h;
                }
            }
        }
        nw = tt_window_get(h);
        if (!nw || nw->destroyed) return NULL;
        if (bg_mode) {
            HWND o = bg_focus_swap_queue(my_tid, h);
            if (o == h) return o;
            if (tt_window *ow = o ? tt_window_get(o) : nullptr; ow && !ow->destroyed)
                send_notify(o, WM_KILLFOCUS, (WPARAM)h, 0);
            client_event(EVENT_OBJECT_FOCUS_, nw);
            send_notify(h, WM_SETFOCUS, (WPARAM)o, 0);
            return o;
        }
    }
    /* a window of another process embedded in ours: its process gives it the focus (the input of parent and
     * child threads is shared, as Windows attaches their queues); GetFocus here then returns it */
    if (!nw) {
        if (!xcall(h, XC_SETFOCUS, 0, 0, 0, 0, NULL, true)) return NULL;
        HWND o = __atomic_exchange_n(&focus_hwnd, h, __ATOMIC_ACQ_REL);
        bg_focus_swap_queue(my_tid, NULL);
        HWND prev_f = (o == h) ? cur : o;
        tt_window *pw = tt_window_get(prev_f);
        HWND ret = pw ? (own_input_queue(pw) ? prev_f : NULL) : (prev_f && tt_xembed_owns_child(prev_f) ? prev_f : NULL);
        if (o != h && tt_window_get(o)) send_notify(o, WM_KILLFOCUS, (WPARAM)h, 0);
        return ret;
    }
    HWND o = __atomic_exchange_n(&focus_hwnd, h, __ATOMIC_ACQ_REL);
    bg_focus_swap_queue(my_tid, NULL);
    tt_window *ow = tt_window_get(o);
    HWND ret = ow ? (own_input_queue(ow) ? o : NULL) : (o && tt_xembed_owns_child(o) ? o : NULL);
    if (o == h) return ret;
    if (o && !ow) tt_xembed_take_focus(h);   /* a child of another process embedded here had it: it is told */
    {   /* a window under a child embedded in another process's window: that process routes the keys here */
        HWND oe = embed_root(ow), ne = embed_root(nw);
        if (oe && oe != ne) tt_xembed_focus(oe, NULL, false);
        if (ne && !o) ret = o = tt_xembed_host_focus(ne);   /* its window that has the focus until then (recorded, run 18, sweep255: E:focus(T)) */
        if (ne) tt_xembed_focus(ne, h, true);
    }
    if (ow) send_notify(o, WM_KILLFOCUS, (WPARAM)h, 0);
    tt_imm_focus_changed(ow ? o : NULL, h);   /* WM_IME_SETCONTEXT, text input follows the focus */
    client_event(EVENT_OBJECT_FOCUS_, nw);   /* (Windows: before WM_SETFOCUS) */
    send_notify(h, WM_SETFOCUS, (WPARAM)o, 0);
    return ret;
}
WINAPI HWND tt_user32::tt_SetFocus(HWND h) { return set_focus_sysv(h); }
/* the window losing the capture gets WM_CAPTURECHANGED (lParam: the new holder) */
static void embed_capture_note_sysv(HWND o)
{
    HWND oe = embed_root(tt_window_get(o)), ne = embed_root(tt_window_get(__atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE)));
    if (oe && oe != ne) tt_xembed_capture(oe, false);
    if (ne && ne != oe) tt_xembed_capture(ne, true);
}
static WINAPI __attribute__((noinline)) void embed_capture_note(HWND o)
{
    embed_capture_note_sysv(o);
}
static HWND release_own_capture_sysv(void)
{
    for (;;) {
        HWND o = __atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE);
        if (!o || !own_input_queue(tt_window_get(o))) return NULL;
        if (__atomic_compare_exchange_n(&capture_hwnd, &o, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            if (tt_window *ow = tt_window_get(o)) {
                if (!ow->destroying && !ow->ncdestroying)
                    window_event(0x0009 /* EVENT_SYSTEM_CAPTUREEND */, ow);
                send_notify(o, 0x0215 /* WM_CAPTURECHANGED */, 0, 0);
            }
            embed_capture_note_sysv(o);
            return o;
        }
    }
}
static WINAPI __attribute__((noinline)) HWND release_own_capture(void)
{
    return release_own_capture_sysv();
}
static WINAPI __attribute__((noinline, cold)) pid_t xwin_owner_cold_ms(HWND h)
{
    return tt_xwin_owner(h, NULL);
}
static WINAPI TT_NOSP __attribute__((noinline)) HWND set_capture_impl(HWND h)
{
    extern WINAPI bool tt_menu_in_mode(void);
    if (tt_menu_in_mode()) return NULL;
    if (!h) return release_own_capture();
    tt_window *w = tt_window_get(h);
    if (!w && !xwin_owner_cold_ms(h)) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    if (!w || !own_input_queue(w)) return NULL;
    HWND r = set_capture(h);
    embed_capture_note(r);
    return own_input_queue(tt_window_get(r)) ? r : NULL;
}
static WINAPI TT_NOSP HWND tt_SetCapture(HWND h)
{
    return set_capture_impl(h);
}
static WINAPI __attribute__((noinline)) BOOL release_capture_impl(void)
{
    extern WINAPI bool tt_menu_in_mode(void);
    if (tt_menu_in_mode()) return FALSE;
    HWND prev = release_own_capture_sysv();
    if (prev) {
        POINT pt = cursor_pos_get();
        if (HWND target = window_from_point_geom(pt)) {
            if (tt_window *tw = tt_window_get(target); tw && !tw->destroyed && tw->thread) {
                LONG cx, cy; client_origin(tw, &cx, &cy);
                LPARAM lp = (LPARAM)((((pt.y - cy) & 0xFFFF) << 16) | ((pt.x - cx) & 0xFFFF));
                queue_input(tw->thread, target, WM_MOUSEMOVE, mouse_keys(), lp, true);
            }
        }
    }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_ReleaseCapture(void)
{
    return release_capture_impl();
}
static WINAPI __attribute__((noinline, cold)) HWND get_capture_slow(HWND h, tt_window *w)
{
    return own_input_queue(w) ? h : NULL;
}
static WINAPI TT_NOSP HWND tt_GetCapture(void)
{
    HWND h = __atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE);
    if (!h) return NULL;
    tt_window *w = tt_window_get(h);
    tt_thread *me = tt_current();
    if (__builtin_expect(w != NULL && me != NULL && w->thread == me, 1)) return h;
    return get_capture_slow(h, w);
}
/* FlashWindow(Ex): the window asks for the user's attention. On Wayland that is an activation request
 * without an input serial (xdg_activation_v1): the compositor flashes the task bar entry until the
 * user goes to the window; it cannot be stopped from here (FLASHW_STOP does nothing) and the count and
 * rate are the compositor's. Nothing is asked for the active window.
 * Returns 0x8000 when the caption was "on" before the call, else 0 (Windows 11, never 1). flash_state: 0 no flashing,
 * FLASH_OFF or FLASH_ON, with FLASH_HALF after an odd number of calls and FLASH_OVER when the count is used up (the next call
 * only ends it and returns 0). FLASHW_CAPTION starts as if the caption was on. WM_NCACTIVATE (recorded, run 3, flash.*): the new
 * state with FLASHW_CAPTION, the real one when the flashing ends. FlashWindowEx with a count or FLASHW_TIMER goes on by a
 * timer of the window's thread, each time as one more call (recorded, run 19, sweep304: 2n + 1 messages for a count n, no
 * end for 0); a call meanwhile gives the rest its flags and count. FlashWindow starts no timer. */
enum : uint8_t { FLASH_OFF = 1, FLASH_ON = 2, FLASH_OVER = 4, FLASH_HALF = 8 };
struct FLASHWINFO_ { UINT cbSize; HWND hwnd; DWORD dwFlags; UINT uCount; DWORD dwTimeout; };
enum { IDSYS_FLASHWND = 0xFFF8 };
struct flashing { HWND h; DWORD flags; UINT count; };   /* a window whose timer runs, and what its next flash does */
static pthread_mutex_t flash_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<flashing> flashings;
extern WINAPI UINT_PTR tt_set_timer_ex(HWND h, UINT_PTR id, UINT ms, void *proc, ULONG tol, bool sys);
extern WINAPI BOOL tt_kill_timer_ex(HWND h, UINT_PTR id, bool sys);
static bool flash_end(HWND h)   /* false: its timer did not run */
{
    {
        tt::SysvScopedLock l(flash_lock);
        if (!std::erase_if(flashings, [h](const flashing &f) { return f.h == h; })) return false;
    }
    tt_kill_timer_ex(h, IDSYS_FLASHWND, true);
    return true;
}
/* ms: the timer's interval; 0: none is started, one that runs goes on with these flags and this count */
static WINAPI __attribute__((noinline)) BOOL flash(HWND h, DWORD flags, UINT count, DWORD ms, bool tick = false)
{
    tt_window *w = tt_window_get(h);
    if (!w || (flags & ~0xFu)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_window *top = tt_window_get(tt_GetAncestor(h, 2 /* GA_ROOT */));
    bool active = top && active_hwnd == top->hwnd;
    if (flags && !tick && top && !active && top->visible && top->wl) tt_wl_request_attention(top->wl);
    uint8_t st = w->flash_state;
    bool prev = st ? st & FLASH_ON : active || (flags & 1 /* FLASHW_CAPTION */);
    auto over = [&] { flash_end(h); w->flash_state = 0; send_notify(h, WM_NCACTIVATE, active, 0); };
    if (!flags && (!count || (ms && flash_end(h)))) { over(); return prev ? 0x8000 : 0; }   /* FLASHW_STOP */
    if (st & FLASH_OVER) { over(); return 0; }
    uint8_t next = prev ? FLASH_OFF : FLASH_ON;
    if (!(st & FLASH_HALF)) next |= FLASH_HALF;
    else if (flags & 8 /* FLASHW_TIMERNOFG's own bit */) { over(); return prev ? 0x8000 : 0; }
    else if (count == 1) next |= FLASH_OVER;
    else if (count) count--;
    bool start = ms && flags && (count || (flags & 4 /* FLASHW_TIMER */));
    {
        tt::SysvScopedLock l(flash_lock);
        auto f = std::find_if(flashings.begin(), flashings.end(), [h](const flashing &e) { return e.h == h; });
        if (f != flashings.end()) *f = { h, flags, count };
        else if (tick) return 0;   /* another thread stopped it meanwhile */
        else if (start) {
            std::erase_if(flashings, [](const flashing &e) { return !tt_window_get(e.h); });   /* destroyed while they flashed */
            if (tt::try_vec_grow(flashings, flashings.size() + 1))
                flashings.push_back({ h, flags, count });
            else
                start = false;
        }
        w->flash_state = next;
    }
    if (ms && !start) flash_end(h);
    if (start) tt_set_timer_ex(h, IDSYS_FLASHWND, ms, (void *)flash_timer_proc, 0, true);
    if (flags & 1) send_notify(h, WM_NCACTIVATE, !prev, 0);
    return prev ? 0x8000 : 0;
}
void tt_test_focus_hold(int at);   /* xwindow.cpp */
void WINAPI tt_user32::flash_timer_proc(HWND h, UINT, UINT_PTR, DWORD)
{
    flashing f = {};
    {
        tt::SysvScopedLock l(flash_lock);
        for (const flashing &e : flashings) if (e.h == h) f = e;
    }
    tt_test_focus_hold(4);
    if (f.h) flash(h, f.flags, f.count, 0, true);
}
static WINAPI TT_NOSP BOOL tt_FlashWindow(HWND h, BOOL invert) { return flash(h, invert ? 3 /* FLASHW_ALL */ : 0, 1, 0); }
static WINAPI TT_NOSP BOOL tt_FlashWindowEx(const FLASHWINFO_ *f)
{
    FLASHWINFO_ fi;
    if (!f || !tt_peek_copy(&fi, f, sizeof fi)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (fi.cbSize != sizeof fi) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return flash(fi.hwnd, fi.dwFlags, fi.uCount, fi.dwTimeout ? fi.dwTimeout : 530 /* the caret's blink time */);
}
/* RDW_UPDATENOW / RDW_ERASENOW, UpdateWindow: the window (and, as the flags say, its children) gets
 * WM_NCPAINT, WM_ERASEBKGND and WM_PAINT now, the parent before its children. Window DCs released
 * meanwhile present once at the end: the screen never shows the parent drawn over its children
 * before they paint again. */
__thread uint32_t tt_user32::paint_seq;   /* BeginPaint calls of this thread (DispatchMessage's WM_PAINT check) */
void tt_window_painted(void) { paint_seq++; }
static void update_now(tt_window *root, UINT f)
{
    if (!root || root->destroyed || !tt_window_get(root->hwnd) || !paintable_on_screen(root)) return;
    struct Frame { HWND hwnd; bool is_root; };
    struct UpdateState {
        std::vector<Frame> stack;
        std::unordered_set<HWND> visited;
    };
    tt::Box<UpdateState> st;
    if (!st || !tt::try_vec_grow(st->stack, st->stack.size() + 1)) return;
    st->stack.push_back({ root->hwnd, true });
    while (!st->stack.empty()) {
        Frame cur = st->stack.back();
        st->stack.pop_back();
        HWND hwnd = cur.hwnd;
        if (st->visited.count(hwnd) || !tt::try_hash_insert_probe(st->visited)) continue;
        st->visited.insert(hwnd);
        tt_window *w = tt_window_get(hwnd);
        if (!w || w->destroyed || !paintable_on_screen(w)) continue;
        if (f & RDW_UPDATENOW_) {
            bool nc_only = false;
            bool need_paint = false;
            pthread_mutex_lock(&upd_lock);
            if (w->ncpaint_dirty && !w->internal_paint && !upd_has_client_dirty(w)) {
                nc_only = true;
                __atomic_store_n(&w->needs_ncpaint, false, __ATOMIC_RELEASE);
                __atomic_store_n(&w->ncpaint_dirty, false, __ATOMIC_RELEASE);
                upd_changed(w);
            } else {
                need_paint = w->needs_paint;
            }
            pthread_mutex_unlock(&upd_lock);
            if (nc_only) {
                send_notify(hwnd, 0x0085 /* WM_NCPAINT */, 1, 0);
                w = tt_window_get(hwnd);
                if (!w) continue;
            } else if (need_paint) {
                /* RDW_UPDATENOW on a child whose parent lacks WS_CLIPCHILDREN validates the child's rect in parent. */
                if (cur.is_root && tt_is_child(w) && w->parent) {
                    if (tt_window *pw = tt_window_get(w->parent); pw && !pw->destroyed && !(pw->style & 0x02000000u /* WS_CLIPCHILDREN */)) {
                        RECT cr = tt_rect_load(&w->rect);
                        if (cr.right > cr.left && cr.bottom > cr.top) {
                            pixman_region32_t g;
                            pixman_region32_init_rect(&g, cr.left, cr.top, (unsigned)(cr.right - cr.left), (unsigned)(cr.bottom - cr.top));
                            redraw_locked(pw, &g, RDW_VALIDATE_ | RDW_NOCHILDREN_);
                            pixman_region32_fini(&g);
                        }
                    }
                }
                uint32_t seq = paint_seq;
                { tt::KernelCallback kernel; send_notify(hwnd, WM_PAINT, 0, 0); }
                w = tt_window_get(hwnd);
                if (!w || w->destroyed) continue;
                if (paint_seq == seq && (__atomic_load_n(&w->needs_ncpaint, __ATOMIC_ACQUIRE) || __atomic_load_n(&w->erase_pending, __ATOMIC_ACQUIRE))) {
                    erase_now(hwnd);
                    w = tt_window_get(hwnd);
                    if (!w || w->destroyed) continue;
                }
            }
        } else if (f & RDW_ERASENOW_) {
            if (cur.is_root && !(f & RDW_NOCHILDREN_) && ancestor_needs_paint(w)) continue;
            bool do_nc = false;
            pthread_mutex_lock(&upd_lock);
            if (w->needs_ncpaint && (w->ncpaint_dirty || w->needs_paint)) {
                bool was_ncd = w->ncpaint_dirty;
                bool was_erase = w->erase_pending;
                __atomic_store_n(&w->needs_ncpaint, false, __ATOMIC_RELEASE);
                __atomic_store_n(&w->ncpaint_dirty, false, __ATOMIC_RELEASE);
                if (was_ncd) {
                    upd_changed(w);
                    if (was_erase) __atomic_store_n(&w->erase_pending, true, __ATOMIC_RELEASE);
                }
                do_nc = true;
            }
            pthread_mutex_unlock(&upd_lock);
            if (do_nc) {
                send_notify(hwnd, 0x0085 /* WM_NCPAINT */, 1, 0);
                w = tt_window_get(hwnd);
                if (!w) continue;
            }
            bool do_erase = false;
            if (w->thread == tt_ensure_thread()) {
                pthread_mutex_lock(&upd_lock);
                if (w->erase_pending) {
                    __atomic_store_n(&w->erase_pending, false, __ATOMIC_RELEASE);
                    do_erase = true;
                }
                pthread_mutex_unlock(&upd_lock);
            }
            if (do_erase) {
                typedef HDC (WINAPI *gdcex_t)(HWND, HANDLE, DWORD); typedef int (WINAPI *rdc_t)(HWND, HDC);
                auto gdcex = (gdcex_t)TT_CACHED_FN("user32", "GetDCEx"); auto rdc = (rdc_t)TT_CACHED_FN("user32", "ReleaseDC");
                if (HDC dc = gdcex(hwnd, nullptr, 0x10000 /* DCX_USESTYLE */ | 0x200 /* DCX_INTERSECTUPDATE */)) {
                    if (send_message(hwnd, WM_ERASEBKGND, (WPARAM)dc, 0) == 0) {
                        if (tt_window *w2 = tt_window_get(hwnd)) set_paint_flags(w2, false, false, true);
                    }
                    rdc(hwnd, dc);
                }
                w = tt_window_get(hwnd);
                if (!w) continue;
            }
        }
        if (f & RDW_NOCHILDREN_) continue;
        if (!(f & RDW_ALLCHILDREN_) && !(w->style & 0x02000000 /* WS_CLIPCHILDREN */)) continue;
        auto kids = visible_children(w);
        if (!kids.empty()) {
            size_t need = 0;
            if (!tt::checked_add(st->stack.size(), kids.size(), &need) || !tt::try_vec_grow(st->stack, need))
                continue;
            for (size_t i = kids.size(); i-- > 0;)
                if (kids[i] && !tt_window_is_unredirected_layered(kids[i]))
                    st->stack.push_back({ kids[i]->hwnd, false });
        }
    }
}
/* GetUpdateRect/GetUpdateRgn (controls.cpp): a copy of the update region; erase: WM_ERASEBKGND now */
bool tt_window_update_region(HWND h, pixman_region32_t *out, bool erase)
{
    tt_window *w = tt_window_get(h);
    if (!w) return false;
    if (erase && (__atomic_load_n(&w->erase_pending, __ATOMIC_ACQUIRE) || __atomic_load_n(&w->needs_ncpaint, __ATOMIC_ACQUIRE))) {
        /* a frame that is still to be drawn is drawn here, also when the client area is valid (Win11 26100: own test wave_1416:531) */
        if (__atomic_load_n(&w->needs_ncpaint, __ATOMIC_ACQUIRE) && !__atomic_load_n(&w->needs_paint, __ATOMIC_ACQUIRE) && shown_on_screen(w)) set_paint_flags(w, false, true, false);
        update_now(w, RDW_ERASENOW_ | RDW_NOCHILDREN_);
    }
    pthread_mutex_lock(&upd_lock);
    if (w->update) {
        pixman_region32_t cl;
        pixman_region32_init_rect(&cl, 0, 0, (unsigned)std::max(0, client_w(w)), (unsigned)std::max(0, client_h(w)));
        pixman_region32_intersect(out, w->update, &cl);
        pixman_region32_fini(&cl);
    } else pixman_region32_clear(out);
    pthread_mutex_unlock(&upd_lock);
    return true;
}
/* SetWindowPos/ShowWindow showing a window: WM_NCPAINT and WM_ERASEBKGND now (the window itself; children paint via WM_PAINT) */
void tt_user32::erase_now(HWND h) { update_now(tt_window_get(h), RDW_ERASENOW_ | RDW_NOCHILDREN_); }
static void defer_end_and_flush(void *)
{
    tt_gdi_defer(false);
    if (__builtin_expect(__atomic_load_n(&tt_gdi_held_dirty, __ATOMIC_RELAXED) != 0, 0))
        tt_gdi_flush_held_ms();
}
static void update_now_batched(tt_window *w, UINT f)
{
    tt::UnwindUndo on_unwind(nullptr, defer_end_and_flush);   /* a jump out of WM_PAINT: nothing the thread drew later appeared */
    tt_gdi_defer(true);
    update_now(w, f);
    defer_end_and_flush(nullptr);
}
static WINAPI __attribute__((noinline)) void update_now_batched_ms(tt_window *w, UINT f)
{
    update_now_batched(w, f);
}
static WINAPI TT_NOSP BOOL tt_UpdateWindow(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (__builtin_expect(!__atomic_load_n(&w->needs_paint, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&w->ncpaint_dirty, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&w->needs_ncpaint, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&w->first_child, __ATOMIC_ACQUIRE), 1))
        return TRUE;
    update_now_batched_ms(w, RDW_UPDATENOW_ | RDW_ALLCHILDREN_);
    return TRUE;
}
/* RedrawWindow: rect (client coordinates) or rgn (an HRGN, client coordinates) or the whole window */
WINAPI __attribute__((noinline)) BOOL tt_user32::tt_RedrawWindow(HWND h, const RECT *r, void *rgn, UINT f)
{
    if (h == tt_GetDesktopWindow()) return TRUE;   /* Win11: explicit desktop handle succeeds without invalidating top-levels */
    tt_window *w = h ? tt_window_get(h) : nullptr;
    if (h && !w) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    pixman_region32_t g; bool have = false;
    if (rgn) {
        pixman_region32_init(&g);
        /* a handle that is no region fails; it does not mean the whole window as NULL does */
        if (!tt_gdi_region_get((HANDLE)rgn, &g)) { pixman_region32_fini(&g); tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        have = true;
    } else if (r) {
        if (!tt_mem_readable(r, sizeof *r)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        RECT rc = *r;
        if (rc.left > rc.right) std::swap(rc.left, rc.right);
        if (rc.top > rc.bottom) std::swap(rc.top, rc.bottom);
        if (rc.right > rc.left && rc.bottom > rc.top) pixman_region32_init_rect(&g, rc.left, rc.top, (unsigned)(rc.right - rc.left), (unsigned)(rc.bottom - rc.top));
        else pixman_region32_init(&g);
        have = true;
    }
    if (!h) {
        if ((f & RDW_ALLCHILDREN_) && (!have || pixman_region32_not_empty(&g))) {
            pixman_region32_t *gp = nullptr;
            if (have) {
                gp = new (std::nothrow) pixman_region32_t(g);
                if (!gp) { pixman_region32_fini(&g); return FALSE; }
                pixman_region32_init(&g);
            }
            tt::UnwindUndo g_undo(gp, [](void *p) {
                if (!p) return;
                auto *reg = static_cast<pixman_region32_t *>(p);
                pixman_region32_fini(reg);
                delete reg;
            });
            tt::BoxVec<HWND> tops;
            if (tops.v) {
                pthread_mutex_lock(&win_lock);
                sorted_children(NULL, *tops.v);
                pthread_mutex_unlock(&win_lock);
                for (HWND th : *tops.v) {
                    tt_window *tw = tt_window_get(th);
                    if (!tw || tw->destroyed || !tw->visible || tt_window_is_unredirected_layered(tw)) continue;
                    pixman_region32_t sub;
                    pixman_region32_init(&sub);
                    bool apply = !have;
                    if (have) {
                        RECT twr = tt_rect_load(&tw->rect);
                        pixman_region32_t wr;
                        pixman_region32_init_rect(&wr, twr.left, twr.top,
                                                  (unsigned)std::max(0L, (long)(twr.right - twr.left)),
                                                  (unsigned)std::max(0L, (long)(twr.bottom - twr.top)));
                        pixman_region32_intersect(&sub, gp, &wr);
                        pixman_region32_fini(&wr);
                        if (pixman_region32_not_empty(&sub)) {
                            LONG ox, oy; client_origin(tw, &ox, &oy);
                            pixman_region32_translate(&sub, -ox, -oy);
                            apply = true;
                        }
                    }
                    if (apply && (f & (RDW_INVALIDATE_ | RDW_VALIDATE_ | RDW_INTERNALPAINT_ | RDW_NOINTERNALPAINT_)))
                        redraw_locked(tw, have ? &sub : nullptr, f | ((f & RDW_INVALIDATE_) ? (UINT)RDW_FRAME_ : 0u));
                    pixman_region32_fini(&sub);
                    if (apply && (f & (RDW_UPDATENOW_ | RDW_ERASENOW_))) update_now_batched(tw, f);
                }
            }
            g_undo.end();
            if (gp) { pixman_region32_fini(gp); delete gp; }
        }
        if (have) pixman_region32_fini(&g);
        return TRUE;
    }
    if (f & (RDW_INVALIDATE_ | RDW_VALIDATE_ | RDW_INTERNALPAINT_ | RDW_NOINTERNALPAINT_)) {
        if (!have || pixman_region32_not_empty(&g)) redraw_locked(w, have ? &g : nullptr, f);
    }
    if (have) pixman_region32_fini(&g);
    if (f & (RDW_UPDATENOW_ | RDW_ERASENOW_)) update_now_batched(w, f);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_InvalidateRect(HWND h, const RECT *r, BOOL e)
{
    if (!h) return tt_RedrawWindow(NULL, NULL, NULL, RDW_INVALIDATE_ | RDW_ERASE_ | RDW_ALLCHILDREN_ | RDW_ERASENOW_ | RDW_FRAME_);
    if (h != tt_GetDesktopWindow() && !tt_window_get(h)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return TRUE;   /* Win11 26100 (S128-WO-30): invalid HWND sets GLE=1400 and returns TRUE */
    }
    return tt_RedrawWindow(h, r, NULL, RDW_INVALIDATE_ | (e ? RDW_ERASE_ : 0));
}
static WINAPI TT_NOSP BOOL tt_ValidateRect(HWND h, const RECT *r)
{
    if (!h) return TRUE;
    return tt_RedrawWindow(h, r, NULL, RDW_VALIDATE_);
}
struct WINDOWPLACEMENT_ { UINT length, flags, showCmd; POINT ptMinPosition, ptMaxPosition; RECT rcNormalPosition; };
static_assert(sizeof(WINDOWPLACEMENT_) == 44);
struct placement_extra {
    POINT min_pos = { -1, -1 };
    POINT max_pos = { -1, -1 };
    bool has_min_pos = false;
    bool has_max_pos = false;
    UINT flags = 0;   /* WPF_SETMINPOSITION (1), WPF_RESTORETOMAXIMIZED (2) */
};
static pthread_mutex_t placement_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, placement_extra> placement_map;
static uint64_t placement_present[MAX_WINDOWS / 64];   /* demand-paged 8 KiB BSS: bit set iff HWND slot has a placement_map entry */
static inline __attribute__((always_inline)) bool placement_bit_get(HWND h)
{
    uint32_t idx = (uint32_t)(uintptr_t)h & 0xFFFFu;
    return (__atomic_load_n(&placement_present[idx >> 6], __ATOMIC_ACQUIRE) & (1ULL << (idx & 63u))) != 0;
}
static inline void placement_bit_set(HWND h)
{
    uint32_t idx = (uint32_t)(uintptr_t)h & 0xFFFFu;
    __atomic_fetch_or(&placement_present[idx >> 6], 1ULL << (idx & 63u), __ATOMIC_RELEASE);
}
static inline void placement_bit_clear(HWND h)
{
    uint32_t idx = (uint32_t)(uintptr_t)h & 0xFFFFu;
    __atomic_fetch_and(&placement_present[idx >> 6], ~(1ULL << (idx & 63u)), __ATOMIC_RELEASE);
}
void tt_user32::placement_forget(HWND h)
{
    pthread_mutex_lock(&placement_lock);
    placement_map.erase(h);
    placement_bit_clear(h);
    pthread_mutex_unlock(&placement_lock);
}
bool tt_user32::placement_get_min_pos(HWND h, POINT *pt)
{
    if (!placement_bit_get(h)) return false;
    pthread_mutex_lock(&placement_lock);
    auto it = placement_map.find(h);
    bool ok = it != placement_map.end() && it->second.has_min_pos;
    if (ok && pt) *pt = it->second.min_pos;
    pthread_mutex_unlock(&placement_lock);
    return ok;
}
static void placement_note_max_pos(tt_window *w, const RECT &wr, const RECT &mr)
{
    if (!w) return;
    pthread_mutex_lock(&placement_lock);
    if (__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE)) { pthread_mutex_unlock(&placement_lock); return; }
    auto it = placement_map.find(w->hwnd);
    if (it == placement_map.end()) {
        if (!tt::try_hash_insert_probe(placement_map)) { pthread_mutex_unlock(&placement_lock); return; }
        it = placement_map.emplace(w->hwnd, placement_extra{}).first;
    }
    placement_extra &st = it->second;
    if (wr.left == mr.left && wr.top == mr.top && wr.right == mr.right && wr.bottom == mr.bottom) {
        st.has_max_pos = false;
    } else {
        st.max_pos = (POINT){ wr.left, wr.top };
        st.has_max_pos = true;
    }
    placement_bit_set(w->hwnd);
    pthread_mutex_unlock(&placement_lock);
}
bool tt_user32::placement_restore_to_max(HWND h)
{
    if (!placement_bit_get(h)) return false;
    pthread_mutex_lock(&placement_lock);
    auto it = placement_map.find(h);
    bool r = it != placement_map.end() && (it->second.flags & 2u /* WPF_RESTORETOMAXIMIZED */) != 0;
    pthread_mutex_unlock(&placement_lock);
    return r;
}
void tt_user32::placement_on_show(tt_window *w, bool was_min, bool was_max, int cmd)
{
    if (!w) return;
    if (!w->minimized && !w->maximized && !placement_bit_get(w->hwnd)) return;
    pthread_mutex_lock(&placement_lock);
    if (__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE)) { pthread_mutex_unlock(&placement_lock); return; }
    auto it = placement_map.find(w->hwnd);
    if (w->minimized) {
        if (it == placement_map.end()) {
            if (!tt::try_hash_insert_probe(placement_map)) { pthread_mutex_unlock(&placement_lock); return; }
            it = placement_map.emplace(w->hwnd, placement_extra{}).first;
        }
        placement_extra &st = it->second;
        if (!tt_is_child(w)) {
            st.min_pos = (POINT){ -32000, -32000 };
            st.has_min_pos = true;
            st.has_max_pos = false;
        }
        if (!was_min && !was_max) st.flags &= ~2u;   /* minimizing from normal clears WPF_RESTORETOMAXIMIZED */
        placement_bit_set(w->hwnd);
    } else if (w->maximized) {
        if (it == placement_map.end()) {
            if (!tt::try_hash_insert_probe(placement_map)) { pthread_mutex_unlock(&placement_lock); return; }
            it = placement_map.emplace(w->hwnd, placement_extra{}).first;
        }
        placement_extra &st = it->second;
        st.flags |= 2u /* WPF_RESTORETOMAXIMIZED */;
        if (tt_is_child(w)) {
            RECT ins; frame_insets(w, &ins);
            st.max_pos = (POINT){ -ins.left, -ins.left };
            st.has_max_pos = true;
        } else if (!was_max) {
            st.has_max_pos = false;
        }
        placement_bit_set(w->hwnd);
    } else if (it != placement_map.end()) {
        if (cmd == 4 /* SW_SHOWNOACTIVATE */ || cmd == 0xCC /* SW_NORMALNA */) it->second.flags &= ~2u;
        if (!tt_is_child(w)) it->second.has_max_pos = false;
    }
    pthread_mutex_unlock(&placement_lock);
}
bool tt_user32::placement_local_query(HWND h, xm_placement *out)
{
    tt_window *w = tt_window_get(h);
    if (!w || w->destroyed || !out) return false;
    out->length = sizeof(WINDOWPLACEMENT_);
    out->flags = 0;
    out->showCmd = w->minimized ? 2u /* SW_SHOWMINIMIZED */ : w->maximized ? 3u /* SW_SHOWMAXIMIZED */ : 1u /* SW_SHOWNORMAL */;
    out->min_x = -1; out->min_y = -1;
    out->max_x = -1; out->max_y = -1;
    RECT nr = (w->has_normal_rect && (w->maximized || w->minimized)) ? w->normal_rect : w->rect;
    out->norm_l = (int32_t)nr.left; out->norm_t = (int32_t)nr.top;
    out->norm_r = (int32_t)nr.right; out->norm_b = (int32_t)nr.bottom;
    if (placement_bit_get(h)) {
        pthread_mutex_lock(&placement_lock);
        auto it = placement_map.find(h);
        if (it != placement_map.end()) {
            out->flags = it->second.flags;
            if (it->second.has_min_pos) { out->min_x = (int32_t)it->second.min_pos.x; out->min_y = (int32_t)it->second.min_pos.y; }
            if (((w->maximized && !w->minimized) || tt_is_child(w)) && it->second.has_max_pos) {
                out->max_x = (int32_t)it->second.max_pos.x; out->max_y = (int32_t)it->second.max_pos.y;
            }
        }
        pthread_mutex_unlock(&placement_lock);
    }
    return true;
}
static WINAPI [[gnu::noinline, gnu::cold]] BOOL get_window_placement_missing(HWND h, WINDOWPLACEMENT_ *p)
{
    tt_xwin_info xi = {};
    if (!foreign(h, &xi)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!p || !tt_mem_writable(p, sizeof *p)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    WINDOWPLACEMENT_ out = {};
    out.length = sizeof out;
    out.ptMinPosition = (POINT){ -1, -1 }; out.ptMaxPosition = (POINT){ -1, -1 };
    xm_placement xp = {};
    if (xproc_get_placement(h, &xp)) {
        out.flags = xp.flags;
        out.showCmd = xp.showCmd;
        out.ptMinPosition = (POINT){ (LONG)xp.min_x, (LONG)xp.min_y };
        out.ptMaxPosition = (POINT){ (LONG)xp.max_x, (LONG)xp.max_y };
        out.rcNormalPosition = (RECT){ (LONG)xp.norm_l, (LONG)xp.norm_t, (LONG)xp.norm_r, (LONG)xp.norm_b };
    } else {
        out.showCmd = xi.iconic ? 2 /* SW_SHOWMINIMIZED */ : xi.zoomed ? 3 /* SW_SHOWMAXIMIZED */ : 1 /* SW_SHOWNORMAL */;
        if (xi.zoomed) out.flags |= 2u /* WPF_RESTORETOMAXIMIZED */;
        out.rcNormalPosition = xi.window;
    }
    *p = out;
    return TRUE;
}
static WINAPI [[gnu::noinline, gnu::cold]] void get_window_placement_extra(HWND h, const tt_window *w, WINDOWPLACEMENT_ *out)
{
    placement_extra pe = {};
    bool have_pe = false;
    pthread_mutex_lock(&placement_lock);
    auto it = placement_map.find(h);
    if (it != placement_map.end()) { pe = it->second; have_pe = true; }
    pthread_mutex_unlock(&placement_lock);
    if (have_pe) {
        out->flags = pe.flags;
        if (pe.has_min_pos) out->ptMinPosition = pe.min_pos;
        if (((w->maximized && !w->minimized) || geom_is_child(w)) && pe.has_max_pos) out->ptMaxPosition = pe.max_pos;
    }
}
static WINAPI TT_NOSP BOOL tt_GetWindowPlacement(HWND h, WINDOWPLACEMENT_ *p)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return get_window_placement_missing(h, p);
    if (__builtin_expect(!p || !geom_writable_fast(p, sizeof *p), 0)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    WINDOWPLACEMENT_ out;
    out.length = sizeof out;
    out.flags = 0;
    out.showCmd = w->minimized ? 2 /* SW_SHOWMINIMIZED */ : w->maximized ? 3 /* SW_SHOWMAXIMIZED */ : 1 /* SW_SHOWNORMAL */;
    out.ptMinPosition = (POINT){ -1, -1 };
    out.ptMaxPosition = (POINT){ -1, -1 };
    out.rcNormalPosition = (w->has_normal_rect && (w->maximized || w->minimized)) ? geom_rect_load(&w->normal_rect) : geom_rect_load(&w->rect);
    if (__builtin_expect((w->dpi_ctx & 0x1ff0fu) != (current_dpi_ctx_fast() & 0x1ff0fu), 0))
        window_dpi_scale_rect_cold(w, &out.rcNormalPosition, !geom_is_child(w));
    if (__builtin_expect(placement_bit_get(w->hwnd), 0))
        get_window_placement_extra(h, w, &out);
    *p = out;
    return TRUE;
}
static WINAPI BOOL tt_SetWindowPlacement(HWND h, const WINDOWPLACEMENT_ *p)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!p || !tt_mem_readable(p, sizeof *p)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    WINDOWPLACEMENT_ wp = *p;
    if (wp.length != sizeof wp) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    bool had_min_pos = false;
    bool destroyed = false;
    bool oom = false;
    {
        pthread_mutex_lock(&placement_lock);
        if (__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE)) {
            destroyed = true;
        } else {
            auto it = placement_map.find(h);
            if (it == placement_map.end()) {
                if (!tt::try_hash_insert_probe(placement_map)) {
                    oom = true;
                } else {
                    it = placement_map.emplace(h, placement_extra{}).first;
                }
            }
            if (!oom) {
                placement_extra &st = it->second;
                had_min_pos = st.has_min_pos;
                if (wp.flags & 1u /* WPF_SETMINPOSITION */) {
                    st.min_pos = wp.ptMinPosition;
                    st.has_min_pos = true;
                    if (tt_is_child(w)) st.flags |= 1u;
                    else st.flags &= ~1u;
                } else {
                    st.flags &= ~1u;
                    st.has_min_pos = false;
                }
                if (tt_is_child(w)) {
                    st.max_pos = wp.ptMaxPosition;
                    st.has_max_pos = true;
                } else if (w->maximized && !w->minimized && wp.showCmd == 3 /* SW_SHOWMAXIMIZED */) {
                    st.max_pos = wp.ptMaxPosition;
                    st.has_max_pos = (wp.ptMaxPosition.x != -1 || wp.ptMaxPosition.y != -1);
                }
                placement_bit_set(h);
            }
        }
        pthread_mutex_unlock(&placement_lock);
    }
    if (destroyed) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (oom) { tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
    const RECT &r = wp.rcNormalPosition;
    if (!w->maximized && !w->minimized)
        tt_SetWindowPos(h, NULL, r.left, r.top, r.right - r.left, r.bottom - r.top, 0x0004 /* SWP_NOZORDER */ | 0x0010 /* SWP_NOACTIVATE */);
    else {
        RECT nr = r;
        if (__builtin_expect((w->dpi_ctx & 0x1ff0fu) != (current_dpi_ctx_fast() & 0x1ff0fu), 0))
            window_dpi_rect_in(w, &nr, !tt_is_child(w));
        w->normal_rect = nr;
        w->has_normal_rect = true;
    }
    if (!(w = tt_window_get(h)) || w->destroyed) return TRUE;
    bool stay_min = w->minimized && (wp.showCmd == 2 /* SW_SHOWMINIMIZED */ || wp.showCmd == 6 /* SW_MINIMIZE */ || wp.showCmd == 7 /* SW_SHOWMINNOACTIVE */);
    tt_ShowWindow(h, (int)wp.showCmd);
    if (stay_min && (w = tt_window_get(h)) && !w->destroyed && w->minimized && ((wp.flags & 1u) || had_min_pos)) {
        RECT mr = compute_min_rect(w);
        set_window_pos_internal(h, NULL, mr.left, mr.top, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | 0x8000u, false, true);
    }
    return TRUE;
}

/* idx names size bytes of the window's extra memory that the program may touch. A builtin control keeps its state
 * pointer in front once it has seen the window: ERROR_INVALID_INDEX there, as on Windows (Wine user32:static
 * test_window_extra_data); a program that wrote it made the control's next message crash */
static inline __attribute__((always_inline)) bool extra_ok_inline(const tt_window *w, int idx, size_t size)
{
    if (!w->extra || idx < 0 || (int64_t)idx + (int64_t)size > (int64_t)w->wnd_extra) return false;
    return !(__atomic_load_n(&w->ctl_attached, __ATOMIC_ACQUIRE) && (size_t)idx < sizeof(void *));
}
bool tt_user32::extra_ok(const tt_window *w, int idx, size_t size)
{
    return extra_ok_inline(w, idx, size);
}
static bool ptr_only_window_index(int idx)
{
    return idx == GWL_WNDPROC || idx == GWLP_HINSTANCE || idx == GWLP_HWNDPARENT;
}
static inline bool is_dlgproc_idx(const tt_window *w, int idx, size_t size)
{
    return w && w->is_dialog && idx == (int)sizeof(LRESULT) && size == sizeof(LONG_PTR) && w->wnd_extra >= 30 /* DLGWINDOWEXTRA */;
}
WINAPI bool tt_user32::extra_copy_xthread(tt_window *w, int idx, void *get, const void *set, size_t n)
{
    pthread_mutex_lock(&win_lock);
    uint8_t *x = w->extra;   /* NULL once destroy_window freed it */
    if (x && get) memcpy(get, x + idx, n);
    if (x && set) memcpy(x + idx, set, n);
    pthread_mutex_unlock(&win_lock);
    if (!x) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    return x != nullptr;
}
WINAPI LONG_PTR tt_user32::extra_read_xthread(tt_window *w, int idx, size_t n)
{
    pthread_mutex_lock(&win_lock);
    uint8_t *x = w->extra;
    LONG_PTR r = 0;
    if (x) {
        if (n == sizeof(LONG)) { LONG lv; memcpy(&lv, x + idx, sizeof lv); r = lv; }
        else memcpy(&r, x + idx, sizeof r);
    }
    pthread_mutex_unlock(&win_lock);
    if (!x) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    return r;
}
/* controls_ref.h: cross-thread read/attach/pin/detach/cleanup of control slot 0 synchronized under win_lock.
 * Per-HWND-slot atomic type tag array (demand-paged BSS) lets same-thread fast paths verify ctl_ops lock-free. */
namespace tt {
static_assert(TT_XWIN_MAX == 65536, "tt_ctl_ops_slots size must match TT_XWIN_MAX");
const ctl_ops *tt_ctl_ops_slots[65536];
static inline uint32_t ctl_slot_idx(const tt_window *w) { return (uint32_t)(uintptr_t)w->hwnd & 0xFFFFu; }

bool tt_ctl_extra_xthread(tt_window *w, const ctl_ops *expected_ops, void **out)
{
    pthread_mutex_lock(&win_lock);
    void *s = nullptr;
    bool ok = false;
    if (w->extra && w->ctl_attached) {
        if (__atomic_load_n(&tt_ctl_ops_slots[ctl_slot_idx(w)], __ATOMIC_ACQUIRE) == expected_ops) {
            s = __atomic_load_n(reinterpret_cast<void *const *>(w->extra), __ATOMIC_ACQUIRE);
            ok = s != nullptr;
        }
    }
    pthread_mutex_unlock(&win_lock);
    if (out) *out = s;
    return ok;
}
bool tt_ctl_attach_extra(tt_window *w, void *s, const ctl_ops *ops)
{
    pthread_mutex_lock(&win_lock);
    bool ok = false;
    if (w->extra && !w->ctl_attached) {
        __atomic_store_n(reinterpret_cast<void **>(w->extra), s, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_ctl_ops_slots[ctl_slot_idx(w)], ops, __ATOMIC_RELEASE);
        __atomic_store_n(&w->ctl_attached, true, __ATOMIC_RELEASE);
        ok = true;
    }
    pthread_mutex_unlock(&win_lock);
    return ok;
}
void *tt_ctl_pin_xthread(HWND h, const ctl_ops *expected_ops)
{
    pthread_mutex_lock(&win_lock);
    tt_window *w = tt_window_get(h);
    void *s = nullptr;
    if (w && w->extra && w->ctl_attached) {
        const ctl_ops *ops = __atomic_load_n(&tt_ctl_ops_slots[ctl_slot_idx(w)], __ATOMIC_ACQUIRE);
        if (ops && ops == expected_ops) {
            s = __atomic_load_n(reinterpret_cast<void *const *>(w->extra), __ATOMIC_ACQUIRE);
            if (s) ops->addref(s);
        }
    }
    pthread_mutex_unlock(&win_lock);
    return s;
}
void *tt_ctl_detach_extra(tt_window *w, const ctl_ops *expected_ops, const ctl_ops **ops_out)
{
    if (ops_out) *ops_out = nullptr;
    if (!w) return nullptr;
    pthread_mutex_lock(&win_lock);
    void *s = nullptr;
    if (w->extra && w->ctl_attached) {
        uint32_t idx = ctl_slot_idx(w);
        const ctl_ops *ops = __atomic_load_n(&tt_ctl_ops_slots[idx], __ATOMIC_ACQUIRE);
        if (ops == expected_ops) {
            s = __atomic_load_n(reinterpret_cast<void *const *>(w->extra), __ATOMIC_ACQUIRE);
            __atomic_store_n(&tt_ctl_ops_slots[idx], (const ctl_ops *)nullptr, __ATOMIC_RELEASE);
            __atomic_store_n(reinterpret_cast<void **>(w->extra), (void *)nullptr, __ATOMIC_RELEASE);
            if (ops_out) *ops_out = ops;
        }
    }
    pthread_mutex_unlock(&win_lock);
    return s;
}
void tt_ctl_destroy_locked(tt_window *w, void **s_out, const ctl_ops **ops_out)
{
    *s_out = nullptr;
    *ops_out = nullptr;
    if (!w) return;
    uint32_t idx = ctl_slot_idx(w);
    if (w->extra && w->ctl_attached) {
        *s_out = __atomic_load_n(reinterpret_cast<void *const *>(w->extra), __ATOMIC_ACQUIRE);
        __atomic_store_n(reinterpret_cast<void **>(w->extra), (void *)nullptr, __ATOMIC_RELEASE);
    }
    *ops_out = __atomic_load_n(&tt_ctl_ops_slots[idx], __ATOMIC_ACQUIRE);
    __atomic_store_n(&tt_ctl_ops_slots[idx], (const ctl_ops *)nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&w->ctl_attached, false, __ATOMIC_RELEASE);
}
}
void *tt_dlgproc_raw(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w || !extra_ok(w, (int)sizeof(LRESULT), sizeof(LONG_PTR))) return nullptr;
    void *p = nullptr;
    extra_copy(w, (int)sizeof(LRESULT), &p, nullptr, sizeof p);
    return p;
}
static WINAPI __attribute__((noinline, cold)) LONG_PTR get_window_long_missing(HWND h, int idx, size_t size)
{
    tt_xwin_info xi;
    if (foreign(h, &xi)) {
        if (size < sizeof(LONG_PTR) && ptr_only_window_index(idx)) { tt_set_last_error(ERROR_INVALID_INDEX); return 0; }
        switch (idx) {
        case GWL_STYLE: return (DWORD)xi.style;
        case GWL_EXSTYLE: return (DWORD)xi.exstyle;
        case GWLP_HWNDPARENT: return (LONG_PTR)(xi.parent && xi.parent != (uint32_t)(uintptr_t)tt_GetDesktopWindow() ? xi.parent : xi.owner);
        case GWL_ID: return (LONG_PTR)xi.id;
        case GWLP_USERDATA: return (LONG_PTR)xi.userdata;
        case GWLP_HINSTANCE: return (LONG_PTR)xi.instance;
        default: tt_set_last_error(idx >= 0 ? ERROR_INVALID_INDEX : ERROR_ACCESS_DENIED); return 0;
        }
    }
    bool desk = h == tt_GetDesktopWindow();
    if (desk || h == HWND_FROM_INDEX(MESSAGE_INDEX)) {   /* the desktop and the message root: popups of no one, no procedure of ours */
        if (size < sizeof(LONG_PTR) && ptr_only_window_index(idx)) { tt_set_last_error(ERROR_INVALID_INDEX); return 0; }
        switch (idx) {
        case GWL_STYLE: return (DWORD)(WS_POPUP | 0x04000000 /* WS_CLIPSIBLINGS */ | 0x02000000 /* WS_CLIPCHILDREN */ | (desk ? WS_VISIBLE : 0));
        case GWL_EXSTYLE: case GWLP_HWNDPARENT: case GWL_ID: case GWLP_USERDATA: case GWLP_HINSTANCE: return 0;
        default: tt_set_last_error(idx >= 0 ? ERROR_INVALID_INDEX : ERROR_ACCESS_DENIED); return 0;
        }
    }
    tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0;
}
static WINAPI __attribute__((noinline, cold)) LONG_PTR get_window_long_proc(tt_window *w, int idx, size_t size, bool unicode)
{
    if (idx == GWL_WNDPROC) {
        if (w->cls && w->cls->dual &&
            (w->proc == w->cls->proc ||
             is_builtin_proc((const void *)w->proc, (const void *)tt_DefWindowProcA) ||
             is_builtin_proc((const void *)w->proc, (const void *)tt_DefWindowProcW))) {
            if (w->proc == w->cls->proc && !wcscmp_ci(w->cls->name, (const WCHAR *)u"Edit"))
                return (LONG_PTR)(unicode == w->proc_unicode ? dual_proc(w->proc, unicode) : proc_for(w->proc, w->proc_unicode, unicode, true));
            return (LONG_PTR)dual_proc(w->proc, unicode);
        }
        bool force_h = w->cls && !w->cls->dual && (w->cls->global || w->cls->system) && w->proc == w->cls->proc;
        return (LONG_PTR)proc_for(w->proc, w->proc_unicode, unicode, force_h);
    }
    if (idx == GWL_STYLE)
        return (DWORD)(w->cls && !wcscmp_ci(w->cls->name, (const WCHAR *)u"ComboLBox") ? ((w->style & ~WS_POPUP) | WS_CHILD) : w->style);
    if (!extra_ok(w, idx, size)) { tt_set_last_error(ERROR_INVALID_INDEX); return 0; }
    LONG_PTR v = 0; extra_copy(w, idx, &v, nullptr, sizeof v);
    return v ? (LONG_PTR)proc_for((WNDPROC)v, w->dlgproc_unicode, unicode) : 0;
}
static WINAPI LONG_PTR get_window_long(HWND h, int idx, size_t size, bool unicode = true)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return get_window_long_missing(h, idx, size);
    if (size < sizeof(LONG_PTR) && ptr_only_window_index(idx)) { tt_set_last_error(ERROR_INVALID_INDEX); return 0; }
    switch (idx) {
    case GWL_WNDPROC: return get_window_long_proc(w, idx, size, unicode);
    case GWLP_HINSTANCE: return (LONG_PTR)w->inst;
    /* the parent, but the owner for a child of the desktop (user32:win:154) */
    case GWLP_HWNDPARENT: return (LONG_PTR)(w->parent && w->parent != tt_GetDesktopWindow() ? w->parent : w->owner);
    case GWL_ID: return w->id;
    case GWL_STYLE:
        if (__builtin_expect(__atomic_load_n(&tt_richedit_dirty_scroll_count, __ATOMIC_ACQUIRE) != 0, 0))
            tt_richedit_flush_scroll_if_dirty(h);
        if (__builtin_expect(w->wl_popup != 0, 0)) return get_window_long_proc(w, idx, size, unicode);
        return (DWORD)w->style;   /* zero-extended on x64 like Windows (WS_POPUP is bit 31) */
    case GWL_EXSTYLE: return (DWORD)w->exstyle;
    case GWLP_USERDATA: return w->userdata;
    case -2: return (LONG_PTR)(w->cls && w->cls->atom ? w->cls->atom : 1);   /* internal Win11 win32k window header slots */
    case -1: return (LONG_PTR)(w->style | 1u);
    default:
        if (idx == 0 && size == sizeof(LONG_PTR) && w->extra && w->ctl_attached && w->cls && !w->cls->system && w->cls->global && w->wnd_extra >= (int)sizeof(LONG_PTR))
            return extra_read(w, 0, sizeof(LONG_PTR));
        if (!extra_ok(w, idx, size)) { tt_set_last_error(ERROR_INVALID_INDEX); return 0; }
        if (__builtin_expect(is_dlgproc_idx(w, idx, size), 0)) return get_window_long_proc(w, idx, size, unicode);
        return extra_read(w, idx, size);
    }
}
static WINAPI LONG_PTR tt_GetWindowLongPtrW(HWND h, int idx) { return get_window_long(h, idx, sizeof(LONG_PTR)); }
/* unicode: the W function. A new window procedure makes the window Unicode or ANSI by the API that
 * installed it, as on Windows: typed characters reach it as UTF-16 or in the ANSI code page (bug: the
 * window kept its creating API's kind, an SetWindowLongPtrW subclass of an ANSI-made EDIT got ANSI
 * bytes, an SetWindowLongPtrA subclass of a runtime-made one UTF-16 codes) */
/* Stripping frame bits on a top-level window whose outer rect was AdjustWindowRectEx-inflated past
 * the monitor (e.g. 2576x1479 for a 2560x1440 client) must wait for SetWindowPos(SWP_FRAMECHANGED)
 * instead of eagerly inflating w->client / Wayland app_size above the monitor size. */
static bool swl_would_inflate_past_monitor(tt_window *w, const RECT &wr, const RECT &old_client)
{
    if (tt_is_child(w) || w->message_only) return false;
    RECT nc = wr;
    nc_calc(w, w->style, w->exstyle, &nc);
    RECT mr = monitor_rect(monitor_from_rect(&wr));
    LONG mw = mr.right - mr.left, mh = mr.bottom - mr.top;
    LONG new_cw = nc.right - nc.left, new_ch = nc.bottom - nc.top;
    LONG old_cw = old_client.right - old_client.left, old_ch = old_client.bottom - old_client.top;
    return (new_cw > mw && old_cw <= mw) || (new_ch > mh && old_ch <= mh);
}

static WINAPI [[gnu::noinline]] LONG_PTR set_window_long_slow(HWND h, int idx, LONG_PTR v, bool unicode, unsigned size)
{
    tt_window *w = tt_window_get(h);
    if (!w && tt_xwin_owner(h, NULL)) {
        if (size < sizeof(LONG_PTR) && ptr_only_window_index(idx)) { tt_set_last_error(ERROR_INVALID_INDEX); return 0; }
        /* another process's window: styles, ID, user data and the like through its thread; never a
         * window procedure or instance (addresses of this process): ERROR_ACCESS_DENIED, as on Windows */
        if (idx == GWL_WNDPROC || idx == GWLP_HINSTANCE) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0; }
        LRESULT r = 0;
        xcall(h, XC_SETLONG, (uint64_t)(int64_t)idx, (uint64_t)(int64_t)v, size, 0, &r, false);
        return (LONG_PTR)r;
    }
    if (!w) { tt_set_last_error(h == tt_GetDesktopWindow() ? ERROR_ACCESS_DENIED : ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (size < sizeof(LONG_PTR) && ptr_only_window_index(idx)) { tt_set_last_error(ERROR_INVALID_INDEX); return 0; }
    if (!w->thread && (idx == GWL_WNDPROC || idx == GWLP_HINSTANCE)) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0; }
    LONG_PTR old = get_window_long(h, idx, size, unicode);
    switch (idx) {
    case GWL_WNDPROC: {   /* the old procedure as the caller's kind sees it; a procedure handle names its own kind */
        if (!v) { w->proc_unicode = unicode; break; }   /* Win11: NULL WNDPROC keeps proc but updates Unicode/ANSI kind */
        WNDPROC p = (WNDPROC)v; bool k = unicode;
        if (proc_is_handle((const void *)p) && !proc_from_handle((const void *)p, &p, &k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        WNDPROC in = proc_in(p);
        if (WNDPROC base = dual_thunk_base(in)) {
            if (w->cls && w->cls->dual && base == w->cls->proc) { in = base; k = w->unicode; }
        } else if (in != p && (const void *)in != ::tt_comctl32_subclass_proc) {
            k = w->unicode;   /* Titania's own procedure keeps the window's kind (review 575 M2) */
        }
        if (w->proc && (w->proc != in || w->proc_unicode != k))
            tt_user32::proc_subclass_note(w->hwnd, w->proc, w->proc_unicode);
        w->proc = in; w->proc_unicode = k;
        break;
    }
    case GWLP_HINSTANCE: w->inst = (HINSTANCE)v; break;
    case GWLP_HWNDPARENT:
        /* SetParent for a window with a parent other than the desktop, else the owner changes (user32:win:154) */
        if (w->parent && w->parent != tt_GetDesktopWindow()) return (LONG_PTR)tt_SetParent(h, (HWND)v);
        if (v && !tt_window_get((HWND)v)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
        /* the new owner must not be owned by the window, nor be it (Windows and Wine's server walk the
         * owner chain): such an owner is refused and the old one stays */
        { int n = 0; for (tt_window *o = tt_window_get((HWND)v); o; o = tt_window_get(o->owner))
            if (o == w || ++n > 1024) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; } }
        {
            tt::SysvScopedLock l(win_lock);
            set_window_owner_locked(w, (HWND)v);
        }
        tt_wlhints_owner_changed(w); break;
    case GWL_ID: {
        /* a top-level window's ID slot holds its menu: a value that is no menu fails (Win11 26100) */
        if (v && !tt_is_child(w) && !::tt_menu_valid((HMENU)v)) { tt_set_last_error(1401 /* ERROR_INVALID_MENU_HANDLE */); return 0; }
        w->id = v; break;
    }
    case GWL_STYLE: {
        /* preserve caller's LastError across WM_STYLECHANGING / update_client / WM_STYLECHANGED */
        struct err_guard { DWORD e; ~err_guard() { tt_set_last_error(e); } } eg{ tt_get_last_error() };
        /* a top-level window keeps WS_CLIPSIBLINGS: Windows does not let it be reset (review F4) */
        if (!w->parent && !w->message_only) v |= 0x04000000 /* WS_CLIPSIBLINGS */;
        struct StyleStruct { DWORD styleOld, styleNew; };
        StyleStruct ss = { (DWORD)old, (DWORD)v };
        /* Windows sends WM_STYLECHANGING and WM_STYLECHANGED also when the value stays (Wine user32/comctl32) */
        {
            tt::GuestScratch<StyleStruct> gss;
            if (gss) {
                tt::UnwindUndo gss_u(gss.heap ? (void *)gss.get() : nullptr, tt_heap_free);
                *gss.get() = ss;
                send_message(h, 0x007C /* WM_STYLECHANGING */, (WPARAM)GWL_STYLE, (LPARAM)gss.get());
                ss = *gss.get();
            }
        }
        w = tt_window_get(h);
        if (!w) return old;
        if (!w->parent && !w->message_only) ss.styleNew |= 0x04000000 /* WS_CLIPSIBLINGS */;
        if (w->style & WS_MINIMIZE) ss.styleNew |= WS_MINIMIZE;
        DWORD changed = w->style ^ ss.styleNew; RECT old_client = tt_rect_load(&w->client);
        bool old_custom = __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE);
        bool prev_vis = w->visible && !w->no_redraw;
        w->style = ss.styleNew; w->enabled = !(w->style & WS_DISABLED);
        if (!w->minimized && (changed & WS_MAXIMIZE)) {
            w->maximized = (w->style & WS_MAXIMIZE) != 0;
            if (!w->maximized && w->wl && !w->wl_parked) tt_wl_set_maximized(w->wl, false);
        }
        constexpr DWORD k_nc_style_bits = WS_BORDER | WS_DLGFRAME | WS_THICKFRAME | WS_HSCROLL | WS_VSCROLL | 0x00080000u /* WS_SYSMENU */;
        if (!tt_window_is_unredirected_layered(w) &&
            ((changed & k_nc_style_bits) || (!tt_is_child(w) && (changed & 0x00030000u /* WS_MINIMIZEBOX | WS_MAXIMIZEBOX */))))
            set_paint_flags(w, true, false, false);
        if (w->no_redraw) {
            if (w->style & WS_VISIBLE) {
                w->no_redraw = false;
                w->visible = true;
            }
        } else {
            w->visible = (w->style & WS_VISIBLE) != 0;
        }
        w->exstyle = fix_exstyle(w->style, w->exstyle);
        /* the client area follows a change of the bits that shape the frame (Titania asks at once; Windows waits for
         * SWP_FRAMECHANGED); scroll-bar and control style bits send no WM_NCCALCSIZE until SWP_FRAMECHANGED */
        bool defer_oversized = false;
        if ((changed & (WS_POPUP | WS_CHILD | WS_MINIMIZE | WS_MAXIMIZE | WS_CAPTION | WS_THICKFRAME)) &&
            !tt_window_is_ulw(w)) {
            RECT wr = tt_rect_load(&w->rect);
            if (swl_would_inflate_past_monitor(w, wr, old_client)) {
                defer_oversized = true;
                w->frame_dirty = true;
            } else {
                WINDOWPOS ncp_wp = { h, NULL, wr.left, wr.top, wr.right - wr.left, wr.bottom - wr.top,
                                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED };
                update_client(w, true, true, &wr, &old_client, &ncp_wp);
                w = tt_window_get(h);
                if (!w) return old;
            }
        }
        RECT cur_client = tt_rect_load(&w->client);
        bool cur_custom = __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE);
        if (memcmp(&old_client, &cur_client, sizeof old_client) != 0 || cur_custom != old_custom) w->frame_dirty = true;
        /* the backend follows now, as for SetWindowPos: SDL's borderless fullscreen strips WS_CAPTION from a visible
         * monitor-sized window and moves it to where it already is (bug: no fullscreen, a fixed-size floating toplevel).
         * Only for the bits it uses: other style tweaks (some programs make them every frame) send nothing */
        bool vis_changed = !w->no_redraw && ((changed & WS_VISIBLE) != 0);
        bool backend = !defer_oversized && ((changed & (WS_CAPTION | WS_THICKFRAME | WS_POPUP | WS_CHILD)) || memcmp(&old_client, &cur_client, sizeof old_client) || cur_custom != old_custom);
        if (w->wl && !w->wl_parked) {
            if (vis_changed) {
                if (w->visible) {
                    if (!defer_oversized) sync_backend(w);
                    tt_wlhints_before_show(w);
                }
                tt_wl_show(w->wl, w->visible);
            } else if (backend) {
                if (w->visible) sync_backend(w);
                else tt_wl_set_decorated(w->wl, tt_window_wants_ssd(w));
            }
        }
        if (vis_changed) {
            /* Windows invalidates nothing here (comctl32:syslink:281); only a surface of our own needs a first frame */
            if (w->visible && !prev_vis && w->wl && !w->wl_parked && !tt_window_is_unredirected_layered(w)) redraw_tree(w);
            else if (w->visible && !prev_vis && w->thread) {
                /* re-arm paint_hint if this window or a descendant was already invalidated while hidden */
                struct tt_msgq *tq = __atomic_load_n(&w->thread->msgq, __ATOMIC_ACQUIRE);
                if (tq && tq != &dead_queue && __atomic_load_n(&tq->paint_dirty, __ATOMIC_ACQUIRE)) __atomic_store_n(&tq->paint_hint, 1, __ATOMIC_RELEASE);
            }
            else if (!w->visible && prev_vis && tt_is_child(w)) redraw_parent_area(w, tt_rect_load(&w->rect));
            if (struct tt_wl_window *aww = gl_ancestor_wl(w)) tt_wl_sync_gl_children(aww);
        }
        w = tt_window_get(h);
        if (!w) return old;
        sync_toplevel(w); embed_sync(w);   /* WS_CHILD under another process's window: embedded now (or no more) */
        if ((changed & (WS_DISABLED | WS_VISIBLE)) || memcmp(&old_client, &cur_client, sizeof old_client)) tt_xembed_relayout();
        if ((w = tt_window_get(h))) {
            tt::GuestScratch<StyleStruct> gss;
            if (gss) {
                tt::UnwindUndo gss_u(gss.heap ? (void *)gss.get() : nullptr, tt_heap_free);
                *gss.get() = { (DWORD)old, w->style };
                send_message(h, 0x007D /* WM_STYLECHANGED */, (WPARAM)GWL_STYLE, (LPARAM)gss.get());
            }
        }
        break;
    }
    case GWL_EXSTYLE: {
        struct err_guard { DWORD e; ~err_guard() { tt_set_last_error(e); } } eg{ tt_get_last_error() };
        DWORD o = w->exstyle;
        struct StyleStruct { DWORD styleOld, styleNew; };
        StyleStruct ss = { o, (DWORD)v };
        {
            tt::GuestScratch<StyleStruct> gss;
            if (gss) {
                tt::UnwindUndo gss_u(gss.heap ? (void *)gss.get() : nullptr, tt_heap_free);
                *gss.get() = ss;
                send_message(h, 0x007C /* WM_STYLECHANGING */, (WPARAM)GWL_EXSTYLE, (LPARAM)gss.get());
                ss = *gss.get();
            }
        }
        w = tt_window_get(h);
        if (!w) return old;
        DWORD cur_o = w->exstyle;
        RECT old_client = tt_rect_load(&w->client);
        bool old_custom = __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE);
        /* WS_EX_TOPMOST only changes through SetWindowPos: the window keeps its z-band (Win11 26100) */
        RECT ins_before = {}, ins_after = {};
        frame_insets(w->style, cur_o, &ins_before, tt_is_child(w));
        /* WS_EX_NOREDIRECTIONBITMAP is for creation: a value that would change it fails, and only WS_EX_LAYERED is taken from it */
        bool nrb = (cur_o ^ ss.styleNew) & 0x200000u;
        if (nrb) ss.styleNew = (cur_o & ~0x80000u) | (ss.styleNew & 0x80000u);
        /* Win11 (WI-1): adding WS_EX_LAYERED to a WS_CHILD without a Windows 8+ manifest fails with ERROR_INVALID_PARAMETER */
        if (tt_is_child(w) && (ss.styleNew & 0x80000u) && !(cur_o & 0x80000u) && !allows_layered_child()) {
            eg.e = ERROR_INVALID_PARAMETER;
            return 0;
        }
        w->exstyle = fix_exstyle(w->style, (ss.styleNew & ~0x8u) | (cur_o & 0x8u /* WS_EX_TOPMOST */));
        frame_insets(w->style, w->exstyle, &ins_after, tt_is_child(w));
        DWORD diff = cur_o ^ w->exstyle;
        bool frame_bits = memcmp(&ins_before, &ins_after, sizeof ins_before) != 0 ||
                          (diff & (0x0200u /* WS_EX_CLIENTEDGE */ | 0x4000u /* WS_EX_LEFTSCROLLBAR */)) != 0;
        if (frame_bits && w->visible) {   /* a hidden window's client area waits for SWP_FRAMECHANGED (Win11 26100) */
            RECT wr = tt_rect_load(&w->rect);
            if (swl_would_inflate_past_monitor(w, wr, old_client)) {
                w->frame_dirty = true;
            } else {
                WINDOWPOS ncp_wp = { h, NULL, wr.left, wr.top, wr.right - wr.left, wr.bottom - wr.top,
                                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED };
                update_client(w, true, true, &wr, &old_client, &ncp_wp);
                w = tt_window_get(h);
                if (!w) return old;
                RECT cur_client = tt_rect_load(&w->client);
                bool cur_custom = __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE);
                if (memcmp(&old_client, &cur_client, sizeof old_client) != 0 || cur_custom != old_custom) {
                    w->frame_dirty = true;
                    if (w->visible && w->wl) sync_backend(w);
                    else if (w->wl && cur_custom != old_custom) tt_wl_set_decorated(w->wl, tt_window_wants_ssd(w));
                    tt_xembed_relayout();   /* children of other processes under it stand in the client area */
                } else if (!tt_window_is_unredirected_layered(w)) {
                    set_paint_flags(w, true, false, false);
                }
                w = tt_window_get(h);
                if (!w) return old;
            }
        }
        tt_layered_exstyle(w, cur_o);
        if (diff & (0x20u /* WS_EX_TRANSPARENT */ | 0x80000u /* WS_EX_LAYERED */)) embed_sync(w);
        if ((w = tt_window_get(h))) {
            tt::GuestScratch<StyleStruct> gss;
            if (gss) {
                tt::UnwindUndo gss_u(gss.heap ? (void *)gss.get() : nullptr, tt_heap_free);
                *gss.get() = { cur_o, w->exstyle };
                send_message(h, 0x007D /* WM_STYLECHANGED */, (WPARAM)GWL_EXSTYLE, (LPARAM)gss.get());
            }
        }
        if (nrb) { eg.e = ERROR_INVALID_PARAMETER; return 0; }
        break;
    }
    case GWLP_USERDATA: w->userdata = v; break;
    default:
        /* SetWindowLong stores 4 bytes (bug: 8 on x64, the neighbouring LONG was zeroed), SetWindowLongPtr all of
         * a pointer or nothing; a bad index is an error */
        if (!extra_ok(w, idx, size)) { tt_set_last_error(ERROR_INVALID_INDEX); return 0; }
        if (is_dlgproc_idx(w, idx, size)) {
            WNDPROC p = (WNDPROC)v; bool k = unicode;
            if (p && proc_is_handle((const void *)p) && !proc_from_handle((const void *)p, &p, &k)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
            }
            if (!extra_copy(w, idx, nullptr, &p, sizeof p)) return 0;
            if (p) tt_user32::proc_subclass_note(w->hwnd, p, k);
            w->dlgproc_unicode = k;
            break;
        }
        LONG lv = (LONG)v;
        if (!extra_copy(w, idx, nullptr, size == sizeof(LONG) ? (const void *)&lv : (const void *)&v, size)) return 0;
        break;
    }
    return old;
}
WINAPI TT_NOSP LONG_PTR tt_user32::set_window_long(HWND h, int idx, LONG_PTR v, bool unicode, unsigned size)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return set_window_long_slow(h, idx, v, unicode, size);
    if (idx >= 0) {
        if (__builtin_expect(!extra_ok_inline(w, idx, size), 0)) { tt_set_last_error(ERROR_INVALID_INDEX); return 0; }
        if (__builtin_expect(is_dlgproc_idx(w, idx, size) || w->thread != tt_current(), 0))
            return set_window_long_slow(h, idx, v, unicode, size);
        if (size == sizeof(LONG)) {
            LONG old_l;
            memcpy(&old_l, w->extra + idx, sizeof old_l);
            LONG lv = (LONG)v;
            memcpy(w->extra + idx, &lv, sizeof lv);
            return (LONG_PTR)old_l;
        }
#if TT_64
        if (__builtin_expect(size == sizeof(LONG_PTR), 1)) {
            LONG_PTR old_p;
            memcpy(&old_p, w->extra + idx, sizeof old_p);
            memcpy(w->extra + idx, &v, sizeof v);
            return old_p;
        }
#endif
        return set_window_long_slow(h, idx, v, unicode, size);
    }
    switch (idx) {
    case GWLP_USERDATA: {
        LONG_PTR old = w->userdata;
        w->userdata = v;
        return old;
    }
    case GWLP_HINSTANCE: {
        if (__builtin_expect(size < sizeof(LONG_PTR), 0)) { tt_set_last_error(ERROR_INVALID_INDEX); return 0; }
        if (__builtin_expect(!w->thread, 0)) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0; }
        LONG_PTR old = (LONG_PTR)w->inst;
        w->inst = (HINSTANCE)v;
        return old;
    }
    case GWL_ID:
        if (__builtin_expect(!v || geom_is_child(w), 1)) {
            LONG_PTR old = w->id;
            w->id = v;
            return old;
        }
        return set_window_long_slow(h, idx, v, unicode, size);
    case GWL_WNDPROC:
    case GWLP_HWNDPARENT:
    case GWL_STYLE:
    case GWL_EXSTYLE:
        return set_window_long_slow(h, idx, v, unicode, size);
    default:
        tt_set_last_error(ERROR_INVALID_INDEX);
        return 0;
    }
}
static WINAPI TT_NOSP LONG_PTR tt_SetWindowLongPtrW(HWND h, int idx, LONG_PTR v) { return set_window_long(h, idx, v, true); }
/* GetWindowLongPtrA/W(GWLP_WNDPROC): a procedure of the other kind comes as a procedure handle that
 * CallWindowProc translates through (bug: the procedure itself, which CallWindowProcA then called with
 * ANSI parameters although it takes UTF-16, and the other way round) */
static WINAPI LONG_PTR tt_GetWindowLongPtrA(HWND h, int idx) { return get_window_long(h, idx, sizeof(LONG_PTR), false); }
static WINAPI LONG tt_GetWindowLongA(HWND h, int idx) { return (LONG)get_window_long(h, idx, sizeof(LONG), false); }
static WINAPI TT_NOSP LONG_PTR tt_SetWindowLongPtrA(HWND h, int idx, LONG_PTR v) { return set_window_long(h, idx, v, false); }
static WINAPI LONG tt_GetWindowLongW(HWND h, int i) { return (LONG)get_window_long(h, i, sizeof(LONG)); }
static WINAPI TT_NOSP LONG tt_SetWindowLongW(HWND h, int i, LONG v) { return (LONG)set_window_long(h, i, v, true, 4); }
static WINAPI TT_NOSP LONG tt_SetWindowLongA(HWND h, int i, LONG v) { return (LONG)set_window_long(h, i, v, false, 4); }

TT_EXPORTS("user32", user32_geom, TT_X(ShowOwnedPopups), TT_X(SetWindowTextW), TT_X(SetWindowTextA), TT_X(GetWindowTextW), TT_X(GetWindowTextA), TT_X(GetWindowTextLengthW),
    TT_X(GetWindowTextLengthA), TT_X(GetWindowRect), TT_X(GetClientRect), TT_X(ClientToScreen), TT_X(ScreenToClient), TT_X(MapWindowPoints),
    TT_X(AdjustWindowRectEx), TT_X(AdjustWindowRect), TT_X(AdjustWindowRectExForDpi), TT_X(SetWindowPos), TT_X(MoveWindow), TT_X(BringWindowToTop),
    TT_X(SwitchToThisWindow), TT_X(SetForegroundWindow), TT_X(GetForegroundWindow), TT_X(GetActiveWindow), TT_X(SetActiveWindow), TT_X(GetFocus), TT_X(SetFocus),
    TT_X(SetCapture), TT_X(ReleaseCapture), TT_X(GetCapture), TT_X(FlashWindow), TT_X(FlashWindowEx), TT_X(UpdateWindow), TT_X(InvalidateRect),
    TT_X(ValidateRect), TT_X(RedrawWindow), TT_X(GetWindowPlacement), TT_X(SetWindowPlacement), TT_X(GetWindowLongPtrW), TT_X(SetWindowLongPtrW),
    TT_X(GetWindowLongPtrA), TT_X(SetWindowLongPtrA), TT_X(GetWindowLongW), TT_X(SetWindowLongW), TT_X(GetWindowLongA), TT_X(SetWindowLongA))

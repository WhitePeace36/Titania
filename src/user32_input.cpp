/* user32_input.cpp: key state, keyboard layouts, the cursor, LoadImage and bitmaps (split from user32.cpp) */
#include "user32_internal.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/byte_lock.h"
#include "util/try_alloc.h"
#include "util/win_id.h"
#include "util/unflocked_mmap.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#define TT_NOSP __attribute__((no_stack_protector))
#define TT_BL_CACHED(dll, name) ({ static void *tt_bl_slot_ = nullptr; tt_cached_builtin(&tt_bl_slot_, "" dll, "" name); })

/* ------------------------------------------------------------------ input state APIs */

static bool dinput_exclusive_mouse;
static tt_window *cursor_root(POINT pt, bool geom_only = false);
static bool cursor_blank;   /* the custom cursor shown has no visible pixel */
struct pointer_mode_cache {
    bool valid;
    bool hidden;
    bool clip_active;
    bool lock_from_warp;
    bool dinput_exclusive;
    bool locked;
    HWND active;
    tt_window *confine_win;
    struct tt_wl_window *confine_wl;
    RECT confine_rect;
};
static pointer_mode_cache pm_cache;
static uint64_t pm_gen;
static uint32_t g_clip_ver = 0;
static uint32_t g_clip_null_seq = 0;
static bool g_clip_null_ok = false;
static bool g_clip_null_hidden = false;
static HWND g_clip_null_act = nullptr;
static uint32_t g_clip_rect_seq = 0;
static bool g_clip_rect_ok = false;
static bool g_clip_rect_hidden = false;
static bool g_clip_rect_lfw = false;
static bool g_clip_rect_di = false;
static bool g_clip_rect_locked = false;
static bool g_clip_rect_wfs = false;
static bool g_clip_rect_wcf = false;
static uint32_t g_clip_rect_topo = 0;
static uint32_t g_clip_rect_tctx = 0;
static uint32_t g_clip_rect_pctx = 0;
static uint32_t g_clip_rect_cver = 0;
static uint32_t g_clip_rect_pid = 0;
static DWORD g_clip_rect_wstyle = 0;
static DWORD g_clip_rect_wexstyle = 0;
static HWND g_clip_rect_act = nullptr;
static tt_window *g_clip_rect_cwin = nullptr;
static struct tt_wl_window *g_clip_rect_cwl = nullptr;
static RECT g_clip_rect_in = {};
static RECT g_clip_rect_clamped = {};
static RECT g_clip_rect_wrect = {};
static RECT g_clip_rect_wclient = {};
static uint32_t g_setpos_noop_seq = 0;
static uint32_t g_setpos_noop_topo = 0;
static uint32_t g_setpos_noop_tctx = 0;
static uint32_t g_setpos_noop_pctx = 0;
static uint32_t g_setpos_noop_cver = 0;
static bool g_setpos_noop_clip = false;
static RECT g_setpos_noop_crect = {};
static uint64_t g_setpos_noop_xy = 0;
static pthread_mutex_t pointer_mode_apply_lock = PTHREAD_MUTEX_INITIALIZER;
static inline void clip_caches_invalidate_locked(void)
{
    __atomic_store_n(&g_clip_ver, __atomic_load_n(&g_clip_ver, __ATOMIC_RELAXED) + 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_clip_null_ok, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_clip_null_seq, __atomic_load_n(&g_clip_null_seq, __ATOMIC_RELAXED) + 2u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_clip_rect_ok, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_clip_rect_seq, __atomic_load_n(&g_clip_rect_seq, __ATOMIC_RELAXED) + 2u, __ATOMIC_RELEASE);
}
void tt_user32::pointer_mode_cache_invalidate_locked(void)
{
    pm_cache.valid = false;
    pm_gen++;
    clip_caches_invalidate_locked();
}
static inline RECT clip_rect_relative(tt_window *cw, const RECT &cr)
{
    LONG ox, oy; surface_origin(cw, &ox, &oy);
    auto sat_sub = [](LONG a, LONG b) -> LONG {
        return (LONG)std::clamp((int64_t)a - (int64_t)b, (int64_t)INT32_MIN, (int64_t)INT32_MAX);
    };
    return { sat_sub(cr.left, ox), sat_sub(cr.top, oy), sat_sub(cr.right, ox), sat_sub(cr.bottom, oy) };
}
bool tt_user32::lock_from_warp;   /* pointer lock started by SetCursorPos while hidden (cleared on ClipCursor(NULL), cursor shown, or focus loss) */
extern uint32_t tt_user32_system_cursor_hidden;
static inline WINAPI bool cursor_hidden(void)
{
    return __atomic_load_n(&show_cursor_count, __ATOMIC_ACQUIRE) < 0 ||
           __atomic_load_n(&tt_user32_system_cursor_hidden, __ATOMIC_ACQUIRE) != 0 ||
           __atomic_load_n(&current_cursor, __ATOMIC_ACQUIRE) == NULL ||
           __atomic_load_n(&cursor_blank, __ATOMIC_ACQUIRE);
}
static __attribute__((noinline, cold)) void log_pointer_mode(const char *what, bool prev_lock, bool lock, bool confine, bool hidden, bool clip, bool pinned, bool warp, bool dinput, HWND act)
{
    static unsigned n;
    if (__atomic_load_n(&n, __ATOMIC_RELAXED) >= 64) return;
    unsigned k = __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED);
    if (k > 64) return;
    tt_log("user32: %s lock=%d->%d confine=%d (hidden=%d clip=%d pinned=%d warp=%d dinput=%d active=%p)%s\n",
           what, (int)prev_lock, (int)lock, (int)confine, (int)hidden, (int)clip, (int)pinned, (int)warp, (int)dinput, act,
           k == 64 ? " (no more logged)" : "");
}
static __attribute__((noinline, cold)) void log_clip_cursor(const RECT *r, bool ok)
{
    static unsigned n;
    if (__atomic_load_n(&n, __ATOMIC_RELAXED) >= 64) return;
    unsigned k = __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED);
    if (k > 64) return;
    if (r)
        tt_log("user32: ClipCursor(%ld,%ld,%ld,%ld) -> %d%s\n", (long)r->left, (long)r->top, (long)r->right, (long)r->bottom, (int)ok,
               k == 64 ? " (no more logged)" : "");
    else
        tt_log("user32: ClipCursor(NULL) -> %d%s\n", (int)ok, k == 64 ? " (no more logged)" : "");
}
/* a window thread's: after the cursor, ClipCursor or the active window changed */
void tt_user32::update_pointer_mode(void)
{
    /* mouse-look heuristic: hidden cursor + (clip or warp) => lock the pointer, run a virtual cursor; so is a clip to one
     * pixel (SDL's relative mouse mode), the cursor cannot move. Warp-initiated locks stay separate from clip locks so
     * ClipCursor(NULL) always releases a clip-initiated lock even while the cursor remains hidden (e.g. in-engine cursor). */
    tt::SysvScopedLock apply_lock(pointer_mode_apply_lock);
    bool wl_locked = false;
    for (int pass = 0; pass < 8; pass++) {
        RECT cr;
        bool hidden, ca, di, warp_lock, pinned, lock, prev_lock;
        HWND act;
        uint64_t gen;
        {
            tt::SysvScopedLock il(input_state_lock);
            hidden = cursor_hidden();
            act = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
            if (!hidden || !act) lock_from_warp = false;
            warp_lock = lock_from_warp;
            cr = clip_rect; ca = clip_active; di = dinput_exclusive_mouse;
            int64_t clip_w = (int64_t)cr.right - (int64_t)cr.left;
            int64_t clip_h = (int64_t)cr.bottom - (int64_t)cr.top;
            pinned = ca && clip_w >= 0 && clip_w <= 1 && clip_h >= 0 && clip_h <= 1;
            lock = ((hidden && (ca || warp_lock)) || pinned) && act;
            lock = lock || (di && act);              /* DISCL_EXCLUSIVE | DISCL_FOREGROUND mouse */
            prev_lock = pointer_locked;
            /* a new lock first: told the clip before it, the Wayland side made a confinement for one flush, which the
             * compositor may engage (and warp the pointer into) before the lock replaces it */
            if (lock && !prev_lock) set_pointer_locked(true);
            gen = ++pm_gen;
            pm_cache.valid = false;
            clip_caches_invalidate_locked();
        }
        if (lock && !prev_lock) { tt_wl_pointer_lock(true); wl_locked = true; }
        /* the clip confines the pointer to the active window's surface; while locked the Wayland side keeps only the lock.
         * Always told (bug: a ClipCursor(NULL) with the cursor hidden left the confinement in place) */
        tt_window *cw = ca ? tt_window_get(act) : NULL;
        bool confine = false;
        tt_window *confine_win = NULL;
        struct tt_wl_window *confine_wl = NULL;
        RECT confine_rel = {};
        if (cw && cw->wl && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == act) {
            confine = !lock;
            confine_win = cw;
            confine_wl = cw->wl;
            confine_rel = clip_rect_relative(cw, cr);
            tt_wl_pointer_confine(cw, &confine_rel);
        } else tt_wl_pointer_confine(NULL, NULL);
        if (__builtin_expect(tt_debug, 0)) {
            static bool last_confine;
            bool confine_changed = __atomic_exchange_n(&last_confine, confine, __ATOMIC_RELAXED) != confine;
            if (lock != prev_lock || confine_changed)
                log_pointer_mode("update_pointer_mode", prev_lock, lock, confine, hidden, ca, pinned, warp_lock, di, act);
        }
        bool need_unlock = false, moved = false, stale = false;
        POINT cur = {};
        if (!lock) {
            {
                tt::SysvScopedLock il(input_state_lock);
                if (pm_gen != gen) stale = true;
                else {
                    need_unlock = pointer_locked || wl_locked;
                    moved = pointer_locked && locked_moved;
                    cur = cursor_pos_get();
                }
            }
            if (stale) continue;
        }
        if (need_unlock) {
            if (act && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == act) {
                /* Only warp on unlock when the virtual cursor actually moved while locked (or a
                 * SetCursorPos hint was already sent on the Wayland side); avoids spurious
                 * wp_pointer_warp_v1 + wl_display_sync + warp_swallow round-trips on SetCursor(NULL) -> SetCursor(h) swaps. */
                if (moved) {
                    tt_window *t = cursor_root(cur, true);
                    if (t && t->wl) { LONG ox, oy; surface_origin(t, &ox, &oy); tt_wl_warp_pointer(t->wl, (double)cur.x - ox, (double)cur.y - oy); }
                }
                bool late_move = false;
                {
                    tt::SysvScopedLock il(input_state_lock);
                    if (pm_gen != gen) stale = true;
                    else {
                        if (!moved && pointer_locked && locked_moved) { late_move = true; cur = cursor_pos_get(); }
                        set_pointer_locked(false);
                    }
                }
                if (stale) continue;
                if (late_move) {
                    tt_window *t = cursor_root(cur, true);
                    if (t && t->wl) { LONG ox, oy; surface_origin(t, &ox, &oy); tt_wl_warp_pointer(t->wl, (double)cur.x - ox, (double)cur.y - oy); }
                }
                tt_wl_pointer_lock(false);
                wl_locked = false;
            } else {
                {
                    tt::SysvScopedLock il(input_state_lock);
                    if (pm_gen != gen) stale = true;
                    else set_pointer_locked(false);
                }
                if (stale) continue;
                tt_wl_pointer_unlock_nowarp();
                wl_locked = false;
            }
        }
        bool converged = false;
        {
            tt::SysvScopedLock il(input_state_lock);
            if (pm_gen == gen &&
                __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == act &&
                cursor_hidden() == hidden &&
                clip_active == ca &&
                (!ca || memcmp(&clip_rect, &cr, sizeof cr) == 0) &&
                lock_from_warp == warp_lock &&
                dinput_exclusive_mouse == di &&
                pointer_locked == lock) {
                pm_cache.valid = true;
                pm_cache.hidden = hidden;
                pm_cache.clip_active = ca;
                pm_cache.lock_from_warp = warp_lock;
                pm_cache.dinput_exclusive = di;
                pm_cache.locked = lock;
                pm_cache.active = act;
                pm_cache.confine_win = confine_win;
                pm_cache.confine_wl = confine_wl;
                pm_cache.confine_rect = confine_rel;
                bool idle_unclipped = !ca && !warp_lock && !confine_win;
                uint32_t cs = __atomic_load_n(&g_clip_null_seq, __ATOMIC_RELAXED);
                __atomic_store_n(&g_clip_null_seq, cs + 1u, __ATOMIC_RELEASE);
                __atomic_store_n(&g_clip_null_act, act, __ATOMIC_RELAXED);
                __atomic_store_n(&g_clip_null_hidden, hidden, __ATOMIC_RELAXED);
                __atomic_store_n(&g_clip_null_ok, idle_unclipped, __ATOMIC_RELAXED);
                __atomic_store_n(&g_clip_null_seq, cs + 2u, __ATOMIC_RELEASE);
                converged = true;
            }
        }
        if (converged) return;
    }
    if (wl_locked) {
        bool still_locked;
        {
            tt::SysvScopedLock il(input_state_lock);
            still_locked = pointer_locked;
        }
        if (!still_locked) tt_wl_pointer_unlock_nowarp();
    }
}

/* for DirectInput: the active top-level window (read from the input thread too) and exclusive mouse mode */
HWND tt_user_active_window(void) { return __atomic_load_n(&active_hwnd, __ATOMIC_RELAXED); }
/* another thread took the foreground from h and h's thread has not looked at its messages since (queue_async_fg): h can get
 * it back without any message */
bool tt_user_deactivation_waits(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w || !w->thread || !__atomic_load_n(&w->thread->msgq, __ATOMIC_ACQUIRE)) return false;
    queue_ref qr(w->thread);
    return qr.q != &dead_queue && __atomic_load_n(&qr.q->active_hwnd, __ATOMIC_ACQUIRE) == h;
}
void tt_user_dinput_exclusive_mouse(bool on)
{
    {
        tt::SysvScopedLock il(input_state_lock);
        dinput_exclusive_mouse = on;
        pointer_mode_cache_invalidate_locked();
    }
    update_pointer_mode();
}
/* its window h is not the active one any more (any thread): the thread of the one that is looks at the pointer, or h's */
void tt_user_dinput_exclusive_mouse_lost(HWND h)
{
    {
        tt::SysvScopedLock il(input_state_lock);
        dinput_exclusive_mouse = false;
        pointer_mode_cache_invalidate_locked();
    }
    tt_window *a = tt_window_get(__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE));
    if (!a) a = tt_window_get(h);
    if (a && a->thread && !tt_post_thread_call(a->thread, [](void *) { update_pointer_mode(); }, NULL)) {
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned inp_pm_drop_n;
            extern bool tt_trace_budget(unsigned *n, const char *what);
            if (tt_trace_budget(&inp_pm_drop_n, "user32 pointer-mode update dropped"))
                TT_TRACE("user32: pointer-mode update dropped (queue full)\n");
        }
    }
}

/* a virtual key outside 0..255: 0 with ERROR_INVALID_PARAMETER (Windows). Bit 0: pressed since the last call, taken
 * with one exchange, so a tap between two polls (a load hitch) is still seen; read first, a key not pressed costs no
 * write. Cross-process key/mouse state is read wait-free from u32input5 (STS-1). */
struct shm_input_state;
static shm_input_state *shm_inp_ptr;
static WINAPI __attribute__((noinline, cold)) SHORT get_async_key_state_init(int vk);
static WINAPI __attribute__((noinline, cold)) bool shm_key_owner_alive_ms(shm_input_state *s, int vk, uint32_t owner);
static WINAPI TT_NOSP SHORT tt_GetAsyncKeyState(int vk);
static WINAPI __attribute__((noinline)) SHORT get_key_state_slow(int vk)
{
    if ((unsigned)vk >= 256) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt_thread *me = tt_ensure_thread();
    bool had_queue = __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE) != NULL;
    struct tt_msgq *q = my_queue();
    if (q == &dead_queue) {
        uint8_t v = __atomic_load_n(&key_state[vk], __ATOMIC_RELAXED);
        return (SHORT)(((v & 0x80) ? 0xFF80 : 0) | (v & 1));
    }
    if (had_queue) {
        uint64_t aseq = __atomic_load_n(&key_async_seq[vk], __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&q->sync_key_seq[vk], __ATOMIC_ACQUIRE) != aseq) {   /* (without a toggle bit but for the locks: recorded for a press only, 'J' 80) */
            q->sync_keys[vk] = __atomic_load_n(&key_state[vk], __ATOMIC_RELAXED);
            __atomic_store_n(&q->sync_key_seq[vk], aseq, __ATOMIC_RELEASE);
        }
    }
    uint8_t v = q->sync_keys[vk];
    return (SHORT)(((v & 0x80) ? 0xFF80 : 0) | (v & 1));
}
WINAPI SHORT tt_user32::tt_GetKeyState(int vk)
{
    tt_thread *me = tt_current();
    struct tt_msgq *q = me ? __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE) : NULL;
    if (__builtin_expect((unsigned)vk < 256 && q && q != &dead_queue, 1)) {
        uint64_t aseq = __atomic_load_n(&key_async_seq[vk], __ATOMIC_ACQUIRE);
        if (__builtin_expect(__atomic_load_n(&q->sync_key_seq[vk], __ATOMIC_ACQUIRE) != aseq, 0)) {
            q->sync_keys[vk] = __atomic_load_n(&key_state[vk], __ATOMIC_RELAXED);
            __atomic_store_n(&q->sync_key_seq[vk], aseq, __ATOMIC_RELEASE);
        }
        uint8_t v = q->sync_keys[vk];
        return (SHORT)(((v & 0x80) ? 0xFF80 : 0) | (v & 1));
    }
    return get_key_state_slow(vk);
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) BOOL get_keyboard_state_noqueue(BYTE *s)
{
    BYTE tmp[256];
    for (int i = 0; i < 256; i++) tmp[i] = __atomic_load_n(&key_state[i], __ATOMIC_RELAXED) & 1;
    if (!tt_poke_copy(s, tmp, 256)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetKeyboardState(BYTE *s)
{
    NTSTATUS pst = 0;
    if (!s || !tt_probe_write_range(s, 256, &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt_thread *me = tt_current();
    struct tt_msgq *q = me ? __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE) : NULL;
    if (!q || q == &dead_queue) return get_keyboard_state_noqueue(s);
    /* Win11 26100 (sweep131 / ce4c553a2): GetKeyboardState reads sync_keys only; it must not pull key_async_seq before GetKeyState. */
    if (!tt_poke_copy(s, q->sync_keys, 256)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetKeyboardState(const BYTE *s)
{
    NTSTATUS pst = 0;
    if (!s || !tt_probe_read_range(s, 256, &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    struct tt_msgq *q = my_queue();
    if (q == &dead_queue) return TRUE;
    if (!tt_peek_copy(q->sync_keys, s, 256)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    for (int i = 0; i < 256; i++)
        __atomic_store_n(&q->sync_key_seq[i], __atomic_load_n(&key_async_seq[i], __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
    return TRUE;
}
/* the layout functions work on the xkb keymap (kbdlayout.cpp) */
static inline __attribute__((always_inline)) bool kbd_log_take(unsigned *ctr, bool *last)
{
    if (__atomic_load_n(ctr, __ATOMIC_RELAXED) >= 32) return false;
    unsigned k = __atomic_add_fetch(ctr, 1, __ATOMIC_RELAXED);
    if (k > 32) return false;
    *last = (k == 32);
    return true;
}
static __attribute__((noinline, cold)) void log_map_vk(UINT c, UINT t, HANDLE hkl, UINT r)
{
    static unsigned n; bool last = false;
    if (!kbd_log_take(&n, &last)) return;
    tt_log("user32: MapVirtualKey(code=0x%X type=%u hkl=%p) -> 0x%X%s\n", c, t, hkl, r, last ? " (no more logged)" : "");
}
static __attribute__((noinline, cold)) void log_key_name_text(LONG lp, HANDLE hkl, const WCHAR *out, int copy)
{
    static unsigned n; bool last = false;
    if (!kbd_log_take(&n, &last)) return;
    char u8[64];
    int u8len = (copy > 0) ? tt_utf16_to_utf8(out, copy, u8, (int)sizeof u8 - 1) : 0;
    u8[u8len > 0 ? u8len : 0] = 0;
    tt_log("user32: GetKeyNameText(lp=0x%08lX scan=0x%02X ext=%d dc=%d hkl=%p) -> %d \"%s\"%s\n",
           (unsigned long)(uint32_t)lp, (unsigned)((lp >> 16) & 0xFF), (int)((lp >> 24) & 1), (int)((lp >> 25) & 1),
           hkl, copy, u8, last ? " (no more logged)" : "");
}
static TT_COLD_FN void log_get_kbd_layout(const char *fn, DWORD arg, HANDLE hkl, int count)
{
    static unsigned n; bool last = false;
    if (!kbd_log_take(&n, &last)) return;
    if (count >= 0)
        tt_log("user32: %s(n=%u) -> %d first=%p%s\n", fn, (unsigned)arg, count, hkl, last ? " (no more logged)" : "");
    else
        tt_log("user32: %s(tid=%u) -> %p%s\n", fn, (unsigned)arg, hkl, last ? " (no more logged)" : "");
}
static TT_COLD_FN void log_to_unicode(UINT vk, UINT scan, UINT flags, HANDLE hkl, LPWSTR buf, int ret)
{
    static unsigned n; bool last = false;
    if (!kbd_log_take(&n, &last)) return;
    HANDLE eff = hkl ? hkl : tt_user_thread_hkl();
    WCHAR ch0 = (ret != 0 && buf) ? buf[0] : 0;
    tt_log("user32: ToUnicode(vk=0x%02X scan=0x%X flags=0x%X hkl=%p) -> %d ch0=0x%04X%s\n",
           vk, scan, flags, eff, ret, (unsigned)ch0, last ? " (no more logged)" : "");
}
static UINT map_vk_ex_w(UINT c, UINT t, HANDLE l)
{
    HANDLE eff = l ? l : tt_user_thread_hkl();
    UINT r = (t == 3 /* MAPVK_VSC_TO_VK_EX */ && c == 0xE11Du) ? 0x13u /* VK_PAUSE */ :
             ((t == 3 || t == 1) && c == 0xE046u) ? 0x03u /* VK_CANCEL */ :
             (t == 4 /* MAPVK_VK_TO_VSC_EX */ && c == 0x03u /* VK_CANCEL */) ? 0xE046u : tt_kbd_map_vk(eff, c, t);
    if (!r && t == 2) tt_set_last_error(ERROR_INVALID_PARAMETER);   /* MAPVK_VK_TO_CHAR without a character, as Windows */
    if (__builtin_expect(tt_debug >= 1, 0)) log_map_vk(c, t, eff, r);
    return r;
}
static UINT map_vk_ex_a(UINT c, UINT t, HANDLE l)
{
    UINT r = map_vk_ex_w(c, t, l);
    if (t == 2 && (r & 0xFFFF) >= 0x80) {   /* MAPVK_VK_TO_CHAR: the character in the ANSI code page */
        WCHAR w = (WCHAR)r; char a[8]; BOOL lossy = FALSE;
        typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
        static void *w2m_s;
        int k = ((w2m_t)tt_cached_builtin(&w2m_s, "kernel32", "WideCharToMultiByte"))(0 /* CP_ACP */, 0, &w, 1, a, sizeof a, NULL, &lossy);
        r = (r & 0x80000000u) | (k == 1 && !lossy ? (BYTE)a[0] : 0u);
    }
    return r;
}
static WINAPI __attribute__((noinline, cold)) UINT map_vk_ex_w_slow(UINT c, UINT t, HANDLE l) { return map_vk_ex_w(c, t, l); }
static WINAPI __attribute__((noinline, cold)) UINT map_vk_ex_a_slow(UINT c, UINT t, HANDLE l) { return map_vk_ex_a(c, t, l); }
static inline UINT map_vk_fast(UINT c, UINT t, HANDLE l, bool ansi)
{
    if (__builtin_expect(!tt_debug, 1)) {
        if (t == 2 && c >= 'A' && c <= 'Z') return c;
        if (t == 3 && c == 0xE11Du) return 0x13u /* VK_PAUSE */;
        if ((t == 3 || t == 1) && c == 0xE046u) return 0x03u /* VK_CANCEL */;
        if (t == 4 && c == 0x03u) return 0xE046u;
    }
    return ansi ? map_vk_ex_a_slow(c, t, l) : map_vk_ex_w_slow(c, t, l);
}
static WINAPI TT_NOSP UINT tt_MapVirtualKeyExW(UINT c, UINT t, HANDLE l) { return map_vk_fast(c, t, l, false); }
static WINAPI TT_NOSP UINT tt_MapVirtualKeyW(UINT c, UINT t) { return map_vk_fast(c, t, NULL, false); }
static WINAPI TT_NOSP UINT tt_MapVirtualKeyA(UINT c, UINT t) { return map_vk_fast(c, t, NULL, true); }
static WINAPI TT_NOSP UINT tt_MapVirtualKeyExA(UINT c, UINT t, HANDLE l) { return map_vk_fast(c, t, l, true); }
/* GetKeyNameText: the names Windows' keyboard layouts give the keys without a character (by scan
 * code, extended keys separately), in the layout's language (English; German for de layouts); keys
 * that type a character are named by it, upper case. lParam bit 24: extended, bit 25: "don't care"
 * about left/right (Right Shift reads Shift). */
namespace {
struct key_name { BYTE scan; const char *en, *de; };
const key_name key_names[] = {
    { 0x01, "Esc", "Esc" }, { 0x0E, "Backspace", "R\xC3\xBC" "cktaste" }, { 0x0F, "Tab", "Tabulator" }, { 0x1C, "Enter", "Eingabe" },
    { 0x1D, "Ctrl", "Strg" }, { 0x2A, "Shift", "Umschalt" }, { 0x36, "Right Shift", "Umschalt rechts" }, { 0x37, "Num *", "* (Zehnertastatur)" },
    { 0x38, "Alt", "Alt" }, { 0x39, "Space", "Leer" }, { 0x3A, "Caps Lock", "Feststell" }, { 0x3B, "F1", "F1" }, { 0x3C, "F2", "F2" },
    { 0x3D, "F3", "F3" }, { 0x3E, "F4", "F4" }, { 0x3F, "F5", "F5" }, { 0x40, "F6", "F6" }, { 0x41, "F7", "F7" }, { 0x42, "F8", "F8" },
    { 0x43, "F9", "F9" }, { 0x44, "F10", "F10" }, { 0x45, "Pause", "Pause" }, { 0x46, "Scroll Lock", "Rollen" },
    { 0x47, "Num 7", "7 (Zehnertastatur)" }, { 0x48, "Num 8", "8 (Zehnertastatur)" }, { 0x49, "Num 9", "9 (Zehnertastatur)" },
    { 0x4A, "Num -", "- (Zehnertastatur)" }, { 0x4B, "Num 4", "4 (Zehnertastatur)" }, { 0x4C, "Num 5", "5 (Zehnertastatur)" },
    { 0x4D, "Num 6", "6 (Zehnertastatur)" }, { 0x4E, "Num +", "+ (Zehnertastatur)" }, { 0x4F, "Num 1", "1 (Zehnertastatur)" },
    { 0x50, "Num 2", "2 (Zehnertastatur)" }, { 0x51, "Num 3", "3 (Zehnertastatur)" }, { 0x52, "Num 0", "0 (Zehnertastatur)" },
    { 0x53, "Num Del", "Komma (Zehnertastatur)" }, { 0x54, "Sys Req", "S-Abf" }, { 0x57, "F11", "F11" }, { 0x58, "F12", "F12" },
    { 0x64, "F13", "F13" }, { 0x65, "F14", "F14" }, { 0x66, "F15", "F15" }, { 0x67, "F16", "F16" }, { 0x68, "F17", "F17" },
    { 0x69, "F18", "F18" }, { 0x6A, "F19", "F19" }, { 0x6B, "F20", "F20" }, { 0x6C, "F21", "F21" }, { 0x6D, "F22", "F22" },
    { 0x6E, "F23", "F23" }, { 0x76, "F24", "F24" }, { 0x7F, "F16", "F16" },   /* 0x7F: Win11 26100 kbdus */
};
const key_name key_names_ext[] = {
    { 0x1C, "Num Enter", "Eingabe (Zehnertastatur)" }, { 0x1D, "Right Ctrl", "Strg-Rechts" }, { 0x35, "Num /", "/ (Zehnertastatur)" },
    { 0x37, "Prnt Scrn", "Druck" }, { 0x38, "Right Alt", "Alt Gr" }, { 0x45, "Num Lock", "Num-Taste" }, { 0x46, "Break", "Untbr" },
    { 0x47, "Home", "Pos1" }, { 0x48, "Up", "Nach-oben" }, { 0x49, "Page Up", "Bild-Nach-oben" }, { 0x4B, "Left", "Nach-links" },
    { 0x4D, "Right", "Nach-rechts" }, { 0x4F, "End", "Ende" }, { 0x50, "Down", "Nach-unten" }, { 0x51, "Page Down", "Bild-Nach-unten" },
    { 0x52, "Insert", "Einfg" }, { 0x53, "Delete", "Entf" }, { 0x56, "Help", "Hilfe" }, { 0x5B, "Left Windows", "Linke Windows" },
    { 0x5C, "Right Windows", "Rechte Windows" }, { 0x5D, "Application", "Anwendung" },
};
}
static WINAPI int tt_GetKeyNameTextW(LONG lp, LPWSTR buf, int n)
{
    if (n <= 0 || !buf) return 0;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(buf, sizeof(WCHAR), &pst)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    UINT scan = (lp >> 16) & 0xFF;
    bool ext = (lp >> 24) & 1, dont_care = (lp >> 25) & 1;
    HANDLE hkl = tt_user_thread_hkl();
    bool de = ((uintptr_t)hkl & 0x3FF) == 0x07;                 /* LANG_GERMAN */
    if (dont_care) {                                            /* left and right are one key */
        if (scan == 0x36) scan = 0x2A;
        if ((scan == 0x1D || scan == 0x38) && ext) ext = false;
    }
    const char *name = nullptr;
    const key_name *t = ext ? key_names_ext : key_names;
    size_t nt = ext ? sizeof key_names_ext / sizeof *key_names_ext : sizeof key_names / sizeof *key_names;
    for (size_t i = 0; i < nt; i++) if (t[i].scan == scan) { name = de ? t[i].de : t[i].en; break; }
    WCHAR out[65]; int len = 0;
    if (name) len = tt_utf8_to_utf16(name, -1, out, 64) - 1;
    else if (!ext) {
        /* a key that types something: its character in this layout */
        UINT vk = tt_kbd_map_vk(hkl, scan, 3 /* MAPVK_VSC_TO_VK_EX */);
        UINT ch = vk ? tt_kbd_map_vk(hkl, vk, 2 /* MAPVK_VK_TO_CHAR */) & 0xFFFF : 0;
        if (ch >= 0x20) {
            auto upper = (WCHAR *(WINAPI *)(WCHAR *))TT_BL_CACHED("user32", "CharUpperW");
            out[0] = upper ? (WCHAR)(uintptr_t)upper((WCHAR *)(uintptr_t)ch) : (WCHAR)ch; len = 1;   /* Unicode case mapping: ü -> Ü */
        }
    }
    if (len < 0) len = 0;
    int copy = (!name && len == 1 && n == 1) ? 1 : (len > n - 1 ? n - 1 : len);
    if (copy < n) out[copy] = 0;
    size_t write_n = (size_t)(copy < n ? copy + 1 : copy);
    if (!tt_probe_write_range(buf, write_n * sizeof(WCHAR), &pst) || !tt_poke_copy(buf, out, write_n * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (__builtin_expect(tt_debug >= 1, 0)) log_key_name_text(lp, hkl, out, copy);
    return copy;
}
static WINAPI TT_NOSP __attribute__((noinline)) SHORT vk_scan_w(WCHAR c, HANDLE l)
{
    return tt_kbd_vk_scan(l ? l : tt_user_thread_hkl(), c);
}
static WINAPI TT_NOSP SHORT tt_VkKeyScanExW(WCHAR c, HANDLE l) { return vk_scan_w(c, l); }
static WINAPI TT_NOSP SHORT tt_VkKeyScanW(WCHAR c) { return vk_scan_w(c, NULL); }
static WINAPI TT_NOSP __attribute__((noinline)) SHORT vk_scan_a(char c, HANDLE l)
{
    WCHAR w = 0;
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    static void *m2w_s;
    if (((m2w_t)tt_cached_builtin(&m2w_s, "kernel32", "MultiByteToWideChar"))(0 /* CP_ACP */, 0, &c, 1, &w, 1) != 1) return -1;
    return tt_kbd_vk_scan(l ? l : tt_user_thread_hkl(), w);
}
static WINAPI TT_NOSP SHORT tt_VkKeyScanA(char c) { return vk_scan_a(c, NULL); }
static WINAPI TT_NOSP SHORT tt_VkKeyScanExA(char c, HANDLE l) { return vk_scan_a(c, l); }
static pthread_mutex_t thread_hkl_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::pair<uint64_t, HANDLE>> thread_hkls;
static size_t thread_hkls_n;   /* thread_hkls.size(), read without the lock: no thread has its own layout (the common case) */

static uint64_t find_live_thread_serial_kbd(DWORD tid)
{
    if (tid == 0) return tt_ensure_thread()->serial;
    uint64_t ser = 0;
    tt::ScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) {
        if (t->tid == tt_linux_id(tid) && !t->finished) { ser = t->serial; break; }
    }
    return ser;
}
bool tt_kbd_exists_raw(HANDLE hkl);
bool tt_kbd_test_set_keymap(const char *layout);

static WINAPI __attribute__((noinline, cold)) HANDLE thread_hkl_get_slow(uint64_t ser)
{
    HANDLE found = nullptr;
    {
        tt::SysvScopedLock g(thread_hkl_lock);
        for (const auto &e : thread_hkls) if (e.first == ser) { found = e.second; break; }
    }
    if (found && !tt_kbd_exists_raw(found) && !tt_imm_is_installed_hkl(found)) found = nullptr;
    return found ? found : tt_kbd_active();
}
static WINAPI TT_NOSP HANDLE thread_hkl_get(uint64_t ser)
{
    if (__builtin_expect(__atomic_load_n(&thread_hkls_n, __ATOMIC_ACQUIRE) != 0, 0))
        return thread_hkl_get_slow(ser);
    return tt_kbd_active();
}
HANDLE tt_user32::thread_hkl_of(tt_thread *t)
{
    return t ? thread_hkl_get(t->serial) : tt_kbd_active();
}
HANDLE tt_user_thread_hkl(void)
{
    return thread_hkl_get(tt_ensure_thread()->serial);
}
static WINAPI __attribute__((noinline)) void thread_hkl_set(uint64_t ser, HANDLE hkl, bool for_process);
void tt_user_set_thread_hkl(HANDLE hkl)
{
    thread_hkl_set(tt_ensure_thread()->serial, hkl, false);
}
void tt_user32::kbd_thread_exit(tt_thread *t)
{
    if (!t || !__atomic_load_n(&thread_hkls_n, __ATOMIC_ACQUIRE)) return;
    uint64_t ser = t->serial;
    tt::SysvScopedLock g(thread_hkl_lock);
    for (size_t i = 0; i < thread_hkls.size(); i++) {
        if (thread_hkls[i].first == ser) {
            thread_hkls[i] = thread_hkls.back();
            thread_hkls.pop_back();
            break;
        }
    }
    __atomic_store_n(&thread_hkls_n, thread_hkls.size(), __ATOMIC_RELEASE);
}
static WINAPI __attribute__((noinline)) void thread_hkl_set(uint64_t ser, HANDLE hkl, bool for_process)
{
    tt::SysvScopedLock g(thread_hkl_lock);
    if (for_process) {
        thread_hkls.clear();
        __atomic_store_n(&thread_hkls_n, (size_t)0, __ATOMIC_RELEASE);
        return;
    }
    for (auto &e : thread_hkls) if (e.first == ser) { e.second = hkl; return; }
    if (!tt::try_vec_grow(thread_hkls, thread_hkls.size() + 1u)) return;
    thread_hkls.push_back({ ser, hkl });
    __atomic_store_n(&thread_hkls_n, thread_hkls.size(), __ATOMIC_RELEASE);
}
static WINAPI TT_NOSP __attribute__((noinline)) HANDLE get_keyboard_layout_impl(DWORD t)
{
    uint64_t ser = find_live_thread_serial_kbd(t);
    HANDLE r = ser ? thread_hkl_get(ser) : NULL;   /* no such thread: NULL, the last error as it was (Windows) */
    if (__builtin_expect(tt_debug >= 1, 0)) log_get_kbd_layout("GetKeyboardLayout", t, r, -1);
    return r;
}
static WINAPI TT_NOSP HANDLE tt_GetKeyboardLayout(DWORD t)
{
    return get_keyboard_layout_impl(t);
}
static std::vector<std::pair<HANDLE, HANDLE>> kbd_replaced;   /* LoadKeyboardLayoutEx in-place slot replacements (under thread_hkl_lock) */

/* Called outside kbd_lock when a compositor wl_keyboard::keymap replaces layouts:
 * drop stale compositor HKLs from thread_hkls/kbd_replaced and notify the focus/active window. */
void tt_user_on_keymap_changed(HANDLE old_active, HANDLE new_active, const HANDLE *removed, int n_removed)
{
    auto is_removed = [&](HANDLE h) -> bool {
        if (!h || n_removed <= 0) return false;
        for (int i = 0; i < n_removed; i++)
            if (removed[i] == h) return !tt_kbd_exists_raw(h);
        return false;
    };
    HWND fh = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
    tt_window *f = fh ? tt_window_get(fh) : nullptr;
    if (!f) {
        HWND ah = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
        f = ah ? tt_window_get(ah) : nullptr;
    }
    HWND target_hwnd = f ? f->hwnd : nullptr;
    uint64_t fser = (f && f->thread) ? f->thread->serial : 0;
    HANDLE focus_prev = old_active, focus_now = new_active;
    {
        tt::SysvScopedLock g(thread_hkl_lock);
        if (fser) {
            for (const auto &e : thread_hkls)
                if (e.first == fser) { focus_prev = e.second; break; }
        }
        if (n_removed > 0) {
            kbd_replaced.erase(std::remove_if(kbd_replaced.begin(), kbd_replaced.end(), [&](const auto &e) {
                return is_removed(e.first) || is_removed(e.second);
            }), kbd_replaced.end());
            thread_hkls.erase(std::remove_if(thread_hkls.begin(), thread_hkls.end(), [&](const auto &e) {
                return is_removed(e.second);
            }), thread_hkls.end());
            __atomic_store_n(&thread_hkls_n, thread_hkls.size(), __ATOMIC_RELEASE);
        }
        if (fser) {
            for (const auto &e : thread_hkls)
                if (e.first == fser) { focus_now = e.second; break; }
        }
    }
    if (target_hwnd && focus_now && focus_now != focus_prev) {
        tt_window *post_w = tt_window_get(target_hwnd);
        if (post_w && post_w->thread)
            queue_post(post_w->thread, post_w->hwnd, 0x0051 /* WM_INPUTLANGCHANGE */, 0, (LPARAM)focus_now);
    }
}

static WINAPI BOOL tt_TitaniaTestSetKeymap(LPCSTR layout)
{
    if (!test_hooks_on() || !layout) return FALSE;
    std::string buf;
    if (!tt_peek_guest_astr(layout, buf, false) || buf.empty() || buf.size() >= 64) return FALSE;
    return tt_kbd_test_set_keymap(buf.c_str()) ? TRUE : FALSE;
}
static int kbd_list_raw_all(HANDLE *sbo, size_t sbo_cap, std::vector<HANDLE> &ov, HANDLE **out_ptr)
{
    int cap = tt_kbd_list(0, nullptr);
    if (cap <= 0) { *out_ptr = sbo; return 0; }
    for (;;) {
        HANDLE *dst = sbo;
        if ((size_t)cap > sbo_cap) {
            if (!tt::try_vec_grow(ov, (size_t)cap)) { *out_ptr = nullptr; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return -1; }
            ov.resize((size_t)cap);
            dst = ov.data();
        }
        int got = tt_kbd_list(cap, dst);
        if (got < cap) { *out_ptr = dst; return got; }
        int latest = tt_kbd_list(0, nullptr);
        if (latest <= cap) { *out_ptr = dst; return got; }
        cap = latest;
    }
}
static WINAPI __attribute__((noinline)) int kbd_list_effective(int n, HANDLE *out, bool probe_guest = true)
{
    HANDLE raw_sbo[32];
    std::vector<HANDLE> raw_ov;
    HANDLE *raw = nullptr;
    int raw_n = kbd_list_raw_all(raw_sbo, 32, raw_ov, &raw);
    if (raw_n < 0) return 0;
    tt::guest_array<HANDLE, 32> eff((size_t)raw_n);
    if (raw_n > 0 && !eff.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    int eff_n = 0;
    {
        tt::SysvScopedLock g(thread_hkl_lock);
        for (int i = 0; i < raw_n; i++) {
            HANDLE h = raw[i];
            for (const auto &p : kbd_replaced) {
                if (p.first == h) { h = p.second; break; }
            }
            bool dup = false;
            for (int j = 0; j < eff_n; j++) if (eff.p[j] == h) { dup = true; break; }
            if (!dup) eff.p[eff_n++] = h;
        }
    }
    if (n == 0 || !out) return eff_n;
    if (n < 0) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    int copy_n = std::min(n, eff_n);
    if (copy_n > 0) {
        size_t bytes = (size_t)copy_n * sizeof(HANDLE);
        if (probe_guest) {
            NTSTATUS pst = 0;
            if (!tt_probe_write_range(out, bytes, &pst) || !tt_poke_copy(out, eff.p, bytes)) {
                tt_set_last_error(ERROR_NOACCESS);
                return 0;
            }
        } else {
            memcpy(out, eff.p, bytes);
        }
    }
    return copy_n;
}
static WINAPI TT_NOSP int tt_GetKeyboardLayoutList(int n, HANDLE *l)
{
    int r = kbd_list_effective(n, l);
    if (__builtin_expect(tt_debug >= 1, 0)) {
        HANDLE h0 = NULL;
        if (r > 0 && n > 0 && l) tt_peek_copy(&h0, l, sizeof h0);
        log_get_kbd_layout("GetKeyboardLayoutList", (DWORD)n, h0, r);
    }
    return r;
}
extern "C" {
WINAPI bool tt_imm_is_installed_hkl_ms(HANDLE hkl);
WINAPI void tt_imm_on_layout_activated_ms(HANDLE old_hkl, HANDLE new_hkl);
}
/* the focus window hears about a new layout (WM_INPUTLANGCHANGE: charset, HKL) */
static WINAPI __attribute__((noinline)) void layout_changed(HANDLE hkl)
{
    tt_window *f = tt_window_get(focus_hwnd);
    if (!f) f = tt_window_get(active_hwnd);
    if (!f) return;
    if (f->thread == ensure_thread_ms()) send_message(f->hwnd, 0x0051 /* WM_INPUTLANGCHANGE */, 0, (LPARAM)hkl);
    else queue_post(f->thread, f->hwnd, 0x0051, 0, (LPARAM)hkl);
}
static WINAPI TT_NOSP HANDLE tt_ActivateKeyboardLayout(HANDLE l, UINT f)
{
    uint64_t ser = ensure_thread_ms()->serial;
    HANDLE prev = thread_hkl_get(ser);
    bool for_proc = (f & 0x00000100 /* KLF_SETFORPROCESS */) != 0;
    HANDLE now = tt_imm_is_installed_hkl_ms(l) ? l : tt_kbd_resolve(l, prev, for_proc);
    if (!now) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    thread_hkl_set(ser, now, for_proc);
    if (now != prev) {
        tt_imm_on_layout_activated_ms(prev, now);
        layout_changed(now);
    }
    return prev;
}
static WINAPI HANDLE tt_LoadKeyboardLayoutW(LPCWSTR n, UINT f)
{
    size_t len = 0;
    if (!n || !tt_safe_wcsnlen(n, 16, &len)) { tt_set_last_error(ERROR_NOACCESS); return NULL; }
    if (len >= 16) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    uint64_t ser = tt_ensure_thread()->serial;
    HANDLE prev = thread_hkl_get(ser);
    bool activate = (f & 0x1 /* KLF_ACTIVATE */) != 0;
    bool for_proc = (f & 0x00000100 /* KLF_SETFORPROCESS */) != 0;
    /* Only update global active_hkl inside kbdlayout.cpp when KLF_SETFORPROCESS is also set;
     * plain KLF_ACTIVATE sets the calling thread's HKL without clobbering other threads. */
    HANDLE h = tt_kbd_load(n, (activate && for_proc) ? f : (f & ~0x1u));
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    {
        tt::SysvScopedLock g(thread_hkl_lock);
        kbd_replaced.erase(std::remove_if(kbd_replaced.begin(), kbd_replaced.end(), [&](const auto &e) {
            return e.first == h;
        }), kbd_replaced.end());
    }
    if (activate) {
        thread_hkl_set(ser, h, for_proc);
        if (h != prev) {
            tt_imm_on_layout_activated(prev, h);
            layout_changed(h);
        }
    }
    return h;
}
HANDLE tt_user32::load_keyboard_layout_ex_impl(HANDLE hkl, LPCWSTR klid, UINT flags)
{
    if (!hkl) return NULL;   /* Win11: NULL hkl to replace fails immediately (input.c:6556) */
    int cur_cap = kbd_list_effective(0, nullptr, false);
    if (cur_cap <= 0) return NULL;
    HANDLE cur_sbo[32];
    std::vector<HANDLE> cur_ov;
    HANDLE *cur_list = cur_sbo;
    int cur_n = 0;
    for (;;) {
        if (cur_cap > 32) {
            if (!tt::try_vec_grow(cur_ov, (size_t)cur_cap)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
            cur_ov.resize((size_t)cur_cap);
            cur_list = cur_ov.data();
        } else {
            cur_list = cur_sbo;
        }
        cur_n = kbd_list_effective(cur_cap, cur_list, false);
        if (cur_n < cur_cap) break;
        int latest = kbd_list_effective(0, nullptr, false);
        if (latest <= cur_cap) break;
        cur_cap = latest;
    }
    int slot = -1;
    for (int i = 0; i < cur_n; i++) if (cur_list[i] == hkl) { slot = i; break; }
    if (slot < 0) return NULL;
    HANDLE nh = tt_LoadKeyboardLayoutW(klid, flags);
    if (!nh) return NULL;
    if (nh != hkl) {
        tt_imm_unload_hkl(hkl);
        tt_kbd_unload(hkl);
        /* Only record an in-place replacement in kbd_replaced when hkl stays in tt_kbd_list
         * (e.g. compositor-owned layouts that cannot be unloaded); dynamic layouts are gone. */
        HANDLE raw_sbo[32];
        std::vector<HANDLE> raw_ov;
        HANDLE *raw = nullptr;
        int raw_n = kbd_list_raw_all(raw_sbo, 32, raw_ov, &raw);
        bool still_present = false;
        for (int i = 0; i < raw_n; i++) if (raw[i] == hkl) { still_present = true; break; }
        tt::SysvScopedLock g(thread_hkl_lock);
        bool updated = false;
        for (auto it = kbd_replaced.begin(); it != kbd_replaced.end(); ) {
            if (it->second == hkl) {
                updated = true;
                if (it->first == nh) it = kbd_replaced.erase(it);
                else { it->second = nh; ++it; }
            } else {
                ++it;
            }
        }
        if (!updated && still_present && tt::try_vec_grow(kbd_replaced, kbd_replaced.size() + 1u))
            kbd_replaced.push_back({ hkl, nh });
        for (auto &e : thread_hkls) if (e.second == hkl) e.second = nh;
    }
    return nh;
}
static WINAPI HANDLE tt_LoadKeyboardLayoutA(LPCSTR n, UINT f)
{
    if (!n) { tt_set_last_error(ERROR_NOACCESS); return NULL; }
    WCHAR w[16];
    size_t len = 0;
    for (; len < 16; len++) {
        unsigned char ch = 0;
        if (!tt_peek_copy(&ch, n + len, 1)) { tt_set_last_error(ERROR_NOACCESS); return NULL; }
        w[len] = (WCHAR)ch;
        if (ch == 0) break;
    }
    if (len >= 16) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    return tt_LoadKeyboardLayoutW(w, f);
}
static WINAPI BOOL tt_UnloadKeyboardLayout(HANDLE l)
{
    bool ok = tt_imm_unload_hkl(l) || tt_kbd_unload(l);
    if (!ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock g(thread_hkl_lock);
    kbd_replaced.erase(std::remove_if(kbd_replaced.begin(), kbd_replaced.end(), [&](const auto &e) {
        return e.first == l || e.second == l;
    }), kbd_replaced.end());
    thread_hkls.erase(std::remove_if(thread_hkls.begin(), thread_hkls.end(), [&](const auto &e) {
        return e.second == l;
    }), thread_hkls.end());
    __atomic_store_n(&thread_hkls_n, thread_hkls.size(), __ATOMIC_RELEASE);
    return TRUE;
}
/* ToUnicode keeps its own dead key state (Windows: the thread's, shared with TranslateMessage; here
 * the characters of real keys are worked out when the key comes, with the input path's own state,
 * so a program calling ToUnicode on WM_KEYDOWN sees the dead key exactly once; TranslateMessage uses
 * this state only for key messages a program made itself). flags & 4: do not change that state. */
static __thread WCHAR tu_dead;
static WINAPI __attribute__((noinline)) int to_unicode_ex_core(UINT vk, UINT scan, const BYTE *st, LPWSTR buf, int n, UINT flags, HANDLE l, bool probe_guest)
{
    if (n <= 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }   /* no room at all (Windows) */
    if (!st || !buf) return 0;
    NTSTATUS pst = 0;
    BYTE st_snap[256];
    if (probe_guest) {
        if (!tt_probe_read_range(st, 256, &pst) || !tt_peek_copy(st_snap, st, 256) || !tt_probe_write_range(buf, sizeof(WCHAR), &pst)) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        st = st_snap;
    }
    auto write_buf = [&](const WCHAR *src, int cnt) -> bool {
        if (!probe_guest) { memcpy(buf, src, (size_t)cnt * sizeof(WCHAR)); return true; }
        if (!tt_probe_write_range(buf, (size_t)cnt * sizeof(WCHAR), &pst) || !tt_poke_copy(buf, src, (size_t)cnt * sizeof(WCHAR))) {
            tt_set_last_error(ERROR_NOACCESS);
            return false;
        }
        return true;
    };
    const WCHAR nul = 0;
    if (scan & 0x8000) { write_buf(&nul, 1); return 0; }   /* a key release */
    WCHAR c[2], out[4]; bool dead = false;
    int k = tt_kbd_vk_chars(l ? l : tt_user_thread_hkl(), vk, st, c, &dead), m = 0;
    if (k <= 0) { write_buf(&nul, 1); return 0; }
    bool keep = flags & 4;
    if (dead && !tu_dead) {
        WCHAR tmp[2] = { c[0], 0 };
        int wr = n > 1 ? 2 : 1;
        if (!write_buf(tmp, wr)) return 0;
        if (!keep) tu_dead = c[0];
        return -1;
    }
    bool clear_dead = false;
    if (tu_dead) {
        WCHAR comp = !dead && k == 1 ? tt_kbd_compose(tu_dead, c[0]) : 0;
        if (comp) out[m++] = comp;
        else { out[m++] = tu_dead; for (int i = 0; i < k; i++) out[m++] = c[i]; }
        if (!keep) clear_dead = true;
    } else for (int i = 0; i < k; i++) out[m++] = c[i];
    int w = m < n ? m : n;
    int wr = w < n ? w + 1 : w;
    if (w < n) out[w] = 0;
    if (!write_buf(out, wr)) return 0;
    if (clear_dead) tu_dead = 0;
    return w;
}
int tt_user32::to_unicode_ex_impl(UINT vk, UINT scan, const BYTE *st, LPWSTR buf, int n, UINT flags, HANDLE l)
{
    return to_unicode_ex_core(vk, scan, st, buf, n, flags, l, false);
}
WINAPI TT_NOSP int tt_user32::tt_ToUnicodeEx(UINT vk, UINT scan, const BYTE *st, LPWSTR buf, int n, UINT flags, HANDLE l)
{
    int r = to_unicode_ex_core(vk, scan, st, buf, n, flags, l, true);
    if (__builtin_expect(tt_debug >= 1, 0)) log_to_unicode(vk, scan, flags, l, buf, r);
    return r;
}
static WINAPI TT_NOSP int tt_ToUnicode(UINT vk, UINT scan, const BYTE *st, LPWSTR buf, int n, UINT f) { return tt_ToUnicodeEx(vk, scan, st, buf, n, f, NULL); }

/* Session-wide ClipCursor & cursor position shared across processes in the same prefix/PID namespace.
 * Cursor uses a single atomic 64-bit packed word + monotonic cur_seq (wait-free, SIGKILL-proof).
 * ClipCursor uses a 2-slot ping-pong buffer + monotonic clip_gen with dead-PID lock steal (wait-free readers,
 * SIGKILL-proof writers). Initialization is serialized by F_OFD_SETLKW (auto-released by kernel on SIGKILL). */
struct shm_clip_slot {
    uint32_t active;   /* 0 = inactive, else owner PID (always > 0) */
    int32_t  left, top, right, bottom;
};
static_assert(sizeof(shm_clip_slot) == 20, "fixed 32/64-bit shm_clip_slot layout");

static constexpr int SHM_WATCH_SLOTS = 64;
static constexpr int SHM_WATCH_KINDS = 5;   /* 0=RAW_MOUSE, 1=RAW_KBD, 2=LL_KBD, 3=LL_MOUSE, 4=HOTKEY */

struct shm_input_state {
    alignas(8) uint64_t cookie;
    alignas(8) uint64_t cur_xy;
    uint32_t cur_seq;
    uint32_t clip_gen;
    uint32_t clip_lock_pid;
    uint32_t pad;
    shm_clip_slot clip_slots[2];
    alignas(8) uint64_t fg_packed;                 /* (pid << 32) | (uint32_t)hwnd of active foreground window */
    uint32_t key_down_pid[256];                    /* 0 = up; nonzero = pid of process holding vk down */
    uint8_t  key_pressed[256];                     /* 1 = pressed since last GetAsyncKeyState (Win11 global bit) */
    alignas(8) uint64_t watch_mask[SHM_WATCH_KINDS];   /* bit i set iff watch_pid[i] watches kind */
    uint32_t watch_pid[SHM_WATCH_SLOTS];               /* 0 = free, 0xFFFFFFFFu = reclaiming, else pid */
    uint32_t watch_overflow[SHM_WATCH_KINDS];          /* fallback count if all 64 slots are live */
    uint32_t watch_pad;
    alignas(8) int64_t tray_menu_until_ns;             /* CLOCK_MONOTONIC deadline (ns) after SNI ContextMenu */
    alignas(8) int64_t tray_tok_until_ns;              /* CLOCK_MONOTONIC deadline (ns) for SNI activation token */
    uint32_t tray_tok_seq;                             /* seqlock: odd while writing, even (>0) when stable */
    uint32_t tray_tok_claimed;                         /* matches tray_tok_seq once consumed or expired */
    uint32_t tray_tok_lock_pid;                        /* writer lock pid (crash-reclaimable via ESRCH) */
    uint32_t tray_tok_len;                             /* byte length (< 512) */
    uint8_t  tray_tok[512];                            /* NUL-terminated xdg_activation_v1 token */
};
static_assert(sizeof(shm_input_state) == 2224 && offsetof(shm_input_state, cur_xy) == 8 &&
              offsetof(shm_input_state, clip_slots) == 32 && offsetof(shm_input_state, fg_packed) == 72 &&
              offsetof(shm_input_state, key_down_pid) == 80 && offsetof(shm_input_state, key_pressed) == 1104 &&
              offsetof(shm_input_state, watch_mask) == 1360 && offsetof(shm_input_state, tray_menu_until_ns) == 1680 &&
              offsetof(shm_input_state, tray_tok_until_ns) == 1688 && offsetof(shm_input_state, tray_tok) == 1712,
              "fixed 32/64-bit shm_input_state layout");
static shm_input_state shm_inp_fallback;
static int shm_inp_fd = -1;
static pthread_once_t shm_inp_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t shm_clip_write_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t shm_tray_tok_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t shm_watch_lock = PTHREAD_MUTEX_INITIALIZER;
static int my_watch_slot = -1;
static uint32_t my_watch_flags;
static uint32_t my_watch_overflow;
alignas(8) static uint64_t my_watch_bit;
static bool shm_exit_registered;
static uint32_t local_cur_seq;

static void shm_inp_atexit(void)
{
    shm_input_state *t = __atomic_load_n(&shm_inp_ptr, __ATOMIC_ACQUIRE);
    if (!t || t == &shm_inp_fallback) return;
    uint32_t me = tt_self_pid();
    for (int i = 0; i < 256; i++) {
        uint32_t exp = me;
        __atomic_compare_exchange_n(&t->key_down_pid[i], &exp, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }
    uint64_t fg = __atomic_load_n(&t->fg_packed, __ATOMIC_ACQUIRE);
    if ((uint32_t)(fg >> 32) == me)
        __atomic_compare_exchange_n(&t->fg_packed, &fg, 0ull, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    tt::SysvScopedLock wl(shm_watch_lock);
    if (my_watch_slot >= 0) {
        uint64_t bit = 1ull << my_watch_slot;
        for (int k = 0; k < SHM_WATCH_KINDS; k++)
            __atomic_and_fetch(&t->watch_mask[k], ~bit, __ATOMIC_RELEASE);
        uint32_t exp = me;
        __atomic_compare_exchange_n(&t->watch_pid[my_watch_slot], &exp, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        my_watch_slot = -1;
        __atomic_store_n(&my_watch_bit, 0ull, __ATOMIC_RELEASE);
    }
    for (int k = 0; k < SHM_WATCH_KINDS; k++) {
        if (my_watch_overflow & (1u << k))
            __atomic_sub_fetch(&t->watch_overflow[k], 1u, __ATOMIC_RELEASE);
    }
    my_watch_overflow = 0;
    my_watch_flags = 0;
}

static void shm_inp_init_once(void)
{
    char name[96];
    uint64_t cookie = 0;
    int fd = tt_session_shm_name(name, sizeof name, "u32input5", &cookie) ? tt_session_shm_open(name) : -1;
    if (fd < 0) { __atomic_store_n(&shm_inp_ptr, &shm_inp_fallback, __ATOMIC_RELEASE); return; }
    if (!tt_fd_fill(fd, sizeof(shm_input_state))) { close(fd); __atomic_store_n(&shm_inp_ptr, &shm_inp_fallback, __ATOMIC_RELEASE); return; }
    void *p = tt::mmap_unflocked(fd, sizeof(shm_input_state), PROT_READ | PROT_WRITE);
    if (p == MAP_FAILED) { close(fd); __atomic_store_n(&shm_inp_ptr, &shm_inp_fallback, __ATOMIC_RELEASE); return; }
    shm_input_state *t = (shm_input_state *)p;
    /* Take an independent OFD lock (separate from tt_session_shm_open's flock(LOCK_SH)):
     * non-blocking F_WRLCK succeeds iff no other live process holds u32input5 open in this
     * prefix, letting us clear stale cursor/ClipCursor state from dead sessions before
     * downgrading to a persistent F_RDLCK for the process's lifetime. */
    if (tt_byte_lock(fd, 0, F_WRLCK)) {
        memset((char *)t + sizeof(uint64_t), 0, sizeof(shm_input_state) - sizeof(uint64_t));
        __atomic_store_n(&t->cookie, cookie, __ATOMIC_RELEASE);
        if (!tt_byte_lock(fd, 0, F_RDLCK)) {
            tt_byte_lock(fd, 0, F_UNLCK);
            munmap(p, sizeof(shm_input_state));
            close(fd);
            __atomic_store_n(&shm_inp_ptr, &shm_inp_fallback, __ATOMIC_RELEASE);
            return;
        }
    } else if (errno == EAGAIN || errno == EACCES) {
        if (!tt_byte_lock_wait(fd, 0, F_RDLCK) || __atomic_load_n(&t->cookie, __ATOMIC_ACQUIRE) != cookie) {
            munmap(p, sizeof(shm_input_state));
            close(fd);
            __atomic_store_n(&shm_inp_ptr, &shm_inp_fallback, __ATOMIC_RELEASE);
            return;
        }
    } else if (__atomic_load_n(&t->cookie, __ATOMIC_ACQUIRE) != cookie) {
        memset((char *)t + sizeof(uint64_t), 0, sizeof(shm_input_state) - sizeof(uint64_t));
        __atomic_store_n(&t->cookie, cookie, __ATOMIC_RELEASE);
    }
    shm_inp_fd = fd; /* pin fd open for process lifetime so LOCK_SH + F_RDLCK protect the table */
    __atomic_store_n(&shm_inp_ptr, t, __ATOMIC_RELEASE);
    if (!shm_exit_registered) { shm_exit_registered = true; atexit(shm_inp_atexit); }
}
static WINAPI __attribute__((noinline, cold)) shm_input_state *shm_inp_get_slow(void)
{
    pthread_once(&shm_inp_once, shm_inp_init_once);
    return __atomic_load_n(&shm_inp_ptr, __ATOMIC_ACQUIRE);
}
static WINAPI inline __attribute__((always_inline)) shm_input_state *shm_inp_get(void)
{
    shm_input_state *t = __atomic_load_n(&shm_inp_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!t, 0)) t = shm_inp_get_slow();
    return t == &shm_inp_fallback ? nullptr : t;
}
static inline uint64_t shm_mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
/* Cross-process SHM PID spinlock with TTAS pre-check, short calibrated pause spin, brief yield,
 * 50 us nanosleep backoff, and >= 15 ms rate-limited kill(owner, 0) stale-owner reclamation. */
static bool shm_pid_lock_acquire(uint32_t *lock_pid, uint32_t my_pid)
{
    uint32_t z = 0;
    if (__builtin_expect(__atomic_compare_exchange_n(lock_pid, &z, my_pid, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED), 1))
        return true;

    int spin = tt_wait_spin_budget();
    if (spin > 32) spin = 32;
    for (int i = 0; i < spin; i++) {
        if (__atomic_load_n(lock_pid, __ATOMIC_RELAXED) == 0u) {
            z = 0;
            if (__atomic_compare_exchange_n(lock_pid, &z, my_pid, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                return true;
        }
        __builtin_ia32_pause();
    }

    for (int y = 0; y < 4; y++) {
        if (__atomic_load_n(lock_pid, __ATOMIC_RELAXED) == 0u) {
            z = 0;
            if (__atomic_compare_exchange_n(lock_pid, &z, my_pid, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                return true;
        }
        sched_yield();
    }

    int saved_errno = errno;
    uint64_t deadline = shm_mono_ns() + 500000000ull; /* 500 ms bound under oversubscription */
    uint64_t next_probe = 0;
    bool locked = false;
    for (;;) {
        uint32_t owner = __atomic_load_n(lock_pid, __ATOMIC_ACQUIRE);
        if (owner == 0u) {
            z = 0;
            if (__atomic_compare_exchange_n(lock_pid, &z, my_pid, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                locked = true;
                break;
            }
            continue;
        }
        uint64_t now = shm_mono_ns();
        if (owner != my_pid && now >= next_probe) {
            next_probe = now + 15000000ull; /* >= 15 ms between liveness syscalls */
            if (kill((pid_t)owner, 0) != 0 && errno == ESRCH) {
                uint32_t stale = owner;
                if (__atomic_compare_exchange_n(lock_pid, &stale, my_pid, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                    locked = true;
                    break;
                }
                continue;
            }
        }
        if (now >= deadline) break;
        struct timespec req = { 0, 50000 }; /* 50 us backoff */
        nanosleep(&req, nullptr);
    }
    errno = saved_errno;
    return locked;
}
static void shm_clip_write(bool active, const RECT &r, uint32_t only_if_owner = 0)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return;
    tt::SysvScopedLock cl(shm_clip_write_lock);
    uint32_t my_pid = tt_self_pid();
    bool locked = shm_pid_lock_acquire(&t->clip_lock_pid, my_pid);
    if (locked) {
        uint32_t cur = __atomic_load_n(&t->clip_gen, __ATOMIC_RELAXED);
        if (!only_if_owner || __atomic_load_n(&t->clip_slots[cur & 1u].active, __ATOMIC_RELAXED) == only_if_owner) {
            uint32_t next = cur + 1u;
            shm_clip_slot &slot = t->clip_slots[next & 1u];
            __atomic_store_n(&slot.active, active ? my_pid : 0u, __ATOMIC_RELAXED);
            __atomic_store_n(&slot.left, (int32_t)r.left, __ATOMIC_RELAXED);
            __atomic_store_n(&slot.top, (int32_t)r.top, __ATOMIC_RELAXED);
            __atomic_store_n(&slot.right, (int32_t)r.right, __ATOMIC_RELAXED);
            __atomic_store_n(&slot.bottom, (int32_t)r.bottom, __ATOMIC_RELAXED);
            __atomic_store_n(&t->clip_gen, next, __ATOMIC_RELEASE);
        }
        __atomic_store_n(&t->clip_lock_pid, 0u, __ATOMIC_RELEASE);
    }
}
static WINAPI bool shm_clip_read(bool *out_active, RECT *out_rect)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return false;
    for (int tries = 0; tries < 64; tries++) {
        uint32_t g1 = __atomic_load_n(&t->clip_gen, __ATOMIC_ACQUIRE);
        const shm_clip_slot &slot = t->clip_slots[g1 & 1u];
        uint32_t act = __atomic_load_n(&slot.active, __ATOMIC_RELAXED);
        RECT r = {
            (LONG)__atomic_load_n(&slot.left, __ATOMIC_RELAXED),
            (LONG)__atomic_load_n(&slot.top, __ATOMIC_RELAXED),
            (LONG)__atomic_load_n(&slot.right, __ATOMIC_RELAXED),
            (LONG)__atomic_load_n(&slot.bottom, __ATOMIC_RELAXED),
        };
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t g2 = __atomic_load_n(&t->clip_gen, __ATOMIC_RELAXED);
        if (g1 == g2) { *out_active = (act != 0); *out_rect = r; return true; }
    }
    return false;
}
static WINAPI bool shm_clip_matches(bool active, const RECT &r, uint32_t want_owner)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return true;
    for (int tries = 0; tries < 4; tries++) {
        uint32_t g1 = __atomic_load_n(&t->clip_gen, __ATOMIC_ACQUIRE);
        const shm_clip_slot &slot = t->clip_slots[g1 & 1u];
        uint32_t act = __atomic_load_n(&slot.active, __ATOMIC_RELAXED);
        LONG l = (LONG)__atomic_load_n(&slot.left, __ATOMIC_RELAXED);
        LONG tp = (LONG)__atomic_load_n(&slot.top, __ATOMIC_RELAXED);
        LONG ri = (LONG)__atomic_load_n(&slot.right, __ATOMIC_RELAXED);
        LONG b = (LONG)__atomic_load_n(&slot.bottom, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (g1 == __atomic_load_n(&t->clip_gen, __ATOMIC_RELAXED))
            return active ? ((want_owner ? act == want_owner : act != 0) && l == r.left && tp == r.top && ri == r.right && b == r.bottom) : (act == 0);
    }
    return false;
}
static void shm_clip_sync_local(void)
{
    bool shm_ca = false;
    RECT shm_cr = {};
    if (!shm_clip_read(&shm_ca, &shm_cr)) return;
    tt::SysvScopedLock il(input_state_lock);
    bool clip_diff = (clip_active != shm_ca) || (shm_ca && memcmp(&clip_rect, &shm_cr, sizeof shm_cr) != 0);
    clip_active = shm_ca;
    if (shm_ca) {
        clip_rect = shm_cr;
        __atomic_store_n(&g_clip_null_ok, false, __ATOMIC_RELEASE);
    }
    if (clip_diff) clip_caches_invalidate_locked();
}
static void shm_cur_write(LONG x, LONG y)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return;
    uint64_t packed = ((uint64_t)(uint32_t)y << 32) | (uint32_t)x;
    __atomic_store_n(&t->cur_xy, packed, __ATOMIC_RELEASE);
    uint32_t next = __atomic_add_fetch(&t->cur_seq, 1u, __ATOMIC_RELEASE);
    if (next == 0) next = __atomic_add_fetch(&t->cur_seq, 1u, __ATOMIC_RELEASE); /* reserve 0 for never-written */
    __atomic_store_n(&local_cur_seq, next, __ATOMIC_RELEASE);
}
static inline WINAPI bool shm_cur_in_sync(void)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return true;
    uint32_t s = __atomic_load_n(&t->cur_seq, __ATOMIC_ACQUIRE);
    return s != 0 && s == __atomic_load_n(&local_cur_seq, __ATOMIC_ACQUIRE);
}
static inline WINAPI bool shm_cur_matches(LONG x, LONG y)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return true;
    uint32_t s = __atomic_load_n(&t->cur_seq, __ATOMIC_ACQUIRE);
    if (s == 0 || s != __atomic_load_n(&local_cur_seq, __ATOMIC_ACQUIRE)) return false;
    uint64_t packed = ((uint64_t)(uint32_t)y << 32) | (uint32_t)x;
    return __atomic_load_n(&t->cur_xy, __ATOMIC_ACQUIRE) == packed;
}
static POINT shm_cur_sync_local(void)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return cursor_pos_get();
    uint32_t s = __atomic_load_n(&t->cur_seq, __ATOMIC_ACQUIRE);
    uint32_t lseq = __atomic_load_n(&local_cur_seq, __ATOMIC_ACQUIRE);
    if (s == 0 || s == lseq) return cursor_pos_get();
    uint64_t packed = __atomic_load_n(&t->cur_xy, __ATOMIC_ACQUIRE);
    LONG x = (LONG)(int32_t)(uint32_t)packed;
    LONG y = (LONG)(int32_t)(uint32_t)(packed >> 32);
    {
        tt::SysvScopedLock il(input_state_lock);
        vcur_x = (double)x; vcur_y = (double)y;
        cursor_pos_store(x, y);
        __atomic_store_n(&local_cur_seq, s, __ATOMIC_RELEASE);
    }
    return POINT{ x, y };
}
extern "C" {
void tt_shm_cursor_publish(LONG x, LONG y) { shm_cur_write(x, y); }
void tt_shm_cursor_sync(POINT *out) { *out = shm_cur_sync_local(); }
void tt_shm_clip_sync(void) { shm_clip_sync_local(); }
void tt_shm_ensure_init(void) { (void)shm_inp_get(); }

void tt_shm_fg_publish(uint32_t pid, uint32_t hwnd)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return;
    uint64_t v = pid && hwnd ? (((uint64_t)pid << 32) | hwnd) : 0ull;
    __atomic_store_n(&t->fg_packed, v, __ATOMIC_RELEASE);
}
uint64_t tt_shm_fg_read(void)
{
    shm_input_state *t = shm_inp_get();
    return t ? __atomic_load_n(&t->fg_packed, __ATOMIC_ACQUIRE) : 0ull;
}
void tt_shm_fg_clear_if(uint64_t expected)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return;
    uint64_t exp = expected;
    __atomic_compare_exchange_n(&t->fg_packed, &exp, 0ull, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}
void tt_shm_tray_menu_publish(int64_t until_ns)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return;
    int64_t cur = __atomic_load_n(&t->tray_menu_until_ns, __ATOMIC_RELAXED);
    while (until_ns > cur) {
        if (__atomic_compare_exchange_n(&t->tray_menu_until_ns, &cur, until_ns, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED))
            break;
    }
}
int64_t tt_shm_tray_menu_read(void)
{
    shm_input_state *t = shm_inp_get();
    return t ? __atomic_load_n(&t->tray_menu_until_ns, __ATOMIC_ACQUIRE) : 0;
}
bool tt_shm_tray_token_publish(const char *tok, size_t len, int64_t until_ns)
{
    if (!tok || len == 0 || len >= sizeof(((shm_input_state *)0)->tray_tok)) return false;
    shm_input_state *t = shm_inp_get();
    if (!t) return false;
    tt::SysvScopedLock tl(shm_tray_tok_lock);
    uint32_t my_pid = tt_self_pid();
    bool locked = shm_pid_lock_acquire(&t->tray_tok_lock_pid, my_pid);
    if (locked) {
        uint32_t cur = __atomic_load_n(&t->tray_tok_seq, __ATOMIC_RELAXED);
        uint32_t odd = (cur & 1u) ? cur : (cur + 1u);
        if (!(cur & 1u)) __atomic_store_n(&t->tray_tok_seq, odd, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        __atomic_store_n(&t->tray_tok_until_ns, until_ns, __ATOMIC_RELAXED);
        __atomic_store_n(&t->tray_tok_len, (uint32_t)len, __ATOMIC_RELAXED);
        for (size_t i = 0; i < len; i++) __atomic_store_n(&t->tray_tok[i], (uint8_t)tok[i], __ATOMIC_RELAXED);
        __atomic_store_n(&t->tray_tok[len], (uint8_t)0, __ATOMIC_RELAXED);
        uint32_t even = odd + 1u;
        if (even == 0) even = 2u;
        __atomic_store_n(&t->tray_tok_seq, even, __ATOMIC_RELEASE);
        __atomic_store_n(&t->tray_tok_lock_pid, 0u, __ATOMIC_RELEASE);
    }
    return locked;
}
bool tt_shm_tray_token_peek(int64_t now_ns)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return false;
    for (int tries = 0; tries < 64; tries++) {
        uint32_t s1 = __atomic_load_n(&t->tray_tok_seq, __ATOMIC_ACQUIRE);
        if (s1 == 0) return false;
        if (s1 & 1u) { sched_yield(); continue; }
        uint32_t cl = __atomic_load_n(&t->tray_tok_claimed, __ATOMIC_ACQUIRE);
        if ((int32_t)(s1 - cl) <= 0) return false;
        int64_t until = __atomic_load_n(&t->tray_tok_until_ns, __ATOMIC_RELAXED);
        uint32_t len = __atomic_load_n(&t->tray_tok_len, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (s1 == __atomic_load_n(&t->tray_tok_seq, __ATOMIC_RELAXED))
            return until > 0 && now_ns <= until && len > 0 && len < sizeof(t->tray_tok);
    }
    return false;
}
bool tt_shm_tray_token_take(char *out, size_t cap, int64_t now_ns)
{
    if (!out || cap < 2) return false;
    shm_input_state *t = shm_inp_get();
    if (!t) return false;
    char tmp[sizeof(t->tray_tok)];
    for (int tries = 0; tries < 64; tries++) {
        uint32_t s1 = __atomic_load_n(&t->tray_tok_seq, __ATOMIC_ACQUIRE);
        if (s1 == 0) return false;
        if (s1 & 1u) { sched_yield(); continue; }
        uint32_t cl = __atomic_load_n(&t->tray_tok_claimed, __ATOMIC_ACQUIRE);
        if ((int32_t)(s1 - cl) <= 0) return false;
        int64_t until = __atomic_load_n(&t->tray_tok_until_ns, __ATOMIC_RELAXED);
        uint32_t len = __atomic_load_n(&t->tray_tok_len, __ATOMIC_RELAXED);
        bool ok = until > 0 && now_ns <= until && len > 0 && len < sizeof(t->tray_tok) && len < cap;
        if (ok) {
            for (uint32_t i = 0; i < len; i++) tmp[i] = (char)__atomic_load_n(&t->tray_tok[i], __ATOMIC_RELAXED);
            tmp[len] = '\0';
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (s1 != __atomic_load_n(&t->tray_tok_seq, __ATOMIC_RELAXED)) continue;
        if (!ok) return false;
        uint32_t exp = cl;
        while ((int32_t)(s1 - exp) > 0) {
            if (__atomic_compare_exchange_n(&t->tray_tok_claimed, &exp, s1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                memcpy(out, tmp, len + 1);
                return true;
            }
        }
    }
    return false;
}
void tt_shm_tray_token_expire(void)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return;
    for (int tries = 0; tries < 64; tries++) {
        uint32_t s1 = __atomic_load_n(&t->tray_tok_seq, __ATOMIC_ACQUIRE);
        if (s1 == 0) return;
        if (s1 & 1u) { sched_yield(); continue; }
        uint32_t exp = __atomic_load_n(&t->tray_tok_claimed, __ATOMIC_ACQUIRE);
        while ((int32_t)(s1 - exp) > 0) {
            if (__atomic_compare_exchange_n(&t->tray_tok_claimed, &exp, s1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return;
        }
        return;
    }
}
void tt_shm_key_publish(uint8_t vk, bool down, bool is_press)
{
    shm_input_state *t = shm_inp_get();
    if (!t) return;
    if (down) {
        __atomic_store_n(&t->key_down_pid[vk], tt_self_pid(), __ATOMIC_RELEASE);
        if (is_press) __atomic_store_n(&t->key_pressed[vk], 1u, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&t->key_down_pid[vk], 0u, __ATOMIC_RELEASE);
    }
}
void tt_shm_key_release_mine(uint8_t vk)
{
    shm_input_state *t = __atomic_load_n(&shm_inp_ptr, __ATOMIC_ACQUIRE);
    if (!t || t == &shm_inp_fallback) return;
    uint32_t exp = tt_self_pid();
    __atomic_compare_exchange_n(&t->key_down_pid[vk], &exp, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}
static void shm_reclaim_watch_slot(shm_input_state *t, int idx, uint32_t dead_pid)
{
    uint32_t exp = dead_pid;
    if (!__atomic_compare_exchange_n(&t->watch_pid[idx], &exp, 0xFFFFFFFFu, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return;
    uint64_t bit = 1ull << idx;
    for (int k = 0; k < SHM_WATCH_KINDS; k++)
        __atomic_and_fetch(&t->watch_mask[k], ~bit, __ATOMIC_RELEASE);
    __atomic_store_n(&t->watch_pid[idx], 0u, __ATOMIC_RELEASE);
}
void tt_shm_watch_set(int kind, bool on)
{
    if (kind < 0 || kind >= SHM_WATCH_KINDS) return;
    shm_input_state *t = shm_inp_get();
    if (!t) return;
    uint32_t bitflag = 1u << kind;
    tt::SysvScopedLock wl(shm_watch_lock);
    bool was = (my_watch_flags & bitflag) != 0;
    if (was == on) return;
    uint32_t me = tt_self_pid();
    if (on) {
        my_watch_flags |= bitflag;
        if (my_watch_slot < 0) {
            int claimed = -1;
            for (int i = 0; i < SHM_WATCH_SLOTS && claimed < 0; i++) {
                uint32_t exp = 0;
                if (__atomic_compare_exchange_n(&t->watch_pid[i], &exp, me, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                    claimed = i;
            }
            for (int i = 0; i < SHM_WATCH_SLOTS && claimed < 0; i++) {
                uint32_t p = __atomic_load_n(&t->watch_pid[i], __ATOMIC_ACQUIRE);
                if (p && p != 0xFFFFFFFFu && p != me && !tt_pid_alive((pid_t)p)) {
                    shm_reclaim_watch_slot(t, i, p);
                    uint32_t exp = 0;
                    if (__atomic_compare_exchange_n(&t->watch_pid[i], &exp, me, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                        claimed = i;
                }
            }
            if (claimed >= 0) {
                my_watch_slot = claimed;
                __atomic_store_n(&my_watch_bit, 1ull << claimed, __ATOMIC_RELEASE);
            }
        }
        if (my_watch_slot >= 0) {
            __atomic_or_fetch(&t->watch_mask[kind], 1ull << my_watch_slot, __ATOMIC_RELEASE);
        } else {
            my_watch_overflow |= bitflag;
            __atomic_add_fetch(&t->watch_overflow[kind], 1u, __ATOMIC_RELEASE);
        }
    } else {
        my_watch_flags &= ~bitflag;
        if (my_watch_slot >= 0)
            __atomic_and_fetch(&t->watch_mask[kind], ~(1ull << my_watch_slot), __ATOMIC_RELEASE);
        if (my_watch_overflow & bitflag) {
            my_watch_overflow &= ~bitflag;
            __atomic_sub_fetch(&t->watch_overflow[kind], 1u, __ATOMIC_RELEASE);
        }
    }
}
bool tt_shm_watch_has_other(int kind)
{
    if (kind < 0 || kind >= SHM_WATCH_KINDS) return false;
    shm_input_state *t = __atomic_load_n(&shm_inp_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!t, 0)) t = shm_inp_get();
    if (!t || t == &shm_inp_fallback) return false;
    uint64_t mine = __atomic_load_n(&my_watch_bit, __ATOMIC_ACQUIRE);
    return ((__atomic_load_n(&t->watch_mask[kind], __ATOMIC_ACQUIRE) & ~mine) != 0) ||
           (__atomic_load_n(&t->watch_overflow[kind], __ATOMIC_ACQUIRE) != 0);
}
int tt_shm_watch_peers(int kind, pid_t *out, int cap, bool *overflow_out)
{
    if (overflow_out) *overflow_out = false;
    if (kind < 0 || kind >= SHM_WATCH_KINDS) return 0;
    shm_input_state *t = __atomic_load_n(&shm_inp_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!t, 0)) t = shm_inp_get();
    if (!t || t == &shm_inp_fallback) return 0;
    if (overflow_out) *overflow_out = (__atomic_load_n(&t->watch_overflow[kind], __ATOMIC_ACQUIRE) != 0);
    uint64_t mine = __atomic_load_n(&my_watch_bit, __ATOMIC_ACQUIRE);
    uint64_t m = __atomic_load_n(&t->watch_mask[kind], __ATOMIC_ACQUIRE) & ~mine;
    uint32_t me = tt_self_pid();
    int n = 0;
    while (m && n < cap) {
        int idx = __builtin_ctzll(m);
        m &= m - 1;
        uint32_t pid = __atomic_load_n(&t->watch_pid[idx], __ATOMIC_ACQUIRE);
        if (!pid || pid == 0xFFFFFFFFu || pid == me) continue;
        if (!tt_pid_alive((pid_t)pid)) {
            shm_reclaim_watch_slot(t, idx, pid);
            continue;
        }
        out[n++] = (pid_t)pid;
    }
    return n;
}
}
static WINAPI __attribute__((noinline, cold)) bool shm_key_owner_alive_ms(shm_input_state *s, int vk, uint32_t owner)
{
    alignas(8) static uint64_t cached_alive;   /* (now_ms << 32) | owner */
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint32_t now_ms = (uint32_t)((uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull);
    uint64_t prev = __atomic_load_n(&cached_alive, __ATOMIC_RELAXED);
    if ((uint32_t)prev == owner && (uint32_t)(now_ms - (uint32_t)(prev >> 32)) < 50u)
        return true;
    if (!tt_pid_alive((pid_t)owner)) {
        uint32_t exp = owner;
        __atomic_compare_exchange_n(&s->key_down_pid[vk], &exp, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        return false;
    }
    __atomic_store_n(&cached_alive, ((uint64_t)now_ms << 32) | owner, __ATOMIC_RELAXED);
    return true;
}
static WINAPI __attribute__((noinline, cold)) SHORT get_async_key_state_init(int vk)
{
    SHORT tap = __atomic_load_n(&key_pressed_async[vk], __ATOMIC_RELAXED) && __atomic_exchange_n(&key_pressed_async[vk], 0, __ATOMIC_RELAXED);
    shm_input_state *s = shm_inp_get();
    if (!s) {
        return (SHORT)(((__atomic_load_n(&key_state[vk], __ATOMIC_RELAXED) & 0x80) ? 0x8000 : 0) | tap);
    }
    uint32_t owner = __atomic_load_n(&s->key_down_pid[vk], __ATOMIC_ACQUIRE);
    bool down = owner && (owner == tt_self_pid() || shm_key_owner_alive_ms(s, vk, owner));
    if (__atomic_load_n(&s->key_pressed[vk], __ATOMIC_ACQUIRE) && __atomic_exchange_n(&s->key_pressed[vk], 0u, __ATOMIC_ACQ_REL))
        tap = 1;
    return (SHORT)((down ? 0x8000 : 0) | tap);
}
static WINAPI TT_NOSP SHORT tt_GetAsyncKeyState(int vk)
{
    if (__builtin_expect((unsigned)vk >= 256, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    shm_input_state *s = __atomic_load_n(&shm_inp_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!s || s == &shm_inp_fallback, 0)) return get_async_key_state_init(vk);
    SHORT tap = __atomic_load_n(&key_pressed_async[vk], __ATOMIC_RELAXED) && __atomic_exchange_n(&key_pressed_async[vk], 0, __ATOMIC_RELAXED);
    uint32_t owner = __atomic_load_n(&s->key_down_pid[vk], __ATOMIC_ACQUIRE);
    bool down = false;
    if (__builtin_expect(owner != 0, 0)) {
        down = (owner == tt_self_pid()) ? true : shm_key_owner_alive_ms(s, vk, owner);
    }
    if (__builtin_expect(__atomic_load_n(&s->key_pressed[vk], __ATOMIC_ACQUIRE) != 0, 0) &&
        __atomic_exchange_n(&s->key_pressed[vk], 0u, __ATOMIC_ACQ_REL))
        tap = 1;
    return (SHORT)((down ? 0x8000 : 0) | tap);
}
static WINAPI __attribute__((noinline, cold)) POINT get_cursor_pos_sync_slow(void)
{
    return shm_cur_sync_local();
}
static WINAPI TT_NOSP BOOL tt_GetCursorPos(POINT *p)
{
    NTSTATUS pst = 0;
    if (__builtin_expect(!p || !tt_probe_write_range(p, sizeof *p, &pst), 0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    shm_input_state *s = __atomic_load_n(&shm_inp_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!s || __atomic_load_n(&s->cur_seq, __ATOMIC_ACQUIRE) != __atomic_load_n(&local_cur_seq, __ATOMIC_ACQUIRE), 0)) {
        *p = get_cursor_pos_sync_slow();
        return TRUE;
    }
    *p = cursor_pos_get();
    return TRUE;
}
static int monitor_from_phys_point(int x, int y)
{
    int n = tt_wl_monitor_count();
    int best = 0;
    double best_dist = -1.0;
    for (int i = 0; i < n; i++) {
        RECT pr = monitor_phys_rect(i);
        if (x >= pr.left && x < pr.right && y >= pr.top && y < pr.bottom) return i;
        double dx = x < pr.left ? (double)(pr.left - x) : (x >= pr.right ? (double)(x - pr.right + 1) : 0.0);
        double dy = y < pr.top ? (double)(pr.top - y) : (y >= pr.bottom ? (double)(y - pr.bottom + 1) : 0.0);
        double d = dx * dx + dy * dy;
        if (best_dist < 0.0 || d < best_dist) { best_dist = d; best = i; }
    }
    return best;
}
static bool g_phys_eq_pm;   /* monotonic true once process is per-monitor DPI aware (monitor_rect == monitor_phys_rect always) */
static WINAPI __attribute__((noinline, cold)) BOOL get_physical_cursor_pos_slow(POINT *p)
{
    if (proc_dpi_aware() == 2) __atomic_store_n(&g_phys_eq_pm, true, __ATOMIC_RELEASE);
    POINT lp = shm_cur_sync_local();
    uint32_t saved_ctx = thread_dpi_ctx;
    thread_dpi_ctx = 0;
    RECT rc = { lp.x, lp.y, lp.x + 1, lp.y + 1 };
    int mi = monitor_from_rect(&rc);
    RECT lr = monitor_rect(mi), pr = monitor_phys_rect(mi);
    thread_dpi_ctx = saved_ctx;
    if (lr.left == pr.left && lr.top == pr.top && lr.right == pr.right && lr.bottom == pr.bottom) {
        *p = lp;
        return TRUE;
    }
    int lw = lr.right - lr.left, lh = lr.bottom - lr.top;
    int pw = pr.right - pr.left, ph = pr.bottom - pr.top;
    p->x = lw > 0 ? pr.left + MulDiv_(lp.x - lr.left, pw, lw) : pr.left + (lp.x - lr.left);
    p->y = lh > 0 ? pr.top + MulDiv_(lp.y - lr.top, ph, lh) : pr.top + (lp.y - lr.top);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetPhysicalCursorPos(POINT *p)
{
    NTSTATUS pst = 0;
    if (__builtin_expect(!p || !tt_probe_write_range(p, sizeof *p, &pst), 0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    shm_input_state *s = __atomic_load_n(&shm_inp_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(__atomic_load_n(&g_phys_eq_pm, __ATOMIC_ACQUIRE) &&
                         s && __atomic_load_n(&s->cur_seq, __ATOMIC_ACQUIRE) == __atomic_load_n(&local_cur_seq, __ATOMIC_ACQUIRE), 1)) {
        *p = cursor_pos_get();
        return TRUE;
    }
    return get_physical_cursor_pos_slow(p);
}
static RECT virtual_screen_rect(void)
{
    RECT v = monitor_rect(0);
    for (int i = 1; i < tt_wl_monitor_count(); i++) {
        RECT m = monitor_rect(i);
        v.left = std::min(v.left, m.left); v.top = std::min(v.top, m.top);
        v.right = std::max(v.right, m.right); v.bottom = std::max(v.bottom, m.bottom);
    }
    return v;
}
static BOOL set_cursor_pos_impl(int x, int y, RECT v, uint32_t topo = 0, uint32_t tctx = 0, uint32_t pctx = 0);
static WINAPI __attribute__((noinline, cold)) BOOL set_physical_cursor_pos_slow(int x, int y)
{
    if (proc_dpi_aware() == 2) __atomic_store_n(&g_phys_eq_pm, true, __ATOMIC_RELEASE);
    int mi = monitor_from_phys_point(x, y);
    uint32_t saved_ctx = thread_dpi_ctx;
    thread_dpi_ctx = 0;
    RECT lr = monitor_rect(mi), pr = monitor_phys_rect(mi);
    RECT v = virtual_screen_rect();
    thread_dpi_ctx = saved_ctx;
    int lx = x, ly = y;
    if (lr.left != pr.left || lr.top != pr.top || lr.right != pr.right || lr.bottom != pr.bottom) {
        int lw = lr.right - lr.left, lh = lr.bottom - lr.top;
        int pw = pr.right - pr.left, ph = pr.bottom - pr.top;
        lx = pw > 0 ? lr.left + MulDiv_(x - pr.left, lw, pw) : lr.left + (x - pr.left);
        ly = ph > 0 ? lr.top + MulDiv_(y - pr.top, lh, ph) : lr.top + (y - pr.top);
    }
    return set_cursor_pos_impl(lx, ly, v);
}
static WINAPI TT_NOSP BOOL tt_SetPhysicalCursorPos(int x, int y)
{
    if (__builtin_expect(__atomic_load_n(&g_phys_eq_pm, __ATOMIC_ACQUIRE) && !thread_dpi_ctx, 1))
        return tt_user32::tt_SetCursorPos(x, y);
    return set_physical_cursor_pos_slow(x, y);
}
/* Update GetCursorPos() from compositor logical desktop coordinates (e.g. StatusNotifierItem tray clicks)
 * without warping the Wayland pointer or posting synthetic WM_MOUSEMOVE. Safe from native threads (no TEB). */
void tt_user_set_cursor_pos_hint(int x, int y)
{
    int nmon = tt_wl_monitor_count();
    RECT v = monitor_rect(0);
    int wx = x, wy = y;
    bool mapped = false;
    for (int i = 0; i < nmon; i++) {
        tt_monitor *m = tt_wl_monitor(i);
        RECT mr = monitor_rect(i);
        if (i > 0) {
            v.left = std::min(v.left, mr.left);
            v.top = std::min(v.top, mr.top);
            v.right = std::max(v.right, mr.right);
            v.bottom = std::max(v.bottom, mr.bottom);
        }
        if (!mapped && m && m->logical_w > 0 && m->logical_h > 0 &&
            x >= m->x && x < m->x + m->logical_w && y >= m->y && y < m->y + m->logical_h) {
            double sx = (double)(mr.right - mr.left) / (double)m->logical_w;
            double sy = (double)(mr.bottom - mr.top) / (double)m->logical_h;
            wx = mr.left + (int)lround((x - m->x) * sx);
            wy = mr.top + (int)lround((y - m->y) * sy);
            mapped = true;
        }
    }
    if (!mapped && nmon > 0) {
        tt_monitor *p = tt_wl_monitor(0);
        RECT mr0 = monitor_rect(0);
        if (p && p->logical_w > 0 && p->logical_h > 0) {
            double sx = (double)(mr0.right - mr0.left) / (double)p->logical_w;
            double sy = (double)(mr0.bottom - mr0.top) / (double)p->logical_h;
            wx = mr0.left + (int)lround((x - p->x) * sx);
            wy = mr0.top + (int)lround((y - p->y) * sy);
        }
    }
    if (v.right > v.left && v.bottom > v.top) {
        wx = (int)std::clamp<LONG>((LONG)wx, v.left, v.right - 1);
        wy = (int)std::clamp<LONG>((LONG)wy, v.top, v.bottom - 1);
    }
    LONG cx, cy;
    {
        tt::SysvScopedLock il(input_state_lock);
        vcur_x = wx;
        vcur_y = wy;
        clamp_clip();
        cx = (LONG)floor(vcur_x); cy = (LONG)floor(vcur_y);
        cursor_pos_store(cx, cy);
    }
    shm_cur_write(cx, cy);
}
/* the top-level window under the cursor, cheaply: the locked pointer's window, the one the pointer is
 * on, the capture's, when the cursor is inside it; only else the full lookup (window_from_point
 * scans and sorts the window table twice: ~20 us, SetCursorPos runs per mouse report in mouse-look) */
static tt_window *cursor_root_from(POINT pt, bool geom_only, bool locked, tt_window *pw)
{
    auto holds = [pt](tt_window *w) { return w && !w->destroyed && w->visible && !w->minimized && pt_in(w->rect, pt) ? w : nullptr; };
    tt_window *t = nullptr;
    /* the pointer's window first: the compositor only takes a warp on the surface that has the pointer
     * (menu tracking: the capture on the owner, the pointer on the popup) */
    if (locked) t = holds(pw ? pw : tt_window_get(__atomic_load_n(&active_hwnd, __ATOMIC_RELAXED)));
    if (!t) t = holds(pw);
    if (!t && capture_hwnd) t = holds(tt_window_get(tt_GetAncestor(capture_hwnd, 2 /* GA_ROOT */)));
    if (!t) if (HWND under = geom_only ? window_from_point_geom(pt) : window_from_point(pt)) t = tt_window_get(tt_GetAncestor(under, 2 /* GA_ROOT */));   /* (GetAncestor(NULL) sets LastError) */
    return t;
}
static tt_window *cursor_root(POINT pt, bool geom_only)
{
    bool locked;
    tt_window *pw;
    {
        tt::SysvScopedLock il(input_state_lock);
        locked = pointer_locked;
        pw = pointer_window;
    }
    return cursor_root_from(pt, geom_only, locked, pw);
}
/* the cursor was moved by the application (SetCursorPos) or for it (ClipCursor) from `old`: the
 * window under it gets a WM_MOUSEMOVE when it really moved (no raw input, no low-level hook, as on
 * Windows), and the Wayland pointer follows (a warp, or the locked pointer's position hint) */
static void cursor_moved(POINT old, POINT cur, bool locked, tt_window *pw)
{
    if (old.x == cur.x && old.y == cur.y) return;
    track_motion();
    tt_window *t = cursor_root_from(cur, false, locked, pw);
    if (t && t->wl) { LONG ox, oy; surface_origin(t, &ox, &oy); tt_wl_warp_pointer(t->wl, (double)cur.x - ox, (double)cur.y - oy); }
    bool prev_sys = in_system_cursor_move;
    in_system_cursor_move = true;
    post_mouse(t, WM_MOUSEMOVE, 0);
    in_system_cursor_move = prev_sys;
}
static BOOL set_cursor_pos_impl(int x, int y, RECT v, uint32_t topo, uint32_t tctx, uint32_t pctx)
{
    /* the cursor stays on the virtual screen (Windows clamps, it never fails) */
    bool shm_ca = false;
    RECT shm_cr = {};
    bool have_shm_clip = shm_clip_read(&shm_ca, &shm_cr);
    POINT old, cur;
    bool was_locked, moved;
    tt_window *pw;
    {
        tt::SysvScopedLock il(input_state_lock);
        if (have_shm_clip) {
            bool clip_diff = (clip_active != shm_ca) || (shm_ca && memcmp(&clip_rect, &shm_cr, sizeof shm_cr) != 0);
            clip_active = shm_ca;
            if (shm_ca) {
                clip_rect = shm_cr;
                __atomic_store_n(&g_clip_null_ok, false, __ATOMIC_RELEASE);
            }
            if (clip_diff) clip_caches_invalidate_locked();
        }
        old = cursor_pos_get();
        if (v.right > v.left && v.bottom > v.top) {   /* an empty desktop (hotplug) has no bounds: std::clamp would abort */
            x = std::clamp((LONG)x, v.left, v.right - 1);
            y = std::clamp((LONG)y, v.top, v.bottom - 1);
        }
        vcur_x = x; vcur_y = y;
        clamp_clip();
        cur.x = (LONG)floor(vcur_x); cur.y = (LONG)floor(vcur_y);
        moved = (cur.x != old.x || cur.y != old.y);
        if (moved) {
            cursor_pos_store(cur.x, cur.y);
            cursor_moved_by_program();   /* else the user's waiting motion still counts */
        }
        was_locked = pointer_locked;
        pw = pointer_window;
        if (topo &&
            topo == __atomic_load_n(&monitor_topology_id, __ATOMIC_ACQUIRE) &&
            pctx == __atomic_load_n(&proc_dpi_ctx, __ATOMIC_ACQUIRE)) {
            uint32_t ns = __atomic_load_n(&g_setpos_noop_seq, __ATOMIC_RELAXED);
            __atomic_store_n(&g_setpos_noop_seq, ns + 1u, __ATOMIC_RELEASE);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            __atomic_store_n(&g_setpos_noop_topo, topo, __ATOMIC_RELAXED);
            __atomic_store_n(&g_setpos_noop_tctx, tctx, __ATOMIC_RELAXED);
            __atomic_store_n(&g_setpos_noop_pctx, pctx, __ATOMIC_RELAXED);
            __atomic_store_n(&g_setpos_noop_cver, __atomic_load_n(&g_clip_ver, __ATOMIC_RELAXED), __ATOMIC_RELAXED);
            __atomic_store_n(&g_setpos_noop_clip, clip_active, __ATOMIC_RELAXED);
            g_setpos_noop_crect = clip_active ? clip_rect : RECT{};
            __atomic_store_n(&g_setpos_noop_xy, ((uint64_t)(uint32_t)cur.y << 32) | (uint32_t)cur.x, __ATOMIC_RELAXED);
            __atomic_store_n(&g_setpos_noop_seq, ns + 2u, __ATOMIC_RELEASE);
        }
    }
    if (moved || !shm_cur_matches(cur.x, cur.y)) shm_cur_write(cur.x, cur.y);
    if (moved) cursor_moved(old, cur, was_locked, pw);
    /* a hidden cursor moved by the application: mouse-look, the pointer is locked and drives a
     * virtual cursor (a warp each frame would race the user's motion). Skip the second lock when
     * already locked or when no lock transition is eligible. */
    if (__builtin_expect(!was_locked, 0)) {
        HWND act = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
        bool hidden = cursor_hidden();
        if (hidden && act) {
            bool engage = false;
            {
                tt::SysvScopedLock il(input_state_lock);
                act = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
                hidden = cursor_hidden();
                if (!pointer_locked && hidden && act) {
                    lock_from_warp = true;
                    pointer_mode_cache_invalidate_locked();
                    engage = true;
                }
            }
            if (engage) update_pointer_mode();
        }
    }
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL set_cursor_pos_slow(int x, int y)
{
    uint32_t topo = __atomic_load_n(&monitor_topology_id, __ATOMIC_ACQUIRE);
    uint32_t tctx = thread_dpi_ctx;
    uint32_t pctx = __atomic_load_n(&proc_dpi_ctx, __ATOMIC_ACQUIRE);
    return set_cursor_pos_impl(x, y, virtual_screen_rect(), topo, tctx, pctx);
}
WINAPI TT_NOSP BOOL tt_user32::tt_SetCursorPos(int x, int y)
{
    POINT cur = cursor_pos_get();
    uint32_t s1 = __atomic_load_n(&g_setpos_noop_seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!(s1 & 1u) && s1 != 0 && cur.x == (LONG)x && cur.y == (LONG)y, 1)) {
        uint32_t c_topo = __atomic_load_n(&g_setpos_noop_topo, __ATOMIC_RELAXED);
        uint32_t c_tctx = __atomic_load_n(&g_setpos_noop_tctx, __ATOMIC_RELAXED);
        uint32_t c_pctx = __atomic_load_n(&g_setpos_noop_pctx, __ATOMIC_RELAXED);
        uint32_t c_cver = __atomic_load_n(&g_setpos_noop_cver, __ATOMIC_RELAXED);
        bool c_clip     = __atomic_load_n(&g_setpos_noop_clip, __ATOMIC_RELAXED);
        RECT c_crect    = g_setpos_noop_crect;
        uint64_t c_xy   = __atomic_load_n(&g_setpos_noop_xy, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint64_t packed = ((uint64_t)(uint32_t)y << 32) | (uint32_t)x;
        if (s1 == __atomic_load_n(&g_setpos_noop_seq, __ATOMIC_RELAXED) &&
            c_topo != 0 &&
            c_topo == __atomic_load_n(&monitor_topology_id, __ATOMIC_ACQUIRE) &&
            c_tctx == thread_dpi_ctx &&
            c_pctx == __atomic_load_n(&proc_dpi_ctx, __ATOMIC_ACQUIRE) &&
            c_cver == __atomic_load_n(&g_clip_ver, __ATOMIC_ACQUIRE) &&
            c_clip == __atomic_load_n(&clip_active, __ATOMIC_ACQUIRE) &&
            c_xy == packed &&
            (__atomic_load_n(&pointer_locked, __ATOMIC_ACQUIRE) ||
             !cursor_hidden() ||
             !__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE)) &&
            shm_clip_matches(c_clip, c_crect, 0) &&
            shm_cur_matches((LONG)x, (LONG)y))
            return TRUE;
    }
    return set_cursor_pos_slow(x, y);
}
static WINAPI __attribute__((noinline, cold)) BOOL clip_cursor_noaccess(void)
{
    tt_set_last_error(ERROR_NOACCESS);
    return FALSE;
}
static inline void clip_rect_cache_publish_locked(const RECT &in_r, const RECT &clamped_r, uint32_t topo, uint32_t tctx, uint32_t pctx, HWND act, bool hidden, tt_window *cwin, struct tt_wl_window *cwl)
{
    if (!topo || !clip_active || !pm_cache.valid || (cwin && cwin->parent) ||
        topo != __atomic_load_n(&monitor_topology_id, __ATOMIC_ACQUIRE) ||
        pctx != __atomic_load_n(&proc_dpi_ctx, __ATOMIC_ACQUIRE))
        return;
    uint32_t cs = __atomic_load_n(&g_clip_rect_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_seq, cs + 1u, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&g_clip_rect_topo, topo, __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_tctx, tctx, __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_pctx, pctx, __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_cver, __atomic_load_n(&g_clip_ver, __ATOMIC_RELAXED), __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_pid, tt_self_pid(), __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_act, act, __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_hidden, hidden, __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_lfw, lock_from_warp, __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_di, dinput_exclusive_mouse, __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_locked, pointer_locked, __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_cwin, cwin, __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_cwl, cwl, __ATOMIC_RELAXED);
    g_clip_rect_in = in_r;
    g_clip_rect_clamped = clamped_r;
    if (cwin) {
        g_clip_rect_wrect = tt_rect_load(&cwin->rect);
        g_clip_rect_wclient = tt_rect_load(&cwin->client);
        __atomic_store_n(&g_clip_rect_wstyle, cwin->style, __ATOMIC_RELAXED);
        __atomic_store_n(&g_clip_rect_wexstyle, cwin->exstyle, __ATOMIC_RELAXED);
        __atomic_store_n(&g_clip_rect_wfs, cwin->fullscreen, __ATOMIC_RELAXED);
        __atomic_store_n(&g_clip_rect_wcf, __atomic_load_n(&cwin->custom_frame, __ATOMIC_ACQUIRE), __ATOMIC_RELAXED);
    }
    __atomic_store_n(&g_clip_rect_ok, true, __ATOMIC_RELAXED);
    __atomic_store_n(&g_clip_rect_seq, cs + 2u, __ATOMIC_RELEASE);
}
static WINAPI __attribute__((noinline)) BOOL clip_cursor_slow(const RECT *r)
{
    RECT c = {}, in_r = {};
    bool changed = false;
    POINT old = {}, cur = {};
    bool clamped = false;
    uint32_t topo = 0, tctx = 0, pctx = 0;
    if (r) {
        in_r = c = *r;   /* already probed and copied on stack by tt_ClipCursor */
        if (c.left > c.right || c.top > c.bottom) {
            if (__builtin_expect(tt_debug, 0)) log_clip_cursor(&c, true);
            return TRUE;   /* Win11 26100 (sweep121_win26100_{x64,x86}.tsv S121-OSS-32): inverted rect succeeds without altering LastError */
        }
        topo = __atomic_load_n(&monitor_topology_id, __ATOMIC_ACQUIRE);
        tctx = thread_dpi_ctx;
        pctx = __atomic_load_n(&proc_dpi_ctx, __ATOMIC_ACQUIRE);
        /* Clamp clip rectangle to virtual desktop bounds, as Windows does */
        RECT v = monitor_rect(0);
        for (int i = 1; i < tt_wl_monitor_count(); i++) {
            RECT m = monitor_rect(i);
            v.left = std::min(v.left, m.left); v.top = std::min(v.top, m.top);
            v.right = std::max(v.right, m.right); v.bottom = std::max(v.bottom, m.bottom);
        }
        if (v.right > v.left && v.bottom > v.top) {
            c.left = std::clamp(c.left, v.left, v.right);
            c.right = std::clamp(c.right, v.left, v.right);
            c.top = std::clamp(c.top, v.top, v.bottom);
            c.bottom = std::clamp(c.bottom, v.top, v.bottom);
        }
        bool hidden = cursor_hidden();
        HWND act = __atomic_load_n(&active_hwnd, __ATOMIC_RELAXED);
        tt_window *cw = tt_window_get(act);
        tt_window *cwin = (cw && cw->wl) ? cw : NULL;
        struct tt_wl_window *cwl = cwin ? cwin->wl : NULL;
        RECT rel = cwin ? clip_rect_relative(cwin, c) : RECT{};
        bool skip_mode = false;
        bool was_locked = false;
        tt_window *pw = nullptr;
        shm_cur_sync_local(); /* sync cross-process cursor before clamping so an already-in-bounds cursor is preserved */
        {
            tt::SysvScopedLock il(input_state_lock);
            changed = !clip_active || memcmp(&clip_rect, &c, sizeof c) != 0;
            clip_rect = c; clip_active = true;
            if (changed) pointer_mode_cache_invalidate_locked();
            if (!changed && pm_cache.valid &&
                pm_cache.hidden == hidden &&
                pm_cache.clip_active &&
                pm_cache.lock_from_warp == lock_from_warp &&
                pm_cache.dinput_exclusive == dinput_exclusive_mouse &&
                pm_cache.locked == pointer_locked &&
                pm_cache.active == act &&
                pm_cache.confine_win == cwin &&
                pm_cache.confine_wl == cwl &&
                (!cwin || memcmp(&pm_cache.confine_rect, &rel, sizeof rel) == 0)) {
                skip_mode = true;
                old = cursor_pos_get();
                clamp_clip();
                cur.x = (LONG)floor(vcur_x); cur.y = (LONG)floor(vcur_y);
                if (cur.x != old.x || cur.y != old.y) {
                    cursor_pos_store(cur.x, cur.y);
                    cursor_moved_by_program();
                    clamped = true;
                    was_locked = pointer_locked;
                    pw = pointer_window;
                }
                clip_rect_cache_publish_locked(in_r, c, topo, tctx, pctx, act, hidden, cwin, cwl);
            }
        }
        if (!shm_clip_matches(true, c, tt_self_pid())) shm_clip_write(true, c);
        if (skip_mode) {
            if (clamped) { shm_cur_write(cur.x, cur.y); cursor_moved(old, cur, was_locked, pw); }
            return TRUE;
        }
    } else {
        bool hidden = cursor_hidden();
        HWND act = __atomic_load_n(&active_hwnd, __ATOMIC_RELAXED);
        bool skip_mode = false;
        {
            tt::SysvScopedLock il(input_state_lock);
            changed = clip_active || lock_from_warp;
            clip_active = false;
            lock_from_warp = false;
            if (changed) pointer_mode_cache_invalidate_locked();
            if (!changed && pm_cache.valid &&
                pm_cache.hidden == hidden &&
                !pm_cache.clip_active &&
                !pm_cache.lock_from_warp &&
                pm_cache.dinput_exclusive == dinput_exclusive_mouse &&
                pm_cache.locked == pointer_locked &&
                pm_cache.active == act &&
                pm_cache.confine_win == NULL) {
                skip_mode = true;
            }
        }
        if (!shm_clip_matches(false, RECT{}, 0)) shm_clip_write(false, RECT{});
        if (skip_mode) return TRUE;
    }
    if (__builtin_expect(tt_debug, 0) && changed) log_clip_cursor(r ? &c : NULL, true);
    update_pointer_mode();
    bool was_locked = false;
    tt_window *pw = nullptr;
    {
        tt::SysvScopedLock il(input_state_lock);
        if (clip_active) {   /* a cursor outside the new rectangle moves into it at once */
            old = cursor_pos_get();
            clamp_clip();
            cur.x = (LONG)floor(vcur_x); cur.y = (LONG)floor(vcur_y);
            if (cur.x != old.x || cur.y != old.y) {
                cursor_pos_store(cur.x, cur.y);
                cursor_moved_by_program();
                clamped = true;
                was_locked = pointer_locked;
                pw = pointer_window;
            }
            if (r && memcmp(&clip_rect, &c, sizeof c) == 0 && pm_cache.valid && pm_cache.clip_active)
                clip_rect_cache_publish_locked(in_r, c, topo, tctx, pctx, pm_cache.active, pm_cache.hidden, pm_cache.confine_win, pm_cache.confine_wl);
        }
    }
    if (clamped) { shm_cur_write(cur.x, cur.y); cursor_moved(old, cur, was_locked, pw); }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_ClipCursor(const RECT *r)
{
    if (r) {
        RECT c;
        NTSTATUS pst = 0;
        if (__builtin_expect(!tt_probe_read_val(r, &c, &pst), 0))
            return clip_cursor_noaccess();
        if (__builtin_expect(c.left > c.right || c.top > c.bottom, 0) && !__builtin_expect(tt_debug, 0))
            return TRUE;
        uint32_t s1 = __atomic_load_n(&g_clip_rect_seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect(!(s1 & 1u) && __atomic_load_n(&g_clip_rect_ok, __ATOMIC_RELAXED), 1)) {
            RECT c_in      = g_clip_rect_in;
            RECT c_clamped = g_clip_rect_clamped;
            uint32_t c_topo = __atomic_load_n(&g_clip_rect_topo, __ATOMIC_RELAXED);
            uint32_t c_tctx = __atomic_load_n(&g_clip_rect_tctx, __ATOMIC_RELAXED);
            uint32_t c_pctx = __atomic_load_n(&g_clip_rect_pctx, __ATOMIC_RELAXED);
            uint32_t c_cver = __atomic_load_n(&g_clip_rect_cver, __ATOMIC_RELAXED);
            uint32_t c_pid  = __atomic_load_n(&g_clip_rect_pid, __ATOMIC_RELAXED);
            HWND c_act      = __atomic_load_n(&g_clip_rect_act, __ATOMIC_RELAXED);
            bool c_hid      = __atomic_load_n(&g_clip_rect_hidden, __ATOMIC_RELAXED);
            bool c_lfw      = __atomic_load_n(&g_clip_rect_lfw, __ATOMIC_RELAXED);
            bool c_di       = __atomic_load_n(&g_clip_rect_di, __ATOMIC_RELAXED);
            bool c_locked   = __atomic_load_n(&g_clip_rect_locked, __ATOMIC_RELAXED);
            tt_window *c_cwin = __atomic_load_n(&g_clip_rect_cwin, __ATOMIC_RELAXED);
            struct tt_wl_window *c_cwl = __atomic_load_n(&g_clip_rect_cwl, __ATOMIC_RELAXED);
            RECT c_wrect    = g_clip_rect_wrect;
            RECT c_wclient  = g_clip_rect_wclient;
            DWORD c_wstyle  = __atomic_load_n(&g_clip_rect_wstyle, __ATOMIC_RELAXED);
            DWORD c_wexstyle = __atomic_load_n(&g_clip_rect_wexstyle, __ATOMIC_RELAXED);
            bool c_wfs      = __atomic_load_n(&g_clip_rect_wfs, __ATOMIC_RELAXED);
            bool c_wcf      = __atomic_load_n(&g_clip_rect_wcf, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (s1 == __atomic_load_n(&g_clip_rect_seq, __ATOMIC_RELAXED) &&
                c_in.left == c.left && c_in.top == c.top && c_in.right == c.right && c_in.bottom == c.bottom &&
                c_topo != 0 &&
                c_topo == __atomic_load_n(&monitor_topology_id, __ATOMIC_ACQUIRE) &&
                c_tctx == thread_dpi_ctx &&
                c_pctx == __atomic_load_n(&proc_dpi_ctx, __ATOMIC_ACQUIRE) &&
                c_cver == __atomic_load_n(&g_clip_ver, __ATOMIC_ACQUIRE) &&
                __atomic_load_n(&clip_active, __ATOMIC_ACQUIRE) &&
                c_act == __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) &&
                c_hid == cursor_hidden() &&
                c_lfw == __atomic_load_n(&lock_from_warp, __ATOMIC_ACQUIRE) &&
                c_di == __atomic_load_n(&dinput_exclusive_mouse, __ATOMIC_ACQUIRE) &&
                c_locked == __atomic_load_n(&pointer_locked, __ATOMIC_ACQUIRE)) {
                tt_window *cw = tt_window_get(c_act);
                struct tt_wl_window *wl = cw ? __atomic_load_n(&cw->wl, __ATOMIC_ACQUIRE) : NULL;
                tt_window *cwin = wl ? cw : NULL;
                bool win_ok = (cwin == c_cwin && wl == c_cwl);
                if (win_ok && cwin) {
                    win_ok = !cwin->parent &&
                             __atomic_load_n(&cwin->rect.left, __ATOMIC_RELAXED) == c_wrect.left &&
                             __atomic_load_n(&cwin->rect.top, __ATOMIC_RELAXED) == c_wrect.top &&
                             __atomic_load_n(&cwin->rect.right, __ATOMIC_RELAXED) == c_wrect.right &&
                             __atomic_load_n(&cwin->rect.bottom, __ATOMIC_RELAXED) == c_wrect.bottom &&
                             __atomic_load_n(&cwin->client.left, __ATOMIC_RELAXED) == c_wclient.left &&
                             __atomic_load_n(&cwin->client.top, __ATOMIC_RELAXED) == c_wclient.top &&
                             __atomic_load_n(&cwin->client.right, __ATOMIC_RELAXED) == c_wclient.right &&
                             __atomic_load_n(&cwin->client.bottom, __ATOMIC_RELAXED) == c_wclient.bottom &&
                             cwin->style == c_wstyle && cwin->exstyle == c_wexstyle &&
                             cwin->fullscreen == c_wfs &&
                             __atomic_load_n(&cwin->custom_frame, __ATOMIC_ACQUIRE) == c_wcf;
                }
                if (win_ok && shm_clip_matches(true, c_clamped, c_pid) && shm_cur_in_sync()) {
                    POINT cur = cursor_pos_get();
                    if (cur.x >= c_clamped.left && cur.x < c_clamped.right &&
                        cur.y >= c_clamped.top && cur.y < c_clamped.bottom)
                        return TRUE;
                }
            }
        }
        return clip_cursor_slow(&c);
    }
    uint32_t s1 = __atomic_load_n(&g_clip_null_seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!(s1 & 1u) && __atomic_load_n(&g_clip_null_ok, __ATOMIC_RELAXED), 1)) {
        HWND act = __atomic_load_n(&g_clip_null_act, __ATOMIC_RELAXED);
        bool hid = __atomic_load_n(&g_clip_null_hidden, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (s1 == __atomic_load_n(&g_clip_null_seq, __ATOMIC_RELAXED) &&
            !__atomic_load_n(&clip_active, __ATOMIC_ACQUIRE) &&
            !__atomic_load_n(&lock_from_warp, __ATOMIC_ACQUIRE) &&
            act == __atomic_load_n(&active_hwnd, __ATOMIC_RELAXED) &&
            hid == cursor_hidden() &&
            shm_clip_matches(false, RECT{}, 0))
            return TRUE;
    }
    return clip_cursor_slow(nullptr);
}
void tt_user32::clip_cursor_reset(void)
{
    bool had = false;
    {
        tt::SysvScopedLock il(input_state_lock);
        if (clip_active) {
            clip_active = false;
            pointer_mode_cache_invalidate_locked();
            had = true;
        }
    }
    if (!shm_clip_matches(false, RECT{}, 0)) shm_clip_write(false, RECT{});
    if (had) update_pointer_mode();
}
/* Async/TEB-less foreground-loss reset (Wayland/xmsg threads): clears local clip_active and clears SHM
 * ONLY if this process owns the current SHM clip, never clobbering a new foreground process's clip
 * and never calling update_pointer_mode() from a TEB-less thread. */
void tt_user32::clip_cursor_reset_owned(void)
{
    {
        tt::SysvScopedLock il(input_state_lock);
        if (clip_active) {
            clip_active = false;
            pointer_mode_cache_invalidate_locked();
        }
    }
    shm_clip_write(false, RECT{}, tt_self_pid());
}
static WINAPI __attribute__((noinline)) BOOL get_clip_cursor_slow(RECT *r, bool have_shm)
{
    bool ca = false;
    RECT cr = {};
    if (!have_shm) {
        tt::SysvScopedLock il(input_state_lock);
        ca = clip_active;
        cr = clip_rect;
    }
    *r = ca ? cr : virtual_desktop_rect();
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetClipCursor(RECT *r)
{
    NTSTATUS pst = 0;
    if (__builtin_expect(!r || !tt_probe_write_range(r, sizeof *r, &pst), 0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    bool ca = false;
    RECT cr = {};
    bool have = shm_clip_read(&ca, &cr);
    if (__builtin_expect(have && ca, 1)) {
        *r = cr;
        return TRUE;
    }
    return get_clip_cursor_slow(r, have);
}
bool tt_cursoricon_show(HCURSOR c, bool *blank, uint64_t *gen, int *w, int *h, int *hx, int *hy);   /* cursoricon.cpp */
void tt_cursoricon_set_shape(int idc);
uint64_t tt_cursoricon_epoch(void);
uint64_t tt_cursoricon_gen(HCURSOR c);
extern uint32_t tt_xembed_pointer_in_flag;            /* xembed.cpp */
extern uint32_t tt_xembed_cursor_taken_flag;          /* xwindow.cpp */
extern std::atomic<uint64_t> tt_cursoricon_epoch_val; /* cursoricon.cpp */
HCURSOR tt_set_cursor_internal(HCURSOR c, bool reapply, bool sync_thread);
static pthread_mutex_t cursor_apply_lock = PTHREAD_MUTEX_INITIALIZER;   /* serializes cursor_applied* & compositor updates */
static HCURSOR cursor_applied = (HCURSOR)(intptr_t)-1;   /* what tt_set_cursor_internal gave the compositor last */
static bool cursor_applied_visible;
static uint64_t cursor_applied_gen;
static uint64_t cursor_applied_epoch;
/* the generation of current_cursor's object when it was set (0: system cursor): a slot reused after DestroyCursor of
 * the active cursor is another object, not the current cursor */
static uint64_t current_cursor_gen, current_cursor_gen_epoch;

/* Per-thread cursor & ShowCursor delta (Windows: initial thread cursor is IDC_WAIT; AttachThreadInput shares
 * cursor & sums ShowCursor deltas across attached threads; GetCursorInfo reads the global desktop cursor). */
struct thread_cursor_state {
    DWORD tid;
    HCURSOR cursor;
    uint64_t gen;
    int show_delta;
    bool cursor_set = false;
};
namespace tt_user32 { size_t attached_queue_tids_sbo(DWORD tid, DWORD *sbo, size_t cap, std::vector<DWORD> *overflow); }
struct tid_list_sbo {
    DWORD sbo[4];
    std::vector<DWORD> overflow;
    size_t count = 0;
    explicit tid_list_sbo(DWORD tid) { count = tt_user32::attached_queue_tids_sbo(tid, sbo, 4, &overflow); }
    const DWORD *data() const { return overflow.empty() ? sbo : overflow.data(); }
    const DWORD *begin() const { return data(); }
    const DWORD *end() const { return data() + count; }
};
static const HCURSOR DEFAULT_THREAD_CURSOR = (HCURSOR)(uintptr_t)32514 /* IDC_WAIT */;
static pthread_mutex_t cursor_state_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DWORD, thread_cursor_state> thread_cursors;
static uint32_t g_cursor_shared_epoch = 1;
static uint32_t g_cursor_apply_epoch = 1;
static bool xembed_cursor_dirty = false;
static __thread HCURSOR tls_cursor = DEFAULT_THREAD_CURSOR;
static __thread DWORD tls_cursor_tid = 0;
static __thread uint32_t tls_cursor_epoch = 0;
static __thread uint32_t tls_cursor_apply_epoch = 0;   /* non-zero iff this thread applied live/sys tls_cursor */
static __thread uint64_t tls_cursor_icon_epoch = 0;    /* tt_cursoricon_epoch() snapshot before verifying custom cursor */
static __thread bool tls_cursor_applied_visible = false;
static __thread thread_cursor_state *tls_tcs = nullptr;
static __thread DWORD tls_tcs_tid = 0;
static __thread uint32_t tls_tcs_epoch = 0;

static inline uint32_t bump_cursor_apply_epoch(void)
{
    uint32_t ep = __atomic_add_fetch(&g_cursor_apply_epoch, 1u, __ATOMIC_RELEASE);
    if (__builtin_expect(!ep, 0)) ep = __atomic_add_fetch(&g_cursor_apply_epoch, 1u, __ATOMIC_RELEASE);
    return ep;
}
static inline bool cursor_noop_fast(HCURSOR c, tt_thread *me, bool need_msgq)
{
    if (__builtin_expect(!me || (need_msgq && !__atomic_load_n(&me->msgq, __ATOMIC_RELAXED)), 0))
        return false;
    DWORD tid = (DWORD)me->tid;
    if (__builtin_expect(tls_cursor_tid != tid || tls_cursor != c || !tls_cursor_apply_epoch, 0))
        return false;
    if (__builtin_expect(tls_cursor_epoch != __atomic_load_n(&g_cursor_shared_epoch, __ATOMIC_ACQUIRE), 0))
        return false;
    if (__builtin_expect(tls_cursor_apply_epoch != __atomic_load_n(&g_cursor_apply_epoch, __ATOMIC_ACQUIRE), 0))
        return false;
    if (__builtin_expect(__atomic_load_n(&tt_xembed_pointer_in_flag, __ATOMIC_RELAXED) != 0 ||
                         __atomic_load_n(&xembed_cursor_dirty, __ATOMIC_ACQUIRE) ||
                         __atomic_load_n(&tt_xembed_cursor_taken_flag, __ATOMIC_ACQUIRE) != 0, 0))
        return false;
    bool vis = !(__atomic_load_n(&show_cursor_count, __ATOMIC_ACQUIRE) < 0 ||
                 __atomic_load_n(&tt_user32_system_cursor_hidden, __ATOMIC_ACQUIRE) != 0 || !c);
    if (__builtin_expect(vis != tls_cursor_applied_visible, 0))
        return false;
    if ((uintptr_t)c >= 0x10000 &&
        __builtin_expect(tt_cursoricon_epoch_val.load(std::memory_order_acquire) != tls_cursor_icon_epoch, 0))
        return false;
    return true;
}

static thread_cursor_state *find_tcs_locked(DWORD tid, bool create)
{
    auto it = thread_cursors.find(tid);
    if (it != thread_cursors.end()) return &it->second;
    if (!create) return nullptr;
    if (!tt::try_hash_insert_probe(thread_cursors)) return nullptr;
    auto [ins, _] = thread_cursors.emplace(tid, thread_cursor_state{ tid, DEFAULT_THREAD_CURSOR, 0, 0, false });
    return &ins->second;
}
static bool queue_owns_cursor(DWORD tid)
{
    if (tt_xembed_pointer_inside()) return true;
    tt_window *pw = nullptr;
    {
        tt::SysvScopedLock il(input_state_lock);
        pw = pointer_window;
    }
    if (pw && !pw->destroyed && pw->thread && same_input_queue(tid, (DWORD)pw->thread->tid)) return true;
    HWND ah = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
    if (tt_window *aw = ah ? tt_window_get(ah) : nullptr; aw && !aw->destroyed && aw->thread && same_input_queue(tid, (DWORD)aw->thread->tid))
        return true;
    return false;
}
void tt_user32::cursor_on_attach(DWORD from, DWORD to)
{
    tid_list_sbo tids(to);
    bool has_from = false;
    for (DWORD x : tids) if (x == from) { has_from = true; break; }
    tt::SysvScopedLock cl(cursor_state_lock);
    HCURSOR fc = DEFAULT_THREAD_CURSOR;
    uint64_t fg = 0;
    bool fset = false;
    if (thread_cursor_state *fs = find_tcs_locked(from, false)) { fc = fs->cursor; fg = fs->gen; fset = fs->cursor_set; }
    auto apply = [&](DWORD x) {
        if (thread_cursor_state *s = find_tcs_locked(x, true)) {
            s->cursor = fc;
            s->gen = fg;
            s->cursor_set = fset;
        }
    };
    for (DWORD x : tids) apply(x);
    if (!has_from) apply(from);
    __atomic_add_fetch(&g_cursor_shared_epoch, 1u, __ATOMIC_RELEASE);
}
namespace tt_user32 { void cursor_on_detach(void); }
void tt_user32::cursor_on_detach(void)
{
    __atomic_add_fetch(&g_cursor_shared_epoch, 1u, __ATOMIC_RELEASE);
    bump_cursor_apply_epoch();
}
void tt_user32::cursor_thread_exit(DWORD tid)
{
    if (!tid) return;
    if (tls_cursor_tid == tid) { tls_cursor_tid = 0; tls_cursor_apply_epoch = 0; }
    if (tls_tcs_tid == tid) { tls_tcs = nullptr; tls_tcs_tid = 0; tls_tcs_epoch = 0; }
    tt::SysvScopedLock cl(cursor_state_lock);
    thread_cursors.erase(tid);
}
HCURSOR tt_current_cursor(uint64_t *gen)
{
    DWORD tid = (DWORD)tt_ensure_thread()->tid;
    tt::SysvScopedLock cl(cursor_state_lock);
    thread_cursor_state *s = find_tcs_locked(tid, false);
    HCURSOR c = s ? s->cursor : DEFAULT_THREAD_CURSOR;
    *gen = s ? s->gen : 0;
    return c;
}
static __attribute__((noinline, cold)) void log_cursor_change(HCURSOR c, int show, bool custom, bool blank, int idc, int w, int h, int hx, int hy)
{
    static unsigned n;
    if (__atomic_load_n(&n, __ATOMIC_RELAXED) >= 64) return;
    unsigned k = __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED);
    if (k > 64) return;
    if (custom)
        tt_log("SetCursor(%p) show=%d %s %dx%d %d,%d%s\n", c, show, blank ? "blank" : "custom", w, h, hx, hy,
               k == 64 ? " (no more logged)" : "");
    else
        tt_log("SetCursor(%p) show=%d shape=%d%s\n", c, show, idc, k == 64 ? " (no more logged)" : "");
}
/* an embedded child of another process showed its cursor shape while the pointer was over it: ours again
 * (review 104b M2: the cache said ours was still shown, and the child's I-beam stayed on our windows) */
static void cursor_reapply_run(void *)
{
    {
        tt::SysvScopedLock lk(cursor_apply_lock);
        cursor_applied = (HCURSOR)(intptr_t)-1;
        cursor_applied_gen = 0;
        cursor_applied_epoch = 0;
        bump_cursor_apply_epoch();
    }
    if (!tt_xembed_pointer_inside())
        tt_set_cursor_internal(__atomic_load_n(&current_cursor, __ATOMIC_ACQUIRE), true);
}
void tt_user_cursor_reapply(void)
{
    /* on a window thread of ours, not racing its SetCursor (review 104b R4) */
    tt_window *w;
    {
        tt::SysvScopedLock il(input_state_lock);
        w = pointer_window;
    }
    if (!w) w = tt_window_get(__atomic_load_n(&active_hwnd, __ATOMIC_RELAXED));
    if (!w || !tt_post_thread_call(w->thread, cursor_reapply_run, NULL)) cursor_reapply_run(NULL);
}
static int queue_show_count_for(DWORD tid)
{
    tid_list_sbo tids(tid);
    int total = 0;
    tt::SysvScopedLock cl(cursor_state_lock);
    for (DWORD x : tids) {
        if (thread_cursor_state *s = find_tcs_locked(x, false)) total += __atomic_load_n(&s->show_delta, __ATOMIC_ACQUIRE);
    }
    return total;
}
void tt_user32::sync_queue_cursor_state(DWORD tid)
{
    if (!tid) return;
    int total = queue_show_count_for(tid);
    __atomic_store_n(&show_cursor_count, total, __ATOMIC_RELEASE);
    bump_cursor_apply_epoch();
    HCURSOR tc = __atomic_load_n(&current_cursor, __ATOMIC_ACQUIRE);
    bool has_tc = false;
    {
        tt::SysvScopedLock cl(cursor_state_lock);
        if (thread_cursor_state *s = find_tcs_locked(tid, false); s && s->cursor_set) {
            tc = s->cursor;
            has_tc = true;
        }
    }
    tt_set_cursor_internal(tc, !has_tc, false);
}
static HCURSOR set_cursor_apply(HCURSOR c, bool reapply, uint32_t *out_apply_ep, bool *out_visible)
{
    HCURSOR o;
    bool changed = false;
    uint32_t apply_ep = 0;
    bool visible = false;
    {
        tt::SysvScopedLock lk(cursor_apply_lock);
        o = __atomic_load_n(&current_cursor, __ATOMIC_ACQUIRE);
        if (reapply) {
            c = o;
        } else {
            __atomic_store_n(&current_cursor, c, __ATOMIC_RELEASE);
            if ((uintptr_t)c < 0x10000) __atomic_store_n(&current_cursor_gen, 0, __ATOMIC_RELAXED);
            else if (uint64_t ep = tt_cursoricon_epoch(); c != o || ep != current_cursor_gen_epoch) {   /* epoch: no destroy since */
                current_cursor_gen_epoch = ep;
                __atomic_store_n(&current_cursor_gen, tt_cursoricon_gen(c), __ATOMIC_RELAXED);
            }
        }
        int show_cnt = __atomic_load_n(&show_cursor_count, __ATOMIC_ACQUIRE);
        bool sys_hidden = __atomic_load_n(&tt_user32_system_cursor_hidden, __ATOMIC_ACQUIRE) != 0;
        bool xembed_in = tt_xembed_pointer_inside();
        if (xembed_in)   /* the pointer is over our child in another process's window: that process shows it */
            tt_xembed_cursor((show_cnt < 0 || sys_hidden || !c) ? 0 : ((uintptr_t)c < 0x10000 ? (int)(uintptr_t)c : 32512));
        /* WM_SETCURSOR sets the same cursor on every mouse move: only changes reach the compositor;
         * custom handles also check their generation so DestroyCursor slot reuse is never skipped */
        visible = !(show_cnt < 0 || sys_hidden || !c);
        bool is_custom = visible && (uintptr_t)c >= 0x10000 &&
                         (!reapply || tt_cursoricon_gen(c) == __atomic_load_n(&current_cursor_gen, __ATOMIC_RELAXED));
        uint64_t epoch = is_custom ? tt_cursoricon_epoch() : 0;
        bool xembed_taken = __atomic_exchange_n(&xembed_cursor_dirty, false, __ATOMIC_ACQ_REL);
        if (tt_xembed_cursor_taken()) xembed_taken = true;
        bool same_applied = false;
        if (c == cursor_applied && visible == cursor_applied_visible && !xembed_taken) {
            if (!is_custom || epoch == cursor_applied_epoch) same_applied = true;
            else if (tt_cursoricon_gen(c) == cursor_applied_gen) { cursor_applied_epoch = epoch; same_applied = true; }
        }
        if (same_applied) {
            apply_ep = (reapply || c != o) ? bump_cursor_apply_epoch()
                                           : __atomic_load_n(&g_cursor_apply_epoch, __ATOMIC_RELAXED);
            if (xembed_in) apply_ep = 0;
        } else {
            int idc = !visible ? 0 : ((uintptr_t)c < 0x10000 ? (int)(uintptr_t)c : 32512);
            bool blank = false;
            uint64_t gen = 0;
            int cw = 0, ch = 0, chx = 0, chy = 0;
            bool custom = is_custom && tt_cursoricon_show(c, &blank, &gen, &cw, &ch, &chx, &chy);
            if (!custom) tt_cursoricon_set_shape(idc);   /* custom images: cursoricon.cpp */
            cursor_applied = c; cursor_applied_visible = visible; cursor_applied_gen = custom ? gen : 0; cursor_applied_epoch = is_custom ? epoch : 0;
            if (__builtin_expect(tt_debug, 0)) log_cursor_change(c, show_cnt, custom, blank, idc, cw, ch, chx, chy);
            __atomic_store_n(&cursor_blank, blank, __ATOMIC_RELEASE);
            apply_ep = bump_cursor_apply_epoch();
            if (xembed_in) apply_ep = 0;
            changed = true;
        }
    }
    if (changed) update_pointer_mode();
    if (out_apply_ep) *out_apply_ep = apply_ep;
    if (out_visible) *out_visible = visible;
    return o;
}
HCURSOR tt_set_cursor_internal(HCURSOR c, bool reapply, bool sync_thread)
{
    if (!reapply && sync_thread && __builtin_expect(cursor_noop_fast(c, tt_current(), false), 1))
        return c;
    bool can_cache = false;
    uint64_t icon_ep = 0;
    if (!reapply && sync_thread) {
        DWORD tid = (DWORD)tt_ensure_thread()->tid;
        uintptr_t v = (uintptr_t)c;
        bool is_sys = !v || (v >= 32512 && v < 32700);
        icon_ep = (uintptr_t)c < 0x10000 ? 0 : tt_cursoricon_epoch();
        uint64_t cg = (uintptr_t)c < 0x10000 ? 0 : tt_cursoricon_gen(c);
        can_cache = is_sys || cg != 0;
        tid_list_sbo tids(tid);
        int total = 0;
        uint32_t ep;
        {
            tt::SysvScopedLock cl(cursor_state_lock);
            for (DWORD x : tids) {
                if (thread_cursor_state *s = find_tcs_locked(x, true)) {
                    s->cursor = c;
                    s->gen = cg;
                    s->cursor_set = true;
                    total += __atomic_load_n(&s->show_delta, __ATOMIC_ACQUIRE);
                }
            }
            ep = tids.count > 1 ? __atomic_add_fetch(&g_cursor_shared_epoch, 1u, __ATOMIC_RELEASE)
                                : __atomic_load_n(&g_cursor_shared_epoch, __ATOMIC_RELAXED);
        }
        tls_cursor = c;
        tls_cursor_tid = tid;
        tls_cursor_epoch = ep;
        tls_cursor_apply_epoch = 0;
        int prev_show = __atomic_exchange_n(&show_cursor_count, total, __ATOMIC_ACQ_REL);
        if (prev_show != total) bump_cursor_apply_epoch();
    }
    uint32_t apply_ep = 0;
    bool applied_vis = false;
    HCURSOR o = set_cursor_apply(c, reapply, &apply_ep, &applied_vis);
    if (can_cache && apply_ep) {
        tls_cursor_icon_epoch = icon_ep;
        tls_cursor_applied_visible = applied_vis;
        tls_cursor_apply_epoch = apply_ep;
    }
    return o;
}
static WINAPI __attribute__((noinline)) HCURSOR set_cursor_slow(HCURSOR c)
{
    (void)my_queue();
    DWORD tid = (DWORD)tt_ensure_thread()->tid;
    tid_list_sbo tids(tid);
    uintptr_t v = (uintptr_t)c;
    bool is_sys = !v || (v >= 32512 && v < 32700);
    uint64_t icon_ep = is_sys ? 0 : tt_cursoricon_epoch();
    uint64_t live_gen = is_sys ? 0 : tt_cursoricon_gen(c);
    HCURSOR prev = DEFAULT_THREAD_CURSOR;
    uint64_t prev_gen = 0;
    uint32_t ep;
    {
        tt::SysvScopedLock cl(cursor_state_lock);
        if (thread_cursor_state *s = find_tcs_locked(tid, false)) { prev = s->cursor; prev_gen = s->gen; }
        if (!is_sys && !live_gen && c != prev) {
            cl.unlock();
            /* not a cursor (neither a system one nor one of ours): NULL with ERROR_INVALID_CURSOR_HANDLE, the cursor stays
             * (Windows, Wine cursoricon.c tests; dead c == prev keeps prev without error and returns NULL below). */
            tt_set_last_error(1402 /* ERROR_INVALID_CURSOR_HANDLE */);
            return NULL;
        }
        uint64_t new_gen = is_sys ? 0 : (live_gen ? live_gen : prev_gen);
        for (DWORD x : tids) {
            if (thread_cursor_state *s = find_tcs_locked(x, true)) {
                s->cursor = c;
                s->gen = new_gen;
                s->cursor_set = true;
            }
        }
        ep = tids.count > 1 ? __atomic_add_fetch(&g_cursor_shared_epoch, 1u, __ATOMIC_RELEASE)
                            : __atomic_load_n(&g_cursor_shared_epoch, __ATOMIC_RELAXED);
    }
    tls_cursor = c;
    tls_cursor_tid = tid;
    tls_cursor_epoch = ep;
    tls_cursor_apply_epoch = 0;
    if (queue_owns_cursor(tid)) {
        uint32_t apply_ep = 0;
        bool applied_vis = false;
        set_cursor_apply(c, false, &apply_ep, &applied_vis);
        if ((is_sys || live_gen != 0) && apply_ep) {
            tls_cursor_icon_epoch = icon_ep;
            tls_cursor_applied_visible = applied_vis;
            tls_cursor_apply_epoch = apply_ep;
        }
    }
    /* a destroyed previous cursor (DestroyCursor of the active one; its slot maybe reused since) is no cursor any more: NULL */
    return (uintptr_t)prev >= 0x10000 && (!prev_gen || (c == prev ? live_gen : tt_cursoricon_gen(prev)) != prev_gen) ? NULL : prev;
}
static WINAPI TT_NOSP HCURSOR tt_SetCursor(HCURSOR c)
{
    if (__builtin_expect(cursor_noop_fast(c, tt_current(), true), 1))
        return c;
    return set_cursor_slow(c);
}
static WINAPI __attribute__((noinline, cold)) HCURSOR get_cursor_slow(void)
{
    DWORD tid = (DWORD)tt_ensure_thread()->tid;
    HCURSOR c;
    uint32_t ep;
    {
        tt::SysvScopedLock cl(cursor_state_lock);
        thread_cursor_state *s = find_tcs_locked(tid, false);
        c = s ? s->cursor : DEFAULT_THREAD_CURSOR;
        ep = __atomic_load_n(&g_cursor_shared_epoch, __ATOMIC_RELAXED);
    }
    tls_cursor = c;
    tls_cursor_tid = tid;
    tls_cursor_epoch = ep;
    tls_cursor_apply_epoch = 0;
    return c;
}
static WINAPI TT_NOSP HCURSOR tt_GetCursor(void)
{
    tt_thread *me = tt_current();
    if (__builtin_expect(me != nullptr, 1)) {
        DWORD tid = (DWORD)me->tid;
        if (__builtin_expect(tls_cursor_tid == tid &&
                             tls_cursor_epoch == __atomic_load_n(&g_cursor_shared_epoch, __ATOMIC_ACQUIRE), 1))
            return tls_cursor;
    }
    return get_cursor_slow();
}
static WINAPI __attribute__((noinline)) void show_cursor_apply_slow(DWORD tid, int total)
{
    if (queue_owns_cursor(tid)) {
        __atomic_store_n(&show_cursor_count, total, __ATOMIC_RELEASE);
        bump_cursor_apply_epoch();
        tt_set_cursor_internal(__atomic_load_n(&current_cursor, __ATOMIC_ACQUIRE), true, false);
    }
}
static WINAPI __attribute__((noinline)) int show_cursor_slow(BOOL show)
{
    tt_thread *thr = tt_ensure_thread();
    (void)my_queue();
    DWORD tid = (DWORD)thr->tid;
    uint32_t ep = __atomic_load_n(&g_cursor_shared_epoch, __ATOMIC_ACQUIRE);
    tid_list_sbo tids(tid);
    int delta = show ? 1 : -1;
    int total = 0;
    thread_cursor_state *me = nullptr;
    {
        tt::SysvScopedLock cl(cursor_state_lock);
        me = find_tcs_locked(tid, true);
        if (me) __atomic_add_fetch(&me->show_delta, delta, __ATOMIC_ACQ_REL);
        for (DWORD x : tids) {
            if (thread_cursor_state *s = find_tcs_locked(x, false)) total += __atomic_load_n(&s->show_delta, __ATOMIC_ACQUIRE);
        }
    }
    if (tids.count == 1 && me) {
        tls_tcs = me;
        tls_tcs_tid = tid;
        tls_tcs_epoch = ep;
    } else {
        tls_tcs = nullptr;
        tls_tcs_tid = 0;
        tls_tcs_epoch = 0;
    }
    int prev_total = total - delta;
    bool local_flip = (prev_total < 0) != (total < 0);
    if (local_flip) {
        tls_cursor_apply_epoch = 0;
        if (tids.count > 1) bump_cursor_apply_epoch();
    }
    int cur_show = __atomic_load_n(&show_cursor_count, __ATOMIC_ACQUIRE);
    if ((local_flip || (cur_show < 0) != (total < 0)) && queue_owns_cursor(tid)) {
        __atomic_store_n(&show_cursor_count, total, __ATOMIC_RELEASE);
        bump_cursor_apply_epoch();
        tt_set_cursor_internal(__atomic_load_n(&current_cursor, __ATOMIC_ACQUIRE), true, false);
    }
    return total;
}
static WINAPI TT_NOSP int tt_ShowCursor(BOOL show)
{
    tt_thread *me = tt_thread_has_teb_ms() ? tt_current() : nullptr;
    if (__builtin_expect(me != nullptr, 1)) {
        struct tt_msgq *mq = __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE);
        DWORD tid = (DWORD)me->tid;
        if (__builtin_expect(mq != nullptr && mq != &dead_queue &&
                             tls_tcs != nullptr && tls_tcs_tid == tid &&
                             tls_tcs_epoch == __atomic_load_n(&g_cursor_shared_epoch, __ATOMIC_ACQUIRE), 1)) {
            int delta = show ? 1 : -1;
            int total = __atomic_add_fetch(&tls_tcs->show_delta, delta, __ATOMIC_ACQ_REL);
            int prev_total = total - delta;
            bool local_flip = (prev_total < 0) != (total < 0);
            if (__builtin_expect(local_flip, 0)) tls_cursor_apply_epoch = 0;
            int cur_show = __atomic_load_n(&show_cursor_count, __ATOMIC_ACQUIRE);
            if (__builtin_expect(local_flip || (cur_show < 0) != (total < 0), 0))
                show_cursor_apply_slow(tid, total);
            return total;
        }
    }
    return show_cursor_slow(show);
}
typedef struct { DWORD cbSize, flags; HCURSOR hCursor; POINT ptScreenPos; } CURSORINFO;
/* cbSize must be sizeof(CURSORINFO) (24, 20 on i386), else ERROR_INVALID_PARAMETER with nothing written.
 * Bug: any cbSize was accepted and a NULL pointer crashed */
static WINAPI BOOL tt_GetCursorInfo(CURSORINFO *ci)
{
    NTSTATUS pst = 0;
    DWORD cb = 0;
    if (!ci || !tt_probe_read_range(ci, sizeof(DWORD), &pst) || !tt_peek_u32(&ci->cbSize, &cb)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    if (cb != sizeof *ci) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_probe_write_range(ci, sizeof *ci, &pst)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    DWORD flags = (__atomic_load_n(&show_cursor_count, __ATOMIC_ACQUIRE) >= 0 && !__atomic_load_n(&tt_user32_system_cursor_hidden, __ATOMIC_ACQUIRE)) ? 1 : 0;
    HCURSOR hc = __atomic_load_n(&current_cursor, __ATOMIC_ACQUIRE);
    POINT pt = cursor_pos_get();
    if (!tt_poke(&ci->flags, flags) || !tt_poke(&ci->hCursor, hc) ||
        !tt_poke(&ci->ptScreenPos.x, pt.x) || !tt_poke(&ci->ptScreenPos.y, pt.y)) {
        tt_set_last_error(ERROR_NOACCESS_);
        return FALSE;
    }
    return TRUE;
}
/* bitmaps from RT_BITMAP resources or .bmp files are DDBs (CreateDIBitmap) or DIB sections
 * (CreateDIBSection when LR_CREATEDIBSECTION is set) */
static HANDLE dib_to_bitmap(const BYTE *bi, size_t avail, bool dib_section, size_t bits_off = 0);
/* a BITMAPCOREHEADER image (OS/2): as a BITMAPINFOHEADER one. Only without a colour table: palette ones do not load
 * on Windows (Wine cursoricon.c tests) */
static HANDLE core_to_bitmap(const BYTE *bi, size_t avail, bool dib_section, size_t bits_off)
{
    WORD cw, ch, planes, bpp;
    if (avail < 12) return NULL;
    memcpy(&cw, bi + 4, 2); memcpy(&ch, bi + 6, 2); memcpy(&planes, bi + 8, 2); memcpy(&bpp, bi + 10, 2);
    if (bpp <= 8 || planes != 1) return NULL;
    size_t off = bits_off >= 12 ? bits_off : 12;
    if (off > avail) return NULL;
    BYTE hdr[40] = {};
    DWORD hsz = 40; LONG w = cw, h = ch;
    memcpy(hdr + 0, &hsz, 4); memcpy(hdr + 4, &w, 4); memcpy(hdr + 8, &h, 4);
    memcpy(hdr + 12, &planes, 2); memcpy(hdr + 14, &bpp, 2);
    tt::TryBuf v;
    if (!v.append(hdr, sizeof hdr) || (avail > off && !v.append(bi + off, avail - off)))
        return NULL;
    return dib_to_bitmap((const BYTE *)v.data(), v.size(), dib_section);
}
/* bits_off: where the pixels start (a file's bfOffBits), 0: right after the header and colour table */
static HANDLE dib_to_bitmap(const BYTE *bi, size_t avail, bool dib_section, size_t bits_off)
{
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, DWORD, const void *, const void *, UINT);
    typedef HANDLE (WINAPI *cdibs_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef int (WINAPI *sdib_t)(HDC, HANDLE, UINT, UINT, const void *, const void *, UINT);
    typedef HDC (WINAPI *getdc_t)(HWND);
    typedef int (WINAPI *reldc_t)(HWND, HDC);
    if (avail < 12) return NULL;
    /* .bmp files place BITMAPINFOHEADER right after the 14-byte BITMAPFILEHEADER (2-byte aligned) */
    DWORD hsz = 0, comp = 0, used = 0;
    WORD bpp = 0;
    memcpy(&hsz, bi, 4);
    if (hsz == 12) return core_to_bitmap(bi, avail, dib_section, bits_off);
    /* only the headers there are (INFO, V2, V3, V4, V5): any other size fails on Windows (Wine cursoricon.c tests) */
    if ((hsz != 40 && hsz != 52 && hsz != 56 && hsz != 108 && hsz != 124) || hsz > avail) return NULL;
    memcpy(&bpp, bi + 14, 2);
    memcpy(&comp, bi + 16, 4);
    memcpy(&used, bi + 32, 4);
    LONG w = 0, h = 0;
    memcpy(&w, bi + 4, 4);
    memcpy(&h, bi + 8, 4);
    int64_t abs_h = h < 0 ? -(int64_t)h : (int64_t)h;
    if (w <= 0 || abs_h <= 0) return NULL;
    DWORD colors = used ? used : (bpp <= 8 ? 1u << bpp : 0);
    uint64_t mask_end = (comp == 6 /* BI_ALPHABITFIELDS */ && (bpp == 16 || bpp == 32)) ? 56 :
                        (comp == 3 /* BI_BITFIELDS */ && (bpp == 16 || bpp == 32)) ? 52 : 40;
    uint64_t off = std::max<uint64_t>(hsz, mask_end) + (uint64_t)colors * 4;
    if (off > avail) return NULL;          /* masks and colour table must be there whatever bfOffBits says */
    if (bits_off >= hsz) off = bits_off;   /* a file's pixels are where bfOffBits says (bug: right after the colours) */
    if (off > avail) return NULL;
    bool uncomp = (comp == 0 /* BI_RGB */ || comp == 3 /* BI_BITFIELDS */ || comp == 6 /* BI_ALPHABITFIELDS */);
    uint64_t img_bytes = 0;
    if (uncomp) {
        uint64_t stride = (((uint64_t)w * bpp + 31u) / 32u) * 4u;
        if (!tt::checked_mul(stride, (uint64_t)abs_h, &img_bytes) || img_bytes > avail - off)
            return NULL;
    }
    HDC dc = ((getdc_t)TT_BL_CACHED("user32", "GetDC"))(NULL);
    HANDLE b = NULL;
    if (dib_section) {
        void *bits = NULL;
        b = ((cdibs_t)TT_BL_CACHED("gdi32", "CreateDIBSection"))(dc, bi, 0 /* DIB_RGB_COLORS */, &bits, NULL, 0);
        if (b && bits) {
            if (uncomp) {
                size_t copy_n = (size_t)std::min<uint64_t>(img_bytes, (uint64_t)(avail - (size_t)off));
                if (copy_n) memcpy(bits, bi + (size_t)off, copy_n);
            } else if (abs_h > 0 && abs_h <= 0x7FFFFFFFu) {
                ((sdib_t)TT_BL_CACHED("gdi32", "SetDIBits"))(dc, b, 0, (UINT)abs_h, bi + (size_t)off, bi, 0 /* DIB_RGB_COLORS */);
            }
        }
    } else {
        b = ((cdib_t)TT_BL_CACHED("gdi32", "CreateDIBitmap"))(dc, bi, 4 /* CBM_INIT */, bi + (size_t)off, bi, 0 /* DIB_RGB_COLORS */);
    }
    ((reldc_t)TT_BL_CACHED("user32", "ReleaseDC"))(NULL, dc);
    return b;
}
/* LoadBitmap(NULL, OBM_CHECKBOXES): the system's check box images, 4 columns (unchecked, checked,
 * pressed unchecked, pressed checked) by 3 rows (check box, radio button, 3-state box) of 13x13
 * cells, drawn by DrawFrameControl. Delphi's VCL and Inno Setup size their check boxes from it
 * (width / 4, height / 3): without it Inno's task list drew its boxes 0 px wide. */
static HANDLE oem_checkboxes(void)
{
    const int c = 13;
    struct { DWORD size; LONG w, h; WORD planes, bpp; DWORD comp, isize; LONG xp, yp; DWORD used, imp; } bi = { 40, 4 * c, -3 * c, 1, 32, 0, 0, 0, 0, 0, 0 };
    void *bits = nullptr;
    HANDLE bm = ((HANDLE (WINAPI *)(HDC, const void *, UINT, void **, HANDLE, DWORD))TT_BL_CACHED("gdi32", "CreateDIBSection"))(nullptr, &bi, 0, &bits, nullptr, 0);
    if (!bm) return nullptr;
    memset(bits, 0xFF, (size_t)(4 * c) * (3 * c) * 4);   /* white around the round glyphs */
    HDC dc = ((HDC (WINAPI *)(HDC))TT_BL_CACHED("gdi32", "CreateCompatibleDC"))(nullptr);
    HANDLE old = ((HANDLE (WINAPI *)(HDC, HANDLE))TT_BL_CACHED("gdi32", "SelectObject"))(dc, bm);
    auto dfc = (BOOL (WINAPI *)(HDC, RECT *, UINT, UINT))TT_BL_CACHED("user32", "DrawFrameControl");
    static const UINT kinds[3] = { 0 /* DFCS_BUTTONCHECK */, 4 /* DFCS_BUTTONRADIO */, 8 /* DFCS_BUTTON3STATE */ };
    static const UINT states[4] = { 0, 0x400 /* DFCS_CHECKED */, 0x200 /* DFCS_PUSHED */, 0x600 };
    for (int row = 0; row < 3; row++)
        for (int col = 0; col < 4; col++) {
            RECT r = { col * c, row * c, col * c + c, row * c + c };
            dfc(dc, &r, 4 /* DFC_BUTTON */, kinds[row] | states[col]);
        }
    ((HANDLE (WINAPI *)(HDC, HANDLE))TT_BL_CACHED("gdi32", "SelectObject"))(dc, old);
    ((BOOL (WINAPI *)(HDC))TT_BL_CACHED("gdi32", "DeleteDC"))(dc);
    return bm;
}
static WINAPI HANDLE tt_CopyImage(HANDLE h, UINT type, int cx, int cy, UINT flags);
static HANDLE load_bitmap(HINSTANCE inst, LPCWSTR name, int cx, int cy, UINT flags)
{
    bool dib_section = (flags & 0x2000 /* LR_CREATEDIBSECTION */) != 0;
    HANDLE b = NULL;
    if (flags & 0x10 /* LR_LOADFROMFILE */) {
        if (!name) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; }
        std::u16string path_snap;
        bool oom = false;
        if (!tt_peek_guest_wstr(name, path_snap, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
            return NULL;
        }
        extern char *tt_image_file_path(LPCWSTR name);   /* cursoricon.cpp */
        char *p = tt_image_file_path((LPCWSTR)path_snap.c_str());
        int fd = -1;
        if (p) { do { fd = open(p, O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR); }
        free(p);
        if (fd < 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; }
        struct stat st{};
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return NULL;
        }
        tt_set_last_error(0);
        if (st.st_size > 14 && (uint64_t)st.st_size <= SIZE_MAX) {
            size_t n = (size_t)st.st_size;
            BYTE *buf = (BYTE *)malloc(n);
            if (buf) {
                size_t got = 0;
                while (got < n) {
                    ssize_t r = read(fd, buf + got, n - got);
                    if (r < 0) { if (errno == EINTR) continue; break; }
                    if (r == 0) break;
                    got += (size_t)r;
                }
                if (got == n && buf[0] == 'B' && buf[1] == 'M') {
                    DWORD bf_off = 0; memcpy(&bf_off, buf + 10, 4);
                    b = dib_to_bitmap(buf + 14, n - 14, dib_section, bf_off > 14 && (size_t)bf_off < n ? (size_t)(bf_off - 14) : 0);
                }
                free(buf);
            }
        }
        close(fd);
    } else if (!inst && (uintptr_t)name == 32759 /* OBM_CHECKBOXES */) {
        b = oem_checkboxes();
    } else if (!inst && (uintptr_t)name >= 32734 && (uintptr_t)name <= 32767) {
        static const uint32_t zeros[16 * 16] = {};
        b = ((HANDLE (WINAPI *)(int, int, UINT, UINT, const void *))TT_BL_CACHED("gdi32", "CreateBitmap"))(16, 16, 1, 32, zeros);
    } else if (!inst) {
        tt_set_last_error(1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */);
        return NULL;
    } else {
        typedef HANDLE (WINAPI *find_t)(HMODULE, LPCWSTR, LPCWSTR);
        typedef HANDLE (WINAPI *load_t)(HMODULE, HANDLE);
        typedef DWORD (WINAPI *size_t_)(HMODULE, HANDLE);
        HANDLE r = ((find_t)TT_BL_CACHED("kernel32", "FindResourceW"))((HMODULE)inst, name, (LPCWSTR)(uintptr_t)2 /* RT_BITMAP */);
        if (!r) return NULL;
        const BYTE *data = (const BYTE *)((load_t)TT_BL_CACHED("kernel32", "LoadResource"))((HMODULE)inst, r);
        DWORD size = ((size_t_)TT_BL_CACHED("kernel32", "SizeofResource"))((HMODULE)inst, r);
        b = data ? dib_to_bitmap(data, size, dib_section) : NULL;
    }
    if (b && (cx > 0 || cy > 0 || (flags & 0x1 /* LR_MONOCHROME */))) {
        HANDLE scaled = tt_CopyImage(b, 0, cx, cy, flags & (0x2000u | 0x1u));
        ((BOOL (WINAPI *)(HANDLE))TT_BL_CACHED("gdi32", "DeleteObject"))(b);
        b = scaled;
    }
    return b;
}
HANDLE tt_cursoricon_load(HINSTANCE inst, LPCWSTR name, UINT type, int cx, int cy, UINT flags);   /* cursoricon.cpp */
static WINAPI HANDLE tt_LoadImageW(HINSTANCE i, LPCWSTR n, UINT t, int cx, int cy, UINT f)
{
    if (t == 0 /* IMAGE_BITMAP */) return load_bitmap(i, n, cx, cy, f);
    if (t == 1 || t == 2) return tt_cursoricon_load(i, n, t, cx, cy, f);
    return NULL;   /* Win11 26100: invalid uType leaves LastError untouched */
}
static WINAPI HANDLE tt_LoadImageA(HINSTANCE i, LPCSTR n, UINT t, int cx, int cy, UINT f)
{
    if ((uintptr_t)n < 0x10000) return tt_LoadImageW(i, (LPCWSTR)n, t, cx, cy, f);   /* MAKEINTRESOURCE ids pass through */
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr(n, s, false, &oom)) { tt_set_last_error(oom ? 14 /* ERROR_OUTOFMEMORY */ : ERROR_NOACCESS); return NULL; }
    if (s.size() > (size_t)INT_MAX) { tt_set_last_error(14 /* ERROR_OUTOFMEMORY */); return NULL; }
    WCHAR *w = tt_acp2w(s.data(), (int)s.size());
    if (!w) { tt_set_last_error(14 /* ERROR_OUTOFMEMORY */); return NULL; }
    HANDLE r = tt_LoadImageW(i, w, t, cx, cy, f);
    free(w);
    return r;
}
static WINAPI HANDLE tt_LoadBitmapW(HINSTANCE i, LPCWSTR n) { return load_bitmap(i, n, 0, 0, 0); }
static WINAPI HANDLE tt_LoadBitmapA(HINSTANCE i, LPCSTR n)
{
    if ((uintptr_t)n < 0x10000) return load_bitmap(i, (LPCWSTR)n, 0, 0, 0);
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr(n, s, false, &oom)) { tt_set_last_error(oom ? 14 /* ERROR_OUTOFMEMORY */ : ERROR_NOACCESS); return NULL; }
    if (s.size() > (size_t)INT_MAX) { tt_set_last_error(14 /* ERROR_OUTOFMEMORY */); return NULL; }
    WCHAR *w = tt_acp2w(s.data(), (int)s.size());
    if (!w) { tt_set_last_error(14 /* ERROR_OUTOFMEMORY */); return NULL; }
    HANDLE r = load_bitmap(i, w, 0, 0, 0);
    free(w);
    return r;
}
static WINAPI BOOL tt_DrawIcon(HDC dc, int x, int y, HICON icon)
{
    typedef BOOL (WINAPI *die_t)(HDC, int, int, HANDLE, int, int, UINT, HANDLE, UINT);
    return ((die_t)TT_BL_CACHED("user32", "DrawIconEx"))(dc, x, y, icon, 0, 0, 0, NULL, 3 /* DI_NORMAL */ | 4 /* DI_COMPAT */ | 8 /* DI_DEFAULTSIZE */);
}
HANDLE tt_cursoricon_copy(HANDLE h, UINT type, int cx, int cy, UINT flags);   /* cursoricon.cpp */
static WINAPI HANDLE tt_CopyImage(HANDLE h, UINT type, int cx, int cy, UINT flags)
{
    if (type == 1 || type == 2) return tt_cursoricon_copy(h, type, cx, cy, flags);
    if (type != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    typedef DWORD (WINAPI *got_t)(HANDLE);
    typedef int (WINAPI *gob_t)(HANDLE, int, void *);
    if (((got_t)TT_BL_CACHED("gdi32", "GetObjectType"))(h) != 7 /* OBJ_BITMAP */) return NULL;
    typedef HDC (WINAPI *getdc_t)(HWND);
    typedef int (WINAPI *reldc_t)(HWND, HDC);
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *sel_t)(HDC, HANDLE);
    typedef HANDLE (WINAPI *ccb_t)(HDC, int, int);
    typedef HANDLE (WINAPI *cbmp_t)(int, int, UINT, UINT, const void *);
    typedef HANDLE (WINAPI *cdibs_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef UINT (WINAPI *gct_t)(HDC, UINT, UINT, void *);
    typedef BOOL (WINAPI *blt_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    typedef BOOL (WINAPI *sblt_t)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD);
    typedef BOOL (WINAPI *ddc_t)(HDC);
    typedef BOOL (WINAPI *dobj_t)(HANDLE);
    struct BM_ { LONG type, w, h, wb; WORD planes, bpp; void *bits; };
    struct BIH_ { DWORD sz; LONG w, h; WORD planes, bpp; DWORD comp, isz; LONG xp, yp; DWORD used, imp; };
    struct DS_ { BM_ bm; BIH_ bih; DWORD bf[3]; HANDLE sec; DWORD off; };
    DS_ ds = {};
    int got = ((gob_t)TT_BL_CACHED("gdi32", "GetObjectW"))(h, sizeof ds, &ds);
    if (got < (int)sizeof(BM_)) {
        if (!((gob_t)TT_BL_CACHED("gdi32", "GetObjectW"))(h, sizeof ds.bm, &ds.bm)) return NULL;
        got = (int)sizeof(BM_);
    }
    bool is_dib = (got >= (int)sizeof(DS_) && ds.bm.bits != NULL);
    int dw = cx > 0 ? cx : (int)ds.bm.w;
    int dh = cy > 0 ? cy : (int)ds.bm.h;
    if (dw <= 0 || dh <= 0) return NULL;

    HDC screen_dc = ((getdc_t)TT_BL_CACHED("user32", "GetDC"))(NULL);
    HDC src = ((ccdc_t)TT_BL_CACHED("gdi32", "CreateCompatibleDC"))(screen_dc);
    HDC dst = ((ccdc_t)TT_BL_CACHED("gdi32", "CreateCompatibleDC"))(screen_dc);
    HANDLE os = src ? ((sel_t)TT_BL_CACHED("gdi32", "SelectObject"))(src, h) : NULL;
    HANDLE copy = NULL;
    if (src && dst && os) {
        bool want_mono = (flags & 0x1 /* LR_MONOCHROME */) != 0;
        bool want_dib = (flags & 0x2000 /* LR_CREATEDIBSECTION */) != 0;
        if (want_dib) {
            struct { BIH_ h; DWORD colors[256]; } bmi = {};
            /* LR_MONOCHROME is ignored when LR_CREATEDIBSECTION is set (Windows 11 / Wine cursoricon.c) */
            if (is_dib) {
                bmi.h = ds.bih;
                bmi.h.sz = 40;
                bmi.h.w = dw;
                bmi.h.h = ds.bih.h < 0 ? -dh : dh;
                bmi.h.isz = 0;
                if (bmi.h.comp == 3 /* BI_BITFIELDS */) {
                    memcpy(bmi.colors, ds.bf, sizeof ds.bf);
                } else if (bmi.h.bpp <= 8) {
                    UINT nc = ((gct_t)TT_BL_CACHED("gdi32", "GetDIBColorTable"))(src, 0, 256, bmi.colors);
                    if (!nc && bmi.h.bpp == 1) { bmi.colors[0] = 0; bmi.colors[1] = 0x00FFFFFFu; }
                }
            } else {
                bmi.h.sz = 40; bmi.h.w = dw; bmi.h.h = dh; bmi.h.planes = 1;
                bmi.h.bpp = (ds.bm.bpp == 1) ? 1 : 32;
                if (bmi.h.bpp == 1) { bmi.colors[0] = 0; bmi.colors[1] = 0x00FFFFFFu; }
            }
            void *bits = NULL;
            copy = ((cdibs_t)TT_BL_CACHED("gdi32", "CreateDIBSection"))(screen_dc, &bmi, 0 /* DIB_RGB_COLORS */, &bits, NULL, 0);
        } else {
            bool bw_mono_dib = false;
            if (is_dib && ds.bm.bpp == 1) {
                DWORD cols[2] = {};
                if (((gct_t)TT_BL_CACHED("gdi32", "GetDIBColorTable"))(src, 0, 2, cols) == 2) {
                    DWORD c0 = cols[0] & 0xFFFFFFu, c1 = cols[1] & 0xFFFFFFu;
                    bw_mono_dib = (c0 == 0 && c1 == 0xFFFFFFu) || (c0 == 0xFFFFFFu && c1 == 0);
                }
            }
            if (want_mono || (!is_dib && ds.bm.bpp == 1) || bw_mono_dib)
                copy = ((cbmp_t)TT_BL_CACHED("gdi32", "CreateBitmap"))(dw, dh, 1, 1, NULL);
            else
                copy = ((ccb_t)TT_BL_CACHED("gdi32", "CreateCompatibleBitmap"))(screen_dc, dw, dh);
        }
        if (copy) {
            HANDLE od = ((sel_t)TT_BL_CACHED("gdi32", "SelectObject"))(dst, copy);
            if (od) {
                if (dw == ds.bm.w && dh == ds.bm.h)
                    ((blt_t)TT_BL_CACHED("gdi32", "BitBlt"))(dst, 0, 0, dw, dh, src, 0, 0, 0x00CC0020 /* SRCCOPY */);
                else {
                    if (ds.bm.bpp > 1) {
                        typedef int (WINAPI *ssm_t)(HDC, int);
                        ((ssm_t)TT_BL_CACHED("gdi32", "SetStretchBltMode"))(dst, 3 /* COLORONCOLOR */);
                    }
                    ((sblt_t)TT_BL_CACHED("gdi32", "StretchBlt"))(dst, 0, 0, dw, dh, src, 0, 0, ds.bm.w, ds.bm.h, 0x00CC0020 /* SRCCOPY */);
                }
                ((sel_t)TT_BL_CACHED("gdi32", "SelectObject"))(dst, od);
            } else {
                ((dobj_t)TT_BL_CACHED("gdi32", "DeleteObject"))(copy);
                copy = NULL;
            }
        }
        ((sel_t)TT_BL_CACHED("gdi32", "SelectObject"))(src, os);
    }
    if (src) ((ddc_t)TT_BL_CACHED("gdi32", "DeleteDC"))(src);
    if (dst) ((ddc_t)TT_BL_CACHED("gdi32", "DeleteDC"))(dst);
    ((reldc_t)TT_BL_CACHED("user32", "ReleaseDC"))(NULL, screen_dc);
    return copy;
}
/* ICONINFO { BOOL fIcon; DWORD xHotspot, yHotspot; HBITMAP hbmMask, hbmColor; }: 32 bytes on x64, 20 on x86 */

/* ------------------------------------------------------------------ GetMouseMovePointsEx & GetCurrentInputMessageSource */

struct MOUSEMOVEPOINT_ {
    int x;
    int y;
    DWORD time;
    ULONG_PTR dwExtraInfo;
};
static_assert(sizeof(MOUSEMOVEPOINT_) == (TT_64 ? 24 : 16), "MOUSEMOVEPOINT ABI size");

struct INPUT_MESSAGE_SOURCE_ {
    DWORD deviceType;
    DWORD originId;
};
static_assert(sizeof(INPUT_MESSAGE_SOURCE_) == 8, "INPUT_MESSAGE_SOURCE ABI size");

enum { MMOVE_RING = 64, GMMP_USE_DISPLAY_POINTS_ = 1, GMMP_USE_HIGH_RESOLUTION_POINTS_ = 2, ERROR_POINT_NOT_FOUND_ = 1171 };

static pthread_mutex_t mmove_lock = PTHREAD_MUTEX_INITIALIZER;
static MOUSEMOVEPOINT_ mmove_ring[MMOVE_RING];
static uint32_t mmove_head;   /* next write slot (modulo MMOVE_RING) */
static uint32_t mmove_count;  /* number of valid points in ring (0..MMOVE_RING) */

void tt_user32::mouse_move_record(LONG x, LONG y, ULONG_PTR extra)
{
    DWORD t = msg_time();
    tt::SysvScopedLock ml(mmove_lock);
    mmove_ring[mmove_head] = { (int)x, (int)y, t, extra };
    mmove_head = (mmove_head + 1u) % MMOVE_RING;
    if (mmove_count < MMOVE_RING) mmove_count++;
}

static int scale_hires_coord(int coord, LONG origin, int64_t extent)
{
    if (extent <= 1) return 0;
    int64_t r = (((int64_t)coord - (int64_t)origin) * 65535 + (extent - 1) / 2) / (extent - 1);
    if (r < 0) r = 0;
    if (r > 65535) r = 65535;
    return (int)r;
}

static WINAPI int tt_GetMouseMovePointsEx(UINT cbSize, MOUSEMOVEPOINT_ *lppt, MOUSEMOVEPOINT_ *lpptBuf, int nBufPoints, DWORD resolution)
{
    if (cbSize != sizeof(MOUSEMOVEPOINT_) || nBufPoints < 0 || nBufPoints > MMOVE_RING) {   /* 0: just the lookup (user32:input:1755) */
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    NTSTATUS pst = 0;
    size_t buf_bytes = 0;
    MOUSEMOVEPOINT_ in_pt;
    if (!lppt || (!lpptBuf && nBufPoints) || !tt_probe_read_range(lppt, sizeof *lppt, &pst) ||
        !tt_peek_copy(&in_pt, lppt, sizeof in_pt) ||
        !tt::checked_mul((size_t)nBufPoints, sizeof *lpptBuf, &buf_bytes) ||
        (nBufPoints && !tt_probe_write_range(lpptBuf, buf_bytes, &pst))) {
        tt_set_last_error(ERROR_NOACCESS);
        return -1;
    }
    if (resolution != GMMP_USE_DISPLAY_POINTS_ && resolution != GMMP_USE_HIGH_RESOLUTION_POINTS_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    if (!is_interactive_winsta()) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return -1;
    }
    MOUSEMOVEPOINT_ snap[MMOVE_RING];
    uint32_t cnt = 0;
    {
        tt::SysvScopedLock ml(mmove_lock);
        if (mmove_count == 0) {
            POINT cur = cursor_pos_get();
            mmove_ring[0] = { (int)cur.x, (int)cur.y, msg_time(), 0 };
            mmove_head = 1;
            mmove_count = 1;
        }
        cnt = mmove_count;
        for (uint32_t age = 0; age < cnt; age++) {
            uint32_t idx = (mmove_head + MMOVE_RING - 1u - age) % MMOVE_RING;
            snap[age] = mmove_ring[idx];
        }
    }

    RECT v = monitor_rect(0);
    for (int i = 1; i < tt_wl_monitor_count(); i++) {
        RECT m = monitor_rect(i);
        if (m.left < v.left) v.left = m.left;
        if (m.top < v.top) v.top = m.top;
        if (m.right > v.right) v.right = m.right;
        if (m.bottom > v.bottom) v.bottom = m.bottom;
    }
    int64_t vw = (int64_t)v.right - (int64_t)v.left;
    int64_t vh = (int64_t)v.bottom - (int64_t)v.top;

    int match = -1;
    for (uint32_t age = 0; age < cnt; age++) {
        int wx = snap[age].x & 0xFFFF;
        int wy = snap[age].y & 0xFFFF;
        if (wx == in_pt.x && wy == in_pt.y && (!in_pt.time || snap[age].time == in_pt.time)) {
            match = (int)age;
            break;
        }
    }
    if (match < 0 && resolution == GMMP_USE_HIGH_RESOLUTION_POINTS_) {
        for (uint32_t age = 0; age < cnt; age++) {
            int hx = scale_hires_coord(snap[age].x, v.left, vw);
            int hy = scale_hires_coord(snap[age].y, v.top, vh);
            if (hx == in_pt.x && hy == in_pt.y && (!in_pt.time || snap[age].time == in_pt.time)) {
                match = (int)age;
                break;
            }
        }
    }
    if (match < 0) {
        tt_set_last_error(ERROR_POINT_NOT_FOUND_);
        return -1;
    }
    int avail = (int)cnt - match;
    int ring_avail = MMOVE_RING - match;
    int out_n = ring_avail < nBufPoints ? ring_avail : nBufPoints;
    MOUSEMOVEPOINT_ out_pts[MMOVE_RING];
    for (int i = 0; i < out_n; i++) {
        if (i < avail) {
            MOUSEMOVEPOINT_ pt = snap[match + i];
            if (resolution == GMMP_USE_HIGH_RESOLUTION_POINTS_) {
                pt.x = scale_hires_coord(pt.x, v.left, vw);
                pt.y = scale_hires_coord(pt.y, v.top, vh);
            } else {
                pt.x &= 0xFFFF;
                pt.y &= 0xFFFF;
            }
            out_pts[i] = pt;
        } else {
            out_pts[i] = {};
        }
    }
    if (out_n > 0 && !tt_poke_copy(lpptBuf, out_pts, (size_t)out_n * sizeof out_pts[0])) {
        tt_set_last_error(ERROR_NOACCESS);
        return -1;
    }
    return out_n;
}

static WINAPI __attribute__((noinline)) BOOL tt_GetCurrentInputMessageSource(INPUT_MESSAGE_SOURCE_ *src)
{
    tt_undo_left();
    if (!src) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(src, sizeof *src, &pst) ||
        !tt_poke(&src->deviceType, cur_input_src_device) ||
        !tt_poke(&src->originId, cur_input_src_origin)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

/* as GetCurrentInputMessageSource, but only allowed while that one knows no device */
static WINAPI __attribute__((noinline)) BOOL tt_GetCIMSSM(INPUT_MESSAGE_SOURCE_ *src)
{
    tt_undo_left();
    if (!src || cur_input_src_device) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_GetCurrentInputMessageSource(src);
}

static WINAPI __attribute__((noinline, cold)) INT schedule_dispatch_foreign(HWND hwnd)
{
    return tt_xwin_owner(hwnd, NULL) ? 2 : 0;
}
static WINAPI TT_NOSP INT tt_ScheduleDispatchNotification(HWND hwnd)
{
    if (__builtin_expect(tt_window_get(hwnd) != nullptr, 1)) return 2;
    return schedule_dispatch_foreign(hwnd);
}

TT_EXPORTS("user32", user32_input, TT_X(GetCIMSSM), TT_X(ScheduleDispatchNotification), TT_X(LoadBitmapW), TT_X(LoadBitmapA), TT_X(DrawIcon), TT_X(CopyImage), TT_X(GetAsyncKeyState), TT_X(GetKeyState),
    TT_X(GetKeyboardState), TT_X(SetKeyboardState), TT_X(MapVirtualKeyW), TT_X(MapVirtualKeyExW), TT_X(MapVirtualKeyA), TT_X(MapVirtualKeyExA),
    TT_X(GetKeyNameTextW), TT_X(VkKeyScanW), TT_X(GetKeyboardLayout), TT_X(GetKeyboardLayoutList), TT_X(ActivateKeyboardLayout),
    TT_X(LoadKeyboardLayoutW), TT_X(LoadKeyboardLayoutA), TT_X(UnloadKeyboardLayout), TT_X(VkKeyScanA), TT_X(VkKeyScanExA), TT_X(VkKeyScanExW),
    TT_X(ToUnicode), TT_X(ToUnicodeEx), TT_X(GetCursorPos), TT_X(GetPhysicalCursorPos), TT_X(SetCursorPos),
    TT_X(SetPhysicalCursorPos), TT_X(ClipCursor), TT_X(GetClipCursor), TT_X(SetCursor), TT_X(GetCursor), TT_X(ShowCursor),
    TT_X(GetCursorInfo), TT_X(LoadImageW), TT_X(LoadImageA), TT_X(GetMouseMovePointsEx), TT_X(GetCurrentInputMessageSource),
    TT_X(TitaniaTestSetKeymap))

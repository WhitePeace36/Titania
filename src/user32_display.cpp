/* user32_display.cpp: monitors and display modes, QueryDisplayConfig, DPI and metrics (split from user32.cpp) */
#include "user32_internal.h"
#include "util/nested_suspend.h"
#define TT_BL_CACHED(dll, name) ({ static void *tt_bl_slot_ = nullptr; tt_cached_builtin(&tt_bl_slot_, "" dll, "" name); })
#include "monitor_list.h"
#include "util/box_vec.h"
#include "util/display_guid.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/muldiv64.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "util/unflocked_mmap.h"
#include "util/win_id.h"
#include "nls.h"
#include <limits.h>
#include <signal.h>
#include <memory>
#include <unordered_map>
#include <unordered_set>
extern int tt_mouse_buttons_swapped;
extern HWND tt_gdi_dc_window(HDC h);
extern int tt_host_pixel_geometry(void);
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* ------------------------------------------------------------------ monitors & display modes */

typedef struct { DWORD cbSize; RECT rcMonitor, rcWork; DWORD dwFlags; WCHAR szDevice[32]; } MONITORINFOEXW;
typedef struct { DWORD cbSize; RECT rcMonitor, rcWork; DWORD dwFlags; char szDevice[32]; } MONITORINFOEXA;
static bool windisc_rect_on(const RECT *r)
{
    int64_t l = r->left, t = r->top, rt = r->right, bt = r->bottom;
    if (l >= rt || t >= bt) { rt = l + 1; bt = t + 1; }
    return rt > 0 && l < 1024 && bt > 0 && t < 768;
}
/* Lock-free per-HWND Wayland output id for mapped floating top-level windows (WND-4):
 * packs (hwnd_gen << 16) | ((mon_id & 0xFFF) + 1) so slot reuse cannot ABA and window_monitor never takes tt_wl_lock. */
static uint32_t win_real_mon[MAX_WINDOWS];
void tt_user_on_window_monitor(HWND h, int mon_id)
{
    int idx = tt_xwin_index(h);
    if (idx < 0) return;
    uint32_t gen = (uint32_t)(uintptr_t)h >> 16;
    if (mon_id < 0) {
        uint32_t cur = __atomic_load_n(&win_real_mon[idx], __ATOMIC_RELAXED);
        if ((cur >> 16) == gen)
            __atomic_compare_exchange_n(&win_real_mon[idx], &cur, 0u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
        return;
    }
    __atomic_store_n(&win_real_mon[idx], (gen << 16) | (((uint32_t)mon_id & 0xFFFu) + 1u), __ATOMIC_RELEASE);
}
/* Lock-free, 0-spill per-window VRR query (0 = fixed refresh, 1 = VRR active). */
extern WINAPI tt_monitor *tt_wl_monitor_fast_ms(uint32_t mon_id, bool has_id, int mon_idx);
extern WINAPI uint32_t tt_vblank_vrr_active_ms(void *wl_output, const char *output_name);
WINAPI TT_NOSP uint32_t tt_hwnd_vrr_active_ms(HWND h)
{
    uint32_t mon_id = 0;
    bool has_id = false;
    int mon_idx = -1;
    if (h) {
        int idx = tt_xwin_index(h);
        if (idx >= 0) {
            uint32_t rm = __atomic_load_n(&win_real_mon[idx], __ATOMIC_ACQUIRE);
            if (rm && (rm >> 16) == ((uint32_t)(uintptr_t)h >> 16)) {
                mon_id = (rm & 0xFFFFu) - 1u;
                has_id = true;
            } else if (tt_window *w = window_get_inline(h)) {
                for (int d = 0; w && tt_is_child(w) && w->parent && d < 64; d++)
                    w = window_get_inline(w->parent);
                if (w) {
                    int ti = tt_xwin_index(w->hwnd);
                    if (ti >= 0) {
                        uint32_t trm = __atomic_load_n(&win_real_mon[ti], __ATOMIC_ACQUIRE);
                        if (trm && (trm >> 16) == ((uint32_t)(uintptr_t)w->hwnd >> 16)) {
                            mon_id = (trm & 0xFFFFu) - 1u;
                            has_id = true;
                        }
                    }
                    if (!has_id && __atomic_load_n(&w->fullscreen, __ATOMIC_RELAXED))
                        mon_idx = __atomic_load_n(&w->fs_monitor, __ATOMIC_RELAXED);
                }
            }
        }
    }
    tt_monitor *m = tt_wl_monitor_fast_ms(mon_id, has_id, mon_idx);
    if (!m) return 0u;
    return tt_vblank_vrr_active_ms(__atomic_load_n(&m->output, __ATOMIC_ACQUIRE), m->name);
}
int tt_user32::window_monitor(const tt_window *w, bool *on_screen)
{
    bool non_inter = tt_thread_has_teb() && !is_interactive_winsta();
    if (on_screen) *on_screen = true;
    if (!non_inter) {
        if (w->fullscreen) return w->fs_monitor;
        int mon1 = __atomic_load_n(&w->inherited_mon1, __ATOMIC_ACQUIRE);
        if (mon1 > 0 && mon1 - 1 < tt_wl_monitor_count())
            return mon1 - 1;
        /* Floating/mapped top-level windows (and their children) follow the real Wayland output (WND-4). */
        const tt_window *top = w;
        for (int d = 0; top && tt_is_child(top) && top->parent && d < 64; d++)
            top = tt_window_get(top->parent);
        if (top && !tt_is_child(top) && !top->message_only && !top->wl_popup && !top->overlay && !top->wl_parked && top->visible) {
            if (top->fullscreen) return top->fs_monitor;
            if (__atomic_load_n(&top->wl, __ATOMIC_ACQUIRE)) {
                int idx = tt_xwin_index(top->hwnd);
                if (idx >= 0) {
                    uint32_t v = __atomic_load_n(&win_real_mon[idx], __ATOMIC_ACQUIRE);
                    if (v && (v >> 16) == ((uint32_t)(uintptr_t)top->hwnd >> 16)) {
                        int mi = tt_wl_monitor_by_id((v & 0xFFFFu) - 1u);
                        if (mi >= 0) return mi;
                    }
                }
            }
        }
    }
    RECT r = w->rect;
    if (tt_is_child(w)) {
        if (tt_window *p = tt_window_get(w->parent)) {
            LONG x, y; client_origin(p, &x, &y); OffsetRect_(&r, x, y);
        } else {
            LONG x = 0, y = 0;
            if (foreign_parent_origin(w, &x, &y)) OffsetRect_(&r, x, y);
        }
    }
    if (non_inter) {
        if (on_screen) *on_screen = windisc_rect_on(&r);
        return 0;
    }
    uint32_t saved_ctx = thread_dpi_ctx;
    if (w->dpi_ctx) thread_dpi_ctx = w->dpi_ctx;
    int mi = monitor_from_rect(&r, on_screen);
    thread_dpi_ctx = saved_ctx;
    return mi;
}
/* MonitorFromWindow/Rect/Point: monitor i, or for something on no monitor: the nearest (i) with MONITOR_DEFAULTTONEAREST,
 * the primary (always index 0) with MONITOR_DEFAULTTOPRIMARY, else NULL */
static HMONITOR monitor_by_flags(int i, bool on_screen, DWORD f)
{
    if (i && !is_interactive_winsta()) i = 0;   /* a non-interactive window station has the one WinDisc monitor */
    if (on_screen || (f & 2 /* MONITOR_DEFAULTTONEAREST */)) return HMONITOR_OF(i);
    return (f & 1 /* MONITOR_DEFAULTTOPRIMARY */) ? HMONITOR_OF(0) : NULL;
}
static WINAPI __attribute__((noinline)) HMONITOR monitor_from_window_ms(HWND h, DWORD f)
{
    bool on_screen;
    if (tt_window *w = tt_window_get(h))
        return tt_one_monitor_list([&] {
            int i = window_monitor(w, &on_screen);
            return monitor_by_flags(i, on_screen, f);
        });
    tt_xwin_info xi;
    if (foreign(h, &xi)) return monitor_by_flags(xi.monitor, !xi.off_screen, f);
    if (h == tt_GetDesktopWindow()) return HMONITOR_OF(0);   /* covers the primary */
    tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    return (!h && (f & 3)) ? HMONITOR_OF(0) : NULL;
}
static WINAPI TT_NOSP HMONITOR tt_MonitorFromWindow(HWND h, DWORD f)
{
    if (__builtin_expect(f > 2 /* MONITOR_DEFAULTTONEAREST */, 0)) { tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */); return NULL; }
    if (__builtin_expect(!h && !(f & 3), 0)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    return monitor_from_window_ms(h, f);
}
static WINAPI __attribute__((noinline)) HMONITOR monitor_from_rect_inner(const RECT *r, DWORD f)
{
    if (!is_interactive_winsta()) return monitor_by_flags(0, windisc_rect_on(r), f);
    return tt_one_monitor_list([&] {
        bool on_screen;
        int i = monitor_from_rect(r, &on_screen);
        return monitor_by_flags(i, on_screen, f);
    });
}
static WINAPI TT_NOSP HMONITOR tt_MonitorFromRect(const RECT *r, DWORD f)
{
    if (__builtin_expect(f > 2 /* MONITOR_DEFAULTTONEAREST */, 0)) { tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */); return NULL; }
    NTSTATUS pst = 0;
    RECT rr;
    if (__builtin_expect(!r || !tt_probe_read_range(r, sizeof *r, &pst) || !tt_peek_copy(&rr, r, sizeof rr), 0)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
    return monitor_from_rect_inner(&rr, f);
}
static WINAPI TT_NOSP HMONITOR tt_MonitorFromPoint(POINT p, DWORD f)
{
    if (__builtin_expect(f > 2 /* MONITOR_DEFAULTTONEAREST */, 0)) { tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */); return NULL; }
    RECT r = { p.x, p.y, p.x, p.y };
    return monitor_from_rect_inner(&r, f);
}
/* MONITORINFO (40 bytes) or MONITORINFOEX: Windows validates the monitor handle first
 * (ERROR_INVALID_MONITOR_HANDLE), then accepts exactly sizeof(MONITORINFO) or the EX size of the
 * call's character set (GetMonitorInfoA passes anything but MONITORINFOEXA on to the W call). */
static WINAPI __attribute__((noinline)) BOOL get_monitor_info_slow_ms(HMONITOR h, void *mi, bool ansi)
{
    int i = monitor_index(h);
    bool vis = is_interactive_winsta();
    if (i < 0 || i >= (vis ? tt_wl_monitor_count() : 1)) {
        tt_set_last_error(1461 /* ERROR_INVALID_MONITOR_HANDLE */);
        return FALSE;
    }
    DWORD sz = 0;
    if (!mi || !tt_peek_copy(&sz, mi, sizeof sz)) {
        tt_set_last_error(ERROR_NOACCESS_);
        return FALSE;
    }
    bool ex_a = ansi && sz == sizeof(MONITORINFOEXA);
    if (!ex_a && sz != offsetof(MONITORINFOEXW, szDevice) && sz != sizeof(MONITORINFOEXW)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(mi, sz)) {
        tt_set_last_error(ERROR_NOACCESS_);
        return FALSE;
    }
    MONITORINFOEXW w = {};
    w.cbSize = sz;
    if (!vis) {   /* a non-interactive window station (a service's): one virtual 1024x768 primary, "WinDisc" (services:service:170) */
        static const WCHAR windisc[32] = { 'W', 'i', 'n', 'D', 'i', 's', 'c' };
        w.rcMonitor = w.rcWork = RECT{ 0, 0, 1024, 768 };
        w.dwFlags = 1 /* MONITORINFOF_PRIMARY */;
        memcpy(w.szDevice, windisc, sizeof windisc);
    } else {
        struct { int i; RECT r; tt_monitor *m; } a = tt_one_monitor_list([&] {
            int k = monitor_index(h);
            return decltype(a){ k, monitor_rect(k), tt_wl_monitor(k) };
        });
        if (a.i < 0) { tt_set_last_error(1461 /* ERROR_INVALID_MONITOR_HANDLE */); return FALSE; }   /* unplugged meanwhile */
        w.rcMonitor = w.rcWork = a.r;
        w.dwFlags = a.m->primary ? 1 : 0;
        memcpy(w.szDevice, a.m->device, 64);
    }
    if (ex_a) {
        MONITORINFOEXA out = {};
        out.cbSize = sz;
        out.rcMonitor = w.rcMonitor;
        out.rcWork = w.rcWork;
        out.dwFlags = w.dwFlags;
        int wn = 0;
        while (wn < 32 && w.szDevice[wn]) wn++;
        if (wn > 0) tt_utf16_to_acp(w.szDevice, wn, out.szDevice, 31);
        if (!tt_poke_copy(mi, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    if (!tt_poke_copy(mi, &w, sz)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    return TRUE;
}
static inline __attribute__((always_inline)) bool monitor_handle_plausible(HMONITOR h)
{
    uint32_t u = (uint32_t)(uintptr_t)h;
    return (u >= 0x6D000u && u < 0x6E000u) || (!TT_64 && u >= 0xD000u && u < 0xE000u);
}
static WINAPI TT_NOSP BOOL tt_GetMonitorInfoW(HMONITOR h, MONITORINFOEXW *mi)
{
    if (__builtin_expect(!monitor_handle_plausible(h), 0)) {
        tt_set_last_error(1461 /* ERROR_INVALID_MONITOR_HANDLE */);
        return FALSE;
    }
    return get_monitor_info_slow_ms(h, mi, false);
}
static WINAPI TT_NOSP BOOL tt_GetMonitorInfoA(HMONITOR h, MONITORINFOEXA *mi)
{
    if (__builtin_expect(!monitor_handle_plausible(h), 0)) {
        tt_set_last_error(1461 /* ERROR_INVALID_MONITOR_HANDLE */);
        return FALSE;
    }
    return get_monitor_info_slow_ms(h, mi, true);
}
typedef BOOL (WINAPI *monenum_fn)(HMONITOR, HDC, RECT *, LPARAM);
static WINAPI BOOL tt_EnumDisplayMonitors(HDC dc, const RECT *clip, monenum_fn fn, LPARAM lp)
{
    if (!tt_code_callable((const void *)fn)) {
        if (fn) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    RECT cr = {};
    if (clip && !tt_peek_copy(&cr, clip, sizeof cr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    RECT dc_dev = {};
    POINT screen_org = { 0, 0 };
    if (dc) {
        auto pGot = (DWORD (WINAPI *)(HANDLE))TT_BL_CACHED("gdi32", "GetObjectType");
        DWORD ot = pGot ? pGot(dc) : 0;
        if (ot != 3 /* OBJ_DC */ && ot != 10 /* OBJ_MEMDC */) return FALSE;
        auto pGcb = (int (WINAPI *)(HDC, RECT *))TT_BL_CACHED("gdi32", "GetClipBox");
        auto pLp2Dp = (BOOL (WINAPI *)(HDC, POINT *, int))TT_BL_CACHED("gdi32", "LPtoDP");
        if (!pGcb) return FALSE;
        RECT cbox = {};
        int ct = pGcb(dc, &cbox);
        if (ct == 0 /* ERROR */) return FALSE;
        if (ct == 1 /* NULLREGION */) return TRUE;
        POINT pts[2] = { { cbox.left, cbox.top }, { cbox.right, cbox.bottom } };
        if (pLp2Dp) pLp2Dp(dc, pts, 2);
        dc_dev = { std::min(pts[0].x, pts[1].x), std::min(pts[0].y, pts[1].y),
                   std::max(pts[0].x, pts[1].x), std::max(pts[0].y, pts[1].y) };
        if (clip) {
            POINT cpts[2] = { { cr.left, cr.top }, { cr.right, cr.bottom } };
            if (pLp2Dp) pLp2Dp(dc, cpts, 2);
            RECT cdev = { std::min(cpts[0].x, cpts[1].x), std::min(cpts[0].y, cpts[1].y),
                          std::max(cpts[0].x, cpts[1].x), std::max(cpts[0].y, cpts[1].y) };
            if (cdev.left == cdev.right || cdev.top == cdev.bottom) return TRUE;
            dc_dev.left = std::max(dc_dev.left, cdev.left);
            dc_dev.top = std::max(dc_dev.top, cdev.top);
            dc_dev.right = std::min(dc_dev.right, cdev.right);
            dc_dev.bottom = std::min(dc_dev.bottom, cdev.bottom);
        }
        if (dc_dev.left >= dc_dev.right || dc_dev.top >= dc_dev.bottom) return TRUE;
        if (HWND hw = tt_gdi_dc_window(dc)) {
            if (tt_window *w = tt_window_get(hw)) {
                tt_window *top = w;
                for (int d = 0; d < 64 && top->parent && tt_is_child(top); d++) {
                    tt_window *p = tt_window_get(top->parent);
                    if (!p) break;
                    top = p;
                }
                RECT sr = {};
                tt_window_surface_rect(top, &sr);
                POINT org = { 0, 0 };
                auto pGdo = (BOOL (WINAPI *)(HDC, POINT *))TT_BL_CACHED("gdi32", "GetDCOrgEx");
                if (pGdo && pGdo(dc, &org)) {
                    screen_org.x = sr.left + org.x;
                    screen_org.y = sr.top + org.y;
                } else {
                    LONG cx = 0, cy = 0;
                    tt_window_client_origin(w, &cx, &cy);
                    screen_org = { cx, cy };
                }
            }
        }
    } else if (clip && (cr.left >= cr.right || cr.top >= cr.bottom)) {
        return TRUE;
    }
    bool vis = is_interactive_winsta();
    struct mon_item { HMONITOR h; RECT r; };   /* before the first call: the program may take its time in it */
    auto *a_box = new (std::nothrow) std::vector<mon_item>();
    if (!a_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::unique_ptr<std::vector<mon_item>> a_own(a_box);
    tt::UnwindUndo a_undo(a_box, [](void *p) { delete static_cast<std::vector<mon_item> *>(p); });
    bool oom = false;
    *a_box = tt_one_monitor_list([&] {
        int n = vis ? tt_wl_monitor_count() : 1;
        std::vector<mon_item> l;
        if (n > 0) {
            if (!tt::try_vec_grow(l, (size_t)n)) { oom = true; return l; }
            for (int i = 0; i < n; i++)
                l.push_back({ HMONITOR_OF(i), vis ? monitor_rect(i) : RECT{ 0, 0, 1024, 768 } });
        }
        return l;
    });
    if (oom) { a_undo.end(); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (size_t i = 0; i < a_box->size(); i++) {
        RECT r = (*a_box)[i].r;
        if (dc) {
            r.left -= screen_org.x; r.top -= screen_org.y;
            r.right -= screen_org.x; r.bottom -= screen_org.y;
            if (r.left < dc_dev.left) r.left = dc_dev.left;
            if (r.top < dc_dev.top) r.top = dc_dev.top;
            if (r.right > dc_dev.right) r.right = dc_dev.right;
            if (r.bottom > dc_dev.bottom) r.bottom = dc_dev.bottom;
            if (r.left >= r.right || r.top >= r.bottom) continue;
        } else if (clip) {
            if (r.left < cr.left) r.left = cr.left;
            if (r.top < cr.top) r.top = cr.top;
            if (r.right > cr.right) r.right = cr.right;
            if (r.bottom > cr.bottom) r.bottom = cr.bottom;
            if (r.left >= r.right || r.top >= r.bottom) continue;
        }
        tt::KernelCallback kernel;
        if (!fn((*a_box)[i].h, dc, &r, lp)) { a_undo.end(); return FALSE; }
    }
    a_undo.end();
    return TRUE;
}

/* DEVMODEW / DEVMODEA (full Win11 SDK layout; EnumDisplaySettings writes the display prefix up to dmICMMethod) */
typedef struct {
    WCHAR dmDeviceName[32]; WORD dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra; DWORD dmFields;
    POINT dmPosition; DWORD dmDisplayOrientation, dmDisplayFixedOutput; short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    WCHAR dmFormName[32]; WORD dmLogPixels; DWORD dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
    DWORD dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
} DEVMODEW;
typedef struct {
    char dmDeviceName[32]; WORD dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra; DWORD dmFields;
    POINT dmPosition; DWORD dmDisplayOrientation, dmDisplayFixedOutput; short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    char dmFormName[32]; WORD dmLogPixels; DWORD dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
    DWORD dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
} DEVMODEA;
static_assert(sizeof(DEVMODEW) == 220 && sizeof(DEVMODEA) == 156 &&
              offsetof(DEVMODEW, dmICMMethod) == 188 && offsetof(DEVMODEA, dmICMMethod) == 124, "DEVMODE layout");
#define DM_BITSPERPEL 0x40000
#define DM_PELSWIDTH 0x80000
#define DM_PELSHEIGHT 0x100000
#define DM_DISPLAYFREQUENCY 0x400000
#define DM_POSITION 0x20

/* emulated mode list: common resolutions up to the native one (aspect-preserving scaling by the compositor) */
static const int std_modes[][2] = { { 640, 480 }, { 800, 600 }, { 1024, 768 }, { 1152, 864 }, { 1280, 720 }, { 1280, 800 }, { 1280, 960 }, { 1280, 1024 },
    { 1366, 768 }, { 1440, 900 }, { 1600, 900 }, { 1600, 1200 }, { 1680, 1050 }, { 1920, 1080 }, { 1920, 1200 }, { 2560, 1080 }, { 2560, 1440 },
    { 2560, 1600 }, { 3440, 1440 }, { 3840, 2160 }, { 5120, 2880 }, { 7680, 4320 } };

static int device_monitor(const WCHAR *dev)
{
    if (!dev) return 0;
    size_t len = 0;
    if (!tt_safe_cwcsnlen(dev, 64, &len)) { tt_set_last_error(ERROR_NOACCESS_); return -1; }
    if (len >= 64) return -1;
    WCHAR buf[64];
    if (len && !tt_peek_copy(buf, dev, len * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS_); return -1; }
    buf[len] = 0;
    for (int i = 0; i < tt_wl_monitor_count(); i++) if (!wcscmp_ci(tt_wl_monitor(i)->device, buf)) return i;
    return -1;
}
static bool read_disp_dev_a(LPCSTR dev, std::u16string &out)
{
    out.clear();
    if (!dev) return true;
    size_t len = 0;
    if (!tt_safe_cstrnlen(dev, 64, &len)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
    if (len >= 64) { out = u"\xFFFF"; return true; }
    if (!len) return true;
    char abuf[65];
    if (!tt_peek_copy(abuf, dev, len)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
    abuf[len] = 0;
    WCHAR wbuf[128] = {};
    int wn = tt_acp_to_utf16(abuf, (int)len, wbuf, 127);
    if (wn < 0) wn = 0;
    if (!tt::try_str_reset_resize(out, (size_t)wn)) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return false; }
    if (wn) memcpy(&out[0], wbuf, (size_t)wn * sizeof(WCHAR));
    return true;
}
#define DM_DISPLAYORIENTATION_ 0x00000080u
#define EDS_ROTATEDMODE_ 0x00000004u

static bool aspect_near(int w1, int h1, int w2, int h2)
{
    int64_t a = (int64_t)w1 * h2, b = (int64_t)w2 * h1;
    int64_t diff = a > b ? a - b : b - a;
    int64_t lo = a < b ? a : b;
    return diff * 32 <= lo;   /* ~3.1% tolerance: 1366x768 ~= 16:9, 2560x1080 ~= 3440x1440, 16:10 != 16:9 */
}
static bool std_mode_fits(int mw, int mh, int nw, int nh)
{
    if (nw <= 0 || nh <= 0 || mw > nw || mh > nh || (mw == nw && mh == nh)) return false;
    if (3 * mw <= 4 * mh) return true;   /* classic 4:3 and 5:4 compatibility modes */
    if (aspect_near(mw, mh, nw, nh)) return true;   /* same aspect ratio as the monitor */
    /* ultrawide (>16:9, e.g. 21:9/32:9): also expose standard 16:9 pillarboxed modes */
    return (int64_t)nw * 9 * 32 > (int64_t)nh * 16 * 33 && aspect_near(mw, mh, 16, 9);
}
static DWORD mode_count(int mon)
{
    tt_monitor *m = tt_wl_monitor(mon);
    int nw = proc_dpi_aware() ? m->native_w : m->logical_w, nh = proc_dpi_aware() ? m->native_h : m->logical_h;
    DWORD k = 0;
    for (size_t i = 0; i < sizeof std_modes / sizeof std_modes[0]; i++) {
        if (!std_mode_fits(std_modes[i][0], std_modes[i][1], nw, nh)) continue;
        k++;
    }
    return k + 1;
}
static bool mode_at(int mon, DWORD idx, int *w, int *h)
{
    tt_monitor *m = tt_wl_monitor(mon);
    int nw = proc_dpi_aware() ? m->native_w : m->logical_w, nh = proc_dpi_aware() ? m->native_h : m->logical_h;
    DWORD k = 0;
    for (size_t i = 0; i < sizeof std_modes / sizeof std_modes[0]; i++) {
        if (!std_mode_fits(std_modes[i][0], std_modes[i][1], nw, nh)) continue;
        if (k++ == idx) { *w = std_modes[i][0]; *h = std_modes[i][1]; return true; }
    }
    if (k == idx) { *w = nw; *h = nh; return true; }   /* native mode last (largest) */
    return false;
}
/* EnumDisplaySettings writes the display part of DEVMODE (up to dmICMMethod) whatever dmSize says and reports
 * that size with dmDriverExtra 0, as Windows does (Wine's monitor tests). Bug: dmSize, dmSpecVersion, dmDriverExtra
 * and the fields in between were left as the caller had them (uninitialised in most callers) */
static void fill_devmode(DEVMODEW *dm, int mon, int w, int h, int bpp = 32, DWORD orient = 0)
{
    tt_monitor *m = tt_wl_monitor(mon);
    RECT r = monitor_rect(mon);
    constexpr size_t disp_sz = offsetof(DEVMODEW, dmICMMethod);
    memset(dm, 0, disp_sz);
    dm->dmSpecVersion = dm->dmDriverVersion = 0x401 /* DM_SPECVERSION */;
    dm->dmSize = (WORD)disp_sz;
    dm->dmFields = DM_BITSPERPEL | DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY | DM_POSITION | DM_DISPLAYORIENTATION_ | 0x00200000u /* DM_DISPLAYFLAGS */;
    dm->dmBitsPerPel = (DWORD)bpp; dm->dmPelsWidth = (DWORD)w; dm->dmPelsHeight = (DWORD)h;
    dm->dmDisplayFrequency = (DWORD)((m->refresh_mhz + 500) / 1000);
    if (!dm->dmDisplayFrequency) dm->dmDisplayFrequency = 60;
    dm->dmPosition.x = r.left; dm->dmPosition.y = r.top;
    dm->dmDisplayOrientation = orient;
    memcpy(dm->dmDeviceName, m->device, 64);
}
static ULONG display_uniqueness = 1;
static pthread_mutex_t emu_mode_lock = PTHREAD_MUTEX_INITIALIZER;
struct disp_shm_mon {
    int32_t cur_w, cur_h, cur_bpp;
    uint32_t reg_valid;
    int32_t reg_w, reg_h, reg_bpp;
    uint32_t fs_tag;
    int32_t fs_pid;
    uint16_t cur_orient, reg_orient;
};
struct disp_shm_table {
    uint64_t cookie;
    uint64_t seq;   /* even: stable, odd: write in progress (seqlock for lock-free EnumDisplaySettings) */
    disp_shm_mon mon[16];
};
static_assert(offsetof(disp_shm_table, seq) == 8 && offsetof(disp_shm_table, mon) == 16, "32/64 SHM layout");
static constexpr size_t DISP_SHM_HDR_SZ = offsetof(disp_shm_table, mon);
static std::vector<disp_shm_mon> disp_local;
static uint8_t *disp_shm_base = nullptr;
static const disp_shm_table *disp_shm_hdr = nullptr;   /* permanent 1-page RO mapping for lock-free seq reads */
static size_t disp_shm_cap = 0;
static size_t disp_shm_map_bytes = 0;
static bool disp_shm_inited = false;
static int disp_shm_fd = -1;
static uint32_t disp_my_tag = 0;
static uint64_t disp_local_seq = 2;
static uint64_t disp_synced_seq = 0;
static uint32_t disp_synced_topo = 0;
static uint32_t disp_synced_nmon = 0;
static uint8_t disp_synced_dpi_aware = 2;
static int32_t disp_foreign_fs_pid = 0;   /* 0 = none, >0 = single foreign fs_pid, -1 = multiple */
static uint64_t disp_fs_checked_100ns = 0;
struct disp_reg_cache_entry {
    uint32_t valid;
    int32_t w, h, bpp;
    uint16_t orient;
};
static std::vector<disp_reg_cache_entry> disp_reg_cache;   /* protected by disp_state_lock */
static uint32_t disp_reg_any_valid = 0;
static uint32_t mon_orient_nonzero = 0;

/* Dynamic per-monitor display state (no fixed 16/64 monitor caps; leaf lock ordered strictly inside emu_mode_lock). */
static pthread_mutex_t disp_state_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t disp_state_topo = 0;
static std::unordered_map<uint32_t, uint32_t> mon_orient_map;
static std::unordered_set<uint32_t> dc_boot_persist_set;
static std::unordered_set<uint32_t> dc_disable_virt_res_set;

/* Lock-free atomic snapshot/retired chain for per-monitor DPI step (zero monitor cap, zero locked writes on reader path). */
struct dc_dpi_entry { uint32_t id; int step; };
struct dc_dpi_snap { dc_dpi_snap *prev; size_t n; size_t cap; dc_dpi_entry entries[]; };
static dc_dpi_snap *dc_dpi_cur = nullptr;

static void maybe_prune_disp_state(void)
{
    uint32_t topo = tt_user_monitor_topology();
    if (__builtin_expect(topo == __atomic_load_n(&disp_state_topo, __ATOMIC_ACQUIRE), 1)) return;
    int n = tt_wl_monitor_count();
    uint32_t lim = n > 0 ? (uint32_t)n : 0u;
    tt::SysvScopedLock l(disp_state_lock);
    if (topo == disp_state_topo) return;
    __atomic_store_n(&disp_state_topo, topo, __ATOMIC_RELEASE);
    for (auto it = mon_orient_map.begin(); it != mon_orient_map.end(); )
        it = it->first >= lim ? mon_orient_map.erase(it) : std::next(it);
    __atomic_store_n(&mon_orient_nonzero, (uint32_t)mon_orient_map.size(), __ATOMIC_RELEASE);
    for (auto it = dc_boot_persist_set.begin(); it != dc_boot_persist_set.end(); )
        it = *it >= lim ? dc_boot_persist_set.erase(it) : std::next(it);
    for (auto it = dc_disable_virt_res_set.begin(); it != dc_disable_virt_res_set.end(); )
        it = *it >= lim ? dc_disable_virt_res_set.erase(it) : std::next(it);
}
static uint32_t get_mon_orient(int mon)
{
    if (mon < 0) return 0;
    if (__builtin_expect(__atomic_load_n(&mon_orient_nonzero, __ATOMIC_ACQUIRE) == 0, 1)) return 0;
    maybe_prune_disp_state();
    tt::SysvScopedLock l(disp_state_lock);
    auto it = mon_orient_map.find((uint32_t)mon);
    return it == mon_orient_map.end() ? 0u : it->second;
}
static void set_mon_orient(int mon, uint32_t v)
{
    if (mon < 0) return;
    maybe_prune_disp_state();
    tt::SysvScopedLock l(disp_state_lock);
    uint32_t k = (uint32_t)mon;
    if (v == 0) {
        mon_orient_map.erase(k);
        __atomic_store_n(&mon_orient_nonzero, (uint32_t)mon_orient_map.size(), __ATOMIC_RELEASE);
        return;
    }
    auto it = mon_orient_map.find(k);
    if (it != mon_orient_map.end()) {
        it->second = v;
        return;
    }
    if (!tt::try_hash_insert_probe(mon_orient_map)) return;
    mon_orient_map.emplace(k, v);
    __atomic_store_n(&mon_orient_nonzero, (uint32_t)mon_orient_map.size(), __ATOMIC_RELEASE);
}
static int get_dc_dpi_step(UINT id)
{
    const dc_dpi_snap *s = __atomic_load_n(&dc_dpi_cur, __ATOMIC_ACQUIRE);
    if (!s) return 0;
    size_t n = __atomic_load_n(&s->n, __ATOMIC_ACQUIRE);
    for (size_t i = 0; i < n; i++)
        if (s->entries[i].id == id)
            return __atomic_load_n(&s->entries[i].step, __ATOMIC_ACQUIRE);
    return 0;
}
static void set_dc_dpi_step(UINT id, int step)
{
    tt::SysvScopedLock l(disp_state_lock);
    dc_dpi_snap *s = __atomic_load_n(&dc_dpi_cur, __ATOMIC_RELAXED);
    if (s) {
        for (size_t i = 0; i < s->n; i++) {
            if (s->entries[i].id == id) {
                __atomic_store_n(&s->entries[i].step, step, __ATOMIC_RELEASE);
                return;
            }
        }
        if (s->n < s->cap) {
            s->entries[s->n].id = id;
            __atomic_store_n(&s->entries[s->n].step, step, __ATOMIC_RELAXED);
            __atomic_store_n(&s->n, s->n + 1, __ATOMIC_RELEASE);
            return;
        }
    } else if (step == 0) {
        return;
    }
    size_t old_n = s ? s->n : 0;
    size_t new_cap = s ? s->cap * 2 : 8;
    size_t ent_bytes = 0, total_bytes = 0;
    if (new_cap < old_n + 1 ||
        __builtin_mul_overflow(new_cap, sizeof(dc_dpi_entry), &ent_bytes) ||
        __builtin_add_overflow(offsetof(dc_dpi_snap, entries), ent_bytes, &total_bytes))
        return;
    dc_dpi_snap *ns = (dc_dpi_snap *)malloc(total_bytes);
    if (!ns) return;
    ns->prev = s;
    ns->n = old_n + 1;
    ns->cap = new_cap;
    for (size_t i = 0; i < old_n; i++)
        ns->entries[i] = { s->entries[i].id, __atomic_load_n(&s->entries[i].step, __ATOMIC_RELAXED) };
    ns->entries[old_n] = { id, step };
    __atomic_store_n(&dc_dpi_cur, ns, __ATOMIC_RELEASE);
}
static bool get_dc_flag(const std::unordered_set<uint32_t> &s, UINT id)
{
    maybe_prune_disp_state();
    tt::SysvScopedLock l(disp_state_lock);
    return s.count(id) != 0;
}
static void set_dc_flag(std::unordered_set<uint32_t> &s, UINT id, bool on)
{
    maybe_prune_disp_state();
    tt::SysvScopedLock l(disp_state_lock);
    if (!on) { s.erase(id); return; }
    if (s.find(id) != s.end()) return;
    if (!tt::try_hash_insert_probe(s)) return;
    s.insert(id);
}

static bool disp_shm_flock(int fd, short type)
{
    struct flock fl = {};
    fl.l_type = type; fl.l_whence = SEEK_SET; fl.l_start = 0; fl.l_len = 1;
    int cmd = (type == F_UNLCK) ? F_OFD_SETLK : F_OFD_SETLKW;
    int fallback = (type == F_UNLCK) ? F_SETLK : F_SETLKW;
    for (;;) {
        int r;
        if (type != F_UNLCK) {
            tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend();
            r = fcntl(fd, cmd, &fl);
            int err = errno;
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
            errno = err;
        } else {
            r = fcntl(fd, cmd, &fl);
        }
        if (r == 0) return true;
        if (errno == EINTR) continue;
        if (errno == EINVAL && cmd != fallback) { cmd = fallback; continue; }
        return false;
    }
}
static bool disp_shm_remap_locked(size_t min_slots)
{
    if (disp_shm_fd < 0) return false;
    size_t want_slots = std::max<size_t>(16, ((min_slots + 15u) / 16u) * 16u);
    size_t bytes = 0;
    if (!tt::checked_mul(want_slots, sizeof(disp_shm_mon), &bytes) || bytes > SIZE_MAX - DISP_SHM_HDR_SZ) return false;
    bytes += DISP_SHM_HDR_SZ;
    struct stat st{};
    if (fstat(disp_shm_fd, &st) == 0 && st.st_size > 0 && (uint64_t)st.st_size > (uint64_t)bytes &&
        (uint64_t)st.st_size <= (uint64_t)SIZE_MAX)
        bytes = (size_t)st.st_size;
    if (!tt_fd_fill(disp_shm_fd, bytes)) return false;
    void *p = tt::mmap_unflocked(disp_shm_fd, bytes, PROT_READ | PROT_WRITE);
    if (p == MAP_FAILED) return false;
    if (disp_shm_base) munmap(disp_shm_base, disp_shm_map_bytes);
    disp_shm_base = static_cast<uint8_t *>(p);
    disp_shm_map_bytes = bytes;
    disp_shm_cap = (bytes - DISP_SHM_HDR_SZ) / sizeof(disp_shm_mon);
    return true;
}
static void disp_shm_init_locked(void)
{
    if (disp_shm_inited) return;
    disp_shm_inited = true;
    disp_my_tag = tt_proc_tag(tt_proc_start((pid_t)tt_self_pid()));
    char name[96]; uint64_t cookie = 0;
    if (tt_session_shm_name(name, sizeof name, "disp2", &cookie) && disp_my_tag) {
        int fd = tt_session_shm_open(name);
        if (fd >= 0) {
            struct stat st;
            if (!fstat(fd, &st) && st.st_uid == getuid() && !(st.st_mode & 077)) {
                disp_shm_fd = fd;
                if (disp_shm_flock(fd, F_WRLCK)) {
                    if (disp_shm_remap_locked(16)) {
                        auto *hdr = reinterpret_cast<disp_shm_table *>(disp_shm_base);
                        if (hdr->cookie != cookie) {
                            memset(disp_shm_base + DISP_SHM_HDR_SZ, 0, disp_shm_cap * sizeof(disp_shm_mon));
                            __atomic_store_n(&hdr->seq, 2ull, __ATOMIC_RELEASE);
                            __atomic_store_n(&hdr->cookie, cookie, __ATOMIC_RELEASE);
                        } else if (__atomic_load_n(&hdr->seq, __ATOMIC_RELAXED) == 0) {
                            __atomic_store_n(&hdr->seq, 2ull, __ATOMIC_RELEASE);
                        }
                        void *hp = tt::mmap_unflocked(fd, 4096, PROT_READ);
                        if (hp != MAP_FAILED)
                            __atomic_store_n(&disp_shm_hdr, static_cast<const disp_shm_table *>(hp), __ATOMIC_RELEASE);
                        disp_shm_flock(fd, F_UNLCK);
                        return;
                    }
                    disp_shm_flock(fd, F_UNLCK);
                }
                disp_shm_fd = -1;
            }
            close(fd);
        }
    }
}
static disp_shm_mon *disp_shm_slot_locked(int mon)
{
    if (mon < 0) return nullptr;
    size_t idx = (size_t)mon;
    if (disp_shm_fd >= 0) {
        if (idx >= disp_shm_cap && !disp_shm_remap_locked(idx + 1)) return nullptr;
        return reinterpret_cast<disp_shm_mon *>(disp_shm_base + DISP_SHM_HDR_SZ) + idx;
    }
    if (idx >= disp_local.size()) {
        size_t need = idx + 1;
        if (!tt::try_vec_grow(disp_local, need)) return nullptr;
        disp_local.resize(need);
    }
    return &disp_local[idx];
}
struct disp_shm_guard {
    bool locked_fd = false;
    disp_shm_guard() {
        tt_nosuspend_enter();
        pthread_mutex_lock(&emu_mode_lock);
        disp_shm_init_locked();
        if (disp_shm_fd >= 0)
            locked_fd = disp_shm_flock(disp_shm_fd, F_WRLCK);
    }
    ~disp_shm_guard() {
        if (locked_fd) disp_shm_flock(disp_shm_fd, F_UNLCK);
        pthread_mutex_unlock(&emu_mode_lock);
        tt_nosuspend_leave();
    }
};
static inline uint64_t disp_shm_seq_read_locked(void)
{
    if (disp_shm_fd >= 0 && disp_shm_base) {
        auto *hdr = reinterpret_cast<disp_shm_table *>(disp_shm_base);
        uint64_t s = __atomic_load_n(&hdr->seq, __ATOMIC_ACQUIRE);
        if (s == 0 || (s & 1u)) {
            /* Repair crashed writer or legacy zero sequence under F_WRLCK */
            s = (s | 1u) + 1u;
            __atomic_store_n(&hdr->seq, s, __ATOMIC_RELEASE);
        }
        return s;
    }
    return __atomic_load_n(&disp_local_seq, __ATOMIC_ACQUIRE);
}
static inline void disp_shm_bump_seq_locked(void)
{
    if (disp_shm_fd >= 0 && disp_shm_base) {
        auto *hdr = reinterpret_cast<disp_shm_table *>(disp_shm_base);
        uint64_t s = __atomic_load_n(&hdr->seq, __ATOMIC_RELAXED);
        uint64_t next = ((s | 1u) + 1u);
        if (next == 0) next = 2;
        __atomic_store_n(&hdr->seq, next, __ATOMIC_RELEASE);
    } else {
        uint64_t next = __atomic_load_n(&disp_local_seq, __ATOMIC_RELAXED) + 2u;
        if (next == 0) next = 2;
        __atomic_store_n(&disp_local_seq, next, __ATOMIC_RELEASE);
    }
}
static void disp_reg_cache_store_locked(int mon, const disp_shm_mon &sm)
{
    if (mon < 0) return;
    tt::SysvScopedLock l(disp_state_lock);
    size_t idx = (size_t)mon;
    if (idx >= disp_reg_cache.size()) {
        if (!tt::try_vec_grow(disp_reg_cache, idx + 1)) return;
        disp_reg_cache.resize(idx + 1, disp_reg_cache_entry{});
    }
    disp_reg_cache[idx] = { sm.reg_valid, sm.reg_w, sm.reg_h, sm.reg_bpp, sm.reg_orient };
    uint32_t any = 0;
    for (const auto &e : disp_reg_cache) if (e.valid) { any = 1; break; }
    __atomic_store_n(&disp_reg_any_valid, any, __ATOMIC_RELEASE);
}
static bool disp_sync_mon_locked(int mon, int32_t *foreign_fs_pid = nullptr)
{
    disp_shm_mon *smp = disp_shm_slot_locked(mon);
    if (!smp) return false;
    disp_shm_mon &sm = *smp;
    bool mutated = false;
    if (sm.fs_pid > 0 && sm.fs_pid != (int32_t)tt_self_pid()) {
        if (!tt_proc_alive_tag((pid_t)sm.fs_pid, sm.fs_tag)) {
            /* Fullscreen process exited: Win11 restores display to saved registry mode (or native). */
            sm.fs_pid = 0; sm.fs_tag = 0;
            if (sm.reg_valid) { sm.cur_w = sm.reg_w; sm.cur_h = sm.reg_h; sm.cur_bpp = sm.reg_bpp == 32 ? 0 : sm.reg_bpp; sm.cur_orient = sm.reg_orient; }
            else { sm.cur_w = sm.cur_h = sm.cur_bpp = 0; sm.cur_orient = 0; }
            disp_shm_bump_seq_locked();
            mutated = true;
        } else if (foreign_fs_pid) {
            if (*foreign_fs_pid == 0) *foreign_fs_pid = sm.fs_pid;
            else if (*foreign_fs_pid != sm.fs_pid) *foreign_fs_pid = -1;
        }
    }
    disp_reg_cache_store_locked(mon, sm);
    tt_monitor *m = tt_wl_monitor(mon);
    int nw = proc_dpi_aware() ? m->native_w : m->logical_w, nh = proc_dpi_aware() ? m->native_h : m->logical_h;
    int ew = (sm.cur_w == nw && sm.cur_h == nh) ? 0 : sm.cur_w;
    int eh = (sm.cur_w == nw && sm.cur_h == nh) ? 0 : sm.cur_h;
    int eb = sm.cur_bpp == 32 ? 0 : sm.cur_bpp;
    uint32_t eo = sm.cur_orient <= 3 ? sm.cur_orient : 0;
    if (m->emu_w != ew || m->emu_h != eh || m->emu_bpp != eb || get_mon_orient(mon) != eo) {
        tt_wl_monitor_emulate(mon, ew, eh, eb);
        set_mon_orient(mon, eo);
        __atomic_add_fetch(&display_uniqueness, 1, __ATOMIC_RELAXED);
    }
    return mutated;
}
static void disp_sync_if_needed(int mon)
{
    uint32_t topo = tt_user_monitor_topology();
    uint8_t dpi_aware = proc_dpi_aware() ? 1 : 0;
    uint64_t synced = __atomic_load_n(&disp_synced_seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(synced != 0 &&
                         topo == __atomic_load_n(&disp_synced_topo, __ATOMIC_ACQUIRE) &&
                         dpi_aware == __atomic_load_n(&disp_synced_dpi_aware, __ATOMIC_ACQUIRE) &&
                         mon >= 0 && (uint32_t)mon < __atomic_load_n(&disp_synced_nmon, __ATOMIC_ACQUIRE), 1)) {
        const disp_shm_table *hdr = __atomic_load_n(&disp_shm_hdr, __ATOMIC_ACQUIRE);
        uint64_t cur_seq = hdr ? __atomic_load_n(&hdr->seq, __ATOMIC_ACQUIRE)
                               : (disp_shm_fd < 0 ? __atomic_load_n(&disp_local_seq, __ATOMIC_ACQUIRE) : 0ull);
        if (__builtin_expect(cur_seq == synced && (cur_seq & 1u) == 0, 1)) {
            int32_t fpid = __atomic_load_n(&disp_foreign_fs_pid, __ATOMIC_ACQUIRE);
            if (__builtin_expect(fpid == 0, 1))
                return;
            if (fpid > 0 && (kill((pid_t)fpid, 0) == 0 || errno == EPERM)) {
                uint64_t now = tt_monotonic_100ns();
                uint64_t prev = __atomic_load_n(&disp_fs_checked_100ns, __ATOMIC_ACQUIRE);
                if (now >= prev && (now - prev) < 2500000ull)   /* alive pid: throttle /proc tag check to 250 ms */
                    return;
            }
        }
    }
    disp_shm_guard g;
    int cnt = tt_wl_monitor_count();
    int limit = std::max(cnt, mon + 1);
    int32_t foreign_fs_pid = 0;
    for (int i = 0; i < limit; i++)
        disp_sync_mon_locked(i, &foreign_fs_pid);
    uint64_t seq = disp_shm_seq_read_locked();
    __atomic_store_n(&disp_foreign_fs_pid, foreign_fs_pid, __ATOMIC_RELEASE);
    if (foreign_fs_pid != 0) __atomic_store_n(&disp_fs_checked_100ns, tt_monotonic_100ns(), __ATOMIC_RELEASE);
    __atomic_store_n(&disp_synced_topo, tt_user_monitor_topology(), __ATOMIC_RELEASE);
    __atomic_store_n(&disp_synced_dpi_aware, proc_dpi_aware() ? 1 : 0, __ATOMIC_RELEASE);
    __atomic_store_n(&disp_synced_nmon, (uint32_t)limit, __ATOMIC_RELEASE);
    __atomic_store_n(&disp_synced_seq, seq, __ATOMIC_RELEASE);
}
static BOOL enum_display_settings_w_core(LPCWSTR dev, DWORD idx, DEVMODEW *out, DWORD flags)
{
    int mon = device_monitor(dev);
    if (mon < 0) return FALSE;
    tt_monitor *m = tt_wl_monitor(mon);
    int w, h, bpp = 32;
    DWORD orient = 0;
    if (idx == (DWORD)-1 /* ENUM_CURRENT_SETTINGS */) {
        disp_sync_if_needed(mon);
        m = tt_wl_monitor(mon);   /* (a new list) */
        w = monitor_w(m); h = monitor_h(m);
        int eb = __atomic_load_n(&m->emu_bpp, __ATOMIC_RELAXED);
        if (eb) bpp = eb;
        orient = get_mon_orient(mon);
    } else if (idx == (DWORD)-2 /* ENUM_REGISTRY_SETTINGS: saved registry mode, else native mode */) {
        int nw = proc_dpi_aware() ? m->native_w : m->logical_w, nh = proc_dpi_aware() ? m->native_h : m->logical_h;
        w = nw; h = nh; bpp = 32;
        disp_sync_if_needed(mon);
        if (__atomic_load_n(&disp_reg_any_valid, __ATOMIC_ACQUIRE)) {
            tt::SysvScopedLock l(disp_state_lock);
            if ((size_t)mon < disp_reg_cache.size() && disp_reg_cache[(size_t)mon].valid) {
                const auto &rc = disp_reg_cache[(size_t)mon];
                if (rc.w > 0 && rc.h > 0) { w = rc.w; h = rc.h; }
                if (rc.bpp > 0) bpp = rc.bpp;
                orient = rc.orient <= 3 ? rc.orient : 0;
            }
        }
    } else if (flags & EDS_ROTATEDMODE_) {
        DWORD n = mode_count(mon);
        if (idx >= n * 4u) { tt_set_last_error(18); return FALSE; }
        orient = idx / n;
        if (!mode_at(mon, idx % n, &w, &h)) { tt_set_last_error(18); return FALSE; }
        if (orient == 1 || orient == 3) { int t = w; w = h; h = t; }
    } else {
        if (!mode_at(mon, idx, &w, &h)) { tt_set_last_error(18); return FALSE; }
        disp_sync_if_needed(mon);
        orient = get_mon_orient(mon);
        if (orient == 1 || orient == 3) { int t = w; w = h; h = t; }
    }
    fill_devmode(out, mon, w, h, bpp, orient);
    return TRUE;
}
static BOOL enum_display_settings_w(LPCWSTR dev, DWORD idx, DEVMODEW *dm, DWORD flags, bool clamp_dm_size)
{
    if (!dm) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DEVMODEW tmp = {};
    if (!enum_display_settings_w_core(dev, idx, &tmp, flags)) return FALSE;
    constexpr size_t disp_sz = offsetof(DEVMODEW, dmICMMethod);
    NTSTATUS pst = 0;
    WORD orig_sz = 0;
    size_t write_sz = disp_sz;
    if (clamp_dm_size) {
        if (!tt_probe_read_range(&dm->dmSize, sizeof(WORD), &pst) || !tt_peek_copy(&orig_sz, &dm->dmSize, sizeof(WORD))) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        if (orig_sz > 0 && orig_sz < disp_sz) write_sz = orig_sz;
    }
    if (!tt_probe_write_range(dm, write_sz, &pst)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    if (write_sz < disp_sz) tmp.dmSize = orig_sz;
    if (!tt_poke_copy(dm, &tmp, write_sz)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL enum_display_settings_w_ms(LPCWSTR dev, DWORD idx, DEVMODEW *dm, DWORD flags, bool clamp_dm_size)
{
    return tt_one_monitor_list([&] { return enum_display_settings_w(dev, idx, dm, flags, clamp_dm_size); });
}
static WINAPI TT_NOSP BOOL tt_EnumDisplaySettingsExW(LPCWSTR dev, DWORD idx, DEVMODEW *dm, DWORD flags) { return enum_display_settings_w_ms(dev, idx, dm, flags, true); }
static WINAPI TT_NOSP BOOL tt_EnumDisplaySettingsW(LPCWSTR dev, DWORD idx, DEVMODEW *dm) { return enum_display_settings_w_ms(dev, idx, dm, 0, false); }
static WINAPI BOOL enum_display_settings_a(LPCSTR dev, DWORD idx, DEVMODEA *dm, DWORD flags, bool clamp_dm_size)
{
    if (!dm) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string dev_w;
    if (!read_disp_dev_a(dev, dev_w)) return FALSE;
    DEVMODEW d = {}; d.dmSize = sizeof d;
    BOOL ok = tt_one_monitor_list([&] { return enum_display_settings_w_core(dev ? (LPCWSTR)dev_w.c_str() : NULL, idx, &d, flags); });
    if (!ok) return FALSE;
    constexpr size_t disp_sz = offsetof(DEVMODEA, dmICMMethod);
    NTSTATUS pst = 0;
    WORD orig_sz = 0;
    size_t write_sz = disp_sz;
    if (clamp_dm_size) {
        if (!tt_probe_read_range(&dm->dmSize, sizeof(WORD), &pst) || !tt_peek_copy(&orig_sz, &dm->dmSize, sizeof(WORD))) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        if (orig_sz > 0 && orig_sz < disp_sz) write_sz = orig_sz;
    }
    if (!tt_probe_write_range(dm, write_sz, &pst)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    DEVMODEA tmp = {};
    tmp.dmSpecVersion = d.dmSpecVersion; tmp.dmDriverVersion = d.dmDriverVersion; tmp.dmSize = (WORD)disp_sz;
    tt_utf16_to_acp(d.dmDeviceName, -1, tmp.dmDeviceName, 32);
    tmp.dmDisplayOrientation = d.dmDisplayOrientation;
    tmp.dmFields = d.dmFields; tmp.dmPosition = d.dmPosition; tmp.dmBitsPerPel = d.dmBitsPerPel; tmp.dmPelsWidth = d.dmPelsWidth; tmp.dmPelsHeight = d.dmPelsHeight; tmp.dmDisplayFrequency = d.dmDisplayFrequency;
    if (write_sz < disp_sz) tmp.dmSize = orig_sz;
    if (!tt_poke_copy(dm, &tmp, write_sz)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_EnumDisplaySettingsExA(LPCSTR dev, DWORD idx, DEVMODEA *dm, DWORD flags) { return enum_display_settings_a(dev, idx, dm, flags, true); }
static WINAPI TT_NOSP BOOL tt_EnumDisplaySettingsA(LPCSTR dev, DWORD idx, DEVMODEA *dm) { return enum_display_settings_a(dev, idx, dm, 0, false); }

/* gdi32 GdiEntry13 (DdQueryDisplaySettingsUniqueness, exported under that name only): a value that changes with every
 * display mode change; WPF's renderer (wpfgfx) calls it unchecked, through GetProcAddress (bug: no export, a call of
 * NULL, review N3) */
static WINAPI ULONG tt_GdiEntry13(void) { return __atomic_load_n(&display_uniqueness, __ATOMIC_RELAXED); }
TT_EXPORTS("gdi32", gdi_ddraw, TT_X(GdiEntry13))

static void apply_emu_mode(int mon, int w, int hh, int bpp, DWORD orient = 0, bool fullscreen = false)
{
    tt_monitor *m = tt_wl_monitor(mon);
    int nw = proc_dpi_aware() ? m->native_w : m->logical_w, nh = proc_dpi_aware() ? m->native_h : m->logical_h;
    if (w == nw && hh == nh) w = hh = 0;
    if (bpp == 32) bpp = 0;
    if (orient > 3) orient = 0;
    int eff_w = w ? w : nw, eff_h = hh ? hh : nh, eff_bpp = bpp ? bpp : 32;
    bool changed = false;
    {
        disp_shm_guard g;
        disp_sync_mon_locked(mon);
        m = tt_wl_monitor(mon);   /* (a new list) */
        if (disp_shm_mon *sm = disp_shm_slot_locked(mon)) {
            sm->cur_w = w; sm->cur_h = hh; sm->cur_bpp = bpp; sm->cur_orient = (uint16_t)orient;
            if (fullscreen) { sm->fs_pid = (int32_t)tt_self_pid(); sm->fs_tag = disp_my_tag; }
            else { sm->fs_pid = 0; sm->fs_tag = 0; }
            disp_shm_bump_seq_locked();
        }
        uint32_t prev_orient = get_mon_orient(mon);
        changed = (m->emu_w != w || m->emu_h != hh || m->emu_bpp != bpp || prev_orient != orient);
        if (changed) {
            tt_wl_monitor_emulate(mon, w, hh, bpp);
            set_mon_orient(mon, orient);
            __atomic_add_fetch(&display_uniqueness, 1, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&disp_synced_seq, 0ull, __ATOMIC_RELEASE);
    }
    if (!changed) return;
    TT_TRACE("display mode on %s: %dx%d %d bpp orient=%u (emulated via viewport)\n", m->name, eff_w, eff_h, eff_bpp, orient);
    tt::BoxVec<HWND> tops;
    if (!tops.v) return;
    FOR_WINDOWS(c) if (!c->destroyed && !tt_is_child(c)) {
        if (!tt::try_vec_grow(*tops.v, tops.v->size() + 1u)) break;
        tops.v->push_back(c->hwnd);
    }
    LPARAM dc_lp = (LPARAM)((eff_h << 16) | (eff_w & 0xFFFF));
    for (HWND ch : *tops.v) {
        if (tt_window *cw = tt_window_get(ch); cw && !cw->destroyed)
            send_notify(ch, WM_DISPLAYCHANGE, (WPARAM)eff_bpp, dc_lp);
    }
}
bool tt_user32::set_fs_mode(int mon, int w, int h)
{
    int n = tt_wl_monitor_count();
    if (mon < 0 || mon >= n || w <= 0 || h <= 0) return false;
    tt_monitor *m = tt_wl_monitor(mon);
    int nw = proc_dpi_aware() ? m->native_w : m->logical_w;
    int nh = proc_dpi_aware() ? m->native_h : m->logical_h;
    int bpp = __atomic_load_n(&m->emu_bpp, __ATOMIC_RELAXED);
    apply_emu_mode(mon, w, h, bpp, get_mon_orient(mon), true);
    return w != nw || h != nh;
}
void tt_user32::restore_fs_mode(int mon)
{
    int n = tt_wl_monitor_count();
    if (mon < 0) {
        for (int i = 0; i < n; i++) restore_fs_mode(i);
        return;
    }
    if (mon >= n) return;
    tt_monitor *m = tt_wl_monitor(mon);
    if (!__atomic_load_n(&m->emu_w, __ATOMIC_RELAXED) && !__atomic_load_n(&m->emu_h, __ATOMIC_RELAXED)) return;
    int rw = 0, rh = 0, rbpp = 0;
    DWORD rorient = 0;
    {
        disp_shm_guard g;
        disp_sync_mon_locked(mon);
        if (disp_shm_mon *sm = disp_shm_slot_locked(mon); sm && sm->reg_valid) {
            rw = sm->reg_w; rh = sm->reg_h; rbpp = sm->reg_bpp;
            rorient = sm->reg_orient <= 3 ? sm->reg_orient : 0;
        }
    }
    apply_emu_mode(mon, rw, rh, rbpp, rorient, false);
}
static LONG change_display_settings_ex_w_inner(LPCWSTR dev, const DEVMODEW *dm, DWORD flags)
{
    int mon = device_monitor(dev);
    if (mon < 0) return -5;   /* DISP_CHANGE_BADPARAM */
    constexpr DWORD CDS_UPDATEREGISTRY_ = 0x00000001u, CDS_TEST_ = 0x00000002u, CDS_FULLSCREEN_ = 0x00000004u, CDS_NORESET_ = 0x10000000u;
    if ((flags & CDS_NORESET_) && !(flags & CDS_UPDATEREGISTRY_)) return -4;   /* DISP_CHANGE_BADFLAGS */
    /* the display fields must be there (Wine's monitor tests): dmICMMethod - 1 is DISP_CHANGE_BADMODE */
    if (dm && dm->dmSize < offsetof(DEVMODEW, dmICMMethod)) return -2;
    tt_monitor *m = tt_wl_monitor(mon);
    int nw = proc_dpi_aware() ? m->native_w : m->logical_w, nh = proc_dpi_aware() ? m->native_h : m->logical_h;
    int w = 0, hh = 0, bpp = 0;
    DWORD orient = 0;
    if (!dm) {
        disp_shm_guard g;
        disp_sync_mon_locked(mon);
        if (disp_shm_mon *sm = disp_shm_slot_locked(mon); sm && sm->reg_valid) {
            w = sm->reg_w; hh = sm->reg_h; bpp = sm->reg_bpp;
            orient = sm->reg_orient <= 3 ? sm->reg_orient : 0;
        }
    } else {
        { disp_shm_guard g; disp_sync_mon_locked(mon); }
        m = tt_wl_monitor(mon);   /* (a new list) */
        bool has_w = (dm->dmFields & DM_PELSWIDTH) != 0;
        bool has_h = (dm->dmFields & DM_PELSHEIGHT) != 0;
        if (has_w || has_h) {
            if ((has_w && dm->dmPelsWidth > (DWORD)INT_MAX) || (has_h && dm->dmPelsHeight > (DWORD)INT_MAX))
                return -2;   /* DISP_CHANGE_BADMODE */
            if (has_w && has_h) {
                if ((dm->dmPelsWidth == 0) != (dm->dmPelsHeight == 0)) return -2;   /* DISP_CHANGE_BADMODE */
                if (dm->dmPelsWidth == 0) {
                    if (!(dm->dmFields & 0x20u /* DM_POSITION */)) return -2;
                    w = monitor_w(m); hh = monitor_h(m);
                } else {
                    w = (int)dm->dmPelsWidth; hh = (int)dm->dmPelsHeight;
                }
            } else {
                if ((has_w && dm->dmPelsWidth == 0) || (has_h && dm->dmPelsHeight == 0)) return -2;
                w = has_w ? (int)dm->dmPelsWidth : monitor_w(m);
                hh = has_h ? (int)dm->dmPelsHeight : monitor_h(m);
            }
        } else {
            w = monitor_w(m); hh = monitor_h(m);
        }
        /* Windows 8+/11 DWM desktop is always 32-bit: non-32-bit modes fail with DISP_CHANGE_BADMODE unless
         * CDS_FULLSCREEN is passed (DirectDraw 8/16-bit fullscreen emulation). */
        if ((dm->dmFields & DM_BITSPERPEL) && dm->dmBitsPerPel) {
            bpp = (int)dm->dmBitsPerPel;
            if (bpp != 32 && (!(flags & CDS_FULLSCREEN_) || (bpp != 8 && bpp != 16 && bpp != 24)))
                return -2;   /* DISP_CHANGE_BADMODE */
            if (bpp == 32) bpp = 0;
        } else {
            bpp = __atomic_load_n(&m->emu_bpp, __ATOMIC_RELAXED);
        }
        if (dm->dmFields & DM_DISPLAYORIENTATION_) {
            if (dm->dmDisplayOrientation > 3u) return -2;   /* DISP_CHANGE_BADMODE */
            orient = dm->dmDisplayOrientation;
        } else {
            orient = get_mon_orient(mon);
        }
    }
    if (flags & CDS_TEST_) return 0;
    if ((flags & CDS_UPDATEREGISTRY_) && dm) {
        disp_shm_guard g;
        if (disp_shm_mon *sm = disp_shm_slot_locked(mon)) {
            sm->reg_valid = 1;
            sm->reg_w = w ? w : nw;
            sm->reg_h = hh ? hh : nh;
            sm->reg_bpp = bpp ? bpp : 32;
            sm->reg_orient = (uint16_t)orient;
            disp_reg_cache_store_locked(mon, *sm);
            disp_shm_bump_seq_locked();
        }
        __atomic_store_n(&disp_synced_seq, 0ull, __ATOMIC_RELEASE);
    }
    if (!(flags & CDS_NORESET_)) apply_emu_mode(mon, w, hh, bpp, orient, (flags & CDS_FULLSCREEN_) != 0 && dm != nullptr);
    return 0;   /* DISP_CHANGE_SUCCESSFUL */
}
static WINAPI LONG tt_ChangeDisplaySettingsExW(LPCWSTR dev, DEVMODEW *dm, HWND h, DWORD flags, void *p)
{
    (void)h; (void)p;
    DEVMODEW snap = {};
    if (dm) {
        WORD dmsz = 0;
        if (!tt_peek_copy(&dmsz, &dm->dmSize, sizeof dmsz)) { tt_set_last_error(ERROR_NOACCESS_); return -2; }
        if (dmsz < offsetof(DEVMODEW, dmICMMethod)) return -2;
        size_t copy_sz = std::min<size_t>(dmsz, sizeof snap);
        if (!tt_peek_copy(&snap, dm, copy_sz)) { tt_set_last_error(ERROR_NOACCESS_); return -2; }
        snap.dmSize = dmsz;
    }
    return change_display_settings_ex_w_inner(dev, dm ? &snap : NULL, flags);
}
static WINAPI __attribute__((noinline, cold)) bool dm_extra_writable_straddle(void *p)
{
    return tt_mem_writable(p, sizeof(WORD));
}
static inline bool poke_dm_driver_extra_zero(WORD *p)
{
    if (__builtin_expect(((uintptr_t)p & 0xfffu) == 0xfffu, 0) && !dm_extra_writable_straddle(p))
        return false;
    WORD zero = 0;
    return tt_poke_copy(p, &zero, sizeof zero);
}
/* the non-Ex forms reset dmDriverExtra to 0 (the Ex forms leave it; Wine's monitor tests) */
static WINAPI LONG tt_ChangeDisplaySettingsW(DEVMODEW *dm, DWORD f)
{
    if (dm && !poke_dm_driver_extra_zero(&dm->dmDriverExtra)) { tt_set_last_error(ERROR_NOACCESS_); return -2; }
    return tt_ChangeDisplaySettingsExW(NULL, dm, NULL, f, NULL);
}
static WINAPI LONG tt_ChangeDisplaySettingsExA(LPCSTR dev, DEVMODEA *dm, HWND h, DWORD f, void *p)
{
    (void)h; (void)p;
    std::u16string dev_w;
    if (!read_disp_dev_a(dev, dev_w)) return -5;
    DEVMODEW d = {};
    d.dmSize = sizeof d;   /* the ANSI forms accept any dmSize, 0 included */
    if (dm) {
        DEVMODEA a = {};
        if (!tt_peek_copy(&a, dm, offsetof(DEVMODEA, dmICMMethod))) { tt_set_last_error(ERROR_NOACCESS_); return -2; }
        d.dmFields = a.dmFields; d.dmPelsWidth = a.dmPelsWidth; d.dmPelsHeight = a.dmPelsHeight;
        d.dmBitsPerPel = a.dmBitsPerPel; d.dmDisplayFrequency = a.dmDisplayFrequency; d.dmDisplayOrientation = a.dmDisplayOrientation;
    }
    return change_display_settings_ex_w_inner(dev ? (LPCWSTR)dev_w.c_str() : NULL, dm ? &d : NULL, f);
}
static WINAPI TT_NOSP LONG tt_ChangeDisplaySettingsA(DEVMODEA *dm, DWORD f)
{
    if (dm && !poke_dm_driver_extra_zero(&dm->dmDriverExtra)) { tt_set_last_error(ERROR_NOACCESS_); return -2; }
    return tt_ChangeDisplaySettingsExA(NULL, dm, NULL, f, NULL);
}

/* Display devices and the display configuration. Adapter and monitor identity come from
 * src/display.cpp; the IDs and interface paths are the ones setupapi/cfgmgr32 report (src/devenum.cpp). */
typedef struct { DWORD cb; WCHAR DeviceName[32]; WCHAR DeviceString[128]; DWORD StateFlags; WCHAR DeviceID[128]; WCHAR DeviceKey[128]; } DISPLAY_DEVICEW;
static void put_w(WCHAR *dst, int cap, const char *s) { int n = tt_utf8_to_utf16(s, -1, dst, cap); if (n <= 0 || n > cap) dst[cap - 1] = 0; }
static const char kMonitorClass[] = "{4d36e96e-e325-11ce-bfc1-08002be10318}";
static BOOL enum_display_devices_w_inner(LPCWSTR dev, DWORD idx, DISPLAY_DEVICEW *dd, bool full, DWORD flags)
{
    char b[256];
    if (dev) {   /* the monitor attached to a display */
        int mon = device_monitor(dev);
        if (mon < 0 || idx > 0) return FALSE;
        tt_display_mon m;
        tt_display_monitor(mon, &m);
        char *dn = tt_w2u(tt_wl_monitor(mon)->device, -1);
        if (!dn) return FALSE;
        snprintf(b, sizeof b, "%s\\Monitor0", dn);
        free(dn);
        put_w(dd->DeviceName, 32, b);
        put_w(dd->DeviceString, 128, m.edid_ok ? "Generic PnP Monitor" : "Generic Non-PnP Monitor");
        dd->StateFlags = 3;   /* DISPLAY_DEVICE_ACTIVE | DISPLAY_DEVICE_ATTACHED */
        if (full) {
            std::string id = tt_display_monitor_id(m);
            int drv = tt_devenum_driver_index(id);
            if (flags & 1 /* EDD_GET_DEVICE_INTERFACE_NAME */) put_w(dd->DeviceID, 128, tt_devenum_iface_path(id).c_str());
            else { snprintf(b, sizeof b, "MONITOR\\%s\\%s\\%04d", m.hwid, kMonitorClass, drv); put_w(dd->DeviceID, 128, b); }
            snprintf(b, sizeof b, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\%s\\%04d", kMonitorClass, drv);
            put_w(dd->DeviceKey, 128, b);
        }
        return TRUE;
    }
    if ((int)idx >= tt_wl_monitor_count()) return FALSE;
    tt_display_adapter a;
    tt_display_adapter_info(&a);
    memcpy(dd->DeviceName, tt_wl_monitor((int)idx)->device, 64);
    put_w(dd->DeviceString, 128, a.name);
    dd->StateFlags = 1 /* ATTACHED_TO_DESKTOP */ | (idx == 0 ? 4 /* PRIMARY_DEVICE */ : 0);
    if (full) {
        put_w(dd->DeviceID, 128, tt_display_adapter_hwid(a).c_str());
        snprintf(b, sizeof b, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\%s\\%04u",
                 tt_display_video_guid_str(a.hash, a.ven, a.dev, a.sven, a.sdev, a.rev).c_str(), idx);
        put_w(dd->DeviceKey, 128, b);
    }
    return TRUE;
}
static WINAPI BOOL tt_EnumDisplayDevicesW(LPCWSTR dev, DWORD idx, DISPLAY_DEVICEW *dd, DWORD flags)
{
    DWORD cb = 0;
    if (!dd) return FALSE;
    if (!tt_peek_copy(&cb, &dd->cb, sizeof cb)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    WCHAR first = 0;
    if (dev && !tt_peek_copy(&first, dev, sizeof first)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    size_t write_sz = cb < sizeof(DISPLAY_DEVICEW) ? (size_t)cb : sizeof(DISPLAY_DEVICEW);
    bool full = write_sz > offsetof(DISPLAY_DEVICEW, DeviceID);
    if (write_sz > sizeof(DWORD) && !tt_mem_writable(dd, write_sz)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    DISPLAY_DEVICEW tmp = {}; tmp.cb = cb;
    if (!enum_display_devices_w_inner(dev && first ? dev : NULL, idx, &tmp, full, flags)) return FALSE;
    if (write_sz > sizeof(DWORD) &&
        !tt_poke_copy((BYTE *)dd + sizeof(DWORD), (const BYTE *)&tmp + sizeof(DWORD), write_sz - sizeof(DWORD))) {
        tt_set_last_error(ERROR_NOACCESS_);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_EnumDisplayDevicesA(LPCSTR dev, DWORD idx, void *dd, DWORD f)
{
    struct A { DWORD cb; char DeviceName[32]; char DeviceString[128]; DWORD StateFlags; char DeviceID[128]; char DeviceKey[128]; };
    if (!dd) return FALSE;
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, dd, sizeof cb)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    std::u16string dev_w;
    if (!read_disp_dev_a(dev, dev_w)) return FALSE;
    size_t write_sz = cb < sizeof(A) ? (size_t)cb : sizeof(A);
    bool full = write_sz > offsetof(A, DeviceID);
    if (write_sz > sizeof(DWORD) && !tt_mem_writable(dd, write_sz)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    DISPLAY_DEVICEW w = {}; w.cb = sizeof w;
    if (!enum_display_devices_w_inner(dev && !dev_w.empty() ? (LPCWSTR)dev_w.c_str() : NULL, idx, &w, full, f)) return FALSE;
    if (write_sz > sizeof(DWORD)) {
        A tmp = {}; tmp.cb = cb;
        tt_utf16_to_acp(w.DeviceName, -1, tmp.DeviceName, 32);
        tt_utf16_to_acp(w.DeviceString, -1, tmp.DeviceString, 128);
        tmp.StateFlags = w.StateFlags;
        if (full) { tt_utf16_to_acp(w.DeviceID, -1, tmp.DeviceID, 128); tt_utf16_to_acp(w.DeviceKey, -1, tmp.DeviceKey, 128); }
        if (!tt_poke_copy((BYTE *)dd + sizeof(DWORD), (const BYTE *)&tmp + sizeof(DWORD), write_sz - sizeof(DWORD))) {
            tt_set_last_error(ERROR_NOACCESS_);
            return FALSE;
        }
    }
    return TRUE;
}

/* ---- QueryDisplayConfig: one source and one target per monitor on the D3DKMT adapter (misc.cpp's LUID) ---- */
namespace {
struct DC_LUID { DWORD LowPart; LONG HighPart; };
static DWORD g_dc_luid_low;
static LONG g_dc_luid_high;
static WINAPI __attribute__((noinline, cold)) DC_LUID get_dc_luid_init_ms()
{
    tt_display_adapter a;
    tt_display_adapter_info(&a);
    DWORD lo = a.luid_low ? a.luid_low : 0x54540001u;
    LONG hi = a.luid_high;
    __atomic_store_n(&g_dc_luid_high, hi, __ATOMIC_RELAXED);
    __atomic_store_n(&g_dc_luid_low, lo, __ATOMIC_RELEASE);
    return { lo, hi };
}
static inline __attribute__((always_inline)) DC_LUID get_dc_luid()
{
    DWORD lo = __atomic_load_n(&g_dc_luid_low, __ATOMIC_ACQUIRE);
    if (__builtin_expect(lo != 0, 1))
        return { lo, __atomic_load_n(&g_dc_luid_high, __ATOMIC_RELAXED) };
    return get_dc_luid_init_ms();
}
struct DC_RATIONAL { UINT Numerator, Denominator; };
struct DC_PATH {
    struct { DC_LUID adapterId; UINT id, modeInfoIdx, statusFlags; } src;
    struct { DC_LUID adapterId; UINT id, modeInfoIdx, outputTechnology, rotation, scaling; DC_RATIONAL refreshRate; UINT scanLineOrdering; BOOL targetAvailable; UINT statusFlags; } tgt;
    UINT flags;
};
struct DC_SIGNAL {
    UINT64 pixelRate;
    DC_RATIONAL hSyncFreq, vSyncFreq;
    UINT activeW, activeH, totalW, totalH;
    UINT videoStandard, scanLineOrdering;
};
struct DC_MODE {
    UINT infoType, id;
    DC_LUID adapterId;
    union {
        DC_SIGNAL target;
        struct { UINT width, height, pixelFormat; LONG x, y; } source;
        struct { POINT pathSourceSize; RECT desktopImageRegion; RECT desktopImageClip; } desktopImage;
        UINT raw[12];
    } u;
};
static_assert(sizeof(DC_PATH) == 72 && sizeof(DC_SIGNAL) == 48 && sizeof(DC_MODE) == 64 &&
              alignof(DC_SIGNAL) == 8 && alignof(DC_MODE) == 8, "wingdi.h DISPLAYCONFIG layouts");
struct DC_HEADER { UINT type, size; DC_LUID adapterId; UINT id; };
enum { QDC_ALL_PATHS = 1, QDC_ONLY_ACTIVE_PATHS = 2, QDC_DATABASE_CURRENT = 4, QDC_VIRTUAL_MODE_AWARE = 0x10 };

bool qdc_flags_ok(UINT f)
{
    UINT base = f & 7;
    if (base != QDC_ALL_PATHS && base != QDC_ONLY_ACTIVE_PATHS && base != QDC_DATABASE_CURRENT) return false;
    return !(f & ~(7u | 0x10 | 0x20 | 0x40));
}
static int8_t g_qdc_pr_ready = 0;
static uint64_t g_qdc_pr_val = 0;
static pthread_once_t g_qdc_pr_once = PTHREAD_ONCE_INIT;
static __attribute__((noinline, cold)) uint64_t qdc_test_pixelrate_slow(void)
{
    pthread_once(&g_qdc_pr_once, [] {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *e = getenv("TITANIA_TEST_QDC_PIXELRATE");
        g_qdc_pr_val = (h && !strcmp(h, "1") && e && *e) ? strtoull(e, NULL, 10) : 0ull;
        __atomic_store_n(&g_qdc_pr_ready, (int8_t)1, __ATOMIC_RELEASE);
    });
    return g_qdc_pr_val;
}
static inline uint64_t qdc_test_pixelrate(void)
{
    return __builtin_expect(__atomic_load_n(&g_qdc_pr_ready, __ATOMIC_ACQUIRE) != 0, 1)
        ? g_qdc_pr_val : qdc_test_pixelrate_slow();
}
/* the signal of monitor i's current (physical) mode; EDID timings when it runs the preferred mode */
DC_SIGNAL signal_of(int i, int w, int h)
{
    tt_monitor *m = tt_wl_monitor(i);
    tt_display_mon dm;
    tt_display_monitor(i, &dm);
    DC_SIGNAL s;
    memset(&s, 0, sizeof s);
    UINT refresh = m->refresh_mhz ? (UINT)m->refresh_mhz : 60000;
    s.activeW = (UINT)w; s.activeH = (UINT)h;
    if (dm.pref_w == w && dm.pref_h == h && dm.pref_pixel_rate) {
        s.totalW = (UINT)dm.pref_htotal; s.totalH = (UINT)dm.pref_vtotal; s.pixelRate = dm.pref_pixel_rate;
    } else {
        s.totalW = (UINT)w; s.totalH = (UINT)h; s.pixelRate = (uint64_t)w * h * refresh / 1000;
    }
    if (uint64_t tpr = qdc_test_pixelrate(); __builtin_expect(tpr != 0, 0)) {
        s.pixelRate = tpr;
        if (s.totalW < 8400u) s.totalW = 8400u;
    }
    uint64_t hnum = s.pixelRate, hden = s.totalW ? s.totalW : 1u;
    if (hnum > UINT32_MAX) {
        uint64_t a = hnum, b = hden;
        while (b) { uint64_t t = a % b; a = b; b = t; }
        hnum /= a; hden /= a;
        if (hnum > UINT32_MAX) {
            hnum = std::min<uint64_t>(hnum / hden + (hnum % hden >= (hden + 1u) / 2u), (uint64_t)UINT32_MAX);
            hden = 1u;
        }
    }
    s.hSyncFreq = { (UINT)hnum, (UINT)hden };
    s.vSyncFreq = { refresh, 1000 };
    s.videoStandard = 255;   /* D3DKMDT_VSS_OTHER */
    s.scanLineOrdering = 1;  /* progressive */
    return s;
}
}

static WINAPI LONG tt_GetDisplayConfigBufferSizes(UINT f, UINT *np, UINT *nm)
{
    if (!np || !nm) return ERROR_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(np, sizeof *np, &pst) || !tt_probe_write_range(nm, sizeof *nm, &pst)) {
        tt_set_last_error(ERROR_NOACCESS_);
        return ERROR_INVALID_PARAMETER;
    }
    *np = 0;
    if (!qdc_flags_ok(f)) return ERROR_INVALID_PARAMETER;
    *np = (UINT)tt_wl_monitor_count();
    *nm = *np * ((f & QDC_VIRTUAL_MODE_AWARE) ? 3u : 2u);
    return 0;
}
static LONG query_display_config(UINT f, UINT max_paths, UINT max_modes, UINT *np, DC_PATH *pi, UINT *nm, DC_MODE *mi, UINT *topo)
{
    UINT n = (UINT)tt_wl_monitor_count();
    bool virt = (f & QDC_VIRTUAL_MODE_AWARE) != 0;
    UINT need_modes = virt ? 3u * n : 2u * n;
    if (max_paths < n || max_modes < need_modes) return ERROR_INSUFFICIENT_BUFFER;
    if (!tt_probe_write_array(pi, n, sizeof(DC_PATH)) || !tt_probe_write_array(mi, need_modes, sizeof(DC_MODE))) {
        tt_set_last_error(ERROR_NOACCESS_);
        return ERROR_INVALID_PARAMETER;
    }
    bool internal = false;
    const DC_LUID dc_luid = get_dc_luid();
    for (UINT i = 0; i < n; i++) {
        disp_sync_if_needed((int)i);
        tt_monitor *m = tt_wl_monitor((int)i);
        tt_display_mon dm;
        tt_display_monitor((int)i, &dm);
        if (dm.otech == 6 || dm.otech == 11 || dm.otech == (int)0x80000000) internal = true;
        RECT r = monitor_rect((int)i);
        DC_PATH *p = &pi[i];
        memset(p, 0, sizeof *p);
        p->src.adapterId = dc_luid; p->src.id = i;
        p->src.modeInfoIdx = virt ? ((2 * i) << 16) | 0xffffu /* no clone group */ : 2 * i;
        p->src.statusFlags = 1;   /* DISPLAYCONFIG_SOURCE_IN_USE */
        p->tgt.adapterId = dc_luid; p->tgt.id = i;
        p->tgt.modeInfoIdx = virt ? (((2 * i + 1) << 16) | (2 * n + i)) : (2 * i + 1);
        p->tgt.outputTechnology = (UINT)dm.otech;
        p->tgt.rotation = get_mon_orient((int)i) + 1u;
        p->tgt.scaling = 1;   /* identity */
        p->tgt.refreshRate = { m->refresh_mhz ? (UINT)m->refresh_mhz : 60000, 1000 };
        p->tgt.scanLineOrdering = 1;
        p->tgt.targetAvailable = TRUE;
        p->tgt.statusFlags = 1;   /* DISPLAYCONFIG_TARGET_IN_USE */
        p->flags = 1 | (virt ? 8 : 0) | ((f & 0x40u /* QDC_VIRTUAL_REFRESH_RATE_AWARE */) && dm.vrr_capable ? 0x10u /* DISPLAYCONFIG_PATH_BOOST_REFRESH_RATE */ : 0u);
        DC_MODE *s = &mi[2 * i], *t = &mi[2 * i + 1];
        memset(s, 0, sizeof *s); memset(t, 0, sizeof *t);
        s->infoType = 1; s->id = i; s->adapterId = dc_luid;
        s->u.source.width = (UINT)(r.right - r.left); s->u.source.height = (UINT)(r.bottom - r.top);
        int eb = __atomic_load_n(&m->emu_bpp, __ATOMIC_RELAXED);
        s->u.source.pixelFormat = eb == 8 ? 1 : eb == 16 ? 2 : eb == 24 ? 3 : 4;
        s->u.source.x = r.left; s->u.source.y = r.top;
        t->infoType = 2; t->id = i; t->adapterId = dc_luid;
        t->u.target = signal_of((int)i, m->native_w, m->native_h);
        if ((f & 7u) == QDC_DATABASE_CURRENT) { t->u.target.totalW = 0; t->u.target.totalH = 0; }
        if (virt) {
            DC_MODE *d = &mi[2 * n + i];
            memset(d, 0, sizeof *d);
            d->infoType = 3; /* DISPLAYCONFIG_MODE_INFO_TYPE_DESKTOP_IMAGE */
            d->id = i;
            d->adapterId = dc_luid;
            LONG sw = r.right - r.left, sh = r.bottom - r.top;
            d->u.desktopImage.pathSourceSize = { sw, sh };
            d->u.desktopImage.desktopImageRegion = { 0, 0, sw, sh };
            d->u.desktopImage.desktopImageClip = { 0, 0, sw, sh };
        }
    }
    *np = n; *nm = need_modes;
    if (topo) *topo = n > 1 ? 4 /* EXTEND */ : internal ? 1 /* INTERNAL */ : 8 /* EXTERNAL */;
    return 0;
}
static WINAPI LONG tt_QueryDisplayConfig(UINT f, UINT *np, DC_PATH *pi, UINT *nm, DC_MODE *mi, UINT *topo)
{
    if (!np || !nm || !pi || !mi || !qdc_flags_ok(f)) return ERROR_INVALID_PARAMETER;
    if (!(f & QDC_DATABASE_CURRENT) != !topo) return ERROR_INVALID_PARAMETER;   /* the topology only with QDC_DATABASE_CURRENT */
    if (!tt_mem_writable(np, sizeof *np) || !tt_mem_writable(nm, sizeof *nm) ||
        (topo && !tt_mem_writable(topo, sizeof *topo))) {
        tt_set_last_error(ERROR_NOACCESS_);
        return ERROR_INVALID_PARAMETER;
    }
    UINT max_paths = 0, max_modes = 0;
    if (!tt_peek_copy(&max_paths, np, sizeof max_paths) || !tt_peek_copy(&max_modes, nm, sizeof max_modes)) {
        tt_set_last_error(ERROR_NOACCESS_);
        return ERROR_INVALID_PARAMETER;
    }
    if (!max_paths || !max_modes) return ERROR_INVALID_PARAMETER;
    return tt_one_monitor_list([&] { return query_display_config(f, max_paths, max_modes, np, pi, nm, mi, topo); });
}
static constexpr UINT dc_dpi_scales[] = { 100, 125, 150, 175, 200, 225, 250, 300, 350, 400, 450, 500 };

static UINT current_display_topology(void)
{
    int n = tt_wl_monitor_count();
    if (n > 1) return 4;   /* DISPLAYCONFIG_TOPOLOGY_EXTEND */
    bool internal = false;
    for (int i = 0; i < n; i++) {
        tt_display_mon dm;
        tt_display_monitor(i, &dm);
        if (dm.otech == 6 || dm.otech == 11 || dm.otech == (int)0x80000000) internal = true;
    }
    return internal ? 1 : 8;   /* INTERNAL / EXTERNAL */
}

/* SetDisplayConfig: validates flags, topology and supplied paths/modes against Titania's emulated display
 * model. Never alters real Wayland hardware modes; on SDC_APPLY updates per-monitor emulated resolution/bpp
 * consistently with ChangeDisplaySettingsEx / QueryDisplayConfig. */
static WINAPI LONG tt_SetDisplayConfig(UINT num_paths, const void *paths, UINT num_modes, const void *modes, UINT flags)
{
    enum : UINT {
        SDC_TOPOLOGY_INTERNAL          = 0x00000001u,
        SDC_TOPOLOGY_CLONE             = 0x00000002u,
        SDC_TOPOLOGY_EXTEND            = 0x00000004u,
        SDC_TOPOLOGY_EXTERNAL          = 0x00000008u,
        SDC_TOPOLOGY_SUPPLIED          = 0x00000010u,
        SDC_USE_DATABASE_CURRENT       = 0x0000000Fu,
        SDC_USE_SUPPLIED_DISPLAY_CONFIG = 0x00000020u,
        SDC_VALIDATE                   = 0x00000040u,
        SDC_APPLY                      = 0x00000080u,
        SDC_NO_OPTIMIZATION            = 0x00000100u,
        SDC_SAVE_TO_DATABASE           = 0x00000200u,
        SDC_ALLOW_CHANGES              = 0x00000400u,
        SDC_PATH_PERSIST_IF_REQUIRED   = 0x00000800u,
        SDC_FORCE_MODE_ENUMERATION     = 0x00001000u,
        SDC_ALLOW_PATH_ORDER_CHANGES   = 0x00002000u,
        SDC_VIRTUAL_MODE_AWARE         = 0x00008000u,
        SDC_KNOWN_MASK                 = 0x0002BFFFu,
    };
    if (flags & ~SDC_KNOWN_MASK) return ERROR_INVALID_PARAMETER;
    bool validate = (flags & SDC_VALIDATE) != 0, apply = (flags & SDC_APPLY) != 0;
    if (validate == apply) return ERROR_INVALID_PARAMETER;   /* exactly one of SDC_VALIDATE or SDC_APPLY */
    if (!(flags & 0x3Fu)) return ERROR_INVALID_PARAMETER;    /* must choose a config/topology source */
    if ((num_paths != 0) != (paths != NULL)) return ERROR_INVALID_PARAMETER;
    if ((num_modes != 0) != (modes != NULL)) return ERROR_INVALID_PARAMETER;
    if ((flags & SDC_NO_OPTIMIZATION) && !apply) return ERROR_INVALID_PARAMETER;
    if ((flags & SDC_SAVE_TO_DATABASE) && !(apply && (flags & SDC_USE_SUPPLIED_DISPLAY_CONFIG))) return ERROR_INVALID_PARAMETER;
    if ((flags & SDC_FORCE_MODE_ENUMERATION) && !(apply && (flags & SDC_USE_SUPPLIED_DISPLAY_CONFIG)))
        return ERROR_INVALID_PARAMETER;
    if ((flags & SDC_ALLOW_CHANGES) && !(flags & SDC_USE_SUPPLIED_DISPLAY_CONFIG)) return ERROR_INVALID_PARAMETER;
    if ((flags & SDC_ALLOW_PATH_ORDER_CHANGES) && !(flags & SDC_TOPOLOGY_SUPPLIED)) return ERROR_INVALID_PARAMETER;
    if ((flags & SDC_PATH_PERSIST_IF_REQUIRED) && !(flags & SDC_USE_DATABASE_CURRENT)) return ERROR_INVALID_PARAMETER;

    if (num_paths > SIZE_MAX / sizeof(DC_PATH) || num_modes > SIZE_MAX / sizeof(DC_MODE))
        return ERROR_INVALID_PARAMETER;
    if (num_paths && !tt_mem_readable(paths, (size_t)num_paths * sizeof(DC_PATH))) return ERROR_NOACCESS;
    if (num_modes && !tt_mem_readable(modes, (size_t)num_modes * sizeof(DC_MODE))) return ERROR_NOACCESS;

    const uint8_t *pbytes = (const uint8_t *)paths;
    const uint8_t *mbytes = (const uint8_t *)modes;

    UINT n = (UINT)tt_wl_monitor_count();
    if (!n) return 31;   /* ERROR_GEN_FAILURE */
    const DC_LUID dc_luid = get_dc_luid();

    if (flags & SDC_USE_SUPPLIED_DISPLAY_CONFIG) {
        if (flags & 0x1Fu) return ERROR_INVALID_PARAMETER;
        if (!num_paths) return ERROR_INVALID_PARAMETER;
        if (!num_modes && !(flags & SDC_ALLOW_CHANGES)) return ERROR_INVALID_PARAMETER;
        bool virt = (flags & SDC_VIRTUAL_MODE_AWARE) != 0;
        struct pending_mode { int mon, w, h, bpp; DWORD orient; };
        std::vector<pending_mode> updates;
        std::vector<uint8_t> seen_tgt, seen_src;
        if (!tt::try_vec_grow(seen_tgt, n) || !tt::try_vec_grow(seen_src, n)) return ERROR_NOT_ENOUGH_MEMORY;
        seen_tgt.resize(n, 0);
        seen_src.resize(n, 0);
        UINT active = 0;
        for (UINT i = 0; i < num_paths; i++) {
            DC_PATH p;
            if (!tt_peek_copy(&p, pbytes + (size_t)i * sizeof(DC_PATH), sizeof p)) return ERROR_NOACCESS;
            if (p.src.adapterId.LowPart != dc_luid.LowPart || p.src.adapterId.HighPart != dc_luid.HighPart ||
                p.tgt.adapterId.LowPart != dc_luid.LowPart || p.tgt.adapterId.HighPart != dc_luid.HighPart)
                return 31;   /* ERROR_GEN_FAILURE */
            if (p.src.id >= n || p.tgt.id >= n) return ERROR_INVALID_PARAMETER;
            if (p.tgt.rotation > 4) return ERROR_INVALID_PARAMETER;
            if (p.tgt.scaling > 5 && p.tgt.scaling != 128) return ERROR_INVALID_PARAMETER;
            if (p.tgt.scanLineOrdering > 3) return ERROR_INVALID_PARAMETER;
            if (!(p.flags & 1u /* DISPLAYCONFIG_PATH_ACTIVE */)) continue;
            if (seen_tgt[p.tgt.id]) return ERROR_INVALID_PARAMETER;
            if (seen_src[p.src.id] || p.src.id != p.tgt.id) return ERROR_NOT_SUPPORTED;
            seen_tgt[p.tgt.id] = 1;
            seen_src[p.src.id] = 1;
            active++;

            uint32_t si = virt ? (p.src.modeInfoIdx >> 16) : p.src.modeInfoIdx;
            bool has_src = virt ? (si != 0xFFFFu) : (si != 0xFFFFFFFFu);
            uint32_t ti = virt ? (p.tgt.modeInfoIdx >> 16) : p.tgt.modeInfoIdx;
            bool has_tgt = virt ? (ti != 0xFFFFu) : (ti != 0xFFFFFFFFu);
            if (virt) {
                uint32_t di = p.tgt.modeInfoIdx & 0xFFFFu;
                if (di != 0xFFFFu) {
                    if (di >= num_modes) return ERROR_INVALID_PARAMETER;
                    DC_MODE dm;
                    if (!tt_peek_copy(&dm, mbytes + (size_t)di * sizeof(DC_MODE), sizeof dm)) return ERROR_NOACCESS;
                    if (dm.infoType != 3 /* DESKTOP_IMAGE */ || dm.id != p.tgt.id ||
                        dm.adapterId.LowPart != dc_luid.LowPart || dm.adapterId.HighPart != dc_luid.HighPart)
                        return ERROR_INVALID_PARAMETER;
                }
            }
            if (has_src) {
                if (si >= num_modes) return ERROR_INVALID_PARAMETER;
                DC_MODE sm;
                if (!tt_peek_copy(&sm, mbytes + (size_t)si * sizeof(DC_MODE), sizeof sm)) return ERROR_NOACCESS;
                if (sm.infoType != 1 || sm.id != p.src.id ||
                    sm.adapterId.LowPart != dc_luid.LowPart || sm.adapterId.HighPart != dc_luid.HighPart)
                    return ERROR_INVALID_PARAMETER;
                if (!sm.u.source.width || !sm.u.source.height || sm.u.source.width > (UINT)INT_MAX || sm.u.source.height > (UINT)INT_MAX)
                    return ERROR_INVALID_PARAMETER;
                if (sm.u.source.pixelFormat < 1 || sm.u.source.pixelFormat > 5) return ERROR_INVALID_PARAMETER;
                int bpp = sm.u.source.pixelFormat == 1 ? 8 : sm.u.source.pixelFormat == 2 ? 16 : sm.u.source.pixelFormat == 3 ? 24 : 32;
                DWORD rot = (p.tgt.rotation >= 1 && p.tgt.rotation <= 4) ? (p.tgt.rotation - 1u)
                          : get_mon_orient((int)p.src.id);
                if (!tt::try_vec_grow(updates, updates.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
                updates.push_back({ (int)p.src.id, (int)sm.u.source.width, (int)sm.u.source.height, bpp, rot });
            } else if (!(flags & SDC_ALLOW_CHANGES)) {
                return ERROR_INVALID_PARAMETER;
            }
            if (has_tgt) {
                if (ti >= num_modes) return ERROR_INVALID_PARAMETER;
                DC_MODE tm;
                if (!tt_peek_copy(&tm, mbytes + (size_t)ti * sizeof(DC_MODE), sizeof tm)) return ERROR_NOACCESS;
                if (tm.infoType != 2 || tm.id != p.tgt.id ||
                    tm.adapterId.LowPart != dc_luid.LowPart || tm.adapterId.HighPart != dc_luid.HighPart)
                    return ERROR_INVALID_PARAMETER;
                if (!tm.u.target.activeW || !tm.u.target.activeH) return ERROR_INVALID_PARAMETER;
            }
        }
        if (!active) return ERROR_INVALID_PARAMETER;
        if (apply) {
            for (const auto &u : updates) apply_emu_mode(u.mon, u.w, u.h, u.bpp, u.orient);
        }
        return ERROR_SUCCESS;
    }

    if (flags & SDC_TOPOLOGY_SUPPLIED) {
        if (flags & SDC_USE_DATABASE_CURRENT) return ERROR_INVALID_PARAMETER;
        if (!num_paths || num_modes) return ERROR_INVALID_PARAMETER;
        std::vector<uint8_t> seen_tgt, seen_src;
        if (!tt::try_vec_grow(seen_tgt, n) || !tt::try_vec_grow(seen_src, n)) return ERROR_NOT_ENOUGH_MEMORY;
        seen_tgt.resize(n, 0);
        seen_src.resize(n, 0);
        UINT active = 0;
        for (UINT i = 0; i < num_paths; i++) {
            DC_PATH p;
            if (!tt_peek_copy(&p, pbytes + (size_t)i * sizeof(DC_PATH), sizeof p)) return ERROR_NOACCESS;
            if (p.src.adapterId.LowPart != dc_luid.LowPart || p.src.adapterId.HighPart != dc_luid.HighPart ||
                p.tgt.adapterId.LowPart != dc_luid.LowPart || p.tgt.adapterId.HighPart != dc_luid.HighPart)
                return 31;
            if (p.src.id >= n || p.tgt.id >= n) return ERROR_INVALID_PARAMETER;
            if (!(p.flags & 1u)) continue;
            if (seen_tgt[p.tgt.id]) return ERROR_INVALID_PARAMETER;
            if (seen_src[p.src.id] || p.src.id != p.tgt.id) return ERROR_NOT_SUPPORTED;
            seen_tgt[p.tgt.id] = 1;
            seen_src[p.src.id] = 1;
            active++;
        }
        return active ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
    }

    /* Topology database flags (SDC_TOPOLOGY_INTERNAL/CLONE/EXTEND/EXTERNAL / SDC_USE_DATABASE_CURRENT) */
    if (num_paths || num_modes) return ERROR_INVALID_PARAMETER;
    UINT cur_topo = current_display_topology();
    if (!(flags & cur_topo)) return ERROR_NOT_SUPPORTED;
    if (apply) {
        for (UINT i = 0; i < n; i++) apply_emu_mode((int)i, 0, 0, 0);
    }
    return ERROR_SUCCESS;
}

static int dc_max_dpi_step(int idx)
{
    RECT mr = monitor_phys_rect(idx);
    int mw = mr.right - mr.left, mh = mr.bottom - mr.top, max_step = 0;
    if (mw < 1024 || mh < 768) return 0;
    int nsteps = (int)(sizeof(dc_dpi_scales) / sizeof(dc_dpi_scales[0]));
    for (int s = 1; s < nsteps; s++)
        if (mw * 100 / (int)dc_dpi_scales[s] >= 800 && mh * 100 / (int)dc_dpi_scales[s] >= 600) max_step = s;
    return max_step;
}

static WINAPI __attribute__((noinline)) LONG dc_get_device_info_body(UINT type, UINT id, uint8_t *body)
{
    auto write_body = [&](const void *src, size_t len) -> LONG {
        if (!tt_poke_copy(body, src, len)) { tt_set_last_error(ERROR_NOACCESS_); return 31; }
        return 0;
    };
    tt_display_mon dm;
    if (type == 2 || type == 3 || type == 6) tt_display_monitor((int)id, &dm);
    switch (type) {
    case (UINT)-3: {   /* DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_DPI_SCALE */
        int max_step = dc_max_dpi_step((int)id);
        int cur_step = get_dc_dpi_step(id);
        if (cur_step < 0) cur_step = 0;
        if (cur_step > max_step) cur_step = max_step;
        int vals[3] = { 0, cur_step, max_step };
        return write_body(vals, sizeof vals);
    }
    case 1:   /* GET_SOURCE_NAME */
        return write_body(tt_wl_monitor((int)id)->device, 64);
    case 2: {   /* GET_TARGET_NAME */
        struct T { UINT flags, outputTechnology; USHORT edidManufactureId, edidProductCodeId; UINT connectorInstance; WCHAR friendly[64]; WCHAR path[128]; } t = {};
        t.flags = (dm.edid_ok ? 4 /* edidIdsValid */ : 0) | (dm.name[0] ? 1 /* friendlyNameFromEdid */ : 0);
        t.outputTechnology = (UINT)dm.otech;
        if (dm.edid_ok) { t.edidManufactureId = dm.mfg_raw; t.edidProductCodeId = dm.product; }
        t.connectorInstance = dm.conn_instance;
        put_w(t.friendly, 64, dm.name);
        put_w(t.path, 128, tt_devenum_iface_path(tt_display_monitor_id(dm)).c_str());
        return write_body(&t, sizeof t);
    }
    case 3: {   /* GET_TARGET_PREFERRED_MODE */
        /* the mode's 64-bit pixel rate aligns it to 8 (offset 32 from the header) on Win32 as well */
        struct P { DC_HEADER hdr; UINT width, height; DC_SIGNAL mode; };
        static_assert(sizeof(P) == 80 && offsetof(P, width) == 20 && offsetof(P, height) == 24 && offsetof(P, mode) == 32);
        tt_monitor *m = tt_wl_monitor((int)id);
        int w = dm.pref_w ? dm.pref_w : m->native_w, hh = dm.pref_h ? dm.pref_h : m->native_h;
        P out;
        memset(&out, 0, sizeof out);
        out.width = (UINT)w; out.height = (UINT)hh;
        out.mode = signal_of((int)id, w, hh);
        return write_body((const uint8_t *)&out + sizeof(DC_HEADER), sizeof(P) - sizeof(DC_HEADER));
    }
    case 4: {   /* GET_ADAPTER_NAME: Win11 emits GUID_DISPLAY_DEVICE_ARRIVAL ({1ca05180-...}) */
        tt_display_adapter a;
        tt_display_adapter_info(&a);
        std::string p = tt_devenum_iface_path(tt_display_adapter_id(a));
        size_t pos = p.rfind("#{");
        if (pos != std::string::npos) p.replace(pos, std::string::npos, "#{1ca05180-a699-450a-9a0c-de4fbe3ddd89}");
        WCHAR wpath[128] = {};
        put_w(wpath, 128, p.c_str());
        return write_body(wpath, sizeof wpath);
    }
    case 6: {   /* GET_TARGET_BASE_TYPE */
        UINT v = (UINT)dm.otech;
        return write_body(&v, sizeof v);
    }
    case 7: {   /* GET_SUPPORT_VIRTUAL_RESOLUTION */
        UINT32 v = get_dc_flag(dc_disable_virt_res_set, id) ? 1u : 0u;
        return write_body(&v, sizeof v);
    }
    }
    return ERROR_INVALID_PARAMETER;
}
static WINAPI TT_NOSP LONG tt_DisplayConfigGetDeviceInfo(DC_HEADER *h)
{
    NTSTATUS pst = 0;
    DC_HEADER hdr;
    if (!h || !tt_probe_read_range(h, sizeof *h, &pst) || !tt_peek_copy(&hdr, h, sizeof hdr)) { tt_set_last_error(ERROR_NOACCESS_); return 31; }   /* ERROR_GEN_FAILURE */
    if (hdr.size < sizeof hdr) return 31;
    static const struct { UINT type, size; } sizes[] = {
        { (UINT)-3, 32 }, /* GET_SOURCE_DPI_SCALE */
        { 1, 84 }, { 2, 420 }, { 3, 80 }, { 4, 276 }, { 6, 24 }, { 7, 24 }, { 9, 32 }, { 11, 24 }, { 12, 24 }, { 15, 36 }
    };
    bool known = false;
    for (auto &s : sizes) if (s.type == hdr.type) { if (s.size != hdr.size) return ERROR_INVALID_PARAMETER; known = true; }
    if (!known) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write_range(h, hdr.size, &pst)) { tt_set_last_error(ERROR_NOACCESS_); return 31; }
    const DC_LUID dc_luid = get_dc_luid();
    if (hdr.adapterId.LowPart != dc_luid.LowPart || hdr.adapterId.HighPart != dc_luid.HighPart) return 31;
    int n = tt_wl_monitor_count();
    if (hdr.type != 4 && hdr.id >= (UINT)n) return ERROR_INVALID_PARAMETER;
    uint8_t *body = (uint8_t *)(h + 1);
    switch (hdr.type) {
    case 9: {   /* GET_ADVANCED_COLOR_INFO */
        tt_display_hdr_info hi;
        tt_display_monitor_hdr((int)hdr.id, &hi);
        UINT32 flags = (hi.hdr_supported || hi.wcg_supported ? 1u /* advancedColorSupported */ : 0u) |
                       (hi.hdr_enabled || hi.wcg_enabled ? 2u /* advancedColorEnabled */ : 0u) |
                       (hi.wcg_enabled && !hi.hdr_enabled ? 4u /* wideColorEnforced */ : 0u);
        UINT32 vals[3] = { flags, 0u /* DISPLAYCONFIG_COLOR_ENCODING_RGB */, hi.bpc ? hi.bpc : 8u };
        if (!tt_poke_copy(body, vals, sizeof vals)) { tt_set_last_error(ERROR_NOACCESS_); return 31; }
        return 0;
    }
    case 11: {   /* GET_SDR_WHITE_LEVEL: 1000 = 80 nits */
        tt_display_hdr_info hi;
        tt_display_monitor_hdr((int)hdr.id, &hi);
        ULONG level = hi.sdr_white_nits ? (ULONG)((uint64_t)hi.sdr_white_nits * 1000u / 80u) : 1000u;
        if (!tt_poke_copy(body, &level, sizeof level)) { tt_set_last_error(ERROR_NOACCESS_); return 31; }
        return 0;
    }
    case 12: {   /* GET_MONITOR_SPECIALIZATION: none */
        UINT32 v = 0;
        if (!tt_poke_copy(body, &v, sizeof v)) { tt_set_last_error(ERROR_NOACCESS_); return 31; }
        return 0;
    }
    case 15: {   /* GET_ADVANCED_COLOR_INFO_2 (Win11 24H2) */
        tt_display_hdr_info hi;
        tt_display_monitor_hdr((int)hdr.id, &hi);
        UINT32 flags = (hi.hdr_supported || hi.wcg_supported ? 1u /* advancedColorSupported */ : 0u) |
                       (hi.hdr_enabled || hi.wcg_enabled ? 2u /* advancedColorActive */ : 0u) |
                       (hi.hdr_supported ? 0x10u /* highDynamicRangeSupported */ : 0u) |
                       (hi.hdr_enabled ? 0x20u /* highDynamicRangeUserEnabled */ : 0u) |
                       (hi.wcg_supported ? 0x40u /* wideColorSupported */ : 0u) |
                       (hi.wcg_enabled ? 0x80u /* wideColorUserEnabled */ : 0u);
        UINT32 mode = hi.hdr_enabled ? 2u /* HDR */ : (hi.wcg_enabled ? 1u /* WCG */ : 0u /* SDR */);
        UINT32 vals[4] = { flags, 0u /* RGB */, hi.bpc ? hi.bpc : 8u, mode };
        if (!tt_poke_copy(body, vals, sizeof vals)) { tt_set_last_error(ERROR_NOACCESS_); return 31; }
        return 0;
    }
    default:
        return dc_get_device_info_body(hdr.type, hdr.id, body);
    }
}
static WINAPI __attribute__((noinline)) LONG dc_set_device_info_body(UINT type, UINT id, UINT32 val)
{
    switch (type) {
    case (UINT)-4: {   /* DISPLAYCONFIG_DEVICE_INFO_SET_SOURCE_DPI_SCALE */
        int step = (int)val, max_step = dc_max_dpi_step((int)id);
        if (step < 0 || step > max_step) return ERROR_INVALID_PARAMETER;
        set_dc_dpi_step(id, step);
        return ERROR_SUCCESS;
    }
    case 5:   /* SET_TARGET_PERSISTENCE */
        if (val & ~1u) return ERROR_INVALID_PARAMETER;
        set_dc_flag(dc_boot_persist_set, id, (val & 1u) != 0);
        return ERROR_SUCCESS;
    case 8:   /* SET_SUPPORT_VIRTUAL_RESOLUTION */
        if (val & ~1u) return ERROR_INVALID_PARAMETER;
        set_dc_flag(dc_disable_virt_res_set, id, (val & 1u) != 0);
        return ERROR_SUCCESS;
    case 10:  /* SET_ADVANCED_COLOR_STATE */
    case 16:  /* SET_HDR_STATE */
    case 17:  /* SET_WCG_STATE */
        tt_display_set_hdr_override((int)id, (val & 1u) ? (type == 17 ? 1 : 2) : 0);
        return ERROR_SUCCESS;
    }
    return ERROR_INVALID_PARAMETER;
}
static WINAPI TT_NOSP LONG tt_DisplayConfigSetDeviceInfo(const void *h)
{
    if (!h) return 31;   /* ERROR_GEN_FAILURE, as DisplayConfigGetDeviceInfo */
    DC_HEADER hdr;
    if (!tt_peek_copy(&hdr, h, sizeof hdr)) return ERROR_NOACCESS;
    if (hdr.size < sizeof hdr) return ERROR_INVALID_PARAMETER;
    static const struct { UINT type, size; } specs[] = {
        { (UINT)-4, 24 }, /* SET_SOURCE_DPI_SCALE */
        { 5, 24 },   /* SET_TARGET_PERSISTENCE */
        { 8, 24 },   /* SET_SUPPORT_VIRTUAL_RESOLUTION */
        { 10, 24 },  /* SET_ADVANCED_COLOR_STATE */
        { 13, 312 }, /* SET_MONITOR_SPECIALIZATION */
        { 16, 24 },  /* SET_HDR_STATE */
        { 17, 24 },  /* SET_WCG_STATE */
    };
    UINT expected_size = 0;
    for (const auto &s : specs) if (s.type == hdr.type) { expected_size = s.size; break; }
    if (!expected_size || hdr.size != expected_size) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_readable(h, expected_size)) return ERROR_NOACCESS;
    const DC_LUID dc_luid = get_dc_luid();
    if (hdr.adapterId.LowPart != dc_luid.LowPart || hdr.adapterId.HighPart != dc_luid.HighPart) return 31; /* ERROR_GEN_FAILURE */
    int n = tt_wl_monitor_count();
    if (hdr.id >= (UINT)n) return ERROR_INVALID_PARAMETER;
    UINT32 val = 0;
    if (!tt_peek_copy(&val, (const uint8_t *)h + sizeof hdr, sizeof val)) return ERROR_NOACCESS;
    switch (hdr.type) {
    case 10:  /* SET_ADVANCED_COLOR_STATE */
    case 16:  /* SET_HDR_STATE */
    case 17: { /* SET_WCG_STATE */
        if (val & ~1u) return ERROR_INVALID_PARAMETER;
        if (val & 1u) {
            tt_display_hdr_info hi;
            tt_display_monitor_hdr((int)hdr.id, &hi);
            bool ok = (hdr.type == 17) ? (hi.wcg_supported || hi.hdr_supported) : hi.hdr_supported;
            if (!ok) return ERROR_NOT_SUPPORTED;
        }
        return dc_set_device_info_body(hdr.type, hdr.id, val);
    }
    case 13:  /* SET_MONITOR_SPECIALIZATION */
        if (val & ~1u) return ERROR_INVALID_PARAMETER;
        return ERROR_NOT_SUPPORTED;
    default:
        return dc_set_device_info_body(hdr.type, hdr.id, val);
    }
}

/* Auto-rotation state and process preference (desktop: no orientation sensor) */
static UINT32 proc_orientation_pref;
static WINAPI BOOL tt_GetAutoRotationState(UINT32 *state)
{
    if (!state) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    UINT32 v = 0x10u /* AR_NOSENSOR */ | 0x20u /* AR_NOT_SUPPORTED */ | (tt_wl_monitor_count() > 1 ? 0x8u /* AR_MULTIMON */ : 0u);
    if (!tt_poke(state, v)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetDisplayAutoRotationPreferences(UINT32 *orientation)
{
    if (!orientation) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    UINT32 v = __atomic_load_n(&proc_orientation_pref, __ATOMIC_RELAXED);
    if (!tt_poke(orientation, v)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetDisplayAutoRotationPreferences(UINT32 orientation)
{
    if (orientation & ~0xFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    __atomic_store_n(&proc_orientation_pref, orientation, __ATOMIC_RELAXED);
    return TRUE;
}

/* ------------------------------------------------------------------ DPI & metrics */

/* DPI awareness contexts, as Windows 10 1803+ hands them out: awareness | version << 4 | dpi << 8 |
 * flags (0x6010 unaware, 0x11 | system dpi << 8 system aware, 0x12 / 0x22 per monitor v1 / v2,
 * 0x40006010 unaware GDI-scaled; 0x80000000 marks "the process context" in SetThreadDpiAwarenessContext's
 * result). The pseudo handles DPI_AWARENESS_CONTEXT_* (-1 .. -5) map to these. The process context is
 * set once (API or manifest); a thread may override it, a window keeps the context it was created
 * with, and its window procedure runs in that context.
 * Titania's coordinate space follows the process awareness (proc_dpi_aware), and only once a program
 * asked for it (SetProcessDpiAwareness*, SetProcessDPIAware): an awareness declared only by the
 * manifest is reported (contexts, GetAwarenessFromDpiAwarenessContext) but geometry and every DPI
 * value stay those of an unaware process (96, logical units; system aware contexts carry DPI 96),
 * until DPI coordinate virtualisation exists. A thread whose context differs from the process's gets
 * that context's DPI values (96 throughout while the process is not aware by API), but no per-thread
 * coordinate virtualisation. */
#define DPI_CTX_UNAWARE 0x6010u
#define DPI_CTX_GDISCALED_FLAG 0x40000000u
#define DPI_CTX_PROCESS_FLAG 0x80000000u
#define DPI_CTX_PMV1 0x12u
#define DPI_CTX_PMV2 0x22u
static pthread_once_t proc_dpi_once = PTHREAD_ONCE_INIT;
static bool proc_dpi_api;                     /* the program made the process aware by API (not the manifest, not unaware) */
extern "C" WINAPI tt_monitor *tt_wl_monitor_ms(int i);
static inline UINT dpi_from_monitor(const tt_monitor *m)
{
    if (!m) return 96;
    if (m->scale120 >= 120u) {
        UINT d = (m->scale120 * 4u + 2u) / 5u;
        return d ? d : 96;
    }
    double s = m->scale;
    UINT d = (s > 0.0) ? (UINT)(96.0 * s + 0.5) : 0u;
    return d ? d : 96;
}
static WINAPI TT_NOSP __attribute__((noinline)) UINT real_system_dpi_ms(void) { return dpi_from_monitor(tt_wl_monitor_ms(0)); }
/* the system DPI the process sees: the output's only once it is aware by API (see above) */
static inline UINT system_dpi(void) { return __atomic_load_n(&proc_dpi_api, __ATOMIC_ACQUIRE) ? real_system_dpi_ms() : 96; }
static inline uint32_t ctx_system_at(UINT dpi) { return 0x11u | (dpi << 8); }
static inline uint32_t ctx_system(void) { return ctx_system_at(system_dpi()); }
static inline uint32_t dpi_ctx_value(HANDLE h)
{
    switch ((intptr_t)h) {
    case -1: return DPI_CTX_UNAWARE;
    case -2: return ctx_system();
    case -3: return DPI_CTX_PMV1;
    case -4: return DPI_CTX_PMV2;
    case -5: return DPI_CTX_UNAWARE | DPI_CTX_GDISCALED_FLAG;
    }
    return (uint32_t)(uintptr_t)h;   /* real contexts are 32-bit values */
}
/* Win11 accepts standard 25%-step system DPIs (96..480, multiples of 24), plus the monitor's own DPI */
static inline bool dpi_system_valid(UINT d) { return (d >= 96 && d <= 480 && (d % 24) == 0) || d == real_system_dpi_ms(); }
/* dpi: 0 accepts any valid Win11 system DPI (IsValidDpiAwarenessContext), else only that one */
static inline bool dpi_ctx_valid(uint32_t c, UINT dpi)
{
    uint32_t flags = c & 0xfffe0000u, ver = (c >> 4) & 0xf, d = (c >> 8) & 0x1ff;
    if (flags & ~(DPI_CTX_PROCESS_FLAG | DPI_CTX_GDISCALED_FLAG)) return false;
    switch (c & 0xf) {
    case 0: return ver == 1 && d == 96;
    case 1: return !(flags & DPI_CTX_GDISCALED_FLAG) && ver == 1 && (dpi ? d == dpi : dpi_system_valid(d));
    case 2: return !(flags & DPI_CTX_GDISCALED_FLAG) && (ver == 1 || ver == 2) && !d;
    }
    return false;
}
/* the manifest's <dpiAwareness> (Windows 10 1607+, wins) or <dpiAware> sets the process context
 * before the program runs: a later SetProcessDpiAwareness* fails with ERROR_ACCESS_DENIED */
static uint32_t manifest_dpi_ctx(void)
{
    typedef BOOL (WINAPI *qs_t)(DWORD, HANDLE, LPCWSTR, LPCWSTR, LPWSTR, SIZE_T, SIZE_T *);
    qs_t qs = (qs_t)TT_BL_CACHED("kernel32", "QueryActCtxSettingsW");
    if (!qs) return 0;
    WCHAR buf[256]; SIZE_T n;
    DWORD err = tt_get_last_error();
    uint32_t r = 0;
    if (qs(0, NULL, (LPCWSTR)u"http://schemas.microsoft.com/SMI/2016/WindowsSettings", (LPCWSTR)u"dpiAwareness", buf, 255, &n)) {
        /* a comma-separated list: the first value this Windows knows wins */
        static const char *const types[] = { "unaware", "system", "permonitor", "permonitorv2" };
        static const uint32_t ctxs[] = { 0, 0, DPI_CTX_PMV1, DPI_CTX_PMV2 };
        buf[255] = 0;
        char *u = tt_w2u(buf, -1);
        for (char *tok = u; tok && !r; ) {
            char *next = strchr(tok, ',');
            if (next) *next++ = 0;
            while (*tok == ' ' || *tok == '\t' || *tok == '\r' || *tok == '\n') tok++;
            char *e = tok + strcspn(tok, " \t\r\n"); *e = 0;
            for (int i = 0; i < 4 && !r; i++)
                if (!strcasecmp(tok, types[i])) r = i == 0 ? DPI_CTX_UNAWARE : i == 1 ? ctx_system() : ctxs[i];
            tok = next;
        }
        free(u);
    } else if (qs(0, NULL, (LPCWSTR)u"http://schemas.microsoft.com/SMI/2005/WindowsSettings", (LPCWSTR)u"dpiAware", buf, 255, &n)) {
        buf[255] = 0;
        char *u = tt_w2u(buf, -1);
        if (u) {
            char *t = u; while (*t == ' ' || *t == '\t' || *t == '\r' || *t == '\n') t++;
            char *e = t + strlen(t); while (e > t && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) *--e = 0;
            if (!strcasecmp(t, "true")) r = ctx_system();
            else if (!strcasecmp(t, "true/pm") || !strcasecmp(t, "per monitor")) r = DPI_CTX_PMV1;
            else r = DPI_CTX_UNAWARE;   /* "false" or anything else: explicitly unaware */
            free(u);
        }
    }
    tt_set_last_error(err);
    return r;
}
static void dpi_init_once(void)
{
    uint32_t m = manifest_dpi_ctx(), z = 0;
    if (m) __atomic_compare_exchange_n(&proc_dpi_ctx, &z, m, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}
static void dpi_init(void)
{
    if (__builtin_expect(__atomic_load_n(&proc_dpi_once, __ATOMIC_ACQUIRE) == 2, 1)) return;
    if (!tt_thread_has_teb()) return;   /* the Wayland thread: reading the manifest touches the TEB (last error); a Windows thread does it */
    pthread_once(&proc_dpi_once, dpi_init_once);
}
static WINAPI __attribute__((noinline, cold)) void dpi_init_cold_ms(void) { dpi_init(); }
static inline uint32_t process_dpi_ctx(void)
{
    if (__builtin_expect(__atomic_load_n(&proc_dpi_once, __ATOMIC_ACQUIRE) != 2, 0)) dpi_init_cold_ms();
    uint32_t c = __atomic_load_n(&proc_dpi_ctx, __ATOMIC_ACQUIRE);
    return c ? c : DPI_CTX_UNAWARE;
}
WINAPI TT_NOSP int tt_user32::proc_dpi_aware(void) { return __atomic_load_n(&proc_dpi_api, __ATOMIC_ACQUIRE) ? (int)(process_dpi_ctx() & 0xf) : 0; }
uint32_t tt_user32::current_dpi_ctx(void) { return thread_dpi_ctx ? thread_dpi_ctx : process_dpi_ctx(); }
/* the program's own choice: from here on geometry and DPI values follow it (system aware contexts
 * carry the output's DPI) */
static WINAPI BOOL set_process_dpi_ctx(uint32_t c)
{
    if (!dpi_ctx_valid(c, real_system_dpi_ms())) {
        /* Valid layout for another system DPI: Windows fails with ERROR_ACCESS_DENIED; out-of-range DPI (e.g. 0x1ff11): ERROR_INVALID_PARAMETER */
        tt_set_last_error(dpi_ctx_valid(c, 0) ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (__builtin_expect(__atomic_load_n(&proc_dpi_once, __ATOMIC_ACQUIRE) != 2, 0)) dpi_init_cold_ms();
    uint32_t z = 0, stored = c;
    if (!__atomic_compare_exchange_n(&proc_dpi_ctx, &z, stored, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    /* aware by API: an unaware context set by API keeps 96 and logical units (bug: any context
     * set by API switched the DPI values to the output's while the geometry stayed logical) */
    if (stored & 0xf) __atomic_store_n(&proc_dpi_api, true, __ATOMIC_RELEASE);
    return TRUE;
}
extern "C" BOOL tt_user32_set_process_dpi_ctx_nt(uint32_t c) { return set_process_dpi_ctx(c); }
/* the pseudo handle DPI_AWARENESS_CONTEXT_SYSTEM_AWARE as the process sets it: the output's DPI */
static inline uint32_t dpi_ctx_value_for_process(HANDLE h) { return (intptr_t)h == -2 ? ctx_system_at(real_system_dpi_ms()) : dpi_ctx_value(h); }
/* the DPI a context sees: 96 unaware, the system DPI system aware, 0 per monitor (no fixed DPI) */
static UINT ctx_dpi(uint32_t c) { return (c >> 8) & 0x1ff; }
static WINAPI __attribute__((noinline, cold)) UINT monitor_dpi_step_ms(int idx, int step)
{
    int max_step = dc_max_dpi_step(idx);
    if (step > max_step) step = max_step;
    return step > 0 ? dc_dpi_scales[step] * 96u / 100u : 0u;
}
static inline UINT monitor_dpi(int i)
{
    int idx = i < 0 ? 0 : i;
    int step = get_dc_dpi_step((UINT)idx);
    if (__builtin_expect(step > 0, 0)) {
        UINT sd = monitor_dpi_step_ms(idx, step);
        if (sd) return sd;
    }
    if (!__atomic_load_n(&proc_dpi_api, __ATOMIC_ACQUIRE)) return 96;   /* logical units: see above */
    return dpi_from_monitor(tt_wl_monitor_ms(idx));
}
WINAPI TT_NOSP uint32_t tt_user32::current_dpi_ctx_pub(void) { return current_dpi_ctx(); }
WINAPI TT_NOSP UINT tt_user32::monitor_dpi_pub(int i) { return monitor_dpi(i); }
WINAPI TT_NOSP UINT tt_user32::system_dpi_pub(void) { return system_dpi(); }

/* Notify a per-monitor-aware top-level window (and PMv2 children) via WM_DPICHANGED when its
 * effective DPI changes across monitors or Wayland fractional-scale updates. */
static void notify_children_dpi_msg(tt_window *parent, UINT msg)
{
    tt::BoxVec<HWND> kids;
    if (!kids.v) return;
    {
        tt::SysvScopedLock l(win_lock);
        for (tt_window *c = parent->first_child; c; c = c->next_sib) {
            if (!c->destroyed) {
                if (!tt::try_vec_grow(*kids.v, kids.v->size() + 1u)) break;
                kids.v->push_back(c->hwnd);
            }
        }
    }
    for (HWND ch : *kids.v) {
        tt_window *cw = tt_window_get(ch);
        if (!cw || cw->destroyed) continue;
        if (!cw->thread || cw->thread == tt_ensure_thread()) call_wndproc(cw, msg, 0, 0);
        else send_message(ch, msg, 0, 0);
        if ((cw = tt_window_get(ch)) && !cw->destroyed) notify_children_dpi_msg(cw, msg);
    }
}
[[gnu::noinline]] void tt_user32::check_window_dpi_changed(tt_window *w, UINT new_dpi_override)
{
    if (!w || w->destroyed || w->parent || tt_is_child(w) || w->message_only) return;
    if ((w->dpi_ctx & 0xfu) != 2u) return;
    if (w->in_dpi_change) {
        tt_undo_left();
        if (w->in_dpi_change) return;
    }
    UINT new_dpi = new_dpi_override ? new_dpi_override : monitor_dpi(window_monitor(w));
    if (!new_dpi) return;
    if (!w->last_dpi) { w->last_dpi = (uint16_t)new_dpi; return; }
    if (new_dpi == w->last_dpi) return;
    UINT old_dpi = w->last_dpi;
    w->last_dpi = (uint16_t)new_dpi;
    RECT suggested = w->rect;
    int old_w = w->rect.right - w->rect.left, old_h = w->rect.bottom - w->rect.top;
    if (old_w > 0) suggested.right = suggested.left + std::max(1, MulDiv_(old_w, (int)new_dpi, (int)old_dpi));
    if (old_h > 0) suggested.bottom = suggested.top + std::max(1, MulDiv_(old_h, (int)new_dpi, (int)old_dpi));
    HWND h = w->hwnd;
    bool pmv2 = ((w->dpi_ctx >> 4) & 0xfu) == 2u;
    tt::UnwindUndo on_dpi((void *)nullptr, [](void *p) { if (p) if (tt_window *x = tt_window_get((HWND)p)) x->in_dpi_change = false; }, true);
    {
        tt::NoStop ns;
        w->in_dpi_change = true;
        on_dpi.held((void *)h);
    }
    if (pmv2) notify_children_dpi_msg(w, 0x02E2 /* WM_DPICHANGED_BEFOREPARENT */);
    if ((w = tt_window_get(h)) && !w->destroyed) {
        tt::GuestScratch<RECT> gs;
        if (gs) {
            tt::UnwindUndo gs_u(gs.heap ? (void *)gs.get() : nullptr, tt_heap_free);
            *gs.get() = suggested;
            WPARAM wp = (WPARAM)((new_dpi & 0xFFFFu) | ((new_dpi & 0xFFFFu) << 16));
            if (!w->thread || w->thread == tt_ensure_thread()) call_wndproc(w, 0x02E0 /* WM_DPICHANGED */, wp, (LPARAM)gs.get());
            else send_message(h, 0x02E0 /* WM_DPICHANGED */, wp, (LPARAM)gs.get());
        }
    }
    if ((w = tt_window_get(h)) && !w->destroyed) {
        if (pmv2) notify_children_dpi_msg(w, 0x02E3 /* WM_DPICHANGED_AFTERPARENT */);
    }
    {
        tt::NoStop ns;
        if ((w = tt_window_get(h))) w->in_dpi_change = false;
        on_dpi.end();
    }
}
struct dpi_change_call { HWND hwnd; uint32_t dpi; };
static void apply_dpi_change_call(void *arg)
{
    dpi_change_call *c = (dpi_change_call *)arg;
    HWND h = c->hwnd; uint32_t dpi = c->dpi;
    delete c;
    if (tt_window *w = tt_window_get(h); w && !w->destroyed)
        tt_user32::check_window_dpi_changed(w, dpi);
}
void tt_user_on_dpi_changed(tt_window *w, uint32_t new_dpi)
{
    if (!w || !w->thread || !new_dpi) return;
    dpi_change_call *c = new (std::nothrow) dpi_change_call{ w->hwnd, new_dpi };
    if (!c) return;
    if (!tt_post_thread_call(w->thread, apply_dpi_change_call, c)) delete c;
}
static bool window_dpi_pair(const tt_window *w, int *mi_out, UINT *wdpi_out, UINT *cdpi_out)
{
    uint32_t wctx = w->dpi_ctx, cctx = current_dpi_ctx();
    if ((wctx & 0x1ff0fu) == (cctx & 0x1ff0fu)) return false;
    int mi = window_monitor(w);
    if (mi < 0 || mi >= tt_wl_monitor_count()) mi = 0;
    UINT mdpi = monitor_dpi(mi);
    UINT waware = wctx & 0xfu, caware = cctx & 0xfu;
    UINT wdpi = waware == 2u ? mdpi : waware == 1u ? (ctx_dpi(wctx) ? ctx_dpi(wctx) : system_dpi()) : 96u;
    UINT cdpi = caware == 2u ? mdpi : caware == 1u ? (ctx_dpi(cctx) ? ctx_dpi(cctx) : system_dpi()) : 96u;
    if (!wdpi || !cdpi || wdpi == cdpi) return false;
    *mi_out = mi; *wdpi_out = wdpi; *cdpi_out = cdpi;
    return true;
}
void tt_user32::window_dpi_scale_rect(const tt_window *w, RECT *rc, bool screen_coords)
{
    int mi = 0; UINT wdpi = 0, cdpi = 0;
    if (!window_dpi_pair(w, &mi, &wdpi, &cdpi)) return;
    if (!screen_coords) {
        rc->left = MulDiv_(rc->left, (int)cdpi, (int)wdpi);
        rc->top = MulDiv_(rc->top, (int)cdpi, (int)wdpi);
        rc->right = MulDiv_(rc->right, (int)cdpi, (int)wdpi);
        rc->bottom = MulDiv_(rc->bottom, (int)cdpi, (int)wdpi);
        return;
    }
    RECT mpr = monitor_phys_rect(mi);
    rc->left = mpr.left + MulDiv_(rc->left - mpr.left, (int)cdpi, (int)wdpi);
    rc->top = mpr.top + MulDiv_(rc->top - mpr.top, (int)cdpi, (int)wdpi);
    rc->right = mpr.left + MulDiv_(rc->right - mpr.left, (int)cdpi, (int)wdpi);
    rc->bottom = mpr.top + MulDiv_(rc->bottom - mpr.top, (int)cdpi, (int)wdpi);
}
void tt_user32::window_dpi_rect_in(const tt_window *w, RECT *rc, bool screen_coords)
{
    int mi = 0; UINT wdpi = 0, cdpi = 0;
    if (!window_dpi_pair(w, &mi, &wdpi, &cdpi)) return;
    if (!screen_coords) {
        rc->left = MulDiv_(rc->left, (int)wdpi, (int)cdpi);
        rc->top = MulDiv_(rc->top, (int)wdpi, (int)cdpi);
        rc->right = MulDiv_(rc->right, (int)wdpi, (int)cdpi);
        rc->bottom = MulDiv_(rc->bottom, (int)wdpi, (int)cdpi);
        return;
    }
    RECT mpr = monitor_phys_rect(mi);
    rc->left = mpr.left + MulDiv_(rc->left - mpr.left, (int)wdpi, (int)cdpi);
    rc->top = mpr.top + MulDiv_(rc->top - mpr.top, (int)wdpi, (int)cdpi);
    rc->right = mpr.left + MulDiv_(rc->right - mpr.left, (int)wdpi, (int)cdpi);
    rc->bottom = mpr.top + MulDiv_(rc->bottom - mpr.top, (int)wdpi, (int)cdpi);
}
void tt_user32::window_dpi_client_to_screen(const tt_window *w, POINT *p)
{
    LONG ox = 0, oy = 0;
    client_origin((tt_window *)w, &ox, &oy);
    int mi = 0; UINT wdpi = 0, cdpi = 0;
    bool scale = window_dpi_pair(w, &mi, &wdpi, &cdpi);
    LONG px = scale ? MulDiv_(p->x, (int)wdpi, (int)cdpi) : p->x;
    LONG py = scale ? MulDiv_(p->y, (int)wdpi, (int)cdpi) : p->y;
    if (w->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */) {
        RECT wc = tt_rect_load(&w->client);
        px = ox + (wc.right - wc.left) - px;
    } else px += ox;
    py += oy;
    if (scale) {
        RECT mpr = monitor_phys_rect(mi);
        px = mpr.left + MulDiv_(px - mpr.left, (int)cdpi, (int)wdpi);
        py = mpr.top + MulDiv_(py - mpr.top, (int)cdpi, (int)wdpi);
    }
    p->x = px; p->y = py;
}
void tt_user32::window_dpi_screen_to_client(const tt_window *w, POINT *p)
{
    LONG ox = 0, oy = 0;
    client_origin((tt_window *)w, &ox, &oy);
    int mi = 0; UINT wdpi = 0, cdpi = 0;
    bool scale = window_dpi_pair(w, &mi, &wdpi, &cdpi);
    LONG px = p->x, py = p->y;
    if (scale) {
        RECT mpr = monitor_phys_rect(mi);
        px = mpr.left + MulDiv_(px - mpr.left, (int)wdpi, (int)cdpi);
        py = mpr.top + MulDiv_(py - mpr.top, (int)wdpi, (int)cdpi);
    }
    if (w->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */) {
        RECT wc = tt_rect_load(&w->client);
        px = ox + (wc.right - wc.left) - px;
    } else px -= ox;
    py -= oy;
    if (scale) {
        px = MulDiv_(px, (int)cdpi, (int)wdpi);
        py = MulDiv_(py, (int)cdpi, (int)wdpi);
    }
    p->x = px; p->y = py;
}
void tt_user32::window_dpi_map_origin(const tt_window *w, LONG *x, LONG *y, LONG *cw)
{
    int mi = 0; UINT wdpi = 0, cdpi = 0;
    if (!window_dpi_pair(w, &mi, &wdpi, &cdpi)) return;
    RECT mpr = monitor_phys_rect(mi);
    *x = mpr.left + MulDiv_(*x - mpr.left, (int)cdpi, (int)wdpi);
    *y = mpr.top + MulDiv_(*y - mpr.top, (int)cdpi, (int)wdpi);
    *cw = MulDiv_(*cw, (int)cdpi, (int)wdpi);
}
void tt_user32::window_dpi_swp_in(const tt_window *w, int *x, int *y, int *cx, int *cy, UINT flags)
{
    int mi = 0; UINT wdpi = 0, cdpi = 0;
    if (!window_dpi_pair(w, &mi, &wdpi, &cdpi)) return;
    if (!(flags & SWP_NOMOVE)) {
        if (tt_is_child(w)) {
            *x = MulDiv_(*x, (int)wdpi, (int)cdpi);
            *y = MulDiv_(*y, (int)wdpi, (int)cdpi);
        } else {
            RECT mpr = monitor_phys_rect(mi);
            *x = mpr.left + MulDiv_(*x - mpr.left, (int)wdpi, (int)cdpi);
            *y = mpr.top + MulDiv_(*y - mpr.top, (int)wdpi, (int)cdpi);
        }
    }
    if (!(flags & SWP_NOSIZE)) {
        *cx = MulDiv_(*cx, (int)wdpi, (int)cdpi);
        *cy = MulDiv_(*cy, (int)wdpi, (int)cdpi);
    }
}
POINT tt_user32::window_dpi_point_for(const tt_window *w, POINT p)
{
    int mi = 0; UINT wdpi = 0, cdpi = 0;
    if (!window_dpi_pair(w, &mi, &wdpi, &cdpi)) return p;
    RECT mpr = monitor_phys_rect(mi);
    return POINT{
        mpr.left + MulDiv_(p.x - mpr.left, (int)wdpi, (int)cdpi),
        mpr.top + MulDiv_(p.y - mpr.top, (int)wdpi, (int)cdpi)
    };
}

extern __thread bool tt_actctx_used;
void *tt_actctx_active(void);
bool tt_actctx_alone(int depth, void *c);
void tt_actctx_leave_own(ULONG_PTR cookie);
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static inline void *cur_teb_actctx_frame(void)
{
    if (!tt_thread_has_teb()) return nullptr;
    void *stk = *(void *volatile *)(tt_teb() + (TT_64 ? 0x2c8 : 0x1a8));
    return stk ? *(void *volatile *)stk : nullptr;
}
static WINAPI __attribute__((noinline, cold)) bool actctx_push_for_window(tt_window *w, void **wact_out, ULONG_PTR *cookie_out, bool *caller_empty_out)
{
    int idx = w ? hwnd_index(w->hwnd) : -1;
    void *wact = idx >= 0 ? __atomic_load_n(&win_actctx[idx], __ATOMIC_ACQUIRE) : nullptr;
    void *cact = ::tt_actctx_used ? ::tt_actctx_active() : nullptr;
    if (wact == cact) return false;
    *wact_out = wact;
    *caller_empty_out = !cact && !cur_teb_actctx_frame();
    typedef BOOL (WINAPI *act_t)(HANDLE, ULONG_PTR *);
    static void *s_act;
    auto fn = (act_t)tt_cached_builtin(&s_act, "kernel32", "ActivateActCtx");
    if (!fn) return false;
    DWORD saved_err = tt_get_last_error();
    ULONG_PTR ck = 0;
    BOOL ok = fn((HANDLE)wact, &ck);
    tt_set_last_error(saved_err);
    if (!ok || !ck) return false;
    *cookie_out = ck;
    return true;
}
static WINAPI __attribute__((noinline, cold)) void actctx_pop_for_window(void *wact, ULONG_PTR cookie, bool caller_empty)
{
    if (caller_empty) {
        if (!::tt_actctx_alone(0, wact)) {
            tt_RaiseException(0xC0150010u /* STATUS_SXS_INVALID_DEACTIVATION */, 1u /* EXCEPTION_NONCONTINUABLE */, 0, nullptr);
            return;
        }
        ::tt_actctx_leave_own(cookie);
        return;
    }
    DWORD saved_err = tt_get_last_error();
    typedef BOOL (WINAPI *deact_t)(DWORD, ULONG_PTR);
    static void *s_deact;
    auto fn = (deact_t)tt_cached_builtin(&s_deact, "kernel32", "DeactivateActCtx");
    if (fn) fn(0, cookie);
    tt_set_last_error(saved_err);
}

struct dpi_save_frame { uint32_t saved; uint64_t owner; };
static tt::FiberObj<tt_user32::small_fiber_stack<dpi_save_frame>> dpi_save_stack;

WINAPI __attribute__((no_stack_protector)) LRESULT tt_user32::call_proc_in_other_ctx(HWND h, UINT m, WPARAM wp, LPARAM lp, WNDPROC p, uint32_t ctx, tt_window *w)
{
    void *wact = nullptr;
    ULONG_PTR act_cookie = 0;
    bool caller_empty = false;
    bool act_pushed = w && __builtin_expect(__atomic_load_n(&win_actctx_count, __ATOMIC_RELAXED) || ::tt_actctx_used, 0) &&
                      actctx_push_for_window(w, &wact, &act_cookie, &caller_empty);
    LRESULT r = 0;
    union ActSlot { tt::UnwindUndo u; ActSlot() {} ~ActSlot() {} } act_undo;
    if (act_pushed) new (&act_undo.u) tt::UnwindUndo((void *)(uintptr_t)act_cookie, [](void *ck) { ::tt_actctx_leave_own((ULONG_PTR)(uintptr_t)ck); });
    {
        uint32_t saved = 0;   /* read once the entry is there: it may first put back what a jump out of an earlier call left */
        uint64_t owner = tt_issuer();
        size_t depth = 0;
        bool pushed = false;
        tt::UnwindUndo on_unwind([&]() -> void * {
            saved = thread_dpi_ctx;
            if (auto *st = dpi_save_stack.get()) {
                if (st->push({ saved, owner }, &depth)) {
                    pushed = true;
                    return (void *)(uintptr_t)(depth + 1u);
                }
            }
            return nullptr;
        }, [](void *ctx_p) {
            if (!ctx_p) return;
            size_t target = (size_t)(uintptr_t)ctx_p - 1u;
            if (auto *st = dpi_save_stack.peek(); st && st->n > target) {
                dpi_save_frame f = st->at(target);
                st->truncate(target);
                if (tt_issuer() == f.owner) thread_dpi_ctx = f.saved;
            }
        });
        thread_dpi_ctx = ctx;
        r = p(h, m, wp, lp);
        on_unwind.back();
        if (pushed) {
            if (auto *st = dpi_save_stack.peek()) st->truncate(depth);
        }
        if (tt_issuer() == owner) thread_dpi_ctx = saved;
    }
    if (act_pushed) {
        act_undo.u.~UnwindUndo();
        actctx_pop_for_window(wact, act_cookie, caller_empty);
    }
    return r;
}
void TT_NOSP tt_user32::call_timer_in_ctx(tt_window *w, void (WINAPI *proc)(HWND, UINT, UINT_PTR, DWORD), HWND h, UINT m, UINT_PTR id, DWORD time)
{
    void *wact = nullptr;
    ULONG_PTR act_cookie = 0;
    bool caller_empty = false;
    bool act_pushed = w && __builtin_expect(__atomic_load_n(&win_actctx_count, __ATOMIC_RELAXED) || ::tt_actctx_used, 0) &&
                      actctx_push_for_window(w, &wact, &act_cookie, &caller_empty);
    if (act_pushed) {
        tt::UnwindUndo act_undo((void *)(uintptr_t)act_cookie, [](void *ck) { ::tt_actctx_leave_own((ULONG_PTR)(uintptr_t)ck); });
        { tt::AppCall app; proc(h, m, id, time); }
    } else {
        { tt::AppCall app; proc(h, m, id, time); }
    }
    if (act_pushed) actctx_pop_for_window(wact, act_cookie, caller_empty);
}

static WINAPI TT_NOSP BOOL tt_SetProcessDpiAwarenessContext(HANDLE c) { return set_process_dpi_ctx(dpi_ctx_value_for_process(c)); }
/* never fails: a process that is aware already stays as it is */
static WINAPI TT_NOSP BOOL tt_SetProcessDPIAware(void) { set_process_dpi_ctx(ctx_system_at(real_system_dpi_ms())); return TRUE; }
/* the calling thread's awareness, as on Windows, but only where it applies: a process aware by its
 * manifest alone works in logical units and is told so (programs scale their drawing by this) */
static inline __attribute__((always_inline)) uint32_t current_dpi_ctx_ms(void)
{
    if (thread_dpi_ctx) return thread_dpi_ctx;
    if (__builtin_expect(__atomic_load_n(&proc_dpi_once, __ATOMIC_ACQUIRE) != 2, 0)) dpi_init_cold_ms();
    uint32_t c = __atomic_load_n(&proc_dpi_ctx, __ATOMIC_ACQUIRE);
    return c ? c : DPI_CTX_UNAWARE;
}
static WINAPI TT_NOSP BOOL tt_IsProcessDPIAware(void) { return (current_dpi_ctx_ms() & 0xf) != 0 && __atomic_load_n(&proc_dpi_api, __ATOMIC_ACQUIRE); }
static WINAPI TT_NOSP HANDLE tt_GetThreadDpiAwarenessContext(void) { tt_undo_left(); return (HANDLE)(uintptr_t)current_dpi_ctx_ms(); }
static WINAPI TT_NOSP HANDLE tt_SetThreadDpiAwarenessContext(HANDLE h)
{
    tt_undo_left();   /* the context of a window procedure that a jump left */
    uint32_t c = dpi_ctx_value(h);
    /* a system aware context with 96 stays valid: one a thread took before the process became aware
     * by API can be restored (bug: SetThreadDpiAwarenessContext(saved 0x6011) failed afterwards) */
    if (!dpi_ctx_valid(c, system_dpi()) && !dpi_ctx_valid(c, 96)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    uint32_t prev = thread_dpi_ctx ? thread_dpi_ctx : (process_dpi_ctx() | DPI_CTX_PROCESS_FLAG);
    thread_dpi_ctx = (c & DPI_CTX_PROCESS_FLAG) ? 0 : c;   /* 0x80000000 | a valid context: back to the process context */
    return (HANDLE)(uintptr_t)prev;
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) HANDLE get_window_dpi_ctx_cold(HWND h)
{
    if (h == HWND_FROM_INDEX(DESKTOP_INDEX)) return (HANDLE)(uintptr_t)DPI_CTX_PMV1;
    tt_xwin_info xi;
    if (foreign(h, &xi)) return (HANDLE)(uintptr_t)DPI_CTX_UNAWARE;   /* another process's window: its context is not shared */
    tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    return NULL;
}
static WINAPI TT_NOSP HANDLE tt_GetWindowDpiAwarenessContext(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(w != nullptr, 1)) return (HANDLE)(uintptr_t)w->dpi_ctx;
    return get_window_dpi_ctx_cold(h);
}
static WINAPI TT_NOSP int tt_GetAwarenessFromDpiAwarenessContext(HANDLE h)
{
    uint32_t c = dpi_ctx_value(h);
    return dpi_ctx_valid(c, 0) ? (int)(c & 0xf) : -1 /* DPI_AWARENESS_INVALID */;
}
static WINAPI TT_NOSP UINT tt_GetDpiFromDpiAwarenessContext(HANDLE h)
{
    uint32_t c = dpi_ctx_value(h);
    return dpi_ctx_valid(c, 0) ? ctx_dpi(c) : 0;
}
static WINAPI TT_NOSP BOOL tt_AreDpiAwarenessContextsEqual(HANDLE a, HANDLE b)
{
    uint32_t x = dpi_ctx_value(a), y = dpi_ctx_value(b);
    if (!dpi_ctx_valid(x, 0) || !dpi_ctx_valid(y, 0)) return FALSE;
    return (x & ~DPI_CTX_PROCESS_FLAG) == (y & ~DPI_CTX_PROCESS_FLAG);
}
static WINAPI TT_NOSP BOOL tt_IsValidDpiAwarenessContext(HANDLE h) { return dpi_ctx_valid(dpi_ctx_value(h), 0); }
static WINAPI TT_NOSP BOOL tt_SetProcessDpiAwarenessInternal(int awareness)
{
    static const uint32_t ctxs[] = { DPI_CTX_UNAWARE, 0, DPI_CTX_PMV1 };
    if (awareness < 0 || awareness > 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return set_process_dpi_ctx(awareness == 1 ? ctx_system_at(real_system_dpi_ms()) : ctxs[awareness]);
}
/* another process's context is not shared: that process counts as unaware */
static WINAPI __attribute__((noinline)) bool own_process_slow(HANDLE p, bool *valid)
{
    typedef DWORD (WINAPI *gpi_t)(HANDLE);
    gpi_t gpi = (gpi_t)TT_BL_CACHED("kernel32", "GetProcessId");
    DWORD err = tt_get_last_error();
    DWORD pid = gpi ? gpi(p) : 0;
    tt_set_last_error(err);
    if (!pid) { *valid = false; return false; }
    return pid == tt_win_id(tt_self_pid());
}
static inline bool own_process(HANDLE p, bool *valid)
{
    *valid = true;
    if (!p || p == (HANDLE)(intptr_t)-1) return true;
    return own_process_slow(p, valid);
}
static WINAPI TT_NOSP BOOL tt_GetProcessDpiAwarenessInternal(HANDLE p, int *awareness)
{
    if (!awareness) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    bool valid;
    bool own = own_process(p, &valid);
    int out = valid ? (own ? (int)(process_dpi_ctx() & 0xf) : 0) : -1;
    if (!tt_poke<false>(awareness, out)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    if (!valid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP HANDLE tt_GetDpiAwarenessContextForProcess(HANDLE p)
{
    bool valid;
    bool own = own_process(p, &valid);
    if (!valid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    return (HANDLE)(uintptr_t)(own ? process_dpi_ctx() : DPI_CTX_UNAWARE);
}
static WINAPI TT_NOSP UINT tt_GetSystemDpiForProcess(HANDLE p)
{
    bool valid;
    bool own = own_process(p, &valid);
    if (!valid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return own && (process_dpi_ctx() & 0xf) ? system_dpi() : 96;
}
static WINAPI int tt_GetThreadDpiHostingBehavior(void) { return thread_dpi_hosting; }
static WINAPI int tt_SetThreadDpiHostingBehavior(int v)
{
    if (v != 0 && v != 1) return -1;   /* DPI_HOSTING_BEHAVIOR_INVALID; nothing changes */
    int prev = thread_dpi_hosting;
    thread_dpi_hosting = v;
    return prev;
}
static WINAPI __attribute__((noinline, cold)) int get_window_dpi_hosting_cold(HWND h)
{
    if (tt_xwin_owner(h, NULL)) return 0;   /* DPI_HOSTING_BEHAVIOR_DEFAULT */
    tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    return -1;
}
static WINAPI TT_NOSP int tt_GetWindowDpiHostingBehavior(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return get_window_dpi_hosting_cold(h);
    return w->dpi_hosting;
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) UINT get_dpi_for_window_cold(HWND h)
{
    if (h == HWND_FROM_INDEX(DESKTOP_INDEX)) return system_dpi();
    tt_xwin_info xi;
    if (foreign(h, &xi)) return 96;
    tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
}
static WINAPI __attribute__((noinline)) UINT get_dpi_for_window_local_slow(const tt_window *w)
{
    if ((w->dpi_ctx & 0xf) != 2) return ctx_dpi(w->dpi_ctx);
    return monitor_dpi(window_monitor(w));
}
static WINAPI TT_NOSP UINT tt_GetDpiForWindow(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return get_dpi_for_window_cold(h);
    if ((w->dpi_ctx & 0xf) == 0) return 96;
    return get_dpi_for_window_local_slow(w);
}
static WINAPI __attribute__((noinline, cold)) UINT dialog_dpi_missing_cold(HWND h)
{
    tt_set_last_error(tt_xwin_owner(h, NULL) ? ERROR_ACCESS_DENIED : ERROR_INVALID_WINDOW_HANDLE);
    return 0;
}
/* Dialog & dialog-control DPI change behaviors (Windows 10 1703+) */
static WINAPI TT_NOSP BOOL tt_SetDialogDpiChangeBehavior(HWND h, UINT mask, UINT values)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) { dialog_dpi_missing_cold(h); return FALSE; }
    if ((mask & ~7u) || (values & ~7u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uint8_t cur = __atomic_load_n(&w->dlg_dpi_behavior, __ATOMIC_RELAXED), next;
    do { next = (uint8_t)((cur & ~mask) | (values & mask)); }
    while (!__atomic_compare_exchange_n(&w->dlg_dpi_behavior, &cur, next, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    return TRUE;
}
static WINAPI TT_NOSP UINT tt_GetDialogDpiChangeBehavior(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return dialog_dpi_missing_cold(h);
    return __atomic_load_n(&w->dlg_dpi_behavior, __ATOMIC_RELAXED);
}
static WINAPI TT_NOSP BOOL tt_SetDialogControlDpiChangeBehavior(HWND h, UINT mask, UINT values)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) { dialog_dpi_missing_cold(h); return FALSE; }
    if ((mask & ~3u) || (values & ~3u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uint8_t cur = __atomic_load_n(&w->dlg_ctl_dpi_behavior, __ATOMIC_RELAXED), next;
    do { next = (uint8_t)((cur & ~mask) | (values & mask)); }
    while (!__atomic_compare_exchange_n(&w->dlg_ctl_dpi_behavior, &cur, next, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    return TRUE;
}
static WINAPI TT_NOSP UINT tt_GetDialogControlDpiChangeBehavior(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return dialog_dpi_missing_cold(h);
    return __atomic_load_n(&w->dlg_ctl_dpi_behavior, __ATOMIC_RELAXED);
}
static WINAPI __attribute__((noinline)) BOOL inherit_window_monitor_slow(tt_window *w, HWND inherit, HWND src_hwnd)
{
    int mon = -1;
    if (tt_window *sw = tt_window_get(src_hwnd)) {
        mon = window_monitor(sw);
    } else if (src_hwnd == tt_GetDesktopWindow()) {
        mon = 0;
    } else {
        tt_xwin_info xi;
        if (foreign(src_hwnd, &xi)) mon = xi.monitor;
        else if (inherit) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    }
    int n = tt_wl_monitor_count();
    __atomic_store_n(&w->inherited_mon1, (mon < 0 || mon >= n) ? 0 : mon + 1, __ATOMIC_RELEASE);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_InheritWindowMonitor(HWND h, HWND inherit)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) { dialog_dpi_missing_cold(h); return FALSE; }
    HWND src_hwnd = inherit;
    if (!src_hwnd) src_hwnd = w->owner ? w->owner : w->parent;
    if (!src_hwnd) {
        __atomic_store_n(&w->inherited_mon1, 0, __ATOMIC_RELEASE);
        return TRUE;
    }
    return inherit_window_monitor_slow(w, inherit, src_hwnd);
}
/* a system aware context answers its own DPI (one with 96 taken before the process became aware stays
 * at 96), per monitor ones the system DPI */
static WINAPI TT_NOSP UINT tt_GetDpiForSystem(void)
{
    uint32_t c = current_dpi_ctx_ms();
    if ((c & 0xf) == 1) return ctx_dpi(c);
    if ((c & 0xf) == 0) return 96;
    return __atomic_load_n(&proc_dpi_api, __ATOMIC_ACQUIRE) ? real_system_dpi_ms() : 96;
}
/* MDT_EFFECTIVE_DPI / MDT_ANGULAR_DPI / MDT_RAW_DPI, as the calling thread's context sees them */
static WINAPI [[gnu::noinline]] BOOL get_dpi_for_monitor_inner(HMONITOR h, UINT type, UINT *x, UINT *y)
{
    int i = monitor_index(h);
    if (i < 0 || i >= tt_wl_monitor_count()) { tt_set_last_error(1461 /* ERROR_INVALID_MONITOR_HANDLE */); return FALSE; }
    uint32_t c = current_dpi_ctx();
    UINT awareness = c & 0xfu;
    UINT mdpi = monitor_dpi(i);
    UINT cdpi = awareness == 2u ? mdpi : awareness == 1u ? system_dpi() : 96u;
    if (type == 1 /* MDT_ANGULAR_DPI */ || type == 2 /* MDT_RAW_DPI */) {
        tt_monitor *m = tt_wl_monitor(i);
        int ew = __atomic_load_n(&m->emu_w, __ATOMIC_RELAXED);
        int eh = __atomic_load_n(&m->emu_h, __ATOMIC_RELAXED);
        UINT px = 96u, py = 96u;
        if (ew > 0 && eh > 0 && m->native_w > 0 && m->native_h > 0) {
            px = (UINT)MulDiv_(96, ew, m->native_w);
            py = (UINT)MulDiv_(96, eh, m->native_h);
        }
        if (awareness != 2u && mdpi && cdpi != mdpi) {
            px = (UINT)MulDiv_((int)px, (int)cdpi, (int)mdpi);
            py = (UINT)MulDiv_((int)py, (int)cdpi, (int)mdpi);
        }
        *x = px ? px : 1;
        *y = py ? py : 1;
        return TRUE;
    }
    *x = *y = cdpi;
    return TRUE;
}
static WINAPI BOOL tt_GetDpiForMonitorInternal(HMONITOR h, UINT type, UINT *x, UINT *y)
{
    NTSTATUS pst = 0;
    if (type > 2) { tt_set_last_error(160 /* ERROR_BAD_ARGUMENTS */); return FALSE; }
    if (!x || !y || !tt_probe_write_range(x, sizeof *x, &pst) || !tt_probe_write_range(y, sizeof *y, &pst)) {
        tt_set_last_error(487 /* ERROR_INVALID_ADDRESS */);
        return FALSE;
    }
    return get_dpi_for_monitor_inner(h, type, x, y);
}
static WINAPI LONG tt_GetDpiForMonitor(HMONITOR h, int t, UINT *x, UINT *y)
{
    if (tt_GetDpiForMonitorInternal(h, (UINT)t, x, y)) return 0;
    DWORD e = tt_get_last_error();
    if (e == 1461 /* ERROR_INVALID_MONITOR_HANDLE */) return (LONG)0x80070006u;   /* E_HANDLE */
    return (LONG)(0x80070000u | (e & 0xffff));   /* HRESULT_FROM_WIN32 */
}
/* MulDiv: rounded half away from zero, -1 for a zero divisor */
WINAPI TT_NOSP int tt_user32::MulDiv_(int a, int b, int c)
{
    if (!c) return -1;
#ifndef __x86_64__
    if (c == INT32_MIN) return -1;
#endif
    int64_t p = (int64_t)a * b;
    bool neg = (p < 0) != (c < 0);
    uint64_t up = p < 0 ? (uint64_t)-p : (uint64_t)p;
    uint32_t uc = c < 0 ? 0u - (uint32_t)c : (uint32_t)c;
    uint64_t num = up + (uc >> 1);
    if ((uint32_t)(num >> 32) >= uc) return -1;
    uint32_t rem;
    uint32_t q = (uint32_t)tt_div64_32(num, uc, &rem);
    if (q > (uint32_t)INT32_MAX) return -1;
    return neg ? (int)(0u - q) : (int)q;
}
/* points between a window's logical coordinates and the physical pixels of its monitor: with an
 * unaware process the desktop is in the compositor's logical units, aware processes see pixels */
static WINAPI bool phys_map(HWND h, POINT *pt, bool to_phys)
{
    tt_window *w = tt_window_get(h);
    tt_xwin_info xi = {};
    bool xw = !w && foreign(h, &xi);
    if (!w && !xw) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
    NTSTATUS pst = 0;
    POINT in_pt;
    if (!pt || !tt_probe_write_range(pt, sizeof *pt, &pst) || !tt_peek_copy(&in_pt, pt, sizeof in_pt)) {
        tt_set_last_error(pt ? ERROR_NOACCESS_ : ERROR_INVALID_PARAMETER);
        return false;
    }
    RECT r = w ? w->rect : xi.window;
    if (w) {
        if (tt_window *p = tt_window_get(w->parent)) { LONG x, y; client_origin(p, &x, &y); OffsetRect_(&r, x, y); }
    }
    int mi = w ? window_monitor(w) : xi.monitor;
    if (mi < 0 || mi >= tt_wl_monitor_count()) mi = 0;
    tt_monitor *m = tt_wl_monitor(mi);
    uint32_t wctx = w ? w->dpi_ctx : current_dpi_ctx();
    UINT waware = wctx & 0xfu;
    UINT mdpi = monitor_dpi(mi);
    UINT wdpi = waware == 2u ? mdpi : waware == 1u ? (ctx_dpi(wctx) ? ctx_dpi(wctx) : system_dpi()) : 96u;
    /* Scale factor from window logical coords -> physical monitor pixels (exact integer ratio when known) */
    int num = 1, den = 1;
    double sf = 1.0;
    if (waware != 2u || !proc_dpi_aware()) {
        if (wdpi && mdpi && mdpi != wdpi) { num = (int)mdpi; den = (int)wdpi; }
        else if (!proc_dpi_aware() && m->scale120 > 120u) { num = (int)m->scale120; den = 120; }
        else if (!proc_dpi_aware() && m->scale > 1.0) { sf = m->scale; }
    }
    RECT pr_mon = monitor_phys_rect(mi);
    RECT lr_mon = monitor_rect(mi);
    long lx = proc_dpi_aware() ? pr_mon.left : lr_mon.left;
    long ly = proc_dpi_aware() ? pr_mon.top : lr_mon.top;
    long px = pr_mon.left, py = pr_mon.top;
    auto fwd = [&](LONG x, LONG y, LONG *ox, LONG *oy) {
        if (num != den) {
            *ox = (LONG)(px + MulDiv_((int)(x - lx), num, den));
            *oy = (LONG)(py + MulDiv_((int)(y - ly), num, den));
        } else if (sf != 1.0) {
            *ox = (LONG)(px + lround((x - lx) * sf));
            *oy = (LONG)(py + lround((y - ly) * sf));
        } else {
            *ox = (LONG)(px + (x - lx));
            *oy = (LONG)(py + (y - ly));
        }
    };
    auto inv = [&](LONG x, LONG y, LONG *ox, LONG *oy) {
        if (num != den) {
            *ox = (LONG)(lx + MulDiv_((int)(x - px), den, num));
            *oy = (LONG)(ly + MulDiv_((int)(y - py), den, num));
        } else if (sf != 1.0) {
            *ox = (LONG)(lx + lround((x - px) / sf));
            *oy = (LONG)(ly + lround((y - py) / sf));
        } else {
            *ox = (LONG)(lx + (x - px));
            *oy = (LONG)(ly + (y - py));
        }
    };
    if (to_phys) {
        RECT tr = r;
        if (w) window_dpi_scale_rect(w, &tr, true);
        if (in_pt.x < tr.left || in_pt.y < tr.top || in_pt.x > tr.right || in_pt.y > tr.bottom) return false;
        POINT out_pt;
        fwd(in_pt.x, in_pt.y, &out_pt.x, &out_pt.y);
        if (!tt_poke_copy(pt, &out_pt, sizeof out_pt)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
    } else {
        RECT pr;
        fwd(r.left, r.top, &pr.left, &pr.top);
        fwd(r.right, r.bottom, &pr.right, &pr.bottom);
        if (in_pt.x < pr.left || in_pt.y < pr.top || in_pt.x > pr.right || in_pt.y > pr.bottom) return false;
        POINT out_pt;
        inv(in_pt.x, in_pt.y, &out_pt.x, &out_pt.y);
        if (!tt_poke_copy(pt, &out_pt, sizeof out_pt)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
    }
    return true;
}
static WINAPI TT_NOSP BOOL tt_LogicalToPhysicalPointForPerMonitorDPI(HWND h, POINT *pt) { return phys_map(h, pt, true); }
static WINAPI TT_NOSP BOOL tt_PhysicalToLogicalPointForPerMonitorDPI(HWND h, POINT *pt) { return phys_map(h, pt, false); }
static WINAPI TT_NOSP BOOL tt_LogicalToPhysicalPoint(HWND h, POINT *pt) { return phys_map(h, pt, true); }
static WINAPI TT_NOSP BOOL tt_PhysicalToLogicalPoint(HWND h, POINT *pt) { return phys_map(h, pt, false); }
/* DEVICE_SCALE_FACTOR: the nearest of the values Windows uses */
static WINAPI TT_NOSP LONG tt_GetScaleFactorForMonitor(HMONITOR h, int *scale)
{
    NTSTATUS pst = 0;
    if (!scale) return (LONG)0x80070057u;   /* E_INVALIDARG */
    if (!tt_probe_write_range(scale, sizeof *scale, &pst)) return (LONG)0x80004003u;   /* E_POINTER */
    UINT x = 96, y = 96;
    if (!get_dpi_for_monitor_inner(h, 0, &x, &y)) {
        DWORD e = tt_get_last_error();
        if (e == 1461 /* ERROR_INVALID_MONITOR_HANDLE */) return (LONG)0x80070006u;   /* E_HANDLE */
        return (LONG)(0x80070000u | (e & 0xffff));
    }
    static const int steps[] = { 100, 120, 125, 140, 150, 160, 175, 180, 200, 225, 250, 300, 350, 400, 450, 500 };
    int want = MulDiv_((int)x, 100, 96), best = 100;
    for (int v : steps) {
        int dv = v >= want ? v - want : want - v;
        int db = best >= want ? best - want : want - best;
        if (dv < db) best = v;
    }
    if (!tt_poke_copy(scale, &best, sizeof best)) return (LONG)0x80004003u;   /* E_POINTER */
    return 0;
}
static WINAPI TT_NOSP LONG tt_SetProcessDpiAwareness(int v)
{
    if (tt_SetProcessDpiAwarenessInternal(v)) return 0;
    return (LONG)(0x80070000u | (tt_get_last_error() & 0xffff));   /* E_INVALIDARG / E_ACCESSDENIED */
}
static WINAPI TT_NOSP LONG tt_GetProcessDpiAwareness(HANDLE p, int *v)
{
    if (tt_GetProcessDpiAwarenessInternal(p, v)) return 0;
    return (LONG)(0x80070000u | (tt_get_last_error() & 0xffff));
}
/* EnableNonClientDpiScaling (Win11 26100 p8s5): succeeds only during creation (WM_NCCREATE) for a top-level
 * Per-Monitor v1 window; otherwise returns FALSE without modifying LastError (except invalid HWND -> 1400). */
static WINAPI BOOL tt_EnableNonClientDpiScaling(HWND h)
{
    uint32_t ctx, style;
    bool is_child, in_create;
    {
        tt_window *w = tt_window_get(h);
        if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        ctx = w->dpi_ctx; style = w->style; is_child = tt_is_child(w); in_create = w->in_create;
    }
    if (!in_create || (ctx & ~DPI_CTX_PROCESS_FLAG) != DPI_CTX_PMV1 || is_child || (style & WS_CHILD))
        return FALSE;
    return TRUE;
}

/* SystemParametersInfo settings that GetSystemMetrics reports too: plain values, set and read relaxed */
static BOOL spi_menu_drop = FALSE;                                     /* SPI_GET/SETMENUDROPALIGNMENT, SM_MENUDROPALIGNMENT */
static UINT spi_dblclk_w = 4, spi_dblclk_h = 4;                        /* SPI_SETDOUBLECLKWIDTH/HEIGHT, SM_CX/CYDOUBLECLK */
static UINT spi_icon_hspacing = 75, spi_icon_vspacing = 75;            /* SPI_ICONHORIZONTAL/VERTICALSPACING, SM_CX/CYICONSPACING */
static UINT spi_show_sounds = FALSE;                                   /* SPI_GET/SETSHOWSOUNDS, SM_SHOWSOUNDS */
static UINT spi_focus_border_w = 1, spi_focus_border_h = 1;            /* SPI_GET/SETFOCUSBORDERWIDTH/HEIGHT, SM_CX/CYFOCUSBORDER */
static UINT spi_fg_lock_timeout = 200000;                              /* SPI_GET/SETFOREGROUNDLOCKTIMEOUT */
static BOOL spi_kbd_cues = FALSE;                                      /* SPI_GET/SETKEYBOARDCUES (Win11 default FALSE) */
static inline int spi_load(const UINT &v) { return (int)__atomic_load_n(&v, __ATOMIC_RELAXED); }
typedef struct { LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight; BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet,
                 lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily; WCHAR lfFaceName[32]; } LOGFONTW;
static_assert(sizeof(LOGFONTW) == 92, "LOGFONTW");
/* the system UI font: Segoe UI 9 pt (height -12 at 96 DPI); captions are normal weight on Windows 10 */
static void default_logfont(LOGFONTW *lf, bool caption)
{
    (void)caption;
    memset(lf, 0, sizeof *lf);
    lf->lfHeight = -12; lf->lfWeight = 400; lf->lfCharSet = 1 /* DEFAULT_CHARSET */; lf->lfQuality = 5 /* CLEARTYPE_QUALITY */;
    static const char16_t face[] = u"Segoe UI";
    memcpy(lf->lfFaceName, face, sizeof face);
}
static pthread_mutex_t access_lock = PTHREAD_MUTEX_INITIALIZER;
struct ncm_state {
    bool inited = false;
    int iBorderWidth = 1;
    int iScrollWidth = 17, iScrollHeight = 17;
    int iCaptionWidth = 36, iCaptionHeight = 22;   /* the theme's button; the registry and SM_CXMIN have caption_reg_w */
    int caption_reg_w = 22;
    LOGFONTW lfCaptionFont{};
    int iSmCaptionWidth = 22, iSmCaptionHeight = 22;
    LOGFONTW lfSmCaptionFont{};
    int iMenuWidth = 19, iMenuHeight = 19;
    LOGFONTW lfMenuFont{};
    LOGFONTW lfStatusFont{};
    LOGFONTW lfMessageFont{};
    int iPaddedBorderWidth = 0;
    int caption_ave_w = 7;   /* Segoe UI 9pt on Windows; the font that stands in for it here may be narrower */
    int menu_check_sz = 0;
};
static ncm_state spi_ncm;
static std::string spi_wallpaper;                                       /* SPI_GET/SETDESKWALLPAPER (access_lock) */
static int spi_mm[4] = { 154, 0, 0, 8 /* ARW_HIDE */ };               /* SPI_GET/SETMINIMIZEDMETRICS (access_lock); SM_CXMINIMIZED is 6 more: 160 (Win11 26100) */
/* Lock-free seqlock mirror of the scalar fields GetSystemMetrics / SPI_GETBORDER read (avoids access_lock + 520B LOGFONT copy). */
struct ncm_scalars {
    int iBorderWidth;
    int iScrollWidth, iScrollHeight;
    int iCaptionWidth, iCaptionHeight, caption_reg_w;
    int iSmCaptionWidth, iSmCaptionHeight;
    int iMenuWidth, iMenuHeight;
    int iPaddedBorderWidth;
    int caption_ave_w;
    int menu_check_sz;
    int mm[4];
};
static uint32_t spi_ncm_seq = 0; /* 0 = uninitialized; odd = writer active; even (>0) = published */
static ncm_scalars spi_ncm_pub{};

static void ncm_publish_locked(void)
{
    tt_nosuspend_enter();
    uint32_t s = __atomic_load_n(&spi_ncm_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_seq, s + 1u, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_ACQ_REL);
    __atomic_store_n(&spi_ncm_pub.iBorderWidth, spi_ncm.iBorderWidth, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_pub.iScrollWidth, spi_ncm.iScrollWidth, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_pub.iScrollHeight, spi_ncm.iScrollHeight, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_pub.iCaptionWidth, spi_ncm.iCaptionWidth, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_pub.iCaptionHeight, spi_ncm.iCaptionHeight, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_pub.caption_reg_w, spi_ncm.caption_reg_w, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_pub.iSmCaptionWidth, spi_ncm.iSmCaptionWidth, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_pub.iSmCaptionHeight, spi_ncm.iSmCaptionHeight, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_pub.iMenuWidth, spi_ncm.iMenuWidth, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_pub.iMenuHeight, spi_ncm.iMenuHeight, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_pub.iPaddedBorderWidth, spi_ncm.iPaddedBorderWidth, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_pub.caption_ave_w, spi_ncm.caption_ave_w, __ATOMIC_RELAXED);
    __atomic_store_n(&spi_ncm_pub.menu_check_sz, spi_ncm.menu_check_sz, __ATOMIC_RELAXED);
    for (int k = 0; k < 4; k++)
        __atomic_store_n(&spi_ncm_pub.mm[k], spi_mm[k], __ATOMIC_RELAXED);
    uint32_t next = s + 2u;
    if (next == 0) next = 2u;
    __atomic_store_n(&spi_ncm_seq, next, __ATOMIC_RELEASE);
    tt_nosuspend_leave();
}
static void ncm_font_metrics(const LOGFONTW *lf, int *out_h, int *out_ext, int *out_ave)
{
    DWORD saved_err = tt_get_last_error();
    int h = 15, ext = 0, ave = 6;
    struct TM_W { LONG tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading, tmAveCharWidth, tmMaxCharWidth, tmWeight, tmOverhang,
                  tmDigitizedAspectX, tmDigitizedAspectY; WCHAR tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar;
                  BYTE tmItalic, tmUnderlined, tmStruckOut, tmPitchAndFamily, tmCharSet; };
    typedef HDC (WINAPI *gdc_t)(HWND);
    typedef int (WINAPI *rdc_t)(HWND, HDC);
    typedef HANDLE (WINAPI *cfi_t)(const LOGFONTW *);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef BOOL (WINAPI *gtm_t)(HDC, TM_W *);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    auto gdc = (gdc_t)TT_BL_CACHED("user32", "GetDC");
    auto rdc = (rdc_t)TT_BL_CACHED("user32", "ReleaseDC");
    auto cfi = (cfi_t)TT_BL_CACHED("gdi32", "CreateFontIndirectW");
    auto so = (so_t)TT_BL_CACHED("gdi32", "SelectObject");
    auto gtm = (gtm_t)TT_BL_CACHED("gdi32", "GetTextMetricsW");
    auto del = (do_t)TT_BL_CACHED("gdi32", "DeleteObject");
    if (gdc && rdc && cfi && so && gtm && del) {
        HDC dc = gdc(nullptr);
        if (dc) {
            HANDLE hf = cfi(lf);
            if (hf) {
                HANDLE old = so(dc, hf);
                TM_W tm{};
                if (gtm(dc, &tm) && tm.tmHeight > 0) { h = (int)tm.tmHeight; ext = (int)tm.tmExternalLeading; ave = (int)tm.tmAveCharWidth; }
                so(dc, old);
                del(hf);
            }
            rdc(nullptr, dc);
        }
    }
    tt_set_last_error(saved_err);
    if (out_h) *out_h = h;
    if (out_ext) *out_ext = ext;
    if (out_ave) *out_ave = ave;
}
static void ncm_ensure_init_locked(void)
{
    if (spi_ncm.inited) return;
    default_logfont(&spi_ncm.lfCaptionFont, true);
    default_logfont(&spi_ncm.lfSmCaptionFont, false);
    default_logfont(&spi_ncm.lfMenuFont, false);
    default_logfont(&spi_ncm.lfStatusFont, false);
    default_logfont(&spi_ncm.lfMessageFont, false);
    /* a program marked for a Windows before Vista sees the padding as part of iBorderWidth (Win11 26100: 5 and 0, SM_CXFRAME 8) */
    spi_ncm.iPaddedBorderWidth = padded_border();
    if (!spi_ncm.iPaddedBorderWidth) spi_ncm.iBorderWidth = 5;
    spi_ncm.inited = true;
    ncm_publish_locked();
}
static ncm_scalars ncm_scalars_read(void)
{
    ncm_scalars out{};
    for (;;) {
        uint32_t s1 = __atomic_load_n(&spi_ncm_seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect(s1 == 0, 0)) {
            pthread_mutex_lock(&access_lock);
            ncm_ensure_init_locked();
            pthread_mutex_unlock(&access_lock);
            continue;
        }
        if (__builtin_expect(s1 & 1u, 0)) {
            __builtin_ia32_pause();
            continue;
        }
        out.iBorderWidth = __atomic_load_n(&spi_ncm_pub.iBorderWidth, __ATOMIC_RELAXED);
        out.iScrollWidth = __atomic_load_n(&spi_ncm_pub.iScrollWidth, __ATOMIC_RELAXED);
        out.iScrollHeight = __atomic_load_n(&spi_ncm_pub.iScrollHeight, __ATOMIC_RELAXED);
        out.iCaptionWidth = __atomic_load_n(&spi_ncm_pub.iCaptionWidth, __ATOMIC_RELAXED);
        out.iCaptionHeight = __atomic_load_n(&spi_ncm_pub.iCaptionHeight, __ATOMIC_RELAXED);
        out.caption_reg_w = __atomic_load_n(&spi_ncm_pub.caption_reg_w, __ATOMIC_RELAXED);
        out.iSmCaptionWidth = __atomic_load_n(&spi_ncm_pub.iSmCaptionWidth, __ATOMIC_RELAXED);
        out.iSmCaptionHeight = __atomic_load_n(&spi_ncm_pub.iSmCaptionHeight, __ATOMIC_RELAXED);
        out.iMenuWidth = __atomic_load_n(&spi_ncm_pub.iMenuWidth, __ATOMIC_RELAXED);
        out.iMenuHeight = __atomic_load_n(&spi_ncm_pub.iMenuHeight, __ATOMIC_RELAXED);
        out.iPaddedBorderWidth = __atomic_load_n(&spi_ncm_pub.iPaddedBorderWidth, __ATOMIC_RELAXED);
        out.caption_ave_w = __atomic_load_n(&spi_ncm_pub.caption_ave_w, __ATOMIC_RELAXED);
        out.menu_check_sz = __atomic_load_n(&spi_ncm_pub.menu_check_sz, __ATOMIC_RELAXED);
        for (int k = 0; k < 4; k++)
            out.mm[k] = __atomic_load_n(&spi_ncm_pub.mm[k], __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t s2 = __atomic_load_n(&spi_ncm_seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect(s1 == s2, 1)) return out;
    }
}
static ncm_state ncm_snapshot(void)
{
    pthread_mutex_lock(&access_lock);
    ncm_ensure_init_locked();
    ncm_state s = spi_ncm;
    pthread_mutex_unlock(&access_lock);
    return s;
}
static void mm_snapshot(int out[4])
{
    pthread_mutex_lock(&access_lock);
    memcpy(out, spi_mm, sizeof spi_mm);
    pthread_mutex_unlock(&access_lock);
}
static WINAPI TT_NOSP __attribute__((noinline)) int get_system_metrics_display_ms(int i)
{
    bool inter = !tt_thread_has_teb_ms() || is_interactive_winsta();
    switch (i) {
    case 0: case 1: case 16: {
        RECT p = inter ? monitor_rect(0) : RECT{ 0, 0, 1024, 768 };
        return i == 1 ? (p.bottom - p.top) : (p.right - p.left);   /* SM_CXSCREEN/SM_CYSCREEN/SM_CXFULLSCREEN (Win11 26100 preserves LastError: sweep136, S141-WO-26) */
    }
    case 76: case 77: case 78: case 79: {
        RECT v = inter ? virtual_desktop_rect() : RECT{ 0, 0, 1024, 768 };
        if (i == 76) return v.left;
        if (i == 77) return v.top;
        return i == 78 ? (v.right - v.left) : (v.bottom - v.top);
    }
    case 80: return inter ? tt_wl_monitor_count() : 1;      /* SM_CMONITORS */
    }
    return 0;
}
static WINAPI __attribute__((noinline, cold)) int get_system_metrics_slow_ms(int i)
{
    auto interactive = []() -> bool { return !tt_thread_has_teb() || is_interactive_winsta(); };
    auto primary_rect = [&]() -> RECT { return interactive() ? monitor_rect(0) : RECT{ 0, 0, 1024, 768 }; };
    switch (i) {
    case 2: case 3: return ncm_scalars_read().iScrollWidth; /* SM_CXVSCROLL, SM_CYHSCROLL */
    case 4: return ncm_scalars_read().iCaptionHeight + 1;  /* SM_CYCAPTION */
    case 9: case 10: return ncm_scalars_read().iScrollHeight;  /* SM_CYVTHUMB, SM_CXHTHUMB */
    case 20: case 21: return ncm_scalars_read().iScrollHeight; /* SM_CYVSCROLL, SM_CXHSCROLL: arrow buttons */
    case 51: return ncm_scalars_read().iSmCaptionHeight + 1; /* SM_CYSMCAPTION */
    case 54: return ncm_scalars_read().iMenuWidth;         /* SM_CXMENUSIZE */
    case 55: return ncm_scalars_read().iMenuHeight;        /* SM_CYMENUSIZE */
    case 71: case 72: {                                /* SM_CXMENUCHECK, SM_CYMENUCHECK */
        int cached = ncm_scalars_read().menu_check_sz;
        if (cached > 0) return cached;
        ncm_state s = ncm_snapshot();
        if (s.menu_check_sz > 0) return s.menu_check_sz;
        int h = 0, ext = 0;
        ncm_font_metrics(&s.lfMenuFont, &h, &ext, nullptr);
        int sz = ((h + ext - 1) | 1);
        pthread_mutex_lock(&access_lock);
        if (spi_ncm.menu_check_sz == 0) {
            spi_ncm.menu_check_sz = sz;
            ncm_publish_locked();
        }
        pthread_mutex_unlock(&access_lock);
        return sz;
    }
    case 15: return ncm_scalars_read().iMenuHeight + 1;    /* SM_CYMENU */
    case 17: {                                         /* SM_CYFULLSCREEN */
        RECT p = primary_rect();
        ncm_scalars s = ncm_scalars_read();
        return (p.bottom - p.top) - (s.iCaptionHeight + 1);
    }
    case 28: case 34: {                                /* SM_CXMIN, SM_CXMINTRACK */
        ncm_scalars s = ncm_scalars_read();
        return 3 * std::max(s.caption_reg_w, 8) + s.iCaptionHeight + 4 + 4 * s.caption_ave_w + 2 * (s.iBorderWidth + 3 + s.iPaddedBorderWidth);
    }
    case 29: case 35: {                                /* SM_CYMIN, SM_CYMINTRACK */
        ncm_scalars s = ncm_scalars_read();
        return (s.iCaptionHeight + 1) + 2 * (s.iBorderWidth + 3 + s.iPaddedBorderWidth);   /* sizing frame with its padding: 39 (Win11 26100) */
    }
    case 30: tt_set_last_error(0); return ncm_scalars_read().iCaptionWidth; /* SM_CXSIZE (Win11 clears LastError) */
    case 31: return ncm_scalars_read().iCaptionHeight;     /* SM_CYSIZE */
    case 32: case 33: return ncm_scalars_read().iBorderWidth + 3; /* SM_CXFRAME/SM_CYFRAME: iBorderWidth + SM_CXDLGFRAME */
    case 47: { ncm_scalars s = ncm_scalars_read(); return s.mm[0] + 6 + s.mm[1]; } /* SM_CXMINSPACING */
    case 48: { ncm_scalars s = ncm_scalars_read(); return s.iCaptionHeight + 6 + s.mm[2]; } /* SM_CYMINSPACING */
    case 52: return ncm_scalars_read().iSmCaptionWidth;    /* SM_CXSMSIZE */
    case 53: return ncm_scalars_read().iSmCaptionHeight;   /* SM_CYSMSIZE */
    case 56: return ncm_scalars_read().mm[3]; /* SM_ARRANGE */
    case 57: return ncm_scalars_read().mm[0] + 6; /* SM_CXMINIMIZED */
    case 58: return ncm_scalars_read().iCaptionHeight + 6; /* SM_CYMINIMIZED: SM_CYCAPTION + 5 */
    case 49: case 50: {                                /* SM_CXSMICON, SM_CYSMICON */
        if (tt_IsProcessDPIAware()) {
            int cw = ncm_scalars_read().iCaptionWidth;
            return std::max(std::min(16, cw - 2), 4) & ~1;
        }
        return 16;
    }
    case 59: case 60: case 61: case 62: {              /* SM_CXMAXTRACK, SM_CYMAXTRACK, SM_CXMAXIMIZED, SM_CYMAXIMIZED */
        RECT p = primary_rect();
        ncm_scalars s = ncm_scalars_read();
        return ((i & 1) ? p.right - p.left : p.bottom - p.top) + 2 * (s.iBorderWidth + 3 + s.iPaddedBorderWidth) + (i < 61 ? 4 : 0);
    }
    case 87: tt_set_last_error(ERROR_FILE_NOT_FOUND); return 0;   /* SM_MEDIACENTER: Windows 10/11 look up the Media Center
                                                                     * registry value, which is gone; its error stays (oracle) */
    case 92: return padded_border();                   /* SM_CXPADDEDBORDER */
    default:
        if (i < 0 || (i >= 97 && i < 0x2000) || i > 0x2007) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
}
WINAPI TT_NOSP int tt_user32::tt_GetSystemMetrics(int i)
{
    switch (i) {
    case 0: case 1: case 16:
    case 76: case 77: case 78: case 79: case 80:
        return get_system_metrics_display_ms(i);
    case 5: case 6: return 1;                          /* SM_CXBORDER */
    case 7: case 8: return 3;                          /* SM_CXDLGFRAME */
    case 11: case 12: return 32;                       /* SM_CXICON */
    case 13: case 14: return 32;                       /* SM_CXCURSOR */
    case 19: return 1;                                 /* SM_MOUSEPRESENT */
    case 23: return __atomic_load_n(&::tt_mouse_buttons_swapped, __ATOMIC_RELAXED); /* SM_SWAPBUTTON */
    case 36: return spi_load(spi_dblclk_w);            /* SM_CXDOUBLECLK */
    case 37: return spi_load(spi_dblclk_h);
    case 38: return spi_load(spi_icon_hspacing);       /* SM_CXICONSPACING */
    case 39: return spi_load(spi_icon_vspacing);
    case 40: return __atomic_load_n(&spi_menu_drop, __ATOMIC_RELAXED);   /* SM_MENUDROPALIGNMENT */
    case 43: return 5;                                 /* SM_CMOUSEBUTTONS */
    case 45: case 46: return 2;                        /* SM_CXEDGE */
    case 63: return 3;                                 /* SM_NETWORK: present */
    case 68: case 69: return 4;                        /* SM_CXDRAG, SM_CYDRAG (bug: 0, every move was a drag) */
    case 70: return spi_load(spi_show_sounds);         /* SM_SHOWSOUNDS */
    case 75: return 1;                                 /* SM_MOUSEWHEELPRESENT */
    case 81: return 1;                                 /* SM_SAMEDISPLAYFORMAT */
    case 82: return 1;                                 /* SM_IMMENABLED */
    case 83: return spi_load(spi_focus_border_w);      /* SM_CXFOCUSBORDER */
    case 84: return spi_load(spi_focus_border_h);      /* SM_CYFOCUSBORDER */
    case 85: return 4;                                 /* internal Win11 metric */
    case 91: return 0;                                 /* SM_MOUSEHORIZONTALWHEELPRESENT */
    case 93: return 1;                                 /* internal Win11 metric */
    case 0x1000: return 0;                             /* SM_REMOTESESSION */
    default: return get_system_metrics_slow_ms(i);
    }
}
static inline __attribute__((always_inline)) int muldiv_inline(int a, int b, int c)
{
    if (!c) return -1;
#ifndef __x86_64__
    if (c == INT32_MIN) return -1;
#endif
    int64_t p = (int64_t)a * b;
    bool neg = (p < 0) != (c < 0);
    uint64_t up = p < 0 ? (uint64_t)-p : (uint64_t)p;
    uint32_t uc = c < 0 ? 0u - (uint32_t)c : (uint32_t)c;
    uint64_t num = up + (uc >> 1);
    if ((uint32_t)(num >> 32) >= uc) return -1;
    uint32_t rem;
    uint32_t q = (uint32_t)tt_div64_32(num, uc, &rem);
    if (q > (uint32_t)INT32_MAX) return -1;
    return neg ? (int)(0u - q) : (int)q;
}
/* SM_CXSIZE at another DPI: the theme's 36 is 36.2 cut to a pixel (Win11 26100: 36 at 96, 72 at 192, 377 at 1000 DPI) */
static inline __attribute__((always_inline)) int caption_width_for_dpi(int v96, UINT dpi) { return v96 == 36 ? muldiv_inline(362, (int)dpi, 960) : muldiv_inline(v96, (int)dpi, 96); }
static WINAPI __attribute__((noinline, cold)) int metric_menu_check_dpi_cold(UINT dpi)
{
    ncm_state s = ncm_snapshot();
    LOGFONTW lf = s.lfMenuFont;
    if (dpi <= 480) lf.lfHeight = MulDiv_(lf.lfHeight, (int)dpi, 96);
    int h = 0, ext = 0;
    ncm_font_metrics(&lf, &h, &ext, nullptr);
    return ((h + ext - 1) | 1);
}
/* the size metrics at another DPI (Windows scales them from their 96 DPI values): captions and the
 * menu bar keep their 1-pixel line, cursors come in 32/48/64, small icons are even; border/dlgframe/edge do not scale */
static WINAPI TT_NOSP int metric_for_dpi(int i, int v96, UINT dpi)
{
    if (dpi == 96) return v96;
    switch (i) {
    case 2: case 3: case 9: case 10: case 11: case 12: case 20: case 21: case 31:
    case 38: case 39: case 52: case 53: case 54: case 55: case 92:
        return muldiv_inline(v96, (int)dpi, 96);     /* scroll bars, icons, buttons, menu buttons */
    case 30: return caption_width_for_dpi(v96, dpi);
    case 32: case 33:                                /* SM_CXFRAME, SM_CYFRAME: scaled iBorderWidth + 3 */
        return muldiv_inline(v96 - 3, (int)dpi, 96) + 3;
    case 71: case 72:                                /* SM_CXMENUCHECK, SM_CYMENUCHECK: from scaled lfMenuFont */
        return metric_menu_check_dpi_cold(dpi);
    case 4: case 15: case 51:                        /* SM_CYCAPTION, SM_CYMENU, SM_CYSMCAPTION */
        return muldiv_inline(v96 - 1, (int)dpi, 96) + 1;
    case 13: case 14: { int c = muldiv_inline(32, (int)dpi, 96); return c >= 64 ? 64 : c >= 48 ? 48 : 32; }
    case 49: case 50: return muldiv_inline(16, (int)dpi, 96) & ~1;
    }
    return v96;                                      /* screen sizes, borders/edges, counts, flags: no DPI */
}
static WINAPI TT_NOSP int tt_GetSystemMetricsForDpi(int i, UINT d)
{
    if (__builtin_expect(d == 0 || (int)d < 0, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return metric_for_dpi(i, tt_GetSystemMetrics(i), d);
}
/* SystemParametersInfo structures that start with cbSize. Windows accepts exactly these sizes, else FALSE and
 * ERROR_INVALID_PARAMETER with nothing written (Wine's sysparams tests, run on Windows: NONCLIENTMETRICS with and
 * without iPaddedBorderWidth, and +-1 of the old size fail). uiParam is not checked except for AUDIODESCRIPTION.
 * Bug (audit 3.1): SPI_GETNONCLIENTMETRICS took any cbSize >= 116 and memset that many bytes (cbSize 0xCCCCCCCC:
 * a multi-GB memset; 116..499: writes past the caller's struct), and the other GETs ignored cbSize and left the
 * accessibility structs unwritten while returning TRUE */
struct spi_size { UINT get, set; UINT w, w_old, a, a_old; };
static const spi_size spi_sizes[] = {
    { 0x29, 0x2A, 504, 500, 344, 340 },                     /* NONCLIENTMETRICS (old: without iPaddedBorderWidth) */
    { 0x2D, 0x2E, 108, 0, 76, 0 },                           /* ICONMETRICS */
    { 0x2B, 0x2C, 20, 0, 20, 0 },                            /* MINIMIZEDMETRICS */
    { 0x48, 0x49, 8, 0, 8, 0 },                              /* ANIMATIONINFO */
    { 0x42, 0x43, 8 + sizeof(void *), 0, 8 + sizeof(void *), 0 },   /* HIGHCONTRAST { cbSize, dwFlags, lpszDefaultScheme } */
    { 0x32, 0x33, 24, 0, 24, 0 },                            /* FILTERKEYS */
    { 0x34, 0x35, 8, 0, 8, 0 },                              /* TOGGLEKEYS */
    { 0x36, 0x37, 28, 0, 28, 0 },                            /* MOUSEKEYS */
    { 0x3A, 0x3B, 8, 0, 8, 0 },                              /* STICKYKEYS */
    { 0x3C, 0x3D, 12, 0, 12, 0 },                            /* ACCESSTIMEOUT */
    { 0x3E, 0x3F, sizeof(void *) == 8 ? 40 : 28, 0, sizeof(void *) == 8 ? 40 : 28, 0 },   /* SERIALKEYS: 2 DWORDs, 2 strings, 3 UINTs */
    { 0x40, 0x41, sizeof(void *) == 8 ? 56 : 48, 0, sizeof(void *) == 8 ? 56 : 48, 0 },   /* SOUNDSENTRY */
    { 0x74, 0x75, 12, 0, 12, 0 },                            /* AUDIODESCRIPTION (uiParam = cbSize too) */
};
/* false: the call fails (last error set); *size the caller's cbSize when the action takes a struct, else 0 */
static bool spi_check_size(UINT a, UINT ui, void *p, bool ansi, UINT *size)
{
    *size = 0;
    for (const spi_size &e : spi_sizes) {
        if (a != e.get && a != e.set) continue;
        /* Win11 10.0.26100 leaves LastError unchanged on bad cbSize for struct GETs (and on NULL for the non-faulting ones).
         * Keep NULL returning FALSE + ERROR_NOACCESS for the 6 accessibility GETs where Win11 faults (EXC->OK safer). */
        bool no_gle_null = (a == 0x29 || a == 0x2B || a == 0x2D || a == 0x42 || a == 0x48);
        bool no_gle_size = no_gle_null || (a == 0x32 || a == 0x34 || a == 0x36 || a == 0x3A || a == 0x3C || a == 0x40);
        if (!p) { if (!no_gle_null) tt_set_last_error(ERROR_NOACCESS_); return false; }
        UINT sz = 0;
        if (!tt_peek_copy(&sz, p, sizeof sz)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        UINT want = ansi ? e.a : e.w, old = ansi ? e.a_old : e.w_old;
        if ((sz != want && (!old || sz != old)) || (e.get == 0x74 && ui != sz)) { if (!no_gle_size) tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        if (a == e.get ? !tt_mem_writable(p, sz) : !tt_mem_readable(p, sz)) { tt_set_last_error(ERROR_NOACCESS_); return false; }
        *size = sz;
        return true;
    }
    return true;
}
/* the accessibility settings a program reads and restores (games turn the StickyKeys hot key off while running and
 * put the saved value back). Windows' defaults (HKCU\Control Panel\Accessibility); kept per process */
static DWORD access_filterkeys[5] = { 0x7E, 1000, 1000, 500, 0 };      /* dwFlags, iWaitMSec, iDelayMSec, iRepeatMSec, iBounceMSec */
static DWORD access_togglekeys = 0x3E, access_stickykeys = 0x1FE;
static DWORD access_mousekeys[6] = { 0x3E, 80, 3000, 0, 0, 0 };        /* dwFlags, iMaxSpeed, iTimeToMaxSpeed, iCtrlSpeed, reserved */
static DWORD access_timeout[2] = { 2 /* ATF_ONOFFFEEDBACK */, 300000 };
static DWORD access_highcontrast = 0x7E;                               /* HCF_AVAILABLE | hot key flags, not on */
static BOOL access_beep = TRUE;                                        /* SPI_GETBEEP / SPI_SETBEEP */
static int spi_mouse[3] = { 6, 10, 1 };                                /* SPI_GETMOUSE / SPI_SETMOUSE */
static UINT spi_kbd_speed = 31;                                        /* SPI_GET/SETKEYBOARDSPEED */
static UINT spi_kbd_delay = 1;                                         /* SPI_GET/SETKEYBOARDDELAY */
static UINT spi_wheel_lines = 3;                                       /* SPI_GET/SETWHEELSCROLLLINES */
static UINT spi_wheel_chars = 3;                                       /* SPI_GET/SETWHEELSCROLLCHARS */
static BOOL spi_drag_full = TRUE;                                      /* SPI_GET/SETDRAGFULLWINDOWS */
static BOOL spi_client_anim = TRUE;                                    /* SPI_GET/SETCLIENTAREAANIMATION */
static BOOL spi_font_smooth = TRUE;                                    /* SPI_GET/SETFONTSMOOTHING */
static UINT spi_font_smooth_type = 1;                                  /* lazy: 1=STANDARD, 2=CLEARTYPE */
static UINT spi_font_smooth_contrast = 1200;
static UINT spi_font_smooth_orient = 1;                                /* lazy: 0=BGR, 1=RGB */
static int spi_font_smooth_type_set = 0;
static int spi_font_smooth_orient_set = 0;
static UINT spi_font_smooth_get(UINT &slot, int &inited, bool is_orient)
{
    if (!__atomic_load_n(&inited, __ATOMIC_ACQUIRE)) {
        int geo = tt_host_pixel_geometry();
        UINT def = is_orient ? (geo == 2 ? 0u : 1u) : (geo ? 2u : 1u);
        pthread_mutex_lock(&access_lock);
        if (!__atomic_load_n(&inited, __ATOMIC_RELAXED)) {
            __atomic_store_n(&slot, def, __ATOMIC_RELAXED);
            __atomic_store_n(&inited, 1, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&access_lock);
    }
    return __atomic_load_n(&slot, __ATOMIC_RELAXED);
}
static void spi_font_smooth_set(UINT &slot, int &inited, UINT v)
{
    pthread_mutex_lock(&access_lock);
    __atomic_store_n(&slot, v, __ATOMIC_RELAXED);
    __atomic_store_n(&inited, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&access_lock);
}
static UINT spi_hover_time = 400, spi_menu_delay = 400;
static UINT spi_hover_w = 4, spi_hover_h = 4;
static UINT spi_ss_timeout = 0, spi_ss_active = FALSE, spi_title_wrap = TRUE, spi_kbd_pref = FALSE, spi_screen_reader = FALSE,
            spi_low_power = FALSE, spi_power_off = FALSE, spi_snap_def = FALSE;
static LOGFONTW spi_icon_font; static bool spi_icon_font_set;          /* SPI_SETICONMETRICS' font (access_lock) */
/* the plain BOOL/UINT settings: SET takes uiParam, GET writes a UINT; SPIF_UPDATEINIFILE writes HKCU as REG_SZ ("1"/"0",
 * decimal), to key2 as well where Windows keeps a second copy (Wine's sysparams tests) */
struct spi_plain { UINT get, set; UINT *v; bool is_bool; const char16_t *key, *name, *key2; };
static const spi_plain spi_plains[] = {
    { 0x0E, 0x0F, &spi_ss_timeout, false, u"Control Panel\\Desktop", u"ScreenSaveTimeOut", nullptr },
    { 0x10, 0x11, &spi_ss_active, true, u"Control Panel\\Desktop", u"ScreenSaveActive", nullptr },
    { 0x19, 0x1A, &spi_title_wrap, true, u"Control Panel\\Desktop", u"IconTitleWrap", u"Control Panel\\Desktop\\WindowMetrics" },
    { 0, 0x1D, &spi_dblclk_w, false, u"Control Panel\\Mouse", u"DoubleClickWidth", u"Control Panel\\Desktop" },
    { 0, 0x1E, &spi_dblclk_h, false, u"Control Panel\\Mouse", u"DoubleClickHeight", u"Control Panel\\Desktop" },
    { 0x38, 0x39, &spi_show_sounds, true, u"Control Panel\\Accessibility\\ShowSounds", u"On", nullptr },
    { 0x44, 0x45, &spi_kbd_pref, true, u"Control Panel\\Accessibility\\Keyboard Preference", u"On", nullptr },
    { 0x46, 0x47, &spi_screen_reader, true, u"Control Panel\\Accessibility\\Blind Access", u"On", nullptr },
    { 0x53, 0x55, &spi_low_power, true, u"Control Panel\\Desktop", u"LowPowerActive", nullptr },
    { 0x54, 0x56, &spi_power_off, true, u"Control Panel\\Desktop", u"PowerOffActive", nullptr },
    { 0x5F, 0x60, &spi_snap_def, true, u"Control Panel\\Mouse", u"SnapToDefaultButton", nullptr },
};

static void spi_reg_set_sz(const WCHAR *subkey, const WCHAR *valname, const char *val)
{
    DWORD saved_err = tt_get_last_error();
    typedef LONG (WINAPI *rck_t)(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *rsv_t)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *rckc_t)(HANDLE);
    auto rck = (rck_t)TT_BL_CACHED("advapi32", "RegCreateKeyExW");
    auto rsv = (rsv_t)TT_BL_CACHED("advapi32", "RegSetValueExW");
    auto rclose = (rckc_t)TT_BL_CACHED("advapi32", "RegCloseKey");
    if (rck && rsv && rclose) {
        HANDLE hk = nullptr;
        if (rck((HANDLE)(LONG_PTR)(LONG)0x80000001u /* HKEY_CURRENT_USER */, subkey, 0, nullptr, 0, 0x20006u /* KEY_WRITE */, nullptr, &hk, nullptr) == 0 && hk) {
            WCHAR wval[64];
            size_t i = 0;
            for (; val[i] && i < 63; i++) wval[i] = (WCHAR)(unsigned char)val[i];
            wval[i] = 0;
            rsv(hk, valname, 0, 1 /* REG_SZ */, (const BYTE *)wval, (DWORD)((i + 1) * sizeof(WCHAR)));
            rclose(hk);
        }
    }
    tt_set_last_error(saved_err);
}

static void spi_reg_set_dword(const WCHAR *subkey, const WCHAR *valname, DWORD val)
{
    DWORD saved_err = tt_get_last_error();
    typedef LONG (WINAPI *rck_t)(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *rsv_t)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *rckc_t)(HANDLE);
    auto rck = (rck_t)TT_BL_CACHED("advapi32", "RegCreateKeyExW");
    auto rsv = (rsv_t)TT_BL_CACHED("advapi32", "RegSetValueExW");
    auto rclose = (rckc_t)TT_BL_CACHED("advapi32", "RegCloseKey");
    if (rck && rsv && rclose) {
        HANDLE hk = nullptr;
        if (rck((HANDLE)(LONG_PTR)(LONG)0x80000001u /* HKEY_CURRENT_USER */, subkey, 0, nullptr, 0, 0x20006u /* KEY_WRITE */, nullptr, &hk, nullptr) == 0 && hk) {
            rsv(hk, valname, 0, 4 /* REG_DWORD */, (const BYTE *)&val, sizeof(val));
            rclose(hk);
        }
    }
    tt_set_last_error(saved_err);
}

static bool spi_has_screensaver(void)
{
    DWORD saved_err = tt_get_last_error();
    bool has = false;
    typedef LONG (WINAPI *rok_t)(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rqv_t)(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rckc_t)(HANDLE);
    auto rok = (rok_t)TT_BL_CACHED("advapi32", "RegOpenKeyExW");
    auto rqv = (rqv_t)TT_BL_CACHED("advapi32", "RegQueryValueExW");
    auto rclose = (rckc_t)TT_BL_CACHED("advapi32", "RegCloseKey");
    if (rok && rqv && rclose) {
        HANDLE hk = nullptr;
        if (rok((HANDLE)(LONG_PTR)(LONG)0x80000001u /* HKEY_CURRENT_USER */, (const WCHAR *)u"Control Panel\\Desktop", 0, 0x20019u /* KEY_READ */, &hk) == 0 && hk) {
            WCHAR val[8] = {};
            DWORD type = 0, cb = sizeof val;
            LONG r = rqv(hk, (const WCHAR *)u"SCRNSAVE.EXE", nullptr, &type, (BYTE *)val, &cb);
            if ((r == 0 || r == 234 /* ERROR_MORE_DATA */) && (type == 1 /* REG_SZ */ || type == 2 /* REG_EXPAND_SZ */) &&
                (r == 234 || (cb >= sizeof(WCHAR) && val[0] != 0)))
                has = true;
            rclose(hk);
        }
    }
    tt_set_last_error(saved_err);
    return has;
}

static void spi_broadcast_change(UINT action)
{
    DWORD saved_err = tt_get_last_error();
    typedef BOOL (WINAPI *snm_t)(HWND, UINT, WPARAM, LPARAM);
    auto snm = (snm_t)TT_BL_CACHED("user32", "SendNotifyMessageW");
    if (snm) snm((HWND)(ULONG_PTR)0xFFFF /* HWND_BROADCAST */, 0x001A /* WM_SETTINGCHANGE */, action, 0);
    tt_set_last_error(saved_err);
}
BOOL tt_user_get_beep(void)
{
    return __atomic_load_n(&access_beep, __ATOMIC_RELAXED);
}
static BOOL access_struct(UINT a, void *p)
{
    struct slot { UINT get, set; DWORD *v; size_t n; };
    static const slot slots[] = { { 0x32, 0x33, access_filterkeys, 5 }, { 0x34, 0x35, &access_togglekeys, 1 }, { 0x3A, 0x3B, &access_stickykeys, 1 },
                                  { 0x36, 0x37, access_mousekeys, 6 }, { 0x3C, 0x3D, access_timeout, 2 } };
    DWORD *f = (DWORD *)p + 1;   /* the DWORDs after cbSize */
    for (const slot &s : slots) {
        if (a != s.get && a != s.set) continue;
        DWORD tmp[6];
        if (a == s.get) {
            pthread_mutex_lock(&access_lock); memcpy(tmp, s.v, s.n * 4); pthread_mutex_unlock(&access_lock);
            if (!tt_poke_copy(f, tmp, s.n * 4)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        } else {
            if (!tt_peek_copy(tmp, f, s.n * 4)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
            pthread_mutex_lock(&access_lock); memcpy(s.v, tmp, s.n * 4); pthread_mutex_unlock(&access_lock);
        }
        return TRUE;
    }
    return FALSE;
}
static void spi_reg_set_bin(const WCHAR *subkey, const WCHAR *valname, const void *data, DWORD cb)
{
    DWORD saved_err = tt_get_last_error();
    typedef LONG (WINAPI *rck_t)(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *rsv_t)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *rckc_t)(HANDLE);
    auto rck = (rck_t)TT_BL_CACHED("advapi32", "RegCreateKeyExW");
    auto rsv = (rsv_t)TT_BL_CACHED("advapi32", "RegSetValueExW");
    auto rclose = (rckc_t)TT_BL_CACHED("advapi32", "RegCloseKey");
    if (rck && rsv && rclose) {
        HANDLE hk = nullptr;
        if (rck((HANDLE)(LONG_PTR)(LONG)0x80000001u /* HKEY_CURRENT_USER */, subkey, 0, nullptr, 0, 0x20006u /* KEY_WRITE */, nullptr, &hk, nullptr) == 0 && hk) {
            rsv(hk, valname, 0, 3 /* REG_BINARY */, (const BYTE *)data, cb);
            rclose(hk);
        }
    }
    tt_set_last_error(saved_err);
}
static void spi_reg_set_twips(const WCHAR *valname, int px)
{
    char buf[24];
    snprintf(buf, sizeof buf, "%lld", -15LL * px);
    spi_reg_set_sz((const WCHAR *)u"Control Panel\\Desktop\\WindowMetrics", valname, buf);
}
static int wm_reg_seeded = 0;
static pthread_mutex_t wm_reg_seed_lock = PTHREAD_MUTEX_INITIALIZER;
static void ncm_seed_reg_once(const ncm_state &s)
{
    if (__atomic_load_n(&wm_reg_seeded, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&wm_reg_seed_lock);
    if (!__atomic_load_n(&wm_reg_seeded, __ATOMIC_RELAXED)) {
        DWORD saved_err = tt_get_last_error();
        typedef LONG (WINAPI *rck_t)(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HANDLE *, DWORD *);
        typedef LONG (WINAPI *rqv_t)(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
        typedef LONG (WINAPI *rsv_t)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
        typedef LONG (WINAPI *rclose_t)(HANDLE);
        auto rck = (rck_t)TT_BL_CACHED("advapi32", "RegCreateKeyExW");
        auto rqv = (rqv_t)TT_BL_CACHED("advapi32", "RegQueryValueExW");
        auto rsv = (rsv_t)TT_BL_CACHED("advapi32", "RegSetValueExW");
        auto rclose = (rclose_t)TT_BL_CACHED("advapi32", "RegCloseKey");
        if (rck && rqv && rsv && rclose) {
            HANDLE hk = nullptr;
            const WCHAR *wm = (const WCHAR *)u"Control Panel\\Desktop\\WindowMetrics";
            if (rck((HANDLE)(LONG_PTR)(LONG)0x80000001u, wm, 0, nullptr, 0, 0x2001Fu /* KEY_READ|KEY_WRITE */, nullptr, &hk, nullptr) == 0 && hk) {
                auto seed_twips = [&](const WCHAR *name, int px) {
                    DWORD cb = 0;
                    if (rqv(hk, name, nullptr, nullptr, nullptr, &cb) == 0) return;
                    char buf[24];
                    int n = snprintf(buf, sizeof buf, "%lld", -15LL * px);
                    WCHAR wbuf[24];
                    for (int i = 0; i <= n && i < 23; i++) wbuf[i] = (WCHAR)(unsigned char)buf[i];
                    wbuf[23] = 0;
                    rsv(hk, name, 0, 1 /* REG_SZ */, (const BYTE *)wbuf, (DWORD)((n + 1) * sizeof(WCHAR)));
                };
                seed_twips((const WCHAR *)u"BorderWidth", 1);   /* the user's, whatever this program is marked for */
                seed_twips((const WCHAR *)u"ScrollWidth", s.iScrollWidth);
                seed_twips((const WCHAR *)u"ScrollHeight", s.iScrollHeight);
                seed_twips((const WCHAR *)u"CaptionWidth", 22);
                seed_twips((const WCHAR *)u"CaptionHeight", s.iCaptionHeight);
                seed_twips((const WCHAR *)u"SmCaptionWidth", s.iSmCaptionWidth);
                seed_twips((const WCHAR *)u"SmCaptionHeight", s.iSmCaptionHeight);
                seed_twips((const WCHAR *)u"MenuWidth", s.iMenuWidth);
                seed_twips((const WCHAR *)u"MenuHeight", s.iMenuHeight);
                seed_twips((const WCHAR *)u"PaddedBorderWidth", 4);
                rclose(hk);
            }
        }
        tt_set_last_error(saved_err);
        __atomic_store_n(&wm_reg_seeded, 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&wm_reg_seed_lock);
}
/* NONCLIENTMETRICSW live state at 96 DPI, all 504 bytes (cbSize excluded) */
static void fill_ncm_w(BYTE *o)
{
    ncm_state s = ncm_snapshot();
    ncm_seed_reg_once(s);
    memset(o, 0, 504);
    int *iv = (int *)(o + 4);
    iv[0] = s.iBorderWidth; iv[1] = s.iScrollWidth; iv[2] = s.iScrollHeight; iv[3] = s.iCaptionWidth; iv[4] = s.iCaptionHeight;
    memcpy(o + 24, &s.lfCaptionFont, sizeof(LOGFONTW));
    int *sm = (int *)(o + 24 + 92); sm[0] = s.iSmCaptionWidth; sm[1] = s.iSmCaptionHeight;
    memcpy(o + 124, &s.lfSmCaptionFont, sizeof(LOGFONTW));
    int *mn = (int *)(o + 216); mn[0] = s.iMenuWidth; mn[1] = s.iMenuHeight;
    memcpy(o + 224, &s.lfMenuFont, sizeof(LOGFONTW));
    memcpy(o + 316, &s.lfStatusFont, sizeof(LOGFONTW));
    memcpy(o + 408, &s.lfMessageFont, sizeof(LOGFONTW));
    *(int *)(o + 500) = s.iPaddedBorderWidth;
}
static void icon_font(LOGFONTW *lf)   /* SPI_GETICONTITLELOGFONT and ICONMETRICS' font */
{
    pthread_mutex_lock(&access_lock);
    bool set = spi_icon_font_set; LOGFONTW f = spi_icon_font;
    pthread_mutex_unlock(&access_lock);
    if (set) *lf = f; else default_logfont(lf, false);
}
static void fill_iconmetrics_w(BYTE *o)   /* { cbSize, iHorzSpacing, iVertSpacing, iTitleWrap, LOGFONTW }: 108 bytes */
{
    int v[3] = { spi_load(spi_icon_hspacing), spi_load(spi_icon_vspacing), spi_load(spi_title_wrap) };
    LOGFONTW lf; icon_font(&lf);
    memcpy(o + 4, v, sizeof v); memcpy(o + 16, &lf, sizeof lf);
}
/* icon spacing: at least 32; the registry has it in twips (negative), as Windows */
static void set_icon_spacing(UINT a, int v, UINT f)
{
    v = std::max(v, 32);
    __atomic_store_n(a == 0x0D ? &spi_icon_hspacing : &spi_icon_vspacing, (UINT)v, __ATOMIC_RELAXED);
    if (f & 1) {
        char buf[24]; snprintf(buf, sizeof buf, "%lld", -15LL * v);
        spi_reg_set_sz((const WCHAR *)u"Control Panel\\Desktop\\WindowMetrics", (const WCHAR *)(a == 0x0D ? u"IconSpacing" : u"IconVerticalSpacing"), buf);
    }
}
static WINAPI BOOL spi_common(UINT a, UINT b, void *p, UINT f, bool ansi)
{
    if (a == 0) {
        tt_set_last_error(sizeof(void *) == 4 ? 120 /* ERROR_CALL_NOT_IMPLEMENTED */ : 1439 /* ERROR_INVALID_SPI_VALUE */);
        return FALSE;
    }
    UINT sz;
    if (!spi_check_size(a, b, p, ansi, &sz)) return FALSE;
    auto maybe_broadcast = [&]() {
        if (f & 2 /* SPIF_SENDCHANGE */) spi_broadcast_change(a);
    };
    auto spi_get_u32 = [&](auto &slot) -> BOOL {
        using T = std::remove_reference_t<decltype(slot)>;
        T v = __atomic_load_n(&slot, __ATOMIC_RELAXED);   /* the scalars are stored atomically, without access_lock */
        if (!p || !tt_poke_copy(p, &v, sizeof v)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    };
    auto spi_get_const = [&](DWORD v) -> BOOL {
        if (!p || !tt_poke_copy(p, &v, sizeof v)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    };
    switch (a) {
    case 0x01: /* SPI_GETBEEP */ return spi_get_u32(access_beep);
    case 0x02: /* SPI_SETBEEP */
        __atomic_store_n(&access_beep, b ? TRUE : FALSE, __ATOMIC_RELAXED);
        if (f & 1 /* SPIF_UPDATEINIFILE */)
            spi_reg_set_sz((const WCHAR *)u"Control Panel\\Sound", (const WCHAR *)u"Beep", b ? "Yes" : "No");
        maybe_broadcast();
        return TRUE;
    case 0x03: /* SPI_GETMOUSE */
        if (!p) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        {
            int mv[3];
            pthread_mutex_lock(&access_lock); memcpy(mv, spi_mouse, sizeof mv); pthread_mutex_unlock(&access_lock);
            if (!tt_poke_copy(p, mv, sizeof mv)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        }
        return TRUE;
    case 0x04: /* SPI_SETMOUSE */
        {
            int mv[3];
            if (!p || !tt_peek_copy(mv, p, sizeof mv)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            /* Win10 1709+ / Win11 26100: SPI_GETMOUSE clamps non-zero acceleration to 1 while registry keeps raw value */
            int store[3] = { mv[0], mv[1], mv[2] ? 1 : 0 };
            pthread_mutex_lock(&access_lock); memcpy(spi_mouse, store, sizeof store); pthread_mutex_unlock(&access_lock);
            if (f & 1) {
                char buf[32];
                snprintf(buf, sizeof buf, "%d", mv[0]); spi_reg_set_sz((const WCHAR *)u"Control Panel\\Mouse", (const WCHAR *)u"MouseThreshold1", buf);
                snprintf(buf, sizeof buf, "%d", mv[1]); spi_reg_set_sz((const WCHAR *)u"Control Panel\\Mouse", (const WCHAR *)u"MouseThreshold2", buf);
                snprintf(buf, sizeof buf, "%d", mv[2]); spi_reg_set_sz((const WCHAR *)u"Control Panel\\Mouse", (const WCHAR *)u"MouseSpeed", buf);
            }
        }
        maybe_broadcast();
        return TRUE;
    case 0x05: /* SPI_GETBORDER */ return spi_get_const((DWORD)ncm_scalars_read().iBorderWidth);
    case 0x06: { /* SPI_SETBORDER */
        int raw = (int)b, eff = raw < 1 ? 1 : raw;
        pthread_mutex_lock(&access_lock);
        ncm_ensure_init_locked();
        spi_ncm.iBorderWidth = eff;
        ncm_publish_locked();
        pthread_mutex_unlock(&access_lock);
        if (f & 1) spi_reg_set_twips((const WCHAR *)u"BorderWidth", raw);
        maybe_broadcast();
        return TRUE;
    }
    case 0x10: /* SPI_GETSCREENSAVEACTIVE: Win7..Win11 26100 returns FALSE unless SCRNSAVE.EXE is configured (sysparams.c:1019) */
        {
            DWORD v = (__atomic_load_n(&spi_ss_active, __ATOMIC_RELAXED) && spi_has_screensaver()) ? TRUE : FALSE;
            if (!p || !tt_poke_copy(p, &v, sizeof v)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        }
        return TRUE;
    case 0x12: /* SPI_GETGRIDGRANULARITY: writes 0 and fails with ERROR_INVALID_SPI_VALUE on Win11 */
        {
            DWORD z = 0;
            if (!p || !tt_poke_copy(p, &z, sizeof z)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        }
        tt_set_last_error(1439 /* ERROR_INVALID_SPI_VALUE */);
        return FALSE;
    case 0x23: /* SPI_GETFASTTASKSWITCH */ return spi_get_const(TRUE);
    case 0x59: /* SPI_GETDEFAULTINPUTLANG */
        {
            uintptr_t lang = 0x04090409u;
            if (!p || !tt_poke_copy(p, &lang, sizeof lang)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        }
        return TRUE;
    case 0x5E: /* SPI_GETMOUSETRAILS */ return spi_get_const(0);
    case 0x70: /* SPI_GETMOUSESPEED */ return spi_get_const(10);
    case 0x72: /* SPI_GETSCREENSAVERRUNNING */ return spi_get_const(FALSE);
    case 0x78: /* SPI_GETHUNGAPPTIMEOUT (not thunked in WoW64 on Win11) */
        if (sizeof(void *) == 4) { tt_set_last_error(120 /* ERROR_CALL_NOT_IMPLEMENTED */); return FALSE; }
        return spi_get_const(5000);
    case 0x30: /* SPI_GETWORKAREA */
        {
            RECT rc = is_interactive_winsta() ? monitor_rect(0) : RECT{ 0, 0, 1024, 768 };
            if (!p || !tt_poke_copy(p, &rc, sizeof rc)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        }
        return TRUE;
    case 0x0A: /* SPI_GETKEYBOARDSPEED */ return spi_get_u32(spi_kbd_speed);
    case 0x0B: /* SPI_SETKEYBOARDSPEED */
        __atomic_store_n(&spi_kbd_speed, b > 31 ? 31 : b, __ATOMIC_RELAXED);
        if (f & 1) { char buf[32]; snprintf(buf, sizeof buf, "%u", b > 31 ? 31u : b); spi_reg_set_sz((const WCHAR *)u"Control Panel\\Keyboard", (const WCHAR *)u"KeyboardSpeed", buf); }
        maybe_broadcast();
        return TRUE;
    case 0x16: /* SPI_GETKEYBOARDDELAY */ return spi_get_u32(spi_kbd_delay);
    case 0x17: /* SPI_SETKEYBOARDDELAY */
        __atomic_store_n(&spi_kbd_delay, b > 3 ? 3 : b, __ATOMIC_RELAXED);
        if (f & 1) { char buf[32]; snprintf(buf, sizeof buf, "%u", b > 3 ? 3u : b); spi_reg_set_sz((const WCHAR *)u"Control Panel\\Keyboard", (const WCHAR *)u"KeyboardDelay", buf); }
        maybe_broadcast();
        return TRUE;
    case 0x68: /* SPI_GETWHEELSCROLLLINES */ return spi_get_u32(spi_wheel_lines);
    case 0x69: /* SPI_SETWHEELSCROLLLINES */
        __atomic_store_n(&spi_wheel_lines, b, __ATOMIC_RELAXED);
        if (f & 1) { char buf[32]; snprintf(buf, sizeof buf, "%u", b); spi_reg_set_sz((const WCHAR *)u"Control Panel\\Desktop", (const WCHAR *)u"WheelScrollLines", buf); }
        maybe_broadcast();
        return TRUE;
    case 0x6C: /* SPI_GETWHEELSCROLLCHARS */ return spi_get_u32(spi_wheel_chars);
    case 0x6D: /* SPI_SETWHEELSCROLLCHARS */
        __atomic_store_n(&spi_wheel_chars, b, __ATOMIC_RELAXED);
        if (f & 1) { char buf[32]; snprintf(buf, sizeof buf, "%u", b); spi_reg_set_sz((const WCHAR *)u"Control Panel\\Desktop", (const WCHAR *)u"WheelScrollChars", buf); }
        maybe_broadcast();
        return TRUE;
    case 0x32: case 0x34: case 0x36: case 0x3A: case 0x3C:
        return access_struct(a, p);
    case 0x33: case 0x35: case 0x37: case 0x3B: case 0x3D: {
        BOOL ok = access_struct(a, p);
        if (ok) maybe_broadcast();
        return ok;
    }
    case 0x29: { /* SPI_GETNONCLIENTMETRICS (W; the A form converts in SystemParametersInfoA) */
        BYTE w[504]; fill_ncm_w(w);
        if (!tt_poke_copy((BYTE *)p + 4, w + 4, sz - 4)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    case 0x2A: { /* SPI_SETNONCLIENTMETRICS (W; the A form converts in SystemParametersInfoA) */
        BYTE in[504] = {};
        if (!tt_peek_copy(in, p, sz)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        int iv[5], sm[2], mn[2], pad = 0;
        LOGFONTW lfCap{}, lfSm{}, lfMn{}, lfSt{}, lfMsg{};
        memcpy(iv, in + 4, sizeof iv);
        memcpy(&lfCap, in + 24, sizeof lfCap); lfCap.lfFaceName[31] = 0;
        memcpy(sm, in + 116, sizeof sm);
        memcpy(&lfSm, in + 124, sizeof lfSm); lfSm.lfFaceName[31] = 0;
        memcpy(mn, in + 216, sizeof mn);
        memcpy(&lfMn, in + 224, sizeof lfMn); lfMn.lfFaceName[31] = 0;
        memcpy(&lfSt, in + 316, sizeof lfSt); lfSt.lfFaceName[31] = 0;
        memcpy(&lfMsg, in + 408, sizeof lfMsg); lfMsg.lfFaceName[31] = 0;
        if (sz >= 504) memcpy(&pad, in + 500, sizeof pad);
        if (f & 1) {
            const WCHAR *wm = (const WCHAR *)u"Control Panel\\Desktop\\WindowMetrics";
            spi_reg_set_twips((const WCHAR *)u"BorderWidth", iv[0]);
            spi_reg_set_twips((const WCHAR *)u"ScrollWidth", iv[1]);
            spi_reg_set_twips((const WCHAR *)u"ScrollHeight", iv[2]);
            spi_reg_set_twips((const WCHAR *)u"CaptionWidth", iv[3]);
            spi_reg_set_twips((const WCHAR *)u"CaptionHeight", iv[4]);
            spi_reg_set_twips((const WCHAR *)u"SmCaptionWidth", sm[0]);
            spi_reg_set_twips((const WCHAR *)u"SmCaptionHeight", sm[1]);
            spi_reg_set_twips((const WCHAR *)u"MenuWidth", mn[0]);
            spi_reg_set_twips((const WCHAR *)u"MenuHeight", mn[1]);
            if (sz >= 504) spi_reg_set_twips((const WCHAR *)u"PaddedBorderWidth", pad);
            spi_reg_set_bin(wm, (const WCHAR *)u"CaptionFont", &lfCap, sizeof lfCap);
            spi_reg_set_bin(wm, (const WCHAR *)u"SmCaptionFont", &lfSm, sizeof lfSm);
            spi_reg_set_bin(wm, (const WCHAR *)u"MenuFont", &lfMn, sizeof lfMn);
            spi_reg_set_bin(wm, (const WCHAR *)u"StatusFont", &lfSt, sizeof lfSt);
            spi_reg_set_bin(wm, (const WCHAR *)u"MessageFont", &lfMsg, sizeof lfMsg);
        }
        int cap_h = 0, cap_ave = 0, sm_h = 0, mn_h = 0, mn_ext = 0;
        ncm_font_metrics(&lfCap, &cap_h, nullptr, &cap_ave);
        ncm_font_metrics(&lfSm, &sm_h, nullptr, nullptr);
        ncm_font_metrics(&lfMn, &mn_h, &mn_ext, nullptr);
        pthread_mutex_lock(&access_lock);
        ncm_ensure_init_locked();
        spi_ncm.iBorderWidth = std::max(1, iv[0]);
        spi_ncm.iScrollWidth = std::max(8, iv[1]);
        spi_ncm.iScrollHeight = std::max(8, iv[2]);
        spi_ncm.iCaptionWidth = spi_ncm.caption_reg_w = std::max(8, iv[3]);
        spi_ncm.iCaptionHeight = std::max(iv[4], 2 + cap_h);
        spi_ncm.lfCaptionFont = lfCap;
        spi_ncm.iSmCaptionWidth = std::max(8, sm[0]);
        spi_ncm.iSmCaptionHeight = std::max(sm[1], 2 + sm_h);
        spi_ncm.lfSmCaptionFont = lfSm;
        spi_ncm.iMenuWidth = std::max(8, mn[0]);
        spi_ncm.iMenuHeight = std::max(mn[1], 2 + mn_h + mn_ext);
        spi_ncm.lfMenuFont = lfMn;
        spi_ncm.lfStatusFont = lfSt;
        spi_ncm.lfMessageFont = lfMsg;
        if (sz >= 504) spi_ncm.iPaddedBorderWidth = std::max(0, pad);
        spi_ncm.caption_ave_w = cap_ave;
        spi_ncm.menu_check_sz = ((mn_h + mn_ext - 1) | 1);
        ncm_publish_locked();
        pthread_mutex_unlock(&access_lock);
        maybe_broadcast();
        return TRUE;
    }
    case 0x1F: { /* SPI_GETICONTITLELOGFONT */
        LOGFONTW lf; icon_font(&lf);
        if (!p || !tt_poke_copy(p, &lf, sizeof lf)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    case 0x2D: { /* SPI_GETICONMETRICS (W) */
        BYTE im[108]; fill_iconmetrics_w(im);
        if (!tt_poke_copy((BYTE *)p + 4, im + 4, 104)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    case 0x2E: { /* SPI_SETICONMETRICS (W; the A form converts in SystemParametersInfoA) */
        BYTE im[108];
        if (!tt_peek_copy(im, p, sizeof im)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        int v[3]; memcpy(v, im + 4, sizeof v);
        set_icon_spacing(0x0D, v[0], f); set_icon_spacing(0x18, v[1], f);
        __atomic_store_n(&spi_title_wrap, v[2] ? 1u : 0u, __ATOMIC_RELAXED);
        if (f & 1) for (const char16_t *k : { u"Control Panel\\Desktop", u"Control Panel\\Desktop\\WindowMetrics" })
            spi_reg_set_sz((const WCHAR *)k, (const WCHAR *)u"IconTitleWrap", v[2] ? "1" : "0");
        pthread_mutex_lock(&access_lock); memcpy(&spi_icon_font, im + 16, sizeof spi_icon_font); spi_icon_font.lfFaceName[31] = 0; spi_icon_font_set = true; pthread_mutex_unlock(&access_lock);
        maybe_broadcast();
        return TRUE;
    }
    case 0x0D: case 0x18: /* SPI_ICONHORIZONTALSPACING / SPI_ICONVERTICALSPACING: pvParam gets it, else uiParam sets it */
        if (p) return spi_get_u32(a == 0x0D ? spi_icon_hspacing : spi_icon_vspacing);
        set_icon_spacing(a, (int)b, f);
        maybe_broadcast();
        return TRUE;
    case 0x20: { /* SPI_SETDOUBLECLICKTIME: 0 is 500 ms, as SetDoubleClickTime; the registry keeps what was passed */
        extern UINT tt_double_click_time;
        __atomic_store_n(&tt_double_click_time, !b ? 500u : std::min(b, 5000u), __ATOMIC_RELAXED);
        if (f & 1) { char buf[16]; snprintf(buf, sizeof buf, "%u", b); spi_reg_set_sz((const WCHAR *)u"Control Panel\\Mouse", (const WCHAR *)u"DoubleClickSpeed", buf); }
        maybe_broadcast();
        return TRUE;
    }
    case 0x21: /* SPI_SETMOUSEBUTTONSWAP: SwapMouseButton's state */
        __atomic_store_n(&::tt_mouse_buttons_swapped, b ? 1 : 0, __ATOMIC_RELAXED);
        if (f & 1) spi_reg_set_sz((const WCHAR *)u"Control Panel\\Mouse", (const WCHAR *)u"SwapMouseButtons", b ? "1" : "0");
        maybe_broadcast();
        return TRUE;
    case 0x2B: { /* SPI_GETMINIMIZEDMETRICS { cbSize, iWidth, iHorzGap, iVertGap, iArrange } */
        int mv[4]; mm_snapshot(mv);
        if (!tt_poke_copy((int *)p + 1, mv, sizeof mv)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    case 0x2C: { /* SPI_SETMINIMIZEDMETRICS */
        int in[4];
        if (!tt_peek_copy(in, (const int *)p + 1, sizeof in)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        int mv[4] = { std::max(0, in[0]), std::max(0, in[1]), std::max(0, in[2]), in[3] & 0xf };
        pthread_mutex_lock(&access_lock);
        ncm_ensure_init_locked();
        memcpy(spi_mm, mv, sizeof mv);
        ncm_publish_locked();
        pthread_mutex_unlock(&access_lock);
        if (f & 1) {
            spi_reg_set_twips((const WCHAR *)u"MinWidth", mv[0]);
            spi_reg_set_twips((const WCHAR *)u"MinHorzGap", mv[1]);
            spi_reg_set_twips((const WCHAR *)u"MinVertGap", mv[2]);
            char buf[24]; snprintf(buf, sizeof buf, "%d", mv[3]);
            spi_reg_set_sz((const WCHAR *)u"Control Panel\\Desktop\\WindowMetrics", (const WCHAR *)u"MinArrange", buf);
        }
        maybe_broadcast();
        return TRUE;
    }
    case 0x48: { /* SPI_GETANIMATION: no minimize/restore animation */
        int z = 0;
        if (!tt_poke_copy((int *)p + 1, &z, sizeof z)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    case 0x42: { /* SPI_GETHIGHCONTRAST: { cbSize, dwFlags, lpszDefaultScheme } */
        pthread_mutex_lock(&access_lock); DWORD hc = access_highcontrast; pthread_mutex_unlock(&access_lock);
        void *zptr = NULL;   /* bug: written at offset sizeof(void *), over dwFlags on i386 */
        if (!tt_poke_copy((DWORD *)p + 1, &hc, sizeof hc) || !tt_poke_copy((BYTE *)p + 8, &zptr, sizeof zptr)) {
            tt_set_last_error(ERROR_NOACCESS_);
            return FALSE;
        }
        return TRUE;
    }
    case 0x43: { /* SPI_SETHIGHCONTRAST */
        DWORD hc = 0;
        if (!tt_peek_copy(&hc, (const DWORD *)p + 1, sizeof hc)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        pthread_mutex_lock(&access_lock); access_highcontrast = hc; pthread_mutex_unlock(&access_lock);
        maybe_broadcast();
        return TRUE;
    }
    case 0x3E: { /* SPI_GETSERIALKEYS: not available */
        BYTE z[56] = {};
        if (!tt_poke_copy((BYTE *)p + 4, z, sz - 4)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    case 0x40: { /* SPI_GETSOUNDSENTRY: available, off */
        BYTE ss[56] = {};
        DWORD avail = 2 /* SSF_AVAILABLE */;
        memcpy(ss, &avail, sizeof avail);
        if (!tt_poke_copy((BYTE *)p + 4, ss, sz - 4)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    case 0x74: { /* SPI_GETAUDIODESCRIPTION { cbSize, Enabled, Locale } */
        DWORD ad[2] = { 0, 0 };
        if (!tt_poke_copy((DWORD *)p + 1, ad, sizeof ad)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    case 0x4A: /* SPI_GETFONTSMOOTHING */ return spi_get_u32(spi_font_smooth);
    case 0x4B: /* SPI_SETFONTSMOOTHING */
        __atomic_store_n(&spi_font_smooth, b ? TRUE : FALSE, __ATOMIC_RELAXED);
        if (f & 1) spi_reg_set_sz((const WCHAR *)u"Control Panel\\Desktop", (const WCHAR *)u"FontSmoothing", b ? "2" : "0");
        maybe_broadcast();
        return TRUE;
    case 0x2000: /* SPI_GETFOREGROUNDLOCKTIMEOUT */
        if (b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return spi_get_u32(spi_fg_lock_timeout);
    case 0x2001: { /* SPI_SETFOREGROUNDLOCKTIMEOUT */
        if (b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        UINT v = (UINT)(uintptr_t)p;
        __atomic_store_n(&spi_fg_lock_timeout, v, __ATOMIC_RELAXED);
        if (f & 1) spi_reg_set_dword((const WCHAR *)u"Control Panel\\Desktop", (const WCHAR *)u"ForegroundLockTimeout", v);
        maybe_broadcast();
        return TRUE;
    }
    case 0x200A: /* SPI_GETFONTSMOOTHINGTYPE */
        if (!p || !tt_mem_writable(p, sizeof(UINT))) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        if (!tt_poke((UINT *)p, spi_font_smooth_get(spi_font_smooth_type, spi_font_smooth_type_set, false))) {
            tt_set_last_error(ERROR_NOACCESS_);
            return FALSE;
        }
        return TRUE;
    case 0x200B: { /* SPI_SETFONTSMOOTHINGTYPE */
        UINT v = (UINT)(uintptr_t)p;
        spi_font_smooth_set(spi_font_smooth_type, spi_font_smooth_type_set, v);
        if (f & 1) spi_reg_set_dword((const WCHAR *)u"Control Panel\\Desktop", (const WCHAR *)u"FontSmoothingType", v);
        maybe_broadcast();
        return TRUE;
    }
    case 0x200C: /* SPI_GETFONTSMOOTHINGCONTRAST */ return spi_get_u32(spi_font_smooth_contrast);
    case 0x200D: { /* SPI_SETFONTSMOOTHINGCONTRAST */
        UINT v = (UINT)(uintptr_t)p;
        __atomic_store_n(&spi_font_smooth_contrast, v, __ATOMIC_RELAXED);
        if (f & 1) spi_reg_set_dword((const WCHAR *)u"Control Panel\\Desktop", (const WCHAR *)u"FontSmoothingGamma", v);
        maybe_broadcast();
        return TRUE;
    }
    case 0x200E: /* SPI_GETFOCUSBORDERWIDTH */
        if (b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return spi_get_u32(spi_focus_border_w);
    case 0x200F: /* SPI_SETFOCUSBORDERWIDTH */
        if (b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        __atomic_store_n(&spi_focus_border_w, (UINT)(uintptr_t)p, __ATOMIC_RELAXED);
        maybe_broadcast();
        return TRUE;
    case 0x2010: /* SPI_GETFOCUSBORDERHEIGHT */
        if (b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return spi_get_u32(spi_focus_border_h);
    case 0x2011: /* SPI_SETFOCUSBORDERHEIGHT */
        if (b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        __atomic_store_n(&spi_focus_border_h, (UINT)(uintptr_t)p, __ATOMIC_RELAXED);
        maybe_broadcast();
        return TRUE;
    case 0x2012: /* SPI_GETFONTSMOOTHINGORIENTATION */
        if (b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!p || !tt_mem_writable(p, sizeof(UINT))) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        if (!tt_poke((UINT *)p, spi_font_smooth_get(spi_font_smooth_orient, spi_font_smooth_orient_set, true))) {
            tt_set_last_error(ERROR_NOACCESS_);
            return FALSE;
        }
        return TRUE;
    case 0x2013: { /* SPI_SETFONTSMOOTHINGORIENTATION */
        UINT v = (UINT)(uintptr_t)p;
        spi_font_smooth_set(spi_font_smooth_orient, spi_font_smooth_orient_set, v);
        if (f & 1) spi_reg_set_dword((const WCHAR *)u"Control Panel\\Desktop", (const WCHAR *)u"FontSmoothingOrientation", v);
        maybe_broadcast();
        return TRUE;
    }
    case 0x66: /* SPI_GETMOUSEHOVERTIME */ return spi_get_u32(spi_hover_time);
    case 0x67: /* SPI_SETMOUSEHOVERTIME */
        __atomic_store_n(&spi_hover_time, b, __ATOMIC_RELAXED);
        if (f & 1) { char buf[32]; snprintf(buf, sizeof buf, "%u", b); spi_reg_set_sz((const WCHAR *)u"Control Panel\\Mouse", (const WCHAR *)u"MouseHoverTime", buf); }
        maybe_broadcast();
        return TRUE;
    case 0x6A: /* SPI_GETMENUSHOWDELAY */ return spi_get_u32(spi_menu_delay);
    case 0x6B: /* SPI_SETMENUSHOWDELAY */
        __atomic_store_n(&spi_menu_delay, b, __ATOMIC_RELAXED);
        if (f & 1) { char buf[32]; snprintf(buf, sizeof buf, "%u", b); spi_reg_set_sz((const WCHAR *)u"Control Panel\\Desktop", (const WCHAR *)u"MenuShowDelay", buf); }
        maybe_broadcast();
        return TRUE;
    case 0x62: /* SPI_GETMOUSEHOVERWIDTH */ return spi_get_u32(spi_hover_w);
    case 0x63: /* SPI_SETMOUSEHOVERWIDTH */
        __atomic_store_n(&spi_hover_w, b, __ATOMIC_RELAXED);
        if (f & 1) { char buf[32]; snprintf(buf, sizeof buf, "%u", b); spi_reg_set_sz((const WCHAR *)u"Control Panel\\Mouse", (const WCHAR *)u"MouseHoverWidth", buf); }
        maybe_broadcast();
        return TRUE;
    case 0x64: /* SPI_GETMOUSEHOVERHEIGHT */ return spi_get_u32(spi_hover_h);
    case 0x65: /* SPI_SETMOUSEHOVERHEIGHT */
        __atomic_store_n(&spi_hover_h, b, __ATOMIC_RELAXED);
        if (f & 1) { char buf[32]; snprintf(buf, sizeof buf, "%u", b); spi_reg_set_sz((const WCHAR *)u"Control Panel\\Mouse", (const WCHAR *)u"MouseHoverHeight", buf); }
        maybe_broadcast();
        return TRUE;
    case 0x25: /* SPI_SETDRAGFULLWINDOWS */
        __atomic_store_n(&spi_drag_full, b ? TRUE : FALSE, __ATOMIC_RELAXED);
        if (f & 1) spi_reg_set_sz((const WCHAR *)u"Control Panel\\Desktop", (const WCHAR *)u"DragFullWindows", b ? "1" : "0");
        maybe_broadcast();
        return TRUE;
    case 0x26: /* SPI_GETDRAGFULLWINDOWS */ return spi_get_u32(spi_drag_full);
    case 0x1B: /* SPI_GETMENUDROPALIGNMENT */ return spi_get_u32(spi_menu_drop);
    case 0x1C: /* SPI_SETMENUDROPALIGNMENT */
        __atomic_store_n(&spi_menu_drop, b ? TRUE : FALSE, __ATOMIC_RELAXED);
        if (f & 1) spi_reg_set_sz((const WCHAR *)u"Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows", (const WCHAR *)u"MenuDropAlignment", b ? "1" : "0");
        maybe_broadcast();
        return TRUE;
    case 0x100A: /* SPI_GETKEYBOARDCUES */ return spi_get_u32(spi_kbd_cues);
    case 0x100B: /* SPI_SETKEYBOARDCUES */
        __atomic_store_n(&spi_kbd_cues, p ? TRUE : FALSE, __ATOMIC_RELAXED);
        maybe_broadcast();
        return TRUE;
    case 0x1042: /* SPI_GETCLIENTAREAANIMATION */ return spi_get_u32(spi_client_anim);
    case 0x1043: /* SPI_SETCLIENTAREAANIMATION */
        __atomic_store_n(&spi_client_anim, p ? TRUE : FALSE, __ATOMIC_RELAXED);
        maybe_broadcast();
        return TRUE;
    case 0x14: { /* SPI_SETDESKWALLPAPER */
        std::string wp;
        if (p && p != (void *)(intptr_t)-1) {
            bool oom = false;
            if (ansi) {
                std::string raw;
                if (!tt_peek_guest_astr((const char *)p, raw, false, &oom)) {
                    tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS_);
                    return FALSE;
                }
                if (raw.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                WCHAR *wbuf = tt_acp2w(raw.data(), (int)raw.size());
                if (!wbuf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                char *u = tt_w2u(wbuf, -1);
                free(wbuf);
                if (!u) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                size_t ulen = strlen(u);
                if (!tt::try_str_reserve(wp, ulen)) { free(u); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                wp.assign(u, ulen);
                free(u);
            } else {
                std::u16string ws;
                if (!tt_peek_guest_wstr((const WCHAR *)p, ws, false, &oom)) {
                    tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS_);
                    return FALSE;
                }
                if (ws.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                char *u = tt_w2u((const WCHAR *)ws.data(), (int)ws.size());
                if (!u) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                size_t ulen = strlen(u);
                if (!tt::try_str_reserve(wp, ulen)) { free(u); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                wp.assign(u, ulen);
                free(u);
            }
        }
        std::string wp_reg;
        if (f & 1) {
            if (!tt::try_str_reserve(wp_reg, wp.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            wp_reg = wp;
        }
        pthread_mutex_lock(&access_lock);
        spi_wallpaper = std::move(wp);
        pthread_mutex_unlock(&access_lock);
        if (f & 1) spi_reg_set_sz((const WCHAR *)u"Control Panel\\Desktop", (const WCHAR *)u"Wallpaper", wp_reg.c_str());
        maybe_broadcast();
        return TRUE;
    }
    case 0x73: { /* SPI_GETDESKWALLPAPER */
        if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        std::string wp;
        bool oom = false;
        pthread_mutex_lock(&access_lock);
        if (tt::try_str_reserve(wp, spi_wallpaper.size())) wp = spi_wallpaper;
        else oom = true;
        pthread_mutex_unlock(&access_lock);
        if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (b > 0) {
            WCHAR *wbuf = tt_u2w(wp.c_str(), -1);
            if (ansi) {
                char *abuf = wbuf ? tt_w2acp(wbuf, -1) : nullptr;
                free(wbuf);
                const char *src = abuf ? abuf : "";
                size_t len = strlen(src);
                size_t copy_len = std::min<size_t>((size_t)b - 1, len);
                const char nul = '\0';
                if ((copy_len && !tt_poke_copy(p, src, copy_len)) || !tt_poke_copy((char *)p + copy_len, &nul, 1)) {
                    free(abuf);
                    tt_set_last_error(ERROR_NOACCESS_);
                    return FALSE;
                }
                free(abuf);
            } else {
                size_t len = 0;
                if (wbuf) while (wbuf[len]) len++;
                size_t copy_len = std::min<size_t>((size_t)b - 1, len);
                size_t bytes = 0;
                const WCHAR wnul = 0;
                if (!tt::checked_mul(copy_len + 1, sizeof(WCHAR), &bytes) ||
                    (copy_len && !tt_poke_copy(p, wbuf, copy_len * sizeof(WCHAR))) ||
                    !tt_poke_copy((WCHAR *)p + copy_len, &wnul, sizeof wnul)) {
                    free(wbuf);
                    tt_set_last_error(ERROR_NOACCESS_);
                    return FALSE;
                }
                free(wbuf);
            }
        }
        return TRUE;
    }
    case 0x201C: /* SPI_GETMOUSEWHEELROUTING */
        if (b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return spi_get_const(2 /* MOUSEWHEEL_ROUTING_MOUSE_POS */);
    case 0x104E:
        {
            BOOL fval = FALSE;
            if (!p || !tt_poke_copy(p, &fval, sizeof fval)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        }
        return TRUE;
    default:
        for (const spi_plain &e : spi_plains) {
            if (a == e.get) return spi_get_u32(*e.v);
            if (a != e.set) continue;
            UINT v = e.is_bool ? b != 0 : b;
            __atomic_store_n(e.v, v, __ATOMIC_RELAXED);
            if (f & 1) {
                char buf[16]; snprintf(buf, sizeof buf, "%u", v);
                spi_reg_set_sz((const WCHAR *)e.key, (const WCHAR *)e.name, buf);
                if (e.key2) spi_reg_set_sz((const WCHAR *)e.key2, (const WCHAR *)e.name, buf);
            }
            maybe_broadcast();
            return TRUE;
        }
        if (!((a >= 0x0001u && a <= 0x00FFu) || (a >= 0x1000u && a <= 0x1055u) || (a >= 0x2000u && a <= 0x203Fu))) {
            tt_set_last_error(sizeof(void *) == 4 ? 120 /* ERROR_CALL_NOT_IMPLEMENTED */ : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        /* Other SPI_SET* actions still broadcast WM_SETTINGCHANGE when SPIF_SENDCHANGE is requested */
        if ((f & 2) && (a == 0x06 || a == 0x13 || a == 0x14 || a == 0x15 || a == 0x22 || a == 0x2A || a == 0x2C ||
                        a == 0x2F || a == 0x49 || a == 0x51 || a == 0x58 || a == 0x5A || a == 0x5B || a == 0x5D ||
                        a == 0x61 || a == 0x71 || (a >= 0x1001 && (a & 1))))
            maybe_broadcast();
        return TRUE;   /* the remaining SETs (NONCLIENTMETRICS, ICONMETRICS, ... after their size check) */
    }
}
static WINAPI TT_NOSP BOOL tt_SystemParametersInfoW(UINT a, UINT b, void *p, UINT f) { return spi_common(a, b, p, f, false); }
/* the ANSI form differs where LOGFONTs are embedded (LOGFONTA is 60 bytes) */
static void logfont_w2a(const BYTE *w, BYTE *a)
{
    memcpy(a, w, 28);
    WCHAR fw[32];
    memcpy(fw, w + 28, sizeof fw);
    int wn = 0;
    while (wn < 32 && fw[wn]) wn++;
    memset(a + 28, 0, 32);
    if (wn > 0) tt_utf16_to_acp(fw, wn, (char *)a + 28, 31);   /* LOGFONTA's face name: the ANSI code page */
}
static void logfont_a2w(const BYTE *a, BYTE *w)
{
    memcpy(w, a, 28);
    char face[33]; memcpy(face, a + 28, 32); face[32] = 0;
    WCHAR fw[32] = {}; tt_acp_to_utf16(face, -1, fw, 31);
    memcpy(w + 28, fw, sizeof fw);
}
static WINAPI __attribute__((noinline)) BOOL spi_ansi_logfont(UINT a, UINT b, void *p, UINT f)
{
    UINT sz;
    if (a == 0x29) {   /* NONCLIENTMETRICSA: 5 ints, LOGFONTA, 2 ints, LOGFONTA, 2 ints, 3 LOGFONTA, padded border */
        if (!spi_check_size(a, b, p, true, &sz)) return FALSE;
        BYTE w[504], o[344]; fill_ncm_w(w);
        memset(o, 0, sizeof o);
        memcpy(o + 4, w + 4, 20); logfont_w2a(w + 24, o + 24);
        memcpy(o + 84, w + 116, 8); logfont_w2a(w + 124, o + 92);
        memcpy(o + 152, w + 216, 8); logfont_w2a(w + 224, o + 160); logfont_w2a(w + 316, o + 220); logfont_w2a(w + 408, o + 280);
        memcpy(o + 340, w + 500, 4);
        if (!tt_poke_copy((BYTE *)p + 4, o + 4, sz - 4)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    if (a == 0x2A) {   /* SETNONCLIENTMETRICSA: convert to W */
        if (!spi_check_size(a, b, p, true, &sz)) return FALSE;
        BYTE in[344] = {}, w[504] = {};
        if (!tt_peek_copy(in, p, sz)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        *(UINT *)w = (sz >= 344) ? 504u : 500u;
        memcpy(w + 4, in + 4, 20); logfont_a2w(in + 24, w + 24);
        memcpy(w + 116, in + 84, 8); logfont_a2w(in + 92, w + 124);
        memcpy(w + 216, in + 152, 8); logfont_a2w(in + 160, w + 224); logfont_a2w(in + 220, w + 316); logfont_a2w(in + 280, w + 408);
        if (sz >= 344) memcpy(w + 500, in + 340, 4);
        return spi_common(a, b, w, f, false);
    }
    if (a == 0x1F) {
        if (!p || !tt_mem_writable(p, 60)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        BYTE w[92], o[60]; tt_SystemParametersInfoW(a, b, w, f); logfont_w2a(w, o);
        if (!tt_poke_copy(p, o, sizeof o)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    if (a == 0x2E) {   /* SETICONMETRICSA: to the W form (LOGFONTA's face name in the ANSI code page) */
        if (!spi_check_size(a, b, p, true, &sz)) return FALSE;
        BYTE in[76], w[108] = {};
        if (!tt_peek_copy(in, p, sizeof in)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        memcpy(w + 4, in + 4, 40);   /* spacings, wrap, LOGFONT up to the face name */
        char face[33]; memcpy(face, in + 44, 32); face[32] = 0;
        WCHAR fw[32] = {}; tt_acp_to_utf16(face, -1, fw, 31);
        memcpy(w + 44, fw, sizeof fw);
        *(UINT *)w = 108;
        return spi_common(a, b, w, f, false);
    }
    /* a == 0x2D: ICONMETRICSA: 76 bytes */
    if (!spi_check_size(a, b, p, true, &sz)) return FALSE;
    BYTE w[108], o[76] = {}; fill_iconmetrics_w(w);
    memcpy(o + 4, w + 4, 12); logfont_w2a(w + 16, o + 16);
    if (!tt_poke_copy((BYTE *)p + 4, o + 4, 72)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_SystemParametersInfoA(UINT a, UINT b, void *p, UINT f)
{
    if (__builtin_expect(a == 0x29 || a == 0x2A || a == 0x1F || a == 0x2E || a == 0x2D, 0))
        return spi_ansi_logfont(a, b, p, f);
    return spi_common(a, b, p, f, true);
}
/* only the three DPI-dependent queries; their sizes and font heights scale from 96 DPI */
static WINAPI BOOL tt_SystemParametersInfoForDpi(UINT a, UINT b, void *p, UINT f, UINT d)
{
    (void)f;
    auto sc = [d](int *v) { *v = MulDiv_(*v, (int)d, 96); };
    switch (a) {
    case 0x1F: {   /* SPI_GETICONTITLELOGFONT */
        if (!p) return FALSE;
        LOGFONTW lf; icon_font(&lf);
        sc(&lf.lfHeight);
        if (!tt_poke_copy(p, &lf, sizeof lf)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    case 0x29: {   /* SPI_GETNONCLIENTMETRICS */
        UINT sz = 0;
        if (!p || !spi_check_size(a, b, p, false, &sz)) return FALSE;
        alignas(8) BYTE o[504];
        fill_ncm_w(o);
        sc((int *)(o + 4));                                    /* iBorderWidth */
        *(int *)(o + 16) = caption_width_for_dpi(*(int *)(o + 16), d);
        sc((int *)(o + 408));                                  /* lfMessageFont.lfHeight */
        if (d <= 480) {   /* Win11 DpiServerInfo caps theme-cached metrics at 500% (480 DPI); higher DPIs keep 96-DPI values */
            sc((int *)(o + 8)); sc((int *)(o + 12));           /* iScrollWidth, iScrollHeight */
            sc((int *)(o + 20));                               /* iCaptionHeight */
            sc((int *)(o + 24));                               /* lfCaptionFont.lfHeight */
            sc((int *)(o + 116)); sc((int *)(o + 120));        /* small caption w/h */
            sc((int *)(o + 124));
            sc((int *)(o + 216)); sc((int *)(o + 220));        /* menu w/h */
            sc((int *)(o + 224)); sc((int *)(o + 316));
            if (sz >= 504) sc((int *)(o + 500));               /* iPaddedBorderWidth */
        }
        if (!tt_poke_copy((BYTE *)p + 4, o + 4, sz - 4)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    case 0x2D: {   /* SPI_GETICONMETRICS */
        UINT sz = 0;
        if (!p || !tt_peek_copy(&sz, p, sizeof sz) || sz != 108) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt_mem_writable(p, 108)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        alignas(8) BYTE im_buf[108] = {};
        fill_iconmetrics_w(im_buf);
        int *im = (int *)im_buf; sc(im + 1); sc(im + 2); sc(im + 4);   /* spacing, lfFont.lfHeight (iTitleWrap is a flag) */
        if (!tt_poke_copy((BYTE *)p + 4, im_buf + 4, 104)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

TT_EXPORTS("user32", user32_display, TT_X(MonitorFromWindow), TT_X(MonitorFromPoint), TT_X(MonitorFromRect), TT_X(GetMonitorInfoW),
    TT_X(GetMonitorInfoA), TT_X(EnumDisplayMonitors), TT_X(EnumDisplaySettingsW), TT_X(EnumDisplaySettingsExW), TT_X(EnumDisplaySettingsA),
    TT_X(EnumDisplaySettingsExA), TT_X(ChangeDisplaySettingsExW), TT_X(ChangeDisplaySettingsW), TT_X(ChangeDisplaySettingsExA),
    TT_X(ChangeDisplaySettingsA), TT_X(EnumDisplayDevicesW), TT_X(EnumDisplayDevicesA), TT_X(GetDisplayConfigBufferSizes), TT_X(QueryDisplayConfig),
    TT_X(SetDisplayConfig), TT_X(DisplayConfigGetDeviceInfo), TT_X(DisplayConfigSetDeviceInfo), TT_X(GetAutoRotationState),
    TT_X(GetDisplayAutoRotationPreferences), TT_X(SetDisplayAutoRotationPreferences), TT_X(SetProcessDPIAware), TT_X(IsProcessDPIAware), TT_X(SetProcessDpiAwarenessContext),
    TT_X(SetThreadDpiAwarenessContext), TT_X(GetThreadDpiAwarenessContext), TT_X(GetWindowDpiAwarenessContext),
    TT_X(GetAwarenessFromDpiAwarenessContext), TT_X(AreDpiAwarenessContextsEqual), TT_X(IsValidDpiAwarenessContext), TT_X(GetDpiForWindow),
    TT_X(SetDialogDpiChangeBehavior), TT_X(GetDialogDpiChangeBehavior), TT_X(SetDialogControlDpiChangeBehavior),
    TT_X(GetDialogControlDpiChangeBehavior), TT_X(InheritWindowMonitor),
    TT_X(GetDpiForSystem), TT_X(GetDpiForMonitor), TT_X(GetScaleFactorForMonitor), TT_X(SetProcessDpiAwareness), TT_X(GetProcessDpiAwareness),
    TT_X(EnableNonClientDpiScaling), TT_X(GetDpiFromDpiAwarenessContext), TT_X(GetDpiForMonitorInternal), TT_X(SetProcessDpiAwarenessInternal),
    TT_X(GetProcessDpiAwarenessInternal), TT_X(GetDpiAwarenessContextForProcess), TT_X(GetSystemDpiForProcess), TT_X(GetThreadDpiHostingBehavior),
    TT_X(SetThreadDpiHostingBehavior), TT_X(GetWindowDpiHostingBehavior), TT_X(LogicalToPhysicalPointForPerMonitorDPI),
    TT_X(PhysicalToLogicalPointForPerMonitorDPI), TT_X(LogicalToPhysicalPoint), TT_X(PhysicalToLogicalPoint), TT_X(GetSystemMetrics),
    TT_X(GetSystemMetricsForDpi), TT_X(SystemParametersInfoW), TT_X(SystemParametersInfoA), TT_X(SystemParametersInfoForDpi))

/* user32/gdi32 shared definitions (Win32 window manager on Wayland) */
#pragma once
#include "titania.h"
#include <string>
#include <vector>
#include <pixman.h>

typedef uint16_t ATOM;
typedef struct { LONG left, top, right, bottom; } RECT;
typedef struct { LONG x, y; } POINT;
typedef struct { LONG cx, cy; } SIZE;
typedef struct { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT pt; } MSG;   /* lPrivate exists only on _MAC: 28 bytes on x86 */
static_assert(sizeof(MSG) == (TT_64 ? 48 : 28), "MSG");
typedef LRESULT (WINAPI *WNDPROC)(HWND, UINT, WPARAM, LPARAM);

typedef struct tt_class {
    WCHAR name[257];
    ATOM atom;
    WNDPROC proc;
    UINT style;
    int cls_extra, wnd_extra;
    HINSTANCE inst;
    HICON icon, icon_sm;
    HICON icon_sm_intern;      /* Windows' own small copy of icon while the program gave no icon_sm (destroyed with the class) */
    HCURSOR cursor;
    HBRUSH background;
    bool unicode;
    bool system;               /* registered by Titania: a program cannot unregister it */
    bool global;               /* registered with CS_GLOBALCLASS: every module's */
    bool gone;                 /* unregistered (win_lock) */
    unsigned serial;           /* of the registration: a struct is used again by later ones */
    bool dual;                 /* a system control class: both kinds, a window takes its creating API's (user32.cpp) */
    uint8_t *extra;
    WCHAR *menu_w; char *menu_a;   /* lpszMenuName in both kinds (the same value for a resource ID); lives as long as the class */
    struct tt_class *next;
} tt_class;

struct tt_wl_window;

/* a child window: WS_CHILD without WS_POPUP. WS_CHILD | WS_POPUP is a top-level window, as on Windows
 * (its TestwndChild looks at both bits). */
static inline bool tt_is_child_style(DWORD style) { return (style & 0xC0000000u) == 0x40000000u; }

struct tt_atomic_dword {
    DWORD v;
    operator DWORD() const { return __atomic_load_n(&v, __ATOMIC_RELAXED); }
    DWORD operator=(DWORD x) { __atomic_store_n(&v, x, __ATOMIC_RELAXED); return x; }
    DWORD operator|=(DWORD x) { return __atomic_or_fetch(&v, x, __ATOMIC_RELAXED); }
    DWORD operator&=(DWORD x) { return __atomic_and_fetch(&v, x, __ATOMIC_RELAXED); }
    DWORD operator^=(DWORD x) { return __atomic_xor_fetch(&v, x, __ATOMIC_RELAXED); }
};

typedef struct tt_window {
    HWND hwnd;
    tt_class *cls;
    WNDPROC proc;
    tt_atomic_dword style, exstyle;
    HWND parent, owner;
    WCHAR *title;
    RECT rect;                 /* window rect, screen coordinates (virtual: Wayland has no global positions) */
    RECT client;               /* client rect relative to window rect origin */
    tt_thread *thread;
    LONG_PTR userdata, id;
    HINSTANCE inst;
    uint8_t *extra;
    int wnd_extra;             /* bytes of extra (the class's may change later) */
    HMENU menu;
    bool visible, destroyed, minimized, maximized, fullscreen, needs_paint, unicode, enabled, in_create;
    bool restore_on_focus;   /* minimized from a shown, restored state: the compositor's focus restores it (bug 282) */
    int fs_monitor;            /* monitor index when fullscreen */
    bool fs_pending;           /* Titania asked the compositor for a (non-)fullscreen state no configure has confirmed */
    uint32_t fs_req;           /* that request's number (tt_wl_set_fullscreen) */
    bool fs_emu_mode;          /* tt_user_set_fullscreen applied display mode emulation on fs_emu_mon */
    int fs_emu_mon;            /* monitor index emulated by tt_user_set_fullscreen */
    bool fs_saved;             /* tt_user_set_fullscreen saved pre-fullscreen rect/styles for restore */
    RECT fs_saved_rect;        /* pre-fullscreen outer window rect */
    DWORD fs_saved_style;      /* pre-fullscreen GWL_STYLE */
    DWORD fs_saved_exstyle;    /* pre-fullscreen GWL_EXSTYLE */
    DWORD fs_applied_style;    /* post-strip GWL_STYLE read back after fix_exstyle */
    DWORD fs_applied_exstyle;  /* post-strip GWL_EXSTYLE read back after fix_exstyle */
    struct tt_wl_window *wl;   /* Wayland backend state (NULL for child/message-only windows) */
    struct tt_prop *props;     /* SetProp/GetProp list (see user32.cpp) */
    int64_t zorder;            /* sibling order, smaller = higher (GetWindow, tab order); see user32.cpp */
    bool message_only;         /* created with HWND_MESSAGE: hidden from EnumWindows, FindWindow and hit-testing */
    bool no_redraw;            /* WM_SETREDRAW FALSE: shown, but nothing is painted until WM_SETREDRAW TRUE */
    bool needs_ncpaint;        /* the non-client area needs WM_NCPAINT (sent by BeginPaint) */
    bool ncpaint_dirty;        /* RDW_INVALIDATE|RDW_FRAME: needs_paint even if client update is empty */
    uint8_t dispatching_paint; /* inside DispatchMessage(WM_PAINT): suppresses recursive PeekMessage WM_PAINT */
    bool wl_parked;            /* wl kept unmapped: a Vulkan surface's, while the window is a child of another process's (topic 107) */
    bool overlay;              /* a popup drawn into its owner's surface (menus): no Wayland surface of its own */
    bool wl_popup;             /* a menu or tooltip shown as an xdg_popup of its owner's surface */
    /* the update region (client coordinates; NULL: empty) and what else a WM_PAINT is owed for:
     * needs_paint = update region not empty or internal_paint (user32.cpp keeps it in step) */
    pixman_region32_t *update;
    bool erase_pending;        /* WM_ERASEBKGND is due before the next WM_PAINT (BeginPaint sends it) */
    bool internal_paint;       /* RDW_INTERNALPAINT: a WM_PAINT without an update region */
    HICON icon_big, icon_small, icon_small2;   /* WM_SETICON; icon_small2: the small icon made from the big one */
    bool owns_windows;         /* wlhints: a window it owns was mapped (EnableWindow updates their modal state) */
    bool destroying;           /* in DestroyWindow (owner cycles: the owned windows go once) */
    bool destroy_sent;         /* had its WM_DESTROY (a child: along with its parent's) */
    bool ncdestroying;         /* in WM_NCDESTROY: unlinked from window tree (rejects SetWindowPos/SetParent/CreateWindowEx) */
    bool hidden_by_owner;      /* hidden by ShowOwnedPopups(FALSE): ShowOwnedPopups(TRUE) shows it again */
    bool dwm_cloaked;          /* DwmSetWindowAttribute(DWMWA_CLOAK): DWMWA_CLOAKED reports DWM_CLOAKED_APP */
    uint32_t dpi_ctx;          /* DPI awareness context it was created with (a child: its parent's) */
    int dpi_hosting;           /* the creating thread's DPI_HOSTING_BEHAVIOR */
    uint16_t last_dpi;         /* last effective DPI observed on a per-monitor-aware top-level window (WM_DPICHANGED) */
    bool in_dpi_change;        /* guards against re-entrant WM_DPICHANGED loops during SetWindowPos */
    int inherited_mon1;        /* InheritWindowMonitor: monitor index + 1 (0: none; cleared on move) */
    uint8_t dlg_dpi_behavior;      /* SetDialogDpiChangeBehavior flags (DDC_*) */
    uint8_t dlg_ctl_dpi_behavior;  /* SetDialogControlDpiChangeBehavior flags (DCDC_*) */
    /* the kind of the current window procedure (IsWindowUnicode, A/W message translation): the class's
     * (a system control: the creating API's), then the API that installed the procedure (SetWindowLong(Ptr)A/W).
     * `unicode` stays the class procedure's: builtin controls read text parameters by it */
    bool proc_unicode;
    bool is_dialog, dlgproc_unicode;     /* dialog window + A/W kind of DWLP_DLGPROC */
    /* layered windows (user32_ext.cpp): lw_state 0 not set up, 1 SetLayeredWindowAttributes (lw_*), 2 UpdateLayeredWindow
     * (ulw_*: constant alpha, colour key, ULW_ flags, per-pixel alpha); wrgn: SetWindowRgn, window coordinates */
    uint8_t lw_state, lw_alpha, lw_flags, ulw_alpha, ulw_flags;
    bool ulw_pixel_alpha, ulw_drawing;   /* ulw_drawing: not used any more, to go with the next change here */
    bool frame_dirty;                    /* SetWindowLong changed client rect before next SetWindowPos delivered WM_SIZE */
    bool need_size;                      /* an overlapped window's creation WM_SIZE/WM_MOVE wait for its first ShowWindow */
    bool custom_frame;                   /* WM_NCCALCSIZE stripped/reduced the standard non-client frame (custom chrome -> Wayland CSD) */
    bool cfg_maximized;                  /* last maximized state confirmed by a compositor configure */
    bool tiled;                          /* compositor tiled/snapped state (IsWindowArranged) */
    bool has_normal_rect;                /* normal_rect holds the saved floating rect */
    bool ctl_attached;                   /* a builtin control's state pointer is in extra (controls_ref.h); before that the bytes are the program's */
    bool update_full;                    /* RedrawWindow(NULL, RDW_INVALIDATE): full-client update expands on resize during BeginPaint */
    RECT normal_rect;
    uint32_t lw_key, ulw_key;
    pixman_region32_t *wrgn;
    uint8_t touch;             /* RegisterTouchWindow: 0x80 | its TWF_* flags, 0 when not registered (user32_ext.cpp) */
    uint8_t touch_hit_testing; /* RegisterTouchHitTestingWindow: TOUCH_HIT_TESTING_DEFAULT(0)/CLIENT(1)/NONE(2) */
    uint32_t feedback;         /* SetWindowFeedbackSetting: bit t = type t is configured, bit 16 + t = its BOOL (user32_pointer.cpp) */
    uint32_t display_affinity; /* SetWindowDisplayAffinity: WDA_NONE (0) / WDA_MONITOR (1) / WDA_EXCLUDEFROMCAPTURE (0x11) */
    struct tt_window *lnext, *lprev;   /* the process's live windows (user32.cpp: win_first), in creation order */
    struct tt_window *first_child, *last_child, *next_sib, *prev_sib, *zparent;   /* z-order child/sibling links (win_lock) */
    HWND zparent_hwnd;
    uint8_t zlist_kind;   /* 0: unlinked, 1: top-level, 2: message-only, 3: local parent, 4: foreign parent */
    uint8_t flash_state;  /* 0: follow active, 1: forced inactive, 2: forced active */
} tt_window;
/* an existing window is a child when it is styled as one, or carries WS_CHILD and has a parent, as a popup
 * embedded at run time does (SetWindowLong(GWL_STYLE, style | WS_CHILD) + SetParent with WS_POPUP left set;
 * review R1: style-only made it a top-level window with a parent). Only creation (WS_CHILD | WS_POPUP is a
 * top-level window), GetParent and the owner walk look at the style alone, as on Windows. */
static inline bool tt_is_child(const tt_window *w)
{
    return tt_is_child_style(w->style) || ((w->style & 0x40000000u /* WS_CHILD */) && w->parent);
}
static inline RECT tt_rect_load(const RECT *r)
{
    return RECT{
        __atomic_load_n(&r->left, __ATOMIC_RELAXED),
        __atomic_load_n(&r->top, __ATOMIC_RELAXED),
        __atomic_load_n(&r->right, __ATOMIC_RELAXED),
        __atomic_load_n(&r->bottom, __ATOMIC_RELAXED),
    };
}
static inline void tt_rect_store(RECT *dst, const RECT &v)
{
    __atomic_store_n(&dst->left, v.left, __ATOMIC_RELAXED);
    __atomic_store_n(&dst->top, v.top, __ATOMIC_RELAXED);
    __atomic_store_n(&dst->right, v.right, __ATOMIC_RELAXED);
    __atomic_store_n(&dst->bottom, v.bottom, __ATOMIC_RELAXED);
}
static inline bool tt_window_wants_ssd(const tt_window *w)
{
    return w && !w->fullscreen && !__atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE) && !tt_is_child(w) && (w->style & 0x00C00000u /* WS_CAPTION */) == 0x00C00000u;
}
/* UpdateLayeredWindow-managed layered window (lw_state == 2). */
static inline bool tt_window_is_ulw(const tt_window *w)
{
    return w && (w->exstyle & 0x80000u /* WS_EX_LAYERED */) && __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE) == 2;
}
/* Unredirected layered window (WS_EX_LAYERED without SetLayeredWindowAttributes): neither uninitialized (0)
 * nor UpdateLayeredWindow (2) receives automatic/implicit WM_PAINT, WM_NCPAINT, or WM_ERASEBKGND on Win11. */
static inline bool tt_window_is_unredirected_layered(const tt_window *w)
{
    return w && (w->exstyle & 0x80000u /* WS_EX_LAYERED */) && __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE) != 1;
}
/* Win32 full-window click-through: WS_EX_LAYERED|WS_EX_TRANSPARENT, LWA_ALPHA with alpha==0,
 * or sticky zero-alpha click-through (lw_flags & 0x80u) persisting until SWP_FRAMECHANGED/SWP_SHOWWINDOW. */
static inline bool tt_window_is_click_through(const tt_window *w)
{
    if (!w) return false;
    uint8_t lwf = __atomic_load_n(&w->lw_flags, __ATOMIC_ACQUIRE);
    if (lwf & 0x80u) return true;
    DWORD ex = w->exstyle;
    if (!(ex & 0x80000u /* WS_EX_LAYERED */)) return false;
    if (ex & 0x20u /* WS_EX_TRANSPARENT */) return true;
    return __atomic_load_n(&w->lw_state, __ATOMIC_ACQUIRE) == 1 &&
           (lwf & 2u /* LWA_ALPHA */) &&
           __atomic_load_n(&w->lw_alpha, __ATOMIC_RELAXED) == 0;
}
static inline bool tt_can_activate_window(const tt_window *w)
{
    return w && !__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE) && !w->destroying &&
           !w->parent && !tt_is_child(w) && !w->minimized && !w->message_only &&
           !w->overlay && !w->wl_popup &&
           !(w->exstyle & 0x08000000u /* WS_EX_NOACTIVATE */) &&
           !(w->style & 0x08000000u /* WS_DISABLED */);
}

/* painting (user32.cpp, for gdi32's BeginPaint and window DCs) */
bool tt_window_take_ncpaint(tt_window *w);   /* BeginPaint: atomically claim pending WM_NCPAINT under upd_lock */
void tt_window_clear_erase(tt_window *w);    /* PrintWindow: clear erase_pending under upd_lock */
bool tt_window_take_update(tt_window *w, pixman_region32_t *client_rgn, bool *erase, bool *full_out = nullptr);   /* BeginPaint: the update region, now validated */
void tt_window_copy_update(tt_window *w, pixman_region32_t *client_rgn);   /* GetDCEx(DCX_INTERSECTUPDATE): a copy, taken under the update lock */
void tt_window_visible_region(tt_window *w, bool whole, bool clip_children, bool clip_siblings, pixman_region32_t *out);   /* surface pixels */
/* gdi32 helpers for user32: a region handle's contents (device units); presentation batches */
bool tt_gdi_region_get(HANDLE rgn, pixman_region32_t *out);
bool tt_gdi_region_set(HANDLE rgn, const pixman_region32_t *in);
void tt_gdi_defer(bool on);    /* nested: window DCs released meanwhile present when the outermost ends */
void tt_gdi_flush(void);       /* present every surface with damage not yet presented */

/* monitors as seen by the application (after mode emulation / DPI policy) */
typedef struct {
    char name[64];             /* wl_output name, e.g. "DP-1" */
    WCHAR device[32];          /* "\\.\DISPLAY1" */
    int x, y;                  /* virtual-desktop position (logical) */
    int logical_w, logical_h;  /* compositor logical size */
    int native_w, native_h;    /* physical mode */
    int refresh_mhz;
    double scale;              /* fractional scale */
    uint32_t scale120;         /* exact 120ths scale when known (wp_fractional_scale_v1 / test monitors), else 0 */
    int emu_w, emu_h;          /* emulated mode requested by ChangeDisplaySettings (0 = native) */
    int emu_bpp;               /* its colour depth (DirectDraw's 8/16-bit modes; 0 = 32): this process only */
    bool primary;
    void *output;              /* struct wl_output* */
    uint32_t id;               /* stable for the output's life (its HMONITOR): positions shift on hotplug and primary swaps */
    /* Wayland wp_color_management_output_v1 reported state (cm_valid == true when populated by compositor) */
    bool cm_valid;
    bool cm_hdr_supported, cm_hdr_enabled, cm_wcg_supported, cm_wcg_enabled;
    uint32_t cm_bpc;           /* 8 / 10 / 12 (0 = unknown) */
    uint32_t cm_sdr_white_nits;/* reference white luminance in nits (0 = default 80) */
    float cm_red[2], cm_green[2], cm_blue[2], cm_white[2];
    float cm_min_lum, cm_max_lum, cm_max_fall;
} tt_monitor;

/* vertical blank timing per monitor (src/vblank.cpp): wp_presentation feedback, else a grid of
 * the mode's refresh on CLOCK_MONOTONIC phase-locked to the last feedback. Times in ns. */
typedef struct {
    int64_t period_ns;         /* refresh period */
    int64_t last_ns;           /* the latest vblank at or before the queried time */
    uint64_t count;            /* vblank counter at last_ns (only increases) */
    int64_t present_ns;        /* the last compositor present seen on this output (0: none) */
    uint64_t presents;         /* feedback events taken for this output */
    int refresh_mhz;           /* the rate matching period_ns */
    bool anchored;             /* the grid is phase-locked to real feedback */
} tt_vblank_info;
void    tt_vblank_feedback(void *wl_output, int64_t ns, int64_t refresh_ns, uint64_t msc, bool vsync);   /* any thread */
void    tt_vblank_mode(void *wl_output, int refresh_mhz);   /* the output is new or its mode changed: the counter goes on */
void    tt_vblank_test_forget(void *wl_output);            /* test hook: as if no feedback had come */
void    tt_vblank_query(int mon, int64_t now_ns, tt_vblank_info *out);
int64_t tt_vblank_next(int mon, int64_t after_ns);   /* the first vblank after after_ns */
void    tt_vblank_wait(int mon, int64_t after_ns);   /* sleeps until then (futex; new feedback re-aims it) */
struct tt_vblank_ev_reg { void *ev, *prev, *next; };
void    tt_vblank_ev_register(tt_vblank_ev_reg *node, void *ev_obj);
void    tt_vblank_ev_unregister(tt_vblank_ev_reg *node);
int64_t tt_vblank_now(void);                         /* CLOCK_MONOTONIC */
int     tt_wl_focus_monitor(void);                   /* the monitor of this process's focus window, -1 none */
int     tt_wl_window_monitor(struct tt_wl_window *ww);   /* the output its surface is on, -1 unknown */

/* commit pacing of the frames Titania commits itself (src/pace.cpp): fifo-v1 and commit-timing-v1 */
enum { TT_PACE_FIFO = 1, TT_PACE_TIME = 2 };   /* wp_fifo_v1 barriers, wp_commit_timer_v1 timestamps */
typedef struct {
    int64_t last_commit_ns;    /* CLOCK_MONOTONIC time of the commit before */
    int64_t last_target_ns;    /* the vblank that commit is expected to be shown at */
    uint32_t epoch;            /* bumped when the bookkeeping starts over: older feedback no longer counts */
    int32_t outstanding;       /* commits of this epoch neither presented nor discarded yet */
    uint64_t commits, waits, stamps, presented, discarded;
} tt_pace;
typedef struct {
    bool wait;                 /* queue behind the frame before (wait_barrier) */
    int64_t target_ns;         /* set_timestamp for this CLOCK_MONOTONIC time, 0: none */
    uint32_t epoch;            /* hand back to tt_pace_resolved */
} tt_pace_plan;
void    tt_pace_commit(tt_pace *p, int64_t now_ns, int64_t period_ns, int64_t next_vblank_ns, bool anchored, unsigned modes, tt_pace_plan *out);
void    tt_pace_resolved(tt_pace *p, uint32_t epoch, bool presented);   /* that commit's wp_presentation feedback came */
void    tt_pace_restart(tt_pace *p);                                  /* start over: earlier commits no longer count */

/* backend (wayland.c) */
bool  tt_wl_available(void);
WINAPI int   tt_wl_monitor_count(void);
tt_monitor *tt_wl_monitor(int i);
int   tt_wl_monitor_by_id(uint32_t id);   /* the monitor's position now, -1: gone */
void  tt_wl_lock(void);
void  tt_wl_unlock(void);
struct tt_wl_window *tt_wl_create_toplevel(tt_window *w);
void  tt_wl_destroy(struct tt_wl_window *ww);
void  tt_wl_show(struct tt_wl_window *ww, bool show);
void  tt_wl_set_title(struct tt_wl_window *ww, const char *title);
bool  tt_wl_request_attention(struct tt_wl_window *ww);   /* FlashWindow: xdg_activation without a serial; false: not possible */
int   tt_wl_test_attention(struct tt_wl_window *ww, int what);
void  tt_wl_demand_attention(struct tt_wl_window *ww);   /* SetForegroundWindow denied: FlashWindow's request, once per focus loss */
int   tt_wl_test_keyboard(struct tt_wl_window *ww, bool enter);
void  tt_wl_set_app_size(struct tt_wl_window *ww, int w, int h, bool resizable);
uint32_t tt_wl_set_fullscreen(struct tt_wl_window *ww, bool fs, int monitor);   /* the request's number (28 bits, tt_user_on_configure) */
void  tt_wl_test_refuse_fullscreen(bool on);   /* test hook: the compositor ignores set_(un)fullscreen */
void  tt_wl_test_ignore_drag(bool on);   /* test hook: the compositor ignores start_drag (no event for the source) */
bool  tt_wl_test_configure(struct tt_wl_window *ww, int w, int h, int flags);   /* test hook: a compositor configure, once the fullscreen request is answered */
void  tt_wl_set_maximized(struct tt_wl_window *ww, bool max);
void  tt_wl_set_minimized(struct tt_wl_window *ww, bool minimized = true);
void  tt_wl_set_decorated(struct tt_wl_window *ww, bool deco);
void *tt_wl_vulkan_surface(struct tt_wl_window *ww, void **display);   /* returns wl_surface* for VK_KHR_wayland_surface */
void  tt_wl_vulkan_surface_release(struct tt_wl_window *ww, void *wls);  /* atomic reap-or-gone when VkSurfaceKHR is destroyed */
extern int tt_wl_wsi_extras;   /* wayland_popup.cpp: further Vulkan surfaces on windows of the process */
static inline bool tt_wl_vulkan_stacked(void) { return __atomic_load_n(&tt_wl_wsi_extras, __ATOMIC_RELAXED) != 0; }   /* present hot path: inline */
extern int tt_wl_wsi_dead;   /* wayland_popup.cpp: Vulkan surfaces kept alive past their window's DestroyWindow */
static inline bool tt_wl_vulkan_any_dead(void) { return __atomic_load_n(&tt_wl_wsi_dead, __ATOMIC_RELAXED) != 0; }   /* present hot path: inline */
bool  tt_wl_vulkan_surface_dead(void *wls);   /* wls is such a surface: presents to it are VK_ERROR_SURFACE_LOST_KHR */
void  tt_wl_vulkan_presented(struct tt_wl_window *ww, void *wls);     /* a swapchain on wls presents: it goes on top */
void  tt_wl_vulkan_set_opaque(struct tt_wl_window *ww, void *wls, bool opaque);   /* opaque region for direct scanout */
void *tt_wl_content_surface(struct tt_wl_window *ww, void **display);  /* the same surface for Titania's own presenters (EGL, other processes' frames) */
void  tt_wl_set_cursor_shape(int idc);          /* IDC_* id, 0 = hidden */
void  tt_wl_pointer_lock(bool lock);            /* relative mode for mouse-look */
void  tt_wl_pointer_unlock_nowarp(void);        /* focus loss / destroy: clear lock & confinement without unlock warp */
void  tt_wl_pointer_confine(tt_window *w, const RECT *r);   /* ClipCursor: r in w's surface coordinates (NULL: all of it); w NULL: none */
bool  tt_wl_warp_pointer(struct tt_wl_window *ww, double sx, double sy);   /* SetCursorPos: the pointer follows (surface coordinates) */
int   tt_wl_test_warps(int *hints, int *pending);   /* test hooks: warps and lock hints sent, warps in flight */
bool  tt_wl_test_fake_pointer(int op, double x, double y);   /* test hooks: pointer input through the compositor (KWin fake input) */
int   tt_wl_test_content_type(struct tt_wl_window *ww);     /* test hooks: the content-type-v1 type sent (0 none) */
int   tt_wl_test_inhibit(struct tt_wl_window *ww);        /* test hooks: 0 no shortcuts inhibitor, 1 inactive, 2 active, 3 user-deactivated */
int   tt_wl_test_inhibit_deactivate(struct tt_wl_window *ww, bool leave);   /* test hook: the compositor deactivates it (leave: and the keyboard leaves in the same read), then the state */
/* the window icon (xdg-toplevel-icon-v1): square premultiplied ARGB images, none = the default icon */
struct tt_wl_icon_image { int size; std::vector<uint32_t> px; };
bool  tt_wl_icon_supported(void);
std::vector<int> tt_wl_icon_sizes(void);                  /* the sizes the compositor prefers (may be empty) */
void  tt_wl_set_icon(struct tt_wl_window *ww, const std::vector<tt_wl_icon_image> &images);
bool  tt_wl_icon_known(struct tt_wl_window *ww);         /* images were handed over (they stay for every mapping) */
int   tt_wl_test_icon(struct tt_wl_window *ww, int what);   /* test hooks: 0 images, 1 set_icon requests, 2 image sets alive (any ww), 0x100+size: centre pixel */
void  tt_wl_set_owner(struct tt_wl_window *ww, struct tt_wl_window *owner, bool dialog, bool modal);   /* xdg parent, xdg-dialog-v1 */
int   tt_wl_test_dialog(struct tt_wl_window *ww);         /* test hooks: 1 parent set, 2 dialog object, 4 modal */
/* user32 <-> wlhints.cpp: WM_SETICON/WM_GETICON, the window's hints before it is mapped, class icons */
LRESULT tt_wlhints_set_icon(tt_window *w, WPARAM type, HICON icon);
LRESULT tt_wlhints_get_icon(tt_window *w, WPARAM type);
void  tt_wlhints_before_show(tt_window *w);
void  tt_wlhints_class_icon(tt_class *c);
void  tt_wlhints_destroyed(tt_window *w);         /* DestroyWindow: what the hints made for w goes with it */
void  tt_wlhints_enabled_changed(tt_window *w);   /* EnableWindow: windows w owns become modal or not */
void  tt_wlhints_owner_changed(tt_window *w);     /* SetWindowLongPtr(GWLP_HWNDPARENT): a shown window's new xdg parent */
bool  tt_cursoricon_pixels(HICON icon, std::vector<uint32_t> &premul, int *w, int *h);   /* cursoricon.cpp */
int   tt_wl_activate(struct tt_wl_window *ww);   /* SetForegroundWindow: 1 asked for (or nothing to ask), 0 another program is in front */
bool  tt_wl_may_activate(void);                  /* this process may bring its windows to the front (AllowSetForegroundWindow) */
void  tt_wl_take_startup_token(void);            /* XDG_ACTIVATION_TOKEN out of the host environment (at start, one thread) */
void  tt_wl_set_activation_token(const char *token);      /* process-local runtime activation token (ASFW / cross-process SetForegroundWindow) */
void  tt_wl_set_tray_activation_token(const char *token); /* session-shared activation token from desktop shell (SNI ProvideXdgActivationToken / notification) */
bool  tt_wl_has_runtime_token(void);             /* true if an unexpired runtime activation token is currently pending */
void  tt_wl_note_tray_menu(void);                /* mark a short window during which unowned tray popups may use zwlr_layer_shell_v1 */
bool  tt_wl_layer_update(struct tt_wl_window *ww);     /* update position/size of an active layer-shell tray popup; false if not a layer surface */
int   tt_wl_test_layer(struct tt_wl_window *ww, int what);   /* test hook: layer-shell state */
int   tt_wl_test_activate(struct tt_wl_window *ww, int what);
void  tt_wl_get_client_size(struct tt_wl_window *ww, int *w, int *h);
void  tt_wl_set_content_offset(struct tt_wl_window *ww, int x, int y);   /* the client area's place in the surface */
bool  tt_wl_has_tearing_control(void);
bool  tt_wl_is_shown(struct tt_wl_window *ww);                        /* true while toplevel is mapped & configured */
int   tt_wl_shown_state(struct tt_wl_window *ww);                     /* 0 hidden/unmapped, 1 shown but !configured, 2 shown & configured */
void *tt_wl_detach_content_surface(struct tt_wl_window *ww, void *wls = nullptr);   /* detach content wl_surface ownership before tt_wl_destroy (for deferred GL teardown) */
void  tt_wl_destroy_detached_surface(void *wls);                      /* destroy a wl_surface previously detached by tt_wl_detach_content_surface */
bool  tt_wl_content_frame(struct tt_wl_window *ww, uint32_t *seq, void *wls = nullptr);   /* frame callback on the content surface (OpenGL pacing) */
bool  tt_wl_toplevel_frame(struct tt_wl_window *ww, uint32_t *seq);   /* frame callback + empty commit on toplevel surface (interval >= 2 pacing) */
void *tt_wl_display(void);
void  tt_wl_set_alpha(struct tt_wl_window *ww, bool on);   /* layered windows with per-pixel alpha */
/* layered windows / window regions (wayland.cpp): constant alpha 0-255, colour key (COLORREF, ~0u: none),
 * the visible region (buffer pixels, NULL: all), premultiplied per-pixel alpha; the input region */
void  tt_wl_set_compose(struct tt_wl_window *ww, int const_alpha, uint32_t key, const pixman_region32_t *clip, bool pixel_alpha);
void  tt_wl_set_input_region(struct tt_wl_window *ww, const pixman_region32_t *rgn);
bool  tt_wl_test_compose(struct tt_wl_window *ww, int x, int y, uint32_t *argb, uint32_t *mult, int *input_rects);
bool  tt_wl_test_hold(struct tt_wl_window *ww, bool hold);           /* test hooks: the compositor holds every GDI buffer */
uint32_t tt_wl_test_frame_pixel(struct tt_wl_window *ww, int x, int y);   /* a pixel of the frame committed last */
struct tt_wl_window *tt_wl_create_popup(tt_window *w, struct tt_wl_window *parent, bool grab, bool no_input = false, bool subsurface = false);   /* menus (grab), tooltips (no_input), owned click-through layered popups (subsurface) */
bool  tt_wl_promote_popup(struct tt_wl_window *ww, struct tt_wl_window *parent, bool subsurface = false);
void  tt_wl_set_popup_parent(struct tt_wl_window *ww, struct tt_wl_window *parent);
void  tt_user_bind_popup_parent(HWND h, HWND tool_hwnd);
bool  tt_wl_begin_grab(struct tt_wl_window *ww, int edges);   /* xdg_toplevel.move (0) / .resize (edges) with the held button's serial */
bool  tt_wl_grab_active(struct tt_wl_window *ww);              /* that move or resize still runs */
void  tt_wl_test_button(struct tt_wl_window *ww, uint32_t button, bool down, uint32_t serial);   /* test hooks */
int   tt_wl_test_grab(uint32_t *serial, int *edges);
bool  tt_wl_test_key(uint32_t evdev, bool down);   /* a key through the xkb state, as the compositor sends it */
void  tt_wl_test_reenter(struct tt_wl_window *ww);
void  tt_wl_test_rel_delay(unsigned ms);
void  tt_wl_test_resizing(struct tt_wl_window *ww, bool resizing);
int   tt_wl_test_suspended(struct tt_wl_window *ww, int op);
int   tt_wl_test_frames(struct tt_wl_window *ww, int x, int y, uint32_t *px, RECT *damage, int max);
int   tt_wl_test_shown(struct tt_wl_window *ww);
int   tt_wl_test_decorated(struct tt_wl_window *ww);
LRESULT tt_call_proc_raw(WNDPROC p, HWND h, UINT m, WPARAM wp, LPARAM lp);   /* CallWindowProc without translation */
/* CreateWindowExW with the window kind of the A or W API (dialog.cpp: DialogBox*A makes ANSI controls) */
HWND  tt_create_window_kind(DWORD ex, LPCWSTR cls, LPCWSTR title, DWORD style, int x, int y, int cx, int cy, HWND parent, HMENU menu, HINSTANCE inst, void *param, bool unicode);
bool  tt_wl_commit_alpha(struct tt_wl_window *ww);   /* a new constant alpha by the compositor alone (false: repaint) */
int   tt_wl_test_pace(struct tt_wl_window *ww, int op, int64_t *out, int max);   /* test hook: commit pacing state and frame log */
void  tt_wl_popup_update(struct tt_wl_window *ww);   /* the popup window moved or changed size */
void  tt_wl_popup_reposition_children(struct tt_wl_window *parent);   /* the owner moved without resizing */

/* backend -> user32 events (called on the Wayland thread) */
/* sized: the size is the compositor's (maximized, fullscreen, an interactive resize), not the echo of Titania's own;
 * settled: the fullscreen request (tt_wl_set_fullscreen) the compositor had answered when this arrived, 0 none */
void tt_user_on_configure(tt_window *w, int width, int height, bool fullscreen, bool maximized, bool activated, bool sized, uint32_t settled);
void tt_user_monitor_size(int mon, int *w, int *h);   /* a monitor's size in the process's pixels (display mode, DPI awareness) */
RECT tt_user_monitor_rect(int mon);                   /* a monitor's virtual-screen rectangle as GetMonitorInfo reports it */
bool tt_user_set_fullscreen(HWND hwnd, int mon, bool enter, int w, int h);   /* native-host D3D fullscreen sync + mode emulation */
void tt_user_set_cursor_pos_hint(int x, int y);       /* update GetCursorPos() from compositor logical desktop coordinates (tray clicks) */
void tt_user_on_close(tt_window *w);
void tt_user_on_focus(tt_window *w, bool focused);
void tt_user_on_key(tt_window *w, uint32_t evdev, bool down, uint32_t keysym_lower, uint32_t utf32, bool repeat);
void tt_user_on_kb_locks(uint32_t group, bool caps, bool num);   /* wl_keyboard.modifiers: Caps/Num Lock, layout group */
void tt_user_on_pointer_motion(tt_window *w, double sx, double sy);
/* absolute: the same motion already came as an absolute position (it does not move the locked virtual cursor) */
void tt_user_on_pointer_relative(double dx, double dy, double dx_unaccel, double dy_unaccel, bool absolute);
void tt_user_input_batch_begin(void);
void tt_user_input_batch_end(void);
void tt_user_on_pointer_button(tt_window *w, uint32_t button, bool down);
void tt_user_on_pointer_axis(tt_window *w, bool horizontal, int value120);
void tt_user_on_pointer_enter(tt_window *w, bool entered);
struct tt_wl_touch_contact {
    tt_window *win;
    int32_t id;          /* Wayland touch slot id */
    double sx, sy;       /* surface-mapped application units */
    double major, minor; /* contact ellipse (surface units, 0 if unknown) */
    int32_t orientation; /* degrees 0..359 */
    uint8_t state;       /* 0 = update, 1 = down, 2 = up, 3 = cancel */
};
void tt_user_on_touch_frame(const tt_wl_touch_contact *contacts, size_t count);
struct tt_wl_pen_event {
    tt_window *win;
    uint32_t tool_id;    /* stable per-tool pointer id */
    double sx, sy;       /* surface-mapped application units */
    uint32_t pressure;   /* 0..65535 (Wayland normalized) */
    int32_t tilt_x;      /* degrees (-90..90) */
    int32_t tilt_y;      /* degrees (-90..90) */
    uint32_t rotation;   /* degrees (0..359) */
    uint8_t flags;       /* bit0: in_range, bit1: in_contact, bit2: barrel, bit3: inverted/eraser, bit4: enter, bit5: leave, bit6: down, bit7: up */
};
void tt_user_on_pen_frame(const tt_wl_pen_event *ev);
void tt_user_on_grab_end(tt_window *w);           /* the compositor's move/resize of w ended */
void tt_user_on_pointer_buttons_lost(void);       /* the pointer left with buttons held: their releases go elsewhere */
void tt_user_on_monitors_changed(void);
void tt_user_on_dpi_changed(tt_window *w, uint32_t new_dpi);
uint32_t tt_user_monitor_topology(void);   /* bumped by every monitor change: caches of the display topology key on it */
void tt_user_on_popup_configure(tt_window *w, int x, int y, int width, int height);   /* where the compositor put a popup (screen) */
void tt_user_on_popup_done(tt_window *w);   /* the compositor dismissed a popup */
/* the clipboard as the Wayland selection (wayland.cpp) and its user32 side (clipboard.cpp) */
namespace tt { class TryBuf; }
bool tt_wl_clip_available(void);
bool tt_wl_clip_set(const std::vector<std::string> &mimes);   /* become the selection owner (none: give it up) */
bool tt_wl_clip_decide_pending(uint32_t gen, bool take_foreign);   /* resolve a queued set held for a same-MIME resend check */
bool tt_wl_clip_read(const char *mime, tt::TryBuf &out, int timeout_ms, size_t cap = 0);   /* cap 0: uncapped */
void tt_user_on_clip_offer(const std::vector<std::string> &mimes, uint32_t pending_gen = 0);   /* event thread: someone else's selection */
void tt_user_on_clip_lost(void);   /* event thread: someone else took our selection (we may not see theirs yet) */
void tt_clip_owner_destroying(HWND h);   /* DestroyWindow: WM_RENDERALLFORMATS for the clipboard owner */
void tt_user_on_clip_send(const char *mime, int fd);                  /* event thread: write our data to fd */
/* from native threads (no TEB): post to a window's queue, run fn(arg) on a GUI thread */
/* drag and drop from other clients (wayland.cpp -> user32): the window at a surface point that takes
 * dropped files (WS_EX_ACCEPTFILES), and the dropped text/uri-list (helper thread) */
HWND tt_user_drop_target(tt_window *top, double sx, double sy);
void tt_user_on_drop_files(HWND target, tt::TryBuf &&uri_list, POINT screen);
bool tt_post_native(HWND h, UINT msg, WPARAM wp, LPARAM lp);
/* the input method through text-input-v3 (wayland.cpp) and imm32 (imm.cpp) */
bool tt_wl_text_input_available(void);
void tt_wl_text_input_enable(struct tt_wl_window *ww, bool on);                  /* for the focus window's toplevel */
void tt_wl_text_input_cursor(struct tt_wl_window *ww, int x, int y, int w, int h);   /* surface coordinates */
void tt_imm_on_text_input(const char16_t *preedit, int cbegin, int cend, const char16_t *commit, unsigned del_before, unsigned del_after);
void tt_imm_focus_changed(HWND old_focus, HWND new_focus);
/* IMM's implicit COM apartment (misc.cpp): a thread enters it as its first window is activated, leaves it with its last */
void tt_imm_window_created(tt_window *w);
void tt_imm_window_active(tt_window *w);
void tt_imm_window_destroyed(bool on_thread_exit = false);
bool tt_imm_is_ime_window(HWND h);
LRESULT tt_imm_def_window_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp, bool unicode);
UINT tt_imm_associate_context_ex(HWND h, void *himc, DWORD flags, bool notify);
bool tt_imm_is_installed_hkl(HANDLE hkl);
void tt_imm_on_layout_activated(HANDLE old_hkl, HANDLE new_hkl);
bool tt_imm_unload_hkl(HANDLE hkl);
extern uint32_t tt_imm_has_installed;
void tt_imm_filter_key_msg(MSG *m);
WINAPI BOOL tt_imm_translate_key_msg(const MSG *m);
bool tt_com_imm_entered(void);
void tt_com_imm_enter(void);
void tt_com_imm_leave(void);
bool tt_imm_thread_has_window(void);
bool tt_thread_has_window(HWND except);   /* user32_window.cpp: a window of the calling thread other than except */
bool tt_window_set_popup(HWND h, HWND owner, bool on);   /* user32: a combo box list as an xdg_popup and back */
/* OLE drag and drop (oledrag.cpp) over wl_data_device (wayland.cpp), with the clipboard's MIME mapping */
std::vector<std::pair<UINT, std::string>> tt_clip_formats_of_mimes(const std::vector<std::string> &mimes);   /* format, MIME to read */
HANDLE tt_clip_import(UINT fmt, const std::string &mime, const char *data, size_t len, bool *oom = nullptr);   /* HGLOBAL contents */
std::vector<std::string> tt_clip_mimes_of_formats(const std::vector<UINT> &fmts);
UINT tt_clip_format_of_mime(const std::string &mime);
std::string tt_clip_export(const std::string &mime, UINT fmt, const std::string &raw);
void tt_clip_write_async(int fd, const std::string &bytes);   /* writes and closes fd on a helper thread */
HWND tt_user_window_at(tt_window *top, double sx, double sy, POINT *screen);   /* deepest window at a surface point */
HWND tt_ole_drop_target_at(tt_window *top, double sx, double sy, POINT *screen);
void tt_ole_on_dnd(int kind, uint64_t id, HWND target, POINT screen, const std::vector<std::string> &mimes, uint32_t src_actions);
void tt_wl_dnd_feedback(uint64_t id, uint32_t actions, const char *mime);   /* accept a MIME type (NULL: none), the actions */
bool tt_wl_dnd_read(uint64_t id, const char *mime, tt::TryBuf &out, int timeout_ms);
void tt_wl_dnd_finish(uint64_t id, uint32_t action);
enum { TT_DRAG_SEND, TT_DRAG_ACTION, TT_DRAG_DROPPED, TT_DRAG_FINISHED, TT_DRAG_CANCELLED };
/* the image under the pointer while dragging (IDragSourceHelper): w*h straight-alpha BGRA, the pointer at (hx, hy) */
struct tt_drag_icon { int w, h, hx, hy; const uint32_t *px; };
bool tt_wl_drag_start(const std::vector<std::string> &mimes, uint32_t actions, void (*cb)(int ev, const char *mime, int fd, uint32_t action),
                      const tt_drag_icon *icon = nullptr);
int  tt_wl_test_drag_icon(void);   /* test hook: (w << 16) | h of the last drag's icon, 0 for none */
void tt_wl_drag_cancel(void);
void tt_wl_drag_end(void);
const std::string &tt_wl_drag_marker(void);   /* the MIME type marking our own drags */
bool tt_post_thread_call(tt_thread *t, void (*fn)(void *), void *arg);
bool tt_post_thread_call_input(tt_thread *t, void (*fn)(void *), void *arg);   /* in the order of queued input */
/* an input method's Backspaces (key-down, WM_CHAR 8, key-up) and Deletes, then fn(arg) in the order of
 * input, inserted at the head of the window thread's queue (TranslateMessage adds no characters) */
bool tt_post_ime_keys_then_call(HWND h, unsigned nback, unsigned ndel, void (*fn)(void *), void *arg);
/* posts WM_(SYS)(DEAD)CHAR for UTF-16 characters: in the ANSI code page (DBCS: lead byte first) when the
 * window's procedure is an ANSI application procedure, else UTF-16 (builtin controls are Unicode inside) */
void tt_post_chars(HWND h, UINT msg, const WCHAR *c, int n, LPARAM lp);
/* CallMsgFilter for Titania's modal loops (user32_hooks.cpp): a WH_MSGFILTER hook took the message */
bool tt_msg_filter(MSG *m, int code);
/* SendMessage without A/W translation, for Titania's controls that speak their window's own kind */
LRESULT tt_send_raw(HWND h, UINT m, WPARAM w, LPARAM l);
WINAPI DWORD tt_user_in_send_message_ex(void *reserved);
WINAPI BOOL  tt_user_reply_message(LRESULT r);
HANDLE tt_user_thread_hkl(void);
void tt_user_set_thread_hkl(HANDLE hkl);
bool tt_msg_char_atow(MSG *m);
void tt_layered_compose(tt_window *w);           /* user32_ext.cpp: layered state and window region to the surface */
void tt_layered_sync_input_region(tt_window *w); /* user32_ext.cpp: Wayland input region (empty when click-through, else wrgn/full) */
void tt_layered_exstyle(tt_window *w, DWORD old_ex);   /* WS_EX_LAYERED/WS_EX_TRANSPARENT changed: reset attributes & sync input */

WINAPI tt_window *tt_window_get(HWND h);   /* no reference counting: windows are freed lazily */

/* Non-client area (user32.cpp, nonclient.cpp). A toplevel's Wayland surface shows its window minus
 * the frame the compositor draws (caption and borders); the menu bar, client edge and scroll bars
 * are drawn by Titania inside that surface, around the client area. */
typedef struct { RECT frame, caption, menu, edge, vscroll, hscroll, sizebox; int border; } tt_nc_parts;   /* window coordinates; empty when absent */
void tt_nc_layout(tt_window *w, tt_nc_parts *p);                /* where DefWindowProc puts the frame, caption, menu bar, edge, scroll bars */
void tt_window_surface_rect(tt_window *top, RECT *r);           /* the surface's part of a toplevel, screen coordinates */
void tt_window_client_origin(tt_window *w, LONG *x, LONG *y);   /* the client area's origin, screen coordinates */
void tt_window_frame_changed(HWND h);                           /* recompute the non-client area (SWP_FRAMECHANGED) */
void tt_window_redraw_frame(HWND h);                            /* repaint the non-client area */
HMENU tt_menu_load(HINSTANCE inst, const WCHAR *name);               /* menu.cpp: LoadMenuW */
void tt_menu_window_attach(HWND h, HMENU menu);                      /* menu.cpp: locks window menu on creation */
void tt_menu_window_destroyed(HWND h, HMENU menu);                   /* menu.cpp: frees h's window menu and its menu bar (or NULL) */
int  tt_menu_bar_height(HWND h, int width);                     /* menu.cpp: height of h's menu bar laid out for width */
bool comctl_v6_active(void);                                    /* comctl32.cpp: true when comctl32 v6 ActCtx is active */
extern "C" void tt_user32_ui_ext_thread_exit(DWORD tid);        /* user32_ui_ext.cpp: clean per-thread UI ext maps on exit */

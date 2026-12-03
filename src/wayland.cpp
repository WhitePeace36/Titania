/*
 * Wayland backend for the Win32 window manager.
 *
 * Design:
 *  - one wl_display connection, one dedicated event thread; listeners translate Wayland events
 *    into Win32 messages posted to the owning thread's queue (WndProcs never run here).
 *  - every top-level Win32 window becomes an xdg_toplevel. Its own wl_surface carries a 1x1
 *    background buffer stretched with wp_viewport; the client area used by Vulkan is a
 *    desynchronized wl_subsurface so DXVK/VKD3D-Proton present straight through Mesa's WSI
 *    with no extra copies.
 *  - display-mode changes are emulated: the app keeps its requested resolution, and the
 *    Vulkan subsurface is scaled by wp_viewport to the output's size (GPU scaling done by the
 *    compositor, like Proton's fshack but with a standard protocol).
 *  - only standard/staging protocols are required. Optional ones are used when present.
 *    Nothing here is compositor specific; see docs/arch/window.md ("KDE-specific code") for the KDE notes.
 */
#include <linux/futex.h>
#include <sys/syscall.h>
#include <limits.h>
#include "user.h"
#include <wayland-client.h>
#include <xkbcommon/xkbcommon.h>
#include "kbdlayout.h"
#include <sys/mman.h>
#include <sys/timerfd.h>
#include <sys/stat.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <math.h>
#include "xdg-shell-client-protocol.h"
#include "text-input-unstable-v3-client-protocol.h"
#include <string>
#include <vector>
#include "viewporter-client-protocol.h"
#include "xdg-decoration-unstable-v1-client-protocol.h"
#include "relative-pointer-unstable-v1-client-protocol.h"
#include "pointer-constraints-unstable-v1-client-protocol.h"
#include "idle-inhibit-unstable-v1-client-protocol.h"
#include "xdg-output-unstable-v1-client-protocol.h"
#include "fractional-scale-v1-client-protocol.h"
#include "cursor-shape-v1-client-protocol.h"
#include "tearing-control-v1-client-protocol.h"
#include "xdg-activation-v1-client-protocol.h"
#include "kde-output-order-v1-client-protocol.h"   /* optional, KWin only */
#include "ext-idle-notify-v1-client-protocol.h"
#include "presentation-time-client-protocol.h"
#include "fifo-v1-client-protocol.h"
#include "commit-timing-v1-client-protocol.h"
#include "pointer-warp-v1-client-protocol.h"
#include "content-type-v1-client-protocol.h"
#include "keyboard-shortcuts-inhibit-unstable-v1-client-protocol.h"
#include "xdg-toplevel-icon-v1-client-protocol.h"
#include "xdg-dialog-v1-client-protocol.h"
#include "alpha-modifier-v1-client-protocol.h"
#include <algorithm>
#include <deque>
#include "linux-dmabuf-unstable-v1-client-protocol.h"
#include "linux-drm-syncobj-v1-client-protocol.h"
#include "xwindow.h"

struct attention;
struct tt_wl_window {
    tt_window *win;
    struct attention *attn;    /* an xdg_activation token on its way for FlashWindow (NULL: none) */
    int attn_requests, attn_sent;   /* test hooks: FlashWindow requests, activate requests made from them */
    struct wl_surface *surface;
    struct xdg_surface *xdg;
    struct xdg_toplevel *top;
    struct zxdg_toplevel_decoration_v1 *deco;
    struct wp_viewport *viewport;
    struct wp_fractional_scale_v1 *fscale;
    struct wl_surface *vk_surface;
    struct wl_subsurface *vk_sub;
    struct wp_viewport *vk_viewport;
    struct wp_tearing_control_v1 *tearing;
    struct wp_linux_drm_syncobj_surface_v1 *syncobj = NULL;   /* explicit sync for other processes' frames on vk_surface */
    int local_presenters = 0;   /* Vulkan surfaces and GL on vk_surface: they own its syncobj object */
    struct dmabuf_fb *content_fb = NULL;   /* linux-dmabuf feedback for vk_surface (frames of other processes) */
    struct wl_buffer *bg;
    int app_w, app_h;       /* client size as the application sees it */
    int surf_w, surf_h;     /* logical size of the surface on screen */
    int vk_x, vk_y, vk_w, vk_h;   /* placement of the scaled client area (letterboxing) */
    int content_x, content_y;     /* the client area's offset in the surface (menu bar, left scroll bar) */
    double scale;
    bool configured, shown, fullscreen, maximized, activated, resizable, decorated;
    int pending_w, pending_h;
    bool pending_fs, pending_max, pending_act;
    uint32_t fs_req = 0;      /* the last set_(un)fullscreen request (fs_seq), 0 none */
    int64_t fs_req_ns = 0;    /* when it was sent (CLOCK_MONOTONIC) */
    struct gdi_buf { struct wl_buffer *b; uint32_t *px; int w, h; size_t size; bool busy, alpha; struct tt_wl_window *owner; } gdi[3];   /* GDI content (tt_wl_present_surface) */
    int gdi_last;           /* the buffer holding the latest frame, -1 none */
    uint32_t *pend;         /* a frame that came while the compositor held all three buffers: committed on the next release */
    int pend_w, pend_h;
    bool pend_alpha;
    RECT pend_damage;       /* what changed since the frame committed last (pend_full: all of it) */
    bool pend_full;
    bool alpha;             /* per-pixel alpha (layered windows): ARGB8888 buffers, premultiplied like GDI's */
    /* layered windows and window regions (tt_wl_set_compose): what a presented frame becomes. c_alpha: the
     * constant alpha (wp_alpha_modifier_v1 when the compositor has it, else multiplied into the pixels);
     * c_key: a colour key (0x00RRGGBB) whose pixels become transparent; c_clip: the window region (buffer
     * pixels); c_pixel_alpha: the content carries premultiplied alpha (UpdateLayeredWindow ULW_ALPHA) */
    int c_alpha;                       /* (the fields here are set in tt_wl_create_toplevel: the struct is calloc'd) */
    bool c_key_on, c_clip_on, c_pixel_alpha;
    uint32_t c_key;
    pixman_region32_t c_clip;
    struct wp_alpha_modifier_surface_v1 *amod;
    struct wl_surface *amod_for;       /* the surface amod was made for (test hook: replace_surface must make a new one) */
    uint32_t amod_sent;                /* the multiplier the compositor has (UINT32_MAX: opaque, none set) */
    int input_rects;                   /* the input region sent last: its rectangle count (-1: the whole surface) */
    bool in_on;                        /* SetWindowRgn: the input region (buffer pixels), sent again for a new surface */
    bool test_replace;                 /* test hook: the next hide gives up the surface (replace_surface) */
    pixman_region32_t in_rgn;
    int opaque_state = -1;  /* opaque region last declared: 1 whole surface, 0 none (ARGB), -1 not yet */
    unsigned opaque_decls;  /* test hook: opaque regions declared on the current surface */
    /* xdg_popup (menus, tooltips): its parent and place relative to it; grabbing popups take the input */
    struct xdg_popup *popup;
    struct tt_wl_window *parent;
    bool is_popup, grab, mapped_parent_fallback;
    uint32_t reposition_token, repositioned_token;   /* the last reposition asked for, and the last one the compositor applied */
    struct wp_content_type_v1 *ctype;   /* content-type-v1: "game" once the window has a swapchain */
    int ctype_value;
    struct zwp_keyboard_shortcuts_inhibitor_v1 *ksi;   /* compositor shortcuts inhibited while fullscreen and focused */
    bool ksi_active;                                   /* the compositor's last word: active or inactive */
    bool ksi_revoked;                                  /* deactivated by the user in this fullscreen session */
    unsigned ksi_revoke_batch;                         /* the event-thread read that brought the deactivation */
    /* xdg-toplevel-icon-v1: the images user32 made (kept for every mapping), the icon object and its
     * buffers (alive until the next icon replaces them), whether this toplevel carries one */
    std::vector<tt_wl_icon_image> *icon_images;
    struct xdg_toplevel_icon_v1 *icon;
    std::vector<struct wl_buffer *> *icon_bufs;
    bool icon_on_top;
    int icon_requests;
    /* owned windows: the owner's toplevel as xdg parent, xdg-dialog-v1 for dialogs and modal windows */
    struct tt_wl_window *owner_ww;
    struct tt_wl_window *parent_sent;    /* the window whose toplevel is this toplevel's parent now, */
    unsigned parent_gen;                 /* as of that window's mapping number parent_gen */
    unsigned map_gen;                    /* this toplevel's mappings so far (a new toplevel each time) */
    struct xdg_dialog_v1 *dialog;
    bool want_dialog, want_modal, modal_sent;
    /* test hooks: every committed GDI frame's damage and the pixel at a probe point */
    int probe_x = -1, probe_y = 0, nframes = 0;
    uint32_t frame_px[64];
    RECT frame_damage[64];
    /* vblank timing (vblank.cpp): one outstanding wp_presentation feedback per surface, and the
     * outputs the toplevel surface is on (wl_surface.enter/leave) */
    struct pres_req *fb_main, *fb_content;
    struct wl_output *out_last;    /* the output entered last and not left since */
    uint32_t out_mask;             /* bit i: on wl.monitors[i] */
    /* commit pacing of the GDI frames on the toplevel surface (pace.cpp); the objects exist only
     * where the compositor has the protocols (and wp_presentation, which the bookkeeping needs) */
    struct wp_fifo_v1 *fifo;
    struct wp_commit_timer_v1 *timer;
    tt_pace pace;
    int pace_waiting;              /* commits sent with a constraint and not resolved yet: still queued in the compositor, or just shown */
    unsigned pace_gen;             /* bumped when the surface is replaced: feedback for the old one no longer counts */
    /* test hook (TITANIA_TEST_HOOKS=1 only, allocated with the first feedback, freed with the window):
     * the last frames (present_ns 0: discarded) */
    struct pace_frame { int64_t commit_ns, present_ns; int flags; } *pace_log;
    unsigned pace_nlog;
    unsigned pace_replaced;        /* toplevel surfaces given up on hide because a frame was still queued */
    uint64_t surf_serial;          /* which toplevel surface this is (a new one per create_surfaces): embedded children compare it */
    int pace_hide_waiting;         /* test hook: pace_waiting as the last hide found it */
    /* a wait_barrier went out on this surface. Weston 15 keeps it for every later commit of the
     * surface whenever such a commit was applied at once (the barrier was clear):
     * weston_surface_apply_state resets fifo_barrier but not fifo_wait. Any later commit, the
     * unmapping one of a hide included, then queues behind the next barrier, which nothing that
     * pace_waiting counts tells (replace_surface) */
    bool pace_wait_sent, pace_hide_wait_sent;
    unsigned pace_stale;           /* test hook: constrained feedback that came for a replaced surface */
};

static struct {
    struct wl_display *display;
    struct wl_registry *registry;
    struct wl_compositor *compositor;
    struct wl_subcompositor *subcompositor;
    struct wl_shm *shm;
    struct wl_seat *seat;
    struct wl_pointer *pointer;
    struct wl_keyboard *keyboard;
    struct xdg_wm_base *wm_base;
    struct zxdg_decoration_manager_v1 *deco_mgr;
    struct wp_viewporter *viewporter;
    struct wp_fractional_scale_manager_v1 *fscale_mgr;
    struct zwp_relative_pointer_manager_v1 *relptr_mgr;
    struct zwp_relative_pointer_v1 *relptr;
    struct zwp_pointer_constraints_v1 *constraints;
    struct zwp_locked_pointer_v1 *locked;
    unsigned batch;                 /* event-thread reads so far (events of one read came together) */
    struct zwp_confined_pointer_v1 *confined;
    struct wl_surface *locked_surface, *confined_surface;   /* what they were made for (replace_surface) */
    struct wp_cursor_shape_manager_v1 *cursor_mgr;
    struct wp_cursor_shape_device_v1 *cursor_dev;
    struct zwp_idle_inhibit_manager_v1 *idle_mgr;
    struct zwp_idle_inhibitor_v1 *idle_inhibitor;
    struct wl_surface *inhibit_surface;
    struct zxdg_output_manager_v1 *xdg_output_mgr;
    struct wp_tearing_control_manager_v1 *tearing_mgr;
    struct wp_alpha_modifier_v1 *alpha_mgr;   /* layered windows' constant alpha without touching the pixels */
    bool allow_tearing;     /* TITANIA_ALLOW_TEARING set (not empty, not "0") and the manager bound */
    struct zwp_linux_dmabuf_v1 *dmabuf;      /* other processes' frames in our windows (xwindow.cpp) */
    struct wp_linux_drm_syncobj_manager_v1 *syncobj_mgr;   /* their explicit synchronisation */
    uint32_t dmabuf_version;                 /* 4: feedback objects instead of modifier events */
    int test_scanout; uint64_t test_scanout_mod;   /* test hook (tt_wl_test_dmabuf_scanout): what counts as scan-out, the list's order */
    struct xdg_activation_v1 *activation;
    struct zwp_text_input_manager_v3 *ti_mgr;
    struct zwp_text_input_v3 *text_input;     /* the input method (imm.cpp) */
    struct wl_data_device_manager *data_device_mgr;
    struct wl_data_device *data_device;      /* the clipboard (selection) */
    struct kde_output_order_v1 *kde_order;   /* KDE-specific: user's primary output */
    struct ext_idle_notifier_v1 *idle_notifier;   /* optional: the seat's input idle/resume (GetLastInputInfo) */
    struct ext_idle_notification_v1 *idle_note;
    struct wp_presentation *presentation;    /* vblank timing (vblank.cpp) */
    struct wp_fifo_manager_v1 *fifo_mgr;     /* commit pacing (pace.cpp) */
    struct wp_commit_timing_manager_v1 *timing_mgr;
    unsigned pace_avail;                     /* TT_PACE_* the compositor advertises (bound only when asked for) */
    bool test_hooks;                         /* TITANIA_TEST_HOOKS=1: keep the pacing frame log */
    unsigned pace_modes;                     /* TITANIA_COMMIT_PACING: what Titania may ask for (default: nothing) */
    bool pace_track;                         /* "track": ask for nothing, but keep the bookkeeping (measurements, tests) */
    clockid_t pres_clock = CLOCK_MONOTONIC;
    char order_first[64], order_pending[64];
    struct xkb_context *xkb;
    struct xkb_keymap *keymap;
    struct xkb_state *xkb_state;
    uint32_t pointer_serial, last_serial, button_serial;
    int buttons_down;                        /* pointer buttons held (a drag can start) */
    /* an interactive move or resize the compositor runs for us (xdg_toplevel.move/resize) */
    struct tt_wl_window *grab_ww;
    bool grab_left;                          /* the compositor took the pointer (wl_pointer.leave) */
    int grab_edges;                          /* 0 move, else the resize edges */
    bool grab_resizing;                      /* a configure with the resizing state came for the resize */
    uint32_t test_serial;                    /* test hooks: serial and edges of the last request */
    int test_edges;
    int test_grabs;
    struct tt_wl_window *pointer_focus, *keyboard_focus;
    int cursor_idc = 32512;
    bool want_lock;
    int repeat_rate, repeat_delay, repeat_fd = -1;
    uint32_t repeat_key;
    tt_monitor monitors[16];
    struct zxdg_output_v1 *xdg_outputs[16];
    int nmonitors;
    pthread_mutex_t lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    pthread_t thread;
    bool ok;
} wl;

void tt_wl_lock(void) { pthread_mutex_lock(&wl.lock); }
static void dmabuf_fb_end(struct dmabuf_fb *f);
void tt_wl_unlock(void) { pthread_mutex_unlock(&wl.lock); }
bool tt_wl_available(void);
static void flush(void) { if (wl.display) wl_display_flush(wl.display); }

/* ------------------------------------------------------------------ outputs */

static int output_index(struct wl_output *o)
{
    for (int i = 0; i < wl.nmonitors; i++) if (wl.monitors[i].output == o) return i;
    return -1;
}
static void out_geometry(void *d, struct wl_output *o, int32_t x, int32_t y, int32_t pw, int32_t ph, int32_t sub, const char *make, const char *model, int32_t tr) {}
static void out_mode(void *d, struct wl_output *o, uint32_t flags, int32_t w, int32_t h, int32_t refresh)
{
    int i = output_index(o);
    if (i < 0 || !(flags & WL_OUTPUT_MODE_CURRENT)) return;
    wl.monitors[i].native_w = w; wl.monitors[i].native_h = h; wl.monitors[i].refresh_mhz = refresh;
    tt_vblank_mode(o, refresh);   /* the vblank counter continues over the mode change */
    if (!wl.monitors[i].logical_w) { wl.monitors[i].logical_w = w; wl.monitors[i].logical_h = h; }
}
static void out_done(void *d, struct wl_output *o) { tt_user_on_monitors_changed(); }
static void out_scale(void *d, struct wl_output *o, int32_t s) { int i = output_index(o); if (i >= 0 && wl.monitors[i].scale < 1.01) wl.monitors[i].scale = s; }
static void apply_primary(void);
static void out_name(void *d, struct wl_output *o, const char *n) { int i = output_index(o); if (i >= 0) { snprintf(wl.monitors[i].name, sizeof wl.monitors[i].name, "%s", n); apply_primary(); } }
static void out_desc(void *d, struct wl_output *o, const char *n) {}
static const struct wl_output_listener output_listener = { out_geometry, out_mode, out_done, out_scale, out_name, out_desc };

static void xo_pos(void *d, struct zxdg_output_v1 *x, int32_t px, int32_t py) { tt_monitor *m = ((tt_monitor*)d); m->x = px; m->y = py; }
static void xo_size(void *d, struct zxdg_output_v1 *x, int32_t w, int32_t h)
{
    tt_monitor *m = ((tt_monitor*)d); m->logical_w = w; m->logical_h = h;
    if (m->native_w && w) m->scale = (double)m->native_w / w;
}
static void xo_done(void *d, struct zxdg_output_v1 *x) {}
static void xo_name(void *d, struct zxdg_output_v1 *x, const char *n) {}
static void xo_desc(void *d, struct zxdg_output_v1 *x, const char *n) {}
static const struct zxdg_output_v1_listener xdg_output_listener = { xo_pos, xo_size, xo_done, xo_name, xo_desc };

static void add_output(struct wl_output *o)
{
    if (wl.nmonitors >= 16) return;
    tt_monitor *m = &wl.monitors[wl.nmonitors];
    memset(m, 0, sizeof *m);
    m->output = o; m->scale = 1.0;
    m->primary = wl.nmonitors == 0;   /* Wayland has no primary output: first one wins (KDE: see docs) */
    char dev[32]; snprintf(dev, sizeof dev, "\\\\.\\DISPLAY%d", wl.nmonitors + 1);
    for (int i = 0; i < 32; i++) m->device[i] = (WCHAR)dev[i];
    wl_output_add_listener(o, &output_listener, NULL);
    if (wl.xdg_output_mgr) {
        wl.xdg_outputs[wl.nmonitors] = zxdg_output_manager_v1_get_xdg_output(wl.xdg_output_mgr, o);
        zxdg_output_v1_add_listener(wl.xdg_outputs[wl.nmonitors], &xdg_output_listener, m);
    }
    wl.nmonitors++;
    tt_vblank_mode(o, 0);   /* its vblank counter starts now; the mode event sets the rate */
}

int tt_wl_monitor_count(void) { tt_wl_available(); return wl.nmonitors ? wl.nmonitors : 1; }
tt_monitor *tt_wl_monitor(int i)
{
    static tt_monitor headless = { "HEADLESS-1", { '\\', '\\', '.', '\\', 'D', 'I', 'S', 'P', 'L', 'A', 'Y', '1', 0 }, 0, 0, 1920, 1080, 1920, 1080, 60000, 1.0, 0, 0, true, NULL };
    tt_wl_available();
    if (!wl.nmonitors) return &headless;
    if (i < 0 || i >= wl.nmonitors) i = 0;
    return &wl.monitors[i];
}

/* ------------------------------------------------------------------ vblank timing (vblank.cpp) */

/* wp_presentation feedback: one outstanding request per surface. The toplevel surface asks with
 * each commit Titania makes; the content subsurface (committed by the Vulkan WSI, EGL or Titania)
 * asks again whenever the previous request completes, so a presenting game keeps the vblank
 * timing phase-locked. A request ends with presented or discarded (also when its surface goes):
 * the listener frees it, the window struct is never freed (see tt_wl_destroy). */
struct pres_req { struct tt_wl_window *ww; bool content; struct wl_output *out; };
static void pres_request(struct tt_wl_window *ww, bool content);
static void pres_clock_id(void *d, struct wp_presentation *p, uint32_t clk) { (void)d; (void)p; wl.pres_clock = (clockid_t)clk; }
static const struct wp_presentation_listener pres_listener = { pres_clock_id };
static void fb_sync_output(void *d, struct wp_presentation_feedback *f, struct wl_output *o) { (void)f; ((pres_req *)d)->out = o; }
static void fb_finish(pres_req *r, struct wp_presentation_feedback *f)
{
    wp_presentation_feedback_destroy(f);
    tt_wl_lock();
    struct tt_wl_window *ww = r->ww;
    if (r->content) {
        if (ww->fb_content == r) ww->fb_content = NULL;
        if (ww->vk_surface) pres_request(ww, true);
    } else if (ww->fb_main == r) ww->fb_main = NULL;
    tt_wl_unlock();
    delete r;
}
/* a presented event: its time on CLOCK_MONOTONIC, taken as the vblank of the output it names */
static int64_t fb_report(struct tt_wl_window *ww, struct wl_output *out, uint32_t sec_hi, uint32_t sec_lo, uint32_t nsec,
                         uint32_t refresh, uint32_t seq_hi, uint32_t seq_lo, uint32_t flags)
{
    int64_t ns = (int64_t)(((uint64_t)sec_hi << 32) | sec_lo) * 1000000000 + nsec;
    if (wl.pres_clock != CLOCK_MONOTONIC) {   /* another clock (CLOCK_MONOTONIC_RAW, ...): shift by the clocks' offset now */
        struct timespec a, b;
        clock_gettime(wl.pres_clock, &a); clock_gettime(CLOCK_MONOTONIC, &b);
        ns += ((int64_t)b.tv_sec - a.tv_sec) * 1000000000 + (b.tv_nsec - a.tv_nsec);
    }
    tt_wl_lock();
    /* the output the frame was shown on, when it is one of ours (not one beyond the 16 monitors
     * kept, nor another library's wl_output binding): else the output the window is on */
    struct wl_output *o = out && output_index(out) >= 0 ? out : ww->out_last;
    if (!o && wl.nmonitors) o = (struct wl_output *)wl.monitors[0].output;
    tt_wl_unlock();
    if (o) tt_vblank_feedback(o, ns, refresh, ((uint64_t)seq_hi << 32) | seq_lo, flags & WP_PRESENTATION_FEEDBACK_KIND_VSYNC);
    return ns;
}
static void fb_presented(void *d, struct wp_presentation_feedback *f, uint32_t sec_hi, uint32_t sec_lo, uint32_t nsec,
                         uint32_t refresh, uint32_t seq_hi, uint32_t seq_lo, uint32_t flags)
{
    pres_req *r = (pres_req *)d;
    fb_report(r->ww, r->out, sec_hi, sec_lo, nsec, refresh, seq_hi, seq_lo, flags);
    fb_finish(r, f);
}
static void fb_discarded(void *d, struct wp_presentation_feedback *f) { fb_finish((pres_req *)d, f); }
static const struct wp_presentation_feedback_listener fb_listener = { fb_sync_output, fb_presented, fb_discarded };
/* under the lock, before the commit it is for */
static void pres_request(struct tt_wl_window *ww, bool content)
{
    struct wl_surface *s = content ? ww->vk_surface : ww->surface;
    pres_req *&cur = content ? ww->fb_content : ww->fb_main;
    if (!wl.presentation || !s || cur) return;
    cur = new pres_req{ ww, content, NULL };
    wp_presentation_feedback_add_listener(wp_presentation_feedback(wl.presentation, s), &fb_listener, cur);
}

/* ------------------------------------------------------------------ commit pacing (pace.cpp) */

/* Each GDI frame committed on a toplevel that has a wp_fifo_v1 or wp_commit_timer_v1 carries its
 * own wp_presentation feedback (it also anchors the vblank grid), so pace.cpp knows what is not on
 * screen yet. The request outlives the window like pres_req does. */
struct pace_req { struct tt_wl_window *ww; uint32_t epoch, gen; int64_t commit_ns; int flags; struct wl_output *out; };
static void pace_done(pace_req *r, struct wp_presentation_feedback *f, int64_t present_ns)
{
    wp_presentation_feedback_destroy(f);
    tt_wl_lock();
    struct tt_wl_window *ww = r->ww;
    tt_pace_resolved(&ww->pace, r->epoch, present_ns != 0);
    if (r->flags && r->gen != ww->pace_gen) ww->pace_stale++;   /* its surface is gone: nothing of it is queued */
    else if (r->flags && ww->pace_waiting > 0) ww->pace_waiting--;
    /* (not after tt_wl_destroy, which freed the log: the surface is gone then) */
    if (!ww->pace_log && wl.test_hooks && ww->surface) ww->pace_log = (tt_wl_window::pace_frame *)calloc(256, sizeof *ww->pace_log);
    if (ww->pace_log) ww->pace_log[ww->pace_nlog++ % 256] = { r->commit_ns, present_ns, r->flags };
    tt_wl_unlock();
    delete r;
}
static void pace_sync_output(void *d, struct wp_presentation_feedback *f, struct wl_output *o) { (void)f; ((pace_req *)d)->out = o; }
static void pace_presented(void *d, struct wp_presentation_feedback *f, uint32_t sec_hi, uint32_t sec_lo, uint32_t nsec,
                           uint32_t refresh, uint32_t seq_hi, uint32_t seq_lo, uint32_t flags)
{
    pace_req *r = (pace_req *)d;
    int64_t ns = fb_report(r->ww, r->out, sec_hi, sec_lo, nsec, refresh, seq_hi, seq_lo, flags);
    pace_done(r, f, ns ? ns : 1);
}
static void pace_discarded(void *d, struct wp_presentation_feedback *f) { pace_done((pace_req *)d, f, 0); }
static const struct wp_presentation_feedback_listener pace_listener = { pace_sync_output, pace_presented, pace_discarded };
/* under the lock, right before the commit of a GDI frame: false when this surface is not paced
 * (no protocol objects; the caller then asks for the plain vblank feedback) */
static bool pace_commit(struct tt_wl_window *ww)
{
    if (!ww->fifo && !ww->timer) return false;
    unsigned modes = wl.pace_modes & ((ww->fifo ? TT_PACE_FIFO : 0) | (ww->timer ? TT_PACE_TIME : 0));
    if (!modes && !wl.pace_track) return false;
    int mon = ww->out_last ? output_index(ww->out_last) : -1;
    int64_t now = tt_vblank_now();
    tt_vblank_info v;
    tt_vblank_query(mon < 0 ? 0 : mon, now, &v);
    tt_pace_plan plan;
    /* a surface on no output is not being shown: nothing to queue behind */
    tt_pace_commit(&ww->pace, now, v.period_ns, v.last_ns + v.period_ns, v.anchored, mon < 0 ? 0 : modes, &plan);
    if (ww->fifo && (modes & TT_PACE_FIFO)) {
        wp_fifo_v1_set_barrier(ww->fifo);
        if (plan.wait) { wp_fifo_v1_wait_barrier(ww->fifo); ww->pace_wait_sent = true; }
    }
    if (ww->timer && plan.target_ns) {
        int64_t t = plan.target_ns;
        if (wl.pres_clock != CLOCK_MONOTONIC) {   /* the compositor's clock: shift by the clocks' offset now */
            struct timespec a, b;
            clock_gettime(wl.pres_clock, &a); clock_gettime(CLOCK_MONOTONIC, &b);
            t += ((int64_t)a.tv_sec - b.tv_sec) * 1000000000 + (a.tv_nsec - b.tv_nsec);
        }
        if (t > 0) wp_commit_timer_v1_set_timestamp(ww->timer, (uint32_t)((uint64_t)(t / 1000000000) >> 32), (uint32_t)(t / 1000000000), (uint32_t)(t % 1000000000));
        else plan.target_ns = 0;
    }
    bool waits = plan.wait && ww->fifo && (modes & TT_PACE_FIFO);
    pace_req *r = new pace_req{ ww, plan.epoch, ww->pace_gen, now, (waits ? 1 : 0) | (plan.target_ns ? 2 : 0), NULL };
    if (r->flags) ww->pace_waiting++;
    wp_presentation_feedback_add_listener(wp_presentation_feedback(wl.presentation, ww->surface), &pace_listener, r);
    return true;
}
/* under the lock: the pacing objects of a new toplevel surface */
static void pace_attach(struct tt_wl_window *ww)
{
    if (!wl.presentation) return;
    if (wl.fifo_mgr && ((wl.pace_modes & TT_PACE_FIFO) || wl.pace_track)) ww->fifo = wp_fifo_manager_v1_get_fifo(wl.fifo_mgr, ww->surface);
    if (wl.timing_mgr && ((wl.pace_modes & TT_PACE_TIME) || wl.pace_track)) ww->timer = wp_commit_timing_manager_v1_get_timer(wl.timing_mgr, ww->surface);
}
static void pace_detach(struct tt_wl_window *ww)
{
    if (ww->fifo) wp_fifo_v1_destroy(ww->fifo);
    if (ww->timer) wp_commit_timer_v1_destroy(ww->timer);
    ww->fifo = NULL; ww->timer = NULL;
}
/* test hook. op 0: out = { TT_PACE_* in use on this window, commits, waits, timestamps, presented,
 * discarded, outstanding, TT_PACE_* the compositor has (with wp_presentation), TT_PACE_* managers
 * bound, toplevel surfaces replaced on hide, state (1 shown, 2 configured, 4 role objects, 8 content
 * subsurface, 16 decoration object, 32 pointer focus, 64 keyboard focus), commits waiting now, opaque regions declared on this surface,
 * made for this surface (1 confinement, 2 idle inhibitor, 4 pointer lock), commits waiting as the
 * last hide found them, constrained feedback for a replaced surface, whether the last hide found a
 * wait_barrier sent on its surface }; op 2: send a request that is a protocol error; op 3: the next hide
 * gives up the surface as if a paced frame were still queued (replace_surface); op 1: the frames
 * resolved since the last call, oldest first, three values each (commit ns, present ns or 0 for discarded, flags: 1 waited, 2 timestamp); returns the
 * number of values written, -1 on misuse */
int tt_wl_test_pace(struct tt_wl_window *ww, int op, int64_t *out, int max)
{
    if (!ww || !out || max < 0 || op < 0 || op > 3) return -1;
    tt_wl_lock();
    int n = 0;
    if (op == 3) { ww->test_replace = true; tt_wl_unlock(); return 0; }   /* the next hide replaces the surface */
    if (op == 2) {   /* a protocol error on purpose (a second role for the toplevel surface): the process must end */
        /* (a sync first: its reply comes in the same batch as the error and is still queued when
         * the error is dispatched, which is what made the event thread spin) */
        if (ww->surface && wl.wm_base) { wl_display_sync(wl.display); xdg_wm_base_get_xdg_surface(wl.wm_base, ww->surface); n = 0; } else n = -1;
        tt_wl_unlock();
        flush();
        return n;
    }
    if (op == 0) {
        const tt_pace &p = ww->pace;
        int64_t v[17] = { (int64_t)(wl.pace_modes & ((ww->fifo ? TT_PACE_FIFO : 0) | (ww->timer ? TT_PACE_TIME : 0))), (int64_t)p.commits, (int64_t)p.waits,
                         (int64_t)p.stamps, (int64_t)p.presented, (int64_t)p.discarded, p.outstanding,
                         (int64_t)(wl.presentation ? wl.pace_avail : 0),
                         (int64_t)((wl.fifo_mgr ? TT_PACE_FIFO : 0) | (wl.timing_mgr ? TT_PACE_TIME : 0)), (int64_t)ww->pace_replaced,
                         (int64_t)((ww->shown ? 1 : 0) | (ww->configured ? 2 : 0) | (ww->xdg && ww->top ? 4 : 0) | (ww->vk_sub ? 8 : 0) | (ww->deco ? 16 : 0) |
                                   (wl.pointer_focus == ww ? 32 : 0) | (wl.keyboard_focus == ww ? 64 : 0)),
                         ww->pace_waiting, (int64_t)ww->opaque_decls,
                         (int64_t)((wl.confined && wl.confined_surface && wl.confined_surface == ww->surface ? 1 : 0) |
                                   (wl.idle_inhibitor && wl.inhibit_surface && wl.inhibit_surface == ww->surface ? 2 : 0) |
                                   (wl.locked && wl.locked_surface && (wl.locked_surface == ww->surface || wl.locked_surface == ww->vk_surface) ? 4 : 0)),
                         ww->pace_hide_waiting, (int64_t)ww->pace_stale, (int64_t)ww->pace_hide_wait_sent };
        for (; n < 17 && n < max; n++) out[n] = v[n];
    } else {
        unsigned have = !ww->pace_log ? 0 : ww->pace_nlog < 256 ? ww->pace_nlog : 256, take = (unsigned)max / 3 < have ? (unsigned)max / 3 : have;
        for (unsigned i = 0; i < take; i++) {
            const auto &e = ww->pace_log[(ww->pace_nlog - have + i) % 256];
            out[n++] = e.commit_ns; out[n++] = e.present_ns; out[n++] = e.flags;
        }
        /* what was read is gone; what did not fit stays */
        if (take == have) ww->pace_nlog = 0;
        else {
            std::vector<tt_wl_window::pace_frame> rest(have - take);
            for (unsigned i = 0; i < have - take; i++) rest[i] = ww->pace_log[(ww->pace_nlog - have + take + i) % 256];
            for (unsigned i = 0; i < have - take; i++) ww->pace_log[i] = rest[i];
            ww->pace_nlog = have - take;
        }
    }
    tt_wl_unlock();
    return n;
}

/* which outputs the toplevel surface is on */
static void surf_enter(void *d, struct wl_surface *s, struct wl_output *o)
{
    struct tt_wl_window *ww = (tt_wl_window *)d;
    tt_wl_lock();
    int i = ww && s == ww->surface ? output_index(o) : -1;   /* not a surface given up on hide (replace_surface: no window) */
    if (i >= 0) { ww->out_mask |= 1u << i; ww->out_last = o; }
    tt_wl_unlock();
}
static void surf_leave(void *d, struct wl_surface *s, struct wl_output *o)
{
    struct tt_wl_window *ww = (tt_wl_window *)d;
    tt_wl_lock();
    if (!ww || s != ww->surface) { tt_wl_unlock(); return; }
    int i = output_index(o);
    if (i >= 0) ww->out_mask &= ~(1u << i);
    if (ww->out_last == o) {
        ww->out_last = NULL;
        for (int k = 0; k < wl.nmonitors; k++) if (ww->out_mask & (1u << k)) { ww->out_last = (struct wl_output *)wl.monitors[k].output; break; }
    }
    tt_wl_unlock();
}
static void surf_scale(void *d, struct wl_surface *s, int32_t f) {}
static void surf_transform(void *d, struct wl_surface *s, uint32_t t) {}
static const struct wl_surface_listener surface_listener = { surf_enter, surf_leave, surf_scale, surf_transform };

int tt_wl_window_monitor(struct tt_wl_window *ww)
{
    if (!ww || !wl.ok) return -1;
    tt_wl_lock();
    int i = ww->out_last ? output_index(ww->out_last) : -1;
    tt_wl_unlock();
    return i;
}
int tt_wl_focus_monitor(void)
{
    if (!tt_wl_available()) return -1;
    tt_wl_lock();
    struct tt_wl_window *ww = wl.keyboard_focus;
    int i = ww && ww->out_last ? output_index(ww->out_last) : -1;
    if (i < 0 && ww && ww->fullscreen && ww->win) i = ww->win->fs_monitor;
    tt_wl_unlock();
    return i;
}

/* ------------------------------------------------------------------ shm background buffer */

static struct wl_buffer *solid_buffer(uint32_t argb, int w, int h)
{
    int stride = w * 4, size = stride * h;
    int fd = memfd_create("titania-bg", MFD_CLOEXEC);
    if (fd < 0 || ftruncate(fd, size) < 0) { if (fd >= 0) close(fd); return NULL; }
    uint32_t *px = ((uint32_t*)mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
    for (int i = 0; i < w * h; i++) px[i] = argb;
    munmap(px, size);
    struct wl_shm_pool *pool = wl_shm_create_pool(wl.shm, fd, size);
    struct wl_buffer *b = wl_shm_pool_create_buffer(pool, 0, w, h, stride, WL_SHM_FORMAT_XRGB8888);
    wl_shm_pool_destroy(pool);
    close(fd);
    return b;
}

/* Declare the opaque region whenever buffers switch between XRGB and ARGB: compositors (Weston)
 * recompute a surface's opacity only when its size or opaque region changes, so an ARGB buffer
 * replacing an opaque one of the same size would otherwise keep being drawn opaque. */
static void declare_opaque(struct tt_wl_window *ww, bool alpha)
{
    int want = alpha ? 0 : 1;
    if (ww->opaque_state == want || !ww->surface) return;
    ww->opaque_state = want;
    ww->opaque_decls++;
    if (alpha) { wl_surface_set_opaque_region(ww->surface, NULL); return; }
    struct wl_region *r = wl_compositor_create_region(wl.compositor);
    wl_region_add(r, 0, 0, INT32_MAX, INT32_MAX);
    wl_surface_set_opaque_region(ww->surface, r);
    wl_region_destroy(r);
}

static void apply_alpha_modifier(struct tt_wl_window *ww);
static void attach_background(struct tt_wl_window *ww)
{
    if (!ww->surface || ww->surf_w <= 0 || ww->surf_h <= 0) return;
    if (ww->gdi_last >= 0 && ww->gdi[ww->gdi_last].b) {   /* what GDI drew last, scaled to the surface */
        declare_opaque(ww, ww->gdi[ww->gdi_last].alpha);
        apply_alpha_modifier(ww);
        wl_surface_attach(ww->surface, ww->gdi[ww->gdi_last].b, 0, 0);
        if (ww->viewport) wp_viewport_set_destination(ww->viewport, ww->surf_w, ww->surf_h);
        wl_surface_damage_buffer(ww->surface, 0, 0, INT32_MAX, INT32_MAX);
        return;
    }
    declare_opaque(ww, false);
    if (wl.viewporter) {
        if (!ww->bg) ww->bg = solid_buffer(0xFF000000, 1, 1);
        wl_surface_attach(ww->surface, ww->bg, 0, 0);
        wp_viewport_set_destination(ww->viewport, ww->surf_w, ww->surf_h);
    } else {
        if (ww->bg) wl_buffer_destroy(ww->bg);
        ww->bg = solid_buffer(0xFF000000, ww->surf_w, ww->surf_h);
        wl_surface_attach(ww->surface, ww->bg, 0, 0);
    }
    wl_surface_damage_buffer(ww->surface, 0, 0, INT32_MAX, INT32_MAX);
}

/* GDI window content: copied into one of three shm buffers (a free one: the compositor releases
 * them) and committed with its damage */
static void gdi_buf_free(tt_wl_window::gdi_buf *g)
{
    if (g->b) wl_buffer_destroy(g->b);
    if (g->px) munmap(g->px, g->size);
    struct tt_wl_window *owner = g->owner;
    memset(g, 0, sizeof *g);
    g->owner = owner;
}
static bool gdi_buf_create(tt_wl_window::gdi_buf *g, int w, int h, bool alpha);
/* commit a buffer holding a frame with its damage (NULL: all of it) */
/* a frame as a layered window or a window with a region shows it: colour key and region outside become
 * transparent, the constant alpha is multiplied in when the compositor cannot do it (premultiplied ARGB,
 * as Windows composes it); content without per-pixel alpha counts as opaque */
/* a layered window's constant alpha goes with the next commit (wp_alpha_modifier_v1). Under the lock. */
static void apply_alpha_modifier(struct tt_wl_window *ww)
{
    if (!wl.alpha_mgr || !ww->surface) return;
    uint32_t want = ww->c_alpha >= 255 ? UINT32_MAX : (uint32_t)(((uint64_t)ww->c_alpha * UINT32_MAX) / 255);
    if (want == ww->amod_sent || (!ww->amod && want == UINT32_MAX)) return;
    if (!ww->amod) { ww->amod = wp_alpha_modifier_v1_get_surface(wl.alpha_mgr, ww->surface); ww->amod_for = ww->surface; }
    wp_alpha_modifier_surface_v1_set_multiplier(ww->amod, want);
    ww->amod_sent = want;
}
static void compose_frame(struct tt_wl_window *ww, uint32_t *px, int w, int h)
{
    if (!ww->alpha) return;
    uint32_t ca = ww->c_alpha < 255 && !wl.alpha_mgr ? (uint32_t)ww->c_alpha : 255;
    if (ca == 255 && ww->c_pixel_alpha && !ww->c_key_on && !ww->c_clip_on) return;   /* UpdateLayeredWindow's pixels as they are */
    int nb = 0;
    pixman_box32_t *bx = ww->c_clip_on ? pixman_region32_rectangles(&ww->c_clip, &nb) : nullptr;
    int bi = 0;
    for (int y = 0; y < h; y++) {
        uint32_t *row = px + (size_t)y * w;
        for (int x = 0; x < w; x++) {
            uint32_t p = row[x];
            if (ww->c_key_on && (p & 0xFFFFFF) == ww->c_key) { row[x] = 0; continue; }
            if (!ww->c_pixel_alpha) p |= 0xFF000000u;
            if (ca < 255) {
                uint32_t a = (p >> 24) * ca, r = ((p >> 16) & 0xFF) * ca, g = ((p >> 8) & 0xFF) * ca, b = (p & 0xFF) * ca;
                p = ((a + 127) / 255) << 24 | ((r + 127) / 255) << 16 | ((g + 127) / 255) << 8 | (b + 127) / 255;
            }
            row[x] = p;
        }
        if (ww->c_clip_on) {   /* the region's bands (y-x banded rectangles): everything outside the spans of row y goes */
            while (bi < nb && bx[bi].y2 <= y) bi++;
            int x0 = 0;
            for (int k = bi; k < nb && bx[k].y1 <= y; k++) {
                if (bx[k].y2 <= y) continue;
                int a = std::max(0, std::min(w, (int)bx[k].x1)), b = std::max(0, std::min(w, (int)bx[k].x2));
                if (a > x0) memset(row + x0, 0, (size_t)(a - x0) * 4);
                if (b > x0) x0 = b;
            }
            if (x0 < w) memset(row + x0, 0, (size_t)(w - x0) * 4);
        }
    }
}
static void gdi_commit(struct tt_wl_window *ww, tt_wl_window::gdi_buf *g, const RECT *damage)
{
    g->busy = true;
    declare_opaque(ww, g->alpha);
    apply_alpha_modifier(ww);
    wl_surface_attach(ww->surface, g->b, 0, 0);
    if (ww->viewport) wp_viewport_set_destination(ww->viewport, ww->surf_w, ww->surf_h);
    if (damage && (ww->surf_w == g->w && ww->surf_h == g->h)) wl_surface_damage_buffer(ww->surface, damage->left, damage->top, damage->right - damage->left, damage->bottom - damage->top);
    else wl_surface_damage_buffer(ww->surface, 0, 0, INT32_MAX, INT32_MAX);
    if (!pace_commit(ww)) pres_request(ww, false);
    wl_surface_commit(ww->surface);
    if (ww->probe_x >= 0) {
        int i = ww->nframes++;
        if (i < 64) {
            ww->frame_px[i] = ww->probe_x < g->w && ww->probe_y < g->h ? g->px[(size_t)ww->probe_y * g->w + ww->probe_x] & 0xFFFFFF : 0xFFFFFFFF;
            ww->frame_damage[i] = damage ? *damage : RECT{ 0, 0, g->w, g->h };
        }
    }
    tt_milestone(TT_MS_FRAME_GDI, "frame (GDI)");
}
/* the compositor gave a buffer back: a frame that found no free buffer goes out now. Compositors may
 * hold several buffers at once (KWin keeps them until it has drawn its next frame); such a frame used
 * to be dropped, and the window showed stale content until something else repainted it (Inno
 * Setup's wizard pages after Next stayed white or half-drawn on KWin). */
static void gdi_buf_release(void *d, struct wl_buffer *b)
{
    (void)b;
    tt_wl_window::gdi_buf *g = (tt_wl_window::gdi_buf *)d;
    tt_wl_lock();
    g->busy = false;
    struct tt_wl_window *ww = g->owner;
    bool sent = false;
    if (ww && ww->pend) {
        if (g->w != ww->pend_w || g->h != ww->pend_h || g->alpha != ww->pend_alpha) { gdi_buf_free(g); gdi_buf_create(g, ww->pend_w, ww->pend_h, ww->pend_alpha); }
        if (g->b) {
            memcpy(g->px, ww->pend, (size_t)g->w * g->h * 4);
            compose_frame(ww, g->px, g->w, g->h);
            free(ww->pend); ww->pend = NULL;
            ww->gdi_last = (int)(g - ww->gdi);
            if (ww->configured && ww->shown && ww->surface) { gdi_commit(ww, g, ww->pend_full ? NULL : &ww->pend_damage); sent = true; }
        }
    }
    tt_wl_unlock();
    if (sent) flush();
}
static const struct wl_buffer_listener gdi_buf_listener = { gdi_buf_release };
static bool gdi_buf_create(tt_wl_window::gdi_buf *g, int w, int h, bool alpha)
{
    size_t size = (size_t)w * h * 4;
    int fd = memfd_create("titania-gdi", MFD_CLOEXEC);
    if (fd < 0 || ftruncate(fd, (off_t)size) < 0) { if (fd >= 0) close(fd); return false; }
    void *px = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (px == MAP_FAILED) { close(fd); return false; }
    struct wl_shm_pool *pool = wl_shm_create_pool(wl.shm, fd, (int32_t)size);
    g->b = wl_shm_pool_create_buffer(pool, 0, w, h, w * 4, alpha ? WL_SHM_FORMAT_ARGB8888 : WL_SHM_FORMAT_XRGB8888);
    wl_shm_pool_destroy(pool);
    close(fd);
    g->px = (uint32_t *)px; g->w = w; g->h = h; g->size = size; g->busy = false; g->alpha = alpha;
    wl_buffer_add_listener(g->b, &gdi_buf_listener, g);
    return true;
}
/* test hooks (TITANIA_TEST_HOOKS=1, user32's TitaniaWlTestHold/TitaniaWlFramePixel): hold = the
 * compositor keeps every GDI buffer; letting go releases them as wl_buffer.release would */
bool tt_wl_test_hold(struct tt_wl_window *ww, bool hold)
{
    if (!ww || !wl.ok || !ww->surface) return false;
    if (hold) { tt_wl_lock(); for (int i = 0; i < 3; i++) ww->gdi[i].busy = true; tt_wl_unlock(); }
    else for (int i = 0; i < 3; i++) gdi_buf_release(&ww->gdi[i], ww->gdi[i].b);
    return true;
}
/* a pixel of the frame committed last (0xFFFFFFFF: none) */
uint32_t tt_wl_test_frame_pixel(struct tt_wl_window *ww, int x, int y)
{
    uint32_t r = 0xFFFFFFFF;
    if (!ww) return r;
    tt_wl_lock();
    if (ww->gdi_last >= 0) { tt_wl_window::gdi_buf *g = &ww->gdi[ww->gdi_last]; if (g->px && x >= 0 && y >= 0 && x < g->w && y < g->h) r = g->px[(size_t)y * g->w + x] & 0xFFFFFF; }
    tt_wl_unlock();
    return r;
}
/* the frames committed since the last call (their probe pixels and damage); x >= 0 moves the probe */
int tt_wl_test_shown(struct tt_wl_window *ww) { tt_wl_lock(); int r = ww->shown ? 1 : 0; tt_wl_unlock(); return r; }
int tt_wl_test_frames(struct tt_wl_window *ww, int x, int y, uint32_t *px, RECT *damage, int max)
{
    if (!ww) return -1;
    tt_wl_lock();
    int n = ww->nframes;
    for (int i = 0; i < n && i < max && i < 64; i++) { if (px) px[i] = ww->frame_px[i]; if (damage) damage[i] = ww->frame_damage[i]; }
    ww->nframes = 0;
    if (x >= 0) { ww->probe_x = x; ww->probe_y = y; }
    tt_wl_unlock();
    return n;
}
/* test hooks: pointer input through the compositor itself, as a mouse would send it: KWin's
 * org_kde_kwin_fake_input on a connection of its own (another client). Its seat gains a pointer while
 * the device exists (KWin's virtual backend has none). op 0: absolute motion (compositor
 * coordinates), 1: relative motion, 2/3: left button down/up. false: no such global. Only the request
 * opcodes and signatures are needed, so the interface is spelled out here (requests 0-9 of v3). */
static const struct wl_message fake_input_requests[] = {
    { "authenticate", "ss", NULL }, { "pointer_motion", "ff", NULL }, { "button", "uu", NULL }, { "axis", "uf", NULL },
    { "touch_down", "2uff", NULL }, { "touch_motion", "2uff", NULL }, { "touch_up", "2u", NULL }, { "touch_cancel", "2", NULL },
    { "touch_frame", "2", NULL }, { "pointer_motion_absolute", "3ff", NULL } };
static const struct wl_interface fake_input_interface = { "org_kde_kwin_fake_input", 3, 10, fake_input_requests, 0, NULL };
static struct { struct wl_display *d; struct wl_proxy *fi; bool tried; } fake;
static void fake_global(void *d, struct wl_registry *r, uint32_t name, const char *iface, uint32_t v)
{
    (void)d;
    if (!strcmp(iface, fake_input_interface.name) && v >= 3) fake.fi = (struct wl_proxy *)wl_registry_bind(r, name, &fake_input_interface, 3);
}
static void fake_global_remove(void *d, struct wl_registry *r, uint32_t name) { (void)d; (void)r; (void)name; }
static const struct wl_registry_listener fake_registry_listener = { fake_global, fake_global_remove };
bool tt_wl_test_fake_pointer(int op, double x, double y)
{
    if (!tt_wl_available()) return false;
    tt_wl_lock();
    if (!fake.tried) {
        fake.tried = true;
        if ((fake.d = wl_display_connect(NULL))) {
            struct wl_registry *r = wl_display_get_registry(fake.d);
            wl_registry_add_listener(r, &fake_registry_listener, NULL);
            wl_display_roundtrip(fake.d);
            if (fake.fi) wl_proxy_marshal_flags(fake.fi, 0, NULL, 3, 0, "titania-tests", "pointer input for the Wayland tests");
        }
    }
    bool ok = fake.fi != NULL && op >= 0 && op <= 3;
    if (ok) {
        if (op == 0) wl_proxy_marshal_flags(fake.fi, 9, NULL, 3, 0, wl_fixed_from_double(x), wl_fixed_from_double(y));
        else if (op == 1) wl_proxy_marshal_flags(fake.fi, 1, NULL, 3, 0, wl_fixed_from_double(x), wl_fixed_from_double(y));
        else wl_proxy_marshal_flags(fake.fi, 2, NULL, 3, 0, 0x110 /* BTN_LEFT */, op == 2 ? 1u : 0u);
        ok = wl_display_roundtrip(fake.d) >= 0;
    }
    tt_wl_unlock();
    return ok;
}
void tt_wl_set_alpha(struct tt_wl_window *ww, bool on) { if (ww) ww->alpha = on; }
/* layered windows (SetLayeredWindowAttributes, UpdateLayeredWindow) and window regions: see compose_frame.
 * key: COLORREF, or ~0u for none; clip: buffer pixels, NULL for none. The next presented frame shows it. */
void tt_wl_set_compose(struct tt_wl_window *ww, int const_alpha, uint32_t key, const pixman_region32_t *clip, bool pixel_alpha)
{
    if (!ww) return;
    tt_wl_lock();
    ww->c_alpha = const_alpha < 0 ? 0 : const_alpha > 255 ? 255 : const_alpha;
    ww->c_key_on = key != ~0u;
    ww->c_key = ((key & 0xFF) << 16) | (key & 0xFF00) | ((key >> 16) & 0xFF);
    if (ww->c_clip_on) pixman_region32_fini(&ww->c_clip);
    ww->c_clip_on = clip != nullptr;
    if (clip) { pixman_region32_init(&ww->c_clip); pixman_region32_copy(&ww->c_clip, (pixman_region32_t *)clip); }
    ww->c_pixel_alpha = pixel_alpha;
    ww->alpha = pixel_alpha || ww->c_key_on || ww->c_clip_on || (ww->c_alpha < 255 && !wl.alpha_mgr);
    tt_wl_unlock();
}
/* SetLayeredWindowAttributes changing only the constant alpha: when the compositor applies it
 * (wp_alpha_modifier_v1) and the surface shows a frame, a commit with the new multiplier is all it takes,
 * no repaint (Windows does not repaint either). false: the pixels must be composed again. */
bool tt_wl_commit_alpha(struct tt_wl_window *ww)
{
    if (!ww || !wl.ok || !wl.alpha_mgr) return false;
    tt_wl_lock();
    bool done = ww->surface && ww->configured && ww->gdi_last >= 0 && ww->gdi[ww->gdi_last].b;
    if (done) {
        uint32_t before = ww->amod_sent;
        apply_alpha_modifier(ww);
        if (ww->amod_sent != before) wl_surface_commit(ww->surface);
    }
    tt_wl_unlock();
    if (done) flush();
    return done;
}
/* SetWindowRgn: where the window takes pointer input (buffer pixels; NULL: everywhere). Under the lock. */
static void send_input_region(struct tt_wl_window *ww)
{
    if (!ww->surface || ww->popup) return;
    int n = 0;
    if (!ww->in_on) wl_surface_set_input_region(ww->surface, NULL);
    else {
        struct wl_region *r = wl_compositor_create_region(wl.compositor);
        pixman_box32_t *b = pixman_region32_rectangles(&ww->in_rgn, &n);
        /* surface coordinates: the buffer may be scaled to the surface (viewport) */
        double sx = ww->app_w > 0 && ww->surf_w > 0 ? (double)ww->surf_w / ww->app_w : 1.0, sy = ww->app_h > 0 && ww->surf_h > 0 ? (double)ww->surf_h / ww->app_h : 1.0;
        for (int i = 0; i < n; i++) {
            int x1 = (int)floor(b[i].x1 * sx), y1 = (int)floor(b[i].y1 * sy), x2 = (int)ceil(b[i].x2 * sx), y2 = (int)ceil(b[i].y2 * sy);
            wl_region_add(r, x1, y1, x2 - x1, y2 - y1);
        }
        wl_surface_set_input_region(ww->surface, r);
        wl_region_destroy(r);
    }
    ww->input_rects = ww->in_on ? n : -1;
}
void tt_wl_set_input_region(struct tt_wl_window *ww, const pixman_region32_t *rgn)
{
    if (!ww || !wl.ok) return;
    tt_wl_lock();
    if (ww->in_on) pixman_region32_fini(&ww->in_rgn);
    ww->in_on = rgn != nullptr;
    if (rgn) { pixman_region32_init(&ww->in_rgn); pixman_region32_copy(&ww->in_rgn, (pixman_region32_t *)rgn); }
    bool sent = ww->surface && !ww->popup;
    send_input_region(ww);
    if (sent && ww->configured) wl_surface_commit(ww->surface);
    tt_wl_unlock();
    if (sent) flush();
}
/* test hook: the last frame's pixel with its alpha, the multiplier sent to the compositor (UINT32_MAX:
 * none) and the input region's rectangles (-1: whole surface); false: no surface yet */
bool tt_wl_test_compose(struct tt_wl_window *ww, int x, int y, uint32_t *argb, uint32_t *mult, int *input_rects)
{
    if (!ww) return false;
    tt_wl_lock();
    *argb = 0xDEADBEEF;
    if (ww->gdi_last >= 0) { tt_wl_window::gdi_buf *g = &ww->gdi[ww->gdi_last]; if (g->px && x >= 0 && y >= 0 && x < g->w && y < g->h) *argb = g->px[(size_t)y * g->w + x]; }
    *mult = ww->amod && ww->amod_for != ww->surface ? 0 : ww->amod_sent;   /* 0: an object of another (given up) surface */
    *input_rects = ww->input_rects;
    bool r = ww->surface != nullptr;
    tt_wl_unlock();
    return r;
}
void tt_wl_present_surface(struct tt_wl_window *ww, const uint32_t *px, int w, int h, long pitch, const RECT *damage)
{
    if (!ww || !wl.ok || !wl.shm || w <= 0 || h <= 0) return;
    tt_wl_lock();
    int pick = -1;
    for (int i = 0; i < 3 && pick < 0; i++) if (!ww->gdi[i].busy && ww->gdi[i].b && ww->gdi[i].w == w && ww->gdi[i].h == h && ww->gdi[i].alpha == ww->alpha) pick = i;
    for (int i = 0; i < 3 && pick < 0; i++) if (!ww->gdi[i].busy) { gdi_buf_free(&ww->gdi[i]); if (gdi_buf_create(&ww->gdi[i], w, h, ww->alpha)) pick = i; }
    if (pick < 0) {   /* all three still with the compositor: the next release commits this frame */
        /* the damage of every frame held back adds up: the compositor still shows the last one committed */
        if (!ww->pend) { ww->pend_full = !damage; if (damage) ww->pend_damage = *damage; }
        else if (!damage || ww->pend_w != w || ww->pend_h != h) ww->pend_full = true;
        else if (!ww->pend_full) {
            RECT &u = ww->pend_damage;
            u.left = std::min(u.left, damage->left); u.top = std::min(u.top, damage->top); u.right = std::max(u.right, damage->right); u.bottom = std::max(u.bottom, damage->bottom);
        }
        if (!ww->pend || ww->pend_w != w || ww->pend_h != h) { free(ww->pend); ww->pend = (uint32_t *)malloc((size_t)w * h * 4); }
        if (ww->pend) {
            for (int y = 0; y < h; y++) memcpy(ww->pend + (size_t)y * w, px + (long)y * pitch, (size_t)w * 4);
            ww->pend_w = w; ww->pend_h = h; ww->pend_alpha = ww->alpha;
        }
        tt_wl_unlock();
        return;
    }
    RECT both;
    if (ww->pend) {   /* this frame replaces a held one, whose damage was never sent */
        free(ww->pend); ww->pend = NULL;
        if (ww->pend_full || !damage || ww->pend_w != w || ww->pend_h != h) damage = NULL;
        else {
            both = { std::min(damage->left, ww->pend_damage.left), std::min(damage->top, ww->pend_damage.top), std::max(damage->right, ww->pend_damage.right), std::max(damage->bottom, ww->pend_damage.bottom) };
            damage = &both;
        }
    }
    tt_wl_window::gdi_buf *g = &ww->gdi[pick];
    for (int y = 0; y < h; y++) memcpy(g->px + (size_t)y * w, px + (long)y * pitch, (size_t)w * 4);
    compose_frame(ww, g->px, w, h);
    ww->gdi_last = pick;
    if (ww->alpha && tt_debug > 1) {   /* layered window: what the corners and the centre carry */
        static int shown;
        if (shown++ < 1) TT_TRACE("ARGB present %dx%d buf-alpha %d corner %08x edge %08x centre %08x\n", w, h, (int)g->alpha, px[0], px[(long)(h / 2) * pitch + 2], px[(long)(h / 2) * pitch + w / 2]);
    }
    if (ww->configured && ww->shown && ww->surface) gdi_commit(ww, g, damage);
    tt_wl_unlock();
    flush();
}

/* Vulkan subsurface: scale the app-sized swapchain to the on-screen size when they differ
 * (mode emulation / DPI-unaware scaling). */
static void compute_placement(struct tt_wl_window *ww)
{
    ww->vk_x = ww->vk_y = 0; ww->vk_w = ww->surf_w; ww->vk_h = ww->surf_h;
    if (ww->app_w == ww->surf_w && ww->app_h == ww->surf_h) { ww->vk_x = ww->content_x; ww->vk_y = ww->content_y; return; }
    const char *mode = getenv("TITANIA_SCALING");
    if (mode && !strcmp(mode, "stretch")) return;
    /* aspect-preserving fit (the default GPU-scaling mode on Windows drivers) */
    double sx = (double)ww->surf_w / ww->app_w, sy = (double)ww->surf_h / ww->app_h, s = sx < sy ? sx : sy;
    if (mode && !strcmp(mode, "integer") && s >= 1.0) s = floor(s);
    ww->vk_w = (int)lround(ww->app_w * s); ww->vk_h = (int)lround(ww->app_h * s);
    if (ww->vk_w < 1) ww->vk_w = 1;
    if (ww->vk_h < 1) ww->vk_h = 1;
    ww->vk_x = (ww->surf_w - ww->vk_w) / 2; ww->vk_y = (ww->surf_h - ww->vk_h) / 2;
}

static void update_vk_viewport(struct tt_wl_window *ww)
{
    compute_placement(ww);
    if (!ww->vk_viewport) return;
    if (ww->vk_sub) wl_subsurface_set_position(ww->vk_sub, ww->vk_x, ww->vk_y);
    if (ww->app_w != ww->surf_w || ww->app_h != ww->surf_h) {
        wp_viewport_set_source(ww->vk_viewport, wl_fixed_from_int(0), wl_fixed_from_int(0), wl_fixed_from_int(ww->app_w), wl_fixed_from_int(ww->app_h));
        wp_viewport_set_destination(ww->vk_viewport, ww->vk_w, ww->vk_h);
    } else {
        wp_viewport_set_source(ww->vk_viewport, wl_fixed_from_int(-1), wl_fixed_from_int(-1), wl_fixed_from_int(-1), wl_fixed_from_int(-1));
        wp_viewport_set_destination(ww->vk_viewport, -1, -1);
    }
}

/* ------------------------------------------------------------------ keyboard-shortcuts-inhibit-unstable-v1
 *
 * Off by default: Alt+Tab, the Windows key and the compositor's other shortcuts keep working in a
 * fullscreen game, as on Windows (where only a game's own low-level keyboard hook takes them).
 * TITANIA_INHIBIT_SHORTCUTS=1 opts in: a fullscreen window with the keyboard (exclusive or borderless
 * fullscreen: a game) then gets every key instead of the compositor. The inhibitor goes when the
 * window loses the keyboard, leaves fullscreen or is hidden, and comes back with the keyboard. The
 * compositor may deactivate it while the window has the keyboard (an escape shortcut or dialog of
 * the compositor; KWin 6.8 has none): that is the user's choice for the rest of this fullscreen
 * session, so no inhibitor is made again on later focus changes until the window leaves fullscreen. */
static struct { struct zwp_keyboard_shortcuts_inhibit_manager_v1 *mgr; bool on, parsed; } ks;
static void ksi_active(void *d, struct zwp_keyboard_shortcuts_inhibitor_v1 *i)
{
    struct tt_wl_window *ww = (struct tt_wl_window *)d;
    tt_wl_lock(); if (ww->ksi == i) ww->ksi_active = true; tt_wl_unlock();
}
static void update_inhibit(struct tt_wl_window *ww);
static void ksi_inactive(void *d, struct zwp_keyboard_shortcuts_inhibitor_v1 *i)
{
    struct tt_wl_window *ww = (struct tt_wl_window *)d;
    if (!ww) return;
    tt_wl_lock();
    if (ww->ksi == i) {
        /* taken back while active and focused: the user's deactivation (not the initial state); a
         * leave in the same read makes it the focus change instead (ksi_focus_lost) */
        if (ww->ksi_active && wl.keyboard_focus == ww && ww->fullscreen) { ww->ksi_revoked = true; ww->ksi_revoke_batch = wl.batch; }
        ww->ksi_active = false;
        update_inhibit(ww);
    }
    tt_wl_unlock();
}
static const struct zwp_keyboard_shortcuts_inhibitor_v1_listener ksi_listener = { ksi_active, ksi_inactive };
/* the inhibitor ww should have now (its keyboard focus, fullscreen state or visibility changed) */
static void update_inhibit(struct tt_wl_window *ww)
{
    if (!ww || !ks.mgr) return;
    tt_wl_lock();
    if (!ks.parsed) {
        const char *e = getenv("TITANIA_INHIBIT_SHORTCUTS");
        ks.on = e && !strcmp(e, "1");
        ks.parsed = true;
    }
    if (!ww->fullscreen) ww->ksi_revoked = false;   /* a new fullscreen session asks again */
    bool want = ks.on && wl.seat && wl.keyboard && ww->surface && ww->shown && !ww->is_popup && ww->win
                && wl.keyboard_focus == ww && ww->fullscreen && !ww->ksi_revoked;
    if (want && !ww->ksi) {
        ww->ksi = zwp_keyboard_shortcuts_inhibit_manager_v1_inhibit_shortcuts(ks.mgr, ww->surface, wl.seat);
        ww->ksi_active = false;
        zwp_keyboard_shortcuts_inhibitor_v1_add_listener(ww->ksi, &ksi_listener, ww);
    } else if (!want && ww->ksi) {
        zwp_keyboard_shortcuts_inhibitor_v1_destroy(ww->ksi);
        ww->ksi = NULL; ww->ksi_active = false;
    }
    tt_wl_unlock();
    flush();
}
/* test hooks: 0 no inhibitor, 1 inhibitor the compositor has not activated (yet), 2 active, 3 none: the
 * user deactivated it in this fullscreen session */
int tt_wl_test_inhibit(struct tt_wl_window *ww) { return !ww ? 0 : ww->ksi ? (ww->ksi_active ? 2 : 1) : ww->ksi_revoked ? 3 : 0; }
/* under the lock: ww lost the keyboard. A deactivation that came in the same read was part of the
 * focus change (a compositor may send it before the leave), not the user's choice */
static void ksi_focus_lost(struct tt_wl_window *ww)
{
    if (ww && ww->ksi_revoked && ww->ksi_revoke_batch == wl.batch) ww->ksi_revoked = false;
}
/* test hook: the compositor deactivates ww's inhibitor (what its escape shortcut does), then the state;
 * leave: and the keyboard leaves ww in the same read */
int tt_wl_test_inhibit_deactivate(struct tt_wl_window *ww, bool leave)
{
    if (!ww) return 0;
    tt_wl_lock();
    if (ww->ksi) ksi_inactive(ww, ww->ksi);
    if (leave) { ksi_focus_lost(ww); update_inhibit(ww); }
    tt_wl_unlock();
    return tt_wl_test_inhibit(ww);
}

/* ------------------------------------------------------------------ xdg-toplevel-icon-v1
 *
 * The window's icon (WM_SETICON, else the class icon) as the compositor shows it in its task bar and
 * window switcher. user32 hands over square premultiplied images, at their own sizes and the sizes
 * the compositor prefers (icon_size events); they are kept, and every mapping of the toplevel (its
 * role objects are made again) carries them again. Without the global the default icon stays. */
static struct { struct xdg_toplevel_icon_manager_v1 *mgr; std::vector<int> sizes, pending; } ti_icon;
static void icon_size(void *d, struct xdg_toplevel_icon_manager_v1 *m, int32_t size) { (void)d; (void)m; if (size > 0 && size <= 1024) ti_icon.pending.push_back(size); }
static void icon_done(void *d, struct xdg_toplevel_icon_manager_v1 *m) { (void)d; (void)m; tt_wl_lock(); ti_icon.sizes = ti_icon.pending; ti_icon.pending.clear(); tt_wl_unlock(); }
static const struct xdg_toplevel_icon_manager_v1_listener icon_manager_listener = { icon_size, icon_done };
bool tt_wl_icon_supported(void) { return tt_wl_available() && ti_icon.mgr; }
std::vector<int> tt_wl_icon_sizes(void) { tt_wl_lock(); std::vector<int> v = ti_icon.sizes; tt_wl_unlock(); return v; }
static void icon_release(struct xdg_toplevel_icon_v1 *icon, std::vector<struct wl_buffer *> *bufs)
{
    if (icon) xdg_toplevel_icon_v1_destroy(icon);   /* first: the buffers must outlive it */
    if (bufs) { for (struct wl_buffer *b : *bufs) wl_buffer_destroy(b); delete bufs; }
}
/* under the lock: put the kept images on ww's current toplevel (none: back to the default icon) */
static void apply_icon(struct tt_wl_window *ww)
{
    if (!ti_icon.mgr || !ww->top || !wl.shm) return;
    std::vector<tt_wl_icon_image> *imgs = ww->icon_images;
    if (!imgs || imgs->empty()) {
        bool sent = ww->icon_on_top;
        if (sent) { xdg_toplevel_icon_manager_v1_set_icon(ti_icon.mgr, ww->top, NULL); ww->icon_requests++; }
        ww->icon_on_top = false;
        icon_release(ww->icon, ww->icon_bufs); ww->icon = NULL; ww->icon_bufs = NULL;
        if (!sent) return;   /* nothing changed on the toplevel: no commit */
    } else {
        size_t total = 0;
        for (const tt_wl_icon_image &i : *imgs) total += (size_t)i.size * i.size * 4;
        int fd = memfd_create("titania-icon", MFD_CLOEXEC);
        void *map = fd >= 0 && total <= INT32_MAX && ftruncate(fd, (off_t)total) == 0 ? mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
        if (map == MAP_FAILED) { if (fd >= 0) close(fd); return; }
        struct wl_shm_pool *pool = wl_shm_create_pool(wl.shm, fd, (int32_t)total);
        struct xdg_toplevel_icon_v1 *icon = xdg_toplevel_icon_manager_v1_create_icon(ti_icon.mgr);
        std::vector<struct wl_buffer *> *bufs = new std::vector<struct wl_buffer *>;
        size_t off = 0;
        for (const tt_wl_icon_image &i : *imgs) {
            size_t n = (size_t)i.size * i.size;
            memcpy((char *)map + off, i.px.data(), n * 4);
            struct wl_buffer *b = wl_shm_pool_create_buffer(pool, (int32_t)off, i.size, i.size, i.size * 4, WL_SHM_FORMAT_ARGB8888);
            xdg_toplevel_icon_v1_add_buffer(icon, b, 1);
            bufs->push_back(b);
            off += n * 4;
        }
        wl_shm_pool_destroy(pool);
        munmap(map, total);
        close(fd);
        xdg_toplevel_icon_manager_v1_set_icon(ti_icon.mgr, ww->top, icon);
        ww->icon_requests++;
        icon_release(ww->icon, ww->icon_bufs);   /* the old icon's turn is over */
        ww->icon = icon; ww->icon_bufs = bufs; ww->icon_on_top = true;
    }
    if (ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface);   /* double-buffered */
}
bool tt_wl_icon_known(struct tt_wl_window *ww) { return ww && ww->icon_images; }
static int icon_sets;   /* image sets alive (test hook: freed with their window) */
void tt_wl_set_icon(struct tt_wl_window *ww, const std::vector<tt_wl_icon_image> &images)
{
    if (!ww || !wl.ok) return;
    tt_wl_lock();
    if (!ww->icon_images) { ww->icon_images = new std::vector<tt_wl_icon_image>; icon_sets++; }
    *ww->icon_images = images;
    apply_icon(ww);
    tt_wl_unlock();
    flush();
}
/* test hooks: 0 images on the toplevel now, 1 set_icon requests so far, 2 image sets alive in the
 * process (ww may be NULL), 0x100 + size: the centre pixel of the image of that size (0 none) */
int tt_wl_test_icon(struct tt_wl_window *ww, int what)
{
    if (what == 2) { tt_wl_lock(); int n = icon_sets; tt_wl_unlock(); return n; }
    if (!ww) return -1;
    tt_wl_lock();
    int r = 0;
    if (what == 0) r = ww->icon_on_top && ww->icon_images ? (int)ww->icon_images->size() : 0;
    else if (what == 1) r = ww->icon_requests;
    else if (what >= 0x100 && ww->icon_on_top && ww->icon_images)
        for (const tt_wl_icon_image &i : *ww->icon_images) if (i.size == what - 0x100) r = (int)i.px[(size_t)(i.size / 2) * i.size + i.size / 2];
    tt_wl_unlock();
    return r;
}

/* ------------------------------------------------------------------ owned windows: xdg parent, xdg-dialog-v1
 *
 * A toplevel with an owner (dialog boxes, message boxes, tool windows) is a child of the owner's
 * toplevel (xdg_toplevel.set_parent: it stays above its owner and goes with it, as on Windows). A
 * dialog (class #32770) or a window whose owner is disabled (DialogBox, MessageBox, any modal loop)
 * also gets an xdg_dialog_v1, modal while the owner stays disabled, so the compositor treats it as a
 * dialog. Without xdg_wm_dialog_v1 only the parent is set. */
static struct { struct xdg_wm_dialog_v1 *mgr; std::vector<struct tt_wl_window *> owned; } dlg;
/* a toplevel that can be a parent: xdg-shell takes a parent that is not mapped for none */
static bool toplevel_mapped(struct tt_wl_window *p) { return p && p->top && !p->is_popup && p->shown && p->configured; }
static void apply_left_out(void);
/* under the lock: the parent and dialog state on ww's current toplevel */
static void apply_dialog(struct tt_wl_window *ww)
{
    if (!ww->top || ww->is_popup) return;
    bool changed = false;
    struct tt_wl_window *p = ww->owner_ww != ww && toplevel_mapped(ww->owner_ww) ? ww->owner_ww : NULL;
    /* never a cycle (the fatal invalid_parent). user32 refuses owner cycles as Windows does, but an owner
     * given as a child control still makes one here (B owned by a control of A, A owned by B): the
     * link that would close it is left out, and sent once the chain no longer cycles. The chain is
     * what the compositor has now. */
    int depth = 0;
    for (struct tt_wl_window *a = p; a; a = a->parent_sent)
        if (a == ww || ++depth > 64) { p = NULL; break; }
    unsigned gen = p ? p->map_gen : 0;
    bool reparented = false;
    if (p != ww->parent_sent || gen != ww->parent_gen) {   /* by mapping, not by proxy address (reused) */
        xdg_toplevel_set_parent(ww->top, p ? p->top : NULL);
        ww->parent_sent = p; ww->parent_gen = gen; changed = reparented = true;
    }
    bool want = dlg.mgr && (ww->want_dialog || ww->want_modal) && p;
    if (want && !ww->dialog) { ww->dialog = xdg_wm_dialog_v1_get_xdg_dialog(dlg.mgr, ww->top); ww->modal_sent = false; changed = true; }
    else if (!want && ww->dialog) { xdg_dialog_v1_destroy(ww->dialog); ww->dialog = NULL; ww->modal_sent = false; changed = true; }
    if (ww->dialog && ww->want_modal != ww->modal_sent) {
        if (ww->want_modal) xdg_dialog_v1_set_modal(ww->dialog); else xdg_dialog_v1_unset_modal(ww->dialog);
        ww->modal_sent = ww->want_modal; changed = true;
    }
    if (changed && ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface);
    if (reparented) apply_left_out();
}
/* under the lock: a parent changed, so a link left out for a cycle may be possible now */
static void apply_left_out(void)
{
    static bool busy;
    if (busy) return;
    busy = true;
    for (int round = 0; round < 8; round++) {
        bool any = false;
        for (struct tt_wl_window *c : dlg.owned)
            if (c->top && c->owner_ww != c && toplevel_mapped(c->owner_ww) && c->parent_sent != c->owner_ww) {
                struct tt_wl_window *was = c->parent_sent;
                apply_dialog(c);
                any |= c->parent_sent != was;
            }
        if (!any) break;
    }
    busy = false;
}
/* under the lock: the toplevel goes (hidden, destroyed); the dialog object must go first */
static void drop_dialog(struct tt_wl_window *ww)
{
    if (ww->dialog) { xdg_dialog_v1_destroy(ww->dialog); ww->dialog = NULL; }
    ww->modal_sent = false;
}
/* under the lock: ww's toplevel was mapped (its first configure is acked and committed with a
 * buffer): the windows it owns take it as parent now; a parent set before was not mapped (none) or
 * an older toplevel of ww, whose children xdg-shell does not give back */
static void owner_mapped(struct tt_wl_window *ww)
{
    ww->map_gen++;
    for (struct tt_wl_window *c : dlg.owned) if (c->owner_ww == ww) apply_dialog(c);
}
/* under the lock: ww's toplevel is unmapped and destroyed: its children went to its own parent
 * (xdg-shell), then they are left without one while ww is not mapped */
static void owner_gone(struct tt_wl_window *ww)
{
    for (struct tt_wl_window *c : dlg.owned)
        if (c->parent_sent == ww) { c->parent_sent = ww->parent_sent; c->parent_gen = ww->parent_gen; apply_dialog(c); }
}
void tt_wl_set_owner(struct tt_wl_window *ww, struct tt_wl_window *owner, bool dialog, bool modal)
{
    if (!ww || !wl.ok) return;
    tt_wl_lock();
    ww->owner_ww = owner; ww->want_dialog = dialog; ww->want_modal = modal;
    if (owner && std::find(dlg.owned.begin(), dlg.owned.end(), ww) == dlg.owned.end()) dlg.owned.push_back(ww);
    apply_dialog(ww);
    tt_wl_unlock();
    flush();
}
/* test hooks: bit 0 a parent is set, bit 1 an xdg_dialog_v1 exists, bit 2 it is modal */
int tt_wl_test_dialog(struct tt_wl_window *ww)
{
    if (!ww) return -1;
    tt_wl_lock();
    int r = (ww->parent_sent ? 1 : 0) | (ww->dialog ? 2 : 0) | (ww->dialog && ww->modal_sent ? 4 : 0);
    tt_wl_unlock();
    return r;
}

/* ------------------------------------------------------------------ attention (FlashWindow)
 * Asking for activation with a token that carries no input serial is how a Wayland client asks for
 * attention: the compositor does not raise the window, it marks it as demanding attention (the
 * task bar entry flashes) until the user goes to it. The token arrives later; a window gone by then
 * gets nothing. */
struct attention { struct tt_wl_window *ww; struct xdg_activation_token_v1 *token; };
static void attn_done(void *d, struct xdg_activation_token_v1 *t, const char *token)
{
    attention *a = (attention *)d;
    tt_wl_lock();
    if (a->ww && a->ww->surface && wl.activation) { xdg_activation_v1_activate(wl.activation, token, a->ww->surface); a->ww->attn_sent++; }
    if (a->ww) a->ww->attn = NULL;
    tt_wl_unlock();
    xdg_activation_token_v1_destroy(t);
    delete a;
    flush();
}
static const struct xdg_activation_token_v1_listener attn_listener = { attn_done };
bool tt_wl_request_attention(struct tt_wl_window *ww)
{
    if (!ww || !wl.ok) return false;
    tt_wl_lock();
    ww->attn_requests++;
    bool ok = wl.activation && ww->surface && ww->top;
    if (ok && !ww->attn) {   /* one token at a time: the window demands attention already */
        attention *a = new attention{ ww, xdg_activation_v1_get_activation_token(wl.activation) };
        ww->attn = a;
        xdg_activation_token_v1_add_listener(a->token, &attn_listener, a);
        xdg_activation_token_v1_set_surface(a->token, ww->surface);
        xdg_activation_token_v1_set_app_id(a->token, "titania");   /* the toplevels' app_id */
        xdg_activation_token_v1_commit(a->token);
    }
    tt_wl_unlock();
    flush();
    return ok;
}
/* test hook: [0] requests, [1] activate requests sent with a token, [2] the compositor has xdg_activation_v1 */
int tt_wl_test_attention(struct tt_wl_window *ww, int what)
{
    if (!ww) return -1;
    tt_wl_lock();
    int r = what == 0 ? ww->attn_requests : what == 1 ? ww->attn_sent : wl.activation != NULL;
    tt_wl_unlock();
    return r;
}

/* ------------------------------------------------------------------ xdg shell */

static void wm_ping(void *d, struct xdg_wm_base *b, uint32_t serial) { xdg_wm_base_pong(b, serial); }
static const struct xdg_wm_base_listener wm_base_listener = { wm_ping };

static void grab_end(void);
/* A resize the compositor runs ends with the first configure without the resizing state: the pointer
 * may be outside the window then (no wl_pointer.enter comes back), and the modal loop must still end. */
static void grab_resize_state(struct tt_wl_window *ww, bool resizing)
{
    if (wl.grab_ww != ww || !wl.grab_edges) return;
    if (resizing) wl.grab_resizing = true;
    else if (wl.grab_resizing) grab_end();
}
static void top_configure(void *d, struct xdg_toplevel *t, int32_t w, int32_t h, struct wl_array *states)
{
    struct tt_wl_window *ww = ((tt_wl_window*)d);
    ww->pending_w = w; ww->pending_h = h;
    ww->pending_fs = ww->pending_max = ww->pending_act = false;
    bool resizing = false;
    for (uint32_t *s = (uint32_t *)states->data; (const char *)s < (const char *)states->data + states->size; s++) {
        if (*s == XDG_TOPLEVEL_STATE_FULLSCREEN) ww->pending_fs = true;
        else if (*s == XDG_TOPLEVEL_STATE_MAXIMIZED) ww->pending_max = true;
        else if (*s == XDG_TOPLEVEL_STATE_ACTIVATED) ww->pending_act = true;
        else if (*s == XDG_TOPLEVEL_STATE_RESIZING) resizing = true;
    }
    grab_resize_state(ww, resizing);
}
static void top_close(void *d, struct xdg_toplevel *t) { struct tt_wl_window *ww = ((tt_wl_window*)d); tt_user_on_close(ww->win); }
static void top_bounds(void *d, struct xdg_toplevel *t, int32_t w, int32_t h) {}
static void top_caps(void *d, struct xdg_toplevel *t, struct wl_array *c) {}
static const struct xdg_toplevel_listener toplevel_listener = { top_configure, top_close, top_bounds, top_caps };

/* An xdg_surface.configure is dispatched on the event thread; meanwhile the window's thread may have
 * hidden the window (new role objects) or destroyed it. Under the Wayland lock the event's
 * xdg_surface must still be the window's current one, with its surface, else the proxy is dead and
 * acking it or committing the surface is a protocol error or a crash. tt_wl_destroy clears them. */
static uint32_t fs_settled(struct tt_wl_window *ww);
static bool configure_current(struct tt_wl_window *ww, struct xdg_surface *x) { return ww->xdg == x && ww->surface; }
static void xdg_configure(void *d, struct xdg_surface *x, uint32_t serial)
{
    struct tt_wl_window *ww = ((tt_wl_window*)d);
    tt_wl_lock();
    if (!configure_current(ww, x)) { tt_wl_unlock(); return; }
    xdg_surface_ack_configure(x, serial);
    ww->fullscreen = ww->pending_fs; ww->maximized = ww->pending_max; ww->activated = ww->pending_act;
    if (ww->pending_w > 0 && ww->pending_h > 0) { ww->surf_w = ww->pending_w; ww->surf_h = ww->pending_h; }
    else { ww->surf_w = ww->app_w; ww->surf_h = ww->app_h; }
    /* a floating window follows the app's size; tiled/maximized/fullscreen follows the compositor */
    bool compositor_sized = ww->pending_w > 0 && ww->pending_h > 0 && (ww->fullscreen || ww->maximized);
    int report_w = compositor_sized ? ww->surf_w : ww->app_w, report_h = compositor_sized ? ww->surf_h : ww->app_h;
    if (ww->fullscreen && ww->win) {
        tt_monitor *m = tt_wl_monitor(ww->win->fs_monitor);
        if (m->emu_w) { report_w = m->emu_w; report_h = m->emu_h; }   /* mode emulation: app keeps its mode */
    }
    bool sized = compositor_sized;
    if (!compositor_sized && !ww->fullscreen && ww->pending_w > 0) {
        /* compositor suggested a size for a floating window (e.g. interactive resize) */
        if (ww->resizable) { report_w = ww->pending_w; report_h = ww->pending_h; sized = true; }
        else { ww->surf_w = ww->app_w; ww->surf_h = ww->app_h; }
    }
    ww->app_w = report_w; ww->app_h = report_h;
    update_vk_viewport(ww);
    attach_background(ww);
    pres_request(ww, false);
    wl_surface_commit(ww->surface);
    bool mapped_now = !ww->configured;
    ww->configured = true;
    if (mapped_now) owner_mapped(ww);
    tt_window *w = ww->win;
    bool fs = ww->fullscreen, mx = ww->maximized, act = ww->activated;
    uint32_t settled = fs_settled(ww);
    update_inhibit(ww);
    tt_wl_unlock();
    if (w) tt_user_on_configure(w, report_w, report_h, fs, mx, act, sized, settled);
}
static const struct xdg_surface_listener xdg_surface_listener = { xdg_configure };

static void deco_configure(void *d, struct zxdg_toplevel_decoration_v1 *dc, uint32_t mode) {}
static const struct zxdg_toplevel_decoration_v1_listener deco_listener = { deco_configure };

static void fscale_preferred(void *d, struct wp_fractional_scale_v1 *f, uint32_t scale120) { struct tt_wl_window *ww = ((tt_wl_window*)d); ww->scale = scale120 / 120.0; }
static const struct wp_fractional_scale_v1_listener fscale_listener = { fscale_preferred };

static void create_roles(struct tt_wl_window *ww);
static void create_surfaces(struct tt_wl_window *ww)
{
    if (ww->surface || !wl.ok) return;
    ww->surface = wl_compositor_create_surface(wl.compositor);
    static uint64_t serials;   /* under tt_wl_lock */
    ww->surf_serial = ++serials;
    wl_surface_add_listener(ww->surface, &surface_listener, ww);
    if (wl.viewporter) ww->viewport = wp_viewporter_get_viewport(wl.viewporter, ww->surface);
    if (wl.fscale_mgr) { ww->fscale = wp_fractional_scale_manager_v1_get_fractional_scale(wl.fscale_mgr, ww->surface); wp_fractional_scale_v1_add_listener(ww->fscale, &fscale_listener, ww); }
    if (ww->in_on) send_input_region(ww);   /* SetWindowRgn before the first show */
    pace_attach(ww);
    create_roles(ww);
    tt_milestone(TT_MS_WINDOW, "window");
}
/* The role objects of a toplevel surface, with everything they carry: app_id, title, the
 * decoration mode, fixed size limits, fullscreen, maximized. At the first show and again after each hide
 * (xdg needs new role objects to map again), whichever way the hide went (replace_surface or the
 * same surface), so a window shown again looks as before. Under the lock. */
static void create_roles(struct tt_wl_window *ww)
{
    ww->xdg = xdg_wm_base_get_xdg_surface(wl.wm_base, ww->surface);
    xdg_surface_add_listener(ww->xdg, &xdg_surface_listener, ww);
    ww->top = xdg_surface_get_toplevel(ww->xdg);
    xdg_toplevel_add_listener(ww->top, &toplevel_listener, ww);
    xdg_toplevel_set_app_id(ww->top, "titania");
    if (wl.deco_mgr) {
        ww->deco = zxdg_decoration_manager_v1_get_toplevel_decoration(wl.deco_mgr, ww->top);
        zxdg_toplevel_decoration_v1_add_listener(ww->deco, &deco_listener, ww);
        zxdg_toplevel_decoration_v1_set_mode(ww->deco, ww->decorated ? ZXDG_TOPLEVEL_DECORATION_V1_MODE_SERVER_SIDE : ZXDG_TOPLEVEL_DECORATION_V1_MODE_CLIENT_SIDE);
    }
    if (ww->win && ww->win->title) { char *t = tt_w2u(ww->win->title, -1); xdg_toplevel_set_title(ww->top, t); free(t); }
    if (!ww->resizable) { xdg_toplevel_set_min_size(ww->top, ww->app_w, ww->app_h); xdg_toplevel_set_max_size(ww->top, ww->app_w, ww->app_h); }
    if (ww->fullscreen) {
        tt_monitor *m = tt_wl_monitor(ww->win ? ww->win->fs_monitor : 0);
        xdg_toplevel_set_fullscreen(ww->top, ((wl_output*)m->output));
    }
    if (ww->maximized) xdg_toplevel_set_maximized(ww->top);   /* also under fullscreen: back to it after */
    ww->icon_on_top = false;   /* a new toplevel: the icon goes on it again */
    apply_icon(ww);
    ww->parent_sent = NULL; ww->parent_gen = 0; ww->dialog = NULL; ww->modal_sent = false;   /* and its parent and dialog state */
    apply_dialog(ww);
}

struct tt_wl_window *tt_wl_create_toplevel(tt_window *w)
{
    struct tt_wl_window *ww = ((tt_wl_window*)calloc(1, sizeof *ww));
    ww->win = w;
    ww->scale = 1.0;
    ww->gdi_last = -1;
    ww->c_alpha = 255; ww->amod_sent = UINT32_MAX; ww->input_rects = -1;   /* not layered, no region */
    for (int i = 0; i < 3; i++) ww->gdi[i].owner = ww;
    RECT sr; tt_window_surface_rect(w, &sr);   /* client area plus menu bar and scroll bars */
    ww->app_w = ww->surf_w = sr.right - sr.left;
    ww->app_h = ww->surf_h = sr.bottom - sr.top;
    if (ww->app_w <= 0) ww->app_w = ww->surf_w = 1;
    if (ww->app_h <= 0) ww->app_h = ww->surf_h = 1;
    ww->decorated = (w->style & 0x00C00000) == 0x00C00000;   /* WS_CAPTION */
    ww->resizable = (w->style & 0x00040000) != 0;            /* WS_THICKFRAME */
    return ww;
}

/* ------------------------------------------------------------------ popups: menus and tooltips
 *
 * A popup window (class #32768 or tooltips_class32) owned by a shown window becomes an xdg_popup of
 * its owner's surface, so it can extend beyond the owner. Its place is relative to the parent surface:
 * the anchor is the window's top-left corner (as user32 computed it), the compositor may slide or flip
 * it to keep it on screen and reports the result (popup_configure), which user32 takes over. Menus
 * grab the pointer and keyboard (a click elsewhere dismisses them: popup_done); a nested menu must be
 * the child of the topmost grabbing popup, so it is parented there. */
static struct tt_wl_window *grab_stack[16];
static int ngrab;
static bool keyboard_grabbed_away;   /* the toplevel lost the keyboard to our own grabbing popup */
static void grab_remove(struct tt_wl_window *ww)
{
    for (int i = 0; i < ngrab; i++) if (grab_stack[i] == ww) { memmove(&grab_stack[i], &grab_stack[i + 1], (size_t)(ngrab - i - 1) * sizeof *grab_stack); ngrab--; break; }
}
static void popup_configure(void *d, struct xdg_popup *p, int32_t x, int32_t y, int32_t w, int32_t h)
{
    struct tt_wl_window *ww = (tt_wl_window *)d;
    tt_wl_lock();
    /* a configure for an older placement than the last one asked for is stale; tooltips (no input)
     * keep the place the application gave them: a quickly moved tooltip (tracking) could otherwise
     * take an earlier configure's position */
    if (ww->popup == p && ww->win && ww->parent && ww->parent->win && ww->repositioned_token == ww->reposition_token && ww->grab) {
        if (w > 0 && h > 0) { ww->surf_w = w; ww->surf_h = h; }
        RECT pr; tt_window_surface_rect(ww->parent->win, &pr);
        tt_user_on_popup_configure(ww->win, pr.left + x, pr.top + y, w, h);
    }
    tt_wl_unlock();
}
static void popup_done(void *d, struct xdg_popup *p)
{
    struct tt_wl_window *ww = (tt_wl_window *)d;
    tt_wl_lock();
    if (ww->popup == p && ww->win) tt_user_on_popup_done(ww->win);
    tt_wl_unlock();
}
static void popup_repositioned(void *d, struct xdg_popup *p, uint32_t token) { struct tt_wl_window *ww = (tt_wl_window *)d; tt_wl_lock(); if (ww->popup == p) ww->repositioned_token = token; tt_wl_unlock(); }
static const struct xdg_popup_listener popup_listener = { popup_configure, popup_done, popup_repositioned };
static void popup_xdg_configure(void *d, struct xdg_surface *x, uint32_t serial)
{
    struct tt_wl_window *ww = (tt_wl_window *)d;
    tt_wl_lock();
    if (!configure_current(ww, x)) { tt_wl_unlock(); return; }
    xdg_surface_ack_configure(x, serial);
    ww->configured = true;
    attach_background(ww);
    wl_surface_commit(ww->surface);
    tt_wl_unlock();
}
static const struct xdg_surface_listener popup_surface_listener = { popup_xdg_configure };

static struct xdg_positioner *popup_positioner(struct tt_wl_window *ww)
{
    RECT me, pr;
    tt_window_surface_rect(ww->win, &me);
    tt_window_surface_rect(ww->parent->win, &pr);
    int pw = ww->parent->surf_w > 0 ? ww->parent->surf_w : 1, ph = ww->parent->surf_h > 0 ? ww->parent->surf_h : 1;
    int x = me.left - pr.left, y = me.top - pr.top;
    /* the anchor point must lie on the parent; past its edges the offset carries the rest */
    int ax = x < 0 ? 0 : x >= pw ? pw - 1 : x, ay = y < 0 ? 0 : y >= ph ? ph - 1 : y;
    struct xdg_positioner *pos = xdg_wm_base_create_positioner(wl.wm_base);
    xdg_positioner_set_size(pos, ww->app_w > 0 ? ww->app_w : 1, ww->app_h > 0 ? ww->app_h : 1);
    /* a drop-down right below its owner (a combo box's list, a menu bar's menu): anchored to the
     * owner's rectangle, so a flip for lack of room puts it above the owner instead of over it */
    if (ww->grab && ww->win->owner) {
        typedef BOOL (WINAPI *gwr_t)(HWND, RECT *);
        static gwr_t gwr = (gwr_t)tt_builtin_lookup("user32", "GetWindowRect");
        RECT o;
        if (gwr && gwr(ww->win->owner, &o)) {
            int ox = o.left - pr.left, oy = o.top - pr.top, ow = o.right - o.left, oh = o.bottom - o.top;
            if (abs(x - ox) <= 4 && abs(y - (oy + oh)) <= 4 && ow > 0 && oh > 0 && ox >= 0 && oy >= 0 && ox + ow <= pw && oy + oh <= ph) {
                xdg_positioner_set_anchor_rect(pos, ox, oy, ow, oh);
                xdg_positioner_set_anchor(pos, XDG_POSITIONER_ANCHOR_BOTTOM_LEFT);
                xdg_positioner_set_gravity(pos, XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT);
                xdg_positioner_set_constraint_adjustment(pos, XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_X | XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_FLIP_Y | XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_Y);
                return pos;
            }
        }
    }
    xdg_positioner_set_anchor_rect(pos, ax, ay, 1, 1);
    xdg_positioner_set_anchor(pos, XDG_POSITIONER_ANCHOR_TOP_LEFT);
    xdg_positioner_set_gravity(pos, XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT);
    if (x != ax || y != ay) xdg_positioner_set_offset(pos, x - ax, y - ay);
    xdg_positioner_set_constraint_adjustment(pos, XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_X | XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_SLIDE_Y |
        (ww->grab ? XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_FLIP_X | XDG_POSITIONER_CONSTRAINT_ADJUSTMENT_FLIP_Y : 0));
    return pos;
}
struct tt_wl_window *tt_wl_create_popup(tt_window *w, struct tt_wl_window *parent, bool grab)
{
    struct tt_wl_window *ww = tt_wl_create_toplevel(w);
    ww->is_popup = true;
    ww->grab = grab;
    ww->parent = parent;
    ww->decorated = false;
    return ww;
}
static void popup_map(struct tt_wl_window *ww)
{
    if (!ww->parent || !ww->parent->xdg) return;
    if (ww->grab && ngrab && grab_stack[ngrab - 1] != ww) ww->parent = grab_stack[ngrab - 1];   /* nested menus */
    if (!ww->surface) {
        ww->surface = wl_compositor_create_surface(wl.compositor);
        wl_surface_set_user_data(ww->surface, ww);
        if (wl.viewporter) ww->viewport = wp_viewporter_get_viewport(wl.viewporter, ww->surface);
    }
    if (!ww->grab) {   /* tooltips take no input */
        struct wl_region *none = wl_compositor_create_region(wl.compositor);
        wl_surface_set_input_region(ww->surface, none);
        wl_region_destroy(none);
    }
    ww->xdg = xdg_wm_base_get_xdg_surface(wl.wm_base, ww->surface);
    xdg_surface_add_listener(ww->xdg, &popup_surface_listener, ww);
    struct xdg_positioner *pos = popup_positioner(ww);
    ww->repositioned_token = ww->reposition_token;   /* a new popup: its first configure is current */
    ww->popup = xdg_surface_get_popup(ww->xdg, ww->parent->xdg, pos);
    xdg_positioner_destroy(pos);
    xdg_popup_add_listener(ww->popup, &popup_listener, ww);
    if (ww->grab && wl.seat) {
        xdg_popup_grab(ww->popup, wl.seat, wl.last_serial);
        if (ngrab < 16) grab_stack[ngrab++] = ww;
    }
    ww->shown = true;
    ww->configured = false;
    wl_surface_commit(ww->surface);
}
static void popup_unmap(struct tt_wl_window *ww)
{
    ww->shown = false;
    ww->configured = false;
    grab_remove(ww);
    if (ww->popup) { xdg_popup_destroy(ww->popup); ww->popup = NULL; }
    if (ww->xdg) { xdg_surface_destroy(ww->xdg); ww->xdg = NULL; }
    if (ww->surface) { wl_surface_attach(ww->surface, NULL, 0, 0); wl_surface_commit(ww->surface); }
}
void tt_wl_popup_update(struct tt_wl_window *ww)
{
    if (!ww || !ww->is_popup || !ww->win) return;
    tt_wl_lock();
    RECT sr; tt_window_surface_rect(ww->win, &sr);
    int w = sr.right - sr.left, h = sr.bottom - sr.top;
    ww->app_w = w > 0 ? w : 1; ww->app_h = h > 0 ? h : 1;
    ww->surf_w = ww->app_w; ww->surf_h = ww->app_h;
    if (ww->shown && ww->popup && ww->parent && ww->parent->win) {
        if (xdg_popup_get_version(ww->popup) >= XDG_POPUP_REPOSITION_SINCE_VERSION) {
            struct xdg_positioner *pos = popup_positioner(ww);
            xdg_popup_reposition(ww->popup, pos, ++ww->reposition_token);
            xdg_positioner_destroy(pos);
        } else if (!ww->grab) { popup_unmap(ww); popup_map(ww); }   /* old compositors: map it again */
    }
    tt_wl_unlock();
    flush();
}

/* A toplevel surface given up on hide (replace_surface), destroyed once the compositor has sent
 * what it had for it: the leave events of the unmap come before the sync's done. Its fifo/timer and
 * viewport/fractional-scale objects go with it; feedback still pending for it ends as discarded. */
struct old_surface { struct wl_surface *s; struct wp_fifo_v1 *fifo; struct wp_commit_timer_v1 *timer; struct wp_viewport *vp; struct wp_fractional_scale_v1 *fs; };
static void old_surface_done(void *d, struct wl_callback *cb, uint32_t t)
{
    (void)t;
    old_surface *o = (old_surface *)d;
    wl_callback_destroy(cb);
    tt_wl_lock();
    if (o->fifo) wp_fifo_v1_destroy(o->fifo);
    if (o->timer) wp_commit_timer_v1_destroy(o->timer);
    if (o->vp) wp_viewport_destroy(o->vp);
    if (o->fs) wp_fractional_scale_v1_destroy(o->fs);
    wl_surface_destroy(o->s);
    tt_wl_unlock();
    delete o;
}
static const struct wl_callback_listener old_surface_listener = { old_surface_done };
static void update_lock(void);
static void stop_repeat(void);
/* Under the lock, on hide, the role objects already destroyed (that unmaps), when a paced commit
 * may still wait in the compositor (fifo barrier, commit timestamp). The unmapping commit would
 * queue behind it, and xdg_wm_base.get_xdg_surface on the same surface would meet its buffer: a
 * protocol error on Weston ("xdg_surface must not have a buffer at creation"). Waiting for it is no
 * answer: a minimised window's frames wait for a refresh that may never take them (100 ms per hide
 * on KWin), and letting go of the lock meanwhile let a concurrent show slip in. So the window gets
 * a fresh wl_surface with its own objects and role objects, ready for the next show (also once a
 * wait_barrier went out on the surface at all: Weston 15 may keep it for every later commit, see
 * pace_wait_sent; a hide then met its own unmapping commit queued, under load); the queued
 * commits go with the old surface. Mapped state that hangs off the surface moves along: the
 * content subsurface, a pointer lock or confinement, an idle inhibitor, the content type. The window loses pointer
 * and keyboard focus here, not by the compositor's leave events (they may come after the old
 * surface is gone, naming no surface); the old surface names no window from now on, so late
 * events for it change nothing. Returns what focus was lost: 1 pointer, 2 keyboard (the caller
 * tells user32 once it has let go of the lock). */
static void content_type_swapchain(struct tt_wl_window *ww);
static void embeds_detach(struct wl_surface *s);
static int replace_surface(struct tt_wl_window *ww)
{
    struct wl_surface *old = ww->surface;
    embeds_detach(old);   /* embedded children of other processes: their subsurfaces go with it (placed anew on the new one) */
    int lost = (wl.pointer_focus == ww ? 1 : 0) | (wl.keyboard_focus == ww ? 2 : 0);
    if (lost & 1) { wl.pointer_focus = NULL; wl.buttons_down = 0; }
    if (lost & 2) { wl.keyboard_focus = NULL; stop_repeat(); }
    wl_surface_set_user_data(old, NULL);
    old_surface *o = new old_surface{ old, ww->fifo, ww->timer, ww->viewport, ww->fscale };
    ww->surface = NULL; ww->fifo = NULL; ww->timer = NULL; ww->viewport = NULL; ww->fscale = NULL;
    ww->out_mask = 0; ww->out_last = NULL;     /* the new surface reports its own outputs */
    ww->fb_main = NULL;                        /* that request ends with the old surface (fb_finish lets it go) */
    ww->opaque_state = -1; ww->opaque_decls = 0;   /* the new surface has no opaque region yet */
    /* the alpha multiplier belongs to the old surface: a request on it once that is destroyed is the
     * protocol error no_surface (the connection ends), and the new surface has no multiplier yet; the next
     * commit makes one (apply_alpha_modifier). Bug (review 99 H1): kept, a hidden and shown layered window
     * came back opaque and its next alpha change ended the program's Wayland connection. */
    if (ww->amod) wp_alpha_modifier_surface_v1_destroy(ww->amod);
    ww->amod = NULL; ww->amod_for = NULL; ww->amod_sent = UINT32_MAX;
    ww->pace_waiting = 0; ww->pace_gen++;      /* nothing of the new surface is queued */
    ww->pace_wait_sent = false;
    tt_pace_restart(&ww->pace);
    ww->pace_replaced++;
    /* the content surface stays the same wl_surface (only its subsurface role object is made anew
     * below), so what hangs off it stays valid: the linux-drm-syncobj-v1 object and dmabuf feedback
     * for other processes' frames, tearing control, a WSI's own objects */
    if (ww->vk_sub) { wl_subsurface_destroy(ww->vk_sub); ww->vk_sub = NULL; }
    create_surfaces(ww);
    if (ww->surface && ww->vk_surface) {
        ww->vk_sub = wl_subcompositor_get_subsurface(wl.subcompositor, ww->vk_surface, ww->surface);
        wl_subsurface_set_position(ww->vk_sub, ww->vk_x, ww->vk_y);
        wl_subsurface_set_desync(ww->vk_sub);
    }
    if (wl.idle_inhibitor && wl.inhibit_surface == old) {
        zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor);
        wl.inhibit_surface = ww->surface;
        wl.idle_inhibitor = ww->surface ? zwp_idle_inhibit_manager_v1_create_inhibitor(wl.idle_mgr, ww->surface) : NULL;
    }
    if (wl.confined && wl.confined_surface == old) {
        zwp_confined_pointer_v1_destroy(wl.confined);
        wl.confined_surface = ww->surface;
        wl.confined = ww->surface ? zwp_pointer_constraints_v1_confine_pointer(wl.constraints, ww->surface, wl.pointer, NULL, ZWP_POINTER_CONSTRAINTS_V1_LIFETIME_PERSISTENT) : NULL;
    }
    if (wl.locked && wl.locked_surface == old) { zwp_locked_pointer_v1_destroy(wl.locked); wl.locked = NULL; wl.locked_surface = NULL; }
    update_lock();   /* follows the focus (and the lock's surface) */
    if (ww->ctype) { wp_content_type_v1_destroy(ww->ctype); ww->ctype = NULL; content_type_swapchain(ww); }   /* the content type moves too */
    wl_callback_add_listener(wl_display_sync(wl.display), &old_surface_listener, o);
    return lost;
}

void tt_wl_show(struct tt_wl_window *ww, bool show)
{
    if (!ww || !wl.ok) return;
    TT_TRACE("wayland: %s window %p (%s)\n", show ? "show" : "hide", ww->win ? ww->win->hwnd : NULL, ww->is_popup ? "popup" : "toplevel");
    if (ww->is_popup) {
        tt_wl_lock();
        if (show && !ww->shown) popup_map(ww);
        else if (!show && ww->shown) popup_unmap(ww);
        tt_wl_unlock();
        flush();
        return;
    }
    int lost = 0;
    tt_wl_lock();
    if (show && !ww->shown) {
        create_surfaces(ww);
        ww->shown = true;
        ww->configured = false;
        wl_surface_commit(ww->surface);    /* initial commit without buffer -> configure */
    } else if (!show && ww->shown) {
        ww->shown = false;
        ww->configured = false;   /* the new role objects get their own first configure */
        /* a paced frame may still wait in the compositor: the unmapping commit would queue behind it
         * and the new xdg_surface would meet its buffer (replace_surface) */
        update_inhibit(ww);
        bool queued = ww->surface && (ww->pace_waiting > 0 || ww->pace_wait_sent || ww->test_replace);
        ww->test_replace = false;
        ww->pace_hide_waiting = ww->pace_waiting;
        ww->pace_hide_wait_sent = ww->pace_wait_sent;
        if (ww->surface && !queued) { wl_surface_attach(ww->surface, NULL, 0, 0); wl_surface_commit(ww->surface); }
        /* xdg requires re-creating the role objects to map again (destroying the toplevel unmaps) */
        drop_dialog(ww);
        if (ww->deco) { zxdg_toplevel_decoration_v1_destroy(ww->deco); ww->deco = NULL; }
        if (ww->top) { xdg_toplevel_destroy(ww->top); ww->top = NULL; }
        owner_gone(ww);
        if (ww->xdg) { xdg_surface_destroy(ww->xdg); ww->xdg = NULL; }
        if (queued) lost = replace_surface(ww);
        else if (ww->surface) create_roles(ww);
    }
    tt_window *w = ww->win;
    tt_wl_unlock();
    flush();
    /* what the leave events of a replaced surface would have said (replace_surface) */
    if (w && (lost & 1)) { tt_user_on_pointer_enter(w, false); tt_user_on_pointer_buttons_lost(); }
    if (w && (lost & 2)) tt_user_on_focus(w, false);
}

static void warp_forget(struct tt_wl_window *ww);
void tt_wl_destroy(struct tt_wl_window *ww)
{
    if (!ww) return;
    tt_wl_lock();
    if (wl.pointer_focus == ww) wl.pointer_focus = NULL;
    if (wl.keyboard_focus == ww) wl.keyboard_focus = NULL;
    if (ww->attn) { ww->attn->ww = NULL; ww->attn = NULL; }   /* its token comes for nobody */
    warp_forget(ww);
    /* a compositor move/resize of this window ends with it: later pointer events must not take the dead
     * window for the grab's owner, and user32 learns that the drag is over (its hand drag state) */
    tt_window *grab_win = wl.grab_ww == ww ? ww->win : NULL;
    if (wl.grab_ww == ww) wl.grab_ww = NULL;
    /* a confinement, idle inhibitor or pointer lock made for its surfaces ends with them: kept, it
     * blocked the next one (each is made only while none exists), and its surface pointer could
     * match a later surface at the same address (replace_surface would move it there) */
    if (ww->surface || ww->vk_surface) {
        auto mine = [ww](struct wl_surface *s) { return s && (s == ww->surface || s == ww->vk_surface); };
        if (wl.confined && mine(wl.confined_surface)) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; }
        if (wl.idle_inhibitor && mine(wl.inhibit_surface)) { zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor); wl.idle_inhibitor = NULL; }
        if (wl.locked && mine(wl.locked_surface)) { zwp_locked_pointer_v1_destroy(wl.locked); wl.locked = NULL; }
        if (mine(wl.confined_surface)) wl.confined_surface = NULL;
        if (mine(wl.inhibit_surface)) wl.inhibit_surface = NULL;
        if (mine(wl.locked_surface)) wl.locked_surface = NULL;
    }
    ww->win = NULL;
    if (ww->surface) embeds_detach(ww->surface);
    for (int i = 0; i < 3; i++) { gdi_buf_free(&ww->gdi[i]); ww->gdi[i].owner = NULL; }
    free(ww->pend); ww->pend = NULL;
    if (ww->tearing) wp_tearing_control_v1_destroy(ww->tearing);
    if (ww->ctype) { wp_content_type_v1_destroy(ww->ctype); ww->ctype = NULL; }
    if (ww->ksi) { zwp_keyboard_shortcuts_inhibitor_v1_destroy(ww->ksi); ww->ksi = NULL; }
    if (ww->syncobj) wp_linux_drm_syncobj_surface_v1_destroy(ww->syncobj);
    ww->syncobj = NULL;
    dmabuf_fb_end(ww->content_fb);
    if (ww->vk_viewport) wp_viewport_destroy(ww->vk_viewport);
    if (ww->vk_sub) wl_subsurface_destroy(ww->vk_sub);
    /* vk_surface belongs to the Vulkan swapchain's lifetime; destroyed with the window */
    if (ww->vk_surface) wl_surface_destroy(ww->vk_surface);
    if (ww->deco) zxdg_toplevel_decoration_v1_destroy(ww->deco);
    grab_remove(ww);
    if (ww->popup) xdg_popup_destroy(ww->popup);
    drop_dialog(ww);
    if (ww->top) { xdg_toplevel_destroy(ww->top); ww->top = NULL; }
    owner_gone(ww);
    ww->parent_sent = NULL; ww->owner_ww = NULL;
    dlg.owned.erase(std::remove(dlg.owned.begin(), dlg.owned.end(), ww), dlg.owned.end());
    icon_release(ww->icon, ww->icon_bufs); ww->icon = NULL; ww->icon_bufs = NULL; ww->icon_on_top = false;
    if (ww->icon_images) { delete ww->icon_images; ww->icon_images = NULL; icon_sets--; }   /* the struct is kept, its pixels not */
    if (ww->xdg) xdg_surface_destroy(ww->xdg);
    if (ww->fscale) wp_fractional_scale_v1_destroy(ww->fscale);
    if (ww->viewport) wp_viewport_destroy(ww->viewport);
    if (ww->amod) wp_alpha_modifier_surface_v1_destroy(ww->amod);
    ww->amod = NULL; ww->amod_for = NULL; ww->amod_sent = UINT32_MAX; ww->input_rects = -1;
    if (ww->c_clip_on) pixman_region32_fini(&ww->c_clip);
    if (ww->in_on) pixman_region32_fini(&ww->in_rgn);
    ww->c_clip_on = ww->in_on = false;
    pace_detach(ww);
    free(ww->pace_log); ww->pace_log = NULL; ww->pace_nlog = 0;
    if (ww->surface) wl_surface_destroy(ww->surface);
    if (ww->bg) wl_buffer_destroy(ww->bg);
    /* in-flight events (configure_current) see a dead window: nothing left to use */
    ww->tearing = NULL; ww->vk_viewport = NULL; ww->vk_sub = NULL; ww->vk_surface = NULL; ww->deco = NULL; ww->popup = NULL; ww->top = NULL;
    ww->xdg = NULL; ww->fscale = NULL; ww->viewport = NULL; ww->surface = NULL; ww->bg = NULL; ww->shown = false;
    tt_wl_unlock();
    if (grab_win) tt_user_on_grab_end(grab_win);
    flush();
    /* listeners may still reference ww for in-flight events; leak the small struct */
}

void tt_wl_set_title(struct tt_wl_window *ww, const char *title)
{
    if (!ww || !ww->top) return;
    xdg_toplevel_set_title(ww->top, title);
    flush();
}

void tt_wl_set_app_size(struct tt_wl_window *ww, int w, int h, bool resizable)
{
    if (!ww) return;
    tt_wl_lock();
    if (w <= 0) w = 1;
    if (h <= 0) h = 1;
    ww->app_w = w; ww->app_h = h;
    ww->resizable = resizable;
    if (!ww->fullscreen && !ww->maximized) { ww->surf_w = w; ww->surf_h = h; }
    if (ww->top && !resizable) { xdg_toplevel_set_min_size(ww->top, w, h); xdg_toplevel_set_max_size(ww->top, w, h); }
    if (ww->configured && ww->shown && ww->surface) {
        update_vk_viewport(ww);
        attach_background(ww);
        wl_surface_commit(ww->surface);
    }
    tt_wl_unlock();
    flush();
}

void tt_wl_get_client_size(struct tt_wl_window *ww, int *w, int *h) { *w = ww->app_w; *h = ww->app_h; }
void tt_wl_set_content_offset(struct tt_wl_window *ww, int x, int y)
{
    if (!ww || (ww->content_x == x && ww->content_y == y)) return;
    tt_wl_lock();
    ww->content_x = x; ww->content_y = y;
    if (ww->configured && ww->shown && ww->surface && ww->vk_sub) { update_vk_viewport(ww); wl_surface_commit(ww->surface); }
    tt_wl_unlock();
    flush();
}

/* The compositor's answer to a set_(un)fullscreen request: a wl_display.sync sent after it is answered after the
 * compositor handled the request, so a configure that arrives after its done (or 500 ms after the request, a
 * compositor that never answers) is no longer one that predates the request, whatever its state: a compositor
 * may refuse the request (a KWin window rule) and user32 must not wait for a state that never comes (review 138
 * F2). Requests are numbered (fs_seq, under the Wayland lock); fs_done is the latest one answered (syncs are
 * answered in order). */
static uint32_t fs_seq, fs_done;
static bool fs_refuse_test;   /* test hook: the compositor ignores set_(un)fullscreen */
static void fs_sync_done(void *d, struct wl_callback *cb, uint32_t t)
{
    (void)t;
    wl_callback_destroy(cb);
    __atomic_store_n(&fs_done, (uint32_t)(uintptr_t)d, __ATOMIC_RELEASE);
}
static const struct wl_callback_listener fs_sync_listener = { fs_sync_done };
static int64_t mono_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec; }
/* under the lock: the request a configure arriving now answers (the low 28 bits, never 0), 0 none or not yet */
static uint32_t fs_settled(struct tt_wl_window *ww)
{
    if (!ww->fs_req) return 0;
    bool done = (int32_t)(__atomic_load_n(&fs_done, __ATOMIC_ACQUIRE) - ww->fs_req) >= 0 || mono_ns() - ww->fs_req_ns > 500000000;
    return done ? ww->fs_req & 0x0FFFFFFF : 0;
}
uint32_t tt_wl_set_fullscreen(struct tt_wl_window *ww, bool fs, int monitor)
{
    if (!ww) return 0;
    tt_wl_lock();
    ww->fullscreen = fs;
    if (ww->top && !fs_refuse_test) {
        if (fs) xdg_toplevel_set_fullscreen(ww->top, (struct wl_output *)tt_wl_monitor(monitor)->output);
        else xdg_toplevel_unset_fullscreen(ww->top);
    }
    do fs_seq++; while (!(fs_seq & 0x0FFFFFFF));
    ww->fs_req = fs_seq; ww->fs_req_ns = mono_ns();
    if (wl.ok) wl_callback_add_listener(wl_display_sync(wl.display), &fs_sync_listener, (void *)(uintptr_t)fs_seq);
    uint32_t r = fs_seq & 0x0FFFFFFF;
    update_inhibit(ww);
    tt_wl_unlock();
    flush();
    return r;
}
void tt_wl_test_refuse_fullscreen(bool on) { tt_wl_lock(); fs_refuse_test = on; tt_wl_unlock(); }
/* test hook: a configure from the compositor (flags as tt_user_on_configure's: 1 fullscreen, 2 maximized, 4 sized),
 * sent only once the window's last fullscreen request is answered (false: not yet) */
bool tt_wl_test_configure(struct tt_wl_window *ww, int w, int h, int flags)
{
    if (!ww) return false;
    tt_wl_lock();
    uint32_t settled = fs_settled(ww);
    tt_window *win = ww->win;
    tt_wl_unlock();
    if (!settled || !win) return false;
    tt_user_on_configure(win, w, h, flags & 1, flags & 2, true, flags & 4, settled);
    return true;
}
void tt_wl_set_maximized(struct tt_wl_window *ww, bool m)
{
    if (!ww) return;
    tt_wl_lock();
    ww->maximized = m;   /* until the compositor's configure says otherwise; a later mapping asks again */
    if (ww->top) { if (m) xdg_toplevel_set_maximized(ww->top); else xdg_toplevel_unset_maximized(ww->top); }
    tt_wl_unlock();
    flush();
}
/* SC_MOVE / SC_SIZE (WM_NCLBUTTONDOWN on a caption or border, or an application dragging its
 * borderless window): the compositor moves or resizes the toplevel, started with the serial of the
 * button press that is still held. edges: 0 move, else an xdg_toplevel resize edge. false: no button
 * is held (keyboard SC_MOVE, a click already over), nothing happens. */
static void ptr_button(void *d, struct wl_pointer *p, uint32_t serial, uint32_t t, uint32_t button, uint32_t state);
bool tt_wl_begin_grab(struct tt_wl_window *ww, int edges)
{
    if (!ww || !ww->top || !wl.ok) return false;
    tt_wl_lock();
    bool test = wl.test_serial == wl.button_serial && wl.test_serial;   /* an injected press (test hooks) */
    bool ok = wl.buttons_down > 0 && wl.button_serial && (wl.seat || test);
    if (ok) {
        wl.grab_ww = ww; wl.grab_left = false; wl.grab_edges = edges; wl.grab_resizing = false;
        wl.test_edges = edges; wl.test_grabs++;
        if (wl.seat && !test) {
            if (edges) xdg_toplevel_resize(ww->top, wl.seat, wl.button_serial, (uint32_t)edges);
            else xdg_toplevel_move(ww->top, wl.seat, wl.button_serial);
        }
    }
    tt_wl_unlock();
    if (ok) flush();
    return ok;
}
bool tt_wl_grab_active(struct tt_wl_window *ww) { return ww && wl.grab_ww == ww; }
/* test hooks: a pointer button as the compositor would send it (serial given), and the last grab */
void tt_wl_test_button(struct tt_wl_window *ww, uint32_t button, bool down, uint32_t serial)
{
    if (!ww) return;
    tt_wl_lock();
    wl.test_serial = serial;
    if (down && !wl.pointer_focus) wl.pointer_focus = ww;
    tt_wl_unlock();
    ptr_button(NULL, NULL, serial, 0, button, down ? WL_POINTER_BUTTON_STATE_PRESSED : WL_POINTER_BUTTON_STATE_RELEASED);
}
/* test hooks: the compositor's move ends as it does on KWin: the pointer left when it started, comes
 * back now, and the release went to the compositor */
/* test hooks: a configure with (true) or without (false) the resizing state */
void tt_wl_test_resizing(struct tt_wl_window *ww, bool resizing) { if (ww) grab_resize_state(ww, resizing); }
void tt_wl_test_reenter(struct tt_wl_window *ww)
{
    (void)ww;
    tt_wl_lock();
    wl.buttons_down = 0;
    if (wl.grab_ww) wl.grab_left = true;
    tt_wl_unlock();
    if (wl.grab_ww) grab_end();
}
int tt_wl_test_grab(uint32_t *serial, int *edges) { *serial = wl.button_serial; *edges = wl.test_edges; return wl.test_grabs; }
void tt_wl_set_minimized(struct tt_wl_window *ww) { if (ww && ww->top) { xdg_toplevel_set_minimized(ww->top); flush(); } }
void tt_wl_set_decorated(struct tt_wl_window *ww, bool deco)
{
    if (!ww) return;
    ww->decorated = deco;
    if (ww->deco) { zxdg_toplevel_decoration_v1_set_mode(ww->deco, deco ? ZXDG_TOPLEVEL_DECORATION_V1_MODE_SERVER_SIDE : ZXDG_TOPLEVEL_DECORATION_V1_MODE_CLIENT_SIDE); flush(); }
}
void tt_wl_activate(struct tt_wl_window *ww) { (void)ww; /* needs an activation token from a user action; see docs */ }

/* the content subsurface (Vulkan swapchains, frames from other processes); under the lock */
static void ensure_vk_surface(struct tt_wl_window *ww)
{
    create_surfaces(ww);
    if (!ww->vk_surface) {
        ww->vk_surface = wl_compositor_create_surface(wl.compositor);
        wl_surface_set_user_data(ww->vk_surface, ww);
        ww->vk_sub = wl_subcompositor_get_subsurface(wl.subcompositor, ww->vk_surface, ww->surface);
        wl_subsurface_set_position(ww->vk_sub, 0, 0);
        wl_subsurface_set_desync(ww->vk_sub);
        if (wl.viewporter) ww->vk_viewport = wp_viewporter_get_viewport(wl.viewporter, ww->vk_surface);
        update_vk_viewport(ww);
        if (ww->configured && ww->shown) wl_surface_commit(ww->surface);
        pres_request(ww, true);
    }
}
/* TITANIA_ALLOW_TEARING: async presentation for what Titania presents itself on the content surface
 * (OpenGL through EGL, frames from other processes). A Vulkan WSI owns the hint on its surface (Mesa
 * creates a wp_tearing_control for IMMEDIATE) and a second one is a protocol error that killed the
 * connection, so a Vulkan surface drops ours. Under the lock. */
static void own_tearing(struct tt_wl_window *ww, bool mine)
{
    if (mine && !ww->tearing && wl.allow_tearing) {
        ww->tearing = wp_tearing_control_manager_v1_get_tearing_control(wl.tearing_mgr, ww->vk_surface);
        wp_tearing_control_v1_set_presentation_hint(ww->tearing, WP_TEARING_CONTROL_V1_PRESENTATION_HINT_ASYNC);
    } else if (!mine && ww->tearing) {
        wp_tearing_control_v1_destroy(ww->tearing);   /* the hint reverts to vsync until the WSI sets its own */
        ww->tearing = NULL;
    }
}
/* ------------------------------------------------------------------ content-type-v1
 *
 * A window that presents through a swapchain (a Vulkan surface: DXVK, VKD3D-Proton, native Vulkan;
 * or an OpenGL window surface) is a game to the compositor: KWin's adaptive-sync policy and HDMI ALLM
 * key off the "game" content type. GDI-only windows keep the default (no object). The type goes on
 * the toplevel's own surface (the window the compositor knows), never on the content subsurface,
 * which Mesa's WSI owns. TITANIA_CONTENT_TYPE=none|game|video|photo replaces "game" (none: no hint). */
static struct { struct wp_content_type_manager_v1 *mgr; int type; bool parsed; } ct;
static int content_type_wanted(void)
{
    if (!ct.parsed) {
        const char *e = getenv("TITANIA_CONTENT_TYPE");
        ct.type = WP_CONTENT_TYPE_V1_TYPE_GAME;
        if (e && !strcmp(e, "none")) ct.type = WP_CONTENT_TYPE_V1_TYPE_NONE;
        else if (e && !strcmp(e, "video")) ct.type = WP_CONTENT_TYPE_V1_TYPE_VIDEO;
        else if (e && !strcmp(e, "photo")) ct.type = WP_CONTENT_TYPE_V1_TYPE_PHOTO;
        else if (e && *e && strcmp(e, "game")) tt_log("TITANIA_CONTENT_TYPE=%s: not none, game, video or photo; using game\n", e);
        ct.parsed = true;
    }
    return ct.type;
}
/* under the lock: ww got a swapchain */
static void content_type_swapchain(struct tt_wl_window *ww)
{
    int t = content_type_wanted();
    if (!ct.mgr || !ww->surface || ww->ctype || t == WP_CONTENT_TYPE_V1_TYPE_NONE) return;
    ww->ctype = wp_content_type_manager_v1_get_surface_content_type(ct.mgr, ww->surface);
    wp_content_type_v1_set_content_type(ww->ctype, (uint32_t)t);
    ww->ctype_value = t;
    if (ww->configured && ww->shown) wl_surface_commit(ww->surface);   /* double-buffered */
}
/* test hooks: the content type sent for ww (0 none/no object) */
int tt_wl_test_content_type(struct tt_wl_window *ww) { return ww && ww->ctype ? ww->ctype_value : 0; }

static void *content_surface(struct tt_wl_window *ww, void **display, bool wsi)
{
    if (!ww || !wl.ok) return NULL;
    tt_wl_lock();
    ensure_vk_surface(ww);
    own_tearing(ww, !wsi);
    content_type_swapchain(ww);
    /* a presenter of our own on the content surface: the surface's one syncobj object is its to
     * create (Mesa's WSI does), and a commit of its buffer without points while ours exists would be
     * a protocol error. GL surfaces are never given back, so they count for good. */
    ww->local_presenters++;   /* the channels of other processes on the window see it (xwindow.cpp) */
    if (ww->syncobj) { wp_linux_drm_syncobj_surface_v1_destroy(ww->syncobj); ww->syncobj = NULL; }
    *display = wl.display;
    struct wl_surface *s = ww->vk_surface;
    tt_wl_unlock();
    flush();
    return s;
}
void *tt_wl_vulkan_surface(struct tt_wl_window *ww, void **display) { return content_surface(ww, display, true); }
void *tt_wl_content_surface(struct tt_wl_window *ww, void **display) { return content_surface(ww, display, false); }
/* the Vulkan surface made with tt_wl_vulkan_surface is destroyed */
void tt_wl_vulkan_surface_gone(struct tt_wl_window *ww)
{
    if (!ww) return;
    tt_wl_lock();
    if (ww->local_presenters > 0) ww->local_presenters--;
    tt_wl_unlock();
}

/* OpenGL frame pacing: a frame callback on the content subsurface, requested before the commit
 * eglSwapBuffers makes. *flag becomes 1 (futex-woken) when the compositor wants the next frame.
 * `flag` must stay valid until then (opengl.cpp never frees its surface records). */
static void content_frame_done(void *data, struct wl_callback *cb, uint32_t t)
{
    (void)t;
    uint32_t *f = (uint32_t *)data;
    __atomic_store_n(f, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, f, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    wl_callback_destroy(cb);
}
static const struct wl_callback_listener content_frame_listener = { content_frame_done };
bool tt_wl_content_frame(struct tt_wl_window *ww, uint32_t *flag)
{
    if (!ww || !wl.ok) return false;
    tt_wl_lock();
    bool ok = ww->vk_surface != NULL;
    if (ok) {
        __atomic_store_n(flag, 0, __ATOMIC_RELEASE);
        struct wl_callback *cb = wl_surface_frame(ww->vk_surface);
        wl_callback_add_listener(cb, &content_frame_listener, flag);
    }
    tt_wl_unlock();
    return ok;
}

bool tt_wl_has_tearing_control(void) { return wl.tearing_mgr != NULL; }

/* ------------------------------------------------------------------ dmabufs from other processes */

static std::vector<std::pair<uint32_t, uint64_t>> dmabuf_mods;   /* (DRM format, modifier) the compositor takes: v3 modifier events */
static void dmabuf_format(void *d, struct zwp_linux_dmabuf_v1 *z, uint32_t f) { (void)d; (void)z; (void)f; }   /* v3 sends modifier events */
static void dmabuf_modifier(void *d, struct zwp_linux_dmabuf_v1 *z, uint32_t f, uint32_t hi, uint32_t lo)
{
    (void)d; (void)z;
    tt_wl_lock(); dmabuf_mods.push_back({ f, ((uint64_t)hi << 32) | lo }); tt_wl_unlock();
}
static const struct zwp_linux_dmabuf_v1_listener dmabuf_listener = { dmabuf_format, dmabuf_modifier };

/* linux-dmabuf v4: feedback objects (the default one, and one per content surface that gets
 * frames of another process). A feedback is a format table (an fd to map: 16-byte entries of
 * format, padding, modifier) and tranches of indices into it, best first, each with flags; `done`
 * makes the tranches received since the last one current. State under the lock; the structs are
 * never freed (an event may be on its way to the listener). */
struct dmabuf_fb {
    struct zwp_linux_dmabuf_feedback_v1 *obj;
    void *table; size_t table_size;
    std::vector<tt_dmabuf_fmt> tranche, pending, current;
    uint32_t tranche_flags;
    bool done;
};
static dmabuf_fb dmabuf_default;
static void dfb_done(void *d, struct zwp_linux_dmabuf_feedback_v1 *o)
{
    (void)o; dmabuf_fb *f = (dmabuf_fb *)d;
    tt_wl_lock();
    f->current.swap(f->pending); f->pending.clear(); f->tranche.clear(); f->tranche_flags = 0;
    f->done = true;
    tt_wl_unlock();
}
static void dfb_table(void *d, struct zwp_linux_dmabuf_feedback_v1 *o, int32_t fd, uint32_t size)
{
    (void)o; dmabuf_fb *f = (dmabuf_fb *)d;
    void *m = size ? mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0) : MAP_FAILED;
    close(fd);
    tt_wl_lock();
    if (f->table) munmap(f->table, f->table_size);
    f->table = m == MAP_FAILED ? NULL : m; f->table_size = f->table ? size : 0;
    tt_wl_unlock();
}
static void dfb_device(void *d, struct zwp_linux_dmabuf_feedback_v1 *o, struct wl_array *dev) { (void)d; (void)o; (void)dev; }
static void dfb_tranche_done(void *d, struct zwp_linux_dmabuf_feedback_v1 *o)
{
    (void)o; dmabuf_fb *f = (dmabuf_fb *)d;
    tt_wl_lock();
    for (tt_dmabuf_fmt e : f->tranche) {   /* a pair keeps the place (and flags) of the first, best tranche that has it */
        bool have = false;
        for (const tt_dmabuf_fmt &p : f->pending) if (p.format == e.format && p.modifier == e.modifier) { have = true; break; }
        e.flags = (f->tranche_flags & ZWP_LINUX_DMABUF_FEEDBACK_V1_TRANCHE_FLAGS_SCANOUT) ? XPF_SCANOUT : 0;
        if (!have) f->pending.push_back(e);
    }
    f->tranche.clear(); f->tranche_flags = 0;
    tt_wl_unlock();
}
static void dfb_tranche_formats(void *d, struct zwp_linux_dmabuf_feedback_v1 *o, struct wl_array *idx)
{
    (void)o; dmabuf_fb *f = (dmabuf_fb *)d;
    tt_wl_lock();
    for (size_t i = 0; i + 2 <= idx->size; i += 2) {
        uint16_t k; memcpy(&k, (const char *)idx->data + i, 2);
        if (((size_t)k + 1) * 16 > f->table_size) continue;   /* beyond the table (or no table): not a format */
        tt_dmabuf_fmt e = {};
        memcpy(&e.format, (const char *)f->table + (size_t)k * 16, 4);
        memcpy(&e.modifier, (const char *)f->table + (size_t)k * 16 + 8, 8);
        f->tranche.push_back(e);
    }
    tt_wl_unlock();
}
static void dfb_tranche_flags(void *d, struct zwp_linux_dmabuf_feedback_v1 *o, uint32_t flags)
{
    (void)o; dmabuf_fb *f = (dmabuf_fb *)d;
    tt_wl_lock(); f->tranche_flags = flags; tt_wl_unlock();
}
static const struct zwp_linux_dmabuf_feedback_v1_listener dfb_listener = { dfb_done, dfb_table, dfb_device, dfb_tranche_done, dfb_device, dfb_tranche_formats, dfb_tranche_flags };
/* the feedback's surface goes; under the lock */
static void dmabuf_fb_end(struct dmabuf_fb *f)
{
    if (!f) return;
    if (f->obj) zwp_linux_dmabuf_feedback_v1_destroy(f->obj);
    f->obj = NULL;
    if (f->table) munmap(f->table, f->table_size);
    f->table = NULL; f->table_size = 0;
    f->tranche.clear(); f->pending.clear(); f->current.clear(); f->done = false;
}
uint64_t tt_wl_dmabuf_window_formats(tt_window *w, std::vector<tt_dmabuf_fmt> *out, bool wait)
{
    out->clear();
    if (!tt_wl_available() || !wl.dmabuf) return 0;
    tt_wl_lock();
    struct tt_wl_window *ww = (w && !w->destroyed && w->wl && w->wl->surface) ? w->wl : NULL;
    dmabuf_fb *sf = NULL;
    if (ww && wl.dmabuf_version >= 4) {
        if (!ww->content_fb && wait) {
            ensure_vk_surface(ww);
            ww->content_fb = new dmabuf_fb{};
            ww->content_fb->obj = zwp_linux_dmabuf_v1_get_surface_feedback(wl.dmabuf, ww->vk_surface);
            zwp_linux_dmabuf_feedback_v1_add_listener(ww->content_fb->obj, &dfb_listener, ww->content_fb);
            flush();
        }
        sf = ww->content_fb;
        /* the first feedback comes with the compositor's next events: a moment, not on the event thread */
        for (int i = 0; wait && sf && sf->obj && !sf->done && i < 100; i++) { tt_wl_unlock(); usleep(5000); tt_wl_lock(); }
        if (sf && (ww->win != w || !sf->done)) sf = NULL;   /* the window went meanwhile, or no answer: the default list */
    }
    if (sf) *out = sf->current;
    else if (wl.dmabuf_version >= 4) *out = dmabuf_default.current;
    else for (auto &p : dmabuf_mods) out->push_back({ p.first, 0, p.second });
    /* scan-out only means something while the window covers its output */
    bool fs = sf && ww->fullscreen;
    uint64_t key = 0xcbf29ce484222325ull;
    if (wl.test_scanout & 4) std::reverse(out->begin(), out->end());
    for (tt_dmabuf_fmt &e : *out) {
        if (fs && (wl.test_scanout & 3) == 1) e.flags = XPF_SCANOUT;
        if (fs && (wl.test_scanout & 3) == 2) e.flags = e.modifier != wl.test_scanout_mod ? XPF_SCANOUT : 0;
        if (!fs) e.flags = 0;
        key = (key ^ e.format) * 0x100000001b3ull; key = (key ^ e.flags) * 0x100000001b3ull; key = (key ^ e.modifier) * 0x100000001b3ull;
    }
    tt_wl_unlock();
    return key ? key : 1;
}
void tt_wl_test_dmabuf_scanout(int mode, uint64_t modifier) { tt_wl_lock(); wl.test_scanout = mode; wl.test_scanout_mod = modifier; tt_wl_unlock(); }
int tt_wl_test_dmabuf_feedback(const void *table, uint32_t size, const void *scan, uint32_t nscan, const void *rest, uint32_t nrest, tt_dmabuf_fmt *out, int max)
{
    static dmabuf_fb f;   /* one test at a time */
    int fd = memfd_create("titania-dmabuf-test", MFD_CLOEXEC);
    if (fd < 0) return -1;
    if (size && write(fd, table, size) != (ssize_t)size) { close(fd); return -1; }
    dfb_table(&f, NULL, fd, size);
    struct wl_array a = { nscan, nscan, (void *)scan }, b = { nrest, nrest, (void *)rest };
    dfb_tranche_formats(&f, NULL, &a); dfb_tranche_flags(&f, NULL, ZWP_LINUX_DMABUF_FEEDBACK_V1_TRANCHE_FLAGS_SCANOUT); dfb_tranche_done(&f, NULL);
    dfb_tranche_formats(&f, NULL, &b); dfb_tranche_done(&f, NULL);
    dfb_done(&f, NULL);
    tt_wl_lock();
    int n = 0;
    for (const tt_dmabuf_fmt &e : f.current) if (n < max) out[n++] = e;
    dmabuf_fb_end(&f);
    tt_wl_unlock();
    return n;
}
struct dmabuf_rel { void (*cb)(void *); void *data; };
static void dmabuf_release(void *d, struct wl_buffer *b) { (void)b; dmabuf_rel *r = (dmabuf_rel *)d; r->cb(r->data); }
static const struct wl_buffer_listener dmabuf_buffer_listener = { dmabuf_release };
struct wl_buffer *tt_wl_dmabuf_create(int fd, int w, int h, uint32_t format, uint64_t modifier, uint32_t offset, uint32_t stride,
                                      void (*release)(void *), void *data)
{
    if (!tt_wl_available() || !wl.dmabuf) return NULL;
    tt_wl_lock();
    struct zwp_linux_buffer_params_v1 *p = zwp_linux_dmabuf_v1_create_params(wl.dmabuf);
    zwp_linux_buffer_params_v1_add(p, fd, 0, offset, stride, (uint32_t)(modifier >> 32), (uint32_t)modifier);
    struct wl_buffer *b = zwp_linux_buffer_params_v1_create_immed(p, w, h, format, 0);
    zwp_linux_buffer_params_v1_destroy(p);
    /* the listener data lives as long as the buffer could still be released: leaked with it */
    wl_buffer_add_listener(b, &dmabuf_buffer_listener, new dmabuf_rel{ release, data });
    tt_wl_unlock();
    flush();
    return b;
}
void tt_wl_buffer_destroy(struct wl_buffer *b)
{
    if (!b) return;
    tt_wl_lock(); wl_buffer_destroy(b); tt_wl_unlock();
    flush();
}
struct remote_frame { void (*cb)(void *); void *data; };
static void remote_frame_done(void *d, struct wl_callback *cb, uint32_t t)
{
    (void)t;
    remote_frame *f = (remote_frame *)d;
    wl_callback_destroy(cb);
    tt_wl_lock(); f->cb(f->data); tt_wl_unlock();
    delete f;
}
static const struct wl_callback_listener remote_frame_listener = { remote_frame_done };
/* linux-drm-syncobj-v1 for those frames */
bool tt_wl_syncobj_usable(tt_window *w)
{
    if (!tt_wl_available() || !wl.syncobj_mgr || !wl.dmabuf || !w) return false;
    tt_wl_lock();
    struct tt_wl_window *ww = (!w->destroyed && w->wl) ? w->wl : NULL;
    bool ok = ww && ww->local_presenters == 0;
    tt_wl_unlock();
    return ok;
}
bool tt_wl_syncobj_available(void) { return tt_wl_available() && wl.syncobj_mgr && wl.dmabuf; }
bool tt_wl_remote_blocked(tt_window *w)
{
    if (!tt_wl_available() || !wl.syncobj_mgr || !w) return false;
    tt_wl_lock();
    struct tt_wl_window *ww = (!w->destroyed && w->wl) ? w->wl : NULL;
    bool blocked = ww && ww->local_presenters > 0;
    tt_wl_unlock();
    return blocked;
}
struct wp_linux_drm_syncobj_timeline_v1 *tt_wl_syncobj_import(int fd)
{
    if (!tt_wl_available() || !wl.syncobj_mgr || fd < 0) return NULL;
    /* importing anything but a DRM syncobj is a protocol error (invalid_timeline) that ends the
     * connection: another process's mistake must not cost this one its windows */
    char path[40], link[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(path, link, sizeof link - 1);
    if (n <= 0) return NULL;
    link[n] = 0;
    if (strcmp(link, "anon_inode:syncobj_file")) return NULL;
    tt_wl_lock();
    struct wp_linux_drm_syncobj_timeline_v1 *t = wp_linux_drm_syncobj_manager_v1_import_timeline(wl.syncobj_mgr, fd);
    tt_wl_unlock();
    flush();
    return t;
}
void tt_wl_syncobj_timeline_destroy(struct wp_linux_drm_syncobj_timeline_v1 *t)
{
    if (!t) return;
    tt_wl_lock(); wp_linux_drm_syncobj_timeline_v1_destroy(t); tt_wl_unlock();
    flush();
}
/* wp_presentation feedback for one such commit (tt_wl_frame.shown) */
struct remote_shown { void (*cb)(void *, int64_t); void *data; };
static void remote_shown_output(void *d, struct wp_presentation_feedback *f, struct wl_output *o) { (void)d; (void)f; (void)o; }
static void remote_shown_presented(void *d, struct wp_presentation_feedback *f, uint32_t sec_hi, uint32_t sec_lo, uint32_t nsec,
                                   uint32_t refresh, uint32_t seq_hi, uint32_t seq_lo, uint32_t flags)
{
    (void)refresh; (void)seq_hi; (void)seq_lo; (void)flags;
    remote_shown *r = (remote_shown *)d;
    int64_t ns = (int64_t)(((uint64_t)sec_hi << 32) | sec_lo) * 1000000000 + nsec;
    if (wl.pres_clock != CLOCK_MONOTONIC) {   /* as fb_presented: shift by the clocks' offset now */
        struct timespec a, b;
        clock_gettime(wl.pres_clock, &a); clock_gettime(CLOCK_MONOTONIC, &b);
        ns += ((int64_t)b.tv_sec - a.tv_sec) * 1000000000 + (b.tv_nsec - a.tv_nsec);
    }
    wp_presentation_feedback_destroy(f);
    r->cb(r->data, ns > 0 ? ns : 1);
    delete r;
}
static void remote_shown_discarded(void *d, struct wp_presentation_feedback *f)
{
    remote_shown *r = (remote_shown *)d;
    wp_presentation_feedback_destroy(f);
    r->cb(r->data, 0);
    delete r;
}
static const struct wp_presentation_feedback_listener remote_shown_listener = { remote_shown_output, remote_shown_presented, remote_shown_discarded };
bool tt_wl_present_buffer(tt_window *w, struct wl_buffer *b, int bw, int bh, void (*frame_done)(void *), void *data, const tt_wl_frame *f)
{
    if (!wl.ok || !b) return false;
    tt_wl_lock();
    struct tt_wl_window *ww = (!w->destroyed && w->wl) ? w->wl : NULL;   /* DestroyWindow marks the window before taking this lock */
    bool on = ww && ww->configured && ww->shown;
    bool sync = f && f->point;
    /* points need the timelines and the protocol; and with the protocol, a presenter of our own owns the
     * surface's one syncobj object (Mesa's WSI makes it with its swapchain): a commit of ours without
     * points would then be the protocol error no_acquire_point, with points we would need the object */
    if (on && sync && (!wl.syncobj_mgr || !f->acquire || !f->release)) on = false;
    if (on && wl.syncobj_mgr && ww->local_presenters > 0) on = false;
    if (on) {
        ensure_vk_surface(ww);
        own_tearing(ww, true);
        if (sync) {
            if (!ww->syncobj) ww->syncobj = wp_linux_drm_syncobj_manager_v1_get_surface(wl.syncobj_mgr, ww->vk_surface);
            wp_linux_drm_syncobj_surface_v1_set_acquire_point(ww->syncobj, f->acquire, (uint32_t)(f->point >> 32), (uint32_t)f->point);
            wp_linux_drm_syncobj_surface_v1_set_release_point(ww->syncobj, f->release, (uint32_t)(f->point >> 32), (uint32_t)f->point);
        } else if (ww->syncobj) {   /* an implicitly synchronised frame (a second swapchain without it): no points, so no object */
            wp_linux_drm_syncobj_surface_v1_destroy(ww->syncobj); ww->syncobj = NULL;
        }
        wl_surface_attach(ww->vk_surface, b, 0, 0);
        wl_surface_damage_buffer(ww->vk_surface, 0, 0, bw, bh);
        if (frame_done) wl_callback_add_listener(wl_surface_frame(ww->vk_surface), &remote_frame_listener, new remote_frame{ frame_done, data });
        if (f && f->shown && wl.presentation)
            wp_presentation_feedback_add_listener(wp_presentation_feedback(wl.presentation, ww->vk_surface), &remote_shown_listener, new remote_shown{ f->shown, f->shown_data });
        wl_surface_commit(ww->vk_surface);
    }
    bool told = on && f && f->shown && wl.presentation;
    tt_wl_unlock();
    if (on) flush();
    if (on && f && f->shown && !told) f->shown(f->shown_data, 0);   /* no wp_presentation: never known */
    return on;
}

/* ------------------------------------------------------------------ child windows of other processes
 *
 * An embedded child (xwindow.cpp) is a desynchronised wl_subsurface of its host toplevel's surface,
 * above the toplevel's own content: frames of the child's process commit on it directly, paced by its
 * frame callbacks; the place changes with a commit of the toplevel surface. Clipping by the ancestors is
 * the viewport's source rectangle; the input region is empty, so pointer events stay with the toplevel,
 * whose process hit-tests and forwards them. A hide that replaces the toplevel surface (replace_surface)
 * leaves the subsurface inert: the next placement makes a new one on the new surface. Under tt_wl_lock. */
struct tt_wl_embed {
    struct wl_surface *surface;
    struct wl_subsurface *sub;
    struct wp_viewport *vp;
    struct wl_surface *parent;          /* the toplevel surface the subsurface belongs to (NULL: none any more) */
    uint64_t parent_serial;             /* its surf_serial: a new surface at the same address is another one */
    struct wp_linux_drm_syncobj_surface_v1 *syncobj;
    RECT pos, vis;                      /* surface pixels of the host (app units); vis relative to pos */
    double sx, sy;                      /* app units -> surface coordinates of the host */
    int px, py;                         /* the subsurface position sent last */
    struct wl_buffer *buf; int bw, bh;  /* attached now */
    bool placed, mapped;
    bool keep, kept;                    /* the attached frame is a swapchain's / it is kept while unmapped (embed_unmap) */
    unsigned reshown;                   /* kept frames shown again (test hook) */
    unsigned gen;                       /* subsurfaces made for it: a new one goes on top of its siblings */
    unsigned above_gen;                 /* nested (topic 107): the gen of the embed it was placed above */
};
static std::vector<struct tt_wl_embed *> wl_embeds;   /* live ones, under tt_wl_lock */
static void embed_unmap(struct tt_wl_embed *e);
/* the toplevel surface s is given up (replace_surface) or destroyed: subsurfaces of embedded children on
 * it go now (review 104b M4: a later surface at the same address looked like the same one, and the
 * child never appeared again); the next placement makes new ones. Under tt_wl_lock. */
static void embeds_detach(struct wl_surface *s)
{
    if (!s) return;
    for (struct tt_wl_embed *e : wl_embeds) {
        if (e->parent != s) continue;
        embed_unmap(e);
        if (e->sub) wl_subsurface_destroy(e->sub);
        e->sub = NULL; e->parent = NULL; e->parent_serial = 0;
        e->placed = false;
    }
}
struct tt_wl_embed *tt_wl_embed_create(void)
{
    if (!tt_wl_available() || !wl.compositor || !wl.subcompositor) return NULL;
    struct tt_wl_embed *e = new tt_wl_embed();
    tt_wl_lock();
    e->surface = wl_compositor_create_surface(wl.compositor);
    struct wl_region *none = wl_compositor_create_region(wl.compositor);   /* the toplevel takes the pointer */
    wl_surface_set_input_region(e->surface, none);
    wl_region_destroy(none);
    if (wl.viewporter) e->vp = wp_viewporter_get_viewport(wl.viewporter, e->surface);
    wl_embeds.push_back(e);
    tt_wl_unlock();
    return e;
}
void tt_wl_embed_destroy(struct tt_wl_embed *e)
{
    if (!e) return;
    tt_wl_lock();
    wl_embeds.erase(std::remove(wl_embeds.begin(), wl_embeds.end(), e), wl_embeds.end());
    if (e->syncobj) wp_linux_drm_syncobj_surface_v1_destroy(e->syncobj);
    if (e->vp) wp_viewport_destroy(e->vp);
    if (e->sub) wl_subsurface_destroy(e->sub);
    wl_surface_destroy(e->surface);
    tt_wl_unlock();
    flush();
    delete e;
}
/* the viewport for the attached buffer: the visible part, scaled to the host's surface coordinates */
static bool embed_view(struct tt_wl_embed *e)
{
    int pw = e->pos.right - e->pos.left, ph = e->pos.bottom - e->pos.top;
    int vw = e->vis.right - e->vis.left, vh = e->vis.bottom - e->vis.top;
    if ((!e->buf && !e->mapped) || !e->placed || pw <= 0 || ph <= 0 || vw <= 0 || vh <= 0) return false;
    /* both edges rounded once, as the position is (review 104b L3: width rounded on its own left a seam) */
    int dw = (int)(lround((e->pos.left + e->vis.right) * e->sx) - lround((e->pos.left + e->vis.left) * e->sx));
    int dh = (int)(lround((e->pos.top + e->vis.bottom) * e->sy) - lround((e->pos.top + e->vis.top) * e->sy));
    if (dw < 1 || dh < 1) return false;
    if (e->vp) {
        /* the source in buffer pixels (a swapchain's extent may differ from the window's size) */
        double fx = (double)e->bw / pw, fy = (double)e->bh / ph;
        double x0 = e->vis.left * fx, y0 = e->vis.top * fy, x1 = e->vis.right * fx, y1 = e->vis.bottom * fy;
        x0 = std::max(0.0, std::min(x0, (double)e->bw)); x1 = std::max(x0, std::min(x1, (double)e->bw));
        y0 = std::max(0.0, std::min(y0, (double)e->bh)); y1 = std::max(y0, std::min(y1, (double)e->bh));
        if (x1 - x0 < 1.0 / 256 || y1 - y0 < 1.0 / 256) return false;
        wp_viewport_set_source(e->vp, wl_fixed_from_double(x0), wl_fixed_from_double(y0), wl_fixed_from_double(x1 - x0), wl_fixed_from_double(y1 - y0));
        wp_viewport_set_destination(e->vp, dw, dh);
    } else if (vw != pw || vh != ph || e->bw != pw || e->bh != ph) return false;   /* no clipping without wp_viewport: only whole frames */
    return true;
}
/* true: the child is visible here but nothing is attached (hidden before, or new): its process must
 * send a frame (XE_EXPOSE) */
/* Not on screen any more. A swapchain's frame stays attached (review 104b M3): the subsurface role goes
 * instead, which unmaps the surface without giving the buffer back, and the frame is shown again when
 * the child is (a presenter that only draws on damage has nothing else to show; with explicit sync the
 * compositor would signal its release point and the image would be reused). GDI frames are detached
 * (the child's process sends the whole frame again on XE_EXPOSE). Under tt_wl_lock. */
static void embed_unmap(struct tt_wl_embed *e)
{
    if (!e->mapped) return;
    if (e->keep && e->buf) {
        if (e->sub) wl_subsurface_destroy(e->sub);
        e->sub = NULL; e->parent = NULL; e->parent_serial = 0;
        e->kept = true;
    } else {
        wl_surface_attach(e->surface, NULL, 0, 0); wl_surface_commit(e->surface);
        e->buf = NULL;
    }
    e->mapped = false;
}
/* a nested child's subsurface stays above its outer one's: a sibling made later (the outer's, after a new
 * toplevel surface) would cover it. Under tt_wl_lock; true: restacked (the parent's next commit applies it) */
static bool embed_restack(struct tt_wl_embed *e, struct tt_wl_embed *above, bool force)
{
    if (!above || !e->sub || !above->sub || above->parent != e->parent || (!force && above->gen == e->above_gen)) return false;
    wl_subsurface_place_above(e->sub, above->surface);
    e->above_gen = above->gen;
    return true;
}
bool tt_wl_embed_place(struct tt_wl_embed *e, tt_window *top, RECT pos, RECT vis, struct tt_wl_embed *above)
{
    if (!e) return false;
    tt_wl_lock();
    struct tt_wl_window *ww = top && !top->destroyed ? top->wl : NULL;
    bool on = ww && ww->surface && ww->shown && !ww->is_popup;
    bool want = on && vis.right > vis.left && vis.bottom > vis.top;
    e->pos = pos; e->vis = vis;
    e->sx = ww && ww->app_w > 0 ? (double)ww->surf_w / ww->app_w : 1.0;
    e->sy = ww && ww->app_h > 0 ? (double)ww->surf_h / ww->app_h : 1.0;
    if (!want) embed_unmap(e);
    /* first placement, or the toplevel has a new surface (a kept frame gets its role back only when it
     * is to be seen: with a role on a mapped parent it would be shown) */
    if (on && (!e->parent || e->parent_serial != ww->surf_serial) && (want || !e->kept)) {
        embed_unmap(e);
        if (e->sub) wl_subsurface_destroy(e->sub);
        e->sub = wl_subcompositor_get_subsurface(wl.subcompositor, e->surface, ww->surface);
        wl_subsurface_set_desync(e->sub);
        if (ww->vk_surface) wl_subsurface_place_above(e->sub, ww->vk_surface);
        e->parent = ww->surface; e->parent_serial = ww->surf_serial;
        e->px = e->py = INT_MIN;
        e->gen++;
        e->above_gen = 0;
    }
    e->placed = on;
    if (on && e->sub) {
        int x = (int)lround((pos.left + vis.left) * e->sx), y = (int)lround((pos.top + vis.top) * e->sy);
        bool moved = x != e->px || y != e->py;
        moved |= embed_restack(e, above, e->above_gen == 0);
        if (moved) { wl_subsurface_set_position(e->sub, x, y); e->px = x; e->py = y; }
        if (e->mapped) {
            if (!embed_view(e)) embed_unmap(e);   /* clipped away */
            else wl_surface_commit(e->surface);
        } else if (e->kept && want) {   /* the swapchain's frame kept through the hide */
            if (embed_view(e)) {
                /* attached again with full damage: a commit that attaches nothing on a surface that kept
                 * its buffer through a role change may or may not map it (review 104b R1). With explicit
                 * sync the commit carries no new buffer (a second attach would need new points, and the
                 * old release point would be signalled while the frame is on screen). */
                if (!e->syncobj) { wl_surface_attach(e->surface, e->buf, 0, 0); wl_surface_damage_buffer(e->surface, 0, 0, INT32_MAX, INT32_MAX); }
                wl_surface_commit(e->surface); e->mapped = true; e->kept = false; e->reshown++;
            }
        }
        if (moved && ww->configured) wl_surface_commit(ww->surface);   /* the position is the parent's state */
    }
    bool need = want && !e->mapped;
    tt_wl_unlock();
    flush();
    return need;
}
bool tt_wl_embed_stale(struct tt_wl_embed *e, tt_window *top, struct tt_wl_embed *above)
{
    if (!e) return false;
    tt_wl_lock();
    struct tt_wl_window *ww = top && !top->destroyed ? top->wl : NULL;
    bool on = ww && ww->surface && ww->shown && !ww->is_popup, stale = on != e->placed;
    if (on && !stale) {
        double sx = ww->app_w > 0 ? (double)ww->surf_w / ww->app_w : 1.0, sy = ww->app_h > 0 ? (double)ww->surf_h / ww->app_h : 1.0;
        stale = !e->parent || e->parent_serial != ww->surf_serial || sx != e->sx || sy != e->sy;
        if (above && above->sub && above->parent == e->parent && above->gen != e->above_gen) stale = true;   /* restack */
    }
    tt_wl_unlock();
    return stale;
}
bool tt_wl_embed_placed(struct tt_wl_embed *e) { if (!e) return false; tt_wl_lock(); bool p = e->placed; tt_wl_unlock(); return p; }
unsigned tt_wl_embed_reshown(struct tt_wl_embed *e) { if (!e) return 0; tt_wl_lock(); unsigned n = e->reshown; tt_wl_unlock(); return n; }
int tt_wl_test_cursor_idc(void) { tt_wl_lock(); int i = wl.cursor_idc; tt_wl_unlock(); return i; }
bool tt_wl_embed_present(struct tt_wl_embed *e, struct wl_buffer *b, int bw, int bh, const RECT *damage, void (*frame_done)(void *), void *data, const tt_wl_frame *f)
{
    if (!e || !b || !wl.ok) return false;
    bool sync = f && f->point;
    tt_wl_lock();
    int obw = e->bw, obh = e->bh;
    bool was = e->mapped;
    e->buf = b; e->bw = bw; e->bh = bh;
    bool on = embed_view(e);
    if (on && sync && (!wl.syncobj_mgr || !f->acquire || !f->release)) on = false;
    if (!on) {   /* not on screen (the frame goes back): nothing stays attached */
        if (was || e->kept) { wl_surface_attach(e->surface, NULL, 0, 0); wl_surface_commit(e->surface); }
        e->mapped = false; e->buf = NULL; e->kept = false;
        tt_wl_unlock();
        if (was) flush();
        return false;
    }
    if (sync) {
        if (!e->syncobj) e->syncobj = wp_linux_drm_syncobj_manager_v1_get_surface(wl.syncobj_mgr, e->surface);
        wp_linux_drm_syncobj_surface_v1_set_acquire_point(e->syncobj, f->acquire, (uint32_t)(f->point >> 32), (uint32_t)f->point);
        wp_linux_drm_syncobj_surface_v1_set_release_point(e->syncobj, f->release, (uint32_t)(f->point >> 32), (uint32_t)f->point);
    } else if (e->syncobj) { wp_linux_drm_syncobj_surface_v1_destroy(e->syncobj); e->syncobj = NULL; }
    wl_surface_attach(e->surface, b, 0, 0);
    RECT d = damage ? *damage : RECT{};   /* inside the buffer (another process's numbers) */
    d.left = std::max(0L, std::min((long)bw, (long)d.left)); d.right = std::max((long)d.left, std::min((long)bw, (long)d.right));
    d.top = std::max(0L, std::min((long)bh, (long)d.top)); d.bottom = std::max((long)d.top, std::min((long)bh, (long)d.bottom));
    if (damage && d.right > d.left && d.bottom > d.top && bw == obw && bh == obh && was)
        wl_surface_damage_buffer(e->surface, d.left, d.top, d.right - d.left, d.bottom - d.top);
    else wl_surface_damage_buffer(e->surface, 0, 0, INT32_MAX, INT32_MAX);
    if (frame_done) wl_callback_add_listener(wl_surface_frame(e->surface), &remote_frame_listener, new remote_frame{ frame_done, data });
    bool told = f && f->shown && wl.presentation;
    if (told) wp_presentation_feedback_add_listener(wp_presentation_feedback(wl.presentation, e->surface), &remote_shown_listener, new remote_shown{ f->shown, f->shown_data });
    wl_surface_commit(e->surface);
    e->mapped = true; e->kept = false;
    e->keep = !damage;   /* a swapchain's frame (GDI frames have their damage) */
    tt_wl_unlock();
    flush();
    if (f && f->shown && !told) f->shown(f->shown_data, 0);
    return true;
}
/* a buffer goes away (its process freed it): it is no longer what is attached (the surface keeps its
 * contents; only the record must not point at it) */
void tt_wl_embed_forget(struct tt_wl_embed *e, struct wl_buffer *b)
{
    if (!e) return;
    tt_wl_lock();
    if (e->buf == b) {
        /* a kept frame's buffer goes: the role-less surface must not show it when it gets a role again */
        if (e->kept) { wl_surface_attach(e->surface, NULL, 0, 0); wl_surface_commit(e->surface); }
        e->buf = NULL; e->kept = false;
    }
    tt_wl_unlock();
}
struct wl_buffer *tt_wl_shm_create(int fd, int w, int h, int stride, uint32_t format, void (*release)(void *), void *data)
{
    if (!tt_wl_available() || !wl.shm || fd < 0 || w <= 0 || h <= 0 || stride < w * 4) return NULL;
    struct stat st;
    if (fstat(fd, &st) || (uint64_t)st.st_size < (uint64_t)stride * (uint64_t)h || (uint64_t)stride * h > INT32_MAX) return NULL;   /* the compositor would kill our connection */
    if (format != WL_SHM_FORMAT_XRGB8888 && format != WL_SHM_FORMAT_ARGB8888) return NULL;
    tt_wl_lock();
    struct wl_shm_pool *pool = wl_shm_create_pool(wl.shm, fd, stride * h);
    struct wl_buffer *b = wl_shm_pool_create_buffer(pool, 0, w, h, stride, format);
    wl_shm_pool_destroy(pool);
    wl_buffer_add_listener(b, &dmabuf_buffer_listener, new dmabuf_rel{ release, data });
    tt_wl_unlock();
    flush();
    return b;
}

/* ------------------------------------------------------------------ pointer */

static int idc_to_shape(int idc)
{
    switch (idc) {
    case 32512: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_DEFAULT;     /* IDC_ARROW */
    case 32513: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_TEXT;        /* IDC_IBEAM */
    case 32514: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_WAIT;        /* IDC_WAIT */
    case 32515: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_CROSSHAIR;   /* IDC_CROSS */
    case 32516: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_DEFAULT;     /* IDC_UPARROW */
    case 32642: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_NWSE_RESIZE; /* IDC_SIZENWSE */
    case 32643: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_NESW_RESIZE; /* IDC_SIZENESW */
    case 32644: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_EW_RESIZE;   /* IDC_SIZEWE */
    case 32645: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_NS_RESIZE;   /* IDC_SIZENS */
    case 32646: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_MOVE;        /* IDC_SIZEALL */
    case 32648: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_NOT_ALLOWED; /* IDC_NO */
    case 32649: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_POINTER;     /* IDC_HAND */
    case 32650: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_PROGRESS;    /* IDC_APPSTARTING */
    case 32651: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_HELP;        /* IDC_HELP */
    default: return WP_CURSOR_SHAPE_DEVICE_V1_SHAPE_DEFAULT;
    }
}

/* custom cursor images (src/cursoricon.cpp): a cursor surface with a premultiplied ARGB buffer */
static struct { struct wl_surface *surface; struct wl_buffer *buffer; int hx, hy; bool on; } ccur;
static void apply_cursor(void)
{
    if (!wl.pointer || !wl.pointer_serial) return;
    if (ccur.on && ccur.surface) wl_pointer_set_cursor(wl.pointer, wl.pointer_serial, ccur.surface, ccur.hx, ccur.hy);
    else if (wl.cursor_idc == 0) wl_pointer_set_cursor(wl.pointer, wl.pointer_serial, NULL, 0, 0);
    else if (wl.cursor_dev) wp_cursor_shape_device_v1_set_shape(wl.cursor_dev, wl.pointer_serial, idc_to_shape(wl.cursor_idc));
    /* without cursor-shape-v1 the compositor keeps its last cursor for system cursors */
}

void tt_wl_set_cursor_shape(int idc)
{
    tt_wl_lock();
    if (wl.cursor_idc != idc || ccur.on) { wl.cursor_idc = idc; ccur.on = false; apply_cursor(); }
    tt_wl_unlock();
    flush();
}
void tt_wl_set_cursor_image(const uint32_t *premul, int w, int h, int hx, int hy)
{
    if (!tt_wl_available() || w <= 0 || h <= 0) return;
    tt_wl_lock();
    if (wl.shm && wl.compositor) {
        size_t stride = (size_t)w * 4, size = stride * (size_t)h;
        int fd = memfd_create("titania-cursor", MFD_CLOEXEC);
        void *map = fd >= 0 && ftruncate(fd, (off_t)size) == 0 ? mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
        if (map != MAP_FAILED) {
            memcpy(map, premul, size);
            munmap(map, size);
            struct wl_shm_pool *pool = wl_shm_create_pool(wl.shm, fd, (int32_t)size);
            struct wl_buffer *b = wl_shm_pool_create_buffer(pool, 0, w, h, (int32_t)stride, WL_SHM_FORMAT_ARGB8888);
            wl_shm_pool_destroy(pool);
            if (!ccur.surface) ccur.surface = wl_compositor_create_surface(wl.compositor);
            wl_surface_attach(ccur.surface, b, 0, 0);
            wl_surface_damage(ccur.surface, 0, 0, w, h);
            wl_surface_commit(ccur.surface);
            if (ccur.buffer) wl_buffer_destroy(ccur.buffer);
            ccur.buffer = b;
            ccur.hx = hx; ccur.hy = hy; ccur.on = true;
            wl.cursor_idc = -1;
            apply_cursor();
        }
        if (fd >= 0) close(fd);
    }
    tt_wl_unlock();
    flush();
}

static void locked_locked(void *d, struct zwp_locked_pointer_v1 *l) {}
static void locked_unlocked(void *d, struct zwp_locked_pointer_v1 *l) {}
static const struct zwp_locked_pointer_v1_listener locked_listener = { locked_locked, locked_unlocked };

/* ------------------------------------------------------------------ SetCursorPos: wp_pointer_warp_v1
 *
 * Windows moves the cursor at once and GetCursorPos reads the new place back (user32 keeps that
 * position itself). The real pointer follows through wp_pointer_warp_v1 when our surface has the
 * pointer; while the pointer is locked (mouse-look) the locked pointer's cursor position hint says
 * where it reappears, and the warp repeats it after the unlock. Without the global nothing is sent.
 *
 * The compositor answers a warp with a motion event to the new place, and motion it sent before it
 * handled the warp is still on its way: either would move user32's cursor back (a mouse-look game
 * recentring every frame would see that as movement). So after a warp, motion is dropped until the
 * last warp's own motion came or a wl_display.sync sent behind the warp returns. Warps in flight are
 * matched in order: a motion to an older warp's place only ends that one (alternating warps between
 * two places would otherwise take the echo of the one before last for the last one's). The syncs come on a queue
 * of their own, dispatched under the Wayland lock, so a reply can never beat its listener.
 * That queue is dispatched after the default queue of the same read, so real motion that arrived in
 * the same batch behind the sync is dropped too (the order between the two queues is lost after the
 * read; motion events carry no serial to tell). That errs on the safe side: positions are absolute,
 * the next motion corrects user32's cursor, whereas letting stale motion through would move the
 * cursor back to where it was before the warp. */
static void map_pointer(struct tt_wl_window *ww, wl_fixed_t fx, wl_fixed_t fy, double *ax, double *ay);
static struct {
    struct wp_pointer_warp_v1 *mgr;
    struct wl_event_queue *queue;     /* the syncs behind warps */
    struct wl_display *wrapper;       /* the display on that queue */
    int pending;                      /* warps whose sync has not returned (atomic) */
    bool seen;                        /* the last warp's own motion came (atomic) */
    struct warp_rec { struct tt_wl_window *ww; double x, y; };
    std::deque<warp_rec> fifo;        /* the warps in flight, oldest first (window, application coordinates) */
    size_t echoed;                    /* the first `echoed` of them had their motion */
    struct tt_wl_window *lock_ww;     /* the locked pointer's window, whether it locks the content surface */
    bool lock_vk;
    struct tt_wl_window *hint_ww;     /* the cursor position while locked: where the pointer goes on unlock */
    double hint_x, hint_y;
    bool hint_vk_pending;             /* a hint on the content surface not committed by us */
    int warps, hints;                 /* test hooks: requests sent */
} pw;
static void warp_done(void *d, struct wl_callback *cb, uint32_t t)
{
    (void)d; (void)t;
    wl_callback_destroy(cb);
    /* under the lock (warp_dispatch): the oldest warp is over */
    if (!pw.fifo.empty()) { pw.fifo.pop_front(); if (pw.echoed) pw.echoed--; }
    if (__atomic_sub_fetch(&pw.pending, 1, __ATOMIC_ACQ_REL) <= 0) {
        __atomic_store_n(&pw.pending, 0, __ATOMIC_RELEASE); __atomic_store_n(&pw.seen, false, __ATOMIC_RELEASE);
        pw.fifo.clear(); pw.echoed = 0;
    }
}
static const struct wl_callback_listener warp_done_listener = { warp_done };
/* application coordinates of a window's surface -> surface-local coordinates of its surface (vk:
 * of the content subsurface); false when the point is not on it */
static bool app_to_surface(struct tt_wl_window *ww, double ax, double ay, bool vk, double *sx, double *sy)
{
    int w = ww->vk_w > 0 ? ww->vk_w : ww->surf_w, h = ww->vk_h > 0 ? ww->vk_h : ww->surf_h;
    double x = ax * w / (ww->app_w > 0 ? ww->app_w : 1), y = ay * h / (ww->app_h > 0 ? ww->app_h : 1);
    if (!vk) { x += ww->vk_x; y += ww->vk_y; w = ww->surf_w; h = ww->surf_h; }
    *sx = x; *sy = y;
    return x >= 0 && y >= 0 && x < w && y < h;
}
/* under the lock: warp the pointer onto ww at application coordinates (ax, ay) */
static bool warp_send(struct tt_wl_window *ww, double ax, double ay)
{
    double sx, sy;
    if (!pw.mgr || !wl.pointer || !wl.pointer_serial || !wl.pointer_focus || wl.locked) return false;
    if (!ww->surface || !ww->shown || !ww->configured || !app_to_surface(ww, ax, ay, false, &sx, &sy)) return false;
    wp_pointer_warp_v1_warp_pointer(pw.mgr, ww->surface, wl.pointer, wl_fixed_from_double(sx), wl_fixed_from_double(sy), wl.pointer_serial);
    struct wl_callback *cb = wl_display_sync(pw.wrapper);
    wl_callback_add_listener(cb, &warp_done_listener, NULL);
    pw.fifo.push_back({ ww, ax, ay });
    __atomic_store_n(&pw.seen, false, __ATOMIC_RELEASE);
    __atomic_add_fetch(&pw.pending, 1, __ATOMIC_ACQ_REL);
    pw.warps++;
    return true;
}
/* SetCursorPos and the cursor moves Windows makes itself (ClipCursor): the cursor is now at (ax, ay)
 * of ww's surface, in the application's coordinates. true: a warp or a lock hint was sent. */
bool tt_wl_warp_pointer(struct tt_wl_window *ww, double ax, double ay)
{
    if (!ww || !wl.ok || (!pw.mgr && !wl.locked)) return false;
    tt_wl_lock();
    bool sent = false;
    if (wl.locked) {
        double sx, sy;
        if (ww == pw.lock_ww && ww->surface) {
            pw.hint_ww = ww; pw.hint_x = ax; pw.hint_y = ay;
            if (app_to_surface(ww, ax, ay, pw.lock_vk, &sx, &sy)) {
                zwp_locked_pointer_v1_set_cursor_position_hint(wl.locked, wl_fixed_from_double(sx), wl_fixed_from_double(sy));
                /* double-buffered: the content surface's next frame applies it (Mesa's WSI owns its
                 * commits); our own surface is committed here */
                if (!pw.lock_vk && ww->configured && ww->shown) wl_surface_commit(ww->surface);
                else if (pw.lock_vk) pw.hint_vk_pending = true;
                pw.hints++;
                sent = true;
            }
        }
    } else sent = warp_send(ww, ax, ay);
    tt_wl_unlock();
    if (sent) flush();
    return sent;
}
/* pointer motion (and enter) on ww while a warp is in flight: true drops it */
static bool warp_swallow(struct tt_wl_window *ww, wl_fixed_t x, wl_fixed_t y)
{
    if (!__atomic_load_n(&pw.pending, __ATOMIC_ACQUIRE) || __atomic_load_n(&pw.seen, __ATOMIC_ACQUIRE)) return false;
    double ax, ay; map_pointer(ww, x, y, &ax, &ay);
    tt_wl_lock();
    for (size_t i = pw.echoed; i < pw.fifo.size(); i++)   /* the motion of warp i (the ones before it gave none) */
        if (pw.fifo[i].ww == ww && fabs(ax - pw.fifo[i].x) < 1.0 && fabs(ay - pw.fifo[i].y) < 1.0) {
            pw.echoed = i + 1;
            if (pw.echoed == pw.fifo.size()) __atomic_store_n(&pw.seen, true, __ATOMIC_RELEASE);   /* the last warp's own motion */
            break;
        }
    tt_wl_unlock();
    return true;
}
static void warp_dispatch(void)
{
    if (!pw.queue) return;
    tt_wl_lock();
    wl_display_dispatch_queue_pending(wl.display, pw.queue);
    tt_wl_unlock();
}
static void warp_forget(struct tt_wl_window *ww)
{
    for (decltype(pw.fifo)::value_type &r : pw.fifo) if (r.ww == ww) r.ww = NULL;
    if (pw.lock_ww == ww) pw.lock_ww = NULL;
    if (pw.hint_ww == ww) pw.hint_ww = NULL;
}
/* test hooks: warps and lock hints sent so far, warps still in flight */
int tt_wl_test_warps(int *hints, int *pending) { if (hints) *hints = pw.hints; if (pending) *pending = __atomic_load_n(&pw.pending, __ATOMIC_ACQUIRE); return pw.warps; }

static void update_lock(void)
{
    /* event thread (enter, keyboard focus) and application threads (tt_wl_pointer_lock): decided and
     * done under the lock, a second lock_pointer for the surface is the fatal already_constrained */
    tt_wl_lock();
    struct tt_wl_window *f = wl.pointer_focus ? wl.pointer_focus : wl.keyboard_focus;
    /* a seat without a pointer has nothing to lock (the NULL wl_pointer was a marshalling error that
     * closed the connection: KWin's virtual backend has no pointer) */
    bool want = wl.want_lock && f && f->surface && wl.constraints && wl.pointer;
    if (want && !wl.locked) {
        pw.lock_ww = f; pw.lock_vk = f->vk_surface != NULL; pw.hint_ww = NULL; pw.hint_vk_pending = false;
        wl.locked_surface = f->vk_surface ? f->vk_surface : f->surface;
        wl.locked = zwp_pointer_constraints_v1_lock_pointer(wl.constraints, wl.locked_surface, wl.pointer, NULL,
                                                          ZWP_POINTER_CONSTRAINTS_V1_LIFETIME_PERSISTENT);
        zwp_locked_pointer_v1_add_listener(wl.locked, &locked_listener, NULL);
    } else if (!want && wl.locked) {
        /* a hint on the content surface waits for its next commit, which Mesa's WSI makes with the next
         * frame: without pointer-warp nothing else puts the pointer there, so it is committed now (desync
         * subsurface: only pending state, a frame Mesa attached is shown a moment earlier at most) */
        if (pw.hint_vk_pending && !pw.mgr && pw.lock_ww && pw.lock_ww->vk_surface) wl_surface_commit(pw.lock_ww->vk_surface);
        pw.hint_vk_pending = false;
        zwp_locked_pointer_v1_destroy(wl.locked);
        wl.locked = NULL;
        /* the hint may never have been committed (no frame since): the warp puts the pointer there */
        if (pw.hint_ww && pw.hint_ww == pw.lock_ww) warp_send(pw.hint_ww, pw.hint_x, pw.hint_y);
        pw.lock_ww = pw.hint_ww = NULL;
    }
    tt_wl_unlock();
}
void tt_wl_pointer_lock(bool lock)
{
    tt_wl_lock();
    if (wl.want_lock != lock) { wl.want_lock = lock; update_lock(); }
    tt_wl_unlock();
    flush();
}
void tt_wl_pointer_confine(tt_window *w, bool on)
{
    tt_wl_lock();
    if (on && !wl.confined && w && w->wl && w->wl->surface && wl.constraints && wl.pointer) {
        wl.confined_surface = w->wl->surface;
        wl.confined = zwp_pointer_constraints_v1_confine_pointer(wl.constraints, w->wl->surface, wl.pointer, NULL, ZWP_POINTER_CONSTRAINTS_V1_LIFETIME_PERSISTENT);
    } else if (!on && wl.confined) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; }
    tt_wl_unlock();
    flush();
}

static struct tt_wl_window *surface_window(struct wl_surface *s) { return s ? (struct tt_wl_window *)wl_surface_get_user_data(s) : NULL; }
static struct wl_surface *pointer_surface;
/* surface-local pointer position -> application client coordinates */
static void map_pointer(struct tt_wl_window *ww, wl_fixed_t fx, wl_fixed_t fy, double *ax, double *ay)
{
    double x = wl_fixed_to_double(fx), y = wl_fixed_to_double(fy);
    if (pointer_surface != ww->vk_surface) { x -= ww->vk_x; y -= ww->vk_y; }   /* events on the parent (letterbox bars) */
    int w = ww->vk_w > 0 ? ww->vk_w : ww->surf_w, h = ww->vk_h > 0 ? ww->vk_h : ww->surf_h;
    *ax = x * ww->app_w / (w ? w : 1); *ay = y * ww->app_h / (h ? h : 1);
}

/* the compositor's move/resize ended: the pointer is ours again (or never left: it refused) */
static void grab_end(void)
{
    struct tt_wl_window *g = wl.grab_ww;
    if (!g) return;
    wl.grab_ww = NULL;
    if (g->win) tt_user_on_grab_end(g->win);
}
/* the current wl_pointer.frame group had an absolute position the program got (we had not asked for a
 * lock when it was dispatched: ptr_motion drops positions from then on), and the group's relative_motion
 * (KWin sends it after the motion) is the same motion. It must not move the locked virtual cursor once more: a program that saw the motion and
 * then hid the cursor and called SetCursorPos (mouse-look start) found the cursor one motion off the place
 * it set when the relative part was dispatched after the lock (bug, topic 108). Frames need wl_pointer v5. */
static bool frame_abs_seen;
static unsigned rel_delay_ms;   /* test hook: the event thread waits this long before each relative motion */
static void abs_seen(struct wl_pointer *p) { if (wl_pointer_get_version(p) >= 5) frame_abs_seen = true; }
static void ptr_enter(void *d, struct wl_pointer *p, uint32_t serial, struct wl_surface *s, wl_fixed_t x, wl_fixed_t y)
{
    struct tt_wl_window *ww = surface_window(s);
    if (wl.grab_ww && wl.grab_left) grab_end();
    if (!ww) return;
    wl.pointer_serial = serial;
    wl.pointer_focus = ww;
    pointer_surface = s;
    apply_cursor();
    update_lock();
    if (ww->win) {
        tt_user_on_pointer_enter(ww->win, true);
        if (!warp_swallow(ww, x, y)) { double ax, ay; map_pointer(ww, x, y, &ax, &ay); tt_user_on_pointer_motion(ww->win, ax, ay); abs_seen(p); }
    }
}
static void ptr_leave(void *d, struct wl_pointer *p, uint32_t serial, struct wl_surface *s)
{
    struct tt_wl_window *ww = surface_window(s);
    if (ww && ww->win) tt_user_on_pointer_enter(ww->win, false);
    if (wl.pointer_focus == ww) wl.pointer_focus = NULL;
    wl.buttons_down = 0;
    if (wl.grab_ww) wl.grab_left = true;
    else if (ww && ww->win) tt_user_on_pointer_buttons_lost();   /* the releases go elsewhere */
}
static void ptr_motion(void *d, struct wl_pointer *p, uint32_t t, wl_fixed_t x, wl_fixed_t y)
{
    struct tt_wl_window *ww = wl.pointer_focus;
    if (!ww || !ww->win || wl.locked || warp_swallow(ww, x, y)) return;
    double ax, ay; map_pointer(ww, x, y, &ax, &ay);
    tt_user_on_pointer_motion(ww->win, ax, ay);
    abs_seen(p);
}
static void drag_refused(void);
static void ptr_button(void *d, struct wl_pointer *p, uint32_t serial, uint32_t t, uint32_t button, uint32_t state)
{
    wl.last_serial = serial;
    if (state != WL_POINTER_BUTTON_STATE_PRESSED) drag_refused();
    if (state == WL_POINTER_BUTTON_STATE_PRESSED) { wl.button_serial = serial; wl.buttons_down++; }
    else if (wl.buttons_down > 0) wl.buttons_down--;
    if (wl.grab_ww) grab_end();   /* the compositor did not take the drag (or gave it back) */
    struct tt_wl_window *ww = wl.pointer_focus;
    if (ww && ww->win) tt_user_on_pointer_button(ww->win, button, state == WL_POINTER_BUTTON_STATE_PRESSED);
}
static int axis_acc[2];
static bool axis_have120;
static void ptr_axis(void *d, struct wl_pointer *p, uint32_t t, uint32_t axis, wl_fixed_t value)
{
    if (axis_have120) return;
    /* fallback for compositors without value120: 10 units ~= one notch */
    struct tt_wl_window *ww = wl.pointer_focus;
    if (ww && ww->win) tt_user_on_pointer_axis(ww->win, axis == WL_POINTER_AXIS_HORIZONTAL_SCROLL, (int)(-wl_fixed_to_double(value) * 12));
}
static void ptr_frame(void *d, struct wl_pointer *p) { axis_have120 = false; frame_abs_seen = false; }
static void ptr_axis_source(void *d, struct wl_pointer *p, uint32_t s) {}
static void ptr_axis_stop(void *d, struct wl_pointer *p, uint32_t t, uint32_t a) {}
static void ptr_axis_discrete(void *d, struct wl_pointer *p, uint32_t a, int32_t v) {}
static void ptr_axis_value120(void *d, struct wl_pointer *p, uint32_t axis, int32_t v120)
{
    /* value120 maps 1:1 to WHEEL_DELTA (120 per notch); Wayland down = positive, Win32 down = negative */
    axis_have120 = true;
    struct tt_wl_window *ww = wl.pointer_focus;
    axis_acc[axis] += v120;
    if (ww && ww->win && axis_acc[axis]) { tt_user_on_pointer_axis(ww->win, axis == WL_POINTER_AXIS_HORIZONTAL_SCROLL, axis == WL_POINTER_AXIS_VERTICAL_SCROLL ? -axis_acc[axis] : axis_acc[axis]); axis_acc[axis] = 0; }
}
static void ptr_axis_rel_dir(void *d, struct wl_pointer *p, uint32_t a, uint32_t dir) {}
static const struct wl_pointer_listener pointer_listener = {
    ptr_enter, ptr_leave, ptr_motion, ptr_button, ptr_axis, ptr_frame, ptr_axis_source, ptr_axis_stop, ptr_axis_discrete,
    ptr_axis_value120, ptr_axis_rel_dir };

static void rel_motion(void *d, struct zwp_relative_pointer_v1 *r, uint32_t hi, uint32_t lo, wl_fixed_t dx, wl_fixed_t dy, wl_fixed_t udx, wl_fixed_t udy)
{
    if (unsigned ms = __atomic_load_n(&rel_delay_ms, __ATOMIC_RELAXED)) usleep(ms * 1000);
    tt_user_on_pointer_relative(wl_fixed_to_double(dx), wl_fixed_to_double(dy), wl_fixed_to_double(udx), wl_fixed_to_double(udy), frame_abs_seen);
}
void tt_wl_test_rel_delay(unsigned ms) { __atomic_store_n(&rel_delay_ms, ms, __ATOMIC_RELAXED); }
static const struct zwp_relative_pointer_v1_listener relptr_listener = { rel_motion };

/* ------------------------------------------------------------------ keyboard */

static void kb_keymap(void *d, struct wl_keyboard *k, uint32_t fmt, int32_t fd, uint32_t size)
{
    if (fmt != WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1) { close(fd); return; }
    char *map = ((char*)mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0));
    close(fd);
    if (map == MAP_FAILED) return;
    struct xkb_keymap *km = xkb_keymap_new_from_string(wl.xkb, map, XKB_KEYMAP_FORMAT_TEXT_V1, XKB_KEYMAP_COMPILE_NO_FLAGS);
    munmap(map, size);
    if (!km) return;
    if (wl.xkb_state) xkb_state_unref(wl.xkb_state);
    if (wl.keymap) xkb_keymap_unref(wl.keymap);
    wl.keymap = km;
    wl.xkb_state = xkb_state_new(km);
    tt_kbd_set_keymap(km);   /* the Windows layouts (HKL, virtual keys, characters) */
}
static bool clip_pending;   /* the clipboard: our selection waits for the keyboard focus */
static bool clip_awaiting; static uint32_t clip_await_serial;   /* the focus came: the queued set waits for its selection event */
static void clip_set_pending(uint32_t serial);
static void clip_set_locked(uint32_t serial);
static void clip_confirm_locked(uint32_t gen);
static void kb_enter(void *d, struct wl_keyboard *k, uint32_t serial, struct wl_surface *s, struct wl_array *keys)
{
    struct tt_wl_window *ww = surface_window(s);
    wl.last_serial = serial;
    if (ww && ww->is_popup) {   /* our grabbing menu has the keyboard: keys still go to its owner */
        while (ww->is_popup && ww->parent) ww = ww->parent;
        wl.keyboard_focus = ww;
        clip_set_pending(serial);
        return;
    }
    wl.keyboard_focus = ww;
    clip_set_pending(serial);   /* a selection set without the focus */
    update_inhibit(ww);
    if (keyboard_grabbed_away && ww) { keyboard_grabbed_away = false; update_lock(); return; }   /* back from our popup: still active */
    if (ww && ww->win) tt_user_on_focus(ww->win, true);
    update_lock();
}
static void stop_repeat(void) { struct itimerspec its = { 0 }; if (wl.repeat_fd >= 0) timerfd_settime(wl.repeat_fd, 0, &its, NULL); wl.repeat_key = 0; }
static void kb_leave(void *d, struct wl_keyboard *k, uint32_t serial, struct wl_surface *s)
{
    struct tt_wl_window *ww = surface_window(s);
    stop_repeat();
    if (ww && ww->is_popup) return;
    if (ngrab) { keyboard_grabbed_away = true; return; }   /* to our own menu: the window stays active */
    if (ww && ww->win) tt_user_on_focus(ww->win, false);
    if (wl.keyboard_focus == ww) wl.keyboard_focus = NULL;
    tt_wl_lock(); ksi_focus_lost(ww); tt_wl_unlock();
    update_inhibit(ww);
    update_lock();
}
static void key_event(uint32_t key, bool down, bool repeat)
{
    struct tt_wl_window *ww = wl.keyboard_focus;
    uint32_t sym = 0, utf = 0;
    if (wl.keymap) {
        const xkb_keysym_t *syms;
        xkb_layout_index_t layout = wl.xkb_state ? xkb_state_key_get_layout(wl.xkb_state, key + 8) : 0;
        if (xkb_keymap_key_get_syms_by_level(wl.keymap, key + 8, layout == XKB_LAYOUT_INVALID ? 0 : layout, 0, &syms) > 0) sym = syms[0];
        if (down && wl.xkb_state) utf = xkb_state_key_get_utf32(wl.xkb_state, key + 8);
    }
    tt_user_on_key(ww ? ww->win : NULL, key, down, sym, utf, repeat);
}
static void kb_key(void *d, struct wl_keyboard *k, uint32_t serial, uint32_t t, uint32_t key, uint32_t state)
{
    if (wl.grab_ww && wl.grab_left) grab_end();
    bool down = state == WL_KEYBOARD_KEY_STATE_PRESSED;
    wl.last_serial = serial;
    key_event(key, down, false);
    if (down && wl.keymap && xkb_keymap_key_repeats(wl.keymap, key + 8) && wl.repeat_rate > 0 && wl.repeat_fd >= 0) {
        wl.repeat_key = key;
        struct itimerspec its = { { 0, 1000000000L / wl.repeat_rate }, { wl.repeat_delay / 1000, (wl.repeat_delay % 1000) * 1000000L } };
        timerfd_settime(wl.repeat_fd, 0, &its, NULL);
    } else if (!down && key == wl.repeat_key) stop_repeat();
}
static void sync_locks(void)
{
    if (!wl.xkb_state) return;
    tt_user_on_kb_locks(xkb_state_serialize_layout(wl.xkb_state, XKB_STATE_LAYOUT_EFFECTIVE),
                        xkb_state_mod_name_is_active(wl.xkb_state, XKB_MOD_NAME_CAPS, XKB_STATE_MODS_LOCKED) > 0,
                        xkb_state_mod_name_is_active(wl.xkb_state, XKB_MOD_NAME_NUM, XKB_STATE_MODS_LOCKED) > 0);
}
static void kb_modifiers(void *d, struct wl_keyboard *k, uint32_t serial, uint32_t dep, uint32_t lat, uint32_t lock, uint32_t group)
{
    if (wl.xkb_state) xkb_state_update_mask(wl.xkb_state, dep, lat, lock, 0, 0, group);
    sync_locks();
}
/* test hook: a key as the compositor delivers it (the key event, then the modifiers it changes) */
bool tt_wl_test_key(uint32_t evdev, bool down)
{
    if (!wl.keymap || !wl.xkb_state) return false;
    key_event(evdev, down, false);
    xkb_state_update_key(wl.xkb_state, evdev + 8, down ? XKB_KEY_DOWN : XKB_KEY_UP);
    sync_locks();
    return true;
}
static void kb_repeat_info(void *d, struct wl_keyboard *k, int32_t rate, int32_t delay) { wl.repeat_rate = rate; wl.repeat_delay = delay; }
static const struct wl_keyboard_listener keyboard_listener = { kb_keymap, kb_enter, kb_leave, kb_key, kb_modifiers, kb_repeat_info };

/* ------------------------------------------------------------------ seat / registry */

/* ------------------------------------------------------------------ clipboard: wl_data_device
 *
 * The selection is the Windows clipboard shared with every Wayland client. Offers from others
 * (data_device.selection) are kept with their MIME types and read on demand (receive into a pipe);
 * our own selection is a wl_data_source offering the MIME types user32 derived from its formats,
 * and the data is written on the clipboard owner's thread (user32: tt_user_on_clip_send). Our own
 * sources carry a marker type, so a selection event for our own data is not taken for a change by
 * someone else; the marker carries the source's generation, the only sign of which source of ours is the
 * selection: Weston and Mutter ignore a set whose serial is not newer than the selection's (two sets with no
 * input between them) and do not cancel the old source, so the old one stays the selection and serves the
 * current data, and only its cancel means another program took the selection. */
static struct tt_wl_window *surface_window(struct wl_surface *s);
struct clip_offer { struct wl_data_offer *offer; std::vector<std::string> mimes; uint32_t src_actions = 0, action = 0; };
static std::vector<clip_offer *> clip_offers;        /* offers announced, not yet the selection or dropped */
static clip_offer *clip_sel;                          /* the current selection (others'), or NULL */
static struct wl_data_source *clip_source;            /* our newest source: the selection, set and unanswered, refused or queued */
static char clip_marker[64];                           /* our drags; our selections add ";gen=N" */
/* every source of ours alive: earlier ones stay until the compositor cancels them or confirms a newer one.
 * done: the compositor has processed its set; refused: then, with the focus, no selection event named it */
struct clip_src { struct wl_data_source *s; uint32_t gen; bool done, refused, confirmed; };
static std::vector<clip_src> clip_srcs;
static uint32_t clip_gen, clip_conf_gen;   /* the newest source made; the newest the compositor named the selection */
static bool clip_conf_lost;                /* that one was cancelled while clip_source's set had no answer yet */
static struct wl_data_source *clip_over;                 /* the one that was the selection when a set was queued */
static bool clip_seen_foreign; static std::vector<std::string> clip_seen_mimes;   /* else the foreign one we saw then */
static clip_src *src_find(struct wl_data_source *s) { for (clip_src &r : clip_srcs) if (r.s == s) return &r; return NULL; }
static void src_drop(struct wl_data_source *s)
{
    for (size_t i = 0; i < clip_srcs.size(); i++) if (clip_srcs[i].s == s) { clip_srcs.erase(clip_srcs.begin() + (long)i); break; }
    wl_data_source_destroy(s);
}
static bool is_marker(const char *m) { size_t n = strlen(clip_marker); return n && !strncmp(m, clip_marker, n) && (!m[n] || m[n] == ';'); }
static bool is_ours(const clip_offer *c) { if (c) for (const std::string &m : c->mimes) if (is_marker(m.c_str())) return true; return false; }
static uint32_t offer_gen(const clip_offer *c)
{
    size_t n = strlen(clip_marker);
    if (c) for (const std::string &m : c->mimes) if (is_marker(m.c_str()) && !strncmp(m.c_str() + n, ";gen=", 5)) return (uint32_t)strtoul(m.c_str() + n + 5, NULL, 10);
    return 0;
}
static clip_offer *find_offer(struct wl_data_offer *o) { for (clip_offer *c : clip_offers) if (c->offer == o) return c; return clip_sel && clip_sel->offer == o ? clip_sel : NULL; }
static void offer_free(clip_offer *c)
{
    if (!c) return;
    for (size_t i = 0; i < clip_offers.size(); i++) if (clip_offers[i] == c) { clip_offers.erase(clip_offers.begin() + (long)i); break; }
    if (c->offer) wl_data_offer_destroy(c->offer);
    delete c;
}
static void offer_offer(void *d, struct wl_data_offer *o, const char *mime) { clip_offer *c = find_offer(o); if (c) c->mimes.push_back(mime); }
static void offer_source_actions(void *d, struct wl_data_offer *o, uint32_t a) { clip_offer *c = find_offer(o); if (c) c->src_actions = a; }
static void offer_action(void *d, struct wl_data_offer *o, uint32_t a) { clip_offer *c = find_offer(o); if (c) c->action = a; }
static const struct wl_data_offer_listener offer_listener = { offer_offer, offer_source_actions, offer_action };
static void dd_data_offer(void *d, struct wl_data_device *dev, struct wl_data_offer *o)
{
    clip_offer *c = new clip_offer{ o, {} };
    clip_offers.push_back(c);
    wl_data_offer_add_listener(o, &offer_listener, NULL);
}
/* drag and drop from other clients: files (text/uri-list) dropped on a window that accepts them
 * (WS_EX_ACCEPTFILES) arrive as WM_DROPFILES; the data is read on a helper thread, since the drag
 * source may be in this process and its send event needs this thread */
static struct { struct wl_data_offer *offer; uint32_t serial; struct tt_wl_window *ww; double x, y; HWND target; HWND ole; uint64_t id; } dnd;
static uint64_t dnd_gen;
/* dropped offers an IDropTarget is reading (oledrag.cpp), until tt_wl_dnd_finish */
struct dropped_offer { uint64_t id; struct wl_data_offer *offer; clip_offer *rec; };
static std::vector<dropped_offer> dnd_dropped;
static bool offer_has(struct wl_data_offer *o, const char *mime)
{
    clip_offer *c = find_offer(o);
    if (c) for (const std::string &m : c->mimes) if (m == mime) return true;
    return false;
}
static std::vector<std::string> dnd_mimes(void) { clip_offer *c = find_offer(dnd.offer); return c ? c->mimes : std::vector<std::string>(); }
static uint32_t dnd_src_actions(void) { clip_offer *c = find_offer(dnd.offer); return c ? c->src_actions : 0; }
/* a registered IDropTarget under the pointer gets the drag (enter / motion; it answers through
 * tt_wl_dnd_feedback); returns false when there is none */
static bool dnd_route_ole(void)
{
    POINT pt = {};
    HWND ole = dnd.offer && dnd.ww && dnd.ww->win ? tt_ole_drop_target_at(dnd.ww->win, dnd.x, dnd.y, &pt) : NULL;
    if (dnd.ole && dnd.ole != ole) tt_ole_on_dnd(2, dnd.id, dnd.ole, pt, std::vector<std::string>(), 0);
    if (!ole) {
        if (dnd.ole) { wl_data_offer_accept(dnd.offer, dnd.serial, NULL); dnd.ole = NULL; }
        return false;
    }
    tt_ole_on_dnd(dnd.ole == ole ? 1 : 0, dnd.id, ole, pt, dnd_mimes(), dnd_src_actions());
    dnd.ole = ole; dnd.target = nullptr;
    return true;
}
static void dnd_update(void)
{
    if (!dnd.offer) return;
    dnd.target = nullptr;
    if (dnd_route_ole()) return;
    if (dnd.ww && dnd.ww->win && offer_has(dnd.offer, "text/uri-list")) dnd.target = tt_user_drop_target(dnd.ww->win, dnd.x, dnd.y);
    wl_data_offer_accept(dnd.offer, dnd.serial, dnd.target ? "text/uri-list" : NULL);
    if (wl_data_offer_get_version(dnd.offer) >= 3)
        wl_data_offer_set_actions(dnd.offer, dnd.target ? WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY | WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE : 0,
                                  dnd.target ? WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY : 0);
}
static void dnd_forget(void)
{
    if (!dnd.offer) return;
    if (dnd.ole) { POINT pt = {}; tt_ole_on_dnd(2, dnd.id, dnd.ole, pt, std::vector<std::string>(), 0); dnd.ole = NULL; }
    clip_offer *c = find_offer(dnd.offer);
    if (c) offer_free(c); else wl_data_offer_destroy(dnd.offer);
    dnd.offer = NULL; dnd.target = nullptr;
}
static void dd_enter(void *d, struct wl_data_device *dev, uint32_t serial, struct wl_surface *s, wl_fixed_t x, wl_fixed_t y, struct wl_data_offer *o)
{
    tt_wl_lock();
    if (dnd.offer && dnd.offer != o) dnd_forget();
    dnd.offer = o; dnd.serial = serial; dnd.ww = surface_window(s); dnd.id = ++dnd_gen; dnd.ole = NULL;
    dnd.x = wl_fixed_to_double(x); dnd.y = wl_fixed_to_double(y);
    dnd_update();
    tt_wl_unlock();
    flush();
}
static void dd_leave(void *d, struct wl_data_device *dev) { tt_wl_lock(); dnd_forget(); tt_wl_unlock(); }
static void dd_motion(void *d, struct wl_data_device *dev, uint32_t t, wl_fixed_t x, wl_fixed_t y)
{
    tt_wl_lock();
    dnd.x = wl_fixed_to_double(x); dnd.y = wl_fixed_to_double(y);
    HWND before = dnd.target;
    if (dnd.offer && (dnd.ole || (dnd.ww && dnd.ww->win && tt_ole_drop_target_at(dnd.ww->win, dnd.x, dnd.y, NULL)))) dnd_update();
    else if (dnd.offer && dnd.ww && dnd.ww->win && offer_has(dnd.offer, "text/uri-list")) {
        HWND now = tt_user_drop_target(dnd.ww->win, dnd.x, dnd.y);
        if (now != before) dnd_update();
    }
    tt_wl_unlock();
    flush();
}
struct drop_job { struct wl_data_offer *offer; int fd; HWND target; POINT pt; clip_offer *rec; };
static void *drop_reader(void *p)
{
    drop_job *j = (drop_job *)p;
    std::string data; char buf[16384];
    for (;;) {
        struct pollfd pf = { j->fd, POLLIN, 0 };
        if (poll(&pf, 1, 5000) <= 0) break;
        ssize_t n = read(j->fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        data.append(buf, (size_t)n);
    }
    close(j->fd);
    tt_wl_lock();
    if (wl_data_offer_get_version(j->offer) >= 3) wl_data_offer_finish(j->offer);
    if (j->rec) offer_free(j->rec); else wl_data_offer_destroy(j->offer);
    tt_wl_unlock();
    flush();
    if (!data.empty()) tt_user_on_drop_files(j->target, data, j->pt);
    delete j;
    return NULL;
}
static void dd_drop(void *d, struct wl_data_device *dev)
{
    tt_wl_lock();
    if (dnd.offer && dnd.ole) {   /* an IDropTarget: it reads what it wants, then tt_wl_dnd_finish */
        POINT pt = {};
        HWND ole = dnd.ww && dnd.ww->win ? tt_ole_drop_target_at(dnd.ww->win, dnd.x, dnd.y, &pt) : NULL;
        clip_offer *c = find_offer(dnd.offer);
        if (c) for (size_t i = 0; i < clip_offers.size(); i++) if (clip_offers[i] == c) { clip_offers.erase(clip_offers.begin() + (long)i); break; }
        dnd_dropped.push_back({ dnd.id, dnd.offer, c });
        std::vector<std::string> mimes = c ? c->mimes : std::vector<std::string>();
        uint32_t sa = c ? c->src_actions : 0;
        HWND target = ole ? ole : dnd.ole;
        uint64_t id = dnd.id;
        dnd.offer = NULL; dnd.target = nullptr; dnd.ole = NULL;
        tt_wl_unlock();
        tt_ole_on_dnd(3, id, target, pt, mimes, sa);
        return;
    }
    int p[2];
    if (!dnd.offer || !dnd.target || !dnd.ww || !dnd.ww->win || pipe2(p, O_CLOEXEC) < 0) { dnd_forget(); tt_wl_unlock(); return; }
    RECT sr; tt_window_surface_rect(dnd.ww->win, &sr);
    drop_job *j = new drop_job{ dnd.offer, p[0], dnd.target, { sr.left + (LONG)dnd.x, sr.top + (LONG)dnd.y }, find_offer(dnd.offer) };
    if (j->rec) for (size_t i = 0; i < clip_offers.size(); i++) if (clip_offers[i] == j->rec) { clip_offers.erase(clip_offers.begin() + (long)i); clip_offers.push_back(j->rec); break; }
    wl_data_offer_receive(dnd.offer, "text/uri-list", p[1]);
    close(p[1]);
    dnd.offer = NULL; dnd.target = nullptr;   /* the reader owns the offer now */
    tt_wl_unlock();
    flush();
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &a, drop_reader, j)) { close(j->fd); delete j; }
    pthread_attr_destroy(&a);
}

/* OLE drag and drop (oledrag.cpp): the drop target's answer, reading a (dropped) offer, the end */
static uint32_t preferred_action(uint32_t a) { return a & WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY ? (uint32_t)WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY : (a & WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE); }
void tt_wl_dnd_feedback(uint64_t id, uint32_t actions, const char *mime)
{
    tt_wl_lock();
    if (dnd.offer && dnd.id == id) {
        wl_data_offer_accept(dnd.offer, dnd.serial, actions ? mime : NULL);
        if (wl_data_offer_get_version(dnd.offer) >= 3) wl_data_offer_set_actions(dnd.offer, actions, preferred_action(actions));
    }
    tt_wl_unlock();
    flush();
}
/* the whole answer of a peer within timeout_ms and a size cap: a peer that never stops writing fails the read
 * (GetClipboardData returns NULL) instead of hanging the caller and growing without limit */
static bool read_answer(int fd, std::string &out, int timeout_ms)
{
    const size_t cap = sizeof(void *) == 8 ? (size_t)512 << 20 : (size_t)128 << 20, step = (size_t)16 << 20;
    const int64_t end = mono_ns() + (int64_t)timeout_ms * 1000000;
    char buf[65536];
    out.clear();
    for (;;) {
        int64_t left = (end - mono_ns()) / 1000000;
        struct pollfd pf = { fd, POLLIN, 0 };
        int r = left > 0 ? poll(&pf, 1, (int)left) : 0;
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;   /* the owner does not answer in time */
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n == 0) { close(fd); return true; }
        if (n < 0 || out.size() + (size_t)n > cap) break;
        /* past 16 MiB grow in steps, not by doubling: no allocation far past the cap (bad_alloc aborts, 32-bit) */
        if (out.size() + (size_t)n > out.capacity() && out.size() >= step) out.reserve(out.size() + step);
        out.append(buf, (size_t)n);
    }
    close(fd);
    out.clear();
    return false;
}
bool tt_wl_dnd_read(uint64_t id, const char *mime, std::string &out, int timeout_ms)
{
    int p[2];
    tt_wl_lock();
    struct wl_data_offer *o = dnd.offer && dnd.id == id ? dnd.offer : NULL;
    for (dropped_offer &d : dnd_dropped) if (d.id == id) o = d.offer;
    if (!o || pipe2(p, O_CLOEXEC) < 0) { tt_wl_unlock(); return false; }
    wl_data_offer_receive(o, mime, p[1]);
    close(p[1]);
    tt_wl_unlock();
    flush();
    return read_answer(p[0], out, timeout_ms) && !out.empty();
}
void tt_wl_dnd_finish(uint64_t id, uint32_t action)
{
    tt_wl_lock();
    for (size_t i = 0; i < dnd_dropped.size(); i++) {
        if (dnd_dropped[i].id != id) continue;
        dropped_offer d = dnd_dropped[i];
        dnd_dropped.erase(dnd_dropped.begin() + (long)i);
        /* finish only for an accepted drop with an action (anything else is a protocol error) */
        if (action && wl_data_offer_get_version(d.offer) >= 3 && d.rec && d.rec->action) wl_data_offer_finish(d.offer);
        wl_data_offer_destroy(d.offer);
        if (d.rec) { d.rec->offer = NULL; delete d.rec; }
        break;
    }
    tt_wl_unlock();
    flush();
}
/* our DoDragDrop: a drag source with the data object's MIME types */
static struct { struct wl_data_source *src; void (*cb)(int ev, const char *mime, int fd, uint32_t action); bool engaged; } drag;
static std::string drag_marker;
static bool drag_ignore_test;   /* test hook: start_drag is not sent, as a compositor that ignores it without a cancel */
void tt_wl_test_ignore_drag(bool on) { tt_wl_lock(); drag_ignore_test = on; tt_wl_unlock(); }
const std::string &tt_wl_drag_marker(void) { return drag_marker; }
static void drag_target(void *d, struct wl_data_source *s, const char *mime) { if (s == drag.src) drag.engaged = true; }
/* a button released to us while our drag should hold the pointer: the compositor did not start the drag
 * (a stale serial, the button already up); without this DoDragDrop waited for a drop that never comes */
static void drag_refused(void)
{
    tt_wl_lock();
    void (*cb)(int, const char *, int, uint32_t) = drag.src && !drag.engaged ? drag.cb : NULL;
    tt_wl_unlock();
    if (cb) cb(TT_DRAG_CANCELLED, NULL, -1, 0);
}
static void drag_send(void *d, struct wl_data_source *s, const char *mime, int32_t fd)
{
    if (s != drag.src || !drag.cb || !strcmp(mime, clip_marker)) { close(fd); return; }
    drag.cb(TT_DRAG_SEND, mime, fd, 0);
}
static void drag_cancelled(void *d, struct wl_data_source *s) { if (s == drag.src && drag.cb) drag.cb(TT_DRAG_CANCELLED, NULL, -1, 0); }
static void drag_dropped(void *d, struct wl_data_source *s) { if (s == drag.src) drag.engaged = true; if (s == drag.src && drag.cb) drag.cb(TT_DRAG_DROPPED, NULL, -1, 0); }
static void drag_finished(void *d, struct wl_data_source *s) { if (s == drag.src && drag.cb) drag.cb(TT_DRAG_FINISHED, NULL, -1, 0); }
static void drag_action(void *d, struct wl_data_source *s, uint32_t a) { if (s == drag.src) drag.engaged = true; if (s == drag.src && drag.cb) drag.cb(TT_DRAG_ACTION, NULL, -1, a); }
static const struct wl_data_source_listener drag_listener = { drag_target, drag_send, drag_cancelled, drag_dropped, drag_finished, drag_action };
/* the drag icon: a surface with the image, the pointer at its hot spot */
static struct { struct wl_surface *surface; struct wl_buffer *buf; int last; } drag_icon;
static void drag_icon_free_locked(void)
{
    if (drag_icon.surface) wl_surface_destroy(drag_icon.surface);
    if (drag_icon.buf) wl_buffer_destroy(drag_icon.buf);
    drag_icon.surface = NULL; drag_icon.buf = NULL;
}
static void drag_icon_make_locked(const tt_drag_icon *icon)
{
    drag_icon.last = 0;
    if (!icon || !icon->px || icon->w <= 0 || icon->h <= 0 || icon->w > 1024 || icon->h > 1024 || !wl.shm || !wl.compositor) return;
    size_t size = (size_t)icon->w * icon->h * 4;
    int fd = memfd_create("titania-drag-icon", MFD_CLOEXEC);
    if (fd < 0) return;
    void *map = ftruncate(fd, (off_t)size) ? MAP_FAILED : mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) { close(fd); return; }
    uint32_t *out = (uint32_t *)map;
    for (size_t i = 0; i < (size_t)icon->w * icon->h; i++) {   /* wl_shm ARGB8888 is premultiplied */
        uint32_t p = icon->px[i], a = p >> 24;
        out[i] = a << 24 | (((p >> 16) & 0xFF) * a / 255) << 16 | (((p >> 8) & 0xFF) * a / 255) << 8 | ((p & 0xFF) * a / 255);
    }
    munmap(map, size);
    struct wl_shm_pool *pool = wl_shm_create_pool(wl.shm, fd, (int32_t)size);
    drag_icon.buf = wl_shm_pool_create_buffer(pool, 0, icon->w, icon->h, icon->w * 4, WL_SHM_FORMAT_ARGB8888);
    wl_shm_pool_destroy(pool);
    close(fd);
    drag_icon.surface = wl_compositor_create_surface(wl.compositor);
    if (wl_surface_get_version(drag_icon.surface) >= 5) { wl_surface_attach(drag_icon.surface, drag_icon.buf, 0, 0); wl_surface_offset(drag_icon.surface, -icon->hx, -icon->hy); }
    else wl_surface_attach(drag_icon.surface, drag_icon.buf, -icon->hx, -icon->hy);
    wl_surface_damage(drag_icon.surface, 0, 0, icon->w, icon->h);   /* committed after start_drag gave it its role */
    drag_icon.last = icon->w << 16 | icon->h;
}
int tt_wl_test_drag_icon(void) { return drag_icon.last; }
bool tt_wl_drag_start(const std::vector<std::string> &mimes, uint32_t actions, void (*cb)(int, const char *, int, uint32_t), const tt_drag_icon *icon)
{
    if (!tt_wl_available() || !actions) return false;
    tt_wl_lock();
    struct tt_wl_window *ww = wl.pointer_focus;
    if (!wl.data_device || !wl.data_device_mgr || !ww || !ww->surface || wl.buttons_down <= 0 || drag.src) { tt_wl_unlock(); return false; }
    drag.src = wl_data_device_manager_create_data_source(wl.data_device_mgr);
    drag.cb = cb; drag.engaged = false;
    wl_data_source_add_listener(drag.src, &drag_listener, NULL);
    for (const std::string &m : mimes) wl_data_source_offer(drag.src, m.c_str());
    wl_data_source_offer(drag.src, clip_marker);
    if (wl_data_source_get_version(drag.src) >= 3) wl_data_source_set_actions(drag.src, actions);
    drag_icon_make_locked(icon);
    if (!drag_ignore_test) wl_data_device_start_drag(wl.data_device, drag.src, ww->surface, drag_icon.surface, wl.button_serial);
    /* the buffer goes in with a commit after start_drag: Weston maps a drag icon only from the commit hook
     * the role installs (a commit before it left the icon unmapped), as GTK does it */
    if (drag_icon.surface) wl_surface_commit(drag_icon.surface);
    wl.buttons_down = 0;   /* the compositor has the pointer until the drop */
    tt_wl_unlock();
    flush();
    return true;
}
void tt_wl_drag_cancel(void) { tt_wl_drag_end(); }
void tt_wl_drag_end(void)
{
    tt_wl_lock();
    if (drag.src) wl_data_source_destroy(drag.src);
    drag.src = NULL; drag.cb = NULL;
    drag_icon_free_locked();
    tt_wl_unlock();
    flush();
}
static void dd_selection(void *d, struct wl_data_device *dev, struct wl_data_offer *o)
{
    tt_wl_lock();
    clip_offer *c = o ? find_offer(o) : NULL;
    if (c) for (size_t i = 0; i < clip_offers.size(); i++) if (clip_offers[i] == c) { clip_offers.erase(clip_offers.begin() + (long)i); break; }
    if (clip_sel && clip_sel != c) offer_free(clip_sel);
    clip_sel = c;
    bool ours = is_ours(c), tell = !ours, set = false;
    if (uint32_t gen = ours ? offer_gen(c) : 0) clip_confirm_locked(gen);
    if (clip_awaiting && clip_pending) {
        /* the selection the compositor sends with our focus decides a queued set: a foreign one other than
         * the one we saw before queuing was made after our set (last writer wins, as on Windows), so the
         * queued set goes; otherwise ours replaces it */
        clip_awaiting = false;
        if (c && !ours && (clip_over || !clip_seen_foreign || c->mimes != clip_seen_mimes)) {
            src_drop(clip_source); clip_source = NULL; clip_pending = false;
            TT_TRACE("clipboard: queued selection dropped, another program set a newer one\n");
        } else { clip_set_locked(clip_await_serial); tell = false; set = true; }
    } else if (clip_source && !ours) {
        clip_src *r = src_find(clip_source);
        if (clip_conf_lost && !clip_pending && r && r->done && !r->confirmed) {
            /* our confirmed source was cancelled and the newer set, answered while we had no focus, is not the
             * selection either: this one is theirs */
            src_drop(clip_source); clip_source = NULL; clip_conf_lost = false;
        } else tell = false;   /* stale (sent with the focus): only our source's cancel means we lost it */
    }
    std::vector<std::string> mimes;
    if (c && tell) mimes = c->mimes;
    tt_wl_unlock();
    if (set) flush();
    if (tell) tt_user_on_clip_offer(mimes);
}
static const struct wl_data_device_listener data_device_listener = { dd_data_offer, dd_enter, dd_leave, dd_motion, dd_drop, dd_selection };

/* replaced by someone else: the only sign that we lost the selection (foreign offers while our source lives
 * are stale, dd_selection). With the focus, a new offer that came first is theirs; without it we have not
 * seen whose, so the clipboard is empty here until the focus brings it. Called locked, unlocks. */
static void clip_lost_unlock(void)
{
    bool theirs = wl.keyboard_focus && clip_sel && !is_ours(clip_sel);
    std::vector<std::string> mimes;
    if (theirs) mimes = clip_sel->mimes;
    tt_wl_unlock();
    if (theirs) tt_user_on_clip_offer(mimes);
    else tt_user_on_clip_lost();
}
/* the compositor named our source gen the selection: the older ones were cancelled or never taken */
static void clip_confirm_locked(uint32_t gen)
{
    clip_src *r = NULL;
    for (clip_src &x : clip_srcs) if (x.gen == gen) r = &x;
    if (gen <= clip_conf_gen || !r) return;
    r->confirmed = true; clip_conf_gen = gen; clip_conf_lost = false;
    struct wl_data_source *keep = r->s;
    for (size_t i = 0; i < clip_srcs.size();) {
        if (clip_srcs[i].gen >= gen) { i++; continue; }
        if (clip_srcs[i].s == clip_over) clip_over = keep;
        wl_data_source_destroy(clip_srcs[i].s);
        clip_srcs.erase(clip_srcs.begin() + (long)i);
    }
}
/* the compositor has processed the set of source gen: with the focus and no selection event naming it, it was
 * refused (a serial not newer than the selection's). A refused one that is superseded goes; one that is still
 * clip_source keeps the data, served through the confirmed one, unless that one was cancelled meanwhile */
static void clip_settled(void *d, struct wl_callback *cb, uint32_t t)
{
    wl_callback_destroy(cb);
    uint32_t gen = (uint32_t)(uintptr_t)d;
    tt_wl_lock();
    clip_src *r = NULL;
    for (clip_src &x : clip_srcs) if (x.gen == gen) r = &x;
    bool lost = false;
    if (r) r->done = true;
    if (r && !r->confirmed && wl.keyboard_focus) {
        r->refused = true;
        if (r->s != clip_source) src_drop(r->s);
        else if (clip_conf_lost) { src_drop(clip_source); clip_source = NULL; clip_conf_lost = false; lost = true; }
    }
    if (lost) clip_lost_unlock(); else tt_wl_unlock();
}
static const struct wl_callback_listener clip_settled_listener = { clip_settled };
static void source_target(void *d, struct wl_data_source *s, const char *mime) {}
static void source_send(void *d, struct wl_data_source *s, const char *mime, int32_t fd)
{
    /* an earlier selection of ours that is still the selection (a set queued) serves the current data */
    if (!src_find(s) || is_marker(mime)) { close(fd); return; }
    tt_user_on_clip_send(mime, fd);   /* user32 writes and closes it on the owner's thread */
}
static void source_cancelled(void *d, struct wl_data_source *s)
{
    tt_wl_lock();
    bool cur = s == clip_source;
    clip_src *r = src_find(s), *n = clip_source ? src_find(clip_source) : NULL;
    if (!cur && r && r->gen == clip_conf_gen && n && !clip_pending) {
        /* the selection was this one, the newer set was not taken (yet): refused, we lost it; unanswered, its
         * answer decides (clip_settled) */
        if (n->refused) { src_drop(clip_source); clip_source = NULL; cur = true; }
        else clip_conf_lost = true;
    }
    if (s == clip_over) {
        clip_over = NULL;
        /* the selection we had when a set was queued was replaced: someone copied after that set, theirs wins */
        if (clip_pending) { src_drop(clip_source); clip_source = NULL; cur = true; TT_TRACE("clipboard: queued selection dropped, another program set a newer one\n"); }
    }
    if (cur) { clip_source = NULL; clip_pending = false; clip_awaiting = false; clip_conf_lost = false; }
    src_drop(s);
    if (cur) clip_lost_unlock(); else tt_wl_unlock();
}
static void source_dnd_drop(void *d, struct wl_data_source *s) {}
static void source_dnd_finished(void *d, struct wl_data_source *s) {}
static void source_action(void *d, struct wl_data_source *s, uint32_t a) {}
static const struct wl_data_source_listener source_listener = { source_target, source_send, source_cancelled, source_dnd_drop, source_dnd_finished, source_action };

bool tt_wl_clip_available(void) { return tt_wl_available() && wl.data_device; }
/* become the selection owner with these MIME types (none: give the selection up). Compositors take a
 * selection only from the client with the keyboard focus, with a serial of its input: a program that sets
 * the clipboard in the background (no focus) has it queued until one of its windows gets the focus, as Wine
 * and the X11 bridges do; meanwhile the clipboard is this process's own (docs/arch/window.md). At the focus
 * the compositor's selection event decides (dd_selection; a sync if none comes). An empty clipboard is not
 * queued: a NULL selection at the focus would wipe another program's newer one. */
static void clip_set_locked(uint32_t serial)
{
    wl_data_device_set_selection(wl.data_device, clip_source, serial);
    if (clip_src *r = clip_source ? src_find(clip_source) : NULL)
        wl_callback_add_listener(wl_display_sync(wl.display), &clip_settled_listener, (void *)(uintptr_t)r->gen);
    clip_pending = clip_awaiting = false;
    clip_over = NULL;
}
static void clip_sync_done(void *d, struct wl_callback *cb, uint32_t t)
{
    wl_callback_destroy(cb);
    tt_wl_lock();
    bool go = clip_awaiting && clip_pending && wl.keyboard_focus;   /* no selection event came with the focus */
    clip_awaiting = false;
    if (go) clip_set_locked(clip_await_serial);
    tt_wl_unlock();
    if (go) flush();
}
static const struct wl_callback_listener clip_sync_listener = { clip_sync_done };
static void clip_set_pending(uint32_t serial)
{
    tt_wl_lock();
    bool go = clip_pending && wl.data_device;
    if (go) {
        clip_await_serial = serial;
        if (!clip_awaiting) { clip_awaiting = true; wl_callback_add_listener(wl_display_sync(wl.display), &clip_sync_listener, NULL); }
    }
    tt_wl_unlock();
    if (go) { TT_TRACE("clipboard: queued selection, focus (serial %u)\n", serial); flush(); }
}
bool tt_wl_clip_set(const std::vector<std::string> &mimes)
{
    if (!tt_wl_clip_available()) return false;
    tt_wl_lock();
    bool queued = !wl.keyboard_focus;
    /* a set one stays until the compositor cancels it: destroyed, compositors with a clipboard manager (Weston,
     * Klipper) put a copy of it up as someone else's selection */
    if (clip_source && !clip_pending) {
        clip_src *r = src_find(clip_source);
        struct wl_data_source *sel = clip_source;
        if (r && r->refused) {   /* never the selection: the confirmed one is */
            src_drop(clip_source); sel = NULL;
            for (clip_src &x : clip_srcs) if (x.gen == clip_conf_gen) sel = x.s;
        }
        if (queued) clip_over = sel;
    } else if (clip_source) src_drop(clip_source);
    clip_source = NULL; clip_conf_lost = false;
    if (queued && mimes.empty()) {   /* emptied without the focus: what we offered goes */
        for (clip_src &x : clip_srcs) wl_data_source_destroy(x.s);
        clip_srcs.clear(); clip_over = NULL;
    }
    if (!mimes.empty()) {
        clip_source = wl_data_device_manager_create_data_source(wl.data_device_mgr);
        wl_data_source_add_listener(clip_source, &source_listener, NULL);
        for (const std::string &m : mimes) wl_data_source_offer(clip_source, m.c_str());
        char mark[96];
        snprintf(mark, sizeof mark, "%s;gen=%u", clip_marker, ++clip_gen);
        wl_data_source_offer(clip_source, mark);
        clip_srcs.push_back({ clip_source, clip_gen, false, false, false });
    }
    if (queued) {
        if (!clip_pending && !clip_over) {   /* the selection as we last saw it: a different one at the focus is newer */
            clip_seen_foreign = clip_sel && !is_ours(clip_sel);
            clip_seen_mimes = clip_seen_foreign ? clip_sel->mimes : std::vector<std::string>();
        }
        clip_pending = clip_source != NULL;
        if (!clip_pending) clip_awaiting = false;
    } else clip_set_locked(wl.last_serial);
    tt_wl_unlock();
    if (queued) {
        static bool told;
        if (!told) { told = true; tt_log("clipboard: set without the keyboard focus; other programs see it when a window of this process gets the focus\n"); }
    } else flush();
    return true;
}
/* read the current foreign selection in one MIME type */
bool tt_wl_clip_read(const char *mime, std::string &out, int timeout_ms)
{
    out.clear();
    if (!tt_wl_clip_available()) return false;
    int p[2];
    tt_wl_lock();
    if (!clip_sel || pipe2(p, O_CLOEXEC) < 0) { tt_wl_unlock(); return false; }
    wl_data_offer_receive(clip_sel->offer, mime, p[1]);
    tt_wl_unlock();
    flush();
    close(p[1]);
    return read_answer(p[0], out, timeout_ms);
}


/* ------------------------------------------------------------------ the input method: text-input-v3
 *
 * imm32 enables text input for the focus window's toplevel and reports the text cursor; the input
 * method's preedit, commit and delete_surrounding of one "done" go to imm32 together. */
static struct {
    struct tt_wl_window *entered, *want;   /* the surface with text-input focus, the one imm32 enabled */
    bool enabled;
    int cx, cy, cw, ch;
    std::u16string preedit, commit; int cbegin = -1, cend = -1; unsigned before, after; bool pending;
} ti;
static std::u16string u16_of(const char *s) { std::u16string o; if (!s) return o; tt::U16 w(s); o = (const char16_t *)w.c_str(); return o; }
/* UTF-8 byte offset -> UTF-16 index */
static int u16_index(const char *s, int byte)
{
    if (!s || byte < 0) return -1;
    std::string pre(s, (size_t)byte < strlen(s) ? (size_t)byte : strlen(s));
    return (int)u16_of(pre.c_str()).size();
}
static void ti_apply_state(void)
{
    if (!wl.text_input) return;
    bool on = ti.want && ti.entered == ti.want;
    if (on) {
        zwp_text_input_v3_enable(wl.text_input);
        zwp_text_input_v3_set_content_type(wl.text_input, ZWP_TEXT_INPUT_V3_CONTENT_HINT_NONE, ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_NORMAL);
        zwp_text_input_v3_set_cursor_rectangle(wl.text_input, ti.cx, ti.cy, ti.cw, ti.ch);
        zwp_text_input_v3_commit(wl.text_input);
    } else if (ti.enabled) {
        zwp_text_input_v3_disable(wl.text_input);
        zwp_text_input_v3_commit(wl.text_input);
    }
    ti.enabled = on;
}
static void ti_enter(void *d, struct zwp_text_input_v3 *t, struct wl_surface *s) { tt_wl_lock(); ti.entered = surface_window(s); ti_apply_state(); tt_wl_unlock(); flush(); }
static void ti_leave(void *d, struct zwp_text_input_v3 *t, struct wl_surface *s) { tt_wl_lock(); ti.entered = NULL; ti_apply_state(); tt_wl_unlock(); flush(); }
static void ti_preedit(void *d, struct zwp_text_input_v3 *t, const char *text, int32_t b, int32_t e)
{
    ti.preedit = u16_of(text); ti.cbegin = b < 0 ? -1 : u16_index(text, b); ti.cend = e < 0 ? -1 : u16_index(text, e); ti.pending = true;
}
static void ti_commit(void *d, struct zwp_text_input_v3 *t, const char *text) { ti.commit = u16_of(text); ti.pending = true; }
static void ti_delete(void *d, struct zwp_text_input_v3 *t, uint32_t before, uint32_t after) { ti.before = before; ti.after = after; ti.pending = true; }
static void ti_done(void *d, struct zwp_text_input_v3 *t, uint32_t serial)
{
    /* the state of this done replaces the preedit: a done without preedit_string clears it */
    std::u16string pre = ti.preedit, com = ti.commit;
    int b = ti.cbegin, e = ti.cend; unsigned bf = ti.before, af = ti.after;
    ti.preedit.clear(); ti.commit.clear(); ti.cbegin = ti.cend = -1; ti.before = ti.after = 0; ti.pending = false;
    tt_imm_on_text_input(pre.c_str(), b, e, com.c_str(), bf, af);
}
static const struct zwp_text_input_v3_listener ti_listener = { ti_enter, ti_leave, ti_preedit, ti_commit, ti_delete, ti_done };
bool tt_wl_text_input_available(void) { return tt_wl_available() && wl.ti_mgr; }
static void ensure_text_input(void)
{
    if (wl.text_input || !wl.ti_mgr || !wl.seat) return;
    wl.text_input = zwp_text_input_manager_v3_get_text_input(wl.ti_mgr, wl.seat);
    zwp_text_input_v3_add_listener(wl.text_input, &ti_listener, NULL);
}
void tt_wl_text_input_enable(struct tt_wl_window *ww, bool on)
{
    if (!tt_wl_text_input_available()) return;
    tt_wl_lock();
    ti.want = on ? ww : NULL;
    ti_apply_state();
    tt_wl_unlock();
    flush();
}
void tt_wl_text_input_cursor(struct tt_wl_window *ww, int x, int y, int w, int h)
{
    if (!tt_wl_text_input_available()) return;
    tt_wl_lock();
    ti.cx = x; ti.cy = y; ti.cw = w; ti.ch = h;
    if (ti.enabled && ti.want == ww) { zwp_text_input_v3_set_cursor_rectangle(wl.text_input, x, y, w, h); zwp_text_input_v3_commit(wl.text_input); }
    tt_wl_unlock();
    flush();
}

static void ensure_data_device(void)
{
    ensure_text_input();
    if (wl.data_device || !wl.seat || !wl.data_device_mgr) return;
    snprintf(clip_marker, sizeof clip_marker, "application/x-titania-source;pid=%d", (int)getpid());
    drag_marker = clip_marker;
    wl.data_device = wl_data_device_manager_get_data_device(wl.data_device_mgr, wl.seat);
    wl_data_device_add_listener(wl.data_device, &data_device_listener, NULL);
}
static void seat_caps(void *d, struct wl_seat *s, uint32_t caps)
{
    ensure_data_device();
    if ((caps & WL_SEAT_CAPABILITY_POINTER) && !wl.pointer) {
        wl.pointer = wl_seat_get_pointer(s);
        wl_pointer_add_listener(wl.pointer, &pointer_listener, NULL);
        if (wl.relptr_mgr) { wl.relptr = zwp_relative_pointer_manager_v1_get_relative_pointer(wl.relptr_mgr, wl.pointer); zwp_relative_pointer_v1_add_listener(wl.relptr, &relptr_listener, NULL); }
        if (wl.cursor_mgr) wl.cursor_dev = wp_cursor_shape_manager_v1_get_pointer(wl.cursor_mgr, wl.pointer);
    }
    if ((caps & WL_SEAT_CAPABILITY_KEYBOARD) && !wl.keyboard) {
        wl.keyboard = wl_seat_get_keyboard(s);
        wl_keyboard_add_listener(wl.keyboard, &keyboard_listener, NULL);
    }
}
static void seat_name(void *d, struct wl_seat *s, const char *n) {}
static const struct wl_seat_listener seat_listener = { seat_caps, seat_name };

/* ---- KDE: kde_output_order_v1 --------------------------------------------------------
 * Wayland has no notion of a primary output, but Windows apps rely on one (fullscreen
 * placement, SM_CXSCREEN, monitor (0,0)). KWin publishes the user's output order with the
 * primary first. This is the only compositor-specific protocol Titania uses, and it is
 * optional: elsewhere the first advertised output is primary. */
static void apply_primary(void)
{
    if (!wl.order_first[0]) return;
    for (int i = 0; i < wl.nmonitors; i++) wl.monitors[i].primary = !strcmp(wl.monitors[i].name, wl.order_first);
}
static void order_output(void *d, struct kde_output_order_v1 *o, const char *name) { if (!wl.order_pending[0]) snprintf(wl.order_pending, sizeof wl.order_pending, "%s", name); }
static void order_done(void *d, struct kde_output_order_v1 *o)
{
    snprintf(wl.order_first, sizeof wl.order_first, "%s", wl.order_pending);
    wl.order_pending[0] = 0;
    apply_primary();
}
static const struct kde_output_order_v1_listener order_listener = { order_output, order_done };

/* registry binds return void*; convert to whatever the destination pointer type is */
struct AnyPtr { void *p; template <typename T> operator T *() const { return static_cast<T *>(p); } };
/* GetLastInputInfo sees input to native windows too: the seat's idle notifier (ext_idle_notifier_v1, optional)
 * reports "idled" after a second without input anywhere on the seat and "resumed" with the next input; that
 * resume is input now (user32.cpp). Version 2's input notification ignores idle inhibitors (a video player's
 * inhibitor is no input). */
extern void tt_user_note_input(void);
static void idle_idled(void *, struct ext_idle_notification_v1 *) {}
static void idle_resumed(void *, struct ext_idle_notification_v1 *) { tt_user_note_input(); }
static const struct ext_idle_notification_v1_listener idle_note_listener = { idle_idled, idle_resumed };
static void ensure_idle_note(void)
{
    if (wl.idle_note || !wl.idle_notifier || !wl.seat) return;
    wl.idle_note = ext_idle_notifier_v1_get_version(wl.idle_notifier) >= 2
        ? ext_idle_notifier_v1_get_input_idle_notification(wl.idle_notifier, 1000, wl.seat)
        : ext_idle_notifier_v1_get_idle_notification(wl.idle_notifier, 1000, wl.seat);
    if (wl.idle_note) ext_idle_notification_v1_add_listener(wl.idle_note, &idle_note_listener, NULL);
}
#define BIND(iface, ver) (AnyPtr{ wl_registry_bind(r, name, &iface, version < (ver) ? version : (ver)) })
static void reg_global(void *d, struct wl_registry *r, uint32_t name, const char *iface, uint32_t version)
{
    if (!strcmp(iface, wl_compositor_interface.name)) wl.compositor = BIND(wl_compositor_interface, 6);
    else if (!strcmp(iface, wl_subcompositor_interface.name)) wl.subcompositor = BIND(wl_subcompositor_interface, 1);
    else if (!strcmp(iface, wl_shm_interface.name)) wl.shm = BIND(wl_shm_interface, 1);
    else if (!strcmp(iface, zwp_text_input_manager_v3_interface.name)) { wl.ti_mgr = BIND(zwp_text_input_manager_v3_interface, 1); ensure_text_input(); }
    else if (!strcmp(iface, wl_data_device_manager_interface.name)) { wl.data_device_mgr = BIND(wl_data_device_manager_interface, 3); ensure_data_device(); }
    else if (!strcmp(iface, wl_seat_interface.name) && !wl.seat) { wl.seat = BIND(wl_seat_interface, 9); wl_seat_add_listener(wl.seat, &seat_listener, NULL); ensure_idle_note(); }
    else if (!strcmp(iface, ext_idle_notifier_v1_interface.name)) { wl.idle_notifier = BIND(ext_idle_notifier_v1_interface, 2); ensure_idle_note(); }
    else if (!strcmp(iface, xdg_wm_base_interface.name)) { wl.wm_base = BIND(xdg_wm_base_interface, 5); xdg_wm_base_add_listener(wl.wm_base, &wm_base_listener, NULL); }
    else if (!strcmp(iface, zxdg_decoration_manager_v1_interface.name)) wl.deco_mgr = BIND(zxdg_decoration_manager_v1_interface, 1);
    else if (!strcmp(iface, wp_viewporter_interface.name)) wl.viewporter = BIND(wp_viewporter_interface, 1);
    else if (!strcmp(iface, wp_fractional_scale_manager_v1_interface.name)) wl.fscale_mgr = BIND(wp_fractional_scale_manager_v1_interface, 1);
    else if (!strcmp(iface, zwp_relative_pointer_manager_v1_interface.name)) wl.relptr_mgr = BIND(zwp_relative_pointer_manager_v1_interface, 1);
    else if (!strcmp(iface, zwp_pointer_constraints_v1_interface.name)) wl.constraints = BIND(zwp_pointer_constraints_v1_interface, 1);
    else if (!strcmp(iface, wp_cursor_shape_manager_v1_interface.name)) wl.cursor_mgr = BIND(wp_cursor_shape_manager_v1_interface, 1);
    else if (!strcmp(iface, zwp_idle_inhibit_manager_v1_interface.name)) wl.idle_mgr = BIND(zwp_idle_inhibit_manager_v1_interface, 1);
    else if (!strcmp(iface, zxdg_output_manager_v1_interface.name)) wl.xdg_output_mgr = BIND(zxdg_output_manager_v1_interface, 3);
    else if (!strcmp(iface, wp_tearing_control_manager_v1_interface.name)) wl.tearing_mgr = BIND(wp_tearing_control_manager_v1_interface, 1);
    else if (!strcmp(iface, wp_alpha_modifier_v1_interface.name)) {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *n = getenv("TITANIA_TEST_NO_ALPHA_MODIFIER");   /* tests: a compositor without it */
        if (!(h && h[0] == '1' && n && n[0] == '1')) wl.alpha_mgr = BIND(wp_alpha_modifier_v1_interface, 1);
    }
    else if (!strcmp(iface, zwp_linux_dmabuf_v1_interface.name) && version >= 3 && !wl.dmabuf) {
        wl.dmabuf = BIND(zwp_linux_dmabuf_v1_interface, 4); wl.dmabuf_version = version < 4 ? version : 4;
        zwp_linux_dmabuf_v1_add_listener(wl.dmabuf, &dmabuf_listener, NULL);
        if (wl.dmabuf_version >= 4) {   /* v4: no modifier events; the default feedback has the formats */
            dmabuf_default.obj = zwp_linux_dmabuf_v1_get_default_feedback(wl.dmabuf);
            zwp_linux_dmabuf_feedback_v1_add_listener(dmabuf_default.obj, &dfb_listener, &dmabuf_default);
        }
    }
    else if (!strcmp(iface, wp_linux_drm_syncobj_manager_v1_interface.name)) wl.syncobj_mgr = BIND(wp_linux_drm_syncobj_manager_v1_interface, 1);
    else if (!strcmp(iface, xdg_activation_v1_interface.name)) wl.activation = BIND(xdg_activation_v1_interface, 1);
    else if (!strcmp(iface, wl_output_interface.name)) add_output(BIND(wl_output_interface, 4));
    else if (!strcmp(iface, wp_presentation_interface.name)) { wl.presentation = BIND(wp_presentation_interface, 1); wp_presentation_add_listener(wl.presentation, &pres_listener, NULL); }
    /* the pacing managers only when TITANIA_COMMIT_PACING asks for them (read before the registry) */
    else if (!strcmp(iface, wp_fifo_manager_v1_interface.name)) {
        wl.pace_avail |= TT_PACE_FIFO;
        if ((wl.pace_modes & TT_PACE_FIFO) || wl.pace_track) wl.fifo_mgr = BIND(wp_fifo_manager_v1_interface, 1);
    } else if (!strcmp(iface, wp_commit_timing_manager_v1_interface.name)) {
        wl.pace_avail |= TT_PACE_TIME;
        if ((wl.pace_modes & TT_PACE_TIME) || wl.pace_track) wl.timing_mgr = BIND(wp_commit_timing_manager_v1_interface, 1);
    }
    else if (!strcmp(iface, wp_pointer_warp_v1_interface.name)) {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *n = getenv("TITANIA_TEST_NO_POINTER_WARP");   /* tests: a compositor without it */
        if (!(h && h[0] == '1' && n && n[0] == '1')) pw.mgr = BIND(wp_pointer_warp_v1_interface, 1);
    }
    else if (!strcmp(iface, wp_content_type_manager_v1_interface.name)) ct.mgr = BIND(wp_content_type_manager_v1_interface, 1);
    else if (!strcmp(iface, zwp_keyboard_shortcuts_inhibit_manager_v1_interface.name)) ks.mgr = BIND(zwp_keyboard_shortcuts_inhibit_manager_v1_interface, 1);
    else if (!strcmp(iface, xdg_wm_dialog_v1_interface.name)) dlg.mgr = BIND(xdg_wm_dialog_v1_interface, 1);
    else if (!strcmp(iface, xdg_toplevel_icon_manager_v1_interface.name)) { ti_icon.mgr = BIND(xdg_toplevel_icon_manager_v1_interface, 1); xdg_toplevel_icon_manager_v1_add_listener(ti_icon.mgr, &icon_manager_listener, NULL); }
    else if (!strcmp(iface, kde_output_order_v1_interface.name)) { wl.kde_order = BIND(kde_output_order_v1_interface, 1); kde_output_order_v1_add_listener(wl.kde_order, &order_listener, NULL); }
}
static void reg_remove(void *d, struct wl_registry *r, uint32_t name) {}


static const struct wl_registry_listener registry_listener = { reg_global, reg_remove };

/* ------------------------------------------------------------------ event thread */

static void *event_thread(void *p)
{
    pthread_setname_np(pthread_self(), "tt-wayland");
    int fd = wl_display_get_fd(wl.display);
    /* tests: a slow event thread (TITANIA_TEST_WL_SLOW_POLL_MS, a loaded machine): the compositor's
     * last events and its hangup arrive in the same poll */
    unsigned slow_poll_ms = 0;
    if (const char *h = getenv("TITANIA_TEST_HOOKS"); h && h[0] == '1')
        if (const char *v = getenv("TITANIA_TEST_WL_SLOW_POLL_MS")) slow_poll_ms = (unsigned)atoi(v);
    for (;;) {
        tt_wl_lock(); wl.batch++; tt_wl_unlock();   /* a new read: events dispatched below came together */
        /* a protocol error (or a lost connection) makes prepare_read and dispatch fail for good:
         * this loop spun on them, and the process went on with windows that never got a configure */
        bool dead = false;
        while (wl_display_prepare_read(wl.display) != 0) if (wl_display_dispatch_pending(wl.display) < 0) { dead = true; break; }
        if (dead) break;
        warp_dispatch();   /* replies another thread's read put on the warp queue (nobody reads without us now) */
        wl_display_flush(wl.display);
        if (slow_poll_ms) usleep(slow_poll_ms * 1000);
        struct pollfd fds[2] = { { fd, POLLIN, 0 }, { wl.repeat_fd, POLLIN, 0 } };
        if (poll(fds, wl.repeat_fd >= 0 ? 2 : 1, -1) < 0) { wl_display_cancel_read(wl.display); if (errno == EINTR) continue; break; }
        if (fds[0].revents & POLLIN) { if (wl_display_read_events(wl.display) < 0) break; }
        else wl_display_cancel_read(wl.display);
        /* the compositor's last events (a protocol error is sent just before the hangup) are
         * dispatched before leaving: the error is only set when its event is dispatched (bug: a
         * hangup in the same poll as the error event left "Wayland connection lost" without the
         * cause, wl_display_get_error() 0) */
        int pending = wl_display_dispatch_pending(wl.display);
        if (pending < 0 || (fds[0].revents & (POLLERR | POLLHUP))) break;
        warp_dispatch();
        if (wl.repeat_fd >= 0 && (fds[1].revents & POLLIN)) {
            uint64_t n; if (read(wl.repeat_fd, &n, sizeof n) == sizeof n && wl.repeat_key) key_event(wl.repeat_key, true, true);
        }
    }
    /* the cause libwayland printed only to stderr, through TITANIA_LOG too */
    int err = wl_display_get_error(wl.display);
    const struct wl_interface *pi = NULL;
    uint32_t pid = 0, code = err == EPROTO ? wl_display_get_protocol_error(wl.display, &pi, &pid) : 0;
    if (err == EPROTO)
        tt_log("Wayland connection lost: protocol error %u on %s@%u\n", code, pi ? pi->name : "(unknown)", pid);
    else if (err)
        tt_log("Wayland connection lost: %s\n", strerror(err));
    else
        tt_log("Wayland connection lost\n");
    tt_exit_process(1);
}

static pthread_once_t init_once = PTHREAD_ONCE_INIT;
static void wl_init(void)
{
    wl.display = wl_display_connect(NULL);
    if (!wl.display) { tt_log("no Wayland compositor (WAYLAND_DISPLAY unset?) - windows will be headless\n"); return; }
    wl.xkb = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
    /* TITANIA_COMMIT_PACING: fifo (fifo-v1 barriers), time (commit-timing-v1 timestamps), both, track
     * (neither, only the bookkeeping: the baseline for measurements). Unset or anything else: off,
     * GDI frames are committed as they come. */
    if (const char *pc = getenv("TITANIA_COMMIT_PACING")) {
        if (!strcmp(pc, "fifo")) wl.pace_modes = TT_PACE_FIFO;
        else if (!strcmp(pc, "time")) wl.pace_modes = TT_PACE_TIME;
        else if (!strcmp(pc, "both")) wl.pace_modes = TT_PACE_FIFO | TT_PACE_TIME;
        else if (!strcmp(pc, "track")) wl.pace_track = true;
    }
    const char *th = getenv("TITANIA_TEST_HOOKS");
    wl.test_hooks = th && th[0] == '1';
    wl.registry = wl_display_get_registry(wl.display);
    wl_registry_add_listener(wl.registry, &registry_listener, NULL);
    wl_display_roundtrip(wl.display);   /* globals */
    wl_display_roundtrip(wl.display);   /* seat caps, output modes */
    wl_display_roundtrip(wl.display);   /* xdg_output */
    if (!wl.compositor || !wl.wm_base || !wl.shm || !wl.subcompositor) { tt_log("compositor lacks core globals (xdg_wm_base/wl_shm)\n"); return; }
    wl.repeat_fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    if (pw.mgr) {
        pw.queue = wl_display_create_queue(wl.display);
        pw.wrapper = (struct wl_display *)wl_proxy_create_wrapper(wl.display);
        wl_proxy_set_queue((struct wl_proxy *)pw.wrapper, pw.queue);
    }
    const char *tear = getenv("TITANIA_ALLOW_TEARING");
    wl.allow_tearing = wl.tearing_mgr && tear && *tear && strcmp(tear, "0") != 0;
    wl.ok = true;
    /* Windows code assumes the primary monitor is the first one */
    for (int i = 1; i < wl.nmonitors; i++) if (wl.monitors[i].primary) { tt_monitor t = wl.monitors[0]; wl.monitors[0] = wl.monitors[i]; wl.monitors[i] = t; struct zxdg_output_v1 *x = wl.xdg_outputs[0]; wl.xdg_outputs[0] = wl.xdg_outputs[i]; wl.xdg_outputs[i] = x; break; }
    TT_TRACE("wayland: %d outputs (primary %s%s), deco=%d viewporter=%d fscale=%d relptr=%d constraints=%d cursor-shape=%d tearing=%d pointer-warp=%d content-type=%d shortcuts-inhibit=%d toplevel-icon=%d (sizes:%zu) dialog=%d\n",
             wl.nmonitors, wl.monitors[0].name, wl.kde_order ? " via kde_output_order_v1" : "", !!wl.deco_mgr, !!wl.viewporter, !!wl.fscale_mgr,
             !!wl.relptr_mgr, !!wl.constraints, !!wl.cursor_mgr, !!wl.tearing_mgr, !!pw.mgr, !!ct.mgr, !!ks.mgr, !!ti_icon.mgr, ti_icon.sizes.size(), !!dlg.mgr);
    pthread_create(&wl.thread, NULL, event_thread, NULL);
}
bool tt_wl_available(void) { pthread_once(&init_once, wl_init); return wl.ok; }

void tt_wl_idle_inhibit(bool on)
{
    if (!tt_wl_available() || !wl.idle_mgr) return;
    tt_wl_lock();
    struct tt_wl_window *f = wl.keyboard_focus;
    if (on && !wl.idle_inhibitor && f && f->surface) { wl.inhibit_surface = f->surface; wl.idle_inhibitor = zwp_idle_inhibit_manager_v1_create_inhibitor(wl.idle_mgr, f->surface); }
    else if (!on && wl.idle_inhibitor) { zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor); wl.idle_inhibitor = NULL; }
    tt_wl_unlock();
    flush();
}

void *tt_wl_display(void) { return tt_wl_available() ? wl.display : NULL; }

/* wayland_internal.h: declarations shared by the wayland.cpp group (wayland, wayland_surface, wayland_popup,
 * wayland_foreign, wayland_input, wayland_clipboard; see wayland.cpp) */
#pragma once

#include <linux/futex.h>
#include <sys/syscall.h>
#include <limits.h>
#include "user.h"
#include <wayland-client.h>
#include <xkbcommon/xkbcommon.h>
#include "kbdlayout.h"
#include <sys/mman.h>
#include <sys/timerfd.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <math.h>
#include "xdg-shell-client-protocol.h"
#include "text-input-unstable-v3-client-protocol.h"
#include "tablet-unstable-v2-client-protocol.h"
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
#define namespace layer_namespace
#include "wlr-layer-shell-unstable-v1-client-protocol.h"   /* optional: KWin, Sway, Hyprland, wlroots */
#undef namespace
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
#include "color-management-v1-client-protocol.h"
#include <algorithm>
#include <deque>
#include "linux-dmabuf-unstable-v1-client-protocol.h"
#include "linux-drm-syncobj-v1-client-protocol.h"
#include "xwindow.h"

struct tt_wl_buf {
    struct wl_buffer *b;
    uint32_t busy;
    bool retired;
};
struct wsi_dead_node {
    struct wl_surface *s;
    struct wsi_dead_node *next;
    void *cleanup_ptr;
    void (*cleanup)(void *);
};
struct wl_state_guard {
    bool fs_sent = false, fs_wait = false, fs_prev_cfg = false;
    int fs_sent_mon = 0, fs_want_mon = 0;
    uint32_t fs_wait_seq = 0, fs_done = 0;
    int64_t fs_due_ns = 0, fs_sync_ns = 0;
    bool max_sent = false, max_wait = false, max_prev_cfg = false;
    uint32_t max_wait_seq = 0, max_done = 0;
    int64_t max_due_ns = 0, max_sync_ns = 0;
    bool min_wait = false;
    uint32_t min_req = 0, min_done = 0;
    int64_t min_req_ns = 0;
};
struct tt_wl_child {
    HWND hwnd;
    struct tt_wl_window *owner;
    struct wl_surface *s;
    struct wl_subsurface *sub;
    struct wp_viewport *vp;
    struct wp_tearing_control_v1 *tearing;
    struct wp_content_type_v1 *ctype;
    int px, py, pw, ph;   /* last sent position and viewport destination in surface coordinates */
    uint32_t z;           /* stacking order among sibling child subsurfaces */
    int opaque_state;     /* opaque region last declared: 1 whole surface, 0 none, -1 not yet */
    bool tearing_async;   /* wp_tearing_control_v1 hint currently ASYNC */
    bool visible;
    bool wsi;             /* Vulkan WSI owns tearing/fifo/commit_timer/syncobj and commits on s */
    bool dead;            /* window/ancestor destroyed under live WSI surface; s is kept in wsi_dead */
    struct tt_wl_child *next;
    struct wsi_dead_node dead_node;
};
struct attention;
struct tt_wl_window {
    tt_window *win;
    char *cached_title;        /* owned UTF-8 title copy, cut by wire_title (tt_wl_lock): create_roles never reads win->title */
    struct attention *attn;    /* an xdg_activation token on its way for FlashWindow (NULL: none) */
    int attn_requests, attn_sent;   /* test hooks: FlashWindow requests, activate requests made from them */
    struct attention *act;     /* a focus token (with our input serial) on its way for SetForegroundWindow (NULL: none) */
    bool want_focus;           /* SetForegroundWindow before it was mapped: asked for at the first map */
    int act_requests, act_sent;     /* test hooks: focus tokens asked for, activate requests made with them */
    bool want_attention;       /* SetForegroundWindow before it was mapped, another program in front: flashed at the first map */
    unsigned attn_epoch;       /* wl.focus_epoch of the last SetForegroundWindow flash: one per focus loss (0: none) */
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
    bool tearing_async = false;   /* wp_tearing_control_v1 hint currently ASYNC on vk_surface */
    struct wp_linux_drm_syncobj_surface_v1 *syncobj = NULL;   /* explicit sync for other processes' frames on vk_surface */
    int local_presenters = 0;   /* Vulkan surfaces and GL on vk_surface: they own its syncobj object */
    int wsi_surfaces = 0;       /* Vulkan surfaces on vk_surface: their WSI (Mesa) owns its fifo, commit timer and tearing objects */
    struct dmabuf_fb *content_fb = NULL;   /* linux-dmabuf feedback for vk_surface (frames of other processes) */
    /* further Vulkan surfaces while one holds vk_surface (a second D3D swapchain, bug 282): sibling content
     * subsurfaces with vk_surface's placement and no input. z: stacking order (the highest on top; vk_z is
     * vk_surface's); the latest presenter is raised (tt_wl_vulkan_presented) */
    struct vk_extra { struct wl_surface *s; struct wl_subsurface *sub; struct wp_viewport *vp; struct wp_content_type_v1 *ctype; struct wp_tearing_control_v1 *tearing; uint32_t z; int opaque_state; bool presented; bool wsi; bool tearing_async; struct vk_extra *next; struct wsi_dead_node dead_node; } *vk_extras;
    struct wsi_dead_node vk_dead_node;
    struct tt_wl_child *gl_children;   /* positioned subsurfaces for WS_CHILD OpenGL windows */
    uint32_t vk_z, vk_z_next;
    struct tt_wl_buf *bg;
    uint32_t bg_fill;       /* the colour bg was made with */
    struct wl_buffer *attached_buf; /* wl_buffer currently attached to ww->surface (NULL if none) */
    int attached_surf_w, attached_surf_h;
    uint32_t attached_compose_gen;
    int app_w, app_h;       /* client size as the application sees it */
    int surf_w, surf_h;     /* logical size of the surface on screen */
    int geom_w, geom_h;     /* xdg_surface.set_window_geometry size last sent (0: unset) */
    int vk_x, vk_y, vk_w, vk_h;   /* placement of the scaled client area (letterboxing) */
    int content_x, content_y;     /* the client area's offset in the surface (menu bar, left scroll bar) */
    double scale;
    uint32_t scale120;      /* exact 120ths preferred_scale from wp_fractional_scale_v1 (0: unset) */
    bool configured, shown, want_show, fullscreen, maximized, minimized, cfg_fullscreen, cfg_maximized, cfg_tiled, pending_suspended, cfg_suspended, activated, deactivated, resizable, decorated;
    uint8_t shown_state;        /* atomic mirror: 0 hidden/no surface, 1 shown !configured, 2 shown & configured */
    uint8_t vsync_paused;       /* atomic mirror: 1 when minimized or cfg_suspended (EGL interval-1 would stall) */
    /* the title bar (deco_send): `decorated` is the mode wanted, deco_sent the one asked for last */
    bool deco_sent, deco_wait;   /* deco_wait: that one is not answered yet */
    bool deco_answer;            /* the decoration's configure came, the xdg_surface's is next */
    bool pending_resizing, cfg_resizing;   /* the user resizes the window (state of the coming configure, of the last one) */
    uint32_t deco_sync;          /* the wl_display.sync sent because a wish waits, 0 none */
    int64_t deco_due_ns;         /* the compositor said nothing to it: the wish goes out then (CLOCK_MONOTONIC), 0 none */
    int fixed_w, fixed_h;   /* xdg_toplevel min = max size last sent (0: cleared) */
    bool vk_stale;          /* vk_surface may still show the last frame of a Vulkan surface that is gone (gdi_commit takes it down) */
    bool remote_content;    /* another process has presented a frame on vk_surface */
    bool remote_opaque;     /* ... and the last one had no alpha */
    int pending_w, pending_h;
    bool pending_fs, pending_max, pending_act, pending_tiled;
    uint32_t fs_req = 0;      /* the last set_(un)fullscreen request (fs_seq), 0 none */
    int64_t fs_req_ns = 0;    /* when it was sent (CLOCK_MONOTONIC) */
    uint32_t max_req = 0;     /* the last set_(un)maximized request (max_seq), 0 none */
    int64_t max_req_ns = 0;   /* when it was sent (CLOCK_MONOTONIC) */
    struct gdi_rect_list { RECT rects[8]; int count; bool full; };
    struct gdi_buf { struct wl_buffer *b; uint32_t *px; int w, h; size_t size; uint32_t busy; bool alpha, writing, retired, valid; uint32_t compose_gen; gdi_rect_list dirty; struct tt_wl_window *owner; } gdi[3];   /* GDI content (tt_wl_present_surface) */
    int gdi_last;           /* the buffer holding the latest frame, -1 none */
    bool gdi_deferred;      /* gdi[gdi_last] holds newer pixels not yet committed to ww->surface (e.g. skipped while opaque content covered it) */
    uint64_t gdi_committed_seq, gdi_min_seq;   /* serialize concurrent presents and drop pre-resize snapshots */
    uint32_t compose_gen;   /* bumped whenever pixel-affecting compose settings change */
    uint32_t *pend;         /* a frame that came while the compositor held all three buffers: committed on the next release */
    int pend_w, pend_h;
    bool pend_alpha, pend_composed;
    uint32_t pend_compose_gen;
    uint64_t pend_seq;
    RECT pend_damage;       /* what changed since the frame committed last (pend_full: all of it) */
    bool pend_full;
    bool alpha;             /* per-pixel alpha (layered windows): ARGB8888 buffers, premultiplied like GDI's */
    /* layered windows and window regions (tt_wl_set_compose): what a presented frame becomes. c_alpha: the
     * constant alpha (wp_alpha_modifier_v1 when the compositor has it, else multiplied into the pixels);
     * c_key: a colour key (0x00RRGGBB) whose pixels become transparent; c_clip: the window region (buffer
     * pixels); c_pixel_alpha: 1 the content carries premultiplied alpha (UpdateLayeredWindow ULW_ALPHA, c_glass),
     * 2 the same over c_frame (opaque buffers); c_glass: tt_window_glass_info; c_solid: opaque all the same;
     * composes: a frame is not shown as it is (alpha, or c_pixel_alpha 2) */
    int c_alpha;                       /* (the fields here are set in tt_wl_create_toplevel: the struct is calloc'd) */
    bool c_key_on, c_clip_on, c_solid_on, composes;
    uint8_t c_pixel_alpha, c_glass;
    uint32_t c_key, c_frame;
    pixman_region32_t c_clip, c_solid;
    struct wp_alpha_modifier_surface_v1 *amod;
    struct wl_surface *amod_for;       /* the surface amod was made for (test hook: replace_surface must make a new one) */
    uint32_t amod_sent;                /* the multiplier the compositor has (UINT32_MAX: opaque, none set) */
    int input_rects;                   /* the input region sent last: its rectangle count (-1: the whole surface) */
    int in_surf_w = 0, in_surf_h = 0, in_app_w = 0, in_app_h = 0;   /* dims used when in_rgn was last sent */
    bool in_on;                        /* SetWindowRgn: the input region (buffer pixels), sent again for a new surface */
    bool test_replace;                 /* test hook: the next hide gives up the surface (replace_surface) */
    pixman_region32_t in_rgn;
    int opaque_state = -1;  /* opaque region last declared: 1 whole surface, 0 none (ARGB), -1 not yet */
    int vk_opaque_state = -1;   /* opaque region last declared on vk_surface */
    bool vk_presented = false;  /* vk_surface has an active presented swapchain buffer */
    unsigned opaque_decls;  /* test hook: opaque regions declared on the current surface */
    /* xdg_popup (menus, tooltips): its parent and place relative to it; grabbing popups take the input */
    struct xdg_popup *popup;
    struct tt_wl_window *parent;
    bool is_popup, grab, popup_no_input, mapped_parent_fallback;
    /* an owned click-through shadow (is_subsurface) is a desync wl_subsurface of its owner's surface instead:
     * part of the owner's window to the compositor (minimized, previewed, faded with it), not a window of its own */
    bool is_subsurface;
    struct wl_subsurface *sub;              /* while mapped */
    struct wl_surface *sub_parent_surface;  /* the surface sub was made on */
    int popup_x, popup_y;
    uint32_t reposition_token, repositioned_token;   /* the last reposition asked for, and the last one the compositor applied */
    /* zwlr_layer_surface_v1: unowned tray popup menus positioned at screen coordinates */
    struct zwlr_layer_surface_v1 *layer_surf;
    bool is_layer;
    bool passive;              /* shown without activation (SW_SHOWNOACTIVATE, SWP_NOACTIVATE) and not activated since */
    bool layer_note;           /* is_layer for such a window: no keyboard, no menu (a click elsewhere leaves it) */
    bool note_keys;            /* it was activated since: it may have the keyboard */
    bool layer_excl_pending;   /* tray layer started EXCLUSIVE; downgrade to ON_DEMAND once kb_enter arrives */
    int64_t passive_ns;        /* when it was shown */
    uint8_t surf_role;         /* 0 none, 1 xdg, 2 layer, 3 subsurface (a wl_surface's role is permanent in Wayland) */
    int layer_x, layer_y, layer_w, layer_h;
    int layer_mon;
    struct wp_content_type_v1 *ctype, *vk_ctype;   /* content-type-v1: "game" on toplevel and content subsurface */
    int ctype_value;
    struct zwp_keyboard_shortcuts_inhibitor_v1 *ksi;   /* compositor shortcuts inhibited while fullscreen and focused */
    bool ksi_active;                                   /* the compositor's last word: active or inactive */
    bool ksi_revoked;                                  /* deactivated by the user in this fullscreen session */
    unsigned ksi_revoke_batch;                         /* the event-thread read that brought the deactivation */
    /* xdg-toplevel-icon-v1: the images user32 made (kept for every mapping), the icon object and its
     * buffers (alive until the next icon replaces them), whether this toplevel carries one */
    std::vector<tt_wl_icon_image> *icon_images;
    std::vector<tt_wl_icon_image> *icon_native;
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
    int64_t pres_next_ns;          /* earliest CLOCK_MONOTONIC time to re-arm fb_content (0: none) */
    struct tt_wl_window *pres_prev, *pres_next;
    bool pres_queued;
    bool pres_anchored;            /* fb_content has received at least one presented event */
    uint8_t vrr_rearm_left;        /* short 250 ms feedback probes after fullscreen/output/swapchain change */
    struct wl_output *out_last;    /* the output entered last and not left since */
    struct wl_output *outs[16];    /* entered wl_outputs (stable pointers across monitor hotplug/primary swaps) */
    int nouts;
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
    wl_state_guard sg;
    struct tt_wl_window *sg_prev, *sg_next;
    bool sg_linked;
};

struct tt_wl_state {
    struct wl_display *display;
    struct wl_event_queue *cb_queue;         /* cross-thread callbacks, dispatched strictly under tt_wl_lock() */
    struct wl_display *cb_display;           /* display wrapper on cb_queue for wl_display_sync */
    struct wl_registry *registry;
    struct wl_compositor *compositor;
    struct wl_subcompositor *subcompositor;
    struct wl_shm *shm;
    struct wl_seat *seat;
    struct wl_pointer *pointer;
    struct wl_keyboard *keyboard;
    struct wl_touch *touch;
    struct zwp_tablet_manager_v2 *tablet_mgr;
    struct zwp_tablet_seat_v2 *tablet_seat;
    struct xdg_wm_base *wm_base;
    struct zxdg_decoration_manager_v1 *deco_mgr;
    bool test_no_deco_answer;   /* test hook: a compositor that never answers a decoration mode */
    struct wp_viewporter *viewporter;
    struct wp_fractional_scale_manager_v1 *fscale_mgr;
    struct zwp_relative_pointer_manager_v1 *relptr_mgr;
    struct zwp_relative_pointer_v1 *relptr;
    struct zwp_pointer_constraints_v1 *constraints;
    struct zwp_locked_pointer_v1 *locked;
    unsigned batch;                 /* atomic: event-thread reads so far (events of one read came together) */
    bool flush_needed = true;       /* atomic: outbound Wayland requests queued that event_thread should flush */
    bool wake_pending = false;      /* atomic: coalesces redundant wake_fd writes until event_thread drains/checks */
    struct zwp_confined_pointer_v1 *confined;
    struct wl_surface *locked_surface, *confined_surface;   /* what they were made for (replace_surface) */
    struct wp_cursor_shape_manager_v1 *cursor_mgr;
    struct wp_cursor_shape_device_v1 *cursor_dev;
    struct zwp_idle_inhibit_manager_v1 *idle_mgr;
    struct zwp_idle_inhibitor_v1 *idle_inhibitor;
    struct wl_surface *inhibit_surface;
    bool want_idle_inhibit;
    std::vector<struct tt_wl_window *> toplevels;
    struct zxdg_output_manager_v1 *xdg_output_mgr;
    struct wp_tearing_control_manager_v1 *tearing_mgr;
    struct wp_color_manager_v1 *color_mgr;
    struct wp_alpha_modifier_v1 *alpha_mgr;   /* layered windows' constant alpha without touching the pixels */
    bool allow_tearing;     /* TITANIA_ALLOW_TEARING set (not empty, not "0") and the manager bound */
    struct zwp_linux_dmabuf_v1 *dmabuf;      /* other processes' frames in our windows (xwindow.cpp) */
    struct wp_linux_drm_syncobj_manager_v1 *syncobj_mgr;   /* their explicit synchronisation */
    uint32_t dmabuf_version;                 /* 4: feedback objects instead of modifier events */
    int test_scanout; uint64_t test_scanout_mod;   /* test hook (tt_wl_test_dmabuf_scanout): what counts as scan-out, the list's order */
    struct xdg_activation_v1 *activation;
    struct zwlr_layer_shell_v1 *layer_shell;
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
    bool focus_away;                         /* the keyboard left a shown surface of ours for no other of ours: another program is in front */
    unsigned focus_epoch = 1;                /* counts the keyboard coming to a surface of ours (atomic) */
    int cursor_idc = 32512;
    bool want_lock;
    struct tt_wl_window *confine_ww;         /* ClipCursor's window (NULL: no clip) */
    bool confine_has_rect;                   /* else the whole surface */
    int confine_rect[4];                     /* its rectangle in the window's surface coordinates (application pixels) */
    bool confined_has_rgn;                   /* what the confinement was made with (surface units) */
    int confined_rgn[4];
    int repeat_rate, repeat_delay, repeat_fd = -1, wake_fd = -1;
    uint32_t repeat_key;
    std::vector<tt_monitor *> monitors;
    std::vector<struct zxdg_output_v1 *> xdg_outputs;
    std::vector<struct cm_out_state *> cm_outputs;
    std::vector<uint32_t> output_names;
    int nmonitors;
    pthread_mutex_t lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    pthread_t thread;
    bool ok;
};


/* wp_presentation feedback: one outstanding request per surface. The toplevel surface asks with
 * each commit Titania makes; the content subsurface (committed by the Vulkan WSI, EGL or Titania)
 * asks again whenever the previous request completes, so a presenting game keeps the vblank
 * timing phase-locked. A request ends with presented or discarded (also when its surface goes):
 * the listener frees it, the window struct is never freed (see tt_wl_destroy). */
struct pres_req { struct tt_wl_window *ww; bool content; struct wl_output *out; struct wl_surface *s; struct pres_req *next; };   /* s: compared only (may be gone) */
/* ------------------------------------------------------------------ attention (FlashWindow)
 * Asking for activation with a token that carries no input serial is how a Wayland client asks for
 * attention: the compositor does not raise the window, it marks it as demanding attention (the
 * task bar entry flashes) until the user goes to it. The token arrives later; a window gone by then
 * gets nothing. */
struct attention { struct tt_wl_window *ww; struct xdg_activation_token_v1 *token; bool focus; };
struct dmabuf_fb {
    struct zwp_linux_dmabuf_feedback_v1 *obj;
    void *table; size_t table_size;
    std::vector<tt_dmabuf_fmt> tranche, pending, current;
    uint32_t tranche_flags;
    bool done;
};
struct tt_wl_ks_t { struct zwp_keyboard_shortcuts_inhibit_manager_v1 *mgr; bool on, parsed; };
struct tt_wl_ti_icon_t { struct xdg_toplevel_icon_manager_v1 *mgr; std::vector<int> sizes, pending; };
struct tt_wl_dlg_t { struct xdg_wm_dialog_v1 *mgr; std::vector<struct tt_wl_window *> owned; };
struct tt_wl_ct_t { struct wp_content_type_manager_v1 *mgr; int type; bool parsed; };
struct tt_wl_pw_t {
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
    wl_fixed_t hint_fx, hint_fy;
    bool hint_sent;                   /* identical locked-pointer hint already sent */
    bool hint_vk_pending;             /* a hint on the content surface not committed by us */
    int warps, hints;                 /* test hooks: requests sent */
};

namespace tt_user32 { int proc_dpi_aware(void); }
void tt_vblank_remove(void *wl_output);

namespace tt_wl {
/* defined in one file of the wayland.cpp group and used by the others */
extern struct tt_wl_state wl;
void prepare_background_locked(struct tt_wl_window *ww);
void attach_background(struct tt_wl_window *ww);
struct tt_wl_buf *buf_wrap(struct wl_buffer *b);
void buf_retire(struct tt_wl_buf *mb);
void clip_confirm_locked(uint32_t gen);
extern char clip_marker[64];
extern bool clip_pending;
void clip_set_locked(uint32_t serial);
void clip_set_pending(uint32_t serial);
void clip_cb_after(void);
void dpi_cb_after(void);
extern bool in_cb_dispatch;
void test_fscale_preferred(struct tt_wl_window *ww, uint32_t scale120);
bool test_solid_buffer_null_pool(void);
bool configure_current(struct tt_wl_window *ww, struct xdg_surface *x);
void create_bare_surface(struct tt_wl_window *ww, bool with_pace);
void create_roles(struct tt_wl_window *ww);
void create_surfaces(struct tt_wl_window *ww);
bool toplevel_mapped(struct tt_wl_window *p);
/* A title as the compositor gets it, cut in place at a character: a Wayland message holds 4096 bytes, and a compositor
 * closes the connection over a longer one (bug: a window title of more than 4 KB ended the process). */
static inline char *wire_title(char *s)
{
    size_t n = 4000;
    if (s && strnlen(s, n + 1) > n) { while (((uint8_t)s[n] & 0xC0) == 0x80) n--; s[n] = 0; }
    return s;
}
bool startup_activate(struct tt_wl_window *ww);
bool tray_menu_pending(void);
void dismiss_layers_locked(std::vector<tt_window *> &out);
void cursor_scale_changed(void);
void clear_cursor_cache(void);
extern const struct wl_data_device_listener data_device_listener;
extern const struct zwp_linux_dmabuf_feedback_v1_listener dfb_listener;
extern dmabuf_fb dmabuf_default;
void dmabuf_fb_end(struct dmabuf_fb *f);
extern const struct zwp_linux_dmabuf_v1_listener dmabuf_listener;
extern std::string drag_marker;
void drag_refused(void);
void drop_dialog(struct tt_wl_window *ww);
void drop_lock(bool unlock);
void embeds_detach(struct wl_surface *s);
bool embeds_has(struct wl_surface *s);
void ensure_text_input(void);
void text_input_forget(struct tt_wl_window *ww);
void dnd_forget_window(struct tt_wl_window *ww);
void ensure_tablet_seat(void);
void touch_tablet_forget(struct tt_wl_window *ww);
void reset_touch_state(void);
void sync_idle_inhibit_locked(void);
extern const struct wl_touch_listener touch_listener;
void ensure_vk_surface(struct tt_wl_window *ww);
uint32_t fs_settled(struct tt_wl_window *ww);
bool max_settled(struct tt_wl_window *ww);
void gdi_buf_free(tt_wl_window::gdi_buf *g);
bool gdi_commit(struct tt_wl_window *ww, tt_wl_window::gdi_buf *g, const RECT *damage);
bool gdi_flush_deferred_locked(struct tt_wl_window *ww);
bool content_covers_parent_opaque(const struct tt_wl_window *ww);
bool parent_surface_in_sync(const struct tt_wl_window *ww);
static inline bool vk_primary_active(const struct tt_wl_window *ww)
{
    int extras = 0;
    for (auto *x = ww->vk_extras; x; x = x->next) extras++;
    return ww->local_presenters > extras;
}
void grab_end(void);
void grab_resize_state(struct tt_wl_window *ww, bool resizing);
extern const struct xdg_toplevel_icon_manager_v1_listener icon_manager_listener;
void icon_release(struct xdg_toplevel_icon_v1 *icon, std::vector<struct wl_buffer *> *bufs);
extern int icon_sets;
extern bool keyboard_grabbed_away;
void mark_grab_focus_loss_locked(void);
void clear_grab_focus_loss_locked(void);
void clear_held_leave_locked(void);
void test_stale_top_close(struct tt_wl_window *ww);
extern const struct wl_keyboard_listener keyboard_listener;
void key_event(uint32_t key, bool down, bool repeat);
void ksi_active(void *d, struct zwp_keyboard_shortcuts_inhibitor_v1 *i);
void ksi_focus_lost(struct tt_wl_window *ww);
extern int ngrab;
void owner_gone(struct tt_wl_window *ww);
bool map_child_popups(struct tt_wl_window *parent);
bool unmap_child_popups(struct tt_wl_window *parent, bool dismiss_grabs = false, bool keep_subsurfaces = false, int *lost_out = NULL, bool only_non_topmost = false);
bool sync_listen_default_locked(const struct wl_callback_listener *l, void *d);
void clear_minimize_wait_locked(struct tt_wl_window *ww);
bool minimize_sync_in_flight_locked(struct tt_wl_window *ww);
bool reposition_child_popups_locked(struct tt_wl_window *parent, bool commit_parent = true, int depth = 0);
void send_input_region(struct tt_wl_window *ww);
void own_tearing(struct tt_wl_window *ww, bool mine);
void pace_attach(struct tt_wl_window *ww);
bool pace_commit(struct tt_wl_window *ww);
void pace_detach(struct tt_wl_window *ww);
extern const struct wl_pointer_listener pointer_listener;
void flush_pointer_rel(void);
void flush_layer_kb_leaves(void);
bool focus_request(struct tt_wl_window *ww);
void reset_pointer_frame(void);
void pres_request(struct tt_wl_window *ww, bool content);
void pres_defer_remove(struct tt_wl_window *ww);
bool pres_rearm_vrr_locked(struct tt_wl_window *ww);
void ptr_button(void *d, struct wl_pointer *p, uint32_t serial, uint32_t t, uint32_t button, uint32_t state);
extern const struct zwp_relative_pointer_v1_listener relptr_listener;
void stop_repeat(void);
extern const struct wl_surface_listener surface_listener;
bool update_inhibit_locked(struct tt_wl_window *ww);
void update_inhibit(struct tt_wl_window *ww);
void update_constraint(struct tt_wl_window *no_commit = NULL);   /* the pointer lock or confinement wanted now (focus, surfaces) */
void update_vk_viewport(struct tt_wl_window *ww);
double output_scale_locked(struct tt_wl_window *ww);
double dpi_scale_locked(struct tt_wl_window *ww);
bool deco_send(struct tt_wl_window *ww);
void deco_run_due(void);
int64_t deco_next_due(void);
bool size_limits(struct tt_wl_window *ww);   /* the toplevel's min/max size: fixed (no WS_THICKFRAME, floating) or none */
bool has_content_surface(const struct tt_wl_window *ww);
struct wl_surface *top_vk_content(struct tt_wl_window *ww);
struct wl_surface *top_content(struct tt_wl_window *ww);
void attach_extra(struct tt_wl_window *ww, struct tt_wl_window::vk_extra *x);
bool sync_gl_children(struct tt_wl_window *ww, bool commit_parent);
void detach_gl_children(struct tt_wl_window *ww);
void warp_dispatch(void);
void warp_forget(struct tt_wl_window *ww);
void ptr_focus_sync_locked(void);
extern const struct xdg_wm_base_listener wm_base_listener;
extern const struct xdg_surface_listener xdg_surface_listener;
extern struct tt_wl_ks_t ks;
extern struct tt_wl_ti_icon_t ti_icon;
extern struct tt_wl_dlg_t dlg;
extern struct tt_wl_ct_t ct;
extern struct tt_wl_pw_t pw;
extern bool clip_awaiting;
extern uint32_t clip_await_serial;
} // namespace tt_wl
using namespace tt_wl;

/* hot helpers, inline in every file */
static inline void sync_shown_state_locked(struct tt_wl_window *ww)
{
    uint8_t st = (ww->shown && ww->surface) ? (ww->configured ? 2 : 1) : 0;
    __atomic_store_n(&ww->shown_state, st, __ATOMIC_RELEASE);
    uint8_t paused = (ww->minimized || ww->cfg_suspended) ? 1 : 0;
    __atomic_store_n(&ww->vsync_paused, paused, __ATOMIC_RELEASE);
}
static inline void wl_mark_flush(void)
{
    if (!__atomic_load_n(&wl.flush_needed, __ATOMIC_RELAXED))
        __atomic_store_n(&wl.flush_needed, true, __ATOMIC_RELEASE);
}
static inline void wl_wake_event_thread(void)
{
    int fd = __atomic_load_n(&wl.wake_fd, __ATOMIC_ACQUIRE);
    if (fd < 0 || pthread_equal(pthread_self(), wl.thread)) return;
    if (__atomic_exchange_n(&wl.wake_pending, true, __ATOMIC_SEQ_CST)) return;
    uint64_t one = 1;
    ssize_t r;
    do { r = write(fd, &one, sizeof one); } while (r < 0 && errno == EINTR);
    (void)r;
}
static inline void flush(void)
{
    if (!wl.display) return;
    tt_nosuspend_enter();
    int r = wl_display_flush(wl.display);
    int e = errno;
    tt_nosuspend_leave();
    if (r < 0 && e == EAGAIN) {
        wl_mark_flush();
        wl_wake_event_thread();
    }
}
static inline int64_t mono_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec; }
static inline struct tt_wl_window *surface_window(struct wl_surface *s) { return s ? (struct tt_wl_window *)wl_surface_get_user_data(s) : NULL; }

/* wrap a Wayland factory proxy onto wl.cb_queue so newly created callback proxies cannot be
 * dispatched before *_add_listener completes on app/worker threads; destroyed at full-expression end */
template<typename T>
struct wl_cb_wrap {
    T *orig, *p;
    explicit wl_cb_wrap(T *o) : orig(o), p(o && wl.cb_queue ? (T *)wl_proxy_create_wrapper(o) : NULL) {
        if (p) wl_proxy_set_queue((struct wl_proxy *)p, wl.cb_queue);
    }
    ~wl_cb_wrap() { if (p) wl_proxy_wrapper_destroy(p); }
    operator T *() const { return p ? p : orig; }
    wl_cb_wrap(const wl_cb_wrap &) = delete;
    wl_cb_wrap &operator=(const wl_cb_wrap &) = delete;
};
static inline struct wl_display *wl_cb_display(void) { return wl.cb_display ? wl.cb_display : wl.display; }

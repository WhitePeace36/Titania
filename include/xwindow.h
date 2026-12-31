/* Windows of other processes (src/xwindow.cpp): session-wide HWND values, queries answered by the
 * owning process, and presentation into another process's window. */
#pragma once
#include "user.h"

/* HWND values are unique in the user's session, as on Windows: the low word is an index into a
 * shared table (/dev/shm/titania-<uid>-hwnd-<pid namespace>) that records the owning process and thread, the high
 * word a generation that changes when the index is reused. */
#define TT_XWIN_MAX 65536
/* hbroker.cpp: a process's identity is its pid and start time (0: gone; 1: /proc does not show this PID
 * namespace, the pid alone counts); alive: that process (not a later one with its pid) still runs */
uint64_t tt_proc_start(pid_t pid);
bool tt_proc_alive(pid_t pid, uint64_t start);
uint32_t tt_proc_tag(uint64_t start);               /* 32 bits of it for table slots (never 0) */
bool tt_proc_alive_tag(pid_t pid, uint32_t tag);
bool tt_pid_alive(pid_t pid);                       /* by pid alone: signalable, no kernel thread */
uint64_t tt_pidns_id(void);
const char *tt_rt_dir(void);   /* where the brokers' sockets are, "" when nowhere */
HWND  tt_xwin_alloc(uint32_t tid, int *index);   /* NULL: no shared table, allocate locally */
void  tt_xwin_free(HWND h);
void  tt_xwin_heal(HWND h, uint32_t tid);       /* our live window's slot names it again (it was taken) */
bool  tt_xwin_test_slot(int i, uint64_t out[2], const uint64_t *set);
void  tt_xwin_test_reclaim(void);
static inline int tt_xwin_index(HWND h)         /* table index of a well-formed HWND, or -1 */
{
    uint32_t v = (uint32_t)(uintptr_t)h, gen = v >> 16;
    if (!gen || gen > 0x7FFF) return -1;
    int i = (int)(v & 0xFFFF);
    return i < TT_XWIN_MAX ? i : -1;
}
WINAPI pid_t tt_xwin_owner(HWND h, uint32_t *tid);     /* the live process owning another process's window, or 0 */
bool  tt_xwin_test_steal(HWND h);               /* test hook: h's slot as another process that took it and let go leaves it */

/* what another process may ask about one of our windows (screen coordinates) */
struct tt_xwin_info {
    uint32_t tid, style, exstyle, visible, enabled, iconic, zoomed, unicode;
    RECT window, client;
    uint32_t parent, owner;
    int32_t monitor;        /* index; the nearest one when off_screen */
    uint32_t off_screen;    /* on no monitor, as its owner sees them (DPI awareness). The same layout for 32- and 64-bit processes */
    uint64_t id, userdata, instance;   /* GWLP_ID, GWLP_USERDATA, GWLP_HINSTANCE: readable from other processes */
};
static_assert(sizeof(tt_xwin_info) == 104 && offsetof(tt_xwin_info, id) == 80, "one layout for 32- and 64-bit processes");
WINAPI bool tt_xwin_query(HWND h, tt_xwin_info *info);  /* another process's window (asks its owner) */
bool tt_xwin_local_info(HWND h, tt_xwin_info *info);   /* user32.cpp: answers for our own windows */

/* Presentation into another process's window. The presenting process opens a channel to the
 * owner (tt_xwin_channel); the owner first sends XP_FORMATS (the dmabuf formats and modifiers its
 * compositor takes), then the presenter registers dmabufs (XP_BUFFER + fd) and presents them
 * (XP_PRESENT); the owner attaches them to the window's content subsurface and answers XP_RELEASE
 * when the compositor gives a buffer back (at once when the window is not on screen).
 *
 * Explicit synchronisation (linux-drm-syncobj-v1), when the owner's XP_FORMATS says its compositor
 * has it (XPF_SYNCOBJ) and the presenter's device can do it: the presenter owns DRM syncobj
 * timelines and passes them over (XP_TIMELINE + fd): one per swapchain for the points its
 * rendering reaches (id XP_TIMELINE_ACQUIRE), one per image for the points the compositor signals
 * when it is done with that image. Each XP_PRESENT then carries the frame's point (never 0), valid
 * on both timelines: the presenter does not wait for the GPU, and gets the image back by watching
 * the release point. A frame the owner never commits (window hidden, a newer MAILBOX frame, a
 * malformed request) still comes back as XP_RELEASE, with that frame's point.
 *
 * Formats (linux-dmabuf v4 feedback): XP_FORMATS lists the pairs best first, as the feedback for
 * the window's content surface has them; while the window is fullscreen, those of a scan-out
 * tranche carry XPF_SCANOUT, and the presenter then allocates with these first (so the compositor
 * can put the images on a plane without composing), with every pair both sides take if the driver
 * refuses them. When that list changes (the window goes fullscreen or leaves it, another output or
 * GPU), the owner sends XP_FORMATS again and the presenter decides, as Mesa's WSI does, whether a
 * new swapchain would be allocated better (tt_xp_suboptimal): only then does the swapchain report
 * VK_SUBOPTIMAL_KHR until the application makes a new one; it keeps working either way.
 *
 * A presenter of the owner's own on the window (Vulkan WSI, EGL) owns the content surface while it
 * is there: with linux-drm-syncobj-v1 in the compositor nothing of another process is committed
 * meanwhile (frames go back after a frame's time, the newest is kept and shown when the presenter
 * leaves), explicit sync is not offered to new swapchains, and XP_SUBOPTIMAL tells a running one,
 * once, that a new swapchain would do better: when such a presenter has appeared (it was offered
 * explicit sync) and when the last one has gone (it was not).
 *
 * The frame kept for that is not kept from a presenter that needs it: one that has waited a
 * quarter of a second for an image says XP_UNPARK and gets it back (with the frame on screen it
 * would otherwise pin two of three images, and an application that acquires a second image before
 * it presents the first would wait for good).
 *
 * The owner's messages never block and are never dropped: the presenter only reads its socket when
 * it acquires, so XP_RELEASE and XP_SUBOPTIMAL wait in the channel while the socket is full, and a
 * list of formats that does not fit is sent (as it is then) at a later check. */
enum { XP_BUFFER = 1, XP_PRESENT = 2, XP_FREE = 3, XP_RELEASE = 4, XP_FORMATS = 5, XP_TIMELINE = 6, XP_SUBOPTIMAL = 7, XP_UNPARK = 8, XP_PRESENTED = 9 };
enum { XPP_FEEDBACK = 0x10000u };   /* XP_PRESENT.flags: send XP_PRESENTED feedback (low 16 bits = VkPresentModeKHR) */
#define XP_TIMELINE_ACQUIRE 0xFFFFFFFFu
/* XP_PRESENT:   flags = (VkPresentModeKHR & 0xFFFFu) | (XPP_FEEDBACK if feedback wanted),
 *               modifier = present_id (0 if none), point = the frame's timeline point (0: implicit sync),
 *               stamp = CLOCK_MONOTONIC ns at vkQueuePresentKHR when TITANIA_XP_STATS measures (else 0);
 * XP_RELEASE:   point = the released frame's (0: whatever was presented last);
 * XP_PRESENTED: flags = 1 if presented / 0 if discarded or dropped unshown, w = refresh period in ns (0 if unknown),
 *               modifier = present_id, point = CLOCK_MONOTONIC presentation time in ns (0 if discarded/unshown) */
struct tt_xp_msg { uint32_t op, id, w, h, format, offset, stride, flags; uint64_t modifier, point, stamp; };
static_assert(sizeof(tt_xp_msg) == 56 && offsetof(tt_xp_msg, modifier) == 32 && offsetof(tt_xp_msg, point) == 40 &&
              offsetof(tt_xp_msg, stamp) == 48, "one layout for 32- and 64-bit processes");
#define TT_XP_MAX_FORMATS 512
enum { XPF_SYNCOBJ = 1 };   /* tt_xp_formats.flags */
enum { XPF_SCANOUT = 1 };   /* tt_xp_formats.f[].flags, tt_dmabuf_fmt.flags */
struct tt_dmabuf_fmt { uint32_t format, flags; uint64_t modifier; };
struct tt_xp_formats { uint32_t op, count, flags, pad; tt_dmabuf_fmt f[TT_XP_MAX_FORMATS]; };
static_assert(sizeof(tt_dmabuf_fmt) == 16 && offsetof(tt_dmabuf_fmt, modifier) == 8 && offsetof(tt_xp_formats, f) == 16 &&
              sizeof(tt_xp_formats) == 16 + 16 * TT_XP_MAX_FORMATS, "one layout for 32- and 64-bit processes");
/* the modifiers to allocate `format` with: those in `ours` (the device's) the owner's compositor
 * takes, in its order, the *nscan scan-out ones first; all of `ours` when the owner has no dmabuf
 * list at all. Returns how many were written to out (room for n). */
uint32_t tt_xp_pick_modifiers(const tt_xp_formats *f, uint32_t format, const uint64_t *ours, uint32_t n, uint64_t *out, uint32_t *nscan);
/* Is a swapchain whose images have `modifier` worse than a new one would be, now that the owner's
 * list is `f`? Only if the compositor no longer takes that modifier while it takes another the
 * device has, or if it offers scan-out modifiers the device has and this is none of them (and the
 * driver did not refuse those when the swapchain was made: scanout_refused). */
bool tt_xp_suboptimal(const tt_xp_formats *f, uint32_t format, const uint64_t *ours, uint32_t n, uint64_t modifier, bool scanout_refused);
/* the owner's side, for tests. The newest channel to hwnd: [0] the modifier of its images, [1] how
 * often its list of formats was sent again, [2] whether it has an acquire timeline, [3] frames
 * committed, [4] whether a frame is parked now, [5] whether a presenter of our own blocks the
 * window, [6] parked frames sent back, [7] the shortest time one was held (ms), [8] sends that found
 * the presenter's socket full; false: no channel. tt_xp_owner_sndbuf: SO_SNDBUF of the live channels. */
bool tt_xp_owner_info(HWND hwnd, uint64_t out[9]);
bool tt_xp_owner_sndbuf(HWND hwnd, int bytes);
int  tt_xwin_channel(HWND h, tt_xwin_info *info);   /* connected socket, or -1 */
bool tt_xp_send(int sock, const void *msg, size_t n, int fd);
ssize_t tt_xp_recv(int sock, void *msg, size_t n, int *fd, int timeout_ms);   /* -1 error/EOF, 0 timeout */

/* wayland.cpp: dmabufs from other processes on our windows */
/* The pairs the compositor takes for frames on this window's content surface, best first (v4: the
 * surface's feedback, else the default feedback; v3: the modifier events), XPF_SCANOUT on those it
 * could scan out directly while the window is fullscreen. Returns a key that changes with the list
 * (0: no linux-dmabuf). `wait`: start the surface's feedback and give it a moment to arrive. */
uint64_t tt_wl_dmabuf_window_formats(tt_window *w, std::vector<tt_dmabuf_fmt> *out, bool wait);
/* test hooks: a feedback of two tranches (the first scan-out) over a format table, through the
 * listeners (counts in bytes); what the lists of windows look like from now on: mode 1 = every pair
 * of a fullscreen window's surface feedback is scan-out, 2 = every pair but those with `modifier`,
 * | 4 = the list in reverse order (fullscreen or not) */
int  tt_wl_test_dmabuf_feedback(const void *table, uint32_t size, const void *scan, uint32_t nscan, const void *rest, uint32_t nrest, tt_dmabuf_fmt *out, int max);
void tt_wl_test_dmabuf_scanout(int mode, uint64_t modifier);
struct wl_buffer *tt_wl_dmabuf_create(int fd, int w, int h, uint32_t format, uint64_t modifier, uint32_t offset, uint32_t stride,
                                      void (*release)(void *), void *data);
void tt_wl_buffer_destroy(struct wl_buffer *b);
/* Defer freeing an object referenced by Wayland listener user_data until the event thread finishes its dispatch batch */
void tt_wl_defer_delete(void (*fn)(void *), void *p);
/* linux-drm-syncobj-v1: is it there and may frames of other processes use it on this window (no
 * presenter of our own on its content surface, which would own the surface's one syncobj object) */
bool tt_wl_syncobj_usable(tt_window *w);
/* ... and with such a presenter there, nothing of another process may be committed at all */
bool tt_wl_remote_blocked(tt_window *w);
struct wp_linux_drm_syncobj_timeline_v1;
struct wp_linux_drm_syncobj_timeline_v1 *tt_wl_syncobj_import(int fd);   /* NULL: no protocol, or fd is no DRM syncobj */
void tt_wl_syncobj_timeline_destroy(struct wp_linux_drm_syncobj_timeline_v1 *t);
/* what goes with one commit of another process's frame (more per-commit state, such as a target
 * time for wp_commit_timer_v1, belongs here) */
struct tt_wl_frame {
    struct wp_linux_drm_syncobj_timeline_v1 *acquire, *release;   /* explicit sync: the timelines of `point` */
    uint64_t point;                                               /* 0: an implicitly synchronised frame */
    /* wp_presentation feedback for this commit (Wayland event thread): the CLOCK_MONOTONIC time it
     * was shown, 0 when it never was (discarded; also at once without wp_presentation), and the
     * output's refresh period in ns (0 if unknown) */
    void (*shown)(void *data, int64_t ns, uint32_t refresh_ns);
    void *shown_data;
    uint64_t gen;                                                 /* caller generation echoed to frame_done */
};
/* false: not on screen (or a presenter of our own has the surface: the buffer was not committed); frame_done
 * (Wayland event thread, under tt_wl_lock) when the compositor wants the next frame */
bool tt_wl_present_buffer(tt_window *w, struct wl_buffer *b, int bw, int bh, void (*frame_done)(void *, uint64_t), void *data, const tt_wl_frame *f = NULL);
/* TITANIA_EXPLICIT_SYNC=0 turns explicit sync off (either side of a channel). For tests,
 * TITANIA_EXPLICIT_SYNC=poll keeps it and waits for release points with timed waits, as on kernels
 * without DRM_IOCTL_SYNCOBJ_EVENTFD (before Linux 6.6). */
bool tt_xp_explicit_sync(void);
/* TITANIA_XP_STATS=1: both sides log what a swapchain on another process's window costs: the
 * presenter the time in vkQueuePresentKHR (wall and CPU), how many presents waited for the GPU on
 * the CPU and how many frames were handed over while still rendering; the owner the time from the
 * present to the commit and to the screen (wp_presentation) */
bool tt_xp_stats(void);
int tt_xp_test(HWND hwnd, int what);   /* vulkan.cpp: test hook, see there */

/* ------------------------------------------------------------------ child windows of another process's window
 * A child window E of this process whose parent P belongs to another process (SetParent or CreateWindow
 * across processes: WebView2, CEF, Chromium hosts) has no surface of its own. Its process opens an embed
 * channel to P's process (broker op HB_WINEMBED, one per E; the same framing as the presenter channel)
 * and hands over what E shows; P's process puts it on a wl_subsurface of P's toplevel at E's place,
 * clipped (wp_viewport) to P and its ancestors, and routes input over that rectangle back to E's
 * process. Messages (tt_xp_msg):
 *   E's process -> P's: XE_GEOM (id: visible, offset/stride: E's window origin relative to P's client
 *     area (int32), w/h: its size); XP_BUFFER with XPB_SHM and no fd (asks for a buffer of w x h pixels,
 *     stride, format: a WL_SHM_FORMAT; GDI): P's process makes and seals the memfd itself (so nothing
 *     about the file the compositor maps is E's process's to choose) and answers XE_SHMBUF (id; the fd,
 *     none: refused); XP_PRESENT (id; offset/stride/w/h: the damage); XP_FREE; XE_CURSOR
 *     (id: the IDC_ shape, 0 hidden); XE_FOCUS (id 1: a window under E has the keyboard focus, 0: not);
 *     XE_CAPTURE (id 1/0: a window under E captured the mouse).
 *   P's process -> E's: XP_RELEASE; XE_ORIGIN (offset/stride: P's client origin on the screen; id: what is drawn into P is lost, stamp: since when, or no longer);
 *     XE_MOUSE (id: the message, flags: its wParam, offset/stride: the point relative to E's window
 *     origin; WM_MOUSEWHEEL/HWHEEL: the screen point); XE_LEAVE (the pointer left E);
 *     XE_KEY (id: the message, modifier: wParam, point: lParam, stamp: the characters a key-down makes);
 *     XE_KILLFOCUS (P's process took the keyboard focus back; modifier: for this window); XE_EXPOSE (E is visible again: send the
 *     whole frame once more); XE_PARENT (id: P is on screen, WS_VISIBLE up to its toplevel: shown again E paints,
 *     as a child of P's process does; IsWindowVisible(E) follows); XE_SHMBUF (above); XE_FOCUSIN (modifier: the window under E that had the
 *     focus when P's toplevel was deactivated: it gets it back on activation).
 * Swapchains on E (vulkan.cpp) use the presenter channel to P's process with E's HWND: their frames go
 * to a second subsurface above that of the GDI frames. */
/* Nested children (topic 107): a window W of a third process C whose parent is a window H of E's process
 * (E itself, or a descendant of E) is composed by P's process too, which owns the whole surface tree. C asks
 * E's process for the channel as usual (HB_WINEMBED); E's process, whose H is embedded elsewhere, does not
 * serve it but asks P's process for a channel for W on C's behalf (HB_WINEMBED with flags 2 and E as the
 * "via": E's process vouches that W is a child of H; P's process checks that E is embedded there by that
 * process) and answers C with that connection (the broker's reply fd). C's channel then goes straight to
 * P's process: frames, input and swapchains never pass through E's process. Its XE_GEOM is relative to
 * H's client origin; E's process tells P's where H's client area is inside E and how it is clipped by H's
 * ancestors up to E (XE_SUBCLIENT on E's channel: id H, flags visible, offset/stride H's client origin
 * relative to E's window origin, w/h its size, modifier/point the clip (left|top<<32, right|bottom<<32),
 * relative to E's window origin). W is shown above E, clipped to E's visible part and the clip: E's process
 * gains nothing over W it does not already have over E. Depth (W's own children, ...) up to XEMBED_DEPTH. */
enum { XPB_SHM = 1u << 31 };   /* XP_BUFFER.flags */
enum { XE_GEOM_NO_INPUT = 1u };   /* XE_GEOM.flags: child is disabled or click-through (WS_DISABLED / WS_EX_TRANSPARENT) */
enum { XE_GEOM = 16, XE_CURSOR = 17, XE_FOCUS = 18, XE_CAPTURE = 19, XE_ORIGIN = 20, XE_MOUSE = 21, XE_LEAVE = 22, XE_KEY = 23, XE_KILLFOCUS = 24, XE_EXPOSE = 25,
       XE_SHMBUF = 26, XE_FOCUSIN = 27, XE_SUBCLIENT = 28, XE_PARENT = 29 };
enum { XEMBED_DEPTH = 8 };   /* nesting levels below a root embed */
/* Legacy compat constant for pre-H35-SC-08 src/xembed.cpp; xwindow.cpp subhost table is unbounded. */
enum { XEMBED_MAX_SUBS = 64 };
/* E's process (user32.cpp, gdi.cpp): E's parent, place or visibility changed (parent: a window of another
 * process, else the channel closes); E's GDI frame (false: E is not embedded); the screen origin of a
 * foreign parent's client area (false: unknown); the pointer/keyboard state to pass on */
void tt_xembed_update(HWND e, HWND parent, RECT rel, bool visible, bool accepts_input = true);
bool tt_xembed_present(HWND e, const uint32_t *px, int w, int h, long pitch, const RECT *damage);
bool tt_xembed_origin(HWND parent, POINT *origin);
int tt_xembed_parent_shown(HWND e);        /* E's parent is on screen, as its process said last (XE_PARENT): 1, 0; -1: E is not embedded */
pid_t tt_xembed_host(HWND e);              /* the process of an embedded E's parent, 0: E is not embedded */
void tt_xembed_cursor(int idc);            /* while the pointer is over an embedded window of ours */
void tt_xembed_focus(HWND e, HWND focus, bool on);   /* focus: the window under E that has it */
void tt_xembed_capture(HWND e, bool on);
bool tt_xembed_pointer_inside(void);
/* user32.cpp, E's process, on the channel's native thread: input for windows under E */
void tt_user_xembed_input(HWND e, const tt_xp_msg *m);
void tt_user_xembed_killfocus(HWND e, HWND to);   /* to: the window that gets the focus, NULL: none */
/* user32.cpp, P's process (native thread): a window under an embedded child took the keyboard focus (focus)
 * or gave it up (NULL); P's focus window is told */
int tt_user_xembed_focus_changed(HWND parent, HWND focus);   /* 1 taken, 0 refused (P hidden or disabled), -1 refused: P's toplevel is not active */
void tt_user_xembed_focusin(HWND e, HWND focus);   /* E's process: XE_FOCUSIN */
void tt_user_xembed_parent_shown(HWND e);   /* E's process: XE_PARENT, the parent is on screen again */
void tt_user_cursor_reapply(void);         /* P's process: the pointer left an embedded child (its cursor was shown) */
int tt_wl_test_cursor_idc(void);
void tt_wl_set_cursor_shape(int idc);
bool tt_wl_syncobj_available(void);   /* linux-drm-syncobj-v1 and linux-dmabuf are there */
void tt_gdi_embed_reflush(HWND e);         /* gdi.cpp: present what is still pending (a buffer came back) */
/* P's process: an embed channel (hbroker.cpp) */
/* via 0: peer's window child into our window parent; via != 0: peer's embedded window via (embedded here)
 * vouches for child (another process's) under its window parent (nested). sock -1: only whether it may;
 * then *redirect (non-NULL) may come back as a channel to the process that composes our window parent
 * (it is embedded there itself): the peer gets that connection instead of ours. */
bool tt_xembed_serve(int sock, uint32_t child, uint32_t parent, pid_t peer, uint32_t via = 0, int *redirect = NULL, uint64_t *asked = NULL);
int  tt_hbroker_window_embed_via(pid_t pid, uint32_t child, uint32_t parent, uint32_t via);   /* hbroker.cpp */
/* E's process: a channel for another process's child of our window h (under our embedded root), from
 * root's host; -1: not possible. h's client area is reported on root's channel from now on. */
int  tt_xembed_redirect(HWND child, HWND h, HWND root);
void tt_xembed_subhosts_sync(void);       /* E's process: windows moved: XE_SUBCLIENT where it changed */
HWND tt_user_embed_root(HWND h);          /* user32.cpp: our embedded window h is under (h itself), NULL: none */
/* user32.cpp: h's client area relative to root's window origin, clipped by the client areas of h and its
 * ancestors up to root; visible: h and its ancestors below root are. false: h is gone or not under root. */
bool tt_user_sub_geometry(HWND h, HWND root, RECT *client, RECT *clip, bool *visible);
bool tt_xembed_serve_info(uint32_t child, void *out, size_t n);   /* tt_xwin_info of an embedded child (its swapchains) */
/* P's process (user32.cpp): where the child goes on the toplevel's surface. rel: E's window rectangle
 * relative to P's client origin. top: the toplevel (its surface); pos: E's rectangle in surface pixels;
 * vis: the part not clipped away by P and its ancestors, relative to pos (empty: hidden); origin: P's
 * client origin on the screen. false: P is gone. */
bool tt_user_embed_geometry(HWND parent, RECT rel, bool visible, HWND *top, RECT *pos, RECT *vis, POINT *origin, bool *input, bool *shown);   /* input: P and its ancestors are enabled; shown: they are visible */
/* P's process: things that move embedded children: a window was moved, resized, shown or hidden (any of
 * ours: its embedded descendants are placed again); mouse/key routing (true: it went to another process) */
void tt_xembed_relayout(void);
bool tt_xembed_route_mouse(HWND top, POINT screen, UINT msg, WPARAM wp, bool captured_here);
bool tt_xembed_route_key(HWND focus, UINT msg, WPARAM wp, LPARAM lp, uint64_t xc);
void tt_xembed_pointer_left(void);
bool tt_xembed_owns_child(HWND h);        /* h belongs to a process with a child embedded here */
bool tt_xembed_take_focus(HWND focus);     /* SetFocus(focus) in P's process: an embedded child had it (it is told) */
bool tt_xembed_cursor_taken(void);         /* P's process sets a cursor of its own: an embedded child's showed until now */
/* P's process: its toplevel top got (true) or lost the compositor's keyboard focus. Losing it: an embedded
 * child under it loses the focus and the capture (remembered). Getting it: the child that had the focus
 * gets it back; returns that window (another process's), NULL: none */
HWND tt_xembed_activate(HWND top, bool active);
enum { XEMBED_MAX_PEER = 64, XEMBED_MAX = 256 };   /* live embedded children per process / in all */
/* test hook: the pixel E's process last committed at a point of P's toplevel surface, through the
 * embed (-1: none there; x -10: the surface of a swapchain on a child of top: 0 none, 1 there, 2 above its GDI frames); [1] frames committed on embeds of top, [2] shm/dmabuf frames */
int64_t tt_xembed_test(HWND top, int x, int y, uint64_t out[4]);
/* test hook (the child's side): an embed channel for child into parent that sends what a crafted
 * process would (what: 1-4 an XP_BUFFER with a memfd the compositor cannot map writable: write-sealed,
 * future-write-sealed, read-only, hugetlb; 5 XE_FOCUS before any XE_GEOM; 6 XE_CAPTURE without the
 * pointer; 7 a buffer asked for and drawn into; 8: channels until refused; 12: the channel of a swapchain on child, socket in out[2], 10 closes it; 11: a nested request to process out[3]
 * for child under parent, vouched for by our embedded window out[2]: 1 taken, 0 refused). Returns >= 0 (what it saw:
 * 1 XE_KILLFOCUS came, for 7 the pixel, for 8 the count), -1 failure. */
int64_t tt_xembed_test_raw(HWND child, HWND parent, int what, uint64_t out[4]);

/* wayland.cpp: the subsurface of an embedded child */
struct tt_wl_embed;
struct tt_wl_embed *tt_wl_embed_create(void);
void tt_wl_embed_destroy(struct tt_wl_embed *e);
/* placed on top's surface (pos/vis as tt_user_embed_geometry); true: visible but nothing attached (a
 * frame is needed: XE_EXPOSE) */
bool tt_wl_embed_place(struct tt_wl_embed *e, tt_window *top, RECT pos, RECT vis, struct tt_wl_embed *above = NULL);   /* above: kept stacked above it (nested) */
/* true: placing it again on top would change something although pos and vis did not (top's surface was
 * replaced or destroyed, the surface scale changed) */
bool tt_wl_embed_stale(struct tt_wl_embed *e, tt_window *top, struct tt_wl_embed *above = NULL);
unsigned tt_wl_embed_reshown(struct tt_wl_embed *e);
bool tt_wl_embed_placed(struct tt_wl_embed *e);   /* placed on a shown toplevel surface that is no popup */   /* test hook: swapchain frames kept through a hide and shown again */
bool tt_wl_embed_present(struct tt_wl_embed *e, struct wl_buffer *b, int bw, int bh, const RECT *damage, void (*frame_done)(void *, uint64_t), void *data, const tt_wl_frame *f);
void tt_wl_embed_forget(struct tt_wl_embed *e, struct wl_buffer *b);   /* b is being destroyed */
struct wl_buffer *tt_wl_shm_create(int fd, int w, int h, int stride, uint32_t format, void (*release)(void *), void *data);

/* ------------------------------------------------------------------ messages between processes
 * A thread that talks to another process's windows keeps one connection per process (asked from the
 * owner's handle broker, HB_WINMSG); the owner serves each connection on a native thread of its own
 * ("tt-xmsg"), which hands sent messages to the window's thread as sent messages and answers when
 * that thread has run them. Every request gets exactly one reply, in order. One packet: tt_xm_hdr,
 * then `len` payload bytes inline, or (XMF_MEMFD) in a memfd passed along (large WM_COPYDATA).
 * The layout is the same for 32- and 64-bit processes; user32.cpp marshals the parameters. */
enum {
    XM_SEND = 1,     /* SendMessage(Timeout): msg/wp/lp (+ marshaled data); reply: result (+ data back) */
    XM_NOTIFY = 2,   /* SendNotifyMessage: queued, replied at once */
    XM_POST = 3,     /* PostMessage: queued, replied at once */
    XM_QUERY = 4,    /* hwnd's class name and stored text: payload "class\0text\0" (UTF-16) */
    XM_LIST = 5,     /* the children of hwnd (0: our top-level windows; flags XMQ_*): entries, see user32.cpp */
    XM_CALL = 6,     /* msg = XC_*: an operation on hwnd run on the window's thread (SetParent, SetWindowPos, ...) */
    XM_WINEVENT = 7, /* an event of the sender's for our WinEvent hooks: msg = event, hwnd, wp = idObject, lp = idChild,
                        arg[0] = the sender's thread, arg[1] = the time (GetTickCount); replied at once */
    XM_U32_FG = 8,   /* peer took foreground on hwnd; replied at once */
    XM_U32_RAWMOUSE = 9, /* cross-process raw mouse delivery: wp = (dx|dy<<32), lp = (flags|inj<<16|fg_consumed<<17|desk_hash<<32),
                            arg[0] = extra; reply wp = 1 if foreground consumed */
};
enum { XC_SETPARENT = 1, XC_SETWINDOWPOS = 2, XC_SHOWWINDOW = 3, XC_DESTROY = 4, XC_ENABLE = 5, XC_SETLONG = 6,
       XC_CHILD_ADD = 7, XC_CHILD_REMOVE = 8,
       XC_SETFOCUS = 9 };   /* only from the process whose window the target is embedded in (xembed) */
enum { XMF_MEMFD = 1u << 31, XMF_TEXTLEN = 1u << 30 };
enum { XMQ_RECURSIVE = 1, XMQ_MESSAGE_ONLY = 2 };
struct tt_xm_hdr {
    uint32_t op, hwnd, msg, from;   /* from: 1 the sender used an A function, 2 a W one */
    uint64_t wp, lp, result;
    uint32_t flags, timeout, status, len;   /* flags: SMTO_* (+ XMF_*); status: 0 or a Win32 error (reply) */
    uint64_t arg[2];                        /* XM_CALL arguments */
};
static_assert(sizeof(tt_xm_hdr) == 72, "one layout for 32- and 64-bit processes");
#define TT_XM_INLINE (32 << 10)
#define TT_XM_MAX 0xFFFFFFFFu          /* uint32_t tt_xm_hdr::len wire limit */
#define TT_XM_MAX_CONNS 512            /* connections a process serves at once, in all and per peer */
#define TT_XM_MAX_PEER_CONNS 64
/* a connection of the calling thread to process pid that no request is waiting on (one is made when
 * none is free: a procedure run while the thread waits may talk to the same process), -1 when the
 * process is not reachable; given back with tt_xm_release (ok false: it is closed, after a timeout
 * or an error) */
namespace tt { class TryBuf; class UnwindUndo; }
int  tt_xm_acquire(pid_t pid, bool enumerate, int *err, tt::UnwindUndo *on_fd = nullptr);   /* *err: 1460 try again, 1816 at the owner's limit, else unreachable */
void tt_xm_release(int fd, bool ok);
void tt_xm_thread_exit(void);               /* closes all of the calling thread's */
/* the live processes (not this one) that own windows in the session's table */
void tt_xwin_pids(std::vector<pid_t> *out);
bool tt_xm_write(int fd, const tt_xm_hdr *h, const void *data, size_t n);
/* 1 sent, 0 error, -1 the socket is full (nonblock: a reply of the window's thread, which never waits for a
 * sender that does not read) */
int  tt_xm_send(int fd, const tt_xm_hdr *h, const void *data, size_t n, bool nonblock);
void tt_xm_unreachable(pid_t pid);          /* pid did not answer: skipped for a few seconds */
int  tt_xm_live_connections(void);
/* one packet; payload into *out. false: EOF or error */
bool tt_xm_read(int fd, tt_xm_hdr *h, tt::TryBuf *out);
bool tt_xm_read(int fd, tt_xm_hdr *h, std::vector<uint8_t> *out);
/* WinEvent hooks of the session (xwindow.cpp): a hook of ours in the shared table (its slot, -1: none: it
 * hears this process only), gone again; the other processes whose hooks want event ev of our thread tid;
 * the event sent to them by a native thread of ours (never waited for) */
int  tt_wev_register(uint32_t min, uint32_t max, uint32_t idproc, uint32_t idthread, uint32_t flags);
void tt_wev_unregister(int slot);
void tt_wev_targets(uint32_t ev, uint32_t tid, std::vector<pid_t> *out, bool exact = false);   /* exact: liveness asked now, not cached */
bool tt_wev_any();   /* a hook of another process in the session (one load once the page is mapped) */
void tt_wev_send(const std::vector<pid_t> &pids, const tt_xm_hdr &h);
/* user32.cpp, on the connection's native thread: one request; fills the reply */
void tt_user_xm_serve(const tt_xm_hdr *req, const uint8_t *data, size_t n, tt_xm_hdr *rep, std::vector<uint8_t> *out, int sock, pid_t peer);

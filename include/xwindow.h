/* Windows of other processes (src/xwindow.cpp): session-wide HWND values, queries answered by the
 * owning process, and presentation into another process's window. */
#pragma once
#include "user.h"

/* HWND values are unique in the user's session, as on Windows: the low word is an index into a
 * shared table (/dev/shm/titania-<uid>-hwnd) that records the owning process and thread, the high
 * word a generation that changes when the index is reused. */
#define TT_XWIN_MAX 16384
HWND  tt_xwin_alloc(uint32_t tid, int *index);   /* NULL: no shared table, allocate locally */
void  tt_xwin_free(HWND h);
int   tt_xwin_index(HWND h);                    /* table index of a well-formed HWND, or -1 */
pid_t tt_xwin_owner(HWND h, uint32_t *tid);     /* the live process owning another process's window, or 0 */

/* what another process may ask about one of our windows (screen coordinates) */
struct tt_xwin_info {
    uint32_t tid, style, exstyle, visible, enabled, iconic, zoomed, unicode;
    RECT window, client;
    uint32_t parent, owner;
    int32_t monitor, pad;   /* the same layout for 32- and 64-bit processes */
    uint64_t id, userdata, instance;   /* GWLP_ID, GWLP_USERDATA, GWLP_HINSTANCE: readable from other processes */
};
bool tt_xwin_query(HWND h, tt_xwin_info *info);  /* another process's window (asks its owner) */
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
 * tranche carry XPF_SCANOUT, and the presenter then allocates with these only, so the compositor
 * can put the images on a plane without composing. When that list changes (the window goes
 * fullscreen or leaves it, another output or GPU), the owner says XP_SUBOPTIMAL once: the
 * swapchain keeps working and reports VK_SUBOPTIMAL_KHR until the application makes a new one. */
enum { XP_BUFFER = 1, XP_PRESENT = 2, XP_FREE = 3, XP_RELEASE = 4, XP_FORMATS = 5, XP_TIMELINE = 6, XP_SUBOPTIMAL = 7 };
#define XP_TIMELINE_ACQUIRE 0xFFFFFFFFu
/* XP_PRESENT: flags = the VkPresentModeKHR, point = the frame's timeline point (0: implicit sync),
 *             stamp = CLOCK_MONOTONIC ns at vkQueuePresentKHR when TITANIA_XP_STATS measures (else 0);
 * XP_RELEASE: point = the released frame's (0: whatever was presented last) */
struct tt_xp_msg { uint32_t op, id, w, h, format, offset, stride, flags; uint64_t modifier, point, stamp; };
#define TT_XP_MAX_FORMATS 512
enum { XPF_SYNCOBJ = 1 };   /* tt_xp_formats.flags */
enum { XPF_SCANOUT = 1 };   /* tt_xp_formats.f[].flags, tt_dmabuf_fmt.flags */
struct tt_dmabuf_fmt { uint32_t format, flags; uint64_t modifier; };
struct tt_xp_formats { uint32_t op, count, flags, pad; tt_dmabuf_fmt f[TT_XP_MAX_FORMATS]; };
/* the modifiers to allocate `format` with: those in `ours` (the device's) the owner's compositor
 * takes, only the scan-out ones if there are any (*scanout); all of `ours` when the owner has no
 * dmabuf list at all. Returns how many were written to out (room for n). */
uint32_t tt_xp_pick_modifiers(const tt_xp_formats *f, uint32_t format, const uint64_t *ours, uint32_t n, uint64_t *out, bool *scanout);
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
 * listeners (counts in bytes); every surface tranche counts as scan-out */
int  tt_wl_test_dmabuf_feedback(const void *table, uint32_t size, const void *scan, uint32_t nscan, const void *rest, uint32_t nrest, tt_dmabuf_fmt *out, int max);
void tt_wl_test_dmabuf_scanout(bool on);
struct wl_buffer *tt_wl_dmabuf_create(int fd, int w, int h, uint32_t format, uint64_t modifier, uint32_t offset, uint32_t stride,
                                      void (*release)(void *), void *data);
void tt_wl_buffer_destroy(struct wl_buffer *b);
/* linux-drm-syncobj-v1: is it there and may frames of other processes use it on this window (no
 * presenter of our own on its content surface, which would own the surface's one syncobj object) */
bool tt_wl_syncobj_usable(tt_window *w);
struct wp_linux_drm_syncobj_timeline_v1;
struct wp_linux_drm_syncobj_timeline_v1 *tt_wl_syncobj_import(int fd);   /* NULL: no protocol, or fd is no DRM syncobj */
void tt_wl_syncobj_timeline_destroy(struct wp_linux_drm_syncobj_timeline_v1 *t);
/* what goes with one commit of another process's frame (more per-commit state, such as a target
 * time for wp_commit_timer_v1, belongs here) */
struct tt_wl_frame {
    struct wp_linux_drm_syncobj_timeline_v1 *acquire, *release;   /* explicit sync: the timelines of `point` */
    uint64_t point;                                               /* 0: an implicitly synchronised frame */
    /* wp_presentation feedback for this commit (Wayland event thread): the CLOCK_MONOTONIC time it
     * was shown, 0 when it never was (discarded; also at once without wp_presentation) */
    void (*shown)(void *data, int64_t ns);
    void *shown_data;
};
/* false: not on screen (or its points cannot be used: the buffer was not committed); frame_done
 * (Wayland event thread, under tt_wl_lock) when the compositor wants the next frame */
bool tt_wl_present_buffer(tt_window *w, struct wl_buffer *b, int bw, int bh, void (*frame_done)(void *), void *data, const tt_wl_frame *f = NULL);
bool tt_xp_explicit_sync(void);
/* TITANIA_XP_STATS=1: both sides log what a swapchain on another process's window costs: the
 * presenter the time in vkQueuePresentKHR (wall and CPU), the owner the time from there to the
 * commit and to the screen (wp_presentation) */
bool tt_xp_stats(void);   /* TITANIA_EXPLICIT_SYNC=0 turns it off (either side of a channel) */
int tt_xp_test(HWND hwnd, int what);   /* vulkan.cpp: test hook, see there */

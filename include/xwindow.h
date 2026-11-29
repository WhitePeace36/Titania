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
 * when the compositor gives a buffer back (at once when the window is not on screen). */
enum { XP_BUFFER = 1, XP_PRESENT = 2, XP_FREE = 3, XP_RELEASE = 4, XP_FORMATS = 5 };
struct tt_xp_msg { uint32_t op, id, w, h, format, offset, stride, flags; uint64_t modifier; };   /* XP_PRESENT flags: the VkPresentModeKHR */
#define TT_XP_MAX_FORMATS 512
struct tt_xp_formats { uint32_t op, count; struct { uint32_t format, pad; uint64_t modifier; } f[TT_XP_MAX_FORMATS]; };
int  tt_xwin_channel(HWND h, tt_xwin_info *info);   /* connected socket, or -1 */
bool tt_xp_send(int sock, const void *msg, size_t n, int fd);
ssize_t tt_xp_recv(int sock, void *msg, size_t n, int *fd, int timeout_ms);   /* -1 error/EOF, 0 timeout */

/* wayland.cpp: dmabufs from other processes on our windows */
bool tt_wl_dmabuf_formats(std::vector<std::pair<uint32_t, uint64_t>> *out);
struct wl_buffer *tt_wl_dmabuf_create(int fd, int w, int h, uint32_t format, uint64_t modifier, uint32_t offset, uint32_t stride,
                                      void (*release)(void *), void *data);
void tt_wl_buffer_destroy(struct wl_buffer *b);
/* false: not on screen; frame_done (Wayland event thread, under tt_wl_lock) when the compositor wants the next frame */
bool tt_wl_present_buffer(tt_window *w, struct wl_buffer *b, int bw, int bh, void (*frame_done)(void *), void *data);

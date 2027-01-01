/* wayland_input.cpp: the pointer, SetCursorPos (pointer warp), the keyboard, the input method (text-input-v3) (split from wayland.cpp) */
#include "wayland_internal.h"
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#include "tsf_ime_bridge.h"
#include "user_focus.h"
#include "util/try_alloc.h"
#include <cmath>
#include <sys/socket.h>
#include <unistd.h>

static inline int clamp_i32_d(double v, int lo, int hi)
{
    if (std::isnan(v) || v <= (double)lo) return lo;
    if (v >= (double)hi) return hi;
    return (int)v;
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

/* custom cursor images (src/cursoricon.cpp): a persistent cursor surface with an LRU cache of
 * premultiplied ARGB wl_buffers keyed by (HCURSOR, gen) that grows dynamically when an active
 * animated cursor has more than CURSOR_CACHE_MAX frames. Each wl_buffer stays alive until the
 * compositor sends wl_buffer.release (destroying a committed buffer before release violates the shm
 * protocol); retired buffers self-destroy on release. */
static constexpr size_t CURSOR_CACHE_MAX = 32;
struct cursor_buf {
    struct wl_buffer *buf;
    uintptr_t handle;  /* HCURSOR key (0 = uncached) */
    uint64_t gen;      /* monotonic cursoricon gen (0 = uncached) */
    int w, h;
    uint64_t lru;      /* monotonic access counter for LRU eviction */
    uint32_t busy;     /* in-flight wl_surface_attach commits awaiting wl_buffer.release */
    bool retire;       /* evicted/invalidated/replaced; destroy once busy == 0 */
    bool cached;       /* owned by ccur.cache[] */
};
static struct {
    struct wl_surface *surface;
    struct wp_viewport *viewport;
    cursor_buf *buf;           /* currently selected custom cursor buffer */
    cursor_buf *attached_buf;  /* last wl_buffer attached to ccur.surface (NULL if none) */
    int w, h, hx, hy;
    bool on;
    bool dirty;                /* need wl_surface_attach + damage on next apply_cursor */
    uint64_t lru_seq;
    cursor_buf **cache;
    size_t cache_n;
    size_t cache_cap;
} ccur;

static void cursor_buf_release(void *d, struct wl_buffer *b)
{
    (void)b;
    tt_wl_lock();
    cursor_buf *cb = (cursor_buf *)d;
    if (cb->busy > 0) cb->busy--;
    if (cb->retire && cb->busy == 0) {
        wl_buffer_destroy(cb->buf);
        wl_mark_flush();
        delete cb;
    }
    tt_wl_unlock();
}
static const struct wl_buffer_listener cursor_buf_listener = { cursor_buf_release };

/* under the lock: mark cb retired and destroy immediately if the compositor is done with it */
static bool retire_cursor_buf(cursor_buf *cb)
{
    if (!cb) return false;
    cb->retire = true;
    if (cb->busy == 0) {
        wl_buffer_destroy(cb->buf);
        delete cb;
        return true;
    }
    return false;
}
/* under the lock: replace ccur.buf, retiring the old one only when it is not owned by ccur.cache */
static bool set_active_cursor_buf(cursor_buf *cb)
{
    cursor_buf *old = ccur.buf;
    if (old == cb) return false;
    ccur.buf = cb;
    if (old && !old->cached) {
        if (ccur.attached_buf == old) { ccur.attached_buf = NULL; ccur.dirty = true; }
        return retire_cursor_buf(old);
    }
    return false;
}
static void clear_cursor_shape(void)
{
    if (wl.cursor_dev) {
        wp_cursor_shape_device_v1_destroy(wl.cursor_dev);
        wl.cursor_dev = NULL;
    }
}
/* under the lock: full teardown of cursor surface, viewport, active buffer and cache */
void tt_wl::clear_cursor_cache(void)
{
    if (ccur.viewport) { wp_viewport_destroy(ccur.viewport); ccur.viewport = NULL; }
    if (ccur.surface) { wl_surface_destroy(ccur.surface); ccur.surface = NULL; }
    ccur.attached_buf = NULL;
    ccur.on = false;
    ccur.dirty = false;
    if (wl.cursor_idc < 0) wl.cursor_idc = 32512;
    cursor_buf *active = ccur.buf;
    ccur.buf = NULL;
    for (size_t i = 0; i < ccur.cache_n; i++) {
        cursor_buf *cb = ccur.cache[i];
        cb->cached = false;
        if (cb == active) active = NULL;
        retire_cursor_buf(cb);
    }
    free(ccur.cache);
    ccur.cache = NULL;
    ccur.cache_n = 0;
    ccur.cache_cap = 0;
    if (active) retire_cursor_buf(active);
}

/* under the lock: apply the current cursor (custom image, hidden, or system shape) to wl.pointer.
 * Custom cursors assign the cursor role (wl_pointer.set_cursor) BEFORE committing ccur.surface,
 * clear wp_cursor_shape_device_v1 so shape state never fights the custom surface, and always commit
 * ccur.surface afterwards (including on ptr_enter and pointer unlock). ccur.surface and ccur.viewport
 * stay alive across cursor updates so rapid SetCursor(NULL) <-> SetCursor(hCustom) swaps avoid
 * surface/viewport churn and SHM reallocation. */
static void apply_cursor(void)
{
    if (!wl.pointer || !wl.pointer_focus || !wl.pointer_serial) return;
    if (ccur.on && ccur.buf) {
        if (!ccur.surface && wl.compositor) {
            ccur.surface = wl_compositor_create_surface(wl.compositor);
            ccur.attached_buf = NULL;
            ccur.dirty = true;
        }
        if (!ccur.surface) return;
        if (!ccur.viewport && wl.viewporter)
            ccur.viewport = wp_viewporter_get_viewport(wl.viewporter, ccur.surface);
        double scale = output_scale_locked(wl.pointer_focus);
        int hx = ccur.hx, hy = ccur.hy;
        if (hx < 0 || hx >= ccur.w || hy < 0 || hy >= ccur.h) { hx = ccur.w / 2; hy = ccur.h / 2; }
        uint32_t sver = wl_surface_get_version(ccur.surface);
        int bscale = sver >= 3 ? clamp_i32_d(round(scale), 1, INT32_MAX) : 1;
        if (ccur.w % bscale != 0 || ccur.h % bscale != 0) bscale = 1;
        int dw, dh, shx, shy;
        if (ccur.viewport) {
            dw = clamp_i32_d(round(ccur.w / scale), 1, INT32_MAX);
            dh = clamp_i32_d(round(ccur.h / scale), 1, INT32_MAX);
            shx = clamp_i32_d(round(hx / scale), 0, dw - 1);
            shy = clamp_i32_d(round(hy / scale), 0, dh - 1);
        } else {
            dw = std::max(1, ccur.w / bscale);
            dh = std::max(1, ccur.h / bscale);
            shx = clamp_i32_d(round((double)hx / bscale), 0, dw - 1);
            shy = clamp_i32_d(round((double)hy / bscale), 0, dh - 1);
        }
        wl_pointer_set_cursor(wl.pointer, wl.pointer_serial, ccur.surface, shx, shy);
        clear_cursor_shape();
        if (ccur.dirty || ccur.attached_buf != ccur.buf) {
            wl_surface_attach(ccur.surface, ccur.buf->buf, 0, 0);
            if (sver >= 4) wl_surface_damage_buffer(ccur.surface, 0, 0, ccur.w, ccur.h);
            else wl_surface_damage(ccur.surface, 0, 0, dw, dh);
            ccur.buf->busy = 1;
            ccur.attached_buf = ccur.buf;
            ccur.dirty = false;
        }
        if (sver >= 3) wl_surface_set_buffer_scale(ccur.surface, bscale);
        if (ccur.viewport) wp_viewport_set_destination(ccur.viewport, dw, dh);
        wl_surface_commit(ccur.surface);
        wl_mark_flush();
    } else if (wl.cursor_idc == 0) {
        wl_pointer_set_cursor(wl.pointer, wl.pointer_serial, NULL, 0, 0);
        clear_cursor_shape();
        set_active_cursor_buf(NULL);
        wl_mark_flush();
    } else {
        if (wl.cursor_mgr) {
            if (!wl.cursor_dev) wl.cursor_dev = wp_cursor_shape_manager_v1_get_pointer(wl.cursor_mgr, wl.pointer);
            if (wl.cursor_dev) {
                wp_cursor_shape_device_v1_set_shape(wl.cursor_dev, wl.pointer_serial, idc_to_shape(wl.cursor_idc));
                set_active_cursor_buf(NULL);
                wl_mark_flush();
            }
        }
        /* without cursor-shape-v1 the compositor keeps its last cursor for system cursors */
    }
}

void tt_wl::cursor_scale_changed(void)
{
    if (ccur.on && ccur.buf) apply_cursor();
}

void tt_wl_set_cursor_shape(int idc)
{
    tt_wl_lock();
    bool changed = wl.cursor_idc != idc || ccur.on;
    if (changed) {
        wl.cursor_idc = idc;
        ccur.on = false;
        set_active_cursor_buf(NULL);
        apply_cursor();
    }
    tt_wl_unlock();
    if (changed) flush();
}

bool tt_wl_try_set_cached_cursor(uintptr_t handle, uint64_t gen, int w, int h, int hx, int hy)
{
    if (!tt_wl_available() || !handle || !gen || w <= 0 || h <= 0) return false;
    tt_wl_lock();
    cursor_buf *hit = NULL;
    for (size_t i = 0; i < ccur.cache_n; i++) {
        cursor_buf *cb = ccur.cache[i];
        if (cb->handle == handle && cb->gen == gen && cb->w == w && cb->h == h) {
            if (cb->busy == 0 || cb == ccur.attached_buf) hit = cb;
            break;
        }
    }
    if (!hit) {
        tt_wl_unlock();
        return false;
    }
    hit->lru = ++ccur.lru_seq;
    set_active_cursor_buf(hit);
    ccur.w = w; ccur.h = h;
    ccur.hx = hx; ccur.hy = hy;
    ccur.on = true;
    ccur.dirty = (ccur.attached_buf != hit);
    wl.cursor_idc = -1;
    apply_cursor();
    tt_wl_unlock();
    flush();
    return true;
}

void tt_wl_invalidate_cursor_cache(uintptr_t handle, uint64_t gen, uint64_t gen_count = 1)
{
    if (!tt_wl_available() || !handle || !gen || !gen_count) return;
    bool destroyed = false;
    tt_wl_lock();
    for (size_t i = 0; i < ccur.cache_n; ) {
        cursor_buf *cb = ccur.cache[i];
        if (cb->handle == handle && cb->gen >= gen && cb->gen - gen < gen_count) {
            ccur.cache[i] = ccur.cache[--ccur.cache_n];
            cb->cached = false;
            if (ccur.buf != cb) {
                if (ccur.attached_buf == cb) { ccur.attached_buf = NULL; ccur.dirty = true; }
                if (retire_cursor_buf(cb)) destroyed = true;
            }
            continue;
        }
        i++;
    }
    tt_wl_unlock();
    if (destroyed) flush();
}

void tt_wl_set_cursor_image_keyed(uintptr_t handle, uint64_t gen, const uint32_t *premul, int w, int h, int hx, int hy)
{
    if (!tt_wl_available() || !premul || w <= 0 || h <= 0) return;
    size_t stride = 0, size = 0;
    if (!tt::checked_mul((size_t)w, (size_t)4u, &stride) || stride > (size_t)INT32_MAX ||
        !tt::checked_mul(stride, (size_t)h, &size) || size > (size_t)INT32_MAX) return;
    int fd = memfd_create("titania-cursor", MFD_CLOEXEC);
    void *map = fd >= 0 && tt_fd_fill(fd, size) ? mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
    if (map == MAP_FAILED) {
        if (fd >= 0) close(fd);
        return;
    }
    memcpy(map, premul, size);
    munmap(map, size);
    tt_wl_lock();
    if (wl.shm && wl.compositor) {
        cursor_buf *cb = NULL;
        bool want_cache = handle != 0 && gen != 0;
        if (want_cache) {
            for (size_t i = 0; i < ccur.cache_n; i++) {
                cursor_buf *e = ccur.cache[i];
                if (e->handle == handle && e->gen == gen && e->w == w && e->h == h) {
                    if (e->busy == 0 || e == ccur.attached_buf) {
                        cb = e;
                        cb->lru = ++ccur.lru_seq;
                    } else {
                        /* Never re-attach an already-busy wl_buffer: refcounting compositors only emit
                         * wl_buffer.release on 1->0, which would leak e if re-attached while busy. */
                        ccur.cache[i] = ccur.cache[--ccur.cache_n];
                        e->cached = false;
                        if (ccur.buf != e) retire_cursor_buf(e);
                    }
                    break;
                }
            }
        }
        if (!cb) {
            struct wl_shm_pool *pool = wl_shm_create_pool(wl.shm, fd, (int32_t)size);
            struct wl_buffer *b = pool ? wl_shm_pool_create_buffer(pool, 0, w, h, (int32_t)stride, WL_SHM_FORMAT_ARGB8888) : NULL;
            if (pool) wl_shm_pool_destroy(pool);
            if (b) {
                cb = new (std::nothrow) cursor_buf{ b, handle, gen, w, h, ++ccur.lru_seq, 0, false, false };
                if (!cb) {
                    wl_buffer_destroy(b);
                } else {
                    wl_buffer_add_listener(b, &cursor_buf_listener, cb);
                    if (want_cache) {
                        /* Evict least-recently-used buffers from other cursors down to CURSOR_CACHE_MAX - 1;
                         * keep sibling frames of the active cursor (same handle) so >32-frame animations never thrash. */
                        while (ccur.cache_n >= CURSOR_CACHE_MAX) {
                            size_t ev = ccur.cache_n;
                            for (size_t i = 0; i < ccur.cache_n; i++) {
                                cursor_buf *e = ccur.cache[i];
                                if (e == ccur.buf || e->handle == handle) continue;
                                if (ev == ccur.cache_n ||
                                    (e->busy == 0 && ccur.cache[ev]->busy != 0) ||
                                    ((e->busy == 0) == (ccur.cache[ev]->busy == 0) && e->lru < ccur.cache[ev]->lru))
                                    ev = i;
                            }
                            if (ev >= ccur.cache_n) break;
                            cursor_buf *victim = ccur.cache[ev];
                            ccur.cache[ev] = ccur.cache[--ccur.cache_n];
                            victim->cached = false;
                            if (ccur.attached_buf == victim) { ccur.attached_buf = NULL; ccur.dirty = true; }
                            retire_cursor_buf(victim);
                        }
                        if (ccur.cache_n == ccur.cache_cap) {
                            size_t ncap = ccur.cache_cap ? ccur.cache_cap * 2 : CURSOR_CACHE_MAX;
                            size_t bytes = 0;
                            if (ncap > ccur.cache_cap && tt::checked_mul(ncap, sizeof(cursor_buf *), &bytes)) {
                                cursor_buf **nc = (cursor_buf **)realloc(ccur.cache, bytes);
                                if (nc) { ccur.cache = nc; ccur.cache_cap = ncap; }
                            }
                        }
                        if (ccur.cache_n < ccur.cache_cap) {
                            ccur.cache[ccur.cache_n++] = cb;
                            cb->cached = true;
                        }
                    }
                }
            }
        }
        if (cb) {
            set_active_cursor_buf(cb);
            ccur.w = w; ccur.h = h;
            ccur.hx = hx; ccur.hy = hy;
            ccur.on = true;
            ccur.dirty = (ccur.attached_buf != cb);
            wl.cursor_idc = -1;
            apply_cursor();
        }
    }
    tt_wl_unlock();
    close(fd);
    flush();
}
void tt_wl_set_cursor_image(const uint32_t *premul, int w, int h, int hx, int hy)
{
    tt_wl_set_cursor_image_keyed(0, 0, premul, w, h, hx, hy);
}

/* Lock-free seqlock snapshot of the last sent locked-pointer cursor position hint so per-frame
 * SetCursorPos(cx, cy) during mouse-look skips tt_wl_lock() when the hint is unchanged. */
struct alignas(64) LockHintSnap {
    uint32_t seq;
    struct tt_wl_window *ww;
    struct wl_surface *surface;
    int app_w, app_h, surf_w, surf_h, vk_x, vk_y, vk_w, vk_h;
    double hint_x, hint_y;
};
static LockHintSnap g_lock_hint;
static inline void lock_hint_clear(void)
{
    uint32_t q = __atomic_load_n(&g_lock_hint.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_lock_hint.seq, q + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    g_lock_hint.ww = NULL;
    g_lock_hint.surface = NULL;
    __atomic_store_n(&g_lock_hint.seq, q + 2u, __ATOMIC_RELEASE);
}
static inline void lock_hint_publish(struct tt_wl_window *ww, double ax, double ay)
{
    uint32_t q = __atomic_load_n(&g_lock_hint.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_lock_hint.seq, q + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    g_lock_hint.ww = ww;
    g_lock_hint.surface = ww->surface;
    g_lock_hint.app_w = ww->app_w; g_lock_hint.app_h = ww->app_h;
    g_lock_hint.surf_w = ww->surf_w; g_lock_hint.surf_h = ww->surf_h;
    g_lock_hint.vk_x = ww->vk_x; g_lock_hint.vk_y = ww->vk_y;
    g_lock_hint.vk_w = ww->vk_w; g_lock_hint.vk_h = ww->vk_h;
    g_lock_hint.hint_x = ax; g_lock_hint.hint_y = ay;
    __atomic_store_n(&g_lock_hint.seq, q + 2u, __ATOMIC_RELEASE);
}
static inline bool lock_hint_unchanged_fast(struct tt_wl_window *ww, double ax, double ay)
{
    uint32_t q1 = __atomic_load_n(&g_lock_hint.seq, __ATOMIC_ACQUIRE);
    if (q1 & 1u) return false;
    __asm__ __volatile__("" ::: "memory");
    bool match = g_lock_hint.ww == ww && g_lock_hint.hint_x == ax && g_lock_hint.hint_y == ay &&
                 g_lock_hint.surface != NULL &&
                 g_lock_hint.surface == __atomic_load_n(&ww->surface, __ATOMIC_RELAXED) &&
                 g_lock_hint.app_w == __atomic_load_n(&ww->app_w, __ATOMIC_RELAXED) &&
                 g_lock_hint.app_h == __atomic_load_n(&ww->app_h, __ATOMIC_RELAXED) &&
                 g_lock_hint.surf_w == __atomic_load_n(&ww->surf_w, __ATOMIC_RELAXED) &&
                 g_lock_hint.surf_h == __atomic_load_n(&ww->surf_h, __ATOMIC_RELAXED) &&
                 g_lock_hint.vk_x == __atomic_load_n(&ww->vk_x, __ATOMIC_RELAXED) &&
                 g_lock_hint.vk_y == __atomic_load_n(&ww->vk_y, __ATOMIC_RELAXED) &&
                 g_lock_hint.vk_w == __atomic_load_n(&ww->vk_w, __ATOMIC_RELAXED) &&
                 g_lock_hint.vk_h == __atomic_load_n(&ww->vk_h, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    __asm__ __volatile__("" ::: "memory");
    return match && __atomic_load_n(&g_lock_hint.seq, __ATOMIC_RELAXED) == q1 &&
           __atomic_load_n(&wl.locked, __ATOMIC_ACQUIRE) != NULL;
}
static void locked_locked(void *d, struct zwp_locked_pointer_v1 *l) { (void)d; (void)l; }
static void locked_unlocked(void *d, struct zwp_locked_pointer_v1 *l)
{
    (void)d; (void)l;
    /* Persistent lock deactivation resets the compositor's cursor position hint (M1). */
    tt_wl_lock();
    pw.hint_sent = false;
    lock_hint_clear();
    tt_wl_unlock();
}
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
struct tt_wl_pw_t tt_wl::pw;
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
    if (ww->app_w == ww->surf_w && ww->app_h == ww->surf_h) {
        /* 1:1 unscaled surface: (vk_x, vk_y) is (content_x, content_y), the client area's offset
         * inside ww->surface (menu bar, left scrollbar), not fullscreen letterboxing. */
        double x = vk ? ax - ww->vk_x : ax, y = vk ? ay - ww->vk_y : ay;
        int w = vk ? ww->surf_w - ww->vk_x : ww->surf_w, h = vk ? ww->surf_h - ww->vk_y : ww->surf_h;
        *sx = x; *sy = y;
        return x >= 0 && y >= 0 && x < w && y < h;
    }
    int w = ww->vk_w > 0 ? ww->vk_w : ww->surf_w, h = ww->vk_h > 0 ? ww->vk_h : ww->surf_h;
    double x = ax * w / (ww->app_w > 0 ? ww->app_w : 1), y = ay * h / (ww->app_h > 0 ? ww->app_h : 1);
    if (!vk) { x += ww->vk_x; y += ww->vk_y; w = ww->surf_w; h = ww->surf_h; }
    *sx = x; *sy = y;
    return x >= 0 && y >= 0 && x < w && y < h;
}
/* under the lock: warp the pointer onto ww at application coordinates (ax, ay) */
extern bool tt_wl_h15a_fail_proxy;
static bool warp_send(struct tt_wl_window *ww, double ax, double ay)
{
    double sx, sy;
    if (!pw.mgr || !wl.pointer || !wl.pointer_serial || !wl.pointer_focus || wl.locked) return false;
    if (!ww->surface || !ww->shown || !ww->configured || !app_to_surface(ww, ax, ay, false, &sx, &sy)) return false;
    if (!tt::try_deque_push_ok(pw.fifo)) return false;
    if (!__builtin_expect(tt_wl_h15a_fail_proxy, 0))
        wp_pointer_warp_v1_warp_pointer(pw.mgr, ww->surface, wl.pointer, wl_fixed_from_double(sx), wl_fixed_from_double(sy), wl.pointer_serial);
    struct wl_callback *cb = __builtin_expect(tt_wl_h15a_fail_proxy, 0) ? NULL : wl_display_sync(pw.wrapper);
    if (!cb) return false;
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
    if (!ww || !wl.ok) return false;
    bool locked_now = __atomic_load_n(&wl.locked, __ATOMIC_ACQUIRE) != NULL;
    if (!pw.mgr && !locked_now) return false;
    if (locked_now && lock_hint_unchanged_fast(ww, ax, ay)) return true;
    tt_wl_lock();
    bool sent = false, need_flush = false;
    if (wl.locked) {
        double sx, sy;
        if (ww == pw.lock_ww && ww->surface) {
            pw.hint_ww = ww; pw.hint_x = ax; pw.hint_y = ay;
            if (app_to_surface(ww, ax, ay, pw.lock_vk, &sx, &sy)) {
                wl_fixed_t fx = wl_fixed_from_double(sx), fy = wl_fixed_from_double(sy);
                if (pw.hint_sent && pw.hint_fx == fx && pw.hint_fy == fy) {
                    lock_hint_publish(ww, ax, ay);
                    sent = true;
                } else {
                    zwp_locked_pointer_v1_set_cursor_position_hint(wl.locked, fx, fy);
                    /* double-buffered: the content surface's next frame applies it (Mesa's WSI owns its
                     * commits); our own surface is committed here */
                    if (!pw.lock_vk && ww->configured && ww->shown) wl_surface_commit(ww->surface);
                    else if (pw.lock_vk) pw.hint_vk_pending = true;
                    pw.hint_fx = fx; pw.hint_fy = fy; pw.hint_sent = true;
                    lock_hint_publish(ww, ax, ay);
                    pw.hints++;
                    sent = true;
                    need_flush = true;
                }
            }
        }
    } else {
        sent = warp_send(ww, ax, ay);
        need_flush = sent;
    }
    tt_wl_unlock();
    if (need_flush) flush();
    return sent;
}
/* pointer motion (and enter) on ww while a warp is in flight: true drops it */
static bool warp_swallow(struct tt_wl_window *ww, wl_fixed_t x, wl_fixed_t y)
{
    if (!__atomic_load_n(&pw.pending, __ATOMIC_ACQUIRE) || __atomic_load_n(&pw.seen, __ATOMIC_ACQUIRE)) return false;
    tt_wl_lock();
    double ax, ay; map_pointer(ww, x, y, &ax, &ay);
    for (size_t i = pw.echoed; i < pw.fifo.size(); i++)   /* the motion of warp i (the ones before it gave none) */
        if (pw.fifo[i].ww == ww && fabs(ax - pw.fifo[i].x) < 1.0 && fabs(ay - pw.fifo[i].y) < 1.0) {
            pw.echoed = i + 1;
            if (pw.echoed == pw.fifo.size()) __atomic_store_n(&pw.seen, true, __ATOMIC_RELEASE);   /* the last warp's own motion */
            break;
        }
    tt_wl_unlock();
    return true;
}
void tt_wl::warp_dispatch(void)
{
    if (!pw.queue || !__atomic_load_n(&pw.pending, __ATOMIC_ACQUIRE)) return;
    tt_wl_lock();
    wl_display_dispatch_queue_pending(wl.display, pw.queue);
    tt_wl_unlock();
}
void tt_wl::warp_forget(struct tt_wl_window *ww)
{
    for (decltype(pw.fifo)::value_type &r : pw.fifo) if (r.ww == ww) r.ww = NULL;
    if (pw.lock_ww == ww) { pw.lock_ww = NULL; pw.hint_sent = false; lock_hint_clear(); }
    if (pw.hint_ww == ww) { pw.hint_ww = NULL; pw.hint_sent = false; lock_hint_clear(); }
}
/* test hooks: warps and lock hints sent so far, warps still in flight */
int tt_wl_test_warps(int *hints, int *pending) { if (hints) *hints = pw.hints; if (pending) *pending = __atomic_load_n(&pw.pending, __ATOMIC_ACQUIRE); return pw.warps; }

/* under the lock: the pointer lock goes (unlock: the pointer comes back where the virtual cursor is) */
void tt_wl::drop_lock(bool unlock)
{
    /* a hint on the content surface waits for its next commit: without pointer-warp nothing else puts the pointer
     * there, so commit it only when no local Vulkan WSI or EGL presenter owns vk_surface (races syncobj/fifo) */
    if (unlock && pw.hint_vk_pending && !pw.mgr && pw.lock_ww && pw.lock_ww->vk_surface && !vk_primary_active(pw.lock_ww))
        wl_surface_commit(pw.lock_ww->vk_surface);
    pw.hint_vk_pending = false;
    zwp_locked_pointer_v1_destroy(wl.locked);
    __atomic_store_n(&wl.locked, (struct zwp_locked_pointer_v1 *)NULL, __ATOMIC_RELEASE);
    wl.locked_surface = NULL;
    /* the hint may never have been committed (no frame since): the warp puts the pointer there */
    if (unlock && pw.hint_ww && pw.hint_ww == pw.lock_ww) warp_send(pw.hint_ww, pw.hint_x, pw.hint_y);
    pw.lock_ww = pw.hint_ww = NULL;
    pw.hint_sent = false;
    lock_hint_clear();
    /* SetCursor may have arrived while the pointer lock was held (SDL3 exits relative mouse mode by
     * calling SetCursor before ClipCursor(NULL)); re-apply after destroying the lock so the compositor restores it */
    if (unlock) apply_cursor();
    wl_mark_flush();
}
/* under the lock: ClipCursor's rectangle on the confining window's surface (surface units, clamped to it); false: the
 * whole surface (no region) or nothing of it (*empty) */
static bool confine_region(struct tt_wl_window *ww, bool vk, int r[4], bool *empty)
{
    *empty = false;
    if (!wl.confine_has_rect) return false;
    double x0, y0, x1, y1;
    app_to_surface(ww, wl.confine_rect[0], wl.confine_rect[1], vk, &x0, &y0);
    app_to_surface(ww, wl.confine_rect[2], wl.confine_rect[3], vk, &x1, &y1);
    bool unscaled = ww->app_w == ww->surf_w && ww->app_h == ww->surf_h;
    int w = vk ? (unscaled ? ww->surf_w - ww->vk_x : (ww->vk_w > 0 ? ww->vk_w : ww->surf_w)) : ww->surf_w;
    int h = vk ? (unscaled ? ww->surf_h - ww->vk_y : (ww->vk_h > 0 ? ww->vk_h : ww->surf_h)) : ww->surf_h;
    if (w <= 0 || h <= 0) { *empty = true; return false; }
    /* rounded outward (as winewayland): up to one logical unit more than asked, never a pixel of it cut off;
     * clamp in double before narrowing to int so extreme clips (e.g. INT_MAX on an upscaled surface) never overflow */
    r[0] = clamp_i32_d(floor(x0), 0, w);
    r[1] = clamp_i32_d(floor(y0), 0, h);
    r[2] = clamp_i32_d(ceil(x1), 0, w);
    r[3] = clamp_i32_d(ceil(y1), 0, h);
    if (r[2] <= r[0] || r[3] <= r[1]) { *empty = true; return false; }
    return r[0] > 0 || r[1] > 0 || r[2] < w || r[3] < h;
}
/* prefer the content subsurface only while something actually presents on it (a destroyed probe VkSurfaceKHR leaves
 * vk_surface allocated but unmapped, so constraints on it would never activate) */
static bool use_vk_surface(struct tt_wl_window *ww) { return ww->vk_surface && (vk_primary_active(ww) || ww->remote_content); }
/* The one pointer constraint, locked (mouse-look) or confined (ClipCursor), on the surface that gets the pointer: the content
 * subsurface when active (Vulkan, OpenGL, remote frames), else the toplevel's. Bug: the confinement went on the toplevel's
 * surface, which never has the pointer over a Vulkan window (it stayed free, stuck on the window's border), and a lock taken
 * meanwhile made it a second constraint. Never both: the lock wins. Decided on the event thread (focus, enter) and the
 * application's threads alike, under the lock: a second constraint for a surface is the fatal already_constrained. */
void tt_wl::update_constraint(struct tt_wl_window *no_commit)
{
    tt_wl_lock();
    struct tt_wl_window *f = wl.pointer_focus ? wl.pointer_focus : wl.keyboard_focus;
    /* a seat without a pointer has nothing to constrain (the NULL wl_pointer was a marshalling error that
     * closed the connection: KWin's virtual backend has no pointer) */
    bool can = wl.constraints && wl.pointer;
    struct tt_wl_window *lw = can && wl.want_lock && f && f->surface && f->shown ? f : NULL;
    /* gate on !wl.want_lock (not !lw) so losing focus while pointer-locked never creates a spurious confinement on the
     * unfocused window; never create a constraint on an unshown toplevel either */
    struct tt_wl_window *cw = can && !wl.want_lock && wl.confine_ww && wl.confine_ww->surface && wl.confine_ww->shown ? wl.confine_ww : NULL;
    bool l_vk = lw && use_vk_surface(lw), c_vk = cw && use_vk_surface(cw);
    struct wl_surface *ls = lw ? (l_vk ? lw->vk_surface : lw->surface) : NULL;
    struct wl_surface *cs = cw ? (c_vk ? cw->vk_surface : cw->surface) : NULL;
    int rgn[4] = { 0, 0, 0, 0 };
    bool empty = false, has_rgn = cw && confine_region(cw, c_vk, rgn, &empty);
    if (empty) cs = NULL;   /* the rectangle is off the window: nothing of it to confine to */
    if (wl.locked && wl.locked_surface != ls) drop_lock(!ls);   /* gone, or onto another surface (no unlock warp then) */
    bool rgn_changed = wl.confined && (wl.confined_has_rgn != has_rgn || (has_rgn && memcmp(wl.confined_rgn, rgn, sizeof rgn)));
    /* never commit vk_surface (Mesa WSI/EGL owns its commits; a commit here races linux-drm-syncobj-v1 and wp_viewport):
     * when a vk_surface confinement's region changes, recreate the constraint so idle surfaces update immediately too */
    if (wl.confined && (wl.confined_surface != cs || (rgn_changed && c_vk))) {
        zwp_confined_pointer_v1_destroy(wl.confined);
        wl.confined = NULL; wl.confined_surface = NULL;
        wl_mark_flush();
    } else if (rgn_changed) {
        /* same toplevel surface, other rectangle: the confinement stays engaged; double-buffered on our surface */
        struct wl_region *r = (has_rgn && wl.compositor) ? wl_compositor_create_region(wl.compositor) : NULL;
        if (!has_rgn || r) {
            if (r) wl_region_add(r, rgn[0], rgn[1], rgn[2] - rgn[0], rgn[3] - rgn[1]);
            zwp_confined_pointer_v1_set_region(wl.confined, r);
            if (r) wl_region_destroy(r);
            if (cw->configured && cw->shown && cw != no_commit) wl_surface_commit(cs);
            wl.confined_has_rgn = has_rgn; memcpy(wl.confined_rgn, rgn, sizeof rgn);
            wl_mark_flush();
        }
    }
    if (ls && !wl.locked) {
        struct zwp_locked_pointer_v1 *lp = zwp_pointer_constraints_v1_lock_pointer(wl_cb_wrap(wl.constraints), ls, wl.pointer, NULL, ZWP_POINTER_CONSTRAINTS_V1_LIFETIME_PERSISTENT);
        if (lp) {
            pw.lock_ww = lw; pw.lock_vk = l_vk; pw.hint_ww = NULL; pw.hint_sent = false; pw.hint_vk_pending = false;
            lock_hint_clear();
            wl.locked_surface = ls;
            __atomic_store_n(&wl.locked, lp, __ATOMIC_RELEASE);
            zwp_locked_pointer_v1_add_listener(lp, &locked_listener, NULL);
            wl_mark_flush();
        }
    }
    if (cs && !wl.confined) {
        struct wl_region *r = (has_rgn && wl.compositor) ? wl_compositor_create_region(wl.compositor) : NULL;
        if (!has_rgn || r) {
            if (r) wl_region_add(r, rgn[0], rgn[1], rgn[2] - rgn[0], rgn[3] - rgn[1]);
            wl.confined = zwp_pointer_constraints_v1_confine_pointer(wl.constraints, cs, wl.pointer, r, ZWP_POINTER_CONSTRAINTS_V1_LIFETIME_PERSISTENT);
            if (r) wl_region_destroy(r);
            if (wl.confined) {
                wl.confined_surface = cs; wl.confined_has_rgn = has_rgn; memcpy(wl.confined_rgn, rgn, sizeof rgn);
                wl_mark_flush();
            }
        }
    }
    tt_wl_unlock();
}
void tt_wl_pointer_lock(bool lock)
{
    tt_wl_lock();
    if (wl.want_lock != lock) { wl.want_lock = lock; update_constraint(); }
    tt_wl_unlock();
    flush();
}
/* Focus loss / inactive teardown: drop any active pointer lock and confinement without warping
 * the pointer (and clear want_lock / confine_ww so hovering over the unfocused window never
 * creates a new constraint until focus returns and update_pointer_mode re-evaluates). */
void tt_wl_pointer_unlock_nowarp(void)
{
    tt_wl_lock();
    bool changed = wl.want_lock || wl.locked != NULL || wl.confine_ww != NULL || wl.confined != NULL;
    wl.want_lock = false;
    wl.confine_ww = NULL;
    if (wl.locked) drop_lock(false);
    if (wl.confined) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; wl.confined_surface = NULL; }
    tt_wl_unlock();
    if (changed) flush();
}
/* ClipCursor: w's surface confines the pointer (r: the rectangle in w's surface coordinates, NULL the whole surface); w NULL: none */
void tt_wl_pointer_confine(tt_window *w, const RECT *r)
{
    struct tt_wl_window *ww = w ? w->wl : NULL;
    int rect[4] = { 0, 0, 0, 0 };
    if (r) { rect[0] = r->left; rect[1] = r->top; rect[2] = r->right; rect[3] = r->bottom; }
    tt_wl_lock();
    bool same = wl.confine_ww == ww && (!ww || (wl.confine_has_rect == (r != NULL) && !memcmp(wl.confine_rect, rect, sizeof rect)));
    if (!same) {
        wl.confine_ww = ww; wl.confine_has_rect = r != NULL; memcpy(wl.confine_rect, rect, sizeof rect);
        update_constraint();
    }
    tt_wl_unlock();
    if (!same) flush();
}

static struct wl_surface *pointer_surface;
/* surface-local pointer position -> application surface coordinates */
/* surface-local (x, y) on ww's surface (vk: its content subsurface) -> application surface coordinates (also DnD) */
void tt_wl_map_surface_point(struct tt_wl_window *ww, bool vk, double x, double y, double *ax, double *ay)
{
    if (ww->app_w == ww->surf_w && ww->app_h == ww->surf_h) {
        /* 1:1 unscaled surface: (vk_x, vk_y) is (content_x, content_y) inside ww->surface.
         * Events on ww->surface are already in surface coordinates; events on vk_surface must
         * add (vk_x, vk_y) so tt_user_on_pointer_motion receives surface-origin coordinates. */
        if (vk) { x += ww->vk_x; y += ww->vk_y; }
        *ax = x; *ay = y;
        return;
    }
    if (!vk) { x -= ww->vk_x; y -= ww->vk_y; }   /* events on the parent (letterbox bars) */
    int w = ww->vk_w > 0 ? ww->vk_w : ww->surf_w, h = ww->vk_h > 0 ? ww->vk_h : ww->surf_h;
    *ax = x * ww->app_w / (w ? w : 1); *ay = y * ww->app_h / (h ? h : 1);
}
static void map_pointer(struct tt_wl_window *ww, wl_fixed_t fx, wl_fixed_t fy, double *ax, double *ay)
{
    tt_wl_map_surface_point(ww, pointer_surface && pointer_surface == ww->vk_surface, wl_fixed_to_double(fx), wl_fixed_to_double(fy), ax, ay);
}

/* the compositor's move/resize ended: the pointer is ours again (or never left: it refused) */
void tt_wl::grab_end(void)
{
    tt_wl_lock();
    struct tt_wl_window *g = wl.grab_ww;
    tt_window *win = g ? g->win : NULL;
    wl.grab_ww = NULL;
    tt_wl_unlock();
    if (win) tt_user_on_grab_end(win);
}
/* the current wl_pointer.frame group had an absolute position the program got (we had not asked for a
 * lock when it was dispatched: ptr_motion drops positions from then on), and the group's relative_motion
 * (KWin sends it after the motion) is the same motion. It must not move the locked virtual cursor once more: a program that saw the motion and
 * then hid the cursor and called SetCursorPos (mouse-look start) found the cursor one motion off the place
 * it set when the relative part was dispatched after the lock (bug, topic 108). Frames need wl_pointer v5. */
static bool frame_abs_seen;
static unsigned rel_delay_ms;   /* test hook: the event thread waits this long before each relative motion */
/* Batched pointer frame state (event-thread only): accumulates ptr_motion, rel_motion, and
 * ptr_axis* until wl_pointer.frame (matching the Wayland wl_pointer v5+ spec), flushing cleanly
 * on ptr_button, ptr_leave, ptr_enter, or wl_pointer version < 5. */
static struct {
    bool has_motion;
    tt_window *motion_win;
    double ax, ay;
    bool has_rel;
    double rdx, rdy, rudx, rudy;
    bool has_axis120[2];
    int axis_v120[2];
    bool axis_have120;
    bool has_axis_legacy[2];
    double axis_legacy[2];
    tt_window *axis_win;
} pframe;

static bool pointer_has_frame(struct wl_pointer *p)
{
    if (!p) p = wl.pointer;
    return p && wl_pointer_get_version(p) >= 5;
}
static void abs_seen(struct wl_pointer *p) { if (pointer_has_frame(p)) frame_abs_seen = true; }

static void flush_pointer_frame(bool end_of_frame)
{
    bool has_motion = pframe.has_motion;
    tt_window *motion_win = pframe.motion_win;
    double ax = pframe.ax, ay = pframe.ay;
    bool has_rel = pframe.has_rel;
    double rdx = pframe.rdx, rdy = pframe.rdy, rudx = pframe.rudx, rudy = pframe.rudy;
    bool axis_have120 = pframe.axis_have120;
    bool has_axis120[2] = { pframe.has_axis120[0], pframe.has_axis120[1] };
    int axis_v120[2] = { pframe.axis_v120[0], pframe.axis_v120[1] };
    bool has_axis_legacy[2] = { pframe.has_axis_legacy[0], pframe.has_axis_legacy[1] };
    double axis_legacy[2] = { pframe.axis_legacy[0], pframe.axis_legacy[1] };
    tt_window *axis_win = pframe.axis_win;

    pframe.has_motion = false;
    pframe.motion_win = NULL;
    pframe.has_rel = false;
    pframe.rdx = pframe.rdy = pframe.rudx = pframe.rudy = 0.0;
    pframe.has_axis120[0] = pframe.has_axis120[1] = false;
    pframe.axis_v120[0] = pframe.axis_v120[1] = 0;
    pframe.has_axis_legacy[0] = pframe.has_axis_legacy[1] = false;
    pframe.axis_legacy[0] = pframe.axis_legacy[1] = 0.0;
    pframe.axis_win = NULL;
    if (end_of_frame) pframe.axis_have120 = false;

    if (has_motion && motion_win) {
        tt_user_on_pointer_motion(motion_win, ax, ay);
        abs_seen(NULL);
    }
    if (has_rel)
        tt_user_on_pointer_relative(rdx, rdy, rudx, rudy, frame_abs_seen);
    if (axis_win) {
        for (int a = 0; a < 2; a++) {
            int delta = 0;
            if (axis_have120) {
                if (has_axis120[a]) delta = a == WL_POINTER_AXIS_VERTICAL_SCROLL ? -axis_v120[a] : axis_v120[a];
            } else if (has_axis_legacy[a]) {
                delta = (int)((a == WL_POINTER_AXIS_VERTICAL_SCROLL ? -axis_legacy[a] : axis_legacy[a]) * 12);
            }
            if (delta) tt_user_on_pointer_axis(axis_win, a == WL_POINTER_AXIS_HORIZONTAL_SCROLL, delta);
        }
    }
    if (end_of_frame) frame_abs_seen = false;
}

/* Called on event_thread right after wl_display_dispatch_pending(): some compositors emit
 * zwp_relative_pointer_v1.relative_motion without a trailing wl_pointer.frame while locked. */
void tt_wl::flush_pointer_rel(void)
{
    if (pframe.has_rel && !pframe.has_motion) {
        double rdx = pframe.rdx, rdy = pframe.rdy, rudx = pframe.rudx, rudy = pframe.rudy;
        pframe.has_rel = false;
        pframe.rdx = pframe.rdy = pframe.rudx = pframe.rudy = 0.0;
        tt_user_on_pointer_relative(rdx, rdy, rudx, rudy, frame_abs_seen);
    }
}

void tt_wl::reset_pointer_frame(void)
{
    pframe = {};
    frame_abs_seen = false;
}

static void ptr_enter(void *d, struct wl_pointer *p, uint32_t serial, struct wl_surface *s, wl_fixed_t x, wl_fixed_t y)
{
    (void)d;
    flush_pointer_frame(true);
    tt_wl_lock();
    tt_window *grab_win = NULL;
    if (wl.grab_ww && wl.grab_left) { grab_win = wl.grab_ww->win; wl.grab_ww = NULL; }
    struct tt_wl_window *ww = surface_window(s);
    tt_window *win = ww ? ww->win : NULL;
    if (!ww || !win) {
        tt_wl_unlock();
        if (grab_win) tt_user_on_grab_end(grab_win);
        return;
    }
    wl.pointer_serial = serial;
    wl.pointer_focus = ww;
    pointer_surface = s;
    apply_cursor();
    update_constraint();
    double ax = 0, ay = 0;
    bool send_motion = !warp_swallow(ww, x, y);
    if (send_motion) map_pointer(ww, x, y, &ax, &ay);
    tt_wl_unlock();
    if (grab_win) tt_user_on_grab_end(grab_win);
    tt_user_on_pointer_enter(win, true);
    if (send_motion) { tt_user_on_pointer_motion(win, ax, ay); abs_seen(p); }
}
static void ptr_leave(void *d, struct wl_pointer *p, uint32_t serial, struct wl_surface *s)
{
    (void)d; (void)p; (void)serial;
    flush_pointer_frame(true);
    tt_wl_lock();
    struct tt_wl_window *ww = surface_window(s);
    tt_window *win = ww ? ww->win : NULL;
    if (!s || wl.pointer_focus == ww) { wl.pointer_focus = NULL; wl.pointer_serial = 0; }
    bool had_buttons = wl.buttons_down != 0;
    wl.buttons_down = 0;
    bool grabbing = wl.grab_ww != NULL;
    if (grabbing) wl.grab_left = true;
    tt_wl_unlock();
    if (win) tt_user_on_pointer_enter(win, false);
    if (!grabbing && (win || had_buttons)) tt_user_on_pointer_buttons_lost();   /* the releases go elsewhere */
}
/* Lock-free seqlock snapshot of pointer_focus window & coordinate mapping (synced on tt_wl_unlock
 * only when changed) so 1000-8000 Hz ptr_motion/ptr_axis/ptr_axis_value120 skip tt_wl_lock(). */
struct alignas(64) PtrFocusSnap {
    uint32_t seq;
    struct tt_wl_window *ww;
    tt_window *win;
    struct wl_surface *vk_surface;
    int app_w, app_h, surf_w, surf_h, vk_x, vk_y, vk_w, vk_h;
};
static PtrFocusSnap g_ptr_focus;

void tt_wl::ptr_focus_sync_locked(void)
{
    struct tt_wl_window *ww = wl.pointer_focus;
    tt_window *win = ww ? ww->win : NULL;
    if (!ww || !win) {
        if (!g_ptr_focus.ww && !g_ptr_focus.win) return;
        uint32_t q = __atomic_load_n(&g_ptr_focus.seq, __ATOMIC_RELAXED);
        __atomic_store_n(&g_ptr_focus.seq, q + 1u, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&g_ptr_focus.ww, (struct tt_wl_window *)NULL, __ATOMIC_RELAXED);
        __atomic_store_n(&g_ptr_focus.win, (tt_window *)NULL, __ATOMIC_RELAXED);
        __atomic_store_n(&g_ptr_focus.vk_surface, (struct wl_surface *)NULL, __ATOMIC_RELAXED);
        __atomic_store_n(&g_ptr_focus.seq, q + 2u, __ATOMIC_RELEASE);
        return;
    }
    if (g_ptr_focus.ww == ww && g_ptr_focus.win == win && g_ptr_focus.vk_surface == ww->vk_surface &&
        g_ptr_focus.app_w == ww->app_w && g_ptr_focus.app_h == ww->app_h &&
        g_ptr_focus.surf_w == ww->surf_w && g_ptr_focus.surf_h == ww->surf_h &&
        g_ptr_focus.vk_x == ww->vk_x && g_ptr_focus.vk_y == ww->vk_y &&
        g_ptr_focus.vk_w == ww->vk_w && g_ptr_focus.vk_h == ww->vk_h)
        return;
    uint32_t q = __atomic_load_n(&g_ptr_focus.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ptr_focus.seq, q + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&g_ptr_focus.ww, ww, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ptr_focus.win, win, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ptr_focus.vk_surface, ww->vk_surface, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ptr_focus.app_w, ww->app_w, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ptr_focus.app_h, ww->app_h, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ptr_focus.surf_w, ww->surf_w, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ptr_focus.surf_h, ww->surf_h, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ptr_focus.vk_x, ww->vk_x, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ptr_focus.vk_y, ww->vk_y, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ptr_focus.vk_w, ww->vk_w, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ptr_focus.vk_h, ww->vk_h, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ptr_focus.seq, q + 2u, __ATOMIC_RELEASE);
}

static inline bool ptr_focus_read_fast(PtrFocusSnap *out)
{
    for (int tries = 0; tries < 4; tries++) {
        uint32_t q1 = __atomic_load_n(&g_ptr_focus.seq, __ATOMIC_ACQUIRE);
        if (q1 & 1u) continue;
        __asm__ __volatile__("" ::: "memory");
        out->ww = __atomic_load_n(&g_ptr_focus.ww, __ATOMIC_RELAXED);
        out->win = __atomic_load_n(&g_ptr_focus.win, __ATOMIC_RELAXED);
        out->vk_surface = __atomic_load_n(&g_ptr_focus.vk_surface, __ATOMIC_RELAXED);
        out->app_w = __atomic_load_n(&g_ptr_focus.app_w, __ATOMIC_RELAXED);
        out->app_h = __atomic_load_n(&g_ptr_focus.app_h, __ATOMIC_RELAXED);
        out->surf_w = __atomic_load_n(&g_ptr_focus.surf_w, __ATOMIC_RELAXED);
        out->surf_h = __atomic_load_n(&g_ptr_focus.surf_h, __ATOMIC_RELAXED);
        out->vk_x = __atomic_load_n(&g_ptr_focus.vk_x, __ATOMIC_RELAXED);
        out->vk_y = __atomic_load_n(&g_ptr_focus.vk_y, __ATOMIC_RELAXED);
        out->vk_w = __atomic_load_n(&g_ptr_focus.vk_w, __ATOMIC_RELAXED);
        out->vk_h = __atomic_load_n(&g_ptr_focus.vk_h, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        __asm__ __volatile__("" ::: "memory");
        if (__atomic_load_n(&g_ptr_focus.seq, __ATOMIC_RELAXED) == q1) return true;
    }
    return false;
}

static inline tt_window *ptr_focus_win_fast(void)
{
    for (int tries = 0; tries < 4; tries++) {
        uint32_t q1 = __atomic_load_n(&g_ptr_focus.seq, __ATOMIC_ACQUIRE);
        if (q1 & 1u) continue;
        __asm__ __volatile__("" ::: "memory");
        tt_window *win = __atomic_load_n(&g_ptr_focus.win, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        __asm__ __volatile__("" ::: "memory");
        if (__atomic_load_n(&g_ptr_focus.seq, __ATOMIC_RELAXED) == q1) return win;
    }
    tt_wl_lock();
    struct tt_wl_window *ww = wl.pointer_focus;
    tt_window *win = ww ? ww->win : NULL;
    tt_wl_unlock();
    return win;
}

static inline void map_pointer_snap(const PtrFocusSnap &s, wl_fixed_t fx, wl_fixed_t fy, double *ax, double *ay)
{
    double x = wl_fixed_to_double(fx), y = wl_fixed_to_double(fy);
    bool vk = pointer_surface && pointer_surface == s.vk_surface;
    if (s.app_w == s.surf_w && s.app_h == s.surf_h) {
        if (vk) { x += s.vk_x; y += s.vk_y; }
        *ax = x; *ay = y;
        return;
    }
    if (!vk) { x -= s.vk_x; y -= s.vk_y; }
    int w = s.vk_w > 0 ? s.vk_w : s.surf_w, h = s.vk_h > 0 ? s.vk_h : s.surf_h;
    *ax = x * s.app_w / (w ? w : 1); *ay = y * s.app_h / (h ? h : 1);
}

static void ptr_motion(void *d, struct wl_pointer *p, uint32_t t, wl_fixed_t x, wl_fixed_t y)
{
    (void)d; (void)t;
    if (__atomic_load_n(&wl.locked, __ATOMIC_ACQUIRE)) return;
    tt_window *win = NULL;
    double ax = 0, ay = 0;
    bool warp_active = __atomic_load_n(&pw.pending, __ATOMIC_ACQUIRE) && !__atomic_load_n(&pw.seen, __ATOMIC_ACQUIRE);
    PtrFocusSnap snap;
    if (__builtin_expect(!warp_active && ptr_focus_read_fast(&snap), 1)) {
        if (__atomic_load_n(&wl.locked, __ATOMIC_ACQUIRE)) return;
        if (!snap.ww || !snap.win) return;
        win = snap.win;
        map_pointer_snap(snap, x, y, &ax, &ay);
    } else {
        tt_wl_lock();
        struct tt_wl_window *ww = wl.pointer_focus;
        win = ww ? ww->win : NULL;
        if (!ww || !win || wl.locked || warp_swallow(ww, x, y)) { tt_wl_unlock(); return; }
        map_pointer(ww, x, y, &ax, &ay);
        tt_wl_unlock();
    }
    pframe.has_motion = true;
    pframe.motion_win = win;
    pframe.ax = ax;
    pframe.ay = ay;
    if (!pointer_has_frame(p)) flush_pointer_frame(true);
}
void tt_wl::ptr_button(void *d, struct wl_pointer *p, uint32_t serial, uint32_t t, uint32_t button, uint32_t state)
{
    (void)d; (void)t;
    if (p) flush_pointer_frame(false);
    bool pressed = state == WL_POINTER_BUTTON_STATE_PRESSED;
    if (!pressed) drag_refused();
    tt_wl_lock();
    wl.last_serial = serial;
    if (pressed) { wl.button_serial = serial; wl.buttons_down++; }
    else if (wl.buttons_down > 0) wl.buttons_down--;
    bool end_grab = wl.grab_ww != NULL;
    struct tt_wl_window *ww = wl.pointer_focus;
    tt_window *win = ww ? ww->win : NULL;
    std::vector<tt_window *> dismiss_layers;
    if (pressed && ww && (!ww->is_layer || ww->layer_note) && !ww->is_popup) dismiss_layers_locked(dismiss_layers);
    tt_wl_unlock();
    if (end_grab) grab_end();   /* the compositor did not take the drag (or gave it back) */
    for (tt_window *lw : dismiss_layers) tt_user_on_popup_done(lw);
    if (win) tt_user_on_pointer_button(win, button, pressed);
}
static void ptr_axis(void *d, struct wl_pointer *p, uint32_t t, uint32_t axis, wl_fixed_t value)
{
    (void)d; (void)t;
    if (axis > 1) return;
    /* fallback for compositors without value120: 10 units ~= one notch */
    tt_window *win = ptr_focus_win_fast();
    if (!win) return;
    pframe.axis_legacy[axis] += wl_fixed_to_double(value);
    pframe.has_axis_legacy[axis] = true;
    pframe.axis_win = win;
    if (!pointer_has_frame(p)) flush_pointer_frame(true);
}
static void ptr_frame(void *d, struct wl_pointer *p) { (void)d; (void)p; flush_pointer_frame(true); }
static void ptr_axis_source(void *d, struct wl_pointer *p, uint32_t s) {}
static void ptr_axis_stop(void *d, struct wl_pointer *p, uint32_t t, uint32_t a) {}
static void ptr_axis_discrete(void *d, struct wl_pointer *p, uint32_t a, int32_t v) {}
static void ptr_axis_value120(void *d, struct wl_pointer *p, uint32_t axis, int32_t v120)
{
    (void)d;
    /* value120 maps 1:1 to WHEEL_DELTA (120 per notch); Wayland down = positive, Win32 down = negative */
    pframe.axis_have120 = true;
    if (axis > 1) return;
    tt_window *win = ptr_focus_win_fast();
    if (!win) return;
    pframe.axis_v120[axis] += v120;
    pframe.has_axis120[axis] = true;
    pframe.axis_win = win;
    if (!pointer_has_frame(p)) flush_pointer_frame(true);
}
static void ptr_axis_rel_dir(void *d, struct wl_pointer *p, uint32_t a, uint32_t dir) {}
const struct wl_pointer_listener tt_wl::pointer_listener = {
    ptr_enter, ptr_leave, ptr_motion, ptr_button, ptr_axis, ptr_frame, ptr_axis_source, ptr_axis_stop, ptr_axis_discrete,
    ptr_axis_value120, ptr_axis_rel_dir };

static void rel_motion(void *d, struct zwp_relative_pointer_v1 *r, uint32_t hi, uint32_t lo, wl_fixed_t dx, wl_fixed_t dy, wl_fixed_t udx, wl_fixed_t udy)
{
    (void)d; (void)r; (void)hi; (void)lo;
    if (unsigned ms = __atomic_load_n(&rel_delay_ms, __ATOMIC_RELAXED)) usleep(ms * 1000);
    pframe.has_rel = true;
    pframe.rdx += wl_fixed_to_double(dx);
    pframe.rdy += wl_fixed_to_double(dy);
    pframe.rudx += wl_fixed_to_double(udx);
    pframe.rudy += wl_fixed_to_double(udy);
    if (!pointer_has_frame(NULL)) flush_pointer_frame(true);
}
void tt_wl_test_rel_delay(unsigned ms) { __atomic_store_n(&rel_delay_ms, ms, __ATOMIC_RELAXED); }
const struct zwp_relative_pointer_v1_listener tt_wl::relptr_listener = { rel_motion };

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
bool tt_wl::clip_pending;   /* the clipboard: our selection waits for the keyboard focus */
bool tt_wl::clip_awaiting; uint32_t tt_wl::clip_await_serial;   /* the focus came: the queued set waits for its selection event */
static std::vector<struct tt_wl_window *> pending_layer_leaves;
static bool pending_grab_focus_loss;
/* the window the keyboard just left (the lock). Wayland tells the leave before the enter: what it means is known with the next
 * event of the batch: another window of ours (the program stays active: no WM_ACTIVATEAPP) or none (the program lost the foreground) */
static tt_window *held_leave;
static bool held_dead;    /* a window or menu of ours that is gone already was entered: the program has the keyboard until that one's leave */
static bool held_shown;   /* else we took it off the screen: the compositor moving on is no other program's doing */
static int pending_layer_leave_count;
void tt_wl::mark_grab_focus_loss_locked(void)
{
    pending_grab_focus_loss = true;
    __atomic_store_n(&pending_layer_leave_count, 1, __ATOMIC_RELEASE);
}
void tt_wl::clear_grab_focus_loss_locked(void)
{
    keyboard_grabbed_away = false;
    pending_grab_focus_loss = false;
}
void tt_wl::clear_held_leave_locked(void)
{
    held_leave = NULL;
    held_dead = false;
    held_shown = false;
}
static void kb_enter(void *d, struct wl_keyboard *k, uint32_t serial, struct wl_surface *s, struct wl_array *keys)
{
    tt_wl_lock();
    struct tt_wl_window *ww = surface_window(s);
    if (ww && !ww->shown) ww = NULL;   /* stale enter on a hidden window reusing its wl_surface */
    wl.last_serial = serial;
    if (ww) { wl.focus_away = false; __atomic_add_fetch(&wl.focus_epoch, 1, __ATOMIC_RELEASE); }
    if (ww && ww->is_popup) {   /* our grabbing menu has the keyboard: keys still go to its owner */
        struct tt_wl_window *prev = wl.keyboard_focus;
        tt_window *left = held_leave;
        int depth = 0;
        while (ww->is_popup && ww->parent && depth++ < 16) ww = ww->parent;
        wl.keyboard_focus = ww;
        held_leave = NULL; held_dead = false;   /* the program keeps the keyboard */
        tt_window *owner = ww->win;
        tt_window *recon = left ? left : (prev && prev->win ? prev->win : owner);
        tt_wl_unlock();
        clip_set_pending(serial);
        const uint32_t *held = keys ? (const uint32_t *)keys->data : NULL;
        size_t nheld = keys ? keys->size / sizeof(uint32_t) : 0;
        if (recon) tt_user_on_keys_lost(recon, held, nheld);
        if (owner && nheld) tt_user_on_focus_keys(owner, held, nheld);
        return;
    }
    struct tt_wl_window *prev = wl.keyboard_focus;
    wl.keyboard_focus = ww;
    tt_window *left = ww ? held_leave : NULL;
    if (ww) { held_leave = NULL; held_dead = false; }
    else if (!held_leave && keyboard_grabbed_away && prev && prev->win && !(prev->is_layer && !prev->layer_note)) {
        held_leave = prev->win; held_shown = prev->shown;   /* it went to our menu, which is gone before its enter came */
        clear_grab_focus_loss_locked();
        ksi_focus_lost(prev);
    }
    if (!ww && held_leave) { held_dead = true; wl.focus_away = false; __atomic_store_n(&pending_layer_leave_count, 1, __ATOMIC_RELEASE); }   /* its keys go at the batch's end */
    bool layer_downgrade = false;
    if (ww && ww->is_layer && !ww->layer_note && ww->layer_surf && ww->layer_excl_pending) {
        ww->layer_excl_pending = false;
        zwlr_layer_surface_v1_set_keyboard_interactivity(ww->layer_surf, ZWLR_LAYER_SURFACE_V1_KEYBOARD_INTERACTIVITY_ON_DEMAND);
        if (ww->surface && ww->configured) wl_surface_commit(ww->surface);
        layer_downgrade = true;
    }
    /* shortcut: the protocol does not say why a window gets the keyboard: within a second of its show because it is new, later
     * and the next time because the user chose it (Alt+Tab) */
    bool unasked = ww && ww->win && ((ww->passive && !ww->note_keys && mono_ns() - ww->passive_ns < 1000000000) || (ww->win->exstyle & 0x08000000u /* WS_EX_NOACTIVATE */));
    if (ww) ww->passive = false;
    bool was_grabbed = keyboard_grabbed_away;
    bool back = was_grabbed && ww && prev == ww;
    if (was_grabbed) clear_grab_focus_loss_locked();
    struct tt_wl_window *lost_prev = (was_grabbed && prev && prev != ww) ? prev : NULL;
    tt_window *lost_win = lost_prev ? lost_prev->win : NULL;
    tt_window *dismiss_layer = (lost_prev && lost_prev->is_layer && !lost_prev->layer_note && lost_prev->shown && (!ww || !ww->is_layer)) ? lost_win : NULL;
    if (dismiss_layer && !pending_layer_leaves.empty()) {
        for (size_t i = 0; i < pending_layer_leaves.size(); ) {
            if (pending_layer_leaves[i] == lost_prev) { pending_layer_leaves[i] = pending_layer_leaves.back(); pending_layer_leaves.pop_back(); }
            else i++;
        }
    }
    if (lost_prev) ksi_focus_lost(lost_prev);
    sync_idle_inhibit_locked();
    tt_window *win = (!back && ww) ? ww->win : NULL;
    tt_window *back_win = (back && ww) ? ww->win : NULL;
    tt_wl_unlock();
    if (layer_downgrade) flush();
    clip_set_pending(serial);   /* a selection set without the focus */
    const uint32_t *held = keys ? (const uint32_t *)keys->data : NULL;
    size_t nheld = keys ? keys->size / sizeof(uint32_t) : 0;
    if (lost_win) { if (win) tt_user_on_keys_lost(lost_win, held, nheld); else tt_user_on_focus(lost_win, false); }
    if (lost_prev) update_inhibit(lost_prev);
    update_inhibit(ww);
    if (left) tt_user_on_keys_lost(left, held, nheld);
    if (back_win) {
        if (!left) tt_user_on_keys_lost(back_win, held, nheld);
        if (nheld) tt_user_on_focus_keys(back_win, held, nheld);
    }
    if (win) {
        if (!unasked || !tt_user_on_focus_unasked(win)) tt_user_on_focus(win, true);
        if (nheld) tt_user_on_focus_keys(win, held, nheld);   /* held already */
    }
    update_constraint();
    if (dismiss_layer) tt_user_on_popup_done(dismiss_layer);
}
void tt_wl::stop_repeat(void)
{
    tt_wl_lock();
    if (wl.repeat_key) {
        struct itimerspec its = { 0 };
        if (wl.repeat_fd >= 0) timerfd_settime(wl.repeat_fd, 0, &its, NULL);
        wl.repeat_key = 0;
    }
    tt_wl_unlock();
}
/* Deferred layer-surface dismissals and post-grab focus loss, drained at the end of the event_thread
 * dispatch batch so focus moving between two is_layer surfaces or returning from a dismissed grabbing
 * popup to its parent in the same batch does not spuriously dismiss or unfocus. Protected by tt_wl_lock(). */
void tt_wl::flush_layer_kb_leaves(void)
{
    if (!__atomic_load_n(&pending_layer_leave_count, __ATOMIC_ACQUIRE)) return;
    tt_window *sbo[8];
    size_t nsbo = 0;
    std::vector<tt_window *> to_dismiss;
    auto push_dismiss = [&](tt_window *w) {
        for (size_t i = 0; i < nsbo; i++) if (sbo[i] == w) return;
        if (std::find(to_dismiss.begin(), to_dismiss.end(), w) != to_dismiss.end()) return;
        if (nsbo < 8) { sbo[nsbo++] = w; return; }
        if (tt::try_vec_grow(to_dismiss, to_dismiss.size() + 1u)) to_dismiss.push_back(w);
    };
    struct tt_wl_window *lost_kf = NULL;
    tt_window *lost_win = NULL;
    tt_wl_lock();
    tt_window *gone = held_dead ? NULL : held_leave;
    tt_window *dead_held = held_dead ? held_leave : NULL;   /* in front until the dead surface's leave, which may never come: not its keys */
    bool by_user = held_shown;
    if (gone) held_leave = NULL;
    if (pending_grab_focus_loss) {
        pending_grab_focus_loss = false;
        if (ngrab == 0 && keyboard_grabbed_away) {
            keyboard_grabbed_away = false;
            lost_kf = wl.keyboard_focus;
            lost_win = lost_kf ? lost_kf->win : NULL;
            wl.keyboard_focus = NULL;
            if (lost_kf && lost_kf->shown) wl.focus_away = true;
            if (lost_kf) {
                stop_repeat();
                ksi_focus_lost(lost_kf);
                if (lost_kf->is_layer && !lost_kf->layer_note && lost_kf->shown && lost_win)
                    push_dismiss(lost_win);
            }
        }
    }
    if (!pending_layer_leaves.empty()) {
        struct tt_wl_window *kf = wl.keyboard_focus;
        bool on_layer = kf && kf->is_layer && !kf->layer_note && kf->shown;
        if (!on_layer && !ngrab) {
            for (struct tt_wl_window *ww : pending_layer_leaves) {
                if (ww && ww->is_layer && ww->shown && ww->win && ww != kf)
                    push_dismiss(ww->win);
            }
        }
        pending_layer_leaves.clear();
    }
    __atomic_store_n(&pending_layer_leave_count, 0, __ATOMIC_RELEASE);
    tt_wl_unlock();
    if (gone) { if (by_user) tt_user_on_focus_gone(gone); else tt_user_on_focus(gone, false); }
    if (dead_held) tt_user_on_keys_lost(dead_held);
    if (lost_win) tt_user_on_focus(lost_win, false);
    if (lost_kf) update_inhibit(lost_kf);
    if (lost_kf || lost_win) update_constraint();
    for (size_t i = 0; i < nsbo; i++) tt_user_on_popup_done(sbo[i]);
    for (tt_window *win : to_dismiss) tt_user_on_popup_done(win);
}
static void kb_leave(void *d, struct wl_keyboard *k, uint32_t serial, struct wl_surface *s)
{
    tt_wl_lock();
    stop_repeat();
    struct tt_wl_window *ww = surface_window(s);
    if (!ww || ww->is_popup || ((!ww->shown || held_dead) && wl.keyboard_focus != ww)) {
        if (held_leave && held_dead) { held_dead = false; wl.focus_away = held_shown; __atomic_store_n(&pending_layer_leave_count, 1, __ATOMIC_RELEASE); }
        if (ngrab == 0 && keyboard_grabbed_away) mark_grab_focus_loss_locked();
        tt_wl_unlock();
        return;
    }
    if (ngrab) { keyboard_grabbed_away = true; tt_wl_unlock(); return; }   /* to our own menu: the window stays active */
    tt_window *win = ww ? ww->win : NULL;
    if (ww && ww->is_layer && !ww->layer_note && ww->shown && win) {
        if (std::find(pending_layer_leaves.begin(), pending_layer_leaves.end(), ww) == pending_layer_leaves.end() &&
            tt::try_vec_grow(pending_layer_leaves, pending_layer_leaves.size() + 1))
            pending_layer_leaves.push_back(ww);
        __atomic_store_n(&pending_layer_leave_count, 1, __ATOMIC_RELEASE);
    }
    if (wl.keyboard_focus == ww) wl.keyboard_focus = NULL;
    /* not for a surface we destroyed or hid (ShowWindow(SW_HIDE) unmaps it, shown is cleared first): the compositor moving
     * the focus away from it is no other program's doing; the process stays the foreground one, as on Windows (a splash
     * hidden, the main window shown: its SetForegroundWindow succeeds). Bug (review 241 M1): any leave counted. */
    if (ww && ww->shown) wl.focus_away = true;
    ksi_focus_lost(ww);
    if (win) { held_leave = win; held_shown = ww->shown; held_dead = false; __atomic_store_n(&pending_layer_leave_count, 1, __ATOMIC_RELEASE); }
    tt_wl_unlock();
    update_inhibit(ww);
    update_constraint();
}
/* test hook: the compositor's wl_keyboard.leave for ww's surface (enter: wl_keyboard.enter, with the last serial), as the
 * event thread gets it; then whether another program is taken to be in front (-1: ww has no surface) */
int tt_wl_test_keyboard(struct tt_wl_window *ww, bool enter)
{
    tt_wl_lock();
    struct wl_surface *surf = ww ? ww->surface : NULL;
    uint32_t serial = wl.last_serial;
    tt_wl_unlock();
    if (ww && !surf) return -1;
    if (enter) {
        if (!surf) return -1;
        struct wl_array keys; wl_array_init(&keys); kb_enter(NULL, NULL, serial, surf, &keys); wl_array_release(&keys);
    } else {
        kb_leave(NULL, NULL, serial, surf);
        flush_layer_kb_leaves();
    }
    tt_wl_lock();
    int r = wl.focus_away;
    tt_wl_unlock();
    return r;
}
/* test hook: in one batch, the keyboard goes from ww to a surface of ours that is destroyed already */
int tt_wl_test_keyboard_dead(struct tt_wl_window *ww)
{
    struct wl_array keys; wl_array_init(&keys);
    kb_leave(NULL, NULL, wl.last_serial, ww->surface);
    kb_enter(NULL, NULL, wl.last_serial, NULL, &keys);
    flush_layer_kb_leaves();
    return 0;
}
/* test hook: in one batch, the keyboard goes from the window that has it to ww, key (evdev, 0: none) held at the enter */
int tt_wl_test_keyboard_move(struct tt_wl_window *ww, uint32_t key)
{
    tt_wl_lock();
    struct wl_surface *from = wl.keyboard_focus ? wl.keyboard_focus->surface : NULL, *to = ww->surface;
    uint32_t serial = wl.last_serial;
    tt_wl_unlock();
    if (!to) return -1;
    struct wl_array keys; wl_array_init(&keys);
    if (key) if (uint32_t *k = (uint32_t *)wl_array_add(&keys, sizeof *k)) *k = key;
    if (from) kb_leave(NULL, NULL, serial, from);
    kb_enter(NULL, NULL, serial, to, &keys);
    flush_layer_kb_leaves();
    wl_array_release(&keys);
    return from != NULL;
}
namespace tt_wl { void key_event_win(tt_window *win, uint32_t key, bool down, bool repeat); }
void tt_wl::key_event_win(tt_window *win, uint32_t key, bool down, bool repeat)
{
    uint32_t sym = 0, utf = 0;
    if (wl.keymap) {
        const xkb_keysym_t *syms;
        xkb_layout_index_t layout = wl.xkb_state ? xkb_state_key_get_layout(wl.xkb_state, key + 8) : 0;
        if (xkb_keymap_key_get_syms_by_level(wl.keymap, key + 8, layout == XKB_LAYOUT_INVALID ? 0 : layout, 0, &syms) > 0) sym = syms[0];
        if (down && wl.xkb_state) utf = xkb_state_key_get_utf32(wl.xkb_state, key + 8);
    }
    tt_user_on_key(win, key, down, sym, utf, repeat);
}
void tt_wl::key_event(uint32_t key, bool down, bool repeat)
{
    tt_wl_lock();
    struct tt_wl_window *ww = wl.keyboard_focus;
    tt_window *win = ww ? ww->win : NULL;
    tt_wl_unlock();
    key_event_win(win, key, down, repeat);
}
static void kb_key(void *d, struct wl_keyboard *k, uint32_t serial, uint32_t t, uint32_t key, uint32_t state)
{
    tt_wl_lock();
    bool end_grab = wl.grab_ww && wl.grab_left;
    wl.last_serial = serial;
    tt_wl_unlock();
    if (end_grab) grab_end();
    if (state == 2 /* WL_KEYBOARD_KEY_STATE_REPEATED (v10): the compositor's own repeat */) { key_event(key, true, true); return; }
    bool down = state == WL_KEYBOARD_KEY_STATE_PRESSED;
    key_event(key, down, false);
    tt_wl_lock();
    if (down && key && wl.keyboard_focus && wl.keymap && xkb_keymap_key_repeats(wl.keymap, key + 8) && wl.repeat_rate > 0 && wl.repeat_fd >= 0) {
        wl.repeat_key = key;
        /* rate 1: { 1, 0 } (a tv_nsec of 1e9 is EINVAL); delay <= 0: 1 ns (an all-zero it_value disarms the timer) */
        struct itimerspec its = { wl.repeat_rate == 1 ? timespec{ 1, 0 } : timespec{ 0, 1000000000L / wl.repeat_rate },
                                  wl.repeat_delay > 0 ? timespec{ wl.repeat_delay / 1000, (wl.repeat_delay % 1000) * 1000000L } : timespec{ 0, 1 } };
        timerfd_settime(wl.repeat_fd, 0, &its, NULL);
    } else if (!down && key == wl.repeat_key) {
        stop_repeat();
    }
    tt_wl_unlock();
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
static void kb_repeat_info(void *d, struct wl_keyboard *k, int32_t rate, int32_t delay)
{
    tt_wl_lock();
    wl.repeat_rate = rate;
    wl.repeat_delay = delay;
    if (rate <= 0) stop_repeat();
    tt_wl_unlock();
}
const struct wl_keyboard_listener tt_wl::keyboard_listener = { kb_keymap, kb_enter, kb_leave, kb_key, kb_modifiers, kb_repeat_info };

/* ------------------------------------------------------------------ the input method: text-input-v3
 *
 * imm32 enables text input for the focus window's toplevel and reports the text cursor; the input
 * method's preedit, commit and delete_surrounding of one "done" go to imm32 together. */
static struct {
    struct tt_wl_window *entered, *want;   /* the surface with text-input focus, the one imm32 enabled */
    bool enabled;
    bool active_preedit;
    int cx, cy, cw, ch;
    std::u16string preedit, commit; int cbegin = -1, cend = -1; unsigned before, after; bool pending;
} ti;
static void u16_assign(std::u16string &out, const char *s)
{
    out.clear();
    if (!s || !*s) return;
    tt::U16 w(s);
    if (!w.c_str()) return;
    size_t n = tt_wcslen(w.c_str());
    if (!tt::try_str_reserve(out, n)) return;
    out.assign((const char16_t *)w.c_str(), n);
}
/* UTF-8 byte offset -> UTF-16 index */
static int u16_index(const char *s, int byte)
{
    if (!s || byte < 0) return -1;
    size_t slen = strlen(s);
    size_t n = (size_t)byte < slen ? (size_t)byte : slen;
    if (!n) return 0;
    WCHAR *w = tt_u2w(s, (int)(n > (size_t)INT_MAX ? (size_t)INT_MAX : n));
    if (!w) return -1;
    int idx = (int)tt_wcslen(w);
    free(w);
    return idx;
}
/* under the lock: the caret rectangle (application units) in ww->surface's coordinates (scaled, letterboxed) */
static void ti_send_rect(struct tt_wl_window *ww)
{
    double x0 = ti.cx, y0 = ti.cy, x1 = ti.cx + std::max(1, ti.cw), y1 = ti.cy + std::max(1, ti.ch);
    if (ww) { app_to_surface(ww, x0, y0, false, &x0, &y0); app_to_surface(ww, x1, y1, false, &x1, &y1); }
    int rx = std::max(0, (int)lround(x0)), ry = std::max(0, (int)lround(y0));
    int rw = std::max(1, (int)lround(x1 - x0)), rh = std::max(1, (int)lround(y1 - y0));
    zwp_text_input_v3_set_cursor_rectangle(wl.text_input, rx, ry, rw, rh);
}
static void ti_apply_state(void)
{
    if (!wl.text_input) return;
    bool on = ti.want && ti.entered == ti.want;
    if (on == ti.enabled) return;
    if (on) {
        zwp_text_input_v3_enable(wl.text_input);
        zwp_text_input_v3_set_content_type(wl.text_input, ZWP_TEXT_INPUT_V3_CONTENT_HINT_NONE, ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_NORMAL);
        ti_send_rect(ti.want);
        zwp_text_input_v3_commit(wl.text_input);
    } else {
        zwp_text_input_v3_disable(wl.text_input);
        zwp_text_input_v3_commit(wl.text_input);
    }
    ti.enabled = on;
    if (__builtin_expect(tt_debug >= 1, 0)) {
        static uint32_t log_count = 0;
        if (log_count < 32) {
            log_count++;
            struct tt_wl_window *w = ti.want ? ti.want : ti.entered;
            tt_log("wl: text-input-v3 %s hwnd=%p\n", on ? "enabled" : "disabled", (w && w->win) ? (void *)w->win->hwnd : NULL);
        }
    }
}
static void ti_enter(void *d, struct zwp_text_input_v3 *t, struct wl_surface *s) { tt_wl_lock(); ti.entered = surface_window(s); ti_apply_state(); tt_wl_unlock(); flush(); }
static void ti_leave(void *d, struct zwp_text_input_v3 *t, struct wl_surface *s)
{
    bool had_pre = !ti.preedit.empty() || __atomic_exchange_n(&ti.active_preedit, false, __ATOMIC_ACQ_REL);
    ti.preedit.clear(); ti.commit.clear(); ti.cbegin = ti.cend = -1; ti.before = ti.after = 0; ti.pending = false;
    tt_wl_lock();
    bool was_enabled = ti.enabled;
    ti.entered = NULL;
    ti_apply_state();
    tt_wl_unlock();
    flush();
    /* Compositor cleared its preedit on leave without sending a final empty done: cancel active composition. */
    if (was_enabled || had_pre)
        tt_imm_on_text_input(u"", -1, -1, u"", 0, 0);
}
static void ti_preedit(void *d, struct zwp_text_input_v3 *t, const char *text, int32_t b, int32_t e)
{
    u16_assign(ti.preedit, text); ti.cbegin = b < 0 ? -1 : u16_index(text, b); ti.cend = e < 0 ? -1 : u16_index(text, e); ti.pending = true;
}
static void ti_commit(void *d, struct zwp_text_input_v3 *t, const char *text) { u16_assign(ti.commit, text); ti.pending = true; }
static void ti_delete(void *d, struct zwp_text_input_v3 *t, uint32_t before, uint32_t after) { ti.before = before; ti.after = after; ti.pending = true; }
static void ti_done(void *d, struct zwp_text_input_v3 *t, uint32_t serial)
{
    /* the state of this done replaces the preedit: a done without preedit_string clears it */
    std::u16string pre = std::move(ti.preedit), com = std::move(ti.commit);
    int b = ti.cbegin, e = ti.cend; unsigned bf = ti.before, af = ti.after;
    ti.preedit.clear(); ti.commit.clear(); ti.cbegin = ti.cend = -1; ti.before = ti.after = 0; ti.pending = false;
    __atomic_store_n(&ti.active_preedit, !pre.empty(), __ATOMIC_RELEASE);
    tt_imm_on_text_input(pre.c_str(), b, e, com.c_str(), bf, af);
}
void tt_wl_test_text_input_leave(void)
{
    __atomic_store_n(&ti.active_preedit, true, __ATOMIC_RELEASE);
    ti_leave(NULL, NULL, NULL);
}
static const struct zwp_text_input_v3_listener ti_listener = { ti_enter, ti_leave, ti_preedit, ti_commit, ti_delete, ti_done };
bool tt_wl_text_input_available(void) { return tt_wl_available() && wl.ti_mgr; }
void tt_wl::ensure_text_input(void)
{
    if (wl.text_input || !wl.ti_mgr || !wl.seat) return;
    wl.text_input = zwp_text_input_manager_v3_get_text_input(wl.ti_mgr, wl.seat);
    if (!wl.text_input) return;
    zwp_text_input_v3_add_listener(wl.text_input, &ti_listener, NULL);
    wl_mark_flush();
}
void tt_wl_text_input_enable(struct tt_wl_window *ww, bool on)
{
    if (!tt_wl_text_input_available()) return;
    struct tt_wl_window *next = on ? ww : NULL;
    bool changed = false;
    tt_wl_lock();
    if (ti.want != next) {
        ti.want = next;
        ti_apply_state();
        changed = true;
    }
    tt_wl_unlock();
    if (changed) flush();
}
void tt_wl::text_input_forget(struct tt_wl_window *ww)
{
    bool changed = false;
    if (ti.entered == ww) { ti.entered = NULL; __atomic_store_n(&ti.active_preedit, false, __ATOMIC_RELEASE); changed = true; }
    if (ti.want == ww) { ti.want = NULL; changed = true; }
    if (changed) { ti_apply_state(); wl_mark_flush(); }
}
void tt_wl_text_input_cursor(struct tt_wl_window *ww, int x, int y, int w, int h)
{
    if (w < 1) w = 1;
    if (h < 1) h = 1;
    bool send = false;
    tt_wl_lock();
    if (ti.want && ww && ti.want != ww) { tt_wl_unlock(); return; }
    bool changed = (ti.cx != x || ti.cy != y || ti.cw != w || ti.ch != h);
    ti.cx = x; ti.cy = y; ti.cw = w; ti.ch = h;
    if (changed && ti.enabled && ti.want == ww && tt_wl_text_input_available()) {
        ti_send_rect(ww);
        zwp_text_input_v3_commit(wl.text_input);
        send = true;
    }
    tt_wl_unlock();
    if (send) flush();
}
/* test hook (TITANIA_TEST_HOOKS=1): 0 disabled/not wanted, 1 wanted for ww, 2 enabled on compositor, -1 unavailable */
int tt_wl_test_text_input(struct tt_wl_window *ww)
{
    if (!tt_wl_text_input_available()) return -1;
    tt_wl_lock();
    int r = (ti.want && (!ww || ti.want == ww)) ? (ti.enabled ? 2 : 1) : 0;
    tt_wl_unlock();
    return r;
}

/* ------------------------------------------------------------------ touch (wl_touch) & pen (zwp_tablet_v2) */

struct wl_touch_slot {
    int32_t id;
    struct tt_wl_window *ww;
    bool vk;
    double sx, sy, major, minor;
    int32_t orientation;
    uint8_t state;   /* 0 update, 1 down, 2 up */
    bool dirty;
};
static std::vector<wl_touch_slot> touch_slots;

static wl_touch_slot *touch_find_locked(int32_t id)
{
    for (wl_touch_slot &s : touch_slots) if (s.id == id) return &s;
    return NULL;
}
void tt_wl::reset_touch_state(void) { touch_slots.clear(); }

static void touch_down(void *d, struct wl_touch *t, uint32_t serial, uint32_t time, struct wl_surface *surf, int32_t id, wl_fixed_t x, wl_fixed_t y)
{
    (void)d; (void)t; (void)time;
    tt_wl_lock();
    wl.last_serial = serial;
    struct tt_wl_window *ww = surface_window(surf);
    if (!ww || !ww->win) { tt_wl_unlock(); return; }
    bool vk = surf == ww->vk_surface;
    double ax = wl_fixed_to_double(x), ay = wl_fixed_to_double(y);
    tt_wl_map_surface_point(ww, vk, ax, ay, &ax, &ay);
    if (wl_touch_slot *s = touch_find_locked(id)) {
        s->ww = ww; s->vk = vk; s->sx = ax; s->sy = ay; s->state = 1; s->dirty = true;
    } else if (tt::try_vec_grow(touch_slots, touch_slots.size() + 1)) {
        touch_slots.push_back({ id, ww, vk, ax, ay, 0.0, 0.0, 0, 1, true });
    }
    tt_wl_unlock();
}
static void touch_up(void *d, struct wl_touch *t, uint32_t serial, uint32_t time, int32_t id)
{
    (void)d; (void)t; (void)time;
    tt_wl_lock();
    wl.last_serial = serial;
    if (wl_touch_slot *s = touch_find_locked(id)) { s->state = 2; s->dirty = true; }
    tt_wl_unlock();
}
static void touch_motion(void *d, struct wl_touch *t, uint32_t time, int32_t id, wl_fixed_t x, wl_fixed_t y)
{
    (void)d; (void)t; (void)time;
    tt_wl_lock();
    if (wl_touch_slot *s = touch_find_locked(id)) {
        if (s->ww && s->ww->win) {
            double ax = wl_fixed_to_double(x), ay = wl_fixed_to_double(y);
            tt_wl_map_surface_point(s->ww, s->vk, ax, ay, &ax, &ay);
            s->sx = ax; s->sy = ay;
            if (s->state == 0) s->dirty = true;
        }
    }
    tt_wl_unlock();
}
static void touch_frame(void *d, struct wl_touch *t)
{
    (void)d; (void)t;
    tt_wl_touch_contact stack_batch[16];
    std::vector<tt_wl_touch_contact> heap_batch;
    size_t n = 0;
    bool use_heap = false;
    tt_wl_lock();
    const size_t total = touch_slots.size();
    if (total > 16) use_heap = tt::try_vec_grow(heap_batch, total);
    for (size_t i = 0; i < touch_slots.size(); ) {
        wl_touch_slot &s = touch_slots[i];
        if (s.ww && s.ww->win) {
            tt_wl_touch_contact c{ s.ww->win, s.id, s.sx, s.sy, s.major, s.minor, s.orientation, s.state };
            if (use_heap) heap_batch.push_back(c);
            else if (n < 16) stack_batch[n++] = c;
        }
        if (s.state == 2) {
            touch_slots.erase(touch_slots.begin() + (ptrdiff_t)i);
        } else {
            s.state = 0;
            s.dirty = false;
            i++;
        }
    }
    tt_wl_unlock();
    if (use_heap) {
        if (!heap_batch.empty()) tt_user_on_touch_frame(heap_batch.data(), heap_batch.size());
    } else if (n > 0) {
        tt_user_on_touch_frame(stack_batch, n);
    }
}
static void touch_cancel(void *d, struct wl_touch *t)
{
    (void)d; (void)t;
    tt_wl_touch_contact stack_batch[16];
    std::vector<tt_wl_touch_contact> heap_batch;
    size_t n = 0;
    bool use_heap = false;
    tt_wl_lock();
    const size_t total = touch_slots.size();
    if (total > 16) use_heap = tt::try_vec_grow(heap_batch, total);
    for (const wl_touch_slot &s : touch_slots) {
        if (s.ww && s.ww->win) {
            tt_wl_touch_contact c{ s.ww->win, s.id, s.sx, s.sy, s.major, s.minor, s.orientation, 3 };
            if (use_heap) heap_batch.push_back(c);
            else if (n < 16) stack_batch[n++] = c;
        }
    }
    touch_slots.clear();
    tt_wl_unlock();
    if (use_heap) {
        if (!heap_batch.empty()) tt_user_on_touch_frame(heap_batch.data(), heap_batch.size());
    } else if (n > 0) {
        tt_user_on_touch_frame(stack_batch, n);
    }
}
static void touch_shape(void *d, struct wl_touch *t, int32_t id, wl_fixed_t major, wl_fixed_t minor)
{
    (void)d; (void)t;
    tt_wl_lock();
    if (wl_touch_slot *s = touch_find_locked(id)) {
        s->major = wl_fixed_to_double(major);
        s->minor = wl_fixed_to_double(minor);
    }
    tt_wl_unlock();
}
static void touch_orientation(void *d, struct wl_touch *t, int32_t id, wl_fixed_t orient)
{
    (void)d; (void)t;
    tt_wl_lock();
    if (wl_touch_slot *s = touch_find_locked(id)) {
        int deg = (int)lround(wl_fixed_to_double(orient)) % 360;
        if (deg < 0) deg += 360;
        s->orientation = deg;
    }
    tt_wl_unlock();
}
const struct wl_touch_listener tt_wl::touch_listener = {
    touch_down, touch_up, touch_motion, touch_frame, touch_cancel, touch_shape, touch_orientation
};

struct wl_tablet_tool_state {
    struct zwp_tablet_tool_v2 *tool;
    uint32_t id;
    uint32_t type;
    struct tt_wl_window *ww;
    bool vk;
    double sx, sy;
    uint32_t pressure;
    int32_t tilt_x, tilt_y;
    uint32_t rotation;
    bool in_range, in_contact, barrel;
    bool ev_enter, ev_leave, ev_down, ev_up, dirty;
};
static std::vector<wl_tablet_tool_state *> tablet_tools;
static uint32_t next_tablet_tool_id = 1;

static void tool_type(void *d, struct zwp_tablet_tool_v2 *t, uint32_t ty) { (void)t; ((wl_tablet_tool_state *)d)->type = ty; }
static void tool_hw_serial(void *d, struct zwp_tablet_tool_v2 *t, uint32_t hi, uint32_t lo) { (void)d; (void)t; (void)hi; (void)lo; }
static void tool_hw_id(void *d, struct zwp_tablet_tool_v2 *t, uint32_t hi, uint32_t lo) { (void)d; (void)t; (void)hi; (void)lo; }
static void tool_cap(void *d, struct zwp_tablet_tool_v2 *t, uint32_t c) { (void)d; (void)t; (void)c; }
static void tool_done(void *d, struct zwp_tablet_tool_v2 *t) { (void)d; (void)t; }
static void tool_removed(void *d, struct zwp_tablet_tool_v2 *t)
{
    wl_tablet_tool_state *st = (wl_tablet_tool_state *)d;
    tt_wl_lock();
    for (size_t i = 0; i < tablet_tools.size(); ) {
        if (tablet_tools[i] == st) { tablet_tools[i] = tablet_tools.back(); tablet_tools.pop_back(); }
        else i++;
    }
    zwp_tablet_tool_v2_destroy(t);
    wl_mark_flush();
    tt_wl_unlock();
    delete st;
}
static void tool_prox_in(void *d, struct zwp_tablet_tool_v2 *t, uint32_t serial, struct zwp_tablet_v2 *tab, struct wl_surface *surf)
{
    (void)t; (void)tab;
    wl_tablet_tool_state *st = (wl_tablet_tool_state *)d;
    tt_wl_lock();
    wl.last_serial = serial;
    st->ww = surface_window(surf);
    st->vk = st->ww && surf == st->ww->vk_surface;
    st->in_range = st->ww != NULL;
    st->ev_enter = st->in_range;
    st->dirty = st->in_range;
    tt_wl_unlock();
}
static void tool_prox_out(void *d, struct zwp_tablet_tool_v2 *t)
{
    (void)t;
    wl_tablet_tool_state *st = (wl_tablet_tool_state *)d;
    tt_wl_lock();
    if (st->in_range) {
        st->in_range = false;
        st->in_contact = false;
        st->barrel = false;
        st->pressure = 0;
        st->ev_leave = true;
        st->dirty = true;
    }
    tt_wl_unlock();
}
static void tool_down(void *d, struct zwp_tablet_tool_v2 *t, uint32_t serial)
{
    (void)t;
    wl_tablet_tool_state *st = (wl_tablet_tool_state *)d;
    tt_wl_lock();
    wl.last_serial = serial;
    st->in_contact = true;
    st->ev_down = true;
    st->dirty = true;
    tt_wl_unlock();
}
static void tool_up(void *d, struct zwp_tablet_tool_v2 *t)
{
    (void)t;
    wl_tablet_tool_state *st = (wl_tablet_tool_state *)d;
    tt_wl_lock();
    st->in_contact = false;
    st->pressure = 0;
    st->ev_up = true;
    st->dirty = true;
    tt_wl_unlock();
}
static void tool_motion(void *d, struct zwp_tablet_tool_v2 *t, wl_fixed_t x, wl_fixed_t y)
{
    (void)t;
    wl_tablet_tool_state *st = (wl_tablet_tool_state *)d;
    tt_wl_lock();
    if (st->ww && st->ww->win) {
        double ax = wl_fixed_to_double(x), ay = wl_fixed_to_double(y);
        tt_wl_map_surface_point(st->ww, st->vk, ax, ay, &ax, &ay);
        st->sx = ax; st->sy = ay;
        st->dirty = true;
    }
    tt_wl_unlock();
}
static void tool_pressure(void *d, struct zwp_tablet_tool_v2 *t, uint32_t p)
{
    (void)t;
    wl_tablet_tool_state *st = (wl_tablet_tool_state *)d;
    st->pressure = p > 65535u ? 65535u : p;
    st->dirty = true;
}
static void tool_distance(void *d, struct zwp_tablet_tool_v2 *t, uint32_t dist) { (void)d; (void)t; (void)dist; }
static void tool_tilt(void *d, struct zwp_tablet_tool_v2 *t, wl_fixed_t tx, wl_fixed_t ty)
{
    (void)t;
    wl_tablet_tool_state *st = (wl_tablet_tool_state *)d;
    int ix = (int)lround(wl_fixed_to_double(tx)), iy = (int)lround(wl_fixed_to_double(ty));
    st->tilt_x = std::max(-90, std::min(90, ix));
    st->tilt_y = std::max(-90, std::min(90, iy));
    st->dirty = true;
}
static void tool_rotation(void *d, struct zwp_tablet_tool_v2 *t, wl_fixed_t deg)
{
    (void)t;
    wl_tablet_tool_state *st = (wl_tablet_tool_state *)d;
    int r = (int)lround(wl_fixed_to_double(deg)) % 360;
    if (r < 0) r += 360;
    st->rotation = (uint32_t)r;
    st->dirty = true;
}
static void tool_slider(void *d, struct zwp_tablet_tool_v2 *t, int32_t pos) { (void)d; (void)t; (void)pos; }
static void tool_wheel(void *d, struct zwp_tablet_tool_v2 *t, wl_fixed_t deg, int32_t clicks) { (void)d; (void)t; (void)deg; (void)clicks; }
static void tool_button(void *d, struct zwp_tablet_tool_v2 *t, uint32_t serial, uint32_t btn, uint32_t state)
{
    (void)t;
    wl_tablet_tool_state *st = (wl_tablet_tool_state *)d;
    tt_wl_lock();
    wl.last_serial = serial;
    if (btn == 0x14B /* BTN_STYLUS */ || btn == 0x14C /* BTN_STYLUS2 */) {
        st->barrel = (state == ZWP_TABLET_TOOL_V2_BUTTON_STATE_PRESSED);
        st->dirty = true;
    }
    tt_wl_unlock();
}
static void tool_frame(void *d, struct zwp_tablet_tool_v2 *t, uint32_t time)
{
    (void)t; (void)time;
    wl_tablet_tool_state *st = (wl_tablet_tool_state *)d;
    tt_wl_pen_event ev = {};
    bool send = false;
    tt_wl_lock();
    if (st->dirty && st->ww && st->ww->win) {
        ev.win = st->ww->win;
        ev.tool_id = st->id;
        ev.sx = st->sx;
        ev.sy = st->sy;
        ev.pressure = st->pressure;
        ev.tilt_x = st->tilt_x;
        ev.tilt_y = st->tilt_y;
        ev.rotation = st->rotation;
        uint8_t f = 0;
        if (st->in_range) f |= 0x01u;
        if (st->in_contact) f |= 0x02u;
        if (st->barrel) f |= 0x04u;
        if (st->type == ZWP_TABLET_TOOL_V2_TYPE_ERASER) f |= 0x08u;
        if (st->ev_enter) f |= 0x10u;
        if (st->ev_leave) f |= 0x20u;
        if (st->ev_down) f |= 0x40u;
        if (st->ev_up) f |= 0x80u;
        ev.flags = f;
        send = true;
    }
    if (st->ev_leave) st->ww = NULL;
    st->ev_enter = st->ev_leave = st->ev_down = st->ev_up = st->dirty = false;
    tt_wl_unlock();
    if (send) tt_user_on_pen_frame(&ev);
}
static const struct zwp_tablet_tool_v2_listener tablet_tool_listener = {
    tool_type, tool_hw_serial, tool_hw_id, tool_cap, tool_done, tool_removed,
    tool_prox_in, tool_prox_out, tool_down, tool_up, tool_motion, tool_pressure,
    tool_distance, tool_tilt, tool_rotation, tool_slider, tool_wheel, tool_button, tool_frame
};
static void tab_seat_tablet_added(void *d, struct zwp_tablet_seat_v2 *s, struct zwp_tablet_v2 *tab)
{
    (void)d; (void)s;
    if (!tab) return;
    tt_wl_lock();
    zwp_tablet_v2_destroy(tab);
    wl_mark_flush();
    tt_wl_unlock();
}
static void tab_seat_tool_added(void *d, struct zwp_tablet_seat_v2 *s, struct zwp_tablet_tool_v2 *tool)
{
    (void)d; (void)s;
    if (!tool) return;
    wl_tablet_tool_state *st = new (std::nothrow) wl_tablet_tool_state{};
    if (!st) {
        tt_wl_lock();
        zwp_tablet_tool_v2_destroy(tool);
        wl_mark_flush();
        tt_wl_unlock();
        return;
    }
    st->tool = tool;
    tt_wl_lock();
    if (!tt::try_vec_grow(tablet_tools, tablet_tools.size() + 1)) {
        zwp_tablet_tool_v2_destroy(tool);
        wl_mark_flush();
        tt_wl_unlock();
        delete st;
        return;
    }
    st->id = next_tablet_tool_id++;
    tablet_tools.push_back(st);
    zwp_tablet_tool_v2_add_listener(tool, &tablet_tool_listener, st);
    tt_wl_unlock();
}
static void tab_seat_pad_added(void *d, struct zwp_tablet_seat_v2 *s, struct zwp_tablet_pad_v2 *pad)
{
    (void)d; (void)s;
    if (!pad) return;
    tt_wl_lock();
    zwp_tablet_pad_v2_destroy(pad);
    wl_mark_flush();
    tt_wl_unlock();
}
static const struct zwp_tablet_seat_v2_listener tablet_seat_listener = {
    tab_seat_tablet_added, tab_seat_tool_added, tab_seat_pad_added
};

void tt_wl::ensure_tablet_seat(void)
{
    if (wl.tablet_seat || !wl.tablet_mgr || !wl.seat) return;
    wl.tablet_seat = zwp_tablet_manager_v2_get_tablet_seat(wl.tablet_mgr, wl.seat);
    if (wl.tablet_seat) zwp_tablet_seat_v2_add_listener(wl.tablet_seat, &tablet_seat_listener, NULL);
    wl_mark_flush();
}
void tt_wl::touch_tablet_forget(struct tt_wl_window *ww)
{
    for (wl_touch_slot &s : touch_slots) if (s.ww == ww) s.ww = NULL;
    for (wl_tablet_tool_state *st : tablet_tools) if (st->ww == ww) { st->ww = NULL; st->in_range = false; st->in_contact = false; }
}

/* Test hook (TITANIA_TEST_HOOKS=1): H15A-7 wayland_input warp_send/constraint/text_input NULL proxy guards. */
int tt_wl_h15a_input_test(HWND h)
{
    tt_window *w = tt_window_get(h);
    struct tt_wl_window *ww = w ? __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) : NULL;
    if (!ww || !ww->surface) return 0;
    int ok = 1;
    tt_wl_lock();
    tt_wl_h15a_fail_proxy = true;
    /* warp_send: must return false without pushing to pw.fifo or incrementing pw.pending */
    struct wp_pointer_warp_v1 *saved_mgr = pw.mgr;
    struct wl_pointer *saved_ptr = wl.pointer;
    struct tt_wl_window *saved_pf = wl.pointer_focus;
    uint32_t saved_ps = wl.pointer_serial;
    bool saved_shown = ww->shown, saved_cfg = ww->configured;
    if (!pw.mgr) pw.mgr = (struct wp_pointer_warp_v1 *)(uintptr_t)0x1;
    if (!wl.pointer) wl.pointer = (struct wl_pointer *)(uintptr_t)0x1;
    size_t fifo_before = pw.fifo.size();
    int pend_before = __atomic_load_n(&pw.pending, __ATOMIC_ACQUIRE);
    wl.pointer_focus = ww;
    wl.pointer_serial = 1;
    ww->shown = true; ww->configured = true; sync_shown_state_locked(ww);
    bool ws = warp_send(ww, 10, 10);
    if (ws || pw.fifo.size() != fifo_before || __atomic_load_n(&pw.pending, __ATOMIC_ACQUIRE) != pend_before)
        ok = 0;
    pw.mgr = saved_mgr;
    wl.pointer = saved_ptr;
    wl.pointer_focus = saved_pf;
    wl.pointer_serial = saved_ps;
    ww->shown = saved_shown; ww->configured = saved_cfg; sync_shown_state_locked(ww);
    tt_wl_h15a_fail_proxy = false;
    /* update_constraint with NULL wl.compositor + has_rgn must not crash */
    if (wl.constraints && wl.pointer) {
        struct wl_compositor *saved_comp = wl.compositor;
        struct tt_wl_window *saved_cw = wl.confine_ww;
        struct tt_wl_window *saved_kf = wl.keyboard_focus;
        bool saved_cr = wl.confine_has_rect;
        int saved_rect[4];
        memcpy(saved_rect, wl.confine_rect, sizeof saved_rect);
        wl.compositor = NULL;
        wl.keyboard_focus = ww;
        wl.confine_ww = ww;
        wl.confine_has_rect = true;
        wl.confine_rect[0] = 0; wl.confine_rect[1] = 0; wl.confine_rect[2] = 32; wl.confine_rect[3] = 32;
        tt_wl_unlock();
        update_constraint();
        tt_wl_lock();
        if (wl.confined != NULL) ok = 0;
        wl.compositor = saved_comp;
        wl.confine_ww = saved_cw;
        wl.keyboard_focus = saved_kf;
        wl.confine_has_rect = saved_cr;
        memcpy(wl.confine_rect, saved_rect, sizeof saved_rect);
    }
    tt_wl_unlock();
    return ok;
}
/* Test hook (TITANIA_TEST_HOOKS=1): H18A-9 touch_slots accepts >32 contacts. */
int tt_wl_test_h18a_input(tt_window *w)
{
    if (!w) return 0;
    struct tt_wl_window tmp = {};
    tmp.win = w;
    tmp.surf_w = 100; tmp.surf_h = 100; tmp.app_w = 100; tmp.app_h = 100;
    tt_wl_lock();
    auto saved = touch_slots;
    touch_slots.clear();
    tt_wl_unlock();
    /* Pass a fake surface via wl_proxy? Instead, test directly by pushing via touch_down only if surface_window works;
     * since surface_window calls wl_surface_get_user_data, create a socketpair wl_surface proxy just like popup test. */
    int ok = 0;
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0) {
        struct wl_display *dpy = wl_display_connect_to_fd(sv[0]);
        if (dpy) {
            struct wl_registry *reg = wl_display_get_registry(dpy);
            auto *comp = (struct wl_compositor *)wl_registry_bind(reg, 1, &wl_compositor_interface, 4);
            struct wl_surface *s = comp ? wl_compositor_create_surface(comp) : NULL;
            if (s) {
                wl_surface_set_user_data(s, &tmp);
                for (int i = 0; i < 40; i++)
                    touch_down(NULL, NULL, (uint32_t)(i + 1), 0, s, 100 + i, wl_fixed_from_int(i), wl_fixed_from_int(i));
                tt_wl_lock();
                if (touch_slots.size() == 40) ok = 0x10;
                tt_wl_unlock();
                wl_surface_destroy(s);
            }
            if (comp) wl_compositor_destroy(comp);
            if (reg) wl_registry_destroy(reg);
            wl_display_disconnect(dpy);
        } else {
            close(sv[0]);
        }
        close(sv[1]);
    }
    tt_wl_lock();
    touch_slots = std::move(saved);
    tt_wl_unlock();
    return ok;
}
/* Test hook (TITANIA_TEST_HOOKS=1): Hunt 24 P1-1 (grabbing popup open/close key reconcile)
 * and P1-2 (destroyed-surface ptr_leave releases stuck mouse buttons). Works headless. */
int tt_wl_test_h24_input(tt_window *w)
{
    if (!w) return 0;
    typedef SHORT (WINAPI *gaks_t)(int);
    auto gaks = (gaks_t)TT_CACHED_FN("user32", "GetAsyncKeyState");
    if (!gaks) return 0;
    int bits = 0;
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) return 0;
    struct wl_display *dpy = wl_display_connect_to_fd(sv[0]);
    if (!dpy) { close(sv[0]); close(sv[1]); return 0; }
    struct wl_registry *reg = wl_display_get_registry(dpy);
    auto *comp = (struct wl_compositor *)wl_registry_bind(reg, 1, &wl_compositor_interface, 4);
    struct wl_surface *s_top = comp ? wl_compositor_create_surface(comp) : NULL;
    struct wl_surface *s_pop = comp ? wl_compositor_create_surface(comp) : NULL;
    if (s_top && s_pop) {
        struct tt_wl_window top = {}, pop = {};
        top.win = w; top.shown = true; top.surf_w = top.app_w = 100; top.surf_h = top.app_h = 100; top.surface = s_top;
        pop.win = w; pop.shown = true; pop.is_popup = true; pop.parent = &top; pop.surface = s_pop;
        wl_surface_set_user_data(s_top, &top);
        wl_surface_set_user_data(s_pop, &pop);

        tt_wl_lock();
        auto *saved_pf = wl.pointer_focus; uint32_t saved_ps = wl.pointer_serial; int saved_bd = wl.buttons_down;
        auto *saved_gw = wl.grab_ww; bool saved_gl = wl.grab_left;
        auto *saved_kf = wl.keyboard_focus; bool saved_fa = wl.focus_away;
        auto *saved_hl = held_leave; bool saved_hd = held_dead;
        int saved_ng = ngrab; bool saved_kga = keyboard_grabbed_away;
        wl.grab_ww = NULL; wl.buttons_down = 0;
        tt_wl_unlock();

        /* Bit 0 (P1-2): ptr_leave with destroyed surface (NULL) while button is held clears VK_LBUTTON */
        ptr_enter(NULL, NULL, 1, s_top, wl_fixed_from_int(10), wl_fixed_from_int(10));
        ptr_button(NULL, NULL, 2, 0, 0x110u /* BTN_LEFT */, WL_POINTER_BUTTON_STATE_PRESSED);
        bool was_down = (gaks(0x01 /* VK_LBUTTON */) & 0x8000) != 0;
        ptr_leave(NULL, NULL, 3, NULL);
        tt_wl_lock();
        int bd_after = wl.buttons_down;
        tt_wl_unlock();
        bool still_down = (gaks(0x01 /* VK_LBUTTON */) & 0x8000) != 0;
        if (was_down && bd_after == 0 && !still_down) bits |= 0x01;

        /* Bit 1 (P1-1 enter): grabbing popup kb_enter reconciles released/newly-held keys */
        struct wl_array empty, popup_keys, back_keys;
        wl_array_init(&empty); wl_array_init(&popup_keys); wl_array_init(&back_keys);
        kb_enter(NULL, NULL, 10, s_top, &empty);
        uint32_t init_k[2] = { 30u /* KEY_A */, 48u /* KEY_B */ };
        tt_user_on_focus_keys(w, init_k, 2);
        bool ab_down = (gaks('A') & 0x8000) && (gaks('B') & 0x8000);
        tt_wl_lock(); ngrab++; tt_wl_unlock();
        kb_leave(NULL, NULL, 11, s_top);
        if (auto *p = (uint32_t *)wl_array_add(&popup_keys, sizeof(uint32_t) * 2)) { p[0] = 48u /* KEY_B */; p[1] = 46u /* KEY_C */; }
        kb_enter(NULL, NULL, 12, s_pop, &popup_keys);
        if (ab_down && !(gaks('A') & 0x8000) && (gaks('B') & 0x8000) && (gaks('C') & 0x8000)) bits |= 0x02;

        /* Bit 2 (P1-1 back): dismissing grabbing popup and returning to owner reconciles keys */
        kb_leave(NULL, NULL, 13, s_pop);
        tt_wl_lock(); ngrab--; tt_wl_unlock();
        if (auto *p = (uint32_t *)wl_array_add(&back_keys, sizeof(uint32_t))) *p = 32u /* KEY_D */;
        kb_enter(NULL, NULL, 14, s_top, &back_keys);
        if (!(gaks('B') & 0x8000) && !(gaks('C') & 0x8000) && (gaks('D') & 0x8000)) bits |= 0x04;

        tt_user_on_keys_lost(w, NULL, 0);
        wl_array_release(&empty); wl_array_release(&popup_keys); wl_array_release(&back_keys);

        tt_wl_lock();
        wl.pointer_focus = saved_pf; wl.pointer_serial = saved_ps; wl.buttons_down = saved_bd;
        wl.grab_ww = saved_gw; wl.grab_left = saved_gl;
        wl.keyboard_focus = saved_kf; wl.focus_away = saved_fa;
        held_leave = saved_hl; held_dead = saved_hd;
        ngrab = saved_ng; keyboard_grabbed_away = saved_kga;
        tt_wl_unlock();
    }
    if (s_pop) wl_surface_destroy(s_pop);
    if (s_top) wl_surface_destroy(s_top);
    if (comp) wl_compositor_destroy(comp);
    if (reg) wl_registry_destroy(reg);
    wl_display_disconnect(dpy);
    close(sv[1]);
    return bits;
}



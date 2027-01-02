/* wayland_surface.cpp: the shm background buffer, keyboard-shortcuts-inhibit, xdg-toplevel-icon, owned windows (xdg parent, xdg-dialog), attention, the xdg shell (split from wayland.cpp) */
#include "wayland_internal.h"
#include "user_focus.h"
#include "gamma.h"
#include "util/keep_errno.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include <cmath>
#include <new>

static inline int clamp_i32_d(double v, int lo, int hi)
{
    if (std::isnan(v) || v <= (double)lo) return lo;
    if (v >= (double)hi) return hi;
    return (int)v;
}

/* ------------------------------------------------------------------ shm background buffer */

/* Allocate and fill a solid-color SHM memfd off tt_wl_lock() (no Wayland state touched). */
static int solid_buffer_make_fd(uint32_t argb, int w, int h, int *stride_out, size_t *size_out)
{
    if (w <= 0 || h <= 0) return -1;
    tt::KeepErrno ke;
    if (w == 1 && h == 1) {
        /* 1x1 viewport background: pwrite avoids mmap/munmap TLB shootdowns. */
        int fd = memfd_create("titania-bg", MFD_CLOEXEC);
        if (fd < 0) return -1;
        ssize_t wr;
        do { wr = pwrite(fd, &argb, 4, 0); } while (wr < 0 && errno == EINTR);
        if (wr != 4) { close(fd); return -1; }
        *stride_out = 4;
        *size_out = 4;
        return fd;
    }
    size_t stride_sz = 0, size = 0;
    if (!tt::checked_mul((size_t)w, (size_t)4u, &stride_sz) || stride_sz > (size_t)INT32_MAX ||
        !tt::checked_mul(stride_sz, (size_t)h, &size) || size > (size_t)INT32_MAX)
        return -1;
    int fd = memfd_create("titania-bg", MFD_CLOEXEC);
    if (fd < 0 || !tt_fd_fill(fd, size)) { if (fd >= 0) close(fd); return -1; }
    uint32_t *px = ((uint32_t *)mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
    if (px == MAP_FAILED) { close(fd); return -1; }
    for (size_t i = 0, n = (size_t)w * (size_t)h; i < n; i++) px[i] = argb;
    munmap(px, size);
    *stride_out = (int)stride_sz;
    *size_out = size;
    return fd;
}

/* Under tt_wl_lock(): bind an already-filled memfd into a wl_buffer; always closes fd. */
static struct wl_buffer *solid_buffer_bind_locked(int fd, uint32_t argb, int w, int h, int stride, size_t size)
{
    if (fd < 0) return NULL;
    struct wl_shm_pool *pool = wl.shm ? wl_shm_create_pool(wl.shm, fd, (int32_t)size) : NULL;
    struct wl_buffer *b = pool ? wl_shm_pool_create_buffer(pool, 0, w, h, stride, argb >> 24 == 0xFF ? WL_SHM_FORMAT_XRGB8888 : WL_SHM_FORMAT_ARGB8888) : NULL;
    if (pool) wl_shm_pool_destroy(pool);
    { tt::KeepErrno ke; close(fd); }
    return b;
}

/* Single-slot staging cache for a non-viewporter solid background memfd prepared off tt_wl_lock(). */
static struct { int fd = -1; uint32_t fill = 0; int w = 0, h = 0, stride = 0; size_t size = 0; } bg_stage;
static uint32_t background_fill(const struct tt_wl_window *ww);
static bool fullscreen_content_bars(const struct tt_wl_window *ww);

/* Declare the opaque region whenever buffers switch between XRGB and ARGB: compositors (Weston)
 * recompute a surface's opacity only when its size or opaque region changes, so an ARGB buffer
 * replacing an opaque one of the same size would otherwise keep being drawn opaque. */
static void declare_opaque(struct tt_wl_window *ww, bool alpha)
{
    int want = alpha ? 0 : 1;
    if (ww->opaque_state == want || !ww->surface) return;
    if (alpha) {
        int prev = ww->opaque_state;
        ww->opaque_state = want;
        if (prev > 0) {
            ww->opaque_decls++;
            wl_surface_set_opaque_region(ww->surface, NULL);
        }
        return;
    }
    struct wl_region *r = wl.compositor ? wl_compositor_create_region(wl.compositor) : NULL;
    if (!r) return;
    ww->opaque_state = want;
    ww->opaque_decls++;
    wl_region_add(r, 0, 0, INT32_MAX, INT32_MAX);
    wl_surface_set_opaque_region(ww->surface, r);
    wl_region_destroy(r);
}

static void managed_buf_release(void *d, struct wl_buffer *b)
{
    (void)b;
    tt_wl_buf *mb = (tt_wl_buf *)d;
    bool destroyed = false;
    tt_wl_lock();
    if (mb->busy > 0) mb->busy--;
    if (mb->retired && mb->busy == 0) {
        wl_buffer_destroy(mb->b);
        delete mb;
        destroyed = true;
    }
    tt_wl_unlock();
    if (destroyed) flush();
}
static const struct wl_buffer_listener managed_buf_listener = { managed_buf_release };

struct tt_wl_buf *tt_wl::buf_wrap(struct wl_buffer *b)
{
    if (!b) return NULL;
    tt_wl_buf *mb = new (std::nothrow) tt_wl_buf{ b, 0, false };
    if (!mb) { wl_buffer_destroy(b); return NULL; }
    wl_buffer_add_listener(b, &managed_buf_listener, mb);
    return mb;
}
void tt_wl::buf_retire(struct tt_wl_buf *mb)
{
    if (!mb) return;
    mb->retired = true;
    if (mb->busy == 0) {
        wl_buffer_destroy(mb->b);
        delete mb;
    }
}

static inline void fast_px_copy(void *dst, const void *src, size_t nbytes)
{
#ifdef __i386__
    /* GCC -m32 expands memcpy() inline to rep movsb, which is ~2x slower than glibc's
     * SIMD memmove() IFUNC on large (>256 KiB) surface copies. */
    memmove(dst, src, nbytes);
#else
    memcpy(dst, src, nbytes);
#endif
}
static void apply_alpha_modifier(struct tt_wl_window *ww);
static int pick_free_gdi_locked(struct tt_wl_window *ww, int w, int h, bool want_alpha, bool may_unlock = false);
static bool drain_pend_unlock(struct tt_wl_window *ww, tt_wl_window::gdi_buf *g);

/* Reusable malloc()-backed staging pool for ww->pend so bursts that outpace wl_buffer.release
 * avoid cross-thread mmap/munmap TLB shootdowns (especially on i386) and never call free() under tt_wl_lock().
 * Pointers remain plain malloc() allocations so external destroy paths (free(ww->pend)) work unchanged.
 * Dynamic byte budget scales with incoming frame size (no artificial resolution cap for 1080p/1440p/4K/8K). */
static constexpr int PEND_POOL_SLOTS = 16;
static constexpr size_t PEND_POOL_MIN_BUDGET = 64u * 1024u * 1024u;
struct pend_pool_entry { uint32_t *px; size_t bytes; };
static pthread_mutex_t pend_pool_mu = PTHREAD_MUTEX_INITIALIZER;
static pend_pool_entry pend_pool[PEND_POOL_SLOTS];
static int pend_pool_n;
static size_t pend_pool_bytes;
struct pend_tls_slot {
    uint32_t *px = nullptr;
    size_t bytes = 0;
    ~pend_tls_slot() { free(px); }
};
static thread_local pend_tls_slot g_pend_tls;

static inline size_t pend_pool_budget(size_t bytes)
{
    size_t dyn = bytes <= (SIZE_MAX / 4u) ? bytes * 4u : SIZE_MAX;
    return dyn > PEND_POOL_MIN_BUDGET ? dyn : PEND_POOL_MIN_BUDGET;
}

static uint32_t *pend_alloc(size_t bytes)
{
    if (!bytes) return nullptr;
    if (g_pend_tls.px && g_pend_tls.bytes == bytes) {
        uint32_t *p = g_pend_tls.px;
        g_pend_tls.px = nullptr;
        g_pend_tls.bytes = 0;
        return p;
    }
    uint32_t *hit = nullptr;
    {
        tt::SysvScopedLock l(pend_pool_mu);
        for (int i = pend_pool_n - 1; i >= 0; i--) {
            if (pend_pool[i].bytes == bytes) {
                hit = pend_pool[i].px;
                pend_pool_bytes -= bytes;
                --pend_pool_n;
                if (i < pend_pool_n)
                    memmove(&pend_pool[i], &pend_pool[i + 1], (size_t)(pend_pool_n - i) * sizeof(pend_pool[0]));
                break;
            }
        }
    }
    return hit ? hit : (uint32_t *)malloc(bytes);
}
static void pend_free(uint32_t *px, size_t bytes)
{
    if (!px) return;
    if (!bytes) { free(px); return; }
    if (!g_pend_tls.px) {
        g_pend_tls.px = px;
        g_pend_tls.bytes = bytes;
        return;
    }
    if (g_pend_tls.bytes != bytes) {
        uint32_t *old_px = g_pend_tls.px;
        size_t old_bytes = g_pend_tls.bytes;
        g_pend_tls.px = px;
        g_pend_tls.bytes = bytes;
        px = old_px;
        bytes = old_bytes;
    }
    uint32_t *evicted[PEND_POOL_SLOTS];
    int evict_n = 0;
    {
        tt::SysvScopedLock l(pend_pool_mu);
        size_t budget = pend_pool_budget(bytes);
        while (pend_pool_n >= PEND_POOL_SLOTS ||
               (pend_pool_n > 0 && (bytes > budget || pend_pool_bytes > budget - bytes))) {
            evicted[evict_n++] = pend_pool[0].px;
            pend_pool_bytes -= pend_pool[0].bytes;
            --pend_pool_n;
            if (pend_pool_n > 0)
                memmove(&pend_pool[0], &pend_pool[1], (size_t)pend_pool_n * sizeof(pend_pool[0]));
        }
        pend_pool[pend_pool_n++] = { px, bytes };
        pend_pool_bytes += bytes;
    }
    for (int i = 0; i < evict_n; i++) free(evicted[i]);
}
static void send_full_damage(struct wl_surface *s)
{
    if (wl_surface_get_version(s) >= 4) wl_surface_damage_buffer(s, 0, 0, INT32_MAX, INT32_MAX);
    else wl_surface_damage(s, 0, 0, INT32_MAX, INT32_MAX);
}
static void prepare_solid_bg_locked(struct tt_wl_window *ww)
{
    if (wl.viewporter || !wl.shm || !ww->surface || ww->surf_w <= 0 || ww->surf_h <= 0) return;
    if (ww->gdi_last >= 0 && ww->gdi[ww->gdi_last].b && ww->gdi[ww->gdi_last].valid && !ww->gdi[ww->gdi_last].retired &&
        !(fullscreen_content_bars(ww) && ww->gdi[ww->gdi_last].alpha) &&
        ww->gdi[ww->gdi_last].w == ww->surf_w && ww->gdi[ww->gdi_last].h == ww->surf_h)
        return;
    uint32_t fill = background_fill(ww);
    int bw = ww->surf_w, bh = ww->surf_h;
    if (ww->bg && ww->attached_buf == ww->bg->b && ww->bg_fill == fill &&
        ww->attached_surf_w == bw && ww->attached_surf_h == bh)
        return;
    if (bg_stage.fd >= 0 && bg_stage.fill == fill && bg_stage.w == bw && bg_stage.h == bh) return;
    int stride = 0;
    size_t size = 0;
    tt_wl_unlock();
    int fd = solid_buffer_make_fd(fill, bw, bh, &stride, &size);
    tt_wl_lock();
    if (fd < 0) return;
    int old_fd = bg_stage.fd;
    bg_stage = { fd, fill, bw, bh, stride, size };
    if (old_fd >= 0) { tt::KeepErrno ke; close(old_fd); }
}
void tt_wl::prepare_background_locked(struct tt_wl_window *ww)
{
    if (!ww->surface) return;
    if (ww->gdi_last < 0) { prepare_solid_bg_locked(ww); return; }
    tt_wl_window::gdi_buf *g = &ww->gdi[ww->gdi_last];
    if (!g->b || !g->valid || g->writing || g->retired) { prepare_solid_bg_locked(ww); return; }
    if (g->busy == 0 || ww->attached_buf == g->b) { prepare_solid_bg_locked(ww); return; }
    /* Surface was detached/replaced before compositor released g->b: clone into a free slot
     * with tt_wl_lock() dropped across memfd/fill/mmap and the pixel copy, before any protocol ack/commit. */
    int src_idx = ww->gdi_last;
    int gw = g->w, gh = g->h;
    bool ga = g->alpha;
    uint32_t *src_px = g->px;
    struct wl_surface *orig_surf = ww->surface;
    g->writing = true;
    int copy_idx = pick_free_gdi_locked(ww, gw, gh, ga, true);
    if (!ww->surface || ww->surface != orig_surf || g->retired || ww->gdi_last != src_idx || g->busy == 0 || ww->attached_buf == g->b) {
        g->writing = false;
        if (g->retired && g->busy == 0) { gdi_buf_free(g); wl_mark_flush(); }
        if (copy_idx >= 0 && !ww->surface && !ww->win) { gdi_buf_free(&ww->gdi[copy_idx]); wl_mark_flush(); }
        if (!g->retired && g->busy == 0 && ww->pend) {
            if (drain_pend_unlock(ww, g)) flush();
            tt_wl_lock();
        }
        return;
    }
    if (copy_idx >= 0) {
        tt_wl_window::gdi_buf *ng = &ww->gdi[copy_idx];
        ng->writing = true;
        ng->valid = false;
        ng->dirty.full = true;
        ng->dirty.count = 0;
        uint32_t *dst_px = ng->px;
        size_t bytes = (size_t)gw * (size_t)gh * 4;
        tt_wl_unlock();
        fast_px_copy(dst_px, src_px, bytes);
        tt_wl_lock();
        g->writing = false;
        ng->writing = false;
        if (g->retired && g->busy == 0) { gdi_buf_free(g); wl_mark_flush(); }
        if (ng->retired) {
            if (ng->busy == 0) { gdi_buf_free(ng); wl_mark_flush(); }
            return;
        }
        if (ww->surface == orig_surf && ww->gdi_last == src_idx && !g->retired && g->valid) {
            ng->valid = g->valid;
            ng->compose_gen = g->compose_gen;
            ng->dirty = g->dirty;
            ww->gdi_last = copy_idx;
        }
        if (!g->retired && g->busy == 0 && ww->pend) {
            if (drain_pend_unlock(ww, g)) flush();
            tt_wl_lock();
        }
        return;
    }
    g->writing = false;
    if (g->retired && g->busy == 0) { gdi_buf_free(g); wl_mark_flush(); }
    else if (!g->retired && g->busy == 0 && ww->pend) {
        if (drain_pend_unlock(ww, g)) flush();
        tt_wl_lock();
    }
}
/* Keep xdg_surface window geometry explicitly pinned to (0, 0, surf_w, surf_h) once a buffer is attached:
 * without it, xdg-shell uses the bounding box of the toplevel and all its desync subsurfaces (Vulkan/GL
 * swapchains, child viewports), so a momentarily oversized subsurface during fullscreen/maximize transitions
 * triggers XDG_WM_BASE_ERROR_INVALID_SURFACE_STATE (protocol error 4) on Weston. */
static void sync_window_geometry(struct tt_wl_window *ww)
{
    if (!ww->xdg || !ww->surface || !ww->attached_buf || ww->surf_w <= 0 || ww->surf_h <= 0) return;
    if (ww->geom_w == ww->surf_w && ww->geom_h == ww->surf_h) return;
    xdg_surface_set_window_geometry(ww->xdg, 0, 0, ww->surf_w, ww->surf_h);
    ww->geom_w = ww->surf_w;
    ww->geom_h = ww->surf_h;
}
extern bool tt_window_hidden_layer(tt_window *w, bool parent_none, pixman_region32_t *layers);   /* user32_ext.cpp */
/* the window itself does not show, and nothing on it does or did */
static bool nothing_shows(const struct tt_wl_window *ww)
{
    return ww->gdi_last < 0 && ww->win && tt_window_hidden_layer(ww->win, false, NULL) && !(ww->c_clip_on && pixman_region32_not_empty((pixman_region32_t *)&ww->c_clip));
}
/* the bars beside aspect-fit content (compute_placement) of a fullscreen window stay black; 1: its rounding */
static bool fullscreen_bars(const struct tt_wl_window *ww)
{
    return ww->cfg_fullscreen && (ww->surf_w - ww->vk_w > 1 || ww->surf_h - ww->vk_h > 1);
}
static bool fullscreen_content_bars(const struct tt_wl_window *ww)
{
    return fullscreen_bars(ww) && (ww->local_presenters > 0 || ww->remote_content || ww->gl_children);
}
/* The colour (premultiplied ARGB) of a surface nothing was drawn on. Windows shows nothing of a layered window before
 * its first UpdateLayeredWindow or SetLayeredWindowAttributes (bug: a splash screen was black until then) */
static uint32_t background_fill(const struct tt_wl_window *ww)
{
    bool bars = fullscreen_bars(ww);
    if (!bars && (tt_window_is_unredirected_layered(ww->win) || (ww->win && (ww->win->exstyle & 0x00200000u /* WS_EX_NOREDIRECTIONBITMAP */)))) return 0;
    /* Unpainted composited or embedded-host popups/layers (e.g. Steam CEF dropdowns & tray menu) stay
     * transparent until their child subsurface attaches, avoiding transient black boxes on fast show/hide. */
    if (!bars && (ww->is_popup || ww->is_layer) && ww->gdi_last < 0 &&
        ((ww->win && (ww->win->exstyle & 0x02000000u /* WS_EX_COMPOSITED */)) || embeds_has(ww->surface)))
        return 0;
    /* glass that nothing was drawn on shows what is behind it (1) or the frame colour (2), except fullscreen bars */
    if (!bars && ww->c_pixel_alpha == 1 && ww->vk_opaque_state != 1) return 0;
    if (!bars && ww->c_pixel_alpha == 2 && ww->vk_opaque_state != 1) {
        uint32_t ca = wl.alpha_mgr ? 255u : (uint32_t)ww->c_alpha;
        uint32_t r = (((ww->c_frame >> 16) & 0xFFu) * ca + 127u) / 255u;
        uint32_t g = (((ww->c_frame >> 8) & 0xFFu) * ca + 127u) / 255u;
        uint32_t b = ((ww->c_frame & 0xFFu) * ca + 127u) / 255u;
        return (ca << 24) | (r << 16) | (g << 8) | b;
    }
    return (wl.alpha_mgr ? 255u : (uint32_t)ww->c_alpha) << 24;   /* (else apply_alpha_modifier does the constant alpha) */
}
static void attach_background_buf(struct tt_wl_window *ww, bool allow_unlock)
{
    if (!ww->surface || ww->surf_w <= 0 || ww->surf_h <= 0) return;
    if (ww->gdi_last >= 0 && ww->gdi[ww->gdi_last].b && ww->gdi[ww->gdi_last].valid && !ww->gdi[ww->gdi_last].retired &&
        !(fullscreen_content_bars(ww) && ww->gdi[ww->gdi_last].alpha) &&
        (ww->viewport || (ww->gdi[ww->gdi_last].w == ww->surf_w && ww->gdi[ww->gdi_last].h == ww->surf_h))) {   /* what GDI drew last, scaled to the surface */
        tt_wl_window::gdi_buf *g = &ww->gdi[ww->gdi_last];
        if (g->writing) {
            if (ww->attached_buf) {
                if (ww->viewport) wp_viewport_set_destination(ww->viewport, ww->surf_w, ww->surf_h);
                ww->attached_surf_w = ww->surf_w;
                ww->attached_surf_h = ww->surf_h;
                return;
            }
            g = NULL;
        } else if (ww->attached_buf == g->b && (g->busy > 0 || (ww->attached_compose_gen == g->compose_gen && !ww->gdi_deferred))) {
            /* Never re-attach an already-busy or unchanged committed wl_buffer: refcounting compositors only emit
             * wl_buffer.release on 1->0, and re-attaching an unchanged buffer emits spurious parent damage. */
            declare_opaque(ww, g->alpha);
            apply_alpha_modifier(ww);
            if (ww->viewport && (ww->attached_surf_w != ww->surf_w || ww->attached_surf_h != ww->surf_h))
                wp_viewport_set_destination(ww->viewport, ww->surf_w, ww->surf_h);
            ww->attached_surf_w = ww->surf_w;
            ww->attached_surf_h = ww->surf_h;
            return;
        } else if (g->busy > 0) {
            if (ww->attached_buf) {
                if (ww->viewport && (ww->attached_surf_w != ww->surf_w || ww->attached_surf_h != ww->surf_h))
                    wp_viewport_set_destination(ww->viewport, ww->surf_w, ww->surf_h);
                ww->attached_surf_w = ww->surf_w;
                ww->attached_surf_h = ww->surf_h;
                return;
            }
            g = NULL;
        }
        if (g) {
            declare_opaque(ww, g->alpha);
            apply_alpha_modifier(ww);
            g->busy++;
            ww->gdi_deferred = false;
            wl_surface_attach(ww->surface, g->b, 0, 0);
            __atomic_store_n(&ww->attached_buf, g->b, __ATOMIC_RELEASE);
            ww->attached_surf_w = ww->surf_w;
            ww->attached_surf_h = ww->surf_h;
            ww->attached_compose_gen = g->compose_gen;
            if (ww->viewport) wp_viewport_set_destination(ww->viewport, ww->surf_w, ww->surf_h);
            send_full_damage(ww->surface);
            return;
        }
    }
    uint32_t fill = background_fill(ww);
    if (wl.viewporter) {
        declare_opaque(ww, fill >> 24 != 0xFF);
        apply_alpha_modifier(ww);
        bool same = ww->bg && ww->bg_fill == fill, attached = ww->bg && ww->attached_buf == ww->bg->b;
        if (same && attached) {
            if (ww->viewport && (ww->attached_surf_w != ww->surf_w || ww->attached_surf_h != ww->surf_h)) {
                wp_viewport_set_destination(ww->viewport, ww->surf_w, ww->surf_h);
                ww->attached_surf_w = ww->surf_w;
                ww->attached_surf_h = ww->surf_h;
            }
            return;
        }
        if (ww->bg && (!same || ww->bg->busy > 0)) {
            if (attached) __atomic_store_n(&ww->attached_buf, (struct wl_buffer *)NULL, __ATOMIC_RELEASE);
            buf_retire(ww->bg);
            ww->bg = NULL;
        }
        if (!ww->bg) {
            int stride = 0;
            size_t size = 0;
            int fd = wl.shm ? solid_buffer_make_fd(fill, 1, 1, &stride, &size) : -1;
            ww->bg = buf_wrap(solid_buffer_bind_locked(fd, fill, 1, 1, stride, size));
        }
        if (!ww->bg) return;
        ww->bg_fill = fill;
        ww->bg->busy++;
        wl_surface_attach(ww->surface, ww->bg->b, 0, 0);
        __atomic_store_n(&ww->attached_buf, ww->bg->b, __ATOMIC_RELEASE);
        ww->attached_surf_w = ww->surf_w;
        ww->attached_surf_h = ww->surf_h;
        if (ww->viewport) wp_viewport_set_destination(ww->viewport, ww->surf_w, ww->surf_h);
    } else {
        int bw = ww->surf_w, bh = ww->surf_h;
        if (ww->bg && ww->attached_buf == ww->bg->b && ww->bg_fill == fill &&
            ww->attached_surf_w == bw && ww->attached_surf_h == bh) {
            declare_opaque(ww, fill >> 24 != 0xFF);
            apply_alpha_modifier(ww);
            return;
        }
        if (!wl.shm) return;
        int fd = -1, stride = 0;
        size_t size = 0;
        if (bg_stage.fd >= 0 && bg_stage.fill == fill && bg_stage.w == bw && bg_stage.h == bh) {
            fd = bg_stage.fd; stride = bg_stage.stride; size = bg_stage.size;
            bg_stage.fd = -1;
        } else if (allow_unlock) {
            struct wl_surface *orig_surf = ww->surface;
            struct xdg_surface *orig_xdg = ww->xdg;
            struct zwlr_layer_surface_v1 *orig_layer = ww->layer_surf;
            struct wl_subsurface *orig_sub = ww->sub;
            bool orig_shown = ww->shown;
            bool orig_cfg = ww->configured;
            for (int tries = 0; tries < 2; tries++) {
                tt_wl_unlock();
                int tmp_fd = solid_buffer_make_fd(fill, bw, bh, &stride, &size);
                tt_wl_lock();
                if (tmp_fd < 0) return;
                if (!ww->surface || ww->surface != orig_surf || ww->xdg != orig_xdg ||
                    ww->layer_surf != orig_layer || ww->sub != orig_sub ||
                    ww->shown != orig_shown || ww->configured != orig_cfg ||
                    !wl.shm || ww->surf_w <= 0 || ww->surf_h <= 0) {
                    tt::KeepErrno ke;
                    close(tmp_fd);
                    return;
                }
                uint32_t cur_fill = background_fill(ww);
                if (ww->surf_w == bw && ww->surf_h == bh && cur_fill == fill) {
                    fd = tmp_fd;
                    break;
                }
                { tt::KeepErrno ke; close(tmp_fd); }
                bw = ww->surf_w; bh = ww->surf_h; fill = cur_fill;
            }
            if (fd < 0) return;
        } else {
            fd = solid_buffer_make_fd(fill, bw, bh, &stride, &size);
            if (fd < 0) return;
        }
        struct tt_wl_buf *nb = buf_wrap(solid_buffer_bind_locked(fd, fill, bw, bh, stride, size));
        if (!nb) return;
        declare_opaque(ww, fill >> 24 != 0xFF);
        apply_alpha_modifier(ww);
        if (ww->bg && ww->attached_buf == ww->bg->b) __atomic_store_n(&ww->attached_buf, (struct wl_buffer *)NULL, __ATOMIC_RELEASE);
        buf_retire(ww->bg);
        ww->bg = nb;
        ww->bg_fill = fill;
        ww->bg->busy++;
        wl_surface_attach(ww->surface, ww->bg->b, 0, 0);
        __atomic_store_n(&ww->attached_buf, ww->bg->b, __ATOMIC_RELEASE);
        ww->attached_surf_w = bw;
        ww->attached_surf_h = bh;
    }
    send_full_damage(ww->surface);
}
static void attach_background_impl(struct tt_wl_window *ww, bool allow_unlock)
{
    attach_background_buf(ww, allow_unlock);
    sync_window_geometry(ww);
}
void tt_wl::attach_background(struct tt_wl_window *ww)
{
    attach_background_impl(ww, false);
}

/* GDI window content: copied into one of three shm buffers (a free one: the compositor releases
 * them) and committed with its damage */
static void gdi_buf_detach_locked(tt_wl_window::gdi_buf *g, void **px_out, size_t *size_out)
{
    if (g->owner && g->b && g->owner->attached_buf == g->b)
        __atomic_store_n(&g->owner->attached_buf, (struct wl_buffer *)NULL, __ATOMIC_RELEASE);
    if (g->b) wl_buffer_destroy(g->b);
    *px_out = g->px;
    *size_out = g->size;
    __atomic_store_n(&g->b, (struct wl_buffer *)NULL, __ATOMIC_RELEASE);
    g->px = NULL; g->w = 0; g->h = 0; g->size = 0; g->busy = 0;
    g->alpha = false; g->writing = false; g->retired = false; g->valid = false;
    g->compose_gen = 0; g->dirty = {};
}
void tt_wl::gdi_buf_free(tt_wl_window::gdi_buf *g)
{
    void *px = NULL;
    size_t sz = 0;
    gdi_buf_detach_locked(g, &px, &sz);
    if (px) munmap(px, sz);
}
static bool gdi_buf_create(tt_wl_window::gdi_buf *g, int w, int h, bool alpha);
static bool gdi_buf_remake_locked(tt_wl_window::gdi_buf *g, int w, int h, bool alpha);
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
    if (!ww->amod) {
        ww->amod = wp_alpha_modifier_v1_get_surface(wl.alpha_mgr, ww->surface);
        if (!ww->amod) return;
        ww->amod_for = ww->surface;
    }
    wp_alpha_modifier_surface_v1_set_multiplier(ww->amod, want);
    ww->amod_sent = want;
}
struct compose_snap {
    bool alpha, c_key_on, c_clip_on;
    uint8_t c_pixel_alpha;
    uint32_t ca, c_key, c_frame, gen;
    size_t nclip;                         /* the first boxes: c_clip; the others: c_solid */
    std::vector<pixman_box32_t> boxes;
};
static inline RECT rect_clamp(RECT r, int w, int h)
{
    LONG x1 = std::max<LONG>(0, std::min<LONG>(w, r.left));
    LONG y1 = std::max<LONG>(0, std::min<LONG>(h, r.top));
    LONG x2 = std::max<LONG>(x1, std::min<LONG>(w, r.right));
    LONG y2 = std::max<LONG>(y1, std::min<LONG>(h, r.bottom));
    return { x1, y1, x2, y2 };
}
static inline bool rect_empty(const RECT &r) { return r.right <= r.left || r.bottom <= r.top; }
static inline RECT rect_union(const RECT &a, const RECT &b)
{
    return { std::min(a.left, b.left), std::min(a.top, b.top), std::max(a.right, b.right), std::max(a.bottom, b.bottom) };
}
static inline RECT rect_merge_nonempty(const RECT &a, const RECT &b)
{
    if (rect_empty(a)) return b;
    if (rect_empty(b)) return a;
    return rect_union(a, b);
}
static inline bool rects_overlap(const RECT &a, const RECT &b)
{
    return a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
}
/* Maintain pairwise-disjoint clamped dirty rectangles (coalescing overlaps) so partial copy/compose
 * visits every dirty pixel at most once without heap allocations. */
static void gdi_rects_add(tt_wl_window::gdi_rect_list &list, const RECT *r, int w, int h)
{
    if (list.full) return;
    if (!r) { list.full = true; list.count = 0; return; }
    RECT c = rect_clamp(*r, w, h);
    if (rect_empty(c)) return;
    if (c.left == 0 && c.top == 0 && c.right == w && c.bottom == h) { list.full = true; list.count = 0; return; }
    for (;;) {
        bool merged = false;
        for (int i = 0; i < list.count; i++) {
            if (rects_overlap(list.rects[i], c)) {
                c = rect_union(list.rects[i], c);
                list.rects[i] = list.rects[--list.count];
                merged = true;
                break;
            }
        }
        if (!merged) break;
    }
    if (c.left == 0 && c.top == 0 && c.right == w && c.bottom == h) { list.full = true; list.count = 0; return; }
    if (list.count < 8) {
        list.rects[list.count++] = c;
    } else {
        for (int i = 0; i < list.count; i++) c = rect_union(c, list.rects[i]);
        if (c.left == 0 && c.top == 0 && c.right == w && c.bottom == h) { list.full = true; list.count = 0; }
        else { list.rects[0] = c; list.count = 1; }
    }
}
static uint64_t gdi_rects_area(const tt_wl_window::gdi_rect_list &list, int w, int h)
{
    if (list.full) return (uint64_t)w * (uint64_t)h;
    uint64_t a = 0;
    for (int i = 0; i < list.count; i++)
        a += (uint64_t)(list.rects[i].right - list.rects[i].left) * (uint64_t)(list.rects[i].bottom - list.rects[i].top);
    return a;
}
static void snap_compose_locked(const struct tt_wl_window *ww, compose_snap &s)
{
    s.alpha = ww->composes;
    s.gen = ww->compose_gen;
    if (!s.alpha) return;   /* an ordinary window: its pixels as they are */
    s.ca = ww->c_alpha < 255 && !wl.alpha_mgr ? (uint32_t)ww->c_alpha : 255;
    s.c_key_on = ww->c_key_on;
    s.c_key = ww->c_key;
    s.c_frame = ww->c_frame;
    s.c_pixel_alpha = ww->c_pixel_alpha;
    s.c_clip_on = ww->c_clip_on;
    s.boxes.clear();
    int nclip = 0, nsolid = 0;
    pixman_box32_t *clip_bx = s.c_clip_on ? pixman_region32_rectangles((pixman_region32_t *)&ww->c_clip, &nclip) : NULL;
    pixman_box32_t *solid_bx = ww->c_solid_on ? pixman_region32_rectangles((pixman_region32_t *)&ww->c_solid, &nsolid) : NULL;
    if (nclip < 0) nclip = 0;
    if (nsolid < 0) nsolid = 0;
    size_t total = (size_t)nclip + (size_t)nsolid;
    if (total > 0 && tt::try_vec_grow(s.boxes, total)) {
        for (int i = 0; i < nclip; i++) s.boxes.push_back(clip_bx[i]);
        s.nclip = s.boxes.size();
        for (int i = 0; i < nsolid; i++) s.boxes.push_back(solid_bx[i]);
    } else {
        s.nclip = 0;
        if (total > 0) s.c_clip_on = false;
    }
}
static bool in_solid_boxes(const compose_snap &s, int x, int y)
{
    for (size_t i = s.nclip; i < s.boxes.size(); i++) {
        const pixman_box32_t &b = s.boxes[i];
        if (x >= b.x1 && x < b.x2 && y >= b.y1 && y < b.y2) return true;
    }
    return false;
}
static void compose_rect_snap(const compose_snap &s, uint32_t *px, int w, int h, int rx1, int ry1, int rx2, int ry2)
{
    if (!s.alpha) return;
    bool as_is = s.ca == 255 && s.c_pixel_alpha == 1 && !s.c_key_on && !s.c_clip_on;   /* UpdateLayeredWindow's pixels, glass */
    if (as_is && s.boxes.empty()) return;
    rx1 = std::max(0, std::min(w, rx1));
    ry1 = std::max(0, std::min(h, ry1));
    rx2 = std::max(rx1, std::min(w, rx2));
    ry2 = std::max(ry1, std::min(h, ry2));
    if (rx2 <= rx1 || ry2 <= ry1) return;
    if (!s.c_key_on) {
        for (size_t i = s.nclip; i < s.boxes.size(); i++) {
            const pixman_box32_t &b = s.boxes[i];
            for (int y = std::max<int>(ry1, b.y1); y < std::min<int>(ry2, b.y2); y++)
                for (int x = std::max<int>(rx1, b.x1); x < std::min<int>(rx2, b.x2); x++) px[(size_t)y * w + x] |= 0xFF000000u;
        }
    }
    if (as_is) return;
    int nb = (int)s.nclip;
    const pixman_box32_t *bx = s.boxes.data();
    int bi = 0;
    uint32_t fr = (s.c_frame >> 16) & 0xFFu, fg = (s.c_frame >> 8) & 0xFFu, fb = s.c_frame & 0xFFu;
    for (int y = ry1; y < ry2; y++) {
        uint32_t *row = px + (size_t)y * w;
        for (int x = rx1; x < rx2; x++) {
            uint32_t p = row[x];
            if (s.c_key_on && (p & 0xFFFFFFu) == s.c_key) {
                if (s.c_pixel_alpha == 2 && !in_solid_boxes(s, x, y)) p = 0xFF000000u | s.c_frame;
                else { row[x] = 0; continue; }
            } else if (!s.c_pixel_alpha || (s.c_key_on && s.c_pixel_alpha == 2)) {
                p |= 0xFF000000u;
            } else if (s.c_pixel_alpha == 2) {   /* over the frame colour (white, dark, caption, backdrop) */
                uint32_t u = 255u - (p >> 24);
                if (u) {
                    uint32_t r = std::min(255u, ((p >> 16) & 0xFFu) + (fr * u + 127u) / 255u);
                    uint32_t g = std::min(255u, ((p >> 8) & 0xFFu) + (fg * u + 127u) / 255u);
                    uint32_t b = std::min(255u, (p & 0xFFu) + (fb * u + 127u) / 255u);
                    p = 0xFF000000u | (r << 16) | (g << 8) | b;
                } else {
                    p |= 0xFF000000u;
                }
            }
            if (s.ca < 255) {
                uint32_t a = (p >> 24) * s.ca, r = ((p >> 16) & 0xFF) * s.ca, g = ((p >> 8) & 0xFF) * s.ca, b = (p & 0xFF) * s.ca;
                p = ((a + 127) / 255) << 24 | ((r + 127) / 255) << 16 | ((g + 127) / 255) << 8 | (b + 127) / 255;
            }
            row[x] = p;
        }
        if (s.c_clip_on) {   /* the region's bands (y-x banded rectangles): everything in [rx1, rx2) outside the spans of row y goes */
            while (bi < nb && bx[bi].y2 <= y) bi++;
            int x0 = rx1;
            for (int k = bi; k < nb && bx[k].y1 <= y; k++) {
                if (bx[k].y2 <= y) continue;
                int a = std::max(rx1, std::min(rx2, (int)bx[k].x1)), b = std::max(rx1, std::min(rx2, (int)bx[k].x2));
                if (a > x0) memset(row + x0, 0, (size_t)(a - x0) * 4);
                if (b > x0) x0 = b;
            }
            if (x0 < rx2) memset(row + x0, 0, (size_t)(rx2 - x0) * 4);
        }
    }
}
static void copy_rect_rows(uint32_t *dst, const uint32_t *src, int w, long src_pitch, int x1, int y1, int x2, int y2)
{
    if (x1 == 0 && x2 == w && src_pitch == (long)w) {
        fast_px_copy(dst + (size_t)y1 * (size_t)w, src + (size_t)y1 * (size_t)w, (size_t)(y2 - y1) * (size_t)w * 4);
        return;
    }
    size_t nbytes = (size_t)(x2 - x1) * 4;
    for (int y = y1; y < y2; y++)
        fast_px_copy(dst + (size_t)y * w + x1, src + (long)y * src_pitch + x1, nbytes);
}
/* the program's gamma ramp on what goes to the compositor (gamma.h); alpha: the colours are premultiplied */
extern unsigned tt_gamma_gen;   /* gdi_misc.cpp: bumped under gamma_lock with RELEASE */
static __attribute__((noinline)) void gamma_rects(uint32_t *px, int w, int h, bool alpha, const tt_wl_window::gdi_rect_list &list)
{
    static __thread unsigned lut_gen;
    static __thread uint8_t t[3 * 256];
    const unsigned cur = __atomic_load_n(&tt_gamma_gen, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!cur || lut_gen != cur, 0)) lut_gen = tt_gamma_table(t);
    const RECT all = { 0, 0, w, h };
    for (int i = 0; i < (list.full ? 1 : list.count); i++) {
        const RECT &r = list.full ? all : list.rects[i];
        const int y1 = std::max<int>(0, r.top), y2 = std::min<int>(h, r.bottom);
        const int x1 = std::max<int>(0, r.left), x2 = std::min<int>(w, r.right);
        for (int y = y1; y < y2; y++)
            for (int x = x1; x < x2; x++) {
                uint32_t &p = px[(size_t)y * w + x];
                const uint32_t a = alpha ? p >> 24 : 255;
                if (!a) continue;
                auto level = [&](int c) {
                    const uint32_t v = p >> (16 - 8 * c) & 255;
                    return a == 255 ? t[c * 256 + v] : (t[c * 256 + std::min(255u, (v * 255 + a / 2) / a)] * a + 127) / 255;
                };
                p = (p & 0xFF000000u) | level(0) << 16 | level(1) << 8 | level(2);
            }
    }
}
static void copy_and_compose_rects(uint32_t *dst, const uint32_t *src, int w, int h, long src_pitch, const compose_snap &cs, const tt_wl_window::gdi_rect_list &list)
{
    if (list.full) {
        copy_rect_rows(dst, src, w, src_pitch, 0, 0, w, h);
        compose_rect_snap(cs, dst, w, h, 0, 0, w, h);
        if (__builtin_expect(__atomic_load_n(&tt_gamma_on, __ATOMIC_ACQUIRE), 0)) gamma_rects(dst, w, h, cs.alpha, list);
        return;
    }
    for (int i = 0; i < list.count; i++) {
        const RECT &r = list.rects[i];
        if (r.right <= r.left || r.bottom <= r.top) continue;
        copy_rect_rows(dst, src, w, src_pitch, r.left, r.top, r.right, r.bottom);
        compose_rect_snap(cs, dst, w, h, r.left, r.top, r.right, r.bottom);
    }
    if (__builtin_expect(__atomic_load_n(&tt_gamma_on, __ATOMIC_ACQUIRE), 0)) gamma_rects(dst, w, h, cs.alpha, list);
}
static void copy_composed_rects(uint32_t *dst, const uint32_t *src, int w, int h, const tt_wl_window::gdi_rect_list &list)
{
    if (list.full) {
        fast_px_copy(dst, src, (size_t)w * (size_t)h * 4);
        return;
    }
    for (int i = 0; i < list.count; i++) {
        const RECT &r = list.rects[i];
        if (r.right <= r.left || r.bottom <= r.top) continue;
        copy_rect_rows(dst, src, w, w, r.left, r.top, r.right, r.bottom);
    }
}
static void gdi_mark_committed_locked(struct tt_wl_window *ww, int slot, uint32_t cgen, const RECT *dmg)
{
    tt_wl_window::gdi_buf *g = &ww->gdi[slot];
    g->valid = true;
    g->compose_gen = cgen;
    g->dirty.count = 0;
    g->dirty.full = false;
    for (int j = 0; j < 3; j++) {
        if (j == slot || !ww->gdi[j].valid) continue;
        if (ww->gdi[j].w != g->w || ww->gdi[j].h != g->h || ww->gdi[j].alpha != g->alpha || ww->gdi[j].compose_gen != cgen) {
            ww->gdi[j].dirty.full = true;
            ww->gdi[j].dirty.count = 0;
        } else {
            gdi_rects_add(ww->gdi[j].dirty, dmg, ww->gdi[j].w, ww->gdi[j].h);
        }
    }
}
bool tt_wl::content_covers_parent_opaque(const struct tt_wl_window *ww)
{
    if (!ww || !ww->attached_buf || ww->vk_stale || (ww->local_presenters <= 0 && !ww->remote_content)) return false;
    if (ww->probe_x >= 0) return false;
    if (ww->surf_w <= 0 || ww->surf_h <= 0) return false;
    if (ww->attached_surf_w != ww->surf_w || ww->attached_surf_h != ww->surf_h) return false;
    if (ww->vk_x != 0 || ww->vk_y != 0 || ww->vk_w != ww->surf_w || ww->vk_h != ww->surf_h) return false;
    struct wl_surface *top = top_content((struct tt_wl_window *)ww);
    if (!top) return false;
    if (top == ww->vk_surface) return ww->vk_opaque_state == 1 && (ww->vk_presented || (!ww->local_presenters && ww->remote_content));
    for (auto *x = ww->vk_extras; x; x = x->next)
        if (x->s == top) return x->opaque_state == 1 && x->presented;
    return false;
}
bool tt_wl::parent_surface_in_sync(const struct tt_wl_window *ww)
{
    if (!ww || !ww->attached_buf) return false;
    if (ww->attached_surf_w != ww->surf_w || ww->attached_surf_h != ww->surf_h) return false;
    if (ww->xdg && (ww->geom_w != ww->surf_w || ww->geom_h != ww->surf_h)) return false;
    if (ww->gdi_deferred && !content_covers_parent_opaque(ww)) return false;
    if (ww->bg && ww->attached_buf == ww->bg->b && ww->bg_fill != background_fill(ww)) return false;
    return true;
}
bool tt_wl::gdi_flush_deferred_locked(struct tt_wl_window *ww)
{
    if (!ww || !ww->gdi_deferred) return false;
    if (!ww->configured || !ww->shown || !ww->surface) return false;
    if (content_covers_parent_opaque(ww)) return false;
    if (ww->gdi_last < 0) { ww->gdi_deferred = false; return false; }
    tt_wl_window::gdi_buf *g = &ww->gdi[ww->gdi_last];
    if (!g->b || !g->valid || g->retired) { ww->gdi_deferred = false; return false; }
    if (g->writing || g->busy > 0) return false;
    return gdi_commit(ww, g, NULL);
}
bool tt_wl::gdi_commit(struct tt_wl_window *ww, tt_wl_window::gdi_buf *g, const RECT *damage)
{
    /* Without wp_viewporter, attaching a pre-resize buffer larger than the configured fullscreen/maximized
     * state would violate xdg-shell bounds (error 4); wait for the resized frame instead. */
    if (!ww->viewport && ww->xdg && !ww->is_popup && (ww->cfg_fullscreen || ww->cfg_maximized) &&
        (g->w > ww->surf_w || g->h > ww->surf_h))
        return false;
    /* The last frame of a swapchain stays until GDI paints: a program that makes the next one at once shows no gap.
     * (bug: it stayed for good and hid every paint after it) */
    if (__builtin_expect(ww->vk_stale, 0) && !vk_primary_active(ww) && !ww->remote_content) {
        if (ww->vk_surface) {
            wl_surface_attach(ww->vk_surface, NULL, 0, 0);
            wl_surface_commit(ww->vk_surface);
        }
        ww->vk_stale = false;
    }
    /* Never attach, damage, pace, or commit the occluded parent surface while an opaque content subsurface covers 100% of it
     * (breaks compositor direct scanout and injects off-cadence VRR refreshes). Latest pixels stay in gdi[gdi_last]. */
    if (content_covers_parent_opaque(ww)) {
        ww->gdi_deferred = true;
        return false;
    }
    /* DGR-3: fullscreen aspect-fit bars beside a content subsurface stay opaque black rather than attaching an alpha GDI glass buffer */
    if (fullscreen_content_bars(ww) && g->alpha) {
        attach_background_impl(ww, false);
        if (ww->configured && ww->shown && ww->surface) { wl_surface_commit(ww->surface); return true; }
        return false;
    }
    bool force_full = ww->gdi_deferred;
    ww->gdi_deferred = false;
    bool prev_gdi = false;
    if (ww->attached_buf && ww->attached_compose_gen == g->compose_gen &&
        ww->attached_surf_w == ww->surf_w && ww->attached_surf_h == ww->surf_h) {
        for (int i = 0; i < 3; i++) {
            if (ww->gdi[i].b == ww->attached_buf &&
                ww->gdi[i].w == g->w && ww->gdi[i].h == g->h &&
                ww->gdi[i].alpha == g->alpha) {
                prev_gdi = true;
                break;
            }
        }
    }
    g->busy++;
    declare_opaque(ww, g->alpha);
    apply_alpha_modifier(ww);
    wl_surface_attach(ww->surface, g->b, 0, 0);
    __atomic_store_n(&ww->attached_buf, g->b, __ATOMIC_RELEASE);
    ww->attached_surf_w = ww->surf_w;
    ww->attached_surf_h = ww->surf_h;
    ww->attached_compose_gen = g->compose_gen;
    if (ww->viewport && !prev_gdi) wp_viewport_set_destination(ww->viewport, ww->surf_w, ww->surf_h);
    RECT rec_dmg = { 0, 0, g->w, g->h };
    /* wl_surface_damage_buffer takes buffer coordinates [0, g->w] x [0, g->h] regardless of viewport scaling;
     * force full damage on first attach, bg->gdi switch, resize, alpha/compose change, viewport resize, or deferred flush. */
    if (damage && prev_gdi && !force_full) {
        RECT c = rect_clamp(*damage, g->w, g->h);
        rec_dmg = c;
        if (!rect_empty(c)) {
            if (wl_surface_get_version(ww->surface) >= 4) {
                wl_surface_damage_buffer(ww->surface, c.left, c.top, c.right - c.left, c.bottom - c.top);
            } else {
                int sw = (ww->viewport && ww->surf_w > 0) ? ww->surf_w : g->w;
                int sh = (ww->viewport && ww->surf_h > 0) ? ww->surf_h : g->h;
                double sx = (double)sw / g->w, sy = (double)sh / g->h;
                int32_t sx1 = clamp_i32_d(floor(c.left * sx), 0, sw);
                int32_t sy1 = clamp_i32_d(floor(c.top * sy), 0, sh);
                int32_t sx2 = clamp_i32_d(ceil(c.right * sx), sx1, sw);
                int32_t sy2 = clamp_i32_d(ceil(c.bottom * sy), sy1, sh);
                if (sx2 > sx1 && sy2 > sy1) wl_surface_damage(ww->surface, sx1, sy1, sx2 - sx1, sy2 - sy1);
            }
        }
    } else {
        send_full_damage(ww->surface);
    }
    if (!pace_commit(ww)) pres_request(ww, false);
    sync_gl_children(ww, false);
    sync_window_geometry(ww);
    wl_surface_commit(ww->surface);
    if (ww->probe_x >= 0) {
        int i = ww->nframes++;
        if (i < 64) {
            ww->frame_px[i] = ww->probe_x < g->w && ww->probe_y < g->h ? g->px[(size_t)ww->probe_y * g->w + ww->probe_x] & 0xFFFFFF : 0xFFFFFFFF;
            ww->frame_damage[i] = rec_dmg;
        }
    }
    tt_milestone(TT_MS_FRAME_GDI, "frame (GDI)");
    return true;
}
/* the compositor gave a buffer back: a frame that found no free buffer goes out now. Compositors may
 * hold several buffers at once (KWin keeps them until it has drawn its next frame); such a frame used
 * to be dropped, and the window showed stale content until something else repainted it (Inno
 * Setup's wizard pages after Next stayed white or half-drawn on KWin).
 * Called with tt_wl_lock() held; always returns with tt_wl_lock() unlocked. */
static bool drain_pend_unlock(struct tt_wl_window *ww, tt_wl_window::gdi_buf *g)
{
    bool need_flush = false;
    uint32_t *drop_pend = NULL;
    size_t drop_pend_bytes = 0;
    void *unmap_px = NULL;
    size_t unmap_sz = 0;
    while (ww && ww->pend && g->busy == 0 && !g->writing && !g->retired) {
        uint64_t min_seq = __atomic_load_n(&ww->gdi_min_seq, __ATOMIC_ACQUIRE);
        if ((ww->pend_seq && ww->pend_seq < min_seq) || (ww->pend_seq && ww->pend_seq <= ww->gdi_committed_seq)) {
            drop_pend = ww->pend;
            drop_pend_bytes = (size_t)ww->pend_w * (size_t)ww->pend_h * 4;
            ww->pend = NULL; ww->pend_composed = false; ww->pend_seq = 0;
            break;
        }
        int slot = (int)(g - ww->gdi);
        if (g->w != ww->pend_w || g->h != ww->pend_h || g->alpha != ww->pend_alpha) {
            if (ww->gdi_last == slot) ww->gdi_last = -1;
            if (!gdi_buf_remake_locked(g, ww->pend_w, ww->pend_h, ww->pend_alpha)) break;
            continue;   /* (the lock was dropped: the held frame is looked at again) */
        }
        if (!g->b) break;
        uint32_t *pend_px = ww->pend;
        int pw = ww->pend_w, ph = ww->pend_h;
        size_t pend_bytes = (size_t)pw * (size_t)ph * 4;
        bool pcomposed = ww->pend_composed;
        uint32_t pcgen = ww->pend_compose_gen;
        uint64_t pseq = ww->pend_seq;
        bool pfull = ww->pend_full;
        RECT pdmg = ww->pend_damage;
        ww->pend = NULL; ww->pend_composed = false; ww->pend_seq = 0;
        if (!pfull && pseq != ww->gdi_committed_seq + 1) pfull = true;
        compose_snap cs;
        if (!pcomposed) snap_compose_locked(ww, cs);
        uint32_t eff_gen = pcomposed ? pcgen : cs.gen;
        tt_wl_window::gdi_rect_list copy_list = {};
        if (!g->valid || g->compose_gen != eff_gen || g->dirty.full || pfull) {
            copy_list.full = true;
        } else {
            copy_list = g->dirty;
            gdi_rects_add(copy_list, &pdmg, pw, ph);
        }
        g->writing = true;
        uint32_t *dst_px = g->px;
        tt_wl_unlock();
        if (pcomposed) copy_composed_rects(dst_px, pend_px, pw, ph, copy_list);
        else copy_and_compose_rects(dst_px, pend_px, pw, ph, pw, cs, copy_list);
        pend_free(pend_px, pend_bytes);
        tt_wl_lock();
        g->writing = false;
        if (g->retired) {
            if (g->busy == 0) {
                gdi_buf_detach_locked(g, &unmap_px, &unmap_sz);
                need_flush = true;
            }
            tt_wl_unlock();
            if (unmap_px) munmap(unmap_px, unmap_sz);
            return need_flush;
        }
        min_seq = __atomic_load_n(&ww->gdi_min_seq, __ATOMIC_ACQUIRE);
        if (pseq >= min_seq && pseq > ww->gdi_committed_seq) {
            ww->gdi_committed_seq = pseq;
            ww->gdi_last = slot;
            gdi_mark_committed_locked(ww, slot, eff_gen, pfull ? NULL : &pdmg);
            if (ww->configured && ww->shown && ww->surface) {
                if (gdi_commit(ww, g, pfull ? NULL : &pdmg)) need_flush = true;
                break;
            }
            ww->gdi_deferred = true;
        } else {
            if (ww->gdi_last == slot) ww->gdi_last = -1;
            g->valid = false;
            g->dirty.full = true;
            g->dirty.count = 0;
        }
    }
    tt_wl_unlock();
    if (drop_pend) pend_free(drop_pend, drop_pend_bytes);
    return need_flush;
}
static void gdi_buf_release(void *d, struct wl_buffer *b)
{
    tt_wl_window::gdi_buf *g = (tt_wl_window::gdi_buf *)d;
    tt_wl_lock();
    if (b && g->b != b) { tt_wl_unlock(); return; }
    if (g->busy > 0) g->busy--;
    if (g->busy > 0 || g->writing) { tt_wl_unlock(); return; }
    if (g->retired) {
        void *unmap_px = NULL;
        size_t unmap_sz = 0;
        gdi_buf_detach_locked(g, &unmap_px, &unmap_sz);
        tt_wl_unlock();
        if (unmap_px) munmap(unmap_px, unmap_sz);
        flush();
        return;
    }
    if (drain_pend_unlock(g->owner, g)) flush();
}
static const struct wl_buffer_listener gdi_buf_listener = { gdi_buf_release };
/* wl_shm pools and strides are signed 32-bit; compute w*h*4 in 64-bit so i386 size_t cannot wrap */
static bool gdi_buf_bytes(int w, int h, size_t *out)
{
    if (w <= 0 || h <= 0) return false;
    uint64_t stride = (uint64_t)w * 4u;
    if (stride > (uint64_t)INT32_MAX) return false;
    uint64_t total = stride * (uint64_t)h;
    if (total > (uint64_t)INT32_MAX || total > (uint64_t)SIZE_MAX) return false;
    *out = (size_t)total;
    return true;
}
/* a GDI buffer's memory: a memfd, filled (no SIGBUS on a full tmpfs) and mapped; no lock needed. NULL: failed */
static void *gdi_mem_create(size_t size, int *fd_out)
{
    if (size > INT32_MAX) return NULL;   /* wl_shm pools are int32-sized (window sizes are not capped from above) */
    int fd = memfd_create("titania-gdi", MFD_CLOEXEC);
    if (fd < 0 || !tt_fd_fill(fd, size)) { if (fd >= 0) close(fd); return NULL; }
    void *px = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (px == MAP_FAILED) { close(fd); return NULL; }
    *fd_out = fd;
    return px;
}
static bool gdi_buf_wrap(tt_wl_window::gdi_buf *g, int fd, void *px, int w, int h, bool alpha);
static bool gdi_buf_create(tt_wl_window::gdi_buf *g, int w, int h, bool alpha)
{
    size_t size = 0;
    if (!gdi_buf_bytes(w, h, &size)) return false;
    int fd = -1;
    void *px = gdi_mem_create(size, &fd);
    return px && gdi_buf_wrap(g, fd, px, w, h, alpha);
}
/* (lock held, and held again on return) g remade at w x h with the lock dropped for the memfd, its fill (33 MB
 * at 4K) and the mapping (bug: every input and configure event waited for them during a resize); g is
 * `writing` meanwhile, so nothing takes or frees it. false: failed, or its window went meanwhile (retired). */
static bool gdi_buf_remake_locked(tt_wl_window::gdi_buf *g, int w, int h, bool alpha)
{
    size_t size = 0;
    if (!gdi_buf_bytes(w, h, &size)) return false;
    void *old_px = NULL;
    size_t old_sz = 0;
    gdi_buf_detach_locked(g, &old_px, &old_sz);
    g->writing = true;
    tt_wl_unlock();
    if (old_px) munmap(old_px, old_sz);
    int fd = -1;
    void *px = gdi_mem_create(size, &fd);
    tt_wl_lock();
    g->writing = false;
    if (px && g->retired) { munmap(px, size); close(fd); return false; }
    return px && gdi_buf_wrap(g, fd, px, w, h, alpha);
}
/* (lock held) g's wl_buffer on the memory of gdi_mem_create; takes fd and px either way */
static bool gdi_buf_wrap(tt_wl_window::gdi_buf *g, int fd, void *px, int w, int h, bool alpha)
{
    size_t size = 0;
    if (!gdi_buf_bytes(w, h, &size)) { close(fd); return false; }
    struct wl_shm_pool *pool = wl_shm_create_pool(wl.shm, fd, (int32_t)size);
    struct wl_buffer *buf = pool ? wl_shm_pool_create_buffer(pool, 0, w, h, (int32_t)((uint32_t)w * 4u), alpha ? WL_SHM_FORMAT_ARGB8888 : WL_SHM_FORMAT_XRGB8888) : NULL;
    if (pool) { wl_shm_pool_destroy(pool); wl_mark_flush(); }
    close(fd);
    if (!buf) { munmap(px, size); return false; }
    __atomic_store_n(&g->b, buf, __ATOMIC_RELEASE);
    g->px = (uint32_t *)px; g->w = w; g->h = h; g->size = size; g->busy = 0; g->alpha = alpha; g->writing = false; g->retired = false;
    g->valid = false; g->compose_gen = 0; g->dirty.count = 0; g->dirty.full = true;
    wl_buffer_add_listener(g->b, &gdi_buf_listener, g);
    return true;
}
/* test hooks (TITANIA_TEST_HOOKS=1, user32's TitaniaWlTestHold/TitaniaWlFramePixel): hold = the
 * compositor keeps every GDI buffer; letting go releases them as wl_buffer.release would */
bool tt_wl_test_hold(struct tt_wl_window *ww, bool hold)
{
    if (!ww || !wl.ok) return false;
    tt_wl_lock();
    if (!ww->surface) { tt_wl_unlock(); return false; }
    if (hold) {
        for (int i = 0; i < 3; i++) ww->gdi[i].busy++;
        tt_wl_unlock();
        return true;
    }
    tt_wl_unlock();
    for (int i = 0; i < 3; i++) gdi_buf_release(&ww->gdi[i], NULL);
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
int tt_wl_test_decorated(struct tt_wl_window *ww) { tt_wl_lock(); int r = ww->decorated ? 1 : 0; tt_wl_unlock(); return r; }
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
static void compute_placement(struct tt_wl_window *ww);
bool tt_wl_test_fake_pointer(int op, double x, double y)
{
    if (op >= 40000 && op < 50000) {
        /* Headless test hook (TITANIA_TEST_HOOKS=1): H40-WSI-03 compute_placement() verification. */
        int mode = (op - 40000) >> 10;
        uint32_t s120 = (uint32_t)((op - 40000) & 0x3FF);
        int ix = (int)x, iy = (int)y;
        struct tt_wl_window tmp = {};
        tmp.app_w = (ix >> 16) & 0x7FFF;
        tmp.app_h = ix & 0xFFFF;
        tmp.surf_w = (iy >> 16) & 0x7FFF;
        tmp.surf_h = iy & 0xFFFF;
        tmp.scale120 = s120;
        tmp.scale = s120 / 120.0;
        tmp.cfg_fullscreen = (mode != 2);
        if (mode == 2) tmp.content_y = 24;
        tt_wl_lock();
        compute_placement(&tmp);
        bool bars = fullscreen_bars(&tmp);
        tt_wl_unlock();
        if (mode == 0) return tmp.vk_x == 0 && tmp.vk_y == 0 && tmp.vk_w == tmp.surf_w && tmp.vk_h == tmp.surf_h && !bars;
        if (mode == 1) return (tmp.vk_w < tmp.surf_w || tmp.vk_h < tmp.surf_h) && bars &&
                              tmp.vk_x == (tmp.surf_w - tmp.vk_w) / 2 && tmp.vk_y == (tmp.surf_h - tmp.vk_h) / 2;
        if (mode == 2) return tmp.vk_x == 0 && tmp.vk_y > 0 && tmp.vk_w == tmp.surf_w && tmp.vk_y + tmp.vk_h == tmp.surf_h;
        return false;
    }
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
void tt_wl_set_alpha(struct tt_wl_window *ww, bool on)
{
    if (!ww) return;
    tt_wl_lock();
    if (ww->alpha != on) {
        uint32_t g = ww->compose_gen;
        __atomic_store_n(&ww->compose_gen, g + 1u, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&ww->alpha, on, __ATOMIC_RELAXED);
        __atomic_store_n(&ww->composes, on, __ATOMIC_RELAXED);
        __atomic_store_n(&ww->compose_gen, g + 2u, __ATOMIC_RELEASE);
    }
    tt_wl_unlock();
}
/* the next frame is copied as a whole */
void tt_wl_recompose(struct tt_wl_window *ww)
{
    if (!ww) return;
    tt_wl_lock();
    __atomic_store_n(&ww->compose_gen, ww->compose_gen + 2u, __ATOMIC_RELEASE);
    tt_wl_unlock();
}
extern int tt_window_glass_info(const tt_window *w, uint32_t *frame_rgb);   /* user32_ext.cpp */
extern void tt_dcomp_hook_glass_d3d(void);   /* dcomp.cpp */
extern void tt_vk_glass_changed(HWND h);     /* vulkan.cpp */
static uint8_t wl_glass_seen = 0;
bool tt_wl_glass_seen(void) { return __atomic_load_n(&wl_glass_seen, __ATOMIC_ACQUIRE) != 0; }
/* Takes over tt_window_glass_info and the parts that are opaque all the same (buffer pixels). tt_wl_set_compose comes after it. */
void tt_wl_set_glass(struct tt_wl_window *ww, const pixman_region32_t *solid)
{
    if (!ww) return;
    HWND hwnd = NULL;
    int glass = 0;
    bool glass_changed = false;
    tt_wl_lock();
    /* asked under the lock: who switches glass off comes here after it, no older answer is stored over that one (DGR-2) */
    uint32_t frame_rgb = 0xFFFFFFu;
    hwnd = ww->win ? ww->win->hwnd : NULL;
    glass = ww->win ? tt_window_glass_info(ww->win, &frame_rgb) : 0;
    if (glass) __atomic_store_n(&wl_glass_seen, 1, __ATOMIC_RELEASE);
    bool on = glass && solid && pixman_region32_not_empty((pixman_region32_t *)solid);
    bool solid_chg = (ww->c_solid_on != on) || (on && !pixman_region32_equal(&ww->c_solid, (pixman_region32_t *)solid));
    bool glass_chg = ww->c_glass != (uint8_t)glass || (glass == 2 && ww->c_frame != frame_rgb);
    if (solid_chg || glass_chg) {
        uint32_t g = ww->compose_gen;
        __atomic_store_n(&ww->compose_gen, g + 1u, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        if (solid_chg) {
            if (ww->c_solid_on) pixman_region32_fini(&ww->c_solid);
            ww->c_solid_on = on;
            if (on) { pixman_region32_init(&ww->c_solid); pixman_region32_copy(&ww->c_solid, (pixman_region32_t *)solid); }
        }
        if (glass_chg) {
            if (ww->c_glass != (uint8_t)glass) glass_changed = true;
            __atomic_store_n(&ww->c_glass, (uint8_t)glass, __ATOMIC_RELAXED);
            ww->c_frame = frame_rgb;
        }
        __atomic_store_n(&ww->compose_gen, g + 2u, __ATOMIC_RELEASE);
    }
    tt_wl_unlock();
    if (glass) tt_dcomp_hook_glass_d3d();
    if (glass_changed && hwnd) tt_vk_glass_changed(hwnd);
}
/* layered windows (SetLayeredWindowAttributes, UpdateLayeredWindow) and window regions: see compose_rect_snap.
 * key: COLORREF, or ~0u for none; clip: buffer pixels, NULL for none. The next presented frame shows it. */
void tt_wl_set_compose(struct tt_wl_window *ww, int const_alpha, uint32_t key, const pixman_region32_t *clip, bool pixel_alpha)
{
    if (!ww) return;
    int new_ca = const_alpha < 0 ? 0 : const_alpha > 255 ? 255 : const_alpha;
    bool new_key_on = key != ~0u;
    uint32_t new_key = ((key & 0xFF) << 16) | (key & 0xFF00) | ((key >> 16) & 0xFF);
    if (!clip) {
        /* Even/odd seqlock no-op fast path for steady-state UpdateLayeredWindow frames (avoids global tt_wl_lock()):
         * safe when compose_gen is even & unchanged, a GDI buffer stays attached (so bg cannot be attached,
         * verified against gdi[match_i].b after the acquire fence to preclude pointer ABA), and all fields match. */
        uint32_t g1 = __atomic_load_n(&ww->compose_gen, __ATOMIC_ACQUIRE);
        if ((g1 & 1u) == 0u) {
            struct wl_buffer *ab = __atomic_load_n(&ww->attached_buf, __ATOMIC_ACQUIRE);
            if (ab) {
                int match_i = -1;
                for (int i = 0; i < 3; i++) {
                    if (__atomic_load_n(&ww->gdi[i].b, __ATOMIC_RELAXED) == ab) { match_i = i; break; }
                }
                if (match_i >= 0) {
                    bool cur_clip = __atomic_load_n(&ww->c_clip_on, __ATOMIC_RELAXED);
                    uint8_t cur_glass = __atomic_load_n(&ww->c_glass, __ATOMIC_RELAXED);
                    uint8_t want_pixels = pixel_alpha ? 1 : (new_key_on && cur_glass == 1) ? 0 : cur_glass;
                    bool want_alpha = want_pixels == 1 || new_key_on || (new_ca < 255 && !wl.alpha_mgr);
                    bool match = !cur_clip &&
                        __atomic_load_n(&ww->c_alpha, __ATOMIC_RELAXED) == new_ca &&
                        __atomic_load_n(&ww->c_key_on, __ATOMIC_RELAXED) == new_key_on &&
                        (!new_key_on || __atomic_load_n(&ww->c_key, __ATOMIC_RELAXED) == new_key) &&
                        __atomic_load_n(&ww->c_pixel_alpha, __ATOMIC_RELAXED) == want_pixels &&
                        __atomic_load_n(&ww->alpha, __ATOMIC_RELAXED) == want_alpha &&
                        __atomic_load_n(&ww->composes, __ATOMIC_RELAXED) == (want_alpha || want_pixels == 2);
                    __atomic_thread_fence(__ATOMIC_ACQUIRE);
                    if (match &&
                        __atomic_load_n(&ww->gdi[match_i].b, __ATOMIC_RELAXED) == ab &&
                        __atomic_load_n(&ww->attached_buf, __ATOMIC_RELAXED) == ab &&
                        __atomic_load_n(&ww->compose_gen, __ATOMIC_RELAXED) == g1)
                        return;
                }
            }
        }
    }
    tt_wl_lock();
    bool new_clip_on = clip != nullptr;
    bool clip_changed = (ww->c_clip_on != new_clip_on) ||
        (new_clip_on && !pixman_region32_equal(&ww->c_clip, (pixman_region32_t *)clip));
    uint8_t pixels = pixel_alpha ? 1 : (new_key_on && ww->c_glass == 1) ? 0 : ww->c_glass;
    bool new_alpha = pixels == 1 || new_key_on || new_clip_on || (new_ca < 255 && !wl.alpha_mgr);
    bool new_composes = new_alpha || pixels == 2;
    bool px_changed = (ww->alpha != new_alpha) || (ww->composes != new_composes) || (ww->c_key_on != new_key_on) ||
        (new_key_on && ww->c_key != new_key) || clip_changed || (ww->c_pixel_alpha != pixels) ||
        (!wl.alpha_mgr && ww->c_alpha != new_ca);
    bool ca_changed = ww->c_alpha != new_ca;
    if (px_changed) {
        uint32_t g = ww->compose_gen;
        __atomic_store_n(&ww->compose_gen, g + 1u, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&ww->c_alpha, new_ca, __ATOMIC_RELAXED);
        __atomic_store_n(&ww->c_key_on, new_key_on, __ATOMIC_RELAXED);
        __atomic_store_n(&ww->c_key, new_key, __ATOMIC_RELAXED);
        if (ww->c_clip_on) pixman_region32_fini(&ww->c_clip);
        __atomic_store_n(&ww->c_clip_on, new_clip_on, __ATOMIC_RELAXED);
        if (clip) { pixman_region32_init(&ww->c_clip); pixman_region32_copy(&ww->c_clip, (pixman_region32_t *)clip); }
        __atomic_store_n(&ww->c_pixel_alpha, pixels, __ATOMIC_RELAXED);
        __atomic_store_n(&ww->alpha, new_alpha, __ATOMIC_RELAXED);
        __atomic_store_n(&ww->composes, new_composes, __ATOMIC_RELAXED);
        __atomic_store_n(&ww->compose_gen, g + 2u, __ATOMIC_RELEASE);
    } else if (ca_changed) {
        __atomic_store_n(&ww->c_alpha, new_ca, __ATOMIC_RELEASE);
    }
    /* nothing drawn yet: no frame will bring the new state, the background follows it now */
    bool bg = ww->surface && ww->configured && ww->shown && ww->bg && ww->attached_buf == ww->bg->b && (ca_changed || ww->bg_fill != background_fill(ww));
    if (bg) { attach_background_impl(ww, true); if (ww->configured && ww->shown && ww->surface) wl_surface_commit(ww->surface); else bg = false; }
    tt_wl_unlock();
    if (bg) flush();
}
/* SetLayeredWindowAttributes changing only the constant alpha: when the compositor applies it
 * (wp_alpha_modifier_v1) and the surface shows a frame, a commit with the new multiplier is all it takes,
 * no repaint (Windows does not repaint either). false: the pixels must be composed again. */
bool tt_wl_commit_alpha(struct tt_wl_window *ww)
{
    if (!ww || !wl.ok || !wl.alpha_mgr) return false;
    tt_wl_lock();
    bool done = ww->surface && ww->configured && ww->shown && ww->gdi_last >= 0 && ww->gdi[ww->gdi_last].b;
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
void tt_wl::send_input_region(struct tt_wl_window *ww)
{
    if (!ww->surface || ww->popup_no_input) return;
    int n = 0;
    if (!ww->in_on) wl_surface_set_input_region(ww->surface, NULL);
    else {
        struct wl_region *r = wl.compositor ? wl_compositor_create_region(wl.compositor) : NULL;
        if (!r) return;
        pixman_box32_t *b = pixman_region32_rectangles(&ww->in_rgn, &n);
        /* surface coordinates: the buffer may be scaled to the surface (viewport) */
        double sx = ww->app_w > 0 && ww->surf_w > 0 ? (double)ww->surf_w / ww->app_w : 1.0, sy = ww->app_h > 0 && ww->surf_h > 0 ? (double)ww->surf_h / ww->app_h : 1.0;
        for (int i = 0; i < n; i++) {
            int lo = INT32_MIN / 2, hi = INT32_MAX / 2;
            int x1 = clamp_i32_d(floor(b[i].x1 * sx), lo, hi), y1 = clamp_i32_d(floor(b[i].y1 * sy), lo, hi);
            int x2 = clamp_i32_d(ceil(b[i].x2 * sx), lo, hi), y2 = clamp_i32_d(ceil(b[i].y2 * sy), lo, hi);
            if (x2 > x1 && y2 > y1) wl_region_add(r, x1, y1, x2 - x1, y2 - y1);
        }
        wl_surface_set_input_region(ww->surface, r);
        wl_region_destroy(r);
    }
    ww->input_rects = ww->in_on ? n : -1;
    ww->in_surf_w = ww->surf_w; ww->in_surf_h = ww->surf_h;
    ww->in_app_w = ww->app_w; ww->in_app_h = ww->app_h;
    /* none at all (click-through): the content subsurface over the window takes none either (a shadow's DXVK swapchain) */
    if (ww->vk_surface) {
        if (ww->in_on && n == 0) {
            if (struct wl_region *none = wl.compositor ? wl_compositor_create_region(wl.compositor) : NULL) {
                wl_surface_set_input_region(ww->vk_surface, none);   /* (not committed: its presenter's next frame takes it) */
                wl_region_destroy(none);
            }
        } else {
            wl_surface_set_input_region(ww->vk_surface, NULL);
        }
    }
}
void tt_wl_set_input_region(struct tt_wl_window *ww, const pixman_region32_t *rgn)
{
    if (!ww || !wl.ok) return;
    if (!rgn && !__atomic_load_n(&ww->in_on, __ATOMIC_ACQUIRE)) return;
    tt_wl_lock();
    bool new_on = rgn != nullptr;
    if (ww->in_on == new_on &&
        (!new_on || (pixman_region32_equal(&ww->in_rgn, (pixman_region32_t *)rgn) &&
                     ww->in_surf_w == ww->surf_w && ww->in_surf_h == ww->surf_h &&
                     ww->in_app_w == ww->app_w && ww->in_app_h == ww->app_h))) {
        tt_wl_unlock();
        return;
    }
    if (ww->in_on) pixman_region32_fini(&ww->in_rgn);
    __atomic_store_n(&ww->in_on, new_on, __ATOMIC_RELEASE);
    if (rgn) { pixman_region32_init(&ww->in_rgn); pixman_region32_copy(&ww->in_rgn, (pixman_region32_t *)rgn); }
    bool sent = ww->surface && !ww->popup_no_input;
    send_input_region(ww);
    if (sent && ww->configured && ww->shown) wl_surface_commit(ww->surface);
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
static uint64_t g_present_seq;
uint64_t tt_wl_next_present_seq(void) { return __atomic_add_fetch(&g_present_seq, 1, __ATOMIC_RELAXED); }
void tt_wl_set_gdi_min_seq(struct tt_wl_window *ww, uint64_t seq)
{
    if (!ww) return;
    uint64_t cur = __atomic_load_n(&ww->gdi_min_seq, __ATOMIC_RELAXED);
    while (seq > cur && !__atomic_compare_exchange_n(&ww->gdi_min_seq, &cur, seq, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
}
/* may_unlock: a new buffer is made with the lock dropped (gdi_buf_remake_locked) */
static int pick_free_gdi_locked(struct tt_wl_window *ww, int w, int h, bool want_alpha, bool may_unlock)
{
    int pick = -1;
    /* Pass 0 avoids ww->gdi_last so attach_background() keeps a stable last frame while we write.
     * Among matching free buffers, prefer a valid buffer with the smallest dirty area so partial
     * updates ping-pong across already-warmed buffers instead of waking a cold third slot. */
    for (int pass = 0; pass < 2 && pick < 0; pass++) {
        uint64_t best_area = UINT64_MAX;
        bool best_valid = false;
        for (int i = 0; i < 3; i++) {
            if (pass == 0 && i == ww->gdi_last) continue;
            tt_wl_window::gdi_buf &b = ww->gdi[i];
            if (b.busy == 0 && !b.writing && !b.retired && b.b && b.w == w && b.h == h && b.alpha == want_alpha) {
                bool v = b.valid && b.compose_gen == ww->compose_gen;
                uint64_t area = v ? gdi_rects_area(b.dirty, w, h) : UINT64_MAX;
                if (pick < 0 || (v && !best_valid) || (v == best_valid && area < best_area)) {
                    pick = i; best_valid = v; best_area = area;
                }
            }
        }
    }
    for (int pass = 0; pass < 2 && pick < 0; pass++)
        for (int i = 0; i < 3 && pick < 0; i++) {
            if (pass == 0 && i == ww->gdi_last) continue;
            if (ww->gdi[i].busy == 0 && !ww->gdi[i].writing && !ww->gdi[i].retired) {
                if (i == ww->gdi_last) ww->gdi_last = -1;
                if (may_unlock ? gdi_buf_remake_locked(&ww->gdi[i], w, h, want_alpha)
                               : (gdi_buf_free(&ww->gdi[i]), gdi_buf_create(&ww->gdi[i], w, h, want_alpha))) pick = i;
            }
        }
    return pick;
}
void tt_wl_present_surface(struct tt_wl_window *ww, const uint32_t *px, int w, int h, long pitch, const RECT *damage, uint64_t seq)
{
    size_t buf_bytes = 0;
    if (!ww || !wl.ok || !wl.shm || !gdi_buf_bytes(w, h, &buf_bytes)) return;
    if (seq && seq < __atomic_load_n(&ww->gdi_min_seq, __ATOMIC_ACQUIRE)) return;
    tt_wl_lock();
    uint64_t min_seq = __atomic_load_n(&ww->gdi_min_seq, __ATOMIC_ACQUIRE);
    uint64_t my_seq = seq ? seq : (std::max({ ww->gdi_committed_seq, ww->pend_seq, min_seq ? min_seq - 1 : 0 }) + 1);
    if ((!ww->surface && !ww->win) || nothing_shows(ww) || my_seq < min_seq || my_seq <= ww->gdi_committed_seq || (ww->pend && my_seq <= ww->pend_seq)) {
        tt_wl_unlock();
        return;
    }
    bool want_alpha = ww->alpha;
    int pick = -1;
    for (int tries = 0; tries < 4; tries++) {
        want_alpha = ww->alpha;
        pick = pick_free_gdi_locked(ww, w, h, want_alpha, true);   /* (later checks run after it: it may drop the lock) */
        if (!ww->surface && !ww->win) {   /* destroyed while the lock was dropped: the new buffer goes with it */
            void *unmap_px = NULL;
            size_t unmap_sz = 0;
            if (pick >= 0) gdi_buf_detach_locked(&ww->gdi[pick], &unmap_px, &unmap_sz);
            tt_wl_unlock();
            if (unmap_px) munmap(unmap_px, unmap_sz);
            if (pick >= 0) flush();
            return;
        }
        min_seq = __atomic_load_n(&ww->gdi_min_seq, __ATOMIC_ACQUIRE);
        if (nothing_shows(ww) || my_seq < min_seq || my_seq <= ww->gdi_committed_seq || (ww->pend && my_seq <= ww->pend_seq)) {
            if (pick >= 0 && ww->gdi[pick].busy == 0) {
                if (drain_pend_unlock(ww, &ww->gdi[pick])) flush();
            } else {
                tt_wl_unlock();
            }
            return;
        }
        if (pick < 0 || ww->alpha == want_alpha) break;
    }
    if (pick >= 0 && ww->alpha != want_alpha) {
        tt_wl_unlock();
        return;
    }
    want_alpha = ww->alpha;
    compose_snap cs;
    snap_compose_locked(ww, cs);
    uint64_t expected_seq = (ww->pend && ww->pend_seq > ww->gdi_committed_seq) ? ww->pend_seq + 1 : ww->gdi_committed_seq + 1;
    bool has_dmg = (seq != 0) && (damage != NULL) && (my_seq == expected_seq);
    RECT dmg = has_dmg ? rect_clamp(*damage, w, h) : RECT{ 0, 0, w, h };
    if (pick >= 0) {
        uint32_t *old_pend = NULL;
        size_t old_pend_bytes = 0;
        if (ww->pend && my_seq >= ww->pend_seq) {   /* this frame replaces a held one, whose damage was never sent */
            if (ww->pend_full || !has_dmg || ww->pend_w != w || ww->pend_h != h || ww->pend_alpha != want_alpha || ww->pend_compose_gen != cs.gen)
                has_dmg = false;
            else
                dmg = rect_merge_nonempty(dmg, rect_clamp(ww->pend_damage, w, h));
            old_pend = ww->pend;
            old_pend_bytes = (size_t)ww->pend_w * (size_t)ww->pend_h * 4;
            ww->pend = NULL; ww->pend_composed = false; ww->pend_seq = 0;
        }
        tt_wl_window::gdi_buf *g = &ww->gdi[pick];
        tt_wl_window::gdi_rect_list copy_list = {};
        if (!g->valid || g->compose_gen != cs.gen || g->dirty.full || !has_dmg) {
            copy_list.full = true;
        } else {
            copy_list = g->dirty;
            gdi_rects_add(copy_list, &dmg, w, h);
        }
        g->writing = true;
        g->retired = false;
        uint32_t *dst_px = g->px;
        tt_wl_unlock();
        if (old_pend) pend_free(old_pend, old_pend_bytes);
        /* Copy and compose only the dirty rectangles outside tt_wl_lock(). */
        copy_and_compose_rects(dst_px, px, w, h, pitch, cs, copy_list);
        tt_wl_lock();
        g->writing = false;
        if (g->retired) {
            void *unmap_px = NULL;
            size_t unmap_sz = 0;
            bool freed = false;
            if (g->busy == 0) { gdi_buf_detach_locked(g, &unmap_px, &unmap_sz); freed = true; }
            tt_wl_unlock();
            if (unmap_px) munmap(unmap_px, unmap_sz);
            if (freed) flush();
            return;
        }
        min_seq = __atomic_load_n(&ww->gdi_min_seq, __ATOMIC_ACQUIRE);
        if (my_seq >= min_seq && my_seq > ww->gdi_committed_seq && (!ww->pend || my_seq > ww->pend_seq)) {
            ww->gdi_committed_seq = my_seq;
            ww->gdi_last = pick;
            gdi_mark_committed_locked(ww, pick, cs.gen, has_dmg ? &dmg : NULL);
            if (want_alpha && tt_debug > 1) {   /* layered window: what the corners and the centre carry */
                static int shown;
                if (shown++ < 1) TT_TRACE("ARGB present %dx%d buf-alpha %d corner %08x edge %08x centre %08x\n", w, h, (int)g->alpha, px[0], px[(long)(h / 2) * pitch + std::min(2, w - 1)], px[(long)(h / 2) * pitch + w / 2]);
            }
            if (ww->configured && ww->shown && ww->surface) {
                if (gdi_commit(ww, g, has_dmg ? &dmg : NULL)) {
                    tt_wl_unlock();
                    flush();
                    return;
                }
            } else {
                ww->gdi_deferred = true;
            }
            if (g->busy == 0) {
                if (drain_pend_unlock(ww, g)) flush();
                return;
            }
        } else {
            if (ww->gdi_last == pick) ww->gdi_last = -1;
            g->valid = false;
            g->dirty.full = true;
            g->dirty.count = 0;
            if (g->busy == 0) {
                if (drain_pend_unlock(ww, g)) flush();
                return;
            }
        }
        tt_wl_unlock();
        return;
    }
    /* All three buffers are with the compositor: copy & compose into a pooled staging buffer outside tt_wl_lock(). */
    tt_wl_unlock();
    uint32_t *buf = pend_alloc(buf_bytes);
    if (!buf) return;
    tt_wl_window::gdi_rect_list full_list = {};
    full_list.full = true;
    copy_and_compose_rects(buf, px, w, h, pitch, cs, full_list);
    tt_wl_lock();
    min_seq = __atomic_load_n(&ww->gdi_min_seq, __ATOMIC_ACQUIRE);
    if ((!ww->surface && !ww->win) || my_seq < min_seq || my_seq <= ww->gdi_committed_seq || (ww->pend && my_seq <= ww->pend_seq)) {
        tt_wl_unlock();
        pend_free(buf, buf_bytes);
        return;
    }
    /* Re-check for a free buffer (unlocking for memfd/fill/mmap if needed) so ww->pend is never stranded. */
    pick = pick_free_gdi_locked(ww, w, h, want_alpha, true);
    if (!ww->surface && !ww->win) {
        void *unmap_px = NULL;
        size_t unmap_sz = 0;
        if (pick >= 0) gdi_buf_detach_locked(&ww->gdi[pick], &unmap_px, &unmap_sz);
        tt_wl_unlock();
        pend_free(buf, buf_bytes);
        if (unmap_px) munmap(unmap_px, unmap_sz);
        if (pick >= 0) flush();
        return;
    }
    min_seq = __atomic_load_n(&ww->gdi_min_seq, __ATOMIC_ACQUIRE);
    if (my_seq < min_seq || my_seq <= ww->gdi_committed_seq || (ww->pend && my_seq <= ww->pend_seq)) {
        if (pick >= 0 && ww->gdi[pick].busy == 0) {
            if (drain_pend_unlock(ww, &ww->gdi[pick])) flush();
        } else {
            tt_wl_unlock();
        }
        pend_free(buf, buf_bytes);
        return;
    }
    expected_seq = (ww->pend && ww->pend_seq > ww->gdi_committed_seq) ? ww->pend_seq + 1 : ww->gdi_committed_seq + 1;
    if (has_dmg && my_seq != expected_seq) has_dmg = false;
    uint32_t *old_pend = NULL;
    size_t old_pend_bytes = 0;
    if (ww->pend) {
        if (ww->pend_full || !has_dmg || ww->pend_w != w || ww->pend_h != h || ww->pend_alpha != want_alpha || ww->pend_compose_gen != cs.gen)
            has_dmg = false;
        else
            dmg = rect_merge_nonempty(dmg, rect_clamp(ww->pend_damage, w, h));
        old_pend = ww->pend;
        old_pend_bytes = (size_t)ww->pend_w * (size_t)ww->pend_h * 4;
        ww->pend = NULL; ww->pend_composed = false; ww->pend_seq = 0;
    }
    if (pick >= 0) {
        tt_wl_window::gdi_buf *g = &ww->gdi[pick];
        tt_wl_window::gdi_rect_list copy_list = {};
        if (!g->valid || g->compose_gen != cs.gen || g->dirty.full || !has_dmg) {
            copy_list.full = true;
        } else {
            copy_list = g->dirty;
            gdi_rects_add(copy_list, &dmg, w, h);
        }
        g->writing = true;
        g->retired = false;
        uint32_t *dst_px = g->px;
        tt_wl_unlock();
        if (old_pend) pend_free(old_pend, old_pend_bytes);
        copy_composed_rects(dst_px, buf, w, h, copy_list);
        pend_free(buf, buf_bytes);
        tt_wl_lock();
        g->writing = false;
        if (g->retired) {
            void *unmap_px = NULL;
            size_t unmap_sz = 0;
            bool freed = false;
            if (g->busy == 0) { gdi_buf_detach_locked(g, &unmap_px, &unmap_sz); freed = true; }
            tt_wl_unlock();
            if (unmap_px) munmap(unmap_px, unmap_sz);
            if (freed) flush();
            return;
        }
        min_seq = __atomic_load_n(&ww->gdi_min_seq, __ATOMIC_ACQUIRE);
        if (my_seq >= min_seq && my_seq > ww->gdi_committed_seq && (!ww->pend || my_seq > ww->pend_seq)) {
            ww->gdi_committed_seq = my_seq;
            ww->gdi_last = pick;
            gdi_mark_committed_locked(ww, pick, cs.gen, has_dmg ? &dmg : NULL);
            if (ww->configured && ww->shown && ww->surface) {
                if (gdi_commit(ww, g, has_dmg ? &dmg : NULL)) {
                    tt_wl_unlock();
                    flush();
                    return;
                }
            } else {
                ww->gdi_deferred = true;
            }
            if (g->busy == 0) {
                if (drain_pend_unlock(ww, g)) flush();
                return;
            }
        } else {
            if (ww->gdi_last == pick) ww->gdi_last = -1;
            g->valid = false;
            g->dirty.full = true;
            g->dirty.count = 0;
            if (g->busy == 0) {
                if (drain_pend_unlock(ww, g)) flush();
                return;
            }
        }
        tt_wl_unlock();
        return;
    }
    ww->pend = buf;
    ww->pend_w = w; ww->pend_h = h; ww->pend_alpha = want_alpha; ww->pend_composed = true;
    ww->pend_compose_gen = cs.gen;
    ww->pend_seq = my_seq;
    ww->pend_full = !has_dmg;
    if (has_dmg) ww->pend_damage = dmg;
    tt_wl_unlock();
    if (old_pend) pend_free(old_pend, old_pend_bytes);
}

/* Vulkan subsurface: scale the app-sized swapchain to the on-screen size when they differ
 * (mode emulation / DPI-unaware scaling). */
static void compute_placement(struct tt_wl_window *ww)
{
    ww->vk_x = ww->vk_y = 0; ww->vk_w = ww->surf_w; ww->vk_h = ww->surf_h;
    if (ww->app_w == ww->surf_w && ww->app_h == ww->surf_h) { ww->vk_x = ww->content_x; ww->vk_y = ww->content_y; return; }
    if (ww->app_w <= 0 || ww->app_h <= 0 || ww->surf_w <= 0 || ww->surf_h <= 0) return;
    static int scaling_mode;   /* 0 = unset, 1 = aspect (default), 2 = stretch, 3 = integer */
    int sm = __atomic_load_n(&scaling_mode, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!sm, 0)) {
        const char *mode = getenv("TITANIA_SCALING");
        sm = (mode && !strcmp(mode, "stretch")) ? 2 : (mode && !strcmp(mode, "integer")) ? 3 : 1;
        __atomic_store_n(&scaling_mode, sm, __ATOMIC_RELEASE);
    }
    int fit_x = 0, fit_y = 0, fit_w = ww->surf_w, fit_h = ww->surf_h;
    double ds = output_scale_locked(ww);
    /* Native physical resolution on a fractional-scaled output: logical axes can round
     * in opposite directions (+/-1 px), so map 1:1 to surf_w x surf_h to keep crisp pixels
     * and Wayland direct scanout instead of shrinking by 1-2 logical px (also when !proc_dpi_aware()). */
    bool native_scaled = ds > 1.0 &&
        abs(std::max(1, (int)lround(ww->app_w / ds)) - ww->surf_w) <= 1 &&
        abs(std::max(1, (int)lround(ww->app_h / ds)) - ww->surf_h) <= 1;
    if (sm != 2 && !native_scaled) {
        /* aspect-preserving fit (the default GPU-scaling mode on Windows drivers) */
        double sx = (double)ww->surf_w / ww->app_w, sy = (double)ww->surf_h / ww->app_h, s = sx < sy ? sx : sy;
        if (sm == 3 && s >= 1.0) s = floor(s);
        fit_w = (int)lround(ww->app_w * s); fit_h = (int)lround(ww->app_h * s);
        if (fit_w < 1) fit_w = 1;
        if (fit_h < 1) fit_h = 1;
        fit_x = (ww->surf_w - fit_w) / 2; fit_y = (ww->surf_h - fit_h) / 2;
    }
    int ox = 0, oy = 0;
    if (ww->content_x > 0 || ww->content_y > 0) {
        /* Preserve scaled non-client inset (menu bar / frame) on scaled surfaces. */
        int cx = ww->content_x > 0 ? (ww->content_x < ww->app_w ? ww->content_x : ww->app_w - 1) : 0;
        int cy = ww->content_y > 0 ? (ww->content_y < ww->app_h ? ww->content_y : ww->app_h - 1) : 0;
        ox = (int)lround((double)cx * fit_w / ww->app_w);
        oy = (int)lround((double)cy * fit_h / ww->app_h);
        if (ox >= fit_w) ox = fit_w - 1;
        if (oy >= fit_h) oy = fit_h - 1;
    }
    ww->vk_x = fit_x + ox; ww->vk_y = fit_y + oy;
    ww->vk_w = fit_w - ox; ww->vk_h = fit_h - oy;
}

static void place_content(struct tt_wl_window *ww, struct wl_surface *surf, struct wl_subsurface *sub, struct wp_viewport *&vp)
{
    if (sub) wl_subsurface_set_position(sub, ww->vk_x, ww->vk_y);
    /* Only attach a wp_viewport when scaling is actually needed; destroy it when returning to 1:1
     * so compositors (KWin) do not inhibit subsurface direct-scanout & tearing. Leave the source
     * rectangle unset (-1,-1,-1,-1) so a resize/DPI transition before swapchain recreation never
     * raises wp_viewport::out_of_buffer. */
    bool need_scale = (ww->app_w != ww->surf_w || ww->app_h != ww->surf_h) && ww->vk_w > 0 && ww->vk_h > 0;
    if (need_scale) {
        if (!vp && wl.viewporter && surf) vp = wp_viewporter_get_viewport(wl.viewporter, surf);
        if (vp) wp_viewport_set_destination(vp, ww->vk_w, ww->vk_h);
    } else if (vp) {
        wp_viewport_destroy(vp);
        vp = NULL;
    }
}
/* the content subsurfaces (vk_surface, its siblings, and child OpenGL subsurfaces) */
void tt_wl::update_vk_viewport(struct tt_wl_window *ww)
{
    compute_placement(ww);
    place_content(ww, ww->vk_surface, ww->vk_sub, ww->vk_viewport);
    for (auto *x = ww->vk_extras; x; x = x->next) place_content(ww, x->s, x->sub, x->vp);
    sync_gl_children(ww, false);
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
struct tt_wl_ks_t tt_wl::ks;
void tt_wl::ksi_active(void *d, struct zwp_keyboard_shortcuts_inhibitor_v1 *i)
{
    struct tt_wl_window *ww = (struct tt_wl_window *)d;
    tt_wl_lock(); if (ww->ksi == i) ww->ksi_active = true; tt_wl_unlock();
}
static void ksi_inactive(void *d, struct zwp_keyboard_shortcuts_inhibitor_v1 *i)
{
    struct tt_wl_window *ww = (struct tt_wl_window *)d;
    if (!ww) return;
    tt_wl_lock();
    bool changed = false;
    if (ww->ksi == i) {
        /* taken back while active and focused: the user's deactivation (not the initial state); a
         * leave in the same read makes it the focus change instead (ksi_focus_lost) */
        if (ww->ksi_active && wl.keyboard_focus == ww && ww->fullscreen) { ww->ksi_revoked = true; ww->ksi_revoke_batch = __atomic_load_n(&wl.batch, __ATOMIC_RELAXED); }
        ww->ksi_active = false;
        changed = update_inhibit_locked(ww);
    }
    tt_wl_unlock();
    if (changed) flush();
}
static const struct zwp_keyboard_shortcuts_inhibitor_v1_listener ksi_listener = { ksi_active, ksi_inactive };
/* under tt_wl_lock: the inhibitor ww should have now; returns true if the protocol state changed (caller flushes) */
bool tt_wl::update_inhibit_locked(struct tt_wl_window *ww)
{
    if (!ww || !ks.mgr) return false;
    if (!ks.parsed) {
        const char *e = getenv("TITANIA_INHIBIT_SHORTCUTS");
        ks.on = e && !strcmp(e, "1");
        ks.parsed = true;
    }
    if (!ww->fullscreen) ww->ksi_revoked = false;   /* a new fullscreen session asks again */
    bool want = ks.on && wl.seat && wl.keyboard && ww->surface && ww->shown && !ww->is_popup && ww->win
                && wl.keyboard_focus == ww && ww->fullscreen && !ww->ksi_revoked;
    if (want && !ww->ksi) {
        ww->ksi = zwp_keyboard_shortcuts_inhibit_manager_v1_inhibit_shortcuts(wl_cb_wrap(ks.mgr), ww->surface, wl.seat);
        if (!ww->ksi) return false;
        ww->ksi_active = false;
        zwp_keyboard_shortcuts_inhibitor_v1_add_listener(ww->ksi, &ksi_listener, ww);
        return true;
    } else if (!want && ww->ksi) {
        zwp_keyboard_shortcuts_inhibitor_v1_destroy(ww->ksi);
        ww->ksi = NULL; ww->ksi_active = false;
        return true;
    }
    return false;
}
void tt_wl::update_inhibit(struct tt_wl_window *ww)
{
    if (!ww || !ks.mgr) return;
    tt_wl_lock();
    bool changed = update_inhibit_locked(ww);
    tt_wl_unlock();
    if (changed) flush();
}
/* test hooks: 0 no inhibitor, 1 inhibitor the compositor has not activated (yet), 2 active, 3 none: the
 * user deactivated it in this fullscreen session */
static int test_inhibit_locked(struct tt_wl_window *ww) { return !ww ? 0 : ww->ksi ? (ww->ksi_active ? 2 : 1) : ww->ksi_revoked ? 3 : 0; }
int tt_wl_test_inhibit(struct tt_wl_window *ww)
{
    if (!ww) return 0;
    tt_wl_lock();
    int r = test_inhibit_locked(ww);
    tt_wl_unlock();
    return r;
}
/* under the lock: ww lost the keyboard. A deactivation that came in the same read was part of the
 * focus change (a compositor may send it before the leave), not the user's choice */
void tt_wl::ksi_focus_lost(struct tt_wl_window *ww)
{
    if (ww && ww->ksi_revoked && ww->ksi_revoke_batch == __atomic_load_n(&wl.batch, __ATOMIC_RELAXED)) ww->ksi_revoked = false;
}
/* test hook: the compositor deactivates ww's inhibitor (what its escape shortcut does), then the state;
 * leave: and the keyboard leaves in the same read */
int tt_wl_test_inhibit_deactivate(struct tt_wl_window *ww, bool leave)
{
    if (!ww) return 0;
    tt_wl_lock();
    bool changed = false;
    if (ww->ksi) {
        if (ww->ksi_active && wl.keyboard_focus == ww && ww->fullscreen) { ww->ksi_revoked = true; ww->ksi_revoke_batch = __atomic_load_n(&wl.batch, __ATOMIC_RELAXED); }
        ww->ksi_active = false;
        changed |= update_inhibit_locked(ww);
    }
    if (leave) { ksi_focus_lost(ww); changed |= update_inhibit_locked(ww); }
    int r = test_inhibit_locked(ww);
    tt_wl_unlock();
    if (changed) flush();
    return r;
}

/* ------------------------------------------------------------------ xdg-toplevel-icon-v1
 *
 * The window's icon (WM_SETICON, else the class icon) as the compositor shows it in its task bar and
 * window switcher. user32 hands over square premultiplied images, at their own sizes and the sizes
 * the compositor prefers (icon_size events); they are kept, and every mapping of the toplevel (its
 * role objects are made again) carries them again. Without the global the default icon stays. */
static bool parse_positive_u64(const char *s, uint64_t *out)
{
    if (!s || !*s) return false;
    for (const char *p = s; *p; p++) if (*p < '0' || *p > '9') return false;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno == ERANGE || !end || *end != 0 || v == 0) return false;
    *out = (uint64_t)v;
    return true;
}
static bool env_positive_u64(const char *name, uint64_t *out)
{
    if (char *v = tt_env_get(name)) {
        bool ok = parse_positive_u64(v, out);
        free(v);
        return ok;
    }
    return parse_positive_u64(getenv(name), out);
}
/* Per-program Wayland app_id: "steam_app_<id>" when SteamAppId/SteamGameId is a positive integer,
 * else the sanitized running .exe basename, falling back to "titania". Zero heap allocations. */
static const char *wl_app_id_buf(char *buf, size_t cap)
{
    uint64_t sid = 0;
    if (env_positive_u64("SteamAppId", &sid) || env_positive_u64("SteamGameId", &sid)) {
        snprintf(buf, cap, "steam_app_%llu", (unsigned long long)sid);
        return buf;
    }
    extern const char *tt_exe_path(void);
    const char *exe = tt_exe_path();
    if (!exe || !*exe) exe = (tt_argv && tt_argv[0]) ? tt_argv[0] : NULL;
    if (exe && *exe && cap > 1) {
        const char *base = exe;
        for (const char *p = exe; *p; p++) if (*p == '/' || *p == '\\') base = p + 1;
        size_t lim = cap - 1 < 200 ? cap - 1 : 200;
        size_t n = 0;
        bool has_alnum = false;
        for (const char *p = base; *p && n < lim; p++) {
            unsigned char c = (unsigned char)*p;
            if (c <= 0x20 || c == 0x7f || c == '/' || c == '\\') buf[n++] = '_';
            else {
                if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c >= 0x80) has_alnum = true;
                buf[n++] = (char)c;
            }
        }
        buf[n] = '\0';
        if (has_alnum && n > 0) return buf;
    }
    return "titania";
}
std::string tt_wl_app_id(void)
{
    char buf[208];
    const char *s = wl_app_id_buf(buf, sizeof buf);
    size_t len = strlen(s);
    std::string out;
    if (tt::try_str_reserve(out, len)) {
        out.assign(s, len);
        return out;
    }
    return "titania";
}

extern std::vector<tt_wl_icon_image> tt_wlhints_icon_scale(const std::vector<tt_wl_icon_image> &native_in, const std::vector<int> &sizes);
struct tt_wl_ti_icon_t tt_wl::ti_icon;
static void apply_icon(struct tt_wl_window *ww);
static bool try_copy_icon_images(const std::vector<tt_wl_icon_image> &src, std::vector<tt_wl_icon_image> &dst)
{
    dst.clear();
    if (!tt::try_vec_grow(dst, src.size())) return false;
    for (const tt_wl_icon_image &im : src) {
        tt_wl_icon_image copy;
        copy.size = im.size;
        if (!tt::try_vec_grow(copy.px, im.px.size())) { dst.clear(); return false; }
        copy.px.assign(im.px.begin(), im.px.end());
        dst.push_back(std::move(copy));
    }
    return true;
}
static bool try_probe_icon_scale(const std::vector<tt_wl_icon_image> &nat, const std::vector<int> &sizes)
{
    size_t bytes = 0;
    if (!tt::checked_mul(nat.size() + sizes.size(), sizeof(tt_wl_icon_image), &bytes)) return false;
    for (const tt_wl_icon_image &im : nat) {
        size_t pb = 0;
        if (!tt::checked_mul(im.px.size(), sizeof(uint32_t), &pb) || __builtin_add_overflow(bytes, pb, &bytes)) return false;
    }
    for (int sz : sizes) {
        size_t ib = 0;
        if (sz > 0 && gdi_buf_bytes(sz, sz, &ib)) {
            if (__builtin_add_overflow(bytes, ib, &bytes)) return false;
        }
    }
    return tt::try_alloc_probe(bytes);
}
static void icon_size(void *d, struct xdg_toplevel_icon_manager_v1 *m, int32_t size)
{
    (void)d; (void)m;
    size_t ib = 0;
    if (size > 0 && gdi_buf_bytes(size, size, &ib) && ib <= (size_t)INT32_MAX &&
        tt::try_vec_grow(ti_icon.pending, ti_icon.pending.size() + 1))
        ti_icon.pending.push_back(size);
}
static void icon_done(void *d, struct xdg_toplevel_icon_manager_v1 *m)
{
    (void)d; (void)m;
    tt_wl_lock();
    bool changed = (ti_icon.sizes != ti_icon.pending);
    ti_icon.sizes.swap(ti_icon.pending);
    ti_icon.pending.clear();
    bool reapplied = false;
    if (wl.ok) {
        for (struct tt_wl_window *ww : wl.toplevels) {
            if (ww && ww->win && ww->top && !ww->is_popup && ww->icon_images &&
                ((changed && ww->icon_native && !ww->icon_native->empty()) ||
                 (!ww->icon_on_top && !ww->icon_images->empty()))) {
                if (changed && ww->icon_native && !ww->icon_native->empty()) {
                    if (!try_probe_icon_scale(*ww->icon_native, ti_icon.sizes)) continue;
                    std::vector<tt_wl_icon_image> scaled = tt_wlhints_icon_scale(*ww->icon_native, ti_icon.sizes);
                    ww->icon_images->swap(scaled);
                }
                apply_icon(ww);
                reapplied = true;
            }
        }
    }
    tt_wl_unlock();
    if (reapplied) wl_mark_flush();
}
const struct xdg_toplevel_icon_manager_v1_listener tt_wl::icon_manager_listener = { icon_size, icon_done };
bool tt_wl_icon_supported(void) { return tt_wl_available() && ti_icon.mgr; }
std::vector<int> tt_wl_icon_sizes(void)
{
    std::vector<int> v;
    tt_wl_lock();
    if (tt::try_vec_grow(v, ti_icon.sizes.size())) v = ti_icon.sizes;
    tt_wl_unlock();
    return v;
}
void tt_wl::icon_release(struct xdg_toplevel_icon_v1 *icon, std::vector<struct wl_buffer *> *bufs)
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
        uint64_t total64 = 0;
        for (const tt_wl_icon_image &i : *imgs) {
            size_t ibytes = 0;
            if (!gdi_buf_bytes(i.size, i.size, &ibytes) || i.px.size() < ibytes / 4u) return;
            total64 += ibytes;
            if (total64 > (uint64_t)INT32_MAX) return;
        }
        size_t total = (size_t)total64;
        int fd = memfd_create("titania-icon", MFD_CLOEXEC);
        void *map = fd >= 0 && total > 0 && tt_fd_fill(fd, total) ? mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
        if (map == MAP_FAILED) { if (fd >= 0) close(fd); return; }
        struct wl_shm_pool *pool = wl_shm_create_pool(wl.shm, fd, (int32_t)total);
        struct xdg_toplevel_icon_v1 *icon = pool ? xdg_toplevel_icon_manager_v1_create_icon(ti_icon.mgr) : NULL;
        std::vector<struct wl_buffer *> *bufs = icon ? new (std::nothrow) std::vector<struct wl_buffer *> : NULL;
        if (!bufs || !tt::try_vec_grow(*bufs, imgs->size())) {
            delete bufs;
            if (icon) xdg_toplevel_icon_v1_destroy(icon);
            if (pool) wl_shm_pool_destroy(pool);
            munmap(map, total);
            close(fd);
            return;
        }
        size_t off = 0;
        for (const tt_wl_icon_image &i : *imgs) {
            size_t ibytes = (size_t)i.size * (size_t)i.size * 4u;
            memcpy((char *)map + off, i.px.data(), ibytes);
            struct wl_buffer *b = wl_shm_pool_create_buffer(pool, (int32_t)off, i.size, i.size, (int32_t)((uint32_t)i.size * 4u), WL_SHM_FORMAT_ARGB8888);
            if (b) { xdg_toplevel_icon_v1_add_buffer(icon, b, 1); bufs->push_back(b); }
            off += ibytes;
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
bool tt_wl_icon_known(struct tt_wl_window *ww)
{
    if (!ww) return false;
    tt_wl_lock();
    bool r = ww->icon_images != NULL;
    tt_wl_unlock();
    return r;
}
int tt_wl::icon_sets;   /* image sets alive (test hook: freed with their window) */
void tt_wl_set_icon(struct tt_wl_window *ww, const std::vector<tt_wl_icon_image> &images)
{
    if (!ww || !wl.ok) return;
    std::vector<tt_wl_icon_image> nat_copy;
    if (!try_copy_icon_images(images, nat_copy)) return;
    std::vector<int> snap_sizes;
    tt_wl_lock();
    if (!ww->win) { tt_wl_unlock(); return; }
    if (!tt::try_vec_grow(snap_sizes, ti_icon.sizes.size())) { tt_wl_unlock(); return; }
    snap_sizes = ti_icon.sizes;
    tt_wl_unlock();
    if (!try_probe_icon_scale(nat_copy, snap_sizes)) return;
    std::vector<tt_wl_icon_image> scaled = tt_wlhints_icon_scale(nat_copy, snap_sizes);
    std::vector<tt_wl_icon_image> old_nat, old_img;
    tt_wl_lock();
    if (!ww->win) { tt_wl_unlock(); return; }
    if (ti_icon.sizes != snap_sizes) {
        if (!try_probe_icon_scale(nat_copy, ti_icon.sizes)) { tt_wl_unlock(); return; }
        scaled = tt_wlhints_icon_scale(nat_copy, ti_icon.sizes);
    }
    if (!ww->icon_images) {
        auto *imgs = new (std::nothrow) std::vector<tt_wl_icon_image>;
        auto *nat  = imgs ? new (std::nothrow) std::vector<tt_wl_icon_image> : NULL;
        if (!nat) { delete imgs; tt_wl_unlock(); return; }
        ww->icon_images = imgs;
        ww->icon_native = nat;
        icon_sets++;
    } else if (!ww->icon_native) {
        ww->icon_native = new (std::nothrow) std::vector<tt_wl_icon_image>;
        if (!ww->icon_native) { tt_wl_unlock(); return; }
    }
    old_nat.swap(*ww->icon_native);
    ww->icon_native->swap(nat_copy);
    old_img.swap(*ww->icon_images);
    ww->icon_images->swap(scaled);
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
struct tt_wl_dlg_t tt_wl::dlg;
/* a toplevel that can be a parent: xdg-shell takes a parent that is not mapped for none */
bool tt_wl::toplevel_mapped(struct tt_wl_window *p) { return p && p->top && !p->is_popup && p->shown && p->configured; }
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
    struct tt_wl_window *slow = p, *fast = p;
    while (fast) {
        if (fast == ww) { p = NULL; break; }
        fast = fast->parent_sent;
        if (!fast) break;
        if (fast == ww) { p = NULL; break; }
        fast = fast->parent_sent;
        slow = slow->parent_sent;
        if (fast == slow) { p = NULL; break; }
    }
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
void tt_wl::drop_dialog(struct tt_wl_window *ww)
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
    map_child_popups(ww);
}
/* under the lock: ww's toplevel is unmapped and destroyed: its children went to its own parent
 * (xdg-shell), then they are left without one while ww is not mapped */
void tt_wl::owner_gone(struct tt_wl_window *ww)
{
    for (struct tt_wl_window *c : dlg.owned)
        if (c->parent_sent == ww) { c->parent_sent = ww->parent_sent; c->parent_gen = ww->parent_gen; apply_dialog(c); }
}
void tt_wl_set_owner(struct tt_wl_window *ww, struct tt_wl_window *owner, bool dialog, bool modal)
{
    if (!ww) return;
    tt_wl_lock();
    if (!ww->win) { tt_wl_unlock(); return; }
    if (owner && !owner->win) owner = NULL;
    auto it = std::find(dlg.owned.begin(), dlg.owned.end(), ww);
    if (owner) {
        if (it == dlg.owned.end()) {
            if (!tt::try_vec_grow(dlg.owned, dlg.owned.size() + 1)) { tt_wl_unlock(); return; }
            dlg.owned.push_back(ww);
        }
    } else if (it != dlg.owned.end()) {
        *it = dlg.owned.back();
        dlg.owned.pop_back();
    }
    ww->owner_ww = owner; ww->want_dialog = dialog; ww->want_modal = modal;
    if (wl.ok) apply_dialog(ww);
    tt_wl_unlock();
    if (wl.ok) flush();
}
/* Test hook (TITANIA_TEST_HOOKS=1): H17B-12 destroyed ww & owner guards in tt_wl_set_icon & tt_wl_set_owner. */
int tt_wl_test_h17b12(void)
{
    struct tt_wl_window dead = {};
    struct tt_wl_window live_ww = {};
    live_ww.win = (tt_window *)(uintptr_t)1;
    tt_wl_lock();
    int before_sets = icon_sets;
    size_t before_owned = dlg.owned.size();
    bool saved_ok = wl.ok;
    wl.ok = true;
    tt_wl_unlock();

    std::vector<tt_wl_icon_image> imgs(1);
    imgs[0].size = 2;
    imgs[0].px.assign(4, 0xFF112233u);
    tt_wl_set_icon(&dead, imgs);
    tt_wl_set_owner(&dead, &live_ww, true, true);
    tt_wl_set_owner(&live_ww, &dead, true, true);

    tt_wl_lock();
    wl.ok = saved_ok;
    bool ok = (dead.icon_images == NULL) && (icon_sets == before_sets) &&
              (live_ww.owner_ww == NULL) &&
              (dlg.owned.size() == before_owned) &&
              (std::find(dlg.owned.begin(), dlg.owned.end(), &dead) == dlg.owned.end()) &&
              (std::find(dlg.owned.begin(), dlg.owned.end(), &live_ww) == dlg.owned.end());
    tt_wl_unlock();
    return ok ? 1 : 0;
}
/* Test hook (TITANIA_TEST_HOOKS=1): H18A-8 late icon_done re-scales icon_images for updated ti_icon.sizes (incl. >1024px). */
int tt_wl_test_h18a_surface(tt_window *w)
{
    if (!w) return 0;
    tt_wl_lock();
    std::vector<int> saved_sizes, saved_pending;
    saved_sizes.swap(ti_icon.sizes);
    saved_pending.swap(ti_icon.pending);
    bool saved_ok = wl.ok;
    struct xdg_toplevel_icon_manager_v1 *saved_mgr = ti_icon.mgr;
    int saved_sets = icon_sets;
    ti_icon.mgr = NULL;   /* keep apply_icon a no-op on Wayland proxies */
    wl.ok = true;

    struct tt_wl_window tmp = {};
    tmp.win = w;
    tmp.top = (struct xdg_toplevel *)(uintptr_t)1;
    if (!tt::try_vec_grow(wl.toplevels, wl.toplevels.size() + 1)) {
        ti_icon.sizes.swap(saved_sizes);
        ti_icon.pending.swap(saved_pending);
        ti_icon.mgr = saved_mgr;
        wl.ok = saved_ok;
        tt_wl_unlock();
        return 0;
    }
    wl.toplevels.push_back(&tmp);
    tt_wl_unlock();

    std::vector<tt_wl_icon_image> nat(1);
    nat[0].size = 32;
    nat[0].px.assign(32u * 32u, 0xFF336699u);
    tt_wl_set_icon(&tmp, nat);

    icon_size(NULL, NULL, 48);
    icon_size(NULL, NULL, 1028);
    icon_done(NULL, NULL);

    tt_wl_lock();
    bool has32 = false, has48 = false, has1028 = false;
    if (tmp.icon_images) {
        for (const auto &im : *tmp.icon_images) {
            if (im.size == 32) has32 = true;
            else if (im.size == 48) has48 = true;
            else if (im.size == 1028) has1028 = true;
        }
    }
    for (size_t i = 0; i < wl.toplevels.size(); i++) {
        if (wl.toplevels[i] == &tmp) { wl.toplevels[i] = wl.toplevels.back(); wl.toplevels.pop_back(); break; }
    }
    if (tmp.icon_images) { delete tmp.icon_images; tmp.icon_images = NULL; }
    if (tmp.icon_native) { delete tmp.icon_native; tmp.icon_native = NULL; }
    icon_sets = saved_sets;
    ti_icon.sizes = std::move(saved_sizes);
    ti_icon.pending = std::move(saved_pending);
    ti_icon.mgr = saved_mgr;
    wl.ok = saved_ok;
    tt_wl_unlock();
    bool solid_ok = test_solid_buffer_null_pool();
    return (has32 && has48 && has1028 && solid_ok) ? 0x02 : 0;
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

static void attn_done(void *d, struct xdg_activation_token_v1 *t, const char *token)
{
    attention *a = (attention *)d;
    tt_wl_lock();
    if (a->ww && a->ww->surface && wl.activation) {
        xdg_activation_v1_activate(wl.activation, token, a->ww->surface);
        if (a->focus) a->ww->act_sent++; else a->ww->attn_sent++;
    }
    if (a->ww) (a->focus ? a->ww->act : a->ww->attn) = NULL;
    tt_wl_unlock();
    xdg_activation_token_v1_destroy(t);
    delete a;
    wl_mark_flush();
}
static const struct xdg_activation_token_v1_listener attn_listener = { attn_done };
/* under the lock: a token without a serial for ww, activated as it comes */
static bool attention_locked(struct tt_wl_window *ww)
{
    ww->attn_requests++;
    bool ok = wl.activation && ww->surface && ww->top;
    if (ok && !ww->attn) {   /* one token at a time: the window demands attention already */
        struct xdg_activation_token_v1 *t = xdg_activation_v1_get_activation_token(wl_cb_wrap(wl.activation));
        if (!t) return false;
        attention *a = new (std::nothrow) attention{ ww, t, false };
        if (!a) { xdg_activation_token_v1_destroy(t); return false; }
        ww->attn = a;
        xdg_activation_token_v1_add_listener(a->token, &attn_listener, a);
        /* Omit set_surface (requestor surface) and set_serial so compositors like KWin treat this as
         * demands-attention rather than a same-app focus transfer (wlhints L2013). */
        char app_id_buf[208];
        xdg_activation_token_v1_set_app_id(a->token, wl_app_id_buf(app_id_buf, sizeof app_id_buf));   /* the toplevels' app_id */
        xdg_activation_token_v1_commit(a->token);
    }
    return ok;
}
bool tt_wl_request_attention(struct tt_wl_window *ww)
{
    if (!ww || !wl.ok) return false;
    tt_wl_lock();
    bool ok = attention_locked(ww);
    tt_wl_unlock();
    flush();
    return ok;
}
/* under the lock: SetForegroundWindow was denied, ww's task bar entry flashes: once per focus loss (until the keyboard comes
 * back to one of our surfaces). Bug (review 241 M3): a game calling it every frame in the background asked the compositor
 * for a token and an activation every frame. */
static void demand_attention_locked(struct tt_wl_window *ww)
{
    unsigned e = __atomic_load_n(&wl.focus_epoch, __ATOMIC_ACQUIRE);
    if (ww->attn_epoch == e) return;
    ww->attn_epoch = e;
    attention_locked(ww);
}
void tt_wl_demand_attention(struct tt_wl_window *ww)
{
    if (!ww || !wl.ok) return;
    tt_wl_lock();
    if (!ww->configured) { ww->want_attention = true; ww->want_focus = false; }   /* at its map (activate_mapped) */
    else demand_attention_locked(ww);
    tt_wl_unlock();
    flush();
}
/* ------------------------------------------------------------------ foreground (SetForegroundWindow, BringWindowToTop)
 * Windows lets the foreground process, and a process it started, bring its windows to the front; others get a flashing
 * task bar button instead. Wayland's form of that permission is an xdg_activation token: one made with the serial of an
 * input event on our focused surface moves the focus to another of our windows, and one a launcher hands over in
 * XDG_ACTIVATION_TOKEN (the desktop, Steam, a Titania parent: tt_wl_child_token_end) lets the program's first
 * window take the focus as it maps. The variable is taken out of the host environment at start, so it is used once and
 * never inherited stale. */
static pthread_mutex_t startup_lock = PTHREAD_MUTEX_INITIALIZER;
static char *startup_token;         /* until used; under startup_lock */
static int64_t startup_expire_ns;   /* 0: env XDG_ACTIVATION_TOKEN (no expiry); >0: CLOCK_MONOTONIC deadline for runtime token */
static int startup_used;            /* test hook: activate requests made with it */
static constexpr int64_t TRAY_TOKEN_TTL_NS = 5000000000LL;   /* 5 seconds */
static int64_t tray_menu_until_ns;  /* atomic CLOCK_MONOTONIC deadline (2s after SNI ContextMenu) */
static constexpr int64_t TRAY_MENU_TTL_NS = 2000000000LL;    /* 2 seconds */

static void prune_startup_token_locked(void)
{
    if (startup_token && startup_expire_ns > 0 && mono_ns() > startup_expire_ns) {
        free(startup_token);
        startup_token = NULL;
        startup_expire_ns = 0;
    }
}
void tt_wl_take_startup_token(void)
{
    const char *t = getenv("XDG_ACTIVATION_TOKEN");
    size_t n = t ? strlen(t) : 0;
    if (n && n < TT_WL_TOKEN_MAX) {
        pthread_mutex_lock(&startup_lock);
        free(startup_token);
        startup_token = strdup(t);
        startup_expire_ns = 0;
        pthread_mutex_unlock(&startup_lock);
    }
    extern void tt_unix_env_unset(const char *name);
    tt_unix_env_unset("XDG_ACTIVATION_TOKEN");
}
void tt_wl_set_activation_token(const char *token)
{
    if (!token || !*token) return;
    size_t n = strlen(token);
    if (n >= TT_WL_TOKEN_MAX) return;
    char *copy = strdup(token);
    if (!copy) return;
    pthread_mutex_lock(&startup_lock);
    free(startup_token);
    startup_token = copy;
    startup_expire_ns = mono_ns() + TRAY_TOKEN_TTL_NS;
    pthread_mutex_unlock(&startup_lock);
}
extern "C" void tt_shm_tray_menu_publish(int64_t until_ns);
extern "C" int64_t tt_shm_tray_menu_read(void);
extern "C" bool tt_shm_tray_token_publish(const char *tok, size_t len, int64_t until_ns);
extern "C" bool tt_shm_tray_token_peek(int64_t now_ns);
extern "C" bool tt_shm_tray_token_take(char *out, size_t cap, int64_t now_ns);
extern "C" void tt_shm_tray_token_expire(void);

void tt_wl_set_tray_activation_token(const char *token)
{
    if (!token || !*token) return;
    size_t n = strlen(token);
    if (n >= TT_WL_TOKEN_MAX) return;
    int64_t until = mono_ns() + TRAY_TOKEN_TTL_NS;
    if (tt_shm_tray_token_publish(token, n, until)) {
        pthread_mutex_lock(&startup_lock);
        if (startup_token && startup_expire_ns > 0) {
            free(startup_token);
            startup_token = NULL;
            startup_expire_ns = 0;
        }
        pthread_mutex_unlock(&startup_lock);
        return;
    }
    tt_wl_set_activation_token(token);
}
bool tt_wl_has_runtime_token(void)
{
    pthread_mutex_lock(&startup_lock);
    prune_startup_token_locked();
    bool r = startup_token != NULL && startup_expire_ns > 0;
    pthread_mutex_unlock(&startup_lock);
    return r || tt_shm_tray_token_peek(mono_ns());
}
void tt_wl_note_tray_menu(void)
{
    int64_t until = mono_ns() + TRAY_MENU_TTL_NS;
    __atomic_store_n(&tray_menu_until_ns, until, __ATOMIC_RELEASE);
    tt_shm_tray_menu_publish(until);
}
bool tt_wl::tray_menu_pending(void)
{
    int64_t until = __atomic_load_n(&tray_menu_until_ns, __ATOMIC_ACQUIRE);
    int64_t shm_until = tt_shm_tray_menu_read();
    if (shm_until > until) until = shm_until;
    return until > 0 && mono_ns() <= until;
}
static bool have_startup_token(void)
{
    pthread_mutex_lock(&startup_lock);
    prune_startup_token_locked();
    bool r = startup_token != NULL;
    pthread_mutex_unlock(&startup_lock);
    return r || tt_shm_tray_token_peek(mono_ns());
}
static char *take_startup_token(void)
{
    pthread_mutex_lock(&startup_lock);
    prune_startup_token_locked();
    if (startup_token && startup_expire_ns > 0) {
        char *t = startup_token;
        startup_token = NULL;
        startup_expire_ns = 0;
        pthread_mutex_unlock(&startup_lock);
        return t;
    }
    pthread_mutex_unlock(&startup_lock);
    char buf[TT_WL_TOKEN_MAX];
    if (tt_shm_tray_token_take(buf, sizeof buf, mono_ns())) return strdup(buf);
    pthread_mutex_lock(&startup_lock);
    prune_startup_token_locked();
    char *t = startup_token;
    startup_token = NULL;
    startup_expire_ns = 0;
    pthread_mutex_unlock(&startup_lock);
    return t;
}
/* under the lock: activate ww with the launcher's or desktop shell's token; false: there is none (left) */
bool tt_wl::startup_activate(struct tt_wl_window *ww)
{
    if (!wl.activation || !ww->surface) return false;
    char *t = take_startup_token();
    if (!t) return false;
    xdg_activation_v1_activate(wl.activation, t, ww->surface);
    __atomic_add_fetch(&startup_used, 1, __ATOMIC_RELAXED);
    free(t);
    return true;
}
/* under the lock: a token for ww made with the serial of our last input on the focused surface; false: we do not
 * have the keyboard focus (or the compositor cannot do it) */
bool tt_wl::focus_request(struct tt_wl_window *ww)
{
    struct tt_wl_window *f = wl.keyboard_focus;
    if (!wl.activation || !wl.seat || !f || !f->surface || !ww->surface) return false;
    ww->act_requests++;
    if (ww->act) return true;   /* one is on its way */
    struct xdg_activation_token_v1 *t = xdg_activation_v1_get_activation_token(wl_cb_wrap(wl.activation));
    if (!t) return false;
    attention *a = new (std::nothrow) attention{ ww, t, true };
    if (!a) { xdg_activation_token_v1_destroy(t); return false; }
    ww->act = a;
    xdg_activation_token_v1_add_listener(a->token, &attn_listener, a);
    xdg_activation_token_v1_set_serial(a->token, wl.last_serial, wl.seat);
    xdg_activation_token_v1_set_surface(a->token, f->surface);
    char app_id_buf[208];
    xdg_activation_token_v1_set_app_id(a->token, wl_app_id_buf(app_id_buf, sizeof app_id_buf));
    xdg_activation_token_v1_commit(a->token);
    return true;
}
/* under the lock: ww's toplevel was just mapped (its first configure acked and committed with a buffer). Windows
 * activates a program's first shown window when a launcher in the foreground started it: the launcher's token does
 * that here, unless one of our windows has the focus already (an input-serial token does then; the launcher's stays for
 * a child, tt_wl_child_token_end). It goes to the first such window, a splash screen too: Windows' permission is the
 * process's (until input elsewhere), not one window's, and the splash's focus makes the input-serial tokens for the
 * windows after it. Do not make it per window. A SetForegroundWindow made before the map asks for the focus now, or
 * flashes when it was denied (another program in front). */
namespace tt_wl {
void send_minimized_locked(struct tt_wl_window *ww);
void state_roles_reset(struct tt_wl_window *ww);
void state_on_configure(struct tt_wl_window *ww, bool pending_fs, bool pending_max, bool fs_done_now, bool max_done_now);
}
static inline bool is_tray_placeholder_toplevel(const struct tt_wl_window *ww)
{
    return wl.layer_shell && !ww->is_layer && !ww->is_popup && ww->app_w <= 2 && ww->app_h <= 2 && tray_menu_pending();
}
static bool activate_mapped(struct tt_wl_window *ww)
{
    if (!ww->top || ww->is_popup) return false;
    bool want = ww->want_focus, flash = ww->want_attention;
    ww->want_focus = ww->want_attention = false;
    /* shown minimized (SW_SHOWMINIMIZED, WS_MINIMIZE): a compositor ignores set_minimized before the map (KWin
     * focused the window instead, and the focus restored it); sync tracks when KWin processed it (P2W-2) */
    if (ww->win && ww->win->minimized) { send_minimized_locked(ww); return true; }
    bool rt_tok = tt_wl_has_runtime_token();
    if (ww->win && ((ww->win->exstyle & 0x08000000 /* WS_EX_NOACTIVATE */) || ww->passive || tt_window_is_click_through(ww->win)) && !want && !flash && !rt_tok) return false;
    if (wl.keyboard_focus == ww) return false;
    /* (a WS_EX_NOACTIVATE or click-through window the compositor focused anyway is not one: on Windows it never steals focus on map) */
    struct tt_wl_window *f = wl.keyboard_focus;
    /* Deferred attention from a denied SetForegroundWindow before map (wl.focus_away or LSFW_LOCK):
     * deliver it on map even if another window of ours gained focus in between (KWin activating a
     * prior attention target before this window's first configure, wlhints L2013), unless a newer
     * SetForegroundWindow succeeded or a startup/runtime token activates ww now. */
    if (flash && !want) {
        if (rt_tok && is_tray_placeholder_toplevel(ww)) return false;
        demand_attention_locked(ww);
        return true;
    }
    /* KWR-5: when our process already holds keyboard focus, the compositor focuses newly mapped toplevels itself */
    if (f && !(f->win && ((f->win->exstyle & 0x08000000) || tt_window_is_click_through(f->win))) && !rt_tok) return false;
    /* SDL3/CEF tray menus first map as a throwaway <= 2x2 xdg_toplevel before WM_NCCALCSIZE + resize promotes
     * them to zwlr_layer_surface_v1: keep the one-shot SNI activation token for layer_configure(). */
    if (rt_tok && is_tray_placeholder_toplevel(ww)) return false;
    if (startup_activate(ww)) return true;
    if (want && focus_request(ww)) return false;
    return false;
}
int tt_wl_activate(struct tt_wl_window *ww)
{
    if (!ww || !wl.ok) return 1;   /* no compositor to ask: the window is in front */
    tt_wl_lock();
    int r = 1;
    if (ww->layer_note && ww->is_layer) r = wl.keyboard_focus || !wl.focus_away || have_startup_token();   /* tt_wl_note_activated asks, once it is the active window */
    else if (ww->is_layer && !ww->layer_note && ww->configured && wl.keyboard_focus != ww && tt_wl_has_runtime_token()) { startup_activate(ww); }
    else if (!ww->top || ww->is_popup || wl.keyboard_focus == ww) {}   /* nothing to ask for */
    else if (!ww->configured) {                                   /* asked for when it is mapped */
        if (wl.focus_away && !have_startup_token() && !tray_menu_pending()) r = 0;        /* nothing will be able to ask (review 241 L3) */
        else { ww->want_focus = true; ww->want_attention = false; }
    }
    else if (tt_wl_has_runtime_token() && is_tray_placeholder_toplevel(ww)) {}
    else if ((wl.keyboard_focus && !tt_wl_has_runtime_token()) ? (focus_request(ww) || startup_activate(ww))
                                                               : (startup_activate(ww) || focus_request(ww))) {}   /* (ours: the launcher's token stays for a child) */
    else if (wl.keyboard_focus) {}                                /* ours, but the compositor has no xdg_activation_v1 */
    else if (wl.focus_away && !tray_menu_pending()) r = 0;        /* another program is in front: not ours to take */
    tt_wl_unlock();
    flush();
    return r;
}
bool tt_wl_may_activate(void)
{
    if (!wl.ok) return true;
    tt_wl_lock();
    bool r = wl.keyboard_focus || !wl.focus_away || have_startup_token() || tray_menu_pending();
    tt_wl_unlock();
    return r;
}
/* CreateProcess: a token for the child (XDG_ACTIVATION_TOKEN in its host environment). A process with the keyboard
 * focus makes one with its last input serial (Windows: the foreground process's child may take the foreground); one
 * that has none passes on its launcher's token while unused (a launcher stub that starts the real game). Asked for as
 * CreateProcess starts (tt_wl_child_token_begin), so the round trip overlaps its setup, and collected as the child's
 * environment is built (tt_wl_child_token_end), waiting until 100 ms after the start for the compositor. */
struct child_token { char *tok; bool done, abandoned; struct timespec end; };
static pthread_mutex_t child_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t child_cond = PTHREAD_COND_INITIALIZER;
static void child_token_done(void *d, struct xdg_activation_token_v1 *t, const char *token)
{
    child_token *c = (child_token *)d;
    pthread_mutex_lock(&child_lock);
    if (c->abandoned) delete c;
    else { c->tok = token && *token && strlen(token) < TT_WL_TOKEN_MAX ? strdup(token) : NULL; c->done = true; pthread_cond_broadcast(&child_cond); }
    pthread_mutex_unlock(&child_lock);
    xdg_activation_token_v1_destroy(t);
    wl_mark_flush();
}
static const struct xdg_activation_token_v1_listener child_token_listener = { child_token_done };
static int child_tokens, child_requests;   /* test hooks: tokens made for children, asked for them */
void *tt_wl_child_token_begin(void)
{
    child_token *c = NULL;
    if (wl.ok && pthread_self() != wl.thread) {
        tt_wl_lock();
        struct tt_wl_window *f = wl.keyboard_focus;
        if (wl.activation && wl.seat && f && f->surface) {
            struct xdg_activation_token_v1 *t = xdg_activation_v1_get_activation_token(wl_cb_wrap(wl.activation));
            if (t) {
                c = new (std::nothrow) child_token{ NULL, false, false, {} };
                if (c) {
                    clock_gettime(CLOCK_MONOTONIC, &c->end);
                    c->end.tv_nsec += 100000000L;
                    if (c->end.tv_nsec >= 1000000000L) { c->end.tv_sec++; c->end.tv_nsec -= 1000000000L; }
                    xdg_activation_token_v1_add_listener(t, &child_token_listener, c);
                    xdg_activation_token_v1_set_serial(t, wl.last_serial, wl.seat);
                    xdg_activation_token_v1_set_surface(t, f->surface);
                    char app_id_buf[208];
                    xdg_activation_token_v1_set_app_id(t, wl_app_id_buf(app_id_buf, sizeof app_id_buf));
                    xdg_activation_token_v1_commit(t);
                    __atomic_add_fetch(&child_requests, 1, __ATOMIC_RELAXED);
                } else {
                    xdg_activation_token_v1_destroy(t);
                }
            }
        }
        tt_wl_unlock();
        flush();
    }
    return c;
}
bool tt_wl_child_token_end(void *h, char *buf, size_t cap)
{
    child_token *c = (child_token *)h;
    bool ok = false;
    if (buf && cap) buf[0] = 0;
    if (c) {
        pthread_mutex_lock(&child_lock);
        /* (CLOCK_MONOTONIC: a wall-clock set neither lengthens nor skips the wait; review 241 M2) */
        while (buf && !c->done && pthread_cond_clockwait(&child_cond, &child_lock, CLOCK_MONOTONIC, &c->end) == 0) {}
        ok = buf && c->done && c->tok && strlen(c->tok) < cap;
        if (ok) { strcpy(buf, c->tok); __atomic_add_fetch(&child_tokens, 1, __ATOMIC_RELAXED); }
        if (c->done) { free(c->tok); delete c; } else c->abandoned = true;   /* the token comes for nobody */
        pthread_mutex_unlock(&child_lock);
    }
    if (ok || !buf || cap < 2) return ok;
    pthread_mutex_lock(&startup_lock);
    prune_startup_token_locked();
    ok = startup_token && startup_expire_ns == 0 && strlen(startup_token) < cap;
    if (ok) strcpy(buf, startup_token);
    pthread_mutex_unlock(&startup_lock);
    return ok;
}
/* test hooks: [0] focus tokens asked for ww, [1] activate requests made with them, [2] activate requests made with the
 * launcher's/runtime token (any ww), [3] an activation token is still unused, [4] tokens made for children, [5] ww has
 * the keyboard focus, [6] tokens asked for children (any ww), [7] an unexpired runtime token is pending, [8] force-expire
 * any pending runtime token (for TTL testing) */
int tt_wl_test_activate(struct tt_wl_window *ww, int what)
{
    if ((what >= 2 && what <= 4) || what == 6 || what == 7 || what == 8) {
        if (what == 8) tt_shm_tray_token_expire();
        pthread_mutex_lock(&startup_lock);
        if (what == 8 && startup_token && startup_expire_ns > 0) startup_expire_ns = 1;
        prune_startup_token_locked();
        bool local_any = startup_token != NULL;
        bool local_rt  = startup_token != NULL && startup_expire_ns > 0;
        pthread_mutex_unlock(&startup_lock);
        int r = what == 2 ? __atomic_load_n(&startup_used, __ATOMIC_RELAXED)
              : what == 3 ? (local_any || tt_shm_tray_token_peek(mono_ns()))
              : what == 4 ? __atomic_load_n(&child_tokens, __ATOMIC_RELAXED)
              : what == 6 ? __atomic_load_n(&child_requests, __ATOMIC_RELAXED)
              : what == 7 ? (local_rt || tt_shm_tray_token_peek(mono_ns()))
              : 0;
        return r;
    }
    if (!ww) return -1;
    tt_wl_lock();
    int r = what == 0 ? ww->act_requests : what == 1 ? ww->act_sent : wl.keyboard_focus == ww;
    tt_wl_unlock();
    return r;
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

static void wm_ping(void *d, struct xdg_wm_base *b, uint32_t serial) { (void)d; xdg_wm_base_pong(b, serial); wl_mark_flush(); }
const struct xdg_wm_base_listener tt_wl::wm_base_listener = { wm_ping };

/* A resize the compositor runs ends with the first configure without the resizing state: the pointer
 * may be outside the window then (no wl_pointer.enter comes back), and the modal loop must still end. */
void tt_wl::grab_resize_state(struct tt_wl_window *ww, bool resizing)
{
    tt_wl_lock();
    bool end = false;
    if (wl.grab_ww == ww && wl.grab_edges) {
        if (resizing) wl.grab_resizing = true;
        else if (wl.grab_resizing) end = true;
    }
    tt_wl_unlock();
    if (end) grab_end();
}
static void top_configure(void *d, struct xdg_toplevel *t, int32_t w, int32_t h, struct wl_array *states)
{
    struct tt_wl_window *ww = ((tt_wl_window*)d);
    bool pending_fs = false, pending_max = false, pending_act = false, pending_tiled = false, resizing = false, pending_suspended = false;
    for (uint32_t *s = (uint32_t *)states->data; (const char *)s < (const char *)states->data + states->size; s++) {
        if (*s == XDG_TOPLEVEL_STATE_FULLSCREEN) pending_fs = true;
        else if (*s == XDG_TOPLEVEL_STATE_MAXIMIZED) pending_max = true;
        else if (*s == XDG_TOPLEVEL_STATE_ACTIVATED) pending_act = true;
        else if (*s == XDG_TOPLEVEL_STATE_RESIZING) resizing = true;
        else if (*s >= 5 && *s <= 8) pending_tiled = true; /* XDG_TOPLEVEL_STATE_TILED_LEFT..BOTTOM */
        else if (*s == 9 /* XDG_TOPLEVEL_STATE_SUSPENDED */) pending_suspended = true;
    }
    tt_wl_lock();
    if (!ww || !t || ww->top != t) { tt_wl_unlock(); return; }
    ww->pending_w = w; ww->pending_h = h;
    ww->pending_fs = pending_fs; ww->pending_max = pending_max; ww->pending_act = pending_act;
    ww->pending_tiled = pending_tiled; ww->pending_resizing = resizing; ww->pending_suspended = pending_suspended;
    tt_wl_unlock();
    grab_resize_state(ww, resizing);
}
static void top_close(void *d, struct xdg_toplevel *t)
{
    struct tt_wl_window *ww = ((tt_wl_window*)d);
    tt_wl_lock();
    tt_window *win = (ww && t && ww->top == t && ww->shown) ? ww->win : NULL;
    HWND hwnd = win ? win->hwnd : NULL;
    tt_wl_unlock();
    if (win) {
        TT_TRACE("wayland: close window %p\n", (void *)hwnd);
        tt_user_on_close(win);
    }
}
void tt_wl::test_stale_top_close(struct tt_wl_window *ww)
{
    if (!ww) return;
    /* Deliver a stale xdg_toplevel.close (mismatched proxy) and, when hidden, current proxy: both must be ignored. */
    top_close(ww, (struct xdg_toplevel *)(uintptr_t)0x1);
    tt_wl_lock();
    struct xdg_toplevel *cur = ww->shown ? NULL : ww->top;
    tt_wl_unlock();
    if (cur) top_close(ww, cur);
}
static void top_bounds(void *d, struct xdg_toplevel *t, int32_t w, int32_t h) {}
static void top_caps(void *d, struct xdg_toplevel *t, struct wl_array *c) {}
static const struct xdg_toplevel_listener toplevel_listener = { top_configure, top_close, top_bounds, top_caps };

/* An xdg_surface.configure is dispatched on the event thread; meanwhile the window's thread may have
 * hidden the window (new role objects) or destroyed it. Under the Wayland lock the event's
 * xdg_surface must still be the window's current one, with its surface, else the proxy is dead and
 * acking it or committing the surface is a protocol error or a crash. tt_wl_destroy clears them. */
/* under tt_wl_lock: track which wl_output a window's ww->scale belongs to so moving outputs invalidates stale scale */
struct fscale_out_entry { struct tt_wl_window *ww; uint64_t serial; struct wl_output *out; };
static std::vector<fscale_out_entry> fscale_outs;
static fscale_out_entry *fscale_out_find_locked(struct tt_wl_window *ww)
{
    for (auto &e : fscale_outs)
        if (e.ww == ww && e.serial == ww->surf_serial) return &e;
    return NULL;
}
static void fscale_out_set_locked(struct tt_wl_window *ww, struct wl_output *out)
{
    if (!ww) return;
    if (auto *e = fscale_out_find_locked(ww)) { e->out = out; return; }
    if (fscale_outs.size() > 32) {
        size_t w = 0;
        for (size_t i = 0; i < fscale_outs.size(); i++) {
            bool alive = false;
            for (auto *tw : wl.toplevels)
                if (tw == fscale_outs[i].ww && tw->surf_serial == fscale_outs[i].serial) { alive = true; break; }
            if (alive) fscale_outs[w++] = fscale_outs[i];
        }
        fscale_outs.resize(w);
    }
    if (tt::try_vec_grow(fscale_outs, fscale_outs.size() + 1))
        fscale_outs.push_back({ ww, ww->surf_serial, out });
}
namespace tt_wl {
void fscale_out_remove_locked(struct wl_output *o)
{
    size_t w = 0;
    for (size_t i = 0; i < fscale_outs.size(); i++) {
        auto &e = fscale_outs[i];
        if (e.out == o) {
            for (auto *tw : wl.toplevels) {
                if (tw == e.ww && tw->surf_serial == e.serial) {
                    tw->scale = 0.0;
                    tw->scale120 = 0;
                    break;
                }
            }
            continue;
        }
        fscale_outs[w++] = e;
    }
    fscale_outs.resize(w);
}
} // namespace tt_wl

/* under tt_wl_lock: output scale regardless of process DPI awareness (used for 1:1 native fullscreen snapping and cursor scaling) */
double tt_wl::output_scale_locked(struct tt_wl_window *ww)
{
    if (!ww) return 1.0;
    double mon_scale = 1.0;
    tt_monitor *m = NULL;
    if (ww->out_last) {
        for (int i = 0; i < wl.nmonitors; i++)
            if (wl.monitors[i] && wl.monitors[i]->output == ww->out_last) { m = wl.monitors[i]; break; }
    }
    if (!m && wl.nmonitors > 0) m = wl.monitors[0];
    if (m && m->scale > 1.0) mon_scale = m->scale;
    if (ww->scale > 0.0 && ww->out_last) {
        if (auto *e = fscale_out_find_locked(ww)) {
            if (e->out && e->out != ww->out_last) {
                /* Surface moved to a different output before wp_fractional_scale_v1 updated: drop stale scale. */
                ww->scale = 0.0;
                ww->scale120 = 0;
                e->out = NULL;
            } else if (!e->out) {
                e->out = ww->out_last;
            }
        } else {
            fscale_out_set_locked(ww, ww->out_last);
        }
    }
    return ww->scale > 0.0 ? (ww->scale > 1.0 ? ww->scale : 1.0) : mon_scale;
}
/* under tt_wl_lock: DPI-aware processes work in physical pixels while Wayland surfaces use logical units */
double tt_wl::dpi_scale_locked(struct tt_wl_window *ww)
{
    if (!ww || !tt_user32::proc_dpi_aware()) return 1.0;
    return output_scale_locked(ww);
}

/* under the lock: true if child popups changed. Shadow subsurfaces stay: the compositor minimizes (and previews)
 * them with the window; a window minimized in Win32 keeps its xdg_popups down when the compositor un-suspends it */
static bool apply_suspended_locked(struct tt_wl_window *ww, bool suspended, int *lost_out = NULL)
{
    bool was = ww->cfg_suspended;
    ww->cfg_suspended = suspended;
    sync_shown_state_locked(ww);
    if (suspended == was) return false;
    return suspended ? unmap_child_popups(ww, true, true, lost_out) : map_child_popups(ww);
}
/* under the lock: when a toplevel loses activation (Alt-Tab), unmap non-grabbing, non-WS_EX_TOPMOST
 * child xdg_popups so KWin's PopupLayer does not pin them above other desktop windows; re-map on reactivation. */
static bool apply_activated_locked(struct tt_wl_window *ww, bool activated, int *lost_out = NULL)
{
    bool deact = !activated;
    if (deact == ww->deactivated) return false;
    ww->deactivated = deact;
    return deact ? unmap_child_popups(ww, false, true, lost_out, true) : map_child_popups(ww);
}
int tt_wl_test_suspended(struct tt_wl_window *ww, int op)
{
    if (!ww) return -1;
    int lost = 0;
    tt_wl_lock();
    bool sent = false;
    int r = ww->cfg_suspended ? 1 : 0;
    if ((op == 1 || op == 2) && ww->win && !ww->is_popup) {
        ww->pending_suspended = (op == 1);
        if (ww->shown && ww->configured) sent = apply_suspended_locked(ww, ww->pending_suspended, &lost);
        r = ww->cfg_suspended ? 1 : 0;
    } else if ((op == 3 || op == 4) && ww->win && !ww->is_popup) {
        ww->pending_act = (op == 4);
        ww->activated = ww->pending_act;
        if (ww->shown && ww->configured) sent = apply_activated_locked(ww, ww->activated, &lost);
        r = ww->deactivated ? 1 : 0;
    }
    tt_window *w = ww->win;
    tt_wl_unlock();
    if (sent) { flush(); tt_xembed_relayout(); }
    if (w && (lost & 1)) { tt_user_on_pointer_enter(w, false); tt_user_on_pointer_buttons_lost(); }
    return r;
}
bool tt_wl::configure_current(struct tt_wl_window *ww, struct xdg_surface *x) { return ww->xdg == x && ww->surface && ww->shown; }
static void xdg_configure(void *d, struct xdg_surface *x, uint32_t serial)
{
    struct tt_wl_window *ww = ((tt_wl_window*)d);
    tt_wl_lock();
    if (!configure_current(ww, x)) { tt_wl_unlock(); return; }
    prepare_background_locked(ww);
    if (!configure_current(ww, x)) { tt_wl_unlock(); return; }
    xdg_surface_ack_configure(x, serial);
    uint32_t settled = fs_settled(ww);
    bool m_settled = max_settled(ww);
    /* KWin's answer to a title bar mode or an app-requested unfullscreen has a size of its own, made of the old frame: the program's
     * counts (KWV-1, KWD-1). Not when the user resizes the window, tiles it or takes it out of a state (also just before): that size counts */
    bool app_unfs = ww->cfg_fullscreen && !ww->pending_fs && !ww->fullscreen;
    bool deco_size = ((ww->deco_wait && ww->deco_answer && !ww->cfg_fullscreen) || app_unfs) &&
                     !ww->pending_resizing && !ww->cfg_resizing && !ww->pending_tiled &&
                     !ww->cfg_tiled && !ww->cfg_maximized;
    ww->cfg_resizing = ww->pending_resizing;
    bool fs_changed = (ww->cfg_fullscreen != ww->pending_fs);
    ww->cfg_fullscreen = ww->pending_fs;
    /* Do not clobber requested ww->fullscreen with an earlier pre-request configure while fs_req is unsettled. */
    if (!ww->fs_req || settled) ww->fullscreen = ww->pending_fs;
    ww->cfg_maximized = ww->pending_max;
    ww->cfg_tiled = ww->pending_tiled;
    if (ww->win) __atomic_store_n(&ww->win->tiled, ww->cfg_tiled && !ww->cfg_maximized && !ww->cfg_fullscreen, __ATOMIC_RELAXED);
    /* Do not clobber requested ww->maximized with an earlier pre-request configure while max_req is unsettled. */
    if (!ww->max_req || m_settled) {
        ww->maximized = ww->pending_max;
        if (m_settled) ww->max_req = 0;
    }
    bool prev_act = ww->activated;
    ww->activated = ww->pending_act;
    double s = dpi_scale_locked(ww);
    int prev_app_w = ww->app_w, prev_app_h = ww->app_h;
    int prev_surf_w = ww->surf_w, prev_surf_h = ww->surf_h;
    int app_surf_w = s > 1.0 ? std::max(1, (int)lround(ww->app_w / s)) : ww->app_w;
    int app_surf_h = s > 1.0 ? std::max(1, (int)lround(ww->app_h / s)) : ww->app_h;
    bool has_pending_size = ww->pending_w > 0 || ww->pending_h > 0;
    int pw = ww->pending_w > 0 ? ww->pending_w : app_surf_w;
    int ph = ww->pending_h > 0 ? ww->pending_h : app_surf_h;
    if (has_pending_size) { ww->surf_w = pw; ww->surf_h = ph; }
    else { ww->surf_w = app_surf_w; ww->surf_h = app_surf_h; }
    /* a floating window follows the app's size; tiled/maximized/fullscreen follows the compositor */
    bool compositor_sized = has_pending_size && (ww->cfg_fullscreen || ww->cfg_maximized);
    int report_w = compositor_sized ? (s > 1.0 ? std::max(1, (int)lround(ww->surf_w * s)) : ww->surf_w) : ww->app_w;
    int report_h = compositor_sized ? (s > 1.0 ? std::max(1, (int)lround(ww->surf_h * s)) : ww->surf_h) : ww->app_h;
    /* fullscreen, the app keeps the monitor's size in its own pixels: its display mode (mode emulation), or the
     * native size of a scaled output for a DPI-aware app; the viewport maps that onto the logical surface (bug: a
     * DPI-aware app's native-size swapchain shown unscaled on a logical-size surface) */
    if (ww->cfg_fullscreen && ww->win) {
        /* user32's own request names its monitor; a fullscreen the compositor made (its shortcut, a window rule) is on
         * the output the surface is on (bug: letterboxed to fs_monitor's size, a stale monitor) */
        int mon = ww->win->fullscreen ? ww->win->fs_monitor : tt_wl_window_monitor(ww);
        if (mon >= 0) {
            if (!has_pending_size) {
                /* Lean compositors (e.g. gamescope --expose-wayland) may send 0x0 with FULLSCREEN: adopt output logical bounds. */
                tt_monitor *m = tt_wl_monitor(mon);
                if (m && m->logical_w > 0 && m->logical_h > 0) { ww->surf_w = m->logical_w; ww->surf_h = m->logical_h; }
            }
            int mw = 0, mh = 0;
            tt_user_monitor_size(mon, &mw, &mh);
            if (mw > 0 && mh > 0) { report_w = mw; report_h = mh; }
        }
    }
    bool sized = compositor_sized || (ww->cfg_fullscreen && (report_w != prev_app_w || report_h != prev_app_h));
    if (!compositor_sized && !ww->cfg_fullscreen && has_pending_size) {
        /* compositor suggested a size for a floating window (e.g. interactive resize); xdg-shell 0 means keep own axis */
        if (ww->resizable && !deco_size) {
            /* Keep app_w/app_h per axis when the compositor echoes our own rounded logical size (WND-3). */
            bool w_chg = ww->pending_w > 0 && ww->pending_w != app_surf_w;
            bool h_chg = ww->pending_h > 0 && ww->pending_h != app_surf_h;
            report_w = w_chg ? (s > 1.0 ? std::max(1, (int)lround(pw * s)) : pw) : ww->app_w;
            report_h = h_chg ? (s > 1.0 ? std::max(1, (int)lround(ph * s)) : ph) : ww->app_h;
            sized = w_chg || h_chg;
        } else { ww->surf_w = app_surf_w; ww->surf_h = app_surf_h; }
    }
    ww->app_w = report_w; ww->app_h = report_h;
    size_limits(ww);   /* fullscreen left: the fixed size is back now, not with some later set_app_size */
    update_vk_viewport(ww);
    attach_background_impl(ww, true);
    if (!configure_current(ww, x)) { tt_wl_unlock(); return; }
    pres_request(ww, false);
    if ((ww->vk_surface || ww->vk_extras) && !ww->fb_content && !ww->pres_next_ns) pres_request(ww, true);
    update_constraint(ww);   /* clip region in surface units follows the new size/scale; committed right below */
    bool mapped_now = !ww->configured;
    bool activated_now = false, suspended_changed = false;
    int lost = 0;
    if (!mapped_now && (ww->surf_w != prev_surf_w || ww->surf_h != prev_surf_h))
        suspended_changed = reposition_child_popups_locked(ww, false);
    if (ww->in_on && (ww->in_surf_w != ww->surf_w || ww->in_surf_h != ww->surf_h ||
                      ww->in_app_w != ww->app_w || ww->in_app_h != ww->app_h))
        send_input_region(ww);
    wl_surface_commit(ww->surface);
    ww->configured = true;
    if (mapped_now) ww->cfg_suspended = ww->pending_suspended;
    sync_shown_state_locked(ww);
    if (ww->deco_answer) ww->deco_wait = ww->deco_answer = false;
    deco_send(ww);   /* a title bar mode wanted since the last one was asked for */
    state_on_configure(ww, ww->pending_fs, ww->pending_max, settled != 0, m_settled);
    if (mapped_now) {
        ww->deactivated = !ww->activated && wl.focus_away;
        owner_mapped(ww);
        activated_now = activate_mapped(ww);
    } else {
        bool prev_suspended = ww->cfg_suspended;
        suspended_changed |= apply_suspended_locked(ww, ww->pending_suspended, &lost);
        if (ww->minimized && ww->activated && !prev_act &&
            (!minimize_sync_in_flight_locked(ww) || (prev_suspended && !ww->pending_suspended)))
            clear_minimize_wait_locked(ww);
        if (ww->activated != prev_act && !ww->minimized && (ww->activated || !minimize_sync_in_flight_locked(ww)))
            suspended_changed |= apply_activated_locked(ww, ww->activated, &lost);
    }
    tt_window *w = ww->win;
    bool fs = ww->cfg_fullscreen, mx = ww->cfg_maximized, act = ww->activated;
    if (__builtin_expect(tt_debug, 0)) {
        static unsigned n;
        if (__atomic_load_n(&n, __ATOMIC_RELAXED) < 32 && __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED) <= 32)
            tt_log("wl: xdg_configure hwnd=%p pending=%dx%d fs=%d max=%d surf=%dx%d app=%dx%d req_fs=%d settled=%u\n",
                   w ? w->hwnd : NULL, ww->pending_w, ww->pending_h, (int)ww->pending_fs, (int)ww->pending_max,
                   ww->surf_w, ww->surf_h, ww->app_w, ww->app_h, (int)ww->fullscreen, settled);
    }
    bool vrr_rearm = fs_changed && (ww->vk_surface || ww->vk_extras);
    bool vrr_has_pres = wl.presentation != NULL;
    void *vrr_out = ww->out_last;
    if (vrr_rearm) ww->vrr_rearm_left = 2;
    bool inhibit_changed = update_inhibit_locked(ww);
    tt_wl_unlock();
    if (vrr_rearm) {
        extern void tt_wl_pres_rearm_now(bool force);
        extern void tt_vblank_vrr_invalidate_drm(void *wl_output);
        if (vrr_has_pres) tt_wl_pres_rearm_now(true);
        else tt_vblank_vrr_invalidate_drm(vrr_out);
    }
    wl_mark_flush();
    if (inhibit_changed || activated_now || suspended_changed) flush();
    if (suspended_changed) tt_xembed_relayout();
    if (w && (lost & 1)) { tt_user_on_pointer_enter(w, false); tt_user_on_pointer_buttons_lost(); }
    if (w) tt_user_on_configure(w, report_w, report_h, fs, mx, act, sized, settled);
}
const struct xdg_surface_listener tt_wl::xdg_surface_listener = { xdg_configure };

static void deco_configure(void *d, struct zxdg_toplevel_decoration_v1 *dc, uint32_t mode)
{
    struct tt_wl_window *ww = (tt_wl_window *)d;
    (void)mode;
    tt_wl_lock();
    if (ww->deco == dc && !wl.test_no_deco_answer) ww->deco_answer = true;
    tt_wl_unlock();
}
static const struct zxdg_toplevel_decoration_v1_listener deco_listener = { deco_configure };

struct pending_cfg_note { HWND hwnd; int w, h; bool fs, mx, act; };
static void dispatch_cfg_note(void *p)
{
    auto *c = static_cast<pending_cfg_note *>(p);
    if (!c) return;
    if (tt_window *w = tt_window_get(c->hwnd); w && !w->destroyed)
        tt_user_on_configure(w, c->w, c->h, c->fs, c->mx, c->act, true, 0);
    delete c;
}
static bool resize_for_scale_impl(struct tt_wl_window *ww, double ds, bool allow_unlock, pending_cfg_note *cfg_out)
{
    if (ww->cfg_fullscreen) {
        if (!ww->configured || !ww->shown || !ww->surface) return false;
        int ox = ww->vk_x, oy = ww->vk_y, ow = ww->vk_w, oh = ww->vk_h;
        compute_placement(ww);
        if (ww->vk_x == ox && ww->vk_y == oy && ww->vk_w == ow && ww->vk_h == oh) return false;
        if (allow_unlock) prepare_background_locked(ww);
        if (!ww->win || !ww->configured || !ww->shown || !ww->surface) return false;
        update_vk_viewport(ww);
        attach_background_impl(ww, allow_unlock);
        if (!ww->win || !ww->configured || !ww->shown || !ww->surface) return false;
        update_constraint(ww);
        if (ww->in_on) send_input_region(ww);
        wl_surface_commit(ww->surface);
        return true;
    }
    if (ww->cfg_maximized) {
        if (!ww->configured || !ww->shown || !ww->surface || ww->surf_w <= 0 || ww->surf_h <= 0) return false;
        int rw = ds > 1.0 ? std::max(1, (int)lround(ww->surf_w * ds)) : ww->surf_w;
        int rh = ds > 1.0 ? std::max(1, (int)lround(ww->surf_h * ds)) : ww->surf_h;
        if (rw == ww->app_w && rh == ww->app_h) return false;
        ww->app_w = rw; ww->app_h = rh;
        if (allow_unlock) prepare_background_locked(ww);
        if (!ww->win || !ww->configured || !ww->shown || !ww->surface) return false;
        update_vk_viewport(ww);
        attach_background_impl(ww, allow_unlock);
        if (!ww->win || !ww->configured || !ww->shown || !ww->surface) return false;
        update_constraint(ww);
        reposition_child_popups_locked(ww, false);
        if (ww->in_on) send_input_region(ww);
        wl_surface_commit(ww->surface);
        pending_cfg_note note = { ww->win ? ww->win->hwnd : NULL, rw, rh, ww->cfg_fullscreen, ww->cfg_maximized, ww->activated };
        if (cfg_out) {
            *cfg_out = note;
        } else if (wl.ok && note.hwnd) {
            if (auto *heap_note = new (std::nothrow) pending_cfg_note(note))
                tt_wl_defer_delete(dispatch_cfg_note, heap_note);
        }
        return true;
    }
    int nw = ds > 1.0 ? std::max(1, (int)lround(ww->app_w / ds)) : ww->app_w;
    int nh = ds > 1.0 ? std::max(1, (int)lround(ww->app_h / ds)) : ww->app_h;
    if (nw == ww->surf_w && nh == ww->surf_h) return false;
    ww->surf_w = nw; ww->surf_h = nh;
    size_limits(ww);
    if (ww->configured && ww->shown && ww->surface) {
        if (allow_unlock) prepare_background_locked(ww);
        if (ww->configured && ww->shown && ww->surface) {
            update_vk_viewport(ww);
            attach_background_impl(ww, allow_unlock);
            if (!ww->win || !ww->configured || !ww->shown || !ww->surface) return false;
            update_constraint(ww);
            reposition_child_popups_locked(ww, false);   /* the scale changed: so did the children's place in surface units */
            if (ww->in_on) send_input_region(ww);
            wl_surface_commit(ww->surface);
            return true;
        }
    }
    return false;
}

namespace tt_wl {
bool resize_for_scale_locked(struct tt_wl_window *ww, double ds)
{
    /* Called from output_scale_changed_locked while holding oi into wl.monitors: never drop tt_wl_lock(). */
    return resize_for_scale_impl(ww, ds, false, NULL);
}
} // namespace tt_wl

/* cb_dispatch holds tt_wl_lock around fscale_preferred: defer both resize_for_scale_locked
 * (which may drop tt_wl_lock across SHM alloc/copy/flush) and DPI notifications to dpi_cb_after()
 * once cb_dispatch releases tt_wl_lock (never take user32 msgq_lock under tt_wl_lock). */
struct pending_dpi_note { tt_window *win; uint32_t dpi; };
static std::vector<pending_dpi_note> pending_dpi_notes;
static std::vector<struct tt_wl_window *> pending_scale_resizes;
static int pending_dpi_count;
void tt_wl::dpi_cb_after(void)
{
    if (!__atomic_load_n(&pending_dpi_count, __ATOMIC_ACQUIRE)) return;
    std::vector<pending_dpi_note> todo;
    std::vector<struct tt_wl_window *> resizes;
    std::vector<pending_cfg_note> cfgs;
    bool need_flush = false;
    tt_wl_lock();
    todo.swap(pending_dpi_notes);
    resizes.swap(pending_scale_resizes);
    __atomic_store_n(&pending_dpi_count, 0, __ATOMIC_RELEASE);
    for (struct tt_wl_window *ww : resizes) {
        if (!ww->win || ww->is_popup || ww->is_layer || (!tt_user32::proc_dpi_aware() && !ww->cfg_fullscreen)) continue;
        double ds = dpi_scale_locked(ww);
        pending_cfg_note cfg = {};
        if (resize_for_scale_impl(ww, ds, true, &cfg)) {
            need_flush = true;
            if (cfg.hwnd && tt::try_vec_grow(cfgs, cfgs.size() + 1)) cfgs.push_back(cfg);
        }
    }
    tt_wl_unlock();
    if (need_flush) flush();
    for (const auto &c : cfgs) {
        if (tt_window *w = tt_window_get(c.hwnd); w && !w->destroyed)
            tt_user_on_configure(w, c.w, c.h, c.fs, c.mx, c.act, true, 0);
    }
    for (const auto &n : todo) tt_user_on_dpi_changed(n.win, n.dpi);
}

static void fscale_preferred(void *d, struct wp_fractional_scale_v1 *f, uint32_t scale120)
{
    struct tt_wl_window *ww = ((tt_wl_window*)d);
    if (!scale120) return;
    tt_wl_lock();
    if (f == ww->fscale) {
        fscale_out_set_locked(ww, ww->out_last);
        double s = scale120 / 120.0;
        if (ww->scale120 != scale120 || ww->scale != s) {
            ww->scale120 = scale120;
            ww->scale = s;
            if (wl.pointer_focus == ww) cursor_scale_changed();
            bool dpi_aware = tt_user32::proc_dpi_aware();
            if (!ww->is_popup && !ww->is_layer && (dpi_aware || ww->cfg_fullscreen)) {
                if ((pending_scale_resizes.empty() || pending_scale_resizes.back() != ww) &&
                    tt::try_vec_grow(pending_scale_resizes, pending_scale_resizes.size() + 1)) {
                    pending_scale_resizes.push_back(ww);
                    __atomic_add_fetch(&pending_dpi_count, 1, __ATOMIC_RELEASE);
                }
                if (dpi_aware && ww->win && ww->shown && ww->out_last) {
                    uint32_t dpi = (scale120 * 4u + 2u) / 5u;
                    if (tt::try_vec_grow(pending_dpi_notes, pending_dpi_notes.size() + 1)) {
                        pending_dpi_notes.push_back({ ww->win, dpi ? dpi : 96u });
                        __atomic_add_fetch(&pending_dpi_count, 1, __ATOMIC_RELEASE);
                    }
                }
            }
        }
    }
    tt_wl_unlock();
}
void tt_wl::test_fscale_preferred(struct tt_wl_window *ww, uint32_t scale120)
{
    if (ww) fscale_preferred(ww, ww->fscale, scale120);
}
bool tt_wl::test_solid_buffer_null_pool(void)
{
    int stride = 0;
    size_t size = 0;
    const uint32_t want = 0xFFFF0000u;
    int fd = solid_buffer_make_fd(want, 64, 32, &stride, &size);
    if (fd < 0 || stride != 256 || size != 64u * 32u * 4u) {
        if (fd >= 0) { tt::KeepErrno ke; close(fd); }
        return false;
    }
    uint32_t first = 0, last = 0;
    ssize_t r1 = pread(fd, &first, 4, 0);
    ssize_t r2 = pread(fd, &last, 4, (off_t)(size - 4));
    tt_wl_lock();
    struct wl_shm *saved = wl.shm;
    wl.shm = NULL;
    struct wl_buffer *b = solid_buffer_bind_locked(fd, want, 64, 32, stride, size);
    wl.shm = saved;
    tt_wl_unlock();
    return b == NULL && r1 == 4 && r2 == 4 && first == want && last == want;
}
static const struct wp_fractional_scale_v1_listener fscale_listener = { fscale_preferred };

extern void tt_user_on_window_monitor(HWND h, int mon_id);

void tt_wl::create_bare_surface(struct tt_wl_window *ww, bool with_pace)
{
    if (ww->surface) return;
    if (ww->win) tt_user_on_window_monitor(ww->win->hwnd, -1);
    if (!wl.ok || !wl.compositor) return;
    ww->surface = wl_compositor_create_surface(wl.compositor);
    if (!ww->surface) return;
    sync_shown_state_locked(ww);
    static uint64_t serials;   /* under tt_wl_lock */
    ww->surf_serial = ++serials;
    ww->surf_role = 0;
    wl_surface_add_listener(ww->surface, &surface_listener, ww);
    if (wl.viewporter) ww->viewport = wp_viewporter_get_viewport(wl.viewporter, ww->surface);
    if (wl.fscale_mgr) {
        ww->fscale = wp_fractional_scale_manager_v1_get_fractional_scale(wl_cb_wrap(wl.fscale_mgr), ww->surface);
        if (ww->fscale) wp_fractional_scale_v1_add_listener(ww->fscale, &fscale_listener, ww);
    }
    if (ww->in_on) send_input_region(ww);   /* SetWindowRgn before the first show */
    if (with_pace) pace_attach(ww);
    tt_milestone(TT_MS_WINDOW, "window");
}
void tt_wl::create_surfaces(struct tt_wl_window *ww)
{
    if (ww->surface || !wl.ok) return;
    create_bare_surface(ww, true);
    if (ww->surface) create_roles(ww);
}
/* The role objects of a toplevel surface, with everything they carry: app_id, title, the
 * decoration mode, fixed size limits, fullscreen, maximized. At the first show and again after each hide
 * (xdg needs new role objects to map again), whichever way the hide went (replace_surface or the
 * same surface), so a window shown again looks as before. Under the lock. */
void tt_wl::create_roles(struct tt_wl_window *ww)
{
    if (!ww->surface || !wl.wm_base) return;
    ww->geom_w = ww->geom_h = 0;
    ww->xdg = xdg_wm_base_get_xdg_surface(wl.wm_base, ww->surface);
    if (!ww->xdg) return;
    xdg_surface_add_listener(ww->xdg, &xdg_surface_listener, ww);
    ww->top = xdg_surface_get_toplevel(ww->xdg);
    if (!ww->top) { xdg_surface_destroy(ww->xdg); ww->xdg = NULL; return; }
    ww->surf_role = 1;
    xdg_toplevel_add_listener(ww->top, &toplevel_listener, ww);
    { char app_id_buf[208]; xdg_toplevel_set_app_id(ww->top, wl_app_id_buf(app_id_buf, sizeof app_id_buf)); }
    if (wl.deco_mgr) {
        ww->deco = zxdg_decoration_manager_v1_get_toplevel_decoration(wl.deco_mgr, ww->top);
        if (ww->deco) {
            zxdg_toplevel_decoration_v1_add_listener(ww->deco, &deco_listener, ww);
            ww->deco_sent = ww->decorated;
            ww->cfg_resizing = ww->deco_wait = ww->deco_answer = false; ww->deco_sync = 0; ww->deco_due_ns = 0;
            zxdg_toplevel_decoration_v1_set_mode(ww->deco, ww->decorated ? ZXDG_TOPLEVEL_DECORATION_V1_MODE_SERVER_SIDE : ZXDG_TOPLEVEL_DECORATION_V1_MODE_CLIENT_SIDE);
        }
    }
    if (ww->cached_title) xdg_toplevel_set_title(ww->top, ww->cached_title);
    if (!ww->cfg_fullscreen && !ww->cfg_maximized) {
        double s = dpi_scale_locked(ww);
        ww->surf_w = s > 1.0 ? std::max(1, (int)lround(ww->app_w / s)) : ww->app_w;
        ww->surf_h = s > 1.0 ? std::max(1, (int)lround(ww->app_h / s)) : ww->app_h;
    }
    ww->fixed_w = ww->fixed_h = 0;   /* a new toplevel has no limits yet */
    size_limits(ww);
    if (ww->fullscreen) {
        tt_monitor *m = tt_wl_monitor(ww->win ? ww->win->fs_monitor : 0);
        xdg_toplevel_set_fullscreen(ww->top, m ? ((wl_output*)m->output) : NULL);
    }
    if (ww->maximized && !ww->fullscreen) xdg_toplevel_set_maximized(ww->top);
    state_roles_reset(ww);
    ww->icon_on_top = false;   /* a new toplevel: the icon goes on it again */
    apply_icon(ww);
    ww->parent_sent = NULL; ww->parent_gen = 0; ww->dialog = NULL; ww->modal_sent = false;   /* and its parent and dialog state */
    apply_dialog(ww);
}

extern "C" char *tt_user32_dup_title_utf8(tt_window *w);

struct tt_wl_window *tt_wl_create_toplevel(tt_window *w)
{
    struct tt_wl_window *ww = ((tt_wl_window*)calloc(1, sizeof *ww));
    if (!ww) return NULL;   /* out of memory: the window has no surface, as without a compositor */
    ww->win = w;
    tt_user_on_window_monitor(w->hwnd, -1);
    ww->cached_title = wire_title(tt_user32_dup_title_utf8(w));
    ww->scale = 0.0;   /* 0: no fractional scale received yet (dpi_scale_locked falls back to monitor scale) */
    ww->gdi_last = -1;
    ww->opaque_state = -1; ww->vk_opaque_state = -1; ww->probe_x = -1;
    ww->c_alpha = 255; ww->c_frame = 0xFFFFFFu; ww->amod_sent = UINT32_MAX; ww->input_rects = -1;   /* not layered, no region */
    for (int i = 0; i < 3; i++) ww->gdi[i].owner = ww;
    RECT sr; tt_window_surface_rect(w, &sr);   /* client area plus menu bar and scroll bars */
    ww->app_w = ww->surf_w = sr.right - sr.left;
    ww->app_h = ww->surf_h = sr.bottom - sr.top;
    if (ww->app_w <= 0) ww->app_w = ww->surf_w = 1;
    if (ww->app_h <= 0) ww->app_h = ww->surf_h = 1;
    ww->decorated = tt_window_wants_ssd(w);
    ww->resizable = (w->style & 0x00040000) != 0;            /* WS_THICKFRAME */
    tt_wl_lock();
    if (!tt::try_vec_grow(wl.toplevels, wl.toplevels.size() + 1)) {
        tt_wl_unlock();
        free(ww->cached_title);
        free(ww);
        return NULL;
    }
    wl.toplevels.push_back(ww);
    tt_wl_unlock();
    return ww;
}

/* Test hook (TITANIA_TEST_HOOKS=1): H14A-7 default -1 fields + H14A-8 pend_seq/alpha checks. */
int tt_wl_h14a_surf_test(HWND h)
{
    tt_window *w = tt_window_get(h);
    struct tt_wl_window *ww = w ? __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) : NULL;
    if (!ww) return 0;
    int bits = 0;
    uint32_t *heap_pend = pend_alloc(16);
    if (!heap_pend) return 0;
    memset(heap_pend, 0, 16);
    tt_wl_lock();
    if (ww->probe_x == -1 && ww->opaque_state == -1 && ww->vk_opaque_state == -1) bits |= 1;
    /* H14A-8a: stale seq <= ww->pend_seq must not overwrite or advance gdi_committed_seq */
    uint64_t saved_commit = ww->gdi_committed_seq;
    uint32_t *saved_pend = ww->pend;
    uint64_t saved_pseq = ww->pend_seq;
    int saved_pw = ww->pend_w, saved_ph = ww->pend_h;
    ww->pend = heap_pend;
    ww->pend_seq = saved_commit + 50;
    ww->pend_w = 2; ww->pend_h = 2;
    tt_wl_unlock();

    uint32_t px[16] = { 0xFF112233u, 0xFF112233u, 0xFF112233u, 0xFF112233u };
    tt_wl_present_surface(ww, px, 2, 2, 2, NULL, saved_commit + 10);

    bool still_heap = false;
    tt_wl_lock();
    if (ww->gdi_committed_seq == saved_commit && ww->pend == heap_pend) bits |= 2;
    still_heap = (ww->pend == heap_pend);
    ww->pend = saved_pend;
    ww->pend_seq = saved_pseq;
    ww->pend_w = saved_pw; ww->pend_h = saved_ph;
    /* H14A-8b: present across opaque -> alpha -> opaque transitions matches ww->alpha */
    bool saved_alpha = ww->alpha;
    ww->alpha = true;
    tt_wl_unlock();
    if (still_heap) pend_free(heap_pend, 16);

    tt_wl_present_surface(ww, px, 4, 4, 4, NULL, 0);
    bool alpha_ok = false;
    tt_wl_lock();
    alpha_ok = (ww->gdi_last >= 0 && ww->gdi[ww->gdi_last].alpha);
    ww->alpha = false;
    tt_wl_unlock();

    tt_wl_present_surface(ww, px, 4, 4, 4, NULL, 0);
    tt_wl_lock();
    if (alpha_ok && ww->gdi_last >= 0 && !ww->gdi[ww->gdi_last].alpha) bits |= 4;
    ww->alpha = saved_alpha;
    tt_wl_unlock();
    return bits;
}

/* Test hook (TITANIA_TEST_HOOKS=1): H15A-7 wayland_surface NULL proxy guards. */
int tt_wl_h15a_surf_test(HWND h)
{
    tt_window *w = tt_window_get(h);
    struct tt_wl_window *ww = w ? __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) : NULL;
    if (!ww || !ww->surface) return 0;
    int ok = 1;
    tt_wl_lock();
    struct wl_compositor *saved_comp = wl.compositor;
    struct xdg_wm_base *saved_wm = wl.wm_base;
    wl.compositor = NULL;
    wl.wm_base = NULL;
    /* declare_opaque with NULL region must not mutate opaque_state */
    int saved_op = ww->opaque_state;
    ww->opaque_state = -1;
    declare_opaque(ww, false);
    if (ww->opaque_state != -1) ok = 0;
    ww->opaque_state = saved_op;
    /* send_input_region with NULL region must not crash */
    bool saved_in = ww->in_on;
    pixman_region32_t saved_rgn;
    if (saved_in) { pixman_region32_init(&saved_rgn); pixman_region32_copy(&saved_rgn, &ww->in_rgn); }
    else pixman_region32_init(&ww->in_rgn);
    ww->in_on = true;
    send_input_region(ww);
    if (saved_in) { pixman_region32_copy(&ww->in_rgn, &saved_rgn); pixman_region32_fini(&saved_rgn); }
    else { pixman_region32_fini(&ww->in_rgn); ww->in_on = false; }
    /* create_bare_surface & create_roles on a scratch window */
    struct tt_wl_window dummy = {};
    create_surfaces(&dummy);
    if (dummy.surface != NULL || dummy.xdg != NULL || dummy.top != NULL) ok = 0;
    dummy.surface = ww->surface;
    create_roles(&dummy);
    if (dummy.xdg != NULL || dummy.top != NULL || dummy.surf_role != 0) ok = 0;
    wl.compositor = saved_comp;
    wl.wm_base = saved_wm;
    tt_wl_unlock();
    return ok;
}


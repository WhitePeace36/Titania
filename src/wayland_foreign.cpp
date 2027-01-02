/* wayland_foreign.cpp: dmabufs from other processes, child windows of other processes (split from wayland.cpp) */
#include "wayland_internal.h"
#include "util/fnv1a.h"
#include "util/keep_errno.h"
#include "util/readlink_str.h"
#include "util/try_alloc.h"
#include <sys/vfs.h>
#include <linux/magic.h>

/* ------------------------------------------------------------------ dmabufs from other processes */

static std::vector<std::pair<uint32_t, uint64_t>> dmabuf_mods;   /* (DRM format, modifier) the compositor takes: v3 modifier events */
static void dmabuf_format(void *d, struct zwp_linux_dmabuf_v1 *z, uint32_t f) { (void)d; (void)z; (void)f; }   /* v3 sends modifier events */
static void dmabuf_modifier(void *d, struct zwp_linux_dmabuf_v1 *z, uint32_t f, uint32_t hi, uint32_t lo)
{
    (void)d; (void)z;
    tt_wl_lock();
    if (tt::try_vec_grow(dmabuf_mods, dmabuf_mods.size() + 1u)) dmabuf_mods.push_back({ f, ((uint64_t)hi << 32) | lo });
    tt_wl_unlock();
}
const struct zwp_linux_dmabuf_v1_listener tt_wl::dmabuf_listener = { dmabuf_format, dmabuf_modifier };

/* linux-dmabuf v4: feedback objects (the default one, and one per content surface that gets
 * frames of another process). A feedback is a format table (an fd to map: 16-byte entries of
 * format, padding, modifier) and tranches of indices into it, best first, each with flags; `done`
 * makes the tranches received since the last one current. State under the lock; the structs are
 * never freed (an event may be on its way to the listener). */
dmabuf_fb tt_wl::dmabuf_default;
/* Dedicated non-recursive mutex + condvar for dfb_done wakeups (lock order: tt_wl_lock -> dfb_wait_lock) */
static pthread_mutex_t dfb_wait_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t dfb_wait_cond = PTHREAD_COND_INITIALIZER;
static void dfb_wake_locked(void)
{
    pthread_mutex_lock(&dfb_wait_lock);
    pthread_cond_broadcast(&dfb_wait_cond);
    pthread_mutex_unlock(&dfb_wait_lock);
}
static void dfb_done(void *d, struct zwp_linux_dmabuf_feedback_v1 *o)
{
    (void)o; dmabuf_fb *f = (dmabuf_fb *)d;
    tt_wl_lock();
    f->current.swap(f->pending); f->pending.clear(); f->tranche.clear(); f->tranche_flags = 0;
    f->done = true;
    dfb_wake_locked();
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
        if (!have && tt::try_vec_grow(f->pending, f->pending.size() + 1u)) f->pending.push_back(e);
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
        if (tt::try_vec_grow(f->tranche, f->tranche.size() + 1u)) f->tranche.push_back(e);
    }
    tt_wl_unlock();
}
static void dfb_tranche_flags(void *d, struct zwp_linux_dmabuf_feedback_v1 *o, uint32_t flags)
{
    (void)o; dmabuf_fb *f = (dmabuf_fb *)d;
    tt_wl_lock(); f->tranche_flags = flags; tt_wl_unlock();
}
const struct zwp_linux_dmabuf_feedback_v1_listener tt_wl::dfb_listener = { dfb_done, dfb_table, dfb_device, dfb_tranche_done, dfb_device, dfb_tranche_formats, dfb_tranche_flags };
/* the feedback's surface goes; under the lock */
void tt_wl::dmabuf_fb_end(struct dmabuf_fb *f)
{
    if (!f) return;
    if (f->obj) { zwp_linux_dmabuf_feedback_v1_destroy(f->obj); wl_mark_flush(); }
    f->obj = NULL;
    if (f->table) munmap(f->table, f->table_size);
    f->table = NULL; f->table_size = 0;
    /* swap, not clear: the struct itself stays (a tt_wl_dmabuf_window_formats waiter may still hold it across its
     * unlocked wait, and the retired window keeps it like its other small state), its lists' memory does not */
    std::vector<tt_dmabuf_fmt>().swap(f->tranche); std::vector<tt_dmabuf_fmt>().swap(f->pending);
    std::vector<tt_dmabuf_fmt>().swap(f->current); f->done = false;
    dfb_wake_locked();
}
uint64_t tt_wl_dmabuf_window_formats(tt_window *w, std::vector<tt_dmabuf_fmt> *out, bool wait)
{
    out->clear();
    if (!tt_wl_available() || !wl.dmabuf) return 0;
    tt_wl_lock();
    struct tt_wl_window *ww = (w && !w->destroyed && w->wl && w->wl->surface) ? w->wl : NULL;
    dmabuf_fb *sf = NULL;
    if (ww && wl.dmabuf_version >= 4) {
        bool need_flush = false;
        if ((!ww->content_fb || !ww->content_fb->obj) && wait) {   /* (ended with a detached surface: made again) */
            ensure_vk_surface(ww);
            if (ww->vk_surface) {
                if (!ww->content_fb) ww->content_fb = new (std::nothrow) dmabuf_fb{};
                if (ww->content_fb) {
                    ww->content_fb->obj = zwp_linux_dmabuf_v1_get_surface_feedback(wl_cb_wrap(wl.dmabuf), ww->vk_surface);
                    if (ww->content_fb->obj) {
                        zwp_linux_dmabuf_feedback_v1_add_listener(ww->content_fb->obj, &dfb_listener, ww->content_fb);
                        need_flush = true;
                    }
                }
            }
        }
        if (need_flush) {
            tt_wl_unlock();
            flush();
            tt_wl_lock();
            ww = (w && !w->destroyed && w->wl && w->wl->surface) ? w->wl : NULL;
        }
        sf = ww ? ww->content_fb : NULL;
        /* the first feedback comes with the compositor's next events: wait on condvar signaled by dfb_done */
        if (wait && sf && sf->obj && !sf->done) {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            ts.tv_nsec += 500000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            while (ww && ww->win == w && sf && sf->obj && !sf->done) {
                pthread_mutex_lock(&dfb_wait_lock);
                tt_wl_unlock();
                int r = pthread_cond_clockwait(&dfb_wait_cond, &dfb_wait_lock, CLOCK_MONOTONIC, &ts);
                pthread_mutex_unlock(&dfb_wait_lock);
                tt_wl_lock();
                ww = (w && !w->destroyed) ? w->wl : NULL;
                sf = ww ? ww->content_fb : NULL;
                if (r == ETIMEDOUT) break;
            }
        }
        if (sf && (!ww || ww->win != w || !sf->done)) sf = NULL;   /* the window went meanwhile, or no answer: the default list */
    }
    bool ok = true;
    if (sf) {
        ok = tt::try_vec_grow(*out, sf->current.size());
        if (ok) out->assign(sf->current.begin(), sf->current.end());
    } else if (wl.dmabuf_version >= 4) {
        ok = tt::try_vec_grow(*out, dmabuf_default.current.size());
        if (ok) out->assign(dmabuf_default.current.begin(), dmabuf_default.current.end());
    } else {
        ok = tt::try_vec_grow(*out, dmabuf_mods.size());
        if (ok) for (auto &p : dmabuf_mods) out->push_back({ p.first, 0, p.second });
    }
    if (!ok) {
        tt_wl_unlock();
        return 0;
    }
    /* scan-out only means something while the window covers its output */
    bool fs = sf && ww && ww->fullscreen;
    uint64_t key = TT_FNV1A_64_OFFSET;
    if (wl.test_scanout & 4) std::reverse(out->begin(), out->end());
    for (tt_dmabuf_fmt &e : *out) {
        if (fs && (wl.test_scanout & 3) == 1) e.flags = XPF_SCANOUT;
        if (fs && (wl.test_scanout & 3) == 2) e.flags = e.modifier != wl.test_scanout_mod ? XPF_SCANOUT : 0;
        if (!fs) e.flags = 0;
        key = (key ^ e.format) * TT_FNV1A_64_PRIME; key = (key ^ e.flags) * TT_FNV1A_64_PRIME; key = (key ^ e.modifier) * TT_FNV1A_64_PRIME;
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
    if (size) {
        size_t off = 0;
        while (off < size) {
            ssize_t w = write(fd, (const char *)table + off, size - off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { close(fd); return -1; }
            off += (size_t)w;
        }
    }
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
struct dmabuf_rel { void (*cb)(void *); void *data; bool alpha; };   /* alpha: the format has one */
static void dmabuf_release(void *d, struct wl_buffer *b) { (void)b; dmabuf_rel *r = (dmabuf_rel *)d; r->cb(r->data); }
static const struct wl_buffer_listener dmabuf_buffer_listener = { dmabuf_release };
struct wl_buffer *tt_wl_dmabuf_create(int fd, int w, int h, uint32_t format, uint64_t modifier, uint32_t offset, uint32_t stride,
                                      void (*release)(void *), void *data)
{
    if (!tt_wl_available() || !wl.dmabuf) return NULL;
    /* Everything here comes from another process. create_immed turns any import failure into a fatal protocol
     * error that ends our whole Wayland connection: refuse what the compositor would refuse instead. */
    struct statfs fs;
    off_t len = fstatfs(fd, &fs) == 0 && fs.f_type == DMA_BUF_MAGIC ? lseek(fd, 0, SEEK_END) : -1;
    if (len < 0 || w < 1 || h < 1 || stride < (uint32_t)w
        || (uint64_t)offset + (uint64_t)stride * (uint32_t)h > (uint64_t)len) return NULL;
    tt_wl_lock();
    /* a (format, modifier) pair the compositor never offered; no list yet: nothing to judge by (the presenter had none either) */
    bool known = true;
    if (wl.dmabuf_version >= 4) { known = dmabuf_default.current.empty(); for (const tt_dmabuf_fmt &e : dmabuf_default.current) known |= e.format == format && e.modifier == modifier; }
    else { known = dmabuf_mods.empty(); for (auto &e : dmabuf_mods) known |= e.first == format && e.second == modifier; }
    if (!known) { tt_wl_unlock(); return NULL; }
    struct zwp_linux_buffer_params_v1 *p = zwp_linux_dmabuf_v1_create_params(wl.dmabuf);
    if (!p) { tt_wl_unlock(); return NULL; }
    zwp_linux_buffer_params_v1_add(p, fd, 0, offset, stride, (uint32_t)(modifier >> 32), (uint32_t)modifier);
    struct wl_buffer *b = zwp_linux_buffer_params_v1_create_immed(p, w, h, format, 0);
    zwp_linux_buffer_params_v1_destroy(p);
    if (!b) { tt_wl_unlock(); flush(); return NULL; }
    /* listener data is freed via tt_wl_defer_delete when tt_wl_buffer_destroy runs */
    dmabuf_rel *rel = new (std::nothrow) dmabuf_rel{ release, data, (format & 0xFF) == 'A' /* AR24, AB24, AB30 ... */ };
    if (!rel) { wl_buffer_destroy(b); tt_wl_unlock(); flush(); return NULL; }
    wl_buffer_add_listener(b, &dmabuf_buffer_listener, rel);
    tt_wl_unlock();
    flush();
    return b;
}
void tt_wl_buffer_destroy(struct wl_buffer *b)
{
    if (!b) return;
    tt_wl_lock();
    dmabuf_rel *r = (dmabuf_rel *)wl_buffer_get_user_data(b);
    wl_buffer_destroy(b);
    if (r) tt_wl_defer_delete([](void *p) { delete (dmabuf_rel *)p; }, r);
    tt_wl_unlock();
    flush();
}
struct remote_frame { void (*cb)(void *, uint64_t); void *data; uint64_t gen; remote_frame *next; };
static remote_frame *remote_frame_pool;
static int remote_frame_pool_n;
static remote_frame *remote_frame_alloc_locked(void (*cb)(void *, uint64_t), void *data, uint64_t gen)
{
    remote_frame *f = remote_frame_pool;
    if (f) { remote_frame_pool = f->next; remote_frame_pool_n--; *f = { cb, data, gen, nullptr }; return f; }
    return new (std::nothrow) remote_frame{ cb, data, gen, nullptr };
}
static remote_frame *remote_frame_retire_locked(remote_frame *f)
{
    if (remote_frame_pool_n < 32) {
        f->next = remote_frame_pool;
        remote_frame_pool = f;
        remote_frame_pool_n++;
        return nullptr;
    }
    return f;
}
static void remote_frame_done(void *d, struct wl_callback *cb, uint32_t t)
{
    (void)t;
    remote_frame *f = (remote_frame *)d;
    wl_callback_destroy(cb);
    tt_wl_lock();
    f->cb(f->data, f->gen);
    remote_frame *to_free = remote_frame_retire_locked(f);
    tt_wl_unlock();
    delete to_free;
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
    if (!tt_wl_available() || !w) return false;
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
    char path[40];
    std::string link;
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    if (!tt_readlink_str(path, link) || link != "anon_inode:syncobj_file") return NULL;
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
struct remote_shown { void (*cb)(void *, int64_t, uint32_t); void *data; remote_shown *next; };
static remote_shown *remote_shown_pool;
static int remote_shown_pool_n;
static remote_shown *remote_shown_alloc_locked(void (*cb)(void *, int64_t, uint32_t), void *data)
{
    remote_shown *r = remote_shown_pool;
    if (r) { remote_shown_pool = r->next; remote_shown_pool_n--; *r = { cb, data, nullptr }; return r; }
    return new (std::nothrow) remote_shown{ cb, data, nullptr };
}
static void remote_shown_recycle(remote_shown *r)
{
    remote_shown *to_free = r;
    tt_wl_lock();
    if (remote_shown_pool_n < 32) {
        r->next = remote_shown_pool;
        remote_shown_pool = r;
        remote_shown_pool_n++;
        to_free = nullptr;
    }
    tt_wl_unlock();
    delete to_free;
}
static void remote_shown_output(void *d, struct wp_presentation_feedback *f, struct wl_output *o) { (void)d; (void)f; (void)o; }
static int64_t remote_shown_shift_ns(int64_t ns)
{
    clockid_t clk = __atomic_load_n(&wl.pres_clock, __ATOMIC_ACQUIRE);
    if (clk != CLOCK_MONOTONIC) {   /* as fb_presented: shift by cached bracketed offset */
        extern int64_t tt_wl_pres_clock_mono_offset_ns(clockid_t clk);
        ns += tt_wl_pres_clock_mono_offset_ns(clk);
    }
    return ns;
}
static void remote_shown_presented(void *d, struct wp_presentation_feedback *f, uint32_t sec_hi, uint32_t sec_lo, uint32_t nsec,
                                   uint32_t refresh, uint32_t seq_hi, uint32_t seq_lo, uint32_t flags)
{
    (void)seq_hi; (void)seq_lo; (void)flags;
    remote_shown *r = (remote_shown *)d;
    int64_t ns = remote_shown_shift_ns((int64_t)(((uint64_t)sec_hi << 32) | sec_lo) * 1000000000 + nsec);
    wp_presentation_feedback_destroy(f);
    r->cb(r->data, ns > 0 ? ns : 1, refresh);
    remote_shown_recycle(r);
}
static void remote_shown_discarded(void *d, struct wp_presentation_feedback *f)
{
    remote_shown *r = (remote_shown *)d;
    wp_presentation_feedback_destroy(f);
    r->cb(r->data, 0, 0);
    remote_shown_recycle(r);
}
static const struct wp_presentation_feedback_listener remote_shown_listener = { remote_shown_output, remote_shown_presented, remote_shown_discarded };
/* b (from tt_wl_dmabuf_create or tt_wl_shm_create) is about to be attached to s. The first one with alpha after opaque ones
 * would keep being drawn opaque (see declare_opaque, wayland_surface.cpp): an opaque region, declared for the buffer still
 * there and taken back with the new one, makes the compositor look again. Split so fallible frame-callback allocation never
 * mutates *opaque or leaves an uncommitted set_opaque_region(NULL) pending. Under tt_wl_lock. */
static bool h15a_fail_remote_frame;
static bool before_attach_commit(struct wl_surface *s, bool prev_opaque, bool next_opaque)
{
    if (!prev_opaque || next_opaque) return false;
    struct wl_region *r = wl.compositor ? wl_compositor_create_region(wl.compositor) : NULL;
    if (r) {
        wl_region_add(r, 0, 0, INT32_MAX, INT32_MAX);
        wl_surface_set_opaque_region(s, r);
        wl_region_destroy(r);
    }
    wl_surface_commit(s);
    return true;
}
bool tt_wl_present_buffer(tt_window *w, struct wl_buffer *b, int bw, int bh, void (*frame_done)(void *, uint64_t), void *data, const tt_wl_frame *f)
{
    if (!wl.ok || !w || !b) return false;
    tt_wl_lock();
    struct tt_wl_window *ww = (!w->destroyed && w->wl) ? w->wl : NULL;   /* DestroyWindow marks the window before taking this lock */
    bool on = ww && ww->configured && ww->shown;
    bool sync = f && f->point;
    /* points need the timelines and the protocol; and with the protocol, a presenter of our own owns the
     * surface's one syncobj object (Mesa's WSI makes it with its swapchain): a commit of ours without
     * points would then be the protocol error no_acquire_point, with points we would need the object */
    if (on && sync && (!wl.syncobj_mgr || !f->acquire || !f->release)) on = false;
    if (on && ww->local_presenters > 0) on = false;
    bool told = false;
    bool need_flush = false;
    if (on) {
        ensure_vk_surface(ww);
        if (!ww->vk_surface) {
            on = false;
        } else {
            if (sync && !ww->syncobj) ww->syncobj = wp_linux_drm_syncobj_manager_v1_get_surface(wl.syncobj_mgr, ww->vk_surface);
            if (sync && !ww->syncobj) {
                on = false;
            } else {
                remote_frame *rf = (frame_done && !__builtin_expect(h15a_fail_remote_frame, 0)) ? remote_frame_alloc_locked(frame_done, data, f ? f->gen : 0) : NULL;
                if (frame_done && !rf) {
                    on = false;
                } else {
                    bool next_opaque = !((dmabuf_rel *)wl_buffer_get_user_data(b))->alpha;
                    bool clear_opaque = before_attach_commit(ww->vk_surface, ww->remote_opaque && ww->vk_opaque_state != 1, next_opaque);
                    struct wl_callback *cb = frame_done ? wl_surface_frame(wl_cb_wrap(ww->vk_surface)) : NULL;
                    if (frame_done && !cb) {
                        delete remote_frame_retire_locked(rf);
                        if (clear_opaque) {
                            wl_surface_set_opaque_region(ww->vk_surface, NULL);
                            wl_surface_commit(ww->vk_surface);
                            need_flush = true;
                        }
                        on = false;
                    } else {
                        ww->remote_opaque = next_opaque;
                        if (next_opaque) {
                            if (ww->vk_opaque_state != 1 && wl.compositor) {
                                if (struct wl_region *r = wl_compositor_create_region(wl.compositor)) {
                                    wl_region_add(r, 0, 0, INT32_MAX, INT32_MAX);
                                    wl_surface_set_opaque_region(ww->vk_surface, r);
                                    wl_region_destroy(r);
                                    ww->vk_opaque_state = 1;
                                }
                            }
                        } else if (clear_opaque || ww->vk_opaque_state != 0) {
                            wl_surface_set_opaque_region(ww->vk_surface, NULL);
                            ww->vk_opaque_state = 0;
                            gdi_flush_deferred_locked(ww);
                        }
                        own_tearing(ww, true);
                        if (sync) {
                            wp_linux_drm_syncobj_surface_v1_set_acquire_point(ww->syncobj, f->acquire, (uint32_t)(f->point >> 32), (uint32_t)f->point);
                            wp_linux_drm_syncobj_surface_v1_set_release_point(ww->syncobj, f->release, (uint32_t)(f->point >> 32), (uint32_t)f->point);
                        } else if (ww->syncobj) {   /* an implicitly synchronised frame (a second swapchain without it): no points, so no object */
                            wp_linux_drm_syncobj_surface_v1_destroy(ww->syncobj); ww->syncobj = NULL;
                        }
                        wl_surface_attach(ww->vk_surface, b, 0, 0);
                        if (wl_surface_get_version(ww->vk_surface) >= 4) wl_surface_damage_buffer(ww->vk_surface, 0, 0, bw, bh);
                        else wl_surface_damage(ww->vk_surface, 0, 0, INT32_MAX, INT32_MAX);
                        if (cb) wl_callback_add_listener(cb, &remote_frame_listener, rf);
                        if (f && f->shown && wl.presentation) {
                            struct wp_presentation_feedback *pfb = wp_presentation_feedback(wl_cb_wrap(wl.presentation), ww->vk_surface);
                            if (pfb) {
                                remote_shown *rs = remote_shown_alloc_locked(f->shown, f->shown_data);
                                if (rs) {
                                    wp_presentation_feedback_add_listener(pfb, &remote_shown_listener, rs);
                                    told = true;
                                } else {
                                    wp_presentation_feedback_destroy(pfb);
                                }
                            }
                        }
                        wl_surface_commit(ww->vk_surface);
                        if (!ww->remote_content) { ww->remote_content = true; update_constraint(); }
                    }
                }
            }
        }
    }
    tt_wl_unlock();
    if (on || need_flush) flush();
    if (on && f && f->shown && !told) f->shown(f->shown_data, 0, 0);   /* no wp_presentation: never known */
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
    int ox, oy;                         /* plus the letterboxed client area's offset (aspect-fit content) */
    int px, py;                         /* the subsurface position sent last */
    struct wl_buffer *buf; int bw, bh;  /* attached now */
    bool placed, mapped, opaque;        /* opaque: the buffer attached last has no alpha */
    bool keep, kept;                    /* the attached frame is a swapchain's / it is kept while unmapped (embed_unmap) */
    unsigned reshown;                   /* kept frames shown again (test hook) */
    unsigned gen;                       /* changes with every subsurface made for it, never that of another one: a new one goes on top of its siblings */
    unsigned above_gen;                 /* nested (topic 107): the gen of the embed it was placed above */
};
static std::vector<struct tt_wl_embed *> wl_embeds;   /* live ones, under tt_wl_lock */
static void embed_unmap(struct tt_wl_embed *e);
/* the toplevel surface s is given up (replace_surface) or destroyed: subsurfaces of embedded children on
 * it go now (review 104b M4: a later surface at the same address looked like the same one, and the
 * child never appeared again); the next placement makes new ones. Under tt_wl_lock. */
void tt_wl::embeds_detach(struct wl_surface *s)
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
void tt_wl_test_embeds_detach(struct tt_wl_window *ww) { if (ww && ww->surface) embeds_detach(ww->surface); }
bool tt_wl::embeds_has(struct wl_surface *s)
{
    if (!s) return false;
    for (struct tt_wl_embed *e : wl_embeds)
        if (e->parent == s) return true;
    return false;
}
struct tt_wl_embed *tt_wl_embed_create(void)
{
    if (!tt_wl_available() || !wl.compositor || !wl.subcompositor) return NULL;
    struct tt_wl_embed *e = new (std::nothrow) tt_wl_embed();
    if (!e) return NULL;
    tt_wl_lock();
    e->surface = wl_compositor_create_surface(wl.compositor);
    if (!e->surface) { tt_wl_unlock(); delete e; return NULL; }
    struct wl_region *none = wl_compositor_create_region(wl.compositor);   /* the toplevel takes the pointer */
    if (!none) { wl_surface_destroy(e->surface); tt_wl_unlock(); delete e; return NULL; }
    wl_surface_set_input_region(e->surface, none);
    wl_region_destroy(none);
    if (wl.viewporter) e->vp = wp_viewporter_get_viewport(wl.viewporter, e->surface);
    if (!tt::try_vec_grow(wl_embeds, wl_embeds.size() + 1u)) {
        if (e->vp) wp_viewport_destroy(e->vp);
        wl_surface_destroy(e->surface);
        tt_wl_unlock();
        delete e;
        return NULL;
    }
    wl_embeds.push_back(e);
    tt_wl_unlock();
    flush();
    return e;
}
void tt_wl_embed_destroy(struct tt_wl_embed *e)
{
    if (!e) return;
    tt_wl_lock();
    for (size_t i = 0; i < wl_embeds.size(); ) {
        if (wl_embeds[i] == e) { wl_embeds[i] = wl_embeds.back(); wl_embeds.pop_back(); }
        else i++;
    }
    if (e->syncobj) wp_linux_drm_syncobj_surface_v1_destroy(e->syncobj);
    if (e->vp) wp_viewport_destroy(e->vp);
    if (e->sub) wl_subsurface_destroy(e->sub);
    wl_surface_destroy(e->surface);
    tt_wl_unlock();
    flush();
    delete e;
}
/* the viewport for the attached buffer: the visible part, scaled to the host's surface coordinates */
static bool embed_view(struct tt_wl_embed *e, bool apply = true)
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
        /* convert endpoints to wl_fixed_t before differencing so rounding can never push x0 + w past bw/bh */
        wl_fixed_t max_w = wl_fixed_from_int(e->bw), max_h = wl_fixed_from_int(e->bh);
        wl_fixed_t fx0 = std::clamp(wl_fixed_from_double(x0), (wl_fixed_t)0, max_w);
        wl_fixed_t fx1 = std::clamp(wl_fixed_from_double(x1), fx0, max_w);
        wl_fixed_t fy0 = std::clamp(wl_fixed_from_double(y0), (wl_fixed_t)0, max_h);
        wl_fixed_t fy1 = std::clamp(wl_fixed_from_double(y1), fy0, max_h);
        if (fx1 <= fx0 || fy1 <= fy0) return false;
        if (apply) {
            wp_viewport_set_source(e->vp, fx0, fy0, fx1 - fx0, fy1 - fy0);
            wp_viewport_set_destination(e->vp, dw, dh);
        }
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
        e->opaque = false;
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
/* app units -> ww's surface: through the letterboxed client area (vk_x/y/w/h) when the content is scaled aspect-fit,
 * as its own content and GL children (bug: the plain surface ratio put an embed off its place beside the bars) */
static void embed_scale(const struct tt_wl_window *ww, double *sx, double *sy, int *ox, int *oy)
{
    *sx = *sy = 1.0; *ox = *oy = 0;
    if (!ww || ww->app_w <= 0 || ww->app_h <= 0) return;
    bool lb = (ww->app_w != ww->surf_w || ww->app_h != ww->surf_h) && ww->vk_w > 0 && ww->vk_h > 0;
    *sx = (double)(lb ? ww->vk_w : ww->surf_w) / ww->app_w;
    *sy = (double)(lb ? ww->vk_h : ww->surf_h) / ww->app_h;
    if (lb) { *ox = ww->vk_x; *oy = ww->vk_y; }
}
bool tt_wl_embed_place(struct tt_wl_embed *e, tt_window *top, RECT pos, RECT vis, struct tt_wl_embed *above)
{
    if (!e) return false;
    tt_wl_lock();
    struct tt_wl_window *ww = top && !top->destroyed ? top->wl : NULL;
    bool on = ww && ww->surface && ww->shown;
    bool want = on && vis.right > vis.left && vis.bottom > vis.top;
    e->pos = pos; e->vis = vis;
    embed_scale(ww, &e->sx, &e->sy, &e->ox, &e->oy);
    if (!want) embed_unmap(e);
    /* first placement, or the toplevel has a new surface (a kept frame gets its role back only when it
     * is to be seen: with a role on a mapped parent it would be shown) */
    if (on && (e->parent != ww->surface || e->parent_serial != ww->surf_serial) && (want || !e->kept)) {
        embed_unmap(e);
        if (e->sub) { wl_subsurface_destroy(e->sub); e->sub = NULL; }
        e->parent = NULL; e->parent_serial = 0;
        e->sub = wl_subcompositor_get_subsurface(wl.subcompositor, e->surface, ww->surface);
        if (e->sub) {
            wl_subsurface_set_desync(e->sub);
            if (ww->vk_surface) wl_subsurface_place_above(e->sub, top_content(ww));
            e->parent = ww->surface; e->parent_serial = ww->surf_serial;
            e->px = e->py = INT_MIN;
            static unsigned gens;
            e->gen = ++gens;
            e->above_gen = 0;
        }
    }
    e->placed = on && e->sub != NULL;
    if (on && e->sub) {
        int x = e->ox + (int)lround((pos.left + vis.left) * e->sx), y = e->oy + (int)lround((pos.top + vis.top) * e->sy);
        bool moved = x != e->px || y != e->py;
        moved |= embed_restack(e, above, e->above_gen == 0);
        if (moved) { wl_subsurface_set_position(e->sub, x, y); e->px = x; e->py = y; }
        if (e->mapped) {
            if (!embed_view(e)) embed_unmap(e);   /* clipped away */
            else wl_surface_commit(e->surface);
        } else if (e->kept && want) {   /* the swapchain's frame kept through the hide */
            if (embed_view(e)) {
                /* attached again with full damage: a commit that attaches nothing on a surface that kept
                 * its buffer through a role change leaves a recreated wl_subsurface unmapped on KWin
                 * (review 104b R1). Drop any explicit-sync surface object first so re-attaching e->buf
                 * without new timeline points is protocol-valid; the next explicit-sync present recreates it. */
                if (e->syncobj) { wp_linux_drm_syncobj_surface_v1_destroy(e->syncobj); e->syncobj = NULL; }
                wl_surface_attach(e->surface, e->buf, 0, 0);
                if (wl_surface_get_version(e->surface) >= 4) wl_surface_damage_buffer(e->surface, 0, 0, INT32_MAX, INT32_MAX);
                else wl_surface_damage(e->surface, 0, 0, INT32_MAX, INT32_MAX);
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
    bool on = ww && ww->surface && ww->shown, stale = on != e->placed;
    if (on && !stale) {
        double sx, sy; int ox, oy;
        embed_scale(ww, &sx, &sy, &ox, &oy);
        stale = e->parent != ww->surface || e->parent_serial != ww->surf_serial || sx != e->sx || sy != e->sy || ox != e->ox || oy != e->oy;
        if (above && above->sub && above->parent == e->parent && above->gen != e->above_gen) stale = true;   /* restack */
    }
    tt_wl_unlock();
    return stale;
}
bool tt_wl_embed_placed(struct tt_wl_embed *e) { if (!e) return false; tt_wl_lock(); bool p = e->placed; tt_wl_unlock(); return p; }
unsigned tt_wl_embed_reshown(struct tt_wl_embed *e) { if (!e) return 0; tt_wl_lock(); unsigned n = e->reshown; tt_wl_unlock(); return n; }
int tt_wl_test_cursor_idc(void) { tt_wl_lock(); int i = wl.cursor_idc; tt_wl_unlock(); return i; }
bool tt_wl_embed_present(struct tt_wl_embed *e, struct wl_buffer *b, int bw, int bh, const RECT *damage, void (*frame_done)(void *, uint64_t), void *data, const tt_wl_frame *f)
{
    if (!e || !b || !wl.ok || !e->surface) return false;
    bool sync = f && f->point;
    tt_wl_lock();
    if (!e->placed) { tt_wl_unlock(); return false; }
    struct wl_buffer *obuf = e->buf;
    int obw = e->bw, obh = e->bh;
    bool was = e->mapped;
    e->buf = b; e->bw = bw; e->bh = bh;
    bool on = embed_view(e, false);
    if (on && sync && (!wl.syncobj_mgr || !f->acquire || !f->release)) on = false;
    if (on && sync && !e->syncobj) {
        e->syncobj = wp_linux_drm_syncobj_manager_v1_get_surface(wl.syncobj_mgr, e->surface);
        if (!e->syncobj) on = false;
    }
    remote_frame *rf = (on && frame_done && !__builtin_expect(h15a_fail_remote_frame, 0)) ? remote_frame_alloc_locked(frame_done, data, f ? f->gen : 0) : NULL;
    if (on && frame_done && !rf) on = false;
    if (!on) {   /* not on screen (the frame goes back): preserve any kept frame, else nothing stays attached */
        if (e->kept) {
            e->buf = obuf; e->bw = obw; e->bh = obh;
            tt_wl_unlock();
            return false;
        }
        if (was) { wl_surface_attach(e->surface, NULL, 0, 0); wl_surface_commit(e->surface); e->opaque = false; }
        e->mapped = false; e->buf = NULL; e->kept = false;
        tt_wl_unlock();
        if (was) flush();
        return false;
    }
    bool next_opaque = !((dmabuf_rel *)wl_buffer_get_user_data(b))->alpha;
    bool clear_opaque = before_attach_commit(e->surface, e->opaque, next_opaque);
    /* Create wl_surface_frame AFTER before_attach_commit so any opaque->alpha intermediate commit does not consume it. */
    struct wl_callback *cb = frame_done ? wl_surface_frame(wl_cb_wrap(e->surface)) : NULL;
    if (frame_done && !cb) {
        delete remote_frame_retire_locked(rf);
        bool detached = was || e->kept;
        if (clear_opaque) wl_surface_set_opaque_region(e->surface, NULL);
        if (detached) { wl_surface_attach(e->surface, NULL, 0, 0); wl_surface_commit(e->surface); e->opaque = false; }
        else if (clear_opaque) { wl_surface_commit(e->surface); }
        e->mapped = false; e->buf = NULL; e->kept = false;
        tt_wl_unlock();
        if (detached || clear_opaque) flush();
        return false;
    }
    e->opaque = next_opaque;
    if (clear_opaque) wl_surface_set_opaque_region(e->surface, NULL);
    embed_view(e, true);
    if (sync) {
        wp_linux_drm_syncobj_surface_v1_set_acquire_point(e->syncobj, f->acquire, (uint32_t)(f->point >> 32), (uint32_t)f->point);
        wp_linux_drm_syncobj_surface_v1_set_release_point(e->syncobj, f->release, (uint32_t)(f->point >> 32), (uint32_t)f->point);
    } else if (e->syncobj) { wp_linux_drm_syncobj_surface_v1_destroy(e->syncobj); e->syncobj = NULL; }
    wl_surface_attach(e->surface, b, 0, 0);
    RECT d = damage ? *damage : RECT{};   /* inside the buffer (another process's numbers) */
    d.left = std::max(0L, std::min((long)bw, (long)d.left)); d.right = std::max((long)d.left, std::min((long)bw, (long)d.right));
    d.top = std::max(0L, std::min((long)bh, (long)d.top)); d.bottom = std::max((long)d.top, std::min((long)bh, (long)d.bottom));
    if (wl_surface_get_version(e->surface) >= 4) {
        if (damage && d.right > d.left && d.bottom > d.top && bw == obw && bh == obh && was)
            wl_surface_damage_buffer(e->surface, d.left, d.top, d.right - d.left, d.bottom - d.top);
        else wl_surface_damage_buffer(e->surface, 0, 0, INT32_MAX, INT32_MAX);
    } else {
        wl_surface_damage(e->surface, 0, 0, INT32_MAX, INT32_MAX);
    }
    if (cb) wl_callback_add_listener(cb, &remote_frame_listener, rf);
    bool told = false;
    if (f && f->shown && wl.presentation) {
        struct wp_presentation_feedback *pfb = wp_presentation_feedback(wl_cb_wrap(wl.presentation), e->surface);
        if (pfb) {
            if (auto *rs = remote_shown_alloc_locked(f->shown, f->shown_data)) {
                wp_presentation_feedback_add_listener(pfb, &remote_shown_listener, rs);
                told = true;
            } else {
                wp_presentation_feedback_destroy(pfb);
            }
        }
    }
    wl_surface_commit(e->surface);
    e->mapped = true; e->kept = false;
    e->keep = !damage;   /* a swapchain's frame (GDI frames have their damage) */
    tt_wl_unlock();
    flush();
    if (f && f->shown && !told) f->shown(f->shown_data, 0, 0);
    return true;
}
/* a buffer goes away (its process freed it): it is no longer what is attached (the surface keeps its
 * contents; only the record must not point at it) */
void tt_wl_embed_forget(struct tt_wl_embed *e, struct wl_buffer *b)
{
    if (!e) return;
    bool detached = false;
    tt_wl_lock();
    if (e->buf == b) {
        /* a kept frame's buffer goes: the role-less surface must not show it when it gets a role again */
        if (e->kept) { wl_surface_attach(e->surface, NULL, 0, 0); wl_surface_commit(e->surface); detached = true; }
        e->buf = NULL; e->kept = false;
    }
    tt_wl_unlock();
    if (detached) flush();
}
struct wl_buffer *tt_wl_shm_create(int fd, int w, int h, int stride, uint32_t format, void (*release)(void *), void *data)
{
    if (!tt_wl_available() || !wl.shm || fd < 0 || w <= 0 || h <= 0 || stride <= 0 || (uint64_t)stride < (uint64_t)w * 4u) return NULL;
    struct stat st;
    uint64_t bytes = (uint64_t)stride * (uint64_t)h;
    if (fstat(fd, &st) || st.st_size < 0 || (uint64_t)st.st_size < bytes || bytes > INT32_MAX) return NULL;   /* the compositor would kill our connection */
    if (format != WL_SHM_FORMAT_XRGB8888 && format != WL_SHM_FORMAT_ARGB8888) return NULL;
    tt_wl_lock();
    struct wl_shm_pool *pool = wl_shm_create_pool(wl.shm, fd, (int32_t)bytes);
    struct wl_buffer *b = pool ? wl_shm_pool_create_buffer(pool, 0, w, h, stride, format) : NULL;
    if (pool) wl_shm_pool_destroy(pool);
    if (b) {
        dmabuf_rel *rel = new (std::nothrow) dmabuf_rel{ release, data, format == WL_SHM_FORMAT_ARGB8888 };
        if (rel) wl_buffer_add_listener(b, &dmabuf_buffer_listener, rel);
        else { wl_buffer_destroy(b); b = NULL; }
    }
    tt_wl_unlock();
    if (b) flush();
    return b;
}

/* Test hook (TITANIA_TEST_HOOKS=1): H14A-9 tt_wl_embed_present before_attach, opaque->alpha frame callback, & dmabuf guards. */
int tt_wl_h14a_foreign_test(HWND h)
{
    int bits = 0;
    struct tt_wl_embed e = {};
    e.surface = (struct wl_surface *)(uintptr_t)0x12340;
    e.placed = false;
    e.opaque = true;
    auto *fake_b = (struct wl_buffer *)(uintptr_t)0x12340;
    if (!tt_wl_embed_present(&e, fake_b, 64, 64, NULL, NULL, NULL, NULL) && e.opaque) {
        /* Also test invalid explicit sync (placed=true, valid pos/vis, missing f->acquire) */
        e.placed = true;
        e.pos = { 0, 0, 64, 64 }; e.vis = { 0, 0, 64, 64 };
        e.sx = 1.0; e.sy = 1.0;
        tt_wl_frame f = {};
        f.point = 1; /* acquire/release NULL -> rejected before before_attach */
        if (!tt_wl_embed_present(&e, fake_b, 64, 64, NULL, NULL, NULL, &f) && e.opaque)
            bits |= 1;
    }
    if (tt_wl_dmabuf_create(-1, 64, 64, 0x34325258u, 0, 0, 256, NULL, NULL) == NULL) {
        /* R1 #2 regression: live opaque -> alpha embed_present with frame_done after before_attach */
        tt_window *w = tt_window_get(h);
        struct tt_wl_window *ww = w ? __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) : NULL;
        struct tt_wl_embed *live = ww ? tt_wl_embed_create() : NULL;
        int mfd = live ? memfd_create("h14a-emb", MFD_CLOEXEC) : -1;
        if (mfd >= 0 && tt_fd_fill(mfd, 4096)) {
            auto noop_rel = +[](void *) {};
            auto noop_done = +[](void *, uint64_t) {};
            struct wl_buffer *b_op = tt_wl_shm_create(mfd, 16, 16, 64, WL_SHM_FORMAT_XRGB8888, noop_rel, NULL);
            struct wl_buffer *b_al = tt_wl_shm_create(mfd, 16, 16, 64, WL_SHM_FORMAT_ARGB8888, noop_rel, NULL);
            if (b_op && b_al) {
                tt_wl_lock();
                live->placed = true;
                live->pos = { 0, 0, 16, 16 }; live->vis = { 0, 0, 16, 16 };
                live->sx = 1.0; live->sy = 1.0;
                tt_wl_unlock();
                bool ok1 = tt_wl_embed_present(live, b_op, 16, 16, NULL, noop_done, NULL, NULL);
                bool op1 = live->opaque;
                bool ok2 = tt_wl_embed_present(live, b_al, 16, 16, NULL, noop_done, NULL, NULL);
                bool op2 = live->opaque;
                if (ok1 && op1 && ok2 && !op2) bits |= 2;
            }
            if (b_op) tt_wl_buffer_destroy(b_op);
            if (b_al) tt_wl_buffer_destroy(b_al);
        }
        if (mfd >= 0) close(mfd);
        if (live) tt_wl_embed_destroy(live);
    }
    return bits;
}

/* Test hook (TITANIA_TEST_HOOKS=1): H15A-3 remote_frame OOM rollback in tt_wl_embed_present. */
int tt_wl_h15a_foreign_test(HWND h)
{
    tt_window *w = tt_window_get(h);
    struct tt_wl_window *ww = w ? __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) : NULL;
    struct tt_wl_embed *live = ww ? tt_wl_embed_create() : NULL;
    if (!live) return 0;
    int ok = 0;
    int mfd = memfd_create("h15a3-emb", MFD_CLOEXEC);
    if (mfd >= 0 && tt_fd_fill(mfd, 4096)) {
        auto noop_rel = +[](void *) {};
        auto noop_done = +[](void *, uint64_t) {};
        struct wl_buffer *b = tt_wl_shm_create(mfd, 16, 16, 64, WL_SHM_FORMAT_XRGB8888, noop_rel, NULL);
        if (b) {
            tt_wl_lock();
            live->placed = true;
            live->pos = { 0, 0, 16, 16 }; live->vis = { 0, 0, 16, 16 };
            live->sx = 1.0; live->sy = 1.0;
            h15a_fail_remote_frame = true;
            tt_wl_unlock();
            bool pres_ok = tt_wl_embed_present(live, b, 16, 16, NULL, noop_done, NULL, NULL);
            tt_wl_lock();
            h15a_fail_remote_frame = false;
            if (!pres_ok && !live->mapped && live->buf == NULL) ok = 1;
            tt_wl_unlock();
            tt_wl_buffer_destroy(b);
        }
    }
    if (mfd >= 0) close(mfd);
    tt_wl_embed_destroy(live);
    return ok;
}

/* Test hook (TITANIA_TEST_HOOKS=1): Hunt 24 P2 #7 opaque-state preservation on remote_frame OOM
 * in both tt_wl_embed_present and tt_wl_present_buffer. Returns -1 when headless (!wl.ok). */
int tt_wl_test_h24_foreign(HWND h)
{
    if (!wl.ok) return -1;
    tt_window *w = tt_window_get(h);
    struct tt_wl_window *ww = w ? __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) : NULL;
    if (!ww) return -1;
    int bits = 0;
    int mfd = memfd_create("h24-for", MFD_CLOEXEC);
    if (mfd < 0 || !tt_fd_fill(mfd, 4096)) { if (mfd >= 0) close(mfd); return 0; }
    auto noop_rel = +[](void *) {};
    auto noop_done = +[](void *, uint64_t) {};
    struct wl_buffer *b_op = tt_wl_shm_create(mfd, 16, 16, 64, WL_SHM_FORMAT_XRGB8888, noop_rel, NULL);
    struct wl_buffer *b_al = tt_wl_shm_create(mfd, 16, 16, 64, WL_SHM_FORMAT_ARGB8888, noop_rel, NULL);
    if (b_op && b_al) {
        if (struct tt_wl_embed *live = tt_wl_embed_create()) {
            tt_wl_lock();
            live->placed = true;
            live->pos = { 0, 0, 16, 16 }; live->vis = { 0, 0, 16, 16 };
            live->sx = 1.0; live->sy = 1.0;
            live->opaque = false;
            h15a_fail_remote_frame = true;
            tt_wl_unlock();
            bool r0 = tt_wl_embed_present(live, b_op, 16, 16, NULL, noop_done, NULL, NULL);
            tt_wl_lock();
            h15a_fail_remote_frame = false;
            if (!r0 && !live->mapped && !live->opaque) bits |= 0x01;
            tt_wl_unlock();

            bool r1 = tt_wl_embed_present(live, b_op, 16, 16, NULL, noop_done, NULL, NULL);
            tt_wl_lock();
            bool op1 = live->opaque;
            h15a_fail_remote_frame = true;
            tt_wl_unlock();
            bool r2 = tt_wl_embed_present(live, b_al, 16, 16, NULL, noop_done, NULL, NULL);
            tt_wl_lock();
            h15a_fail_remote_frame = false;
            if (r1 && op1 && !r2 && !live->mapped && !live->opaque) bits |= 0x02;
            tt_wl_unlock();
            tt_wl_embed_destroy(live);
        }
        /* Bit 2: tt_wl_present_buffer opaque -> alpha failure leaves ww->remote_opaque untouched */
        bool p1 = tt_wl_present_buffer(w, b_op, 16, 16, noop_done, NULL, NULL);
        tt_wl_lock();
        bool ro1 = ww->remote_opaque;
        h15a_fail_remote_frame = true;
        tt_wl_unlock();
        bool p2 = tt_wl_present_buffer(w, b_al, 16, 16, noop_done, NULL, NULL);
        tt_wl_lock();
        h15a_fail_remote_frame = false;
        bool ro2 = ww->remote_opaque;
        tt_wl_unlock();
        bool p3 = tt_wl_present_buffer(w, b_al, 16, 16, noop_done, NULL, NULL);
        tt_wl_lock();
        bool ro3 = ww->remote_opaque;
        tt_wl_unlock();
        if (p1 && ro1 && !p2 && ro2 && p3 && !ro3) bits |= 0x04;
    }
    if (b_op) tt_wl_buffer_destroy(b_op);
    if (b_al) tt_wl_buffer_destroy(b_al);
    close(mfd);
    return bits;
}

/* Test hook (TITANIA_TEST_HOOKS=1): Steam embed #1 (popup host), #2B (explicit-sync kept-frame re-show),
 * and hover-switch surface-replace / sibling unmap checks (op 0: original test, 1: inspect window,
 * 2/3/4/5 + (slot<<4): attach/inspect/re-place/cleanup Steam-style {e->surf, e->over} pair). */
struct steam_test_slot {
    struct tt_wl_embed *surf, *over;
    struct wl_buffer *buf;
    int mfd;
};
static steam_test_slot g_steam_slots[2] = { { NULL, NULL, NULL, -1 }, { NULL, NULL, NULL, -1 } };
static void steam_slot_clear(steam_test_slot *sl)
{
    if (sl->over && sl->buf) tt_wl_embed_forget(sl->over, sl->buf);
    if (sl->buf) { tt_wl_buffer_destroy(sl->buf); sl->buf = NULL; }
    if (sl->over) { tt_wl_embed_destroy(sl->over); sl->over = NULL; }
    if (sl->surf) { tt_wl_embed_destroy(sl->surf); sl->surf = NULL; }
    if (sl->mfd >= 0) { close(sl->mfd); sl->mfd = -1; }
}
static int steam_slot_report(steam_test_slot *sl, uint64_t out[4])
{
    if (!sl->surf || !sl->over) return 0;
    tt_wl_lock();
    struct tt_wl_embed *s = sl->surf, *o = sl->over;
    out[0] = (s->sub ? 1u : 0u) | (s->placed ? 2u : 0u) | (s->parent ? 4u : 0u) | (s->mapped ? 8u : 0u);
    out[1] = (o->sub ? 1u : 0u) | (o->placed ? 2u : 0u) | (o->parent ? 4u : 0u) | (o->mapped ? 8u : 0u) |
             (o->kept ? 16u : 0u) | (o->syncobj ? 32u : 0u);
    out[2] = o->reshown;
    out[3] = s->parent_serial;
    int ok = (wl.ok && wl.display && wl_display_get_error(wl.display) == 0) ? 1 : 0;
    tt_wl_unlock();
    return ok;
}
int tt_wl_test_embed_steam(HWND h, int op, uint64_t out[4])
{
    int cmd = op & 0xF;
    int idx = (op >> 4) & 1;
    if (cmd == 7) {
        /* H35-CIO-09 regression hook: atomic wl.pres_clock read + invalid clock_id rejection without uninit stack read. */
        clockid_t saved = __atomic_load_n(&wl.pres_clock, __ATOMIC_ACQUIRE);
        int bits = 0;
        const int64_t base = 123456789012345LL;
        __atomic_store_n(&wl.pres_clock, CLOCK_MONOTONIC, __ATOMIC_RELEASE);
        if (remote_shown_shift_ns(base) == base) bits |= 1;

        errno = ENOENT;
        __atomic_store_n(&wl.pres_clock, (clockid_t)-1, __ATOMIC_RELEASE);
        int64_t r1 = remote_shown_shift_ns(base);
        if (r1 == base && errno == ENOENT) bits |= 2;

        errno = EACCES;
        __atomic_store_n(&wl.pres_clock, (clockid_t)999999, __ATOMIC_RELEASE);
        int64_t r2 = remote_shown_shift_ns(base);
        if (r2 == base && errno == EACCES) bits |= 4;

        struct timespec raw = {}, mono = {};
        if (clock_gettime(CLOCK_MONOTONIC_RAW, &raw) == 0 && clock_gettime(CLOCK_MONOTONIC, &mono) == 0) {
            int64_t raw_ns = (int64_t)raw.tv_sec * 1000000000LL + raw.tv_nsec;
            int64_t mono_ns_now = (int64_t)mono.tv_sec * 1000000000LL + mono.tv_nsec;
            __atomic_store_n(&wl.pres_clock, CLOCK_MONOTONIC_RAW, __ATOMIC_RELEASE);
            int64_t shifted = remote_shown_shift_ns(raw_ns);
            int64_t diff = shifted - mono_ns_now;
            if (diff < 0) diff = -diff;
            out[0] = (uint64_t)diff;
            if (diff < 500000000LL) bits |= 8;
        } else {
            bits |= 8;
        }
        __atomic_store_n(&wl.pres_clock, saved, __ATOMIC_RELEASE);
        return bits;
    }
    tt_window *w = tt_window_get(h);
    struct tt_wl_window *ww = w ? __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) : NULL;
    if (cmd == 1) {
        if (!ww) return -1;
        tt_wl_lock();
        out[0] = ww->surf_serial;
        out[1] = ww->pace_replaced;
        out[2] = embeds_has(ww->surface) ? 1u : 0u;
        out[3] = (ww->surface ? 1u : 0u) | (ww->shown ? 2u : 0u) | (ww->configured ? 4u : 0u) |
                 (ww->opaque_state == -1 ? 8u : 0u) | (ww->opaque_state == 0 ? 16u : 0u) |
                 ((ww->bg && ww->bg_fill == 0) ? 32u : 0u);
        int ok = (wl.ok && wl.display && wl_display_get_error(wl.display) == 0) ? 1 : 0;
        tt_wl_unlock();
        return ok;
    }
    if (cmd == 2) {
        steam_test_slot *sl = &g_steam_slots[idx];
        steam_slot_clear(sl);
        if (!ww) return 0;
        sl->surf = tt_wl_embed_create();
        sl->over = tt_wl_embed_create();
        sl->mfd = memfd_create("steam-hover", MFD_CLOEXEC);
        if (!sl->surf || !sl->over || sl->mfd < 0 || !tt_fd_fill(sl->mfd, 4096)) { steam_slot_clear(sl); return 0; }
        auto noop_rel = +[](void *) {};
        auto noop_done = +[](void *, uint64_t) {};
        sl->buf = tt_wl_shm_create(sl->mfd, 16, 16, 64, WL_SHM_FORMAT_XRGB8888, noop_rel, NULL);
        if (!sl->buf) { steam_slot_clear(sl); return 0; }
        RECT r = { 0, 0, 16, 16 };
        tt_wl_embed_place(sl->surf, w, r, r, NULL);
        tt_wl_embed_place(sl->over, w, r, r, sl->surf);
        if (!tt_wl_embed_present(sl->over, sl->buf, 16, 16, NULL, noop_done, NULL, NULL)) { steam_slot_clear(sl); return 0; }
        tt_wl_lock();
        if (wl.syncobj_mgr && !sl->over->syncobj)
            sl->over->syncobj = wp_linux_drm_syncobj_manager_v1_get_surface(wl.syncobj_mgr, sl->over->surface);
        tt_wl_unlock();
        return steam_slot_report(sl, out);
    }
    if (cmd == 3) return steam_slot_report(&g_steam_slots[idx], out);
    if (cmd == 4) {
        steam_test_slot *sl = &g_steam_slots[idx];
        if (!w || !sl->surf || !sl->over) return 0;
        RECT r = { 0, 0, 16, 16 };
        tt_wl_embed_place(sl->surf, w, r, r, NULL);
        tt_wl_embed_place(sl->over, w, r, r, sl->surf);
        return steam_slot_report(sl, out);
    }
    if (cmd == 5) {
        steam_slot_clear(&g_steam_slots[idx]);
        return 1;
    }
    if (cmd == 6) {
        /* Symptom 1A regression: presenting onto an unplaced (detached) embed must return false
         * WITHOUT wiping e->kept or e->buf. */
        steam_test_slot *sl = &g_steam_slots[idx];
        if (!sl->over || !sl->buf) return 0;
        auto noop_done = +[](void *, uint64_t) {};
        bool ok = tt_wl_embed_present(sl->over, sl->buf, 16, 16, NULL, noop_done, NULL, NULL);
        int rep = steam_slot_report(sl, out);
        return (!ok && rep == 1) ? 1 : 0;
    }
    struct tt_wl_embed *live = ww ? tt_wl_embed_create() : NULL;
    if (!live) return 0;
    int bits = 0;
    int mfd = memfd_create("steam-emb", MFD_CLOEXEC);
    if (mfd >= 0 && tt_fd_fill(mfd, 4096)) {
        auto noop_rel = +[](void *) {};
        auto noop_done = +[](void *, uint64_t) {};
        struct wl_buffer *b = tt_wl_shm_create(mfd, 16, 16, 64, WL_SHM_FORMAT_XRGB8888, noop_rel, NULL);
        if (b) {
            RECT r = { 0, 0, 16, 16 }, empty = { 0, 0, 0, 0 };
            tt_wl_embed_place(live, w, r, r, NULL);
            if (tt_wl_embed_placed(live) && !tt_wl_embed_stale(live, w, NULL)) bits |= 1;
            if (tt_wl_embed_present(live, b, 16, 16, NULL, noop_done, NULL, NULL)) {
                tt_wl_embed_place(live, w, r, empty, NULL);
                bool kept_ok = false, sync_tested = false;
                tt_wl_lock();
                kept_ok = live->kept && !live->mapped && !live->sub && live->buf == b;
                if (kept_ok && wl.syncobj_mgr && !live->syncobj) {
                    live->syncobj = wp_linux_drm_syncobj_manager_v1_get_surface(wl.syncobj_mgr, live->surface);
                    sync_tested = live->syncobj != NULL;
                }
                tt_wl_unlock();
                if (kept_ok) bits |= 2;
                tt_wl_embed_place(live, w, r, r, NULL);
                tt_wl_lock();
                bool reshown1 = live->mapped && !live->kept && live->sub != NULL && live->reshown == 1 && live->syncobj == NULL;
                tt_wl_unlock();
                if (reshown1) bits |= 4;
                if (sync_tested && reshown1) bits |= 16;
                tt_wl_embed_place(live, w, r, empty, NULL);
                tt_wl_embed_place(live, w, r, r, NULL);
                tt_wl_lock();
                if (live->mapped && !live->kept && live->sub != NULL && live->reshown == 2 && live->syncobj == NULL) bits |= 8;
                if (wl.ok && wl.display && wl_display_get_error(wl.display) == 0) bits |= 32;
                tt_wl_unlock();
            }
            tt_wl_embed_forget(live, b);
            tt_wl_buffer_destroy(b);
        }
    }
    if (mfd >= 0) close(mfd);
    tt_wl_embed_destroy(live);
    return bits;
}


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
#include "wayland_internal.h"
#include "monitor_list.h"
#include "util/keep_errno.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include <deque>
#include <sys/socket.h>
struct tt_wl_state tt_wl::wl;
__attribute__((constructor)) static void wl_lock_region(void) { tt_mutex_region(&wl.lock); }
void tt_wl_lock(void) { pthread_mutex_lock(&wl.lock); }
void tt_wl_unlock(void) { ptr_focus_sync_locked(); pthread_mutex_unlock(&wl.lock); }
bool tt_wl_available(void);

/* ------------------------------------------------------------------ deferred listener cleanup */
static std::vector<std::pair<void (*)(void *), void *>> deferred_deletes;
static int deferred_count;
void tt_wl_defer_delete(void (*fn)(void *), void *p)
{
    if (!fn || !p) return;
    tt_wl_lock();
    if (!wl.ok || !tt::try_vec_grow(deferred_deletes, deferred_deletes.size() + 1u)) {
        tt_wl_unlock();
        fn(p);
        return;
    }
    deferred_deletes.push_back({ fn, p });
    __atomic_add_fetch(&deferred_count, 1, __ATOMIC_RELEASE);
    tt_wl_unlock();
}
static void drain_deferred(void)
{
    if (!__atomic_load_n(&deferred_count, __ATOMIC_ACQUIRE)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending, 0)) return;
    bool did_any = false;
    for (;;) {
        std::vector<std::pair<void (*)(void *), void *>> local;
        tt_wl_lock();
        if (deferred_deletes.empty()) {
            __atomic_store_n(&deferred_count, 0, __ATOMIC_RELEASE);
            tt_wl_unlock();
            break;
        }
        local.swap(deferred_deletes);
        __atomic_store_n(&deferred_count, 0, __ATOMIC_RELEASE);
        tt_wl_unlock();
        for (const auto &item : local)
            if (item.first) item.first(item.second);
        did_any = true;
        if (!__atomic_load_n(&deferred_count, __ATOMIC_ACQUIRE)) break;
    }
    if (did_any) wl_mark_flush();
}

/* ------------------------------------------------------------------ outputs */

static int output_index(struct wl_output *o)
{
    for (int i = 0; i < wl.nmonitors; i++) if (wl.monitors[i] && wl.monitors[i]->output == o) return i;
    return -1;
}
struct wl_monitor : tt_monitor {
    int mode_w, mode_h;
    bool rotated;
    bool has_xdg_size;
};

/* wl.monitors is what the outputs' events are written to, one after the other (tt_wl_lock). Everybody else reads a finished
 * copy: mon_publish fills the next place of the ring and then makes it the current one, so a reader gets the old list or the new
 * one with a single load and writes nothing (bug: a reader counter on one cache line, 8 threads got a third of the calls of one).
 * A place is filled again 15 changes later. tt_one_monitor_list notices that; a single pointer from tt_wl_monitor() stays
 * readable for good, also after a hot-unplug. */
struct mon_list { int n; int cap; tt_monitor *m; };
static mon_list mon_ring[16];
static std::vector<tt_monitor *> mon_retired;   /* kept immortal so lock-free tt_wl_monitor() pointers never dangle */
static tt_monitor mon_fallback = {
    .name = "HEADLESS-1", .device = { '\\', '\\', '.', '\\', 'D', 'I', 'S', 'P', 'L', 'A', 'Y', '1', 0 },
    .x = 0, .y = 0, .logical_w = 1920, .logical_h = 1080, .native_w = 1920, .native_h = 1080, .refresh_mhz = 60000,
    .scale = 1.0, .emu_w = 0, .emu_h = 0, .emu_bpp = 0, .primary = true, .output = NULL
};
static uint32_t mon_gen;   /* the current list is mon_ring[mon_gen % 16] */
static pthread_mutex_t mon_lock = PTHREAD_MUTEX_INITIALIZER;   /* who makes the next list (order: tt_wl_lock -> mon_lock); readers do not take it */
static mon_list &mon_cur(void) { return mon_ring[__atomic_load_n(&mon_gen, __ATOMIC_ACQUIRE) % 16]; }
static bool mon_list_reserve(mon_list &l, int need)
{
    if (need <= l.cap && l.m) return true;
    int new_cap = need < 16 ? 16 : need;
    if (l.m && !tt::try_vec_grow(mon_retired, mon_retired.size() + 1u)) return false;
    tt_monitor *buf = new (std::nothrow) tt_monitor[new_cap];
    if (!buf) return false;
    if (l.m) mon_retired.push_back(l.m);
    l.m = buf;
    l.cap = new_cap;
    return true;
}
WINAPI __attribute__((no_stack_protector)) uint32_t tt_wl_monitor_gen(void)
{
    __atomic_thread_fence(__ATOMIC_ACQUIRE);   /* after what the caller read */
    return __atomic_load_n(&mon_gen, __ATOMIC_ACQUIRE);
}
/* under tt_wl_lock: the outputs as their events left them are the list from now on. One whose size has not come yet is not there */
static void mon_publish(void)
{
    tt::SysvScopedLock lk(mon_lock);
    const mon_list &old = mon_cur();
    mon_list &l = mon_ring[(mon_gen + 1) % 16];
    int need = 0;
    for (int i = 0; i < wl.nmonitors; i++) {
        const wl_monitor *m = static_cast<wl_monitor *>(wl.monitors[i]);
        if (m->mode_w > 0 || m->has_xdg_size) need++;
    }
    if (!mon_list_reserve(l, need > 0 ? need : 1)) return;
    int n = 0;
    for (int i = 0; i < wl.nmonitors; i++) {
        const wl_monitor *m = static_cast<wl_monitor *>(wl.monitors[i]);
        if (m->mode_w > 0 || m->has_xdg_size) l.m[n++] = *m;
    }
    /* designated: bug, the positional list predated emu_bpp, so the headless monitor had emu_bpp 1 (EnumDisplaySettings
     * reported 1 bpp, ChangeDisplaySettings refused its own current mode) and was not primary */
    if (!n) l.m[n++] = mon_fallback;
    for (int i = 0; i < n; i++) {
        l.m[i].primary = i == 0;
        for (int k = 0; k < old.n; k++)   /* the emulated mode is in the published list only */
            if (old.m[k].id == l.m[i].id && old.m[k].output == l.m[i].output) {
                l.m[i].emu_w = old.m[k].emu_w; l.m[i].emu_h = old.m[k].emu_h; l.m[i].emu_bpp = old.m[k].emu_bpp;
            }
    }
    l.n = n;
    __atomic_store_n(&mon_gen, mon_gen + 1, __ATOMIC_RELEASE);
    for (int i = 0; i < n; i++) if (l.m[i].output) tt_vblank_mode(l.m[i].output, l.m[i].refresh_mhz);   /* the vblank counter continues over a mode change */
}
void tt_wl_monitor_emulate(int i, int w, int h, int bpp)
{
    tt::SysvScopedLock lk(mon_lock);
    const mon_list &old = mon_cur();
    if (old.n <= 0 || !old.m) return;
    if (i < 0 || i >= old.n) i = 0;
    mon_list &l = mon_ring[(mon_gen + 1) % 16];
    if (!mon_list_reserve(l, old.n)) return;
    l.n = old.n;
    memcpy(l.m, old.m, (size_t)old.n * sizeof(tt_monitor));
    l.m[i].emu_w = w; l.m[i].emu_h = h; l.m[i].emu_bpp = bpp;
    __atomic_store_n(&mon_gen, mon_gen + 1, __ATOMIC_RELEASE);
}
static void mon_changed(void)
{
    tt_wl_lock();
    mon_publish();
    tt_wl_unlock();
    tt_user_on_monitors_changed();
}

static void update_monitor_geom(wl_monitor *m)
{
    int nw = m->rotated ? m->mode_h : m->mode_w;
    int nh = m->rotated ? m->mode_w : m->mode_h;
    if (nw > 0 && nh > 0) {
        m->native_w = nw;
        m->native_h = nh;
        if (!m->has_xdg_size) {
            int s = m->scale >= 1.0 ? (int)lround(m->scale) : 1;
            if (s < 1) s = 1;
            m->logical_w = (nw + s - 1) / s;
            m->logical_h = (nh + s - 1) / s;
        }
    } else if (m->has_xdg_size) {   /* no mode yet: the real logical size replaces add_output's placeholder */
        m->native_w = m->logical_w;
        m->native_h = m->logical_h;
    }
    if (m->has_xdg_size && m->native_w > 0 && m->logical_w > 0) {
        m->scale = (double)m->native_w / (double)m->logical_w;
        /* snap to exact 120ths when close (e.g. 125% = 150/120, 150% = 180/120, 175% = 210/120) */
        uint32_t s120 = (uint32_t)lround(m->scale * 120.0);
        if (s120 >= 120 && fabs(m->scale - (double)s120 / 120.0) < 0.005) {
            m->scale120 = s120;
            m->scale = (double)s120 / 120.0;
        } else m->scale120 = 0;
    }
}
static void out_geometry(void *d, struct wl_output *o, int32_t x, int32_t y, int32_t pw, int32_t ph, int32_t sub, const char *make, const char *model, int32_t tr)
{
    tt_wl_lock();
    int i = output_index(o);
    if (i >= 0) {
        wl_monitor *m = static_cast<wl_monitor *>(wl.monitors[i]);
        m->rotated = (tr == WL_OUTPUT_TRANSFORM_90 || tr == WL_OUTPUT_TRANSFORM_270 ||
                      tr == WL_OUTPUT_TRANSFORM_FLIPPED_90 || tr == WL_OUTPUT_TRANSFORM_FLIPPED_270);
        update_monitor_geom(m);
    }
    tt_wl_unlock();
}
static void out_mode(void *d, struct wl_output *o, uint32_t flags, int32_t w, int32_t h, int32_t refresh)
{
    if (!(flags & WL_OUTPUT_MODE_CURRENT)) return;
    tt_wl_lock();
    int i = output_index(o);
    if (i >= 0) {
        wl_monitor *m = static_cast<wl_monitor *>(wl.monitors[i]);
        m->mode_w = w; m->mode_h = h; m->refresh_mhz = refresh;
        update_monitor_geom(m);
    }
    tt_wl_unlock();
    if (i >= 0 && wl_output_get_version(o) < WL_OUTPUT_DONE_SINCE_VERSION) mon_changed();
}
static void out_done(void *d, struct wl_output *o) { mon_changed(); }
static void out_scale(void *d, struct wl_output *o, int32_t s)
{
    if (s <= 0) return;
    tt_wl_lock();
    int i = output_index(o);
    if (i >= 0) {
        wl_monitor *m = static_cast<wl_monitor *>(wl.monitors[i]);
        if (!m->has_xdg_size) { m->scale = (double)s; update_monitor_geom(m); }
    }
    tt_wl_unlock();
}
static bool apply_primary(void);
static void out_name(void *d, struct wl_output *o, const char *n)
{
    tt_wl_lock();
    int i = output_index(o);
    if (i >= 0) { snprintf(wl.monitors[i]->name, sizeof wl.monitors[i]->name, "%s", n); apply_primary(); }
    tt_wl_unlock();
}
static void out_desc(void *d, struct wl_output *o, const char *n) {}
static const struct wl_output_listener output_listener = { out_geometry, out_mode, out_done, out_scale, out_name, out_desc };

static void xo_pos(void *d, struct zxdg_output_v1 *x, int32_t px, int32_t py)
{
    tt_monitor *m = ((tt_monitor*)d);
    tt_wl_lock();
    if (m) { m->x = px; m->y = py; }
    tt_wl_unlock();
}
static void xo_size(void *d, struct zxdg_output_v1 *x, int32_t w, int32_t h)
{
    wl_monitor *m = static_cast<wl_monitor *>((tt_monitor *)d);
    tt_wl_lock();
    if (m && w > 0 && h > 0) {
        m->has_xdg_size = true;
        m->logical_w = w; m->logical_h = h;
        update_monitor_geom(m);
    }
    tt_wl_unlock();
}
static void xo_done(void *d, struct zxdg_output_v1 *x) { mon_changed(); }   /* xdg-output < v3: the logical size may come after wl_output.done */
static void xo_name(void *d, struct zxdg_output_v1 *x, const char *n) {}
static void xo_desc(void *d, struct zxdg_output_v1 *x, const char *n) {}
static const struct zxdg_output_v1_listener xdg_output_listener = { xo_pos, xo_size, xo_done, xo_name, xo_desc };

/* ---- wp-color-management-v1 per-output HDR / colorimetry ---- */
struct cm_out_state {
    tt_monitor *mon;
    struct wp_color_management_output_v1 *cm_out;
    struct wp_image_description_v1 *img_desc;
    struct wp_image_description_info_v1 *info;
    bool alive;
    /* staged fields filled across info events until done */
    bool has_primaries, has_target_primaries, has_lum, has_target_lum;
    uint32_t primaries_named, tf_named;
    uint32_t ref_lum, max_lum, max_fall;
    float min_lum_f, target_min_lum_f, target_max_lum_f, target_cll_f, max_fall_f;
    float red[2], green[2], blue[2], white[2];
    float tred[2], tgreen[2], tblue[2], twhite[2];
};

static void cm_info_done(void *d, struct wp_image_description_info_v1 *info)
{
    cm_out_state *st = (cm_out_state *)d;
    bool notify = false;
    tt_wl_lock();
    if (st->info == info) st->info = NULL;
    wp_image_description_info_v1_destroy(info);
    if (st->img_desc) { wp_image_description_v1_destroy(st->img_desc); st->img_desc = NULL; }
    if (st->alive && st->mon) {
        tt_monitor *m = st->mon;
        bool is_hdr_tf = (st->tf_named == WP_COLOR_MANAGER_V1_TRANSFER_FUNCTION_ST2084_PQ ||
                          st->tf_named == WP_COLOR_MANAGER_V1_TRANSFER_FUNCTION_EXT_LINEAR ||
                          st->tf_named == WP_COLOR_MANAGER_V1_TRANSFER_FUNCTION_HLG);
        bool is_wcg_prim = (st->primaries_named == WP_COLOR_MANAGER_V1_PRIMARIES_BT2020 ||
                            st->primaries_named == WP_COLOR_MANAGER_V1_PRIMARIES_DISPLAY_P3 ||
                            st->primaries_named == WP_COLOR_MANAGER_V1_PRIMARIES_DCI_P3);
        uint32_t ref = st->ref_lum ? st->ref_lum : 80u;
        bool is_hdr_lum = (st->has_lum && (float)st->max_lum > (float)ref * 1.25f && st->max_lum > 120u);
        bool hdr = is_hdr_tf || is_hdr_lum;
        m->cm_hdr_supported = hdr;
        m->cm_hdr_enabled = hdr;
        m->cm_wcg_supported = hdr || is_wcg_prim;
        m->cm_wcg_enabled = hdr || is_wcg_prim;
        m->cm_bpc = hdr ? 10u : 8u;
        m->cm_sdr_white_nits = ref;
        if (st->has_target_primaries) {
            memcpy(m->cm_red, st->tred, sizeof m->cm_red);
            memcpy(m->cm_green, st->tgreen, sizeof m->cm_green);
            memcpy(m->cm_blue, st->tblue, sizeof m->cm_blue);
            memcpy(m->cm_white, st->twhite, sizeof m->cm_white);
        } else if (st->has_primaries) {
            memcpy(m->cm_red, st->red, sizeof m->cm_red);
            memcpy(m->cm_green, st->green, sizeof m->cm_green);
            memcpy(m->cm_blue, st->blue, sizeof m->cm_blue);
            memcpy(m->cm_white, st->white, sizeof m->cm_white);
        } else {
            memset(m->cm_red, 0, sizeof m->cm_red);
            memset(m->cm_green, 0, sizeof m->cm_green);
            memset(m->cm_blue, 0, sizeof m->cm_blue);
            memset(m->cm_white, 0, sizeof m->cm_white);
        }
        float meta_max = st->target_max_lum_f > 0.0f ? st->target_max_lum_f
                       : (st->target_cll_f > 0.0f ? st->target_cll_f : (float)st->max_lum);
        float meta_min = st->has_target_lum ? st->target_min_lum_f : st->min_lum_f;
        if (meta_max > 0.0f) {
            m->cm_min_lum = meta_min;
            m->cm_max_lum = meta_max;
            m->cm_max_fall = st->max_fall_f > 0.0f ? st->max_fall_f : meta_max;
        } else {
            m->cm_min_lum = 0.0f;
            m->cm_max_lum = 0.0f;
            m->cm_max_fall = 0.0f;
        }
        m->cm_valid = true;
        mon_publish();
        notify = wl.ok;
    } else if (!st->alive && !st->cm_out && !st->img_desc && !st->info) {
        delete st;
    }
    tt_wl_unlock();
    if (notify) tt_user_on_monitors_changed();
}
static void cm_info_icc(void *, struct wp_image_description_info_v1 *, int32_t fd, uint32_t) { if (fd >= 0) close(fd); }
static void cm_info_primaries(void *d, struct wp_image_description_info_v1 *, int32_t rx, int32_t ry, int32_t gx, int32_t gy, int32_t bx, int32_t by, int32_t wx, int32_t wy)
{
    cm_out_state *st = (cm_out_state *)d;
    st->has_primaries = true;
    st->red[0] = rx * 1e-6f; st->red[1] = ry * 1e-6f;
    st->green[0] = gx * 1e-6f; st->green[1] = gy * 1e-6f;
    st->blue[0] = bx * 1e-6f; st->blue[1] = by * 1e-6f;
    st->white[0] = wx * 1e-6f; st->white[1] = wy * 1e-6f;
}
static void cm_info_primaries_named(void *d, struct wp_image_description_info_v1 *, uint32_t p) { ((cm_out_state *)d)->primaries_named = p; }
static void cm_info_tf_power(void *, struct wp_image_description_info_v1 *, uint32_t) {}
static void cm_info_tf_named(void *d, struct wp_image_description_info_v1 *, uint32_t tf) { ((cm_out_state *)d)->tf_named = tf; }
static void cm_info_luminances(void *d, struct wp_image_description_info_v1 *, uint32_t min_l, uint32_t max_l, uint32_t ref_l)
{
    cm_out_state *st = (cm_out_state *)d;
    st->has_lum = true;
    st->ref_lum = ref_l;
    st->max_lum = max_l;
    st->min_lum_f = (float)min_l / 10000.0f;
}
static void cm_info_target_primaries(void *d, struct wp_image_description_info_v1 *, int32_t rx, int32_t ry, int32_t gx, int32_t gy, int32_t bx, int32_t by, int32_t wx, int32_t wy)
{
    cm_out_state *st = (cm_out_state *)d;
    st->has_target_primaries = true;
    st->tred[0] = rx * 1e-6f; st->tred[1] = ry * 1e-6f;
    st->tgreen[0] = gx * 1e-6f; st->tgreen[1] = gy * 1e-6f;
    st->tblue[0] = bx * 1e-6f; st->tblue[1] = by * 1e-6f;
    st->twhite[0] = wx * 1e-6f; st->twhite[1] = wy * 1e-6f;
}
static void cm_info_target_lum(void *d, struct wp_image_description_info_v1 *, uint32_t min_l, uint32_t max_l)
{
    cm_out_state *st = (cm_out_state *)d;
    st->has_target_lum = true;
    st->target_min_lum_f = (float)min_l / 10000.0f;
    st->target_max_lum_f = (float)max_l;
}
static void cm_info_target_cll(void *d, struct wp_image_description_info_v1 *, uint32_t cll)
{
    cm_out_state *st = (cm_out_state *)d;
    if (cll > 0) st->target_cll_f = (float)cll;
}
static void cm_info_target_fall(void *d, struct wp_image_description_info_v1 *, uint32_t fall)
{
    cm_out_state *st = (cm_out_state *)d;
    st->max_fall = fall;
    st->max_fall_f = (float)fall;
}
static const struct wp_image_description_info_v1_listener cm_info_listener = {
    cm_info_done, cm_info_icc, cm_info_primaries, cm_info_primaries_named, cm_info_tf_power,
    cm_info_tf_named, cm_info_luminances, cm_info_target_primaries, cm_info_target_lum,
    cm_info_target_cll, cm_info_target_fall
};

static void cm_desc_failed(void *d, struct wp_image_description_v1 *desc, uint32_t, const char *)
{
    cm_out_state *st = (cm_out_state *)d;
    tt_wl_lock();
    if (st->img_desc == desc) st->img_desc = NULL;
    wp_image_description_v1_destroy(desc);
    if (!st->alive && !st->cm_out && !st->img_desc && !st->info) delete st;
    tt_wl_unlock();
}
static void cm_desc_ready_common(cm_out_state *st, struct wp_image_description_v1 *desc)
{
    tt_wl_lock();
    if (!st->alive || st->img_desc != desc) {
        if (st->img_desc == desc) st->img_desc = NULL;
        wp_image_description_v1_destroy(desc);
        if (!st->alive && !st->cm_out && !st->img_desc && !st->info) delete st;
        tt_wl_unlock();
        return;
    }
    if (st->info) { wp_image_description_info_v1_destroy(st->info); st->info = NULL; }
    st->has_primaries = st->has_target_primaries = st->has_lum = st->has_target_lum = false;
    st->primaries_named = st->tf_named = st->ref_lum = st->max_lum = st->max_fall = 0;
    st->min_lum_f = st->target_min_lum_f = st->target_max_lum_f = st->target_cll_f = st->max_fall_f = 0.0f;
    st->info = wp_image_description_v1_get_information(desc);
    if (!st->info) {
        st->img_desc = NULL;
        wp_image_description_v1_destroy(desc);
        tt_wl_unlock();
        return;
    }
    wp_image_description_info_v1_add_listener(st->info, &cm_info_listener, st);
    tt_wl_unlock();
    wl_mark_flush();
}
static void cm_desc_ready(void *d, struct wp_image_description_v1 *desc, uint32_t) { cm_desc_ready_common((cm_out_state *)d, desc); }
static void cm_desc_ready2(void *d, struct wp_image_description_v1 *desc, uint32_t, uint32_t) { cm_desc_ready_common((cm_out_state *)d, desc); }
static const struct wp_image_description_v1_listener cm_desc_listener = { cm_desc_failed, cm_desc_ready, cm_desc_ready2 };

static void cm_output_query_locked(cm_out_state *st)
{
    if (!st || !st->alive || !st->cm_out) return;
    if (st->info) { wp_image_description_info_v1_destroy(st->info); st->info = NULL; }
    if (st->img_desc) { wp_image_description_v1_destroy(st->img_desc); st->img_desc = NULL; }
    st->img_desc = wp_color_management_output_v1_get_image_description(st->cm_out);
    if (st->img_desc) wp_image_description_v1_add_listener(st->img_desc, &cm_desc_listener, st);
}
static void cm_output_changed(void *d, struct wp_color_management_output_v1 *)
{
    tt_wl_lock();
    cm_output_query_locked((cm_out_state *)d);
    tt_wl_unlock();
    wl_mark_flush();
}
static const struct wp_color_management_output_v1_listener cm_output_listener = { cm_output_changed };

static cm_out_state *cm_output_attach_locked(tt_monitor *m, struct wl_output *o)
{
    if (!wl.color_mgr || !m || !o) return NULL;
    cm_out_state *st = new (std::nothrow) cm_out_state{};
    if (!st) return NULL;
    st->mon = m;
    st->alive = true;
    st->cm_out = wp_color_manager_v1_get_output(wl.color_mgr, o);
    if (!st->cm_out) { delete st; return NULL; }
    wp_color_management_output_v1_add_listener(st->cm_out, &cm_output_listener, st);
    cm_output_query_locked(st);
    return st;
}
static void cm_output_destroy_locked(cm_out_state *st)
{
    if (!st) return;
    st->alive = false;
    st->mon = NULL;
    if (st->info) { wp_image_description_info_v1_destroy(st->info); st->info = NULL; }
    if (st->img_desc) { wp_image_description_v1_destroy(st->img_desc); st->img_desc = NULL; }
    if (st->cm_out) { wp_color_management_output_v1_destroy(st->cm_out); st->cm_out = NULL; }
    delete st;
}

static uint32_t next_monitor_id;   /* (wl_display thread) tt_monitor.id: not reused while its monitor is there */
static void output_release(struct wl_output *o)
{
    if (wl_output_get_version(o) >= WL_OUTPUT_RELEASE_SINCE_VERSION) wl_output_release(o);
    else wl_output_destroy(o);
}
/* dynamic deque pool: pointers stay stable across growth and KDE primary swaps for listener user_data, slots reused on unplug */
static std::deque<wl_monitor> mon_pool;
static std::vector<uint8_t> mon_pool_used;   /* (tt_wl_lock) */
static wl_monitor *mon_pool_alloc(void)
{
    for (size_t i = 0; i < mon_pool_used.size(); i++) {
        if (!mon_pool_used[i]) {
            mon_pool_used[i] = 1;
            mon_pool[i] = wl_monitor{};
            return &mon_pool[i];
        }
    }
    if (!tt::try_vec_grow(mon_pool_used, mon_pool_used.size() + 1u) || !tt::try_deque_push_ok(mon_pool))
        return nullptr;
    mon_pool.emplace_back();
    mon_pool_used.push_back(1);
    return &mon_pool.back();
}
static void mon_pool_free(tt_monitor *m)
{
    if (!m) return;
    for (size_t i = 0; i < mon_pool.size(); i++) {
        if (&mon_pool[i] == m) { mon_pool_used[i] = 0; break; }
    }
}
static void add_output(struct wl_output *o, uint32_t name)
{
    wl_monitor *m = mon_pool_alloc();
    if (!m ||
        !tt::try_vec_grow(wl.output_names, wl.output_names.size() + 1u) ||
        !tt::try_vec_grow(wl.xdg_outputs, wl.xdg_outputs.size() + 1u) ||
        !tt::try_vec_grow(wl.cm_outputs, wl.cm_outputs.size() + 1u) ||
        !tt::try_vec_grow(wl.monitors, wl.monitors.size() + 1u)) {
        if (m) mon_pool_free(m);
        output_release(o);
        return;
    }
    m->logical_w = m->native_w = 1920; m->logical_h = m->native_h = 1080;   /* the headless geometry until the mode event */
    m->refresh_mhz = 60000; m->scale = 1.0;
    m->output = o;
    for (bool used = true; used;) {
        m->id = next_monitor_id++ & 0xFFF;
        used = false;
        for (int k = 0; k < wl.nmonitors; k++) used |= wl.monitors[k]->id == m->id;
    }
    m->primary = wl.nmonitors == 0;   /* Wayland has no primary output: first one wins (KDE: see docs) */
    int num = 1;
    for (;; num++) {
        char cand[32]; snprintf(cand, sizeof cand, "\\\\.\\DISPLAY%d", num);
        bool used = false;
        for (int k = 0; k < wl.nmonitors && !used; k++) {
            bool eq = true;
            for (int c = 0; c < 32; c++) { if (wl.monitors[k]->device[c] != (WCHAR)cand[c]) { eq = false; break; } if (!cand[c]) break; }
            if (eq) used = true;
        }
        if (!used) break;
    }
    char dev[32]; snprintf(dev, sizeof dev, "\\\\.\\DISPLAY%d", num);
    for (int i = 0; i < 32; i++) m->device[i] = (WCHAR)dev[i];
    wl.output_names.push_back(name);
    wl_output_add_listener(o, &output_listener, m);
    struct zxdg_output_v1 *xo = NULL;
    if (wl.xdg_output_mgr) {
        xo = zxdg_output_manager_v1_get_xdg_output(wl.xdg_output_mgr, o);
        if (xo) zxdg_output_v1_add_listener(xo, &xdg_output_listener, m);
    }
    wl.xdg_outputs.push_back(xo);
    wl.cm_outputs.push_back(wl.color_mgr ? cm_output_attach_locked(m, o) : NULL);
    wl.monitors.push_back(m);
    wl.nmonitors = (int)wl.monitors.size();
    tt_vblank_mode(o, 0);   /* its vblank counter starts now; the mode event sets the rate */
}

WINAPI int tt_wl_monitor_count(void)
{
    tt_wl_available();
    return mon_cur().n;
}
int tt_wl_monitor_by_id(uint32_t id)
{
    tt_wl_available();
    const mon_list &l = mon_cur();
    for (int i = 0; i < l.n; i++) if (l.m[i].id == id) return i;
    return -1;
}
/* an output's position in the published list, -1: not in it */
static int mon_index(struct wl_output *o)
{
    const mon_list &l = mon_cur();
    for (int i = 0; o && i < l.n; i++) if (l.m[i].output == o) return i;
    return -1;
}
tt_monitor *tt_wl_monitor(int i)
{
    tt_wl_available();
    mon_list &l = mon_cur();
    if (!l.m || l.n <= 0) return &mon_fallback;
    return &l.m[i < 0 || i >= l.n ? 0 : i];
}
extern "C" WINAPI __attribute__((no_stack_protector)) tt_monitor *tt_wl_monitor_ms(int i)
{
    return tt_wl_monitor(i);
}
static WINAPI __attribute__((noinline, cold)) tt_monitor *wl_monitor_fast_slow_ms(uint32_t mon_id, bool has_id, int mon_idx)
{
    tt_wl_available();
    mon_list &l = mon_cur();
    if (!l.m || l.n <= 0) return &mon_fallback;
    if (has_id)
        for (int i = 0; i < l.n; i++) if (l.m[i].id == mon_id) return &l.m[i];
    if (mon_idx >= 0 && mon_idx < l.n) return &l.m[mon_idx];
    return &l.m[0];
}
/* 0-spill lock-free monitor lookup for VRR present-mode queries (avoids pthread_once in fast path). */
WINAPI __attribute__((no_stack_protector)) tt_monitor *tt_wl_monitor_fast_ms(uint32_t mon_id, bool has_id, int mon_idx)
{
    mon_list &l = mon_cur();
    if (__builtin_expect(!l.m || l.n <= 0, 0))
        return wl_monitor_fast_slow_ms(mon_id, has_id, mon_idx);
    if (has_id)
        for (int i = 0; i < l.n; i++) if (l.m[i].id == mon_id) return &l.m[i];
    if (mon_idx >= 0 && mon_idx < l.n) return &l.m[mon_idx];
    return &l.m[0];
}
void tt_wl_vrr_rearm_window(struct tt_wl_window *ww)
{
    if (!ww || !wl.ok) return;
    extern void tt_wl_pres_rearm_now(bool force);
    extern void tt_vblank_vrr_invalidate_drm(void *wl_output);
    bool has_pres = false;
    void *out = NULL;
    tt_wl_lock();
    ww->vrr_rearm_left = 2;
    has_pres = wl.presentation != NULL;
    out = ww->out_last;
    tt_wl_unlock();
    if (has_pres) tt_wl_pres_rearm_now(true);
    else tt_vblank_vrr_invalidate_drm(out);
}

/* ------------------------------------------------------------------ vblank timing (vblank.cpp) */

extern bool tt_vblank_has_waiters(int64_t now_ns);   /* vblank.cpp */
namespace tt_wl { void key_event_win(tt_window *win, uint32_t key, bool down, bool repeat); }
static struct tt_wl_window *pres_deferred_head;
static size_t pres_deferred_count;
static int64_t pres_next_due_ns;
static bool pres_rearm_urgent;
static constexpr int64_t PRES_REARM_UNANCHORED_NS = 50000000LL;
static constexpr int64_t PRES_REARM_ACTIVE_NS     = 250000000LL;
static constexpr int64_t PRES_REARM_IDLE_NS       = 4000000000LL;

void tt_wl_pres_rearm_now(bool force)
{
    if (force) {
        __atomic_store_n(&pres_rearm_urgent, true, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&pres_next_due_ns, __ATOMIC_SEQ_CST) != 0)
            wl_wake_event_thread();
        return;
    }
    int64_t due = __atomic_load_n(&pres_next_due_ns, __ATOMIC_SEQ_CST);
    if (!due || due - mono_ns() <= PRES_REARM_ACTIVE_NS) return;
    if (!__atomic_exchange_n(&pres_rearm_urgent, true, __ATOMIC_SEQ_CST))
        wl_wake_event_thread();
}
static void pres_update_due_locked(void)
{
    int64_t soonest = INT64_MAX;
    for (struct tt_wl_window *w = pres_deferred_head; w; w = w->pres_next)
        if (w->pres_next_ns > 0 && w->pres_next_ns < soonest) soonest = w->pres_next_ns;
    __atomic_store_n(&pres_next_due_ns, soonest == INT64_MAX ? 0 : soonest, __ATOMIC_SEQ_CST);
}
static void pres_defer_unlink_locked(struct tt_wl_window *ww)
{
    ww->pres_next_ns = 0;
    if (!ww->pres_queued) return;
    if (ww->pres_prev) ww->pres_prev->pres_next = ww->pres_next;
    else pres_deferred_head = ww->pres_next;
    if (ww->pres_next) ww->pres_next->pres_prev = ww->pres_prev;
    ww->pres_prev = ww->pres_next = NULL;
    ww->pres_queued = false;
    pres_deferred_count--;
}
static void pres_defer_locked(struct tt_wl_window *ww, int64_t when_ns)
{
    ww->pres_next_ns = when_ns;
    if (!ww->pres_queued) {
        ww->pres_prev = NULL;
        ww->pres_next = pres_deferred_head;
        if (pres_deferred_head) pres_deferred_head->pres_prev = ww;
        pres_deferred_head = ww;
        ww->pres_queued = true;
        pres_deferred_count++;
    }
    pres_update_due_locked();
}
void tt_wl::pres_defer_remove(struct tt_wl_window *ww)
{
    if (!ww || (!ww->pres_next_ns && !ww->pres_queued)) return;
    pres_defer_unlink_locked(ww);
    pres_update_due_locked();
}
static void pres_rearm_due(int64_t *now_out)
{
    int64_t due = __atomic_load_n(&pres_next_due_ns, __ATOMIC_ACQUIRE);
    if (!due) return;
    bool urgent = __atomic_load_n(&pres_rearm_urgent, __ATOMIC_ACQUIRE) &&
                  __atomic_exchange_n(&pres_rearm_urgent, false, __ATOMIC_ACQ_REL);
    int64_t now = mono_ns();
    if (now_out) *now_out = now;
    if (!urgent && now < due) return;
    bool rearmed = false;
    tt_wl_lock();
    for (struct tt_wl_window *ww = pres_deferred_head, *next; ww; ww = next) {
        next = ww->pres_next;
        if ((!ww->vk_surface && !ww->vk_extras) || !ww->shown || ww->fb_content || ww->pres_next_ns <= 0) {
            pres_defer_unlink_locked(ww);
            continue;
        }
        if (urgent || now >= ww->pres_next_ns) {
            pres_defer_unlink_locked(ww);
            pres_request(ww, true);
            rearmed = true;
        }
    }
    pres_update_due_locked();
    tt_wl_unlock();
    if (rearmed) wl_mark_flush();
}
static int pres_poll_timeout_ms(int64_t cached_now)
{
    int64_t due = __atomic_load_n(&pres_next_due_ns, __ATOMIC_ACQUIRE), deco = deco_next_due();
    if (due && __atomic_load_n(&pres_rearm_urgent, __ATOMIC_ACQUIRE)) return 0;
    if (deco && (!due || deco < due)) due = deco;
    if (!due) return -1;
    int64_t now = cached_now ? cached_now : mono_ns();
    int64_t rem = due - now;
    if (rem <= 0) return 0;
    return (int)std::min<int64_t>(60000, (rem + 999999) / 1000000);
}
static void pres_clock_id(void *d, struct wp_presentation *p, uint32_t clk) { (void)d; (void)p; __atomic_store_n(&wl.pres_clock, (clockid_t)clk, __ATOMIC_RELEASE); }
static const struct wp_presentation_listener pres_listener = { pres_clock_id };
static pres_req *pres_req_pool;
static int pres_req_pool_n;
static void fb_sync_output(void *d, struct wp_presentation_feedback *f, struct wl_output *o) { (void)f; ((pres_req *)d)->out = o; }
static void fb_finish(pres_req *r, struct wp_presentation_feedback *f, bool presented)
{
    wp_presentation_feedback_destroy(f);
    bool rearmed = false, wake_other = false;
    tt_wl_lock();
    struct tt_wl_window *ww = r->ww;
    if (r->content) {
        if (ww->fb_content == r) {
            ww->fb_content = NULL;
            if (presented) ww->pres_anchored = true;
            if ((ww->vk_surface || ww->vk_extras) && ww->shown) {
                /* Keep 50 ms backoff while unanchored and 4 Hz (250 ms) while vblank waiters are
                 * active; once anchored with no vblank waiters, back off to 4 s so event_thread
                 * stops waking and flushing shared wl.display unnecessarily. */
                int64_t now = mono_ns();
                int64_t delay = !(presented || ww->pres_anchored) ? PRES_REARM_UNANCHORED_NS
                              : (tt_vblank_has_waiters(now) || ww->vrr_rearm_left > 0) ? PRES_REARM_ACTIVE_NS : PRES_REARM_IDLE_NS;
                if (presented && ww->vrr_rearm_left > 0) ww->vrr_rearm_left--;
                pres_defer_locked(ww, now + delay);
                /* Dekker pair with tt_wl_pres_rearm_now() / tt_vblank_wait(): pres_next_due_ns is
                 * published (SEQ_CST) before we re-check pres_rearm_urgent and tt_vblank_has_waiters(). */
                __atomic_thread_fence(__ATOMIC_SEQ_CST);
                if (__atomic_load_n(&pres_rearm_urgent, __ATOMIC_SEQ_CST)) {
                    if (pres_deferred_count <= 1) {
                        if (__atomic_exchange_n(&pres_rearm_urgent, false, __ATOMIC_SEQ_CST)) {
                            pres_defer_remove(ww);
                            pres_request(ww, true);
                            rearmed = true;
                        }
                    } else {
                        wake_other = true;
                    }
                } else if (delay == PRES_REARM_IDLE_NS && tt_vblank_has_waiters(now)) {
                    pres_defer_locked(ww, now + PRES_REARM_ACTIVE_NS);
                }
            }
        }
    } else if (ww->fb_main == r) ww->fb_main = NULL;
    pres_req *to_free = r;
    if (pres_req_pool_n < 32) {
        r->next = pres_req_pool;
        pres_req_pool = r;
        pres_req_pool_n++;
        to_free = nullptr;
    }
    tt_wl_unlock();
    if (rearmed) wl_mark_flush();
    if (wake_other) wl_wake_event_thread();
    delete to_free;
}
/* Tightest-bracket sample of (CLOCK_MONOTONIC - clk) in nanoseconds, cached via seqlock.
 * Early-outs once span <= 2 us and reports best_span so callers reject preempted brackets (> 50 us). */
static constexpr int64_t PRES_CLOCK_GOOD_SPAN_NS = 2000LL;
static constexpr int64_t PRES_CLOCK_MAX_SPAN_NS  = 50000LL;
static int64_t pres_clock_test_span_ns;
static bool pres_clock_measure(clockid_t clk, int64_t *off_out, int64_t *span_out)
{
    int64_t best_span = INT64_MAX, best_off = 0;
    for (int k = 0; k < 8; k++) {
        struct timespec m0, p, m1;
        clock_gettime(CLOCK_MONOTONIC, &m0);
        if (clock_gettime(clk, &p) != 0) return false;
        clock_gettime(CLOCK_MONOTONIC, &m1);
        int64_t t0 = (int64_t)m0.tv_sec * 1000000000LL + m0.tv_nsec;
        int64_t tp = (int64_t)p.tv_sec * 1000000000LL + p.tv_nsec;
        int64_t t1 = (int64_t)m1.tv_sec * 1000000000LL + m1.tv_nsec;
        int64_t span = t1 - t0;
        if (span >= 0 && span < best_span) {
            best_span = span;
            best_off = (t0 + (span >> 1)) - tp;
            if (best_span <= PRES_CLOCK_GOOD_SPAN_NS) break;
        }
    }
    if (best_span == INT64_MAX) return false;
    if (__builtin_expect(pres_clock_test_span_ns > 0, 0)) best_span = pres_clock_test_span_ns;
    *off_out = best_off;
    if (span_out) *span_out = best_span;
    return true;
}
struct pres_clock_cache_t {
    uint32_t seq;
    clockid_t clk;
    int64_t off_ns;
    int64_t mono_ns;
    int64_t sbias_ns;
};
static pres_clock_cache_t pres_clock_cache;
static pthread_mutex_t pres_clock_mu = PTHREAD_MUTEX_INITIALIZER;
static __attribute__((noinline, cold)) int64_t pres_clock_refresh(clockid_t clk)
{
    tt::KeepErrno keep_errno;
    tt::SysvScopedLock lk(pres_clock_mu);
    int64_t now_mono = mono_ns();
    int64_t sbias = tt_suspend_bias_ns_at(now_mono);
    uint32_t s = __atomic_load_n(&pres_clock_cache.seq, __ATOMIC_RELAXED);
    bool have_prev = s != 0 && pres_clock_cache.clk == clk && pres_clock_cache.sbias_ns == sbias;
    if (have_prev && now_mono >= pres_clock_cache.mono_ns && (now_mono - pres_clock_cache.mono_ns) < 50000000LL)
        return pres_clock_cache.off_ns;
    int64_t off = 0, span = INT64_MAX, sbias2 = sbias;
    bool stable = false;
    for (int tries = 0; tries < 4; tries++) {
        int64_t sbias1 = tt_suspend_bias_ns();
        if (!pres_clock_measure(clk, &off, &span)) return have_prev ? pres_clock_cache.off_ns : 0;
        now_mono = mono_ns();
        sbias2 = tt_suspend_bias_ns_at(now_mono);
        if (sbias1 == sbias2) { stable = true; break; }
    }
    have_prev = s != 0 && pres_clock_cache.clk == clk && pres_clock_cache.sbias_ns == sbias2;
    /* Reject preempted brackets (> 50 us): keep the previous valid offset instead of injecting a step. */
    if (!stable || span > PRES_CLOCK_MAX_SPAN_NS)
        return have_prev ? pres_clock_cache.off_ns : off;
    __atomic_store_n(&pres_clock_cache.seq, s + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&pres_clock_cache.clk, clk, __ATOMIC_RELAXED);
    __atomic_store_n(&pres_clock_cache.off_ns, off, __ATOMIC_RELAXED);
    __atomic_store_n(&pres_clock_cache.mono_ns, now_mono, __ATOMIC_RELAXED);
    __atomic_store_n(&pres_clock_cache.sbias_ns, sbias2, __ATOMIC_RELAXED);
    uint32_t next = s + 2u;
    if (!next) next = 2u;
    __atomic_store_n(&pres_clock_cache.seq, next, __ATOMIC_RELEASE);
    return off;
}
int64_t tt_wl_pres_clock_mono_offset_ns(clockid_t clk)
{
    if (clk == CLOCK_MONOTONIC) return 0;
    int64_t now_mono = mono_ns();
    int64_t sbias = tt_suspend_bias_ns_at(now_mono);
    if (clk == CLOCK_BOOTTIME) return -sbias;
    for (int tries = 0; tries < 2; tries++) {
        uint32_t s1 = __atomic_load_n(&pres_clock_cache.seq, __ATOMIC_ACQUIRE);
        if ((s1 & 1u) || !s1) break;
        clockid_t cclk = __atomic_load_n(&pres_clock_cache.clk, __ATOMIC_RELAXED);
        int64_t off = __atomic_load_n(&pres_clock_cache.off_ns, __ATOMIC_RELAXED);
        int64_t cm = __atomic_load_n(&pres_clock_cache.mono_ns, __ATOMIC_RELAXED);
        int64_t cs = __atomic_load_n(&pres_clock_cache.sbias_ns, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&pres_clock_cache.seq, __ATOMIC_RELAXED) == s1) {
            if (cclk == clk && cs == sbias && now_mono >= cm && (now_mono - cm) < 50000000LL)
                return off;
            break;
        }
    }
    return pres_clock_refresh(clk);
}

/* a presented event: its time on CLOCK_MONOTONIC, taken as the vblank of the output it names */
static int64_t fb_report(struct tt_wl_window *ww, struct wl_output *out, uint32_t sec_hi, uint32_t sec_lo, uint32_t nsec,
                         uint32_t refresh, uint32_t seq_hi, uint32_t seq_lo, uint32_t flags)
{
    int64_t ns = (int64_t)(((uint64_t)sec_hi << 32) | sec_lo) * 1000000000 + nsec;
    clockid_t clk = __atomic_load_n(&wl.pres_clock, __ATOMIC_ACQUIRE);
    if (clk != CLOCK_MONOTONIC)   /* another clock (CLOCK_MONOTONIC_RAW, ...): shift by bracketed offset */
        ns += tt_wl_pres_clock_mono_offset_ns(clk);
    tt_wl_lock();
    /* the output the frame was shown on, when it is one of ours (not one beyond the 16 monitors
     * kept, nor another library's wl_output binding, nor a hot-unplugged output): else the window's output */
    struct wl_output *o = out && output_index(out) >= 0 ? out : (ww->out_last && output_index(ww->out_last) >= 0 ? ww->out_last : NULL);
    if (!o && wl.nmonitors) o = (struct wl_output *)wl.monitors[0]->output;
    tt_wl_unlock();
    if (o) tt_vblank_feedback(o, ns, refresh, ((uint64_t)seq_hi << 32) | seq_lo, flags & WP_PRESENTATION_FEEDBACK_KIND_VSYNC);
    return ns;
}
static void fb_presented(void *d, struct wp_presentation_feedback *f, uint32_t sec_hi, uint32_t sec_lo, uint32_t nsec,
                         uint32_t refresh, uint32_t seq_hi, uint32_t seq_lo, uint32_t flags)
{
    pres_req *r = (pres_req *)d;
    fb_report(r->ww, r->out, sec_hi, sec_lo, nsec, refresh, seq_hi, seq_lo, flags);
    fb_finish(r, f, true);
}
static void fb_discarded(void *d, struct wp_presentation_feedback *f) { fb_finish((pres_req *)d, f, false); }
static const struct wp_presentation_feedback_listener fb_listener = { fb_sync_output, fb_presented, fb_discarded };
/* under the lock, before the commit it is for */
bool tt_wl_h15a_fail_proxy;
void tt_wl::pres_request(struct tt_wl_window *ww, bool content)
{
    struct wl_surface *s = content ? top_content(ww) : ww->surface;   /* content: the presenting one (bug 282) */
    pres_req *&cur = content ? ww->fb_content : ww->fb_main;
    if (!wl.presentation || !s || cur) return;
    struct wp_presentation_feedback *pfb = __builtin_expect(tt_wl_h15a_fail_proxy, 0) ? NULL : wp_presentation_feedback(wl_cb_wrap(wl.presentation), s);
    if (!pfb) return;
    pres_req *req = pres_req_pool;
    if (req) { pres_req_pool = req->next; pres_req_pool_n--; *req = { ww, content, NULL, s, nullptr }; }
    else req = new (std::nothrow) pres_req{ ww, content, NULL, s, nullptr };
    if (!req) { wp_presentation_feedback_destroy(pfb); return; }
    if (content) pres_defer_remove(ww);
    cur = req;
    wp_presentation_feedback_add_listener(pfb, &fb_listener, cur);
}

/* ------------------------------------------------------------------ commit pacing (pace.cpp) */

/* Each GDI frame committed on a toplevel that has a wp_fifo_v1 or wp_commit_timer_v1 carries its
 * own wp_presentation feedback (it also anchors the vblank grid), so pace.cpp knows what is not on
 * screen yet. The request outlives the window like pres_req does. */
struct pace_req { struct tt_wl_window *ww; uint32_t epoch, gen; int64_t commit_ns; int flags; struct wl_output *out; pace_req *next; };
static pace_req *pace_req_pool;
static int pace_req_pool_n;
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
    pace_req *to_free = r;
    if (pace_req_pool_n < 32) {
        r->next = pace_req_pool;
        pace_req_pool = r;
        pace_req_pool_n++;
        to_free = nullptr;
    }
    tt_wl_unlock();
    delete to_free;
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
bool tt_wl::pace_commit(struct tt_wl_window *ww)
{
    if (!ww->fifo && !ww->timer) return false;
    unsigned modes = wl.pace_modes & ((ww->fifo ? TT_PACE_FIFO : 0) | (ww->timer ? TT_PACE_TIME : 0));
    if (!modes && !wl.pace_track) return false;
    if (!wl.presentation || !ww->surface) return false;
    struct wp_presentation_feedback *pfb = __builtin_expect(tt_wl_h15a_fail_proxy, 0) ? NULL : wp_presentation_feedback(wl_cb_wrap(wl.presentation), ww->surface);
    if (!pfb) return false;
    pace_req *r = pace_req_pool;
    if (r) { pace_req_pool = r->next; pace_req_pool_n--; }
    else r = new (std::nothrow) pace_req{};
    if (!r) { wp_presentation_feedback_destroy(pfb); return false; }
    int mon = mon_index(ww->out_last);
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
        clockid_t clk = __atomic_load_n(&wl.pres_clock, __ATOMIC_ACQUIRE);
        if (clk != CLOCK_MONOTONIC)   /* the compositor's clock: shift by bracketed offset */
            t -= tt_wl_pres_clock_mono_offset_ns(clk);
        if (t > 0) wp_commit_timer_v1_set_timestamp(ww->timer, (uint32_t)((uint64_t)(t / 1000000000) >> 32), (uint32_t)(t / 1000000000), (uint32_t)(t % 1000000000));
        else plan.target_ns = 0;
    }
    bool waits = plan.wait && ww->fifo && (modes & TT_PACE_FIFO);
    *r = { ww, plan.epoch, ww->pace_gen, now, (waits ? 1 : 0) | (plan.target_ns ? 2 : 0), NULL, nullptr };
    if (r->flags) ww->pace_waiting++;
    wp_presentation_feedback_add_listener(pfb, &pace_listener, r);
    return true;
}
/* under the lock: the pacing objects of a new toplevel surface */
void tt_wl::pace_attach(struct tt_wl_window *ww)
{
    if (!wl.presentation) return;
    if (wl.fifo_mgr && ((wl.pace_modes & TT_PACE_FIFO) || wl.pace_track)) ww->fifo = wp_fifo_manager_v1_get_fifo(wl.fifo_mgr, ww->surface);
    if (wl.timing_mgr && ((wl.pace_modes & TT_PACE_TIME) || wl.pace_track)) ww->timer = wp_commit_timing_manager_v1_get_timer(wl.timing_mgr, ww->surface);
    /* the toplevel surface only, never the content surface a Vulkan WSI presents on (one of each per surface) */
    if (ww->fifo || ww->timer)
        TT_TRACE("wayland: pacing objects on toplevel wl_surface@%u: wp_fifo_v1@%u wp_commit_timer_v1@%u\n", wl_proxy_get_id((struct wl_proxy *)ww->surface),
                 ww->fifo ? wl_proxy_get_id((struct wl_proxy *)ww->fifo) : 0, ww->timer ? wl_proxy_get_id((struct wl_proxy *)ww->timer) : 0);
}
void tt_wl::pace_detach(struct tt_wl_window *ww)
{
    if (ww->fifo) wp_fifo_v1_destroy(ww->fifo);
    if (ww->timer) wp_commit_timer_v1_destroy(ww->timer);
    ww->fifo = NULL; ww->timer = NULL;
}
/* test hook. op 0: out = { TT_PACE_* in use on this window, commits, waits, timestamps, presented,
 * discarded, outstanding, TT_PACE_* the compositor has (with wp_presentation), TT_PACE_* managers
 * bound, toplevel surfaces replaced on hide, state (1 shown, 2 configured, 4 role objects, 8 content
 * subsurface, 16 decoration object, 32 pointer focus, 64 keyboard focus), commits waiting now, opaque regions declared on this surface,
 * made for this window's surfaces (1 confinement, 2 idle inhibitor, 4 pointer lock, 8 the confinement or lock is on the content
 * subsurface, 16 the confinement has a region), commits waiting as the
 * last hide found them, constrained feedback for a replaced surface, whether the last hide found a
 * wait_barrier sent on its surface }; op 2: send a request that is a protocol error; op 3: the next hide
 * gives up the surface as if a paced frame were still queued (replace_surface); op 1: the frames
 * resolved since the last call, oldest first, three values each (commit ns, present ns or 0 for discarded, flags: 1 waited, 2 timestamp); returns the
 * number of values written, -1 on misuse */
int tt_wl_test_pace(struct tt_wl_window *ww, int op, int64_t *out, int max)
{
    if (!ww || !out || max < 0 || op < 0 || op > 5) return -1;
    if (op == 4) {
        if (max < 6) return -1;
        uint32_t s120 = (uint32_t)out[0];
        int orig_w = 0, mid_w = 0, after_w = 0, after_h = 0, app_w = 0, app_h = 0;
        tt_wl_lock();   /* simulate cb_dispatch holding wl.lock (depth 1) */
        orig_w = ww->surf_w;
        app_w = ww->app_w; app_h = ww->app_h;
        test_fscale_preferred(ww, s120);
        mid_w = ww->surf_w;
        tt_wl_unlock();
        dpi_cb_after();
        tt_wl_lock();
        after_w = ww->surf_w; after_h = ww->surf_h;
        tt_wl_unlock();
        out[0] = orig_w; out[1] = mid_w; out[2] = after_w; out[3] = after_h; out[4] = app_w; out[5] = app_h;
        return 6;
    }
    if (op == 5) {
        if (max < 3) return -1;
        bool r_present = !tt_wl_present_buffer(NULL, (struct wl_buffer *)(uintptr_t)1, 16, 16, NULL, NULL, NULL);
        bool r_solid = test_solid_buffer_null_pool();
        /* simulate ensure_vk_surface leaving ww->vk_surface == NULL (detached win / compositor disconnect) */
        tt_wl_lock();
        struct wl_surface *saved_vk = ww->vk_surface;
        tt_window *saved_win = ww->win;
        struct dmabuf_fb *saved_fb = ww->content_fb;
        ww->vk_surface = NULL;
        ww->content_fb = NULL;
        ww->win = NULL;
        tt_wl_unlock();
        std::vector<tt_dmabuf_fmt> fmts;
        (void)tt_wl_dmabuf_window_formats(saved_win, &fmts, true);
        tt_wl_lock();
        ww->win = saved_win;
        ww->vk_surface = saved_vk;
        ww->content_fb = saved_fb;
        tt_wl_unlock();
        out[0] = r_present ? 1 : 0;
        out[1] = r_solid ? 1 : 0;
        out[2] = 1;
        return 3;
    }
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
                         (int64_t)((wl.confined && wl.confined_surface && (wl.confined_surface == ww->surface || wl.confined_surface == ww->vk_surface) ? 1 : 0) |
                                   (wl.idle_inhibitor && wl.inhibit_surface && wl.inhibit_surface == ww->surface ? 2 : 0) |
                                   (wl.locked && wl.locked_surface && (wl.locked_surface == ww->surface || wl.locked_surface == ww->vk_surface) ? 4 : 0) |
                                   (ww->vk_surface && ((wl.confined && wl.confined_surface == ww->vk_surface) || (wl.locked && wl.locked_surface == ww->vk_surface)) ? 8 : 0) |
                                   (wl.confined && wl.confined_has_rgn && (wl.confined_surface == ww->surface || wl.confined_surface == ww->vk_surface) ? 16 : 0)),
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
extern void tt_user_on_window_monitor(HWND h, int mon_id);
namespace tt_wl { bool resize_for_scale_locked(struct tt_wl_window *ww, double ds); void fscale_out_remove_locked(struct wl_output *o); }
static void output_scale_changed_locked(struct tt_wl_window *ww, int oi, bool *need_flush, tt_window **notify_win, uint32_t *notify_dpi)
{
    bool dpi_aware = tt_user32::proc_dpi_aware();
    if (ww->is_popup || ww->is_layer || (!dpi_aware && !ww->cfg_fullscreen)) return;
    double ds = dpi_scale_locked(ww);
    if (resize_for_scale_locked(ww, ds)) *need_flush = true;
    if (dpi_aware && ww->win && ww->shown) {
        tt_monitor *m = wl.monitors[oi];
        uint32_t s120 = (m && m->scale120) ? m->scale120 : ww->scale120;
        double ms = (m && m->scale > 0.0) ? m->scale : ds;
        uint32_t dpi = s120 ? ((s120 * 4u + 2u) / 5u) : (uint32_t)lround(96.0 * ms);
        *notify_dpi = dpi ? dpi : 96u;
        *notify_win = ww->win;
    }
}
static void surf_enter(void *d, struct wl_surface *s, struct wl_output *o)
{
    struct tt_wl_window *ww = (tt_wl_window *)d;
    bool need_flush = false;
    bool rearm_vrr = false, vrr_has_pres = false;
    void *vrr_out = NULL;
    tt_window *notify_win = NULL;
    uint32_t notify_dpi = 0;
    tt_wl_lock();
    int oi = output_index(o);
    if (ww && s == ww->surface && oi >= 0) {
        bool seen = false;
        for (int k = 0; k < ww->nouts; k++) if (ww->outs[k] == o) { seen = true; break; }
        if (!seen && ww->nouts < 16) ww->outs[ww->nouts++] = o;
        struct wl_output *prev_out = ww->out_last;
        ww->out_last = o;
        if (ww->win && ww->shown)
            tt_user_on_window_monitor(ww->win->hwnd, (!ww->is_popup && !ww->is_layer) ? (int)wl.monitors[oi]->id : -1);
        if (prev_out != o) {
            output_scale_changed_locked(ww, oi, &need_flush, &notify_win, &notify_dpi);
            if (wl.pointer_focus == ww) cursor_scale_changed();
            if (ww->vk_surface || ww->vk_extras) {
                ww->vrr_rearm_left = 2;
                rearm_vrr = true;
                vrr_has_pres = wl.presentation != NULL;
                vrr_out = ww->out_last;
            }
        }
    }
    tt_wl_unlock();
    if (rearm_vrr) {
        extern void tt_vblank_vrr_invalidate_drm(void *wl_output);
        if (vrr_has_pres) tt_wl_pres_rearm_now(true);
        else tt_vblank_vrr_invalidate_drm(vrr_out);
    }
    if (need_flush) wl_mark_flush();
    if (notify_win && notify_dpi) tt_user_on_dpi_changed(notify_win, notify_dpi);
}
static void surf_leave(void *d, struct wl_surface *s, struct wl_output *o)
{
    struct tt_wl_window *ww = (tt_wl_window *)d;
    bool need_flush = false;
    bool rearm_vrr = false, vrr_has_pres = false;
    void *vrr_out = NULL;
    tt_window *notify_win = NULL;
    uint32_t notify_dpi = 0;
    tt_wl_lock();
    if (!ww || s != ww->surface) { tt_wl_unlock(); return; }
    int w = 0;
    for (int k = 0; k < ww->nouts; k++)
        if (ww->outs[k] != o && output_index(ww->outs[k]) >= 0) ww->outs[w++] = ww->outs[k];
    ww->nouts = w;
    struct wl_output *prev_out = ww->out_last;
    if (ww->out_last == o || (ww->out_last && output_index(ww->out_last) < 0))
        ww->out_last = ww->nouts > 0 ? ww->outs[0] : NULL;
    int oi = ww->out_last ? output_index(ww->out_last) : -1;
    if (ww->win && !ww->is_popup && !ww->is_layer)
        tt_user_on_window_monitor(ww->win->hwnd, (oi >= 0 && ww->shown) ? (int)wl.monitors[oi]->id : -1);
    if (ww->out_last != prev_out) {
        if (oi >= 0) output_scale_changed_locked(ww, oi, &need_flush, &notify_win, &notify_dpi);
        if (wl.pointer_focus == ww) cursor_scale_changed();
        if (ww->vk_surface || ww->vk_extras) {
            ww->vrr_rearm_left = 2;
            rearm_vrr = true;
            vrr_has_pres = wl.presentation != NULL;
            vrr_out = ww->out_last;
        }
    }
    tt_wl_unlock();
    if (rearm_vrr) {
        extern void tt_vblank_vrr_invalidate_drm(void *wl_output);
        if (vrr_has_pres) tt_wl_pres_rearm_now(true);
        else tt_vblank_vrr_invalidate_drm(vrr_out);
    }
    if (need_flush) wl_mark_flush();
    if (notify_win && notify_dpi) tt_user_on_dpi_changed(notify_win, notify_dpi);
}
static void surf_scale(void *d, struct wl_surface *s, int32_t f) {}
static void surf_transform(void *d, struct wl_surface *s, uint32_t t) {}
const struct wl_surface_listener tt_wl::surface_listener = { surf_enter, surf_leave, surf_scale, surf_transform };

int tt_wl_window_monitor(struct tt_wl_window *ww)
{
    if (!ww || !wl.ok) return -1;
    tt_wl_lock();
    int i = mon_index(ww->out_last);
    tt_wl_unlock();
    return i;
}
int tt_wl_focus_monitor(void)
{
    if (!tt_wl_available()) return -1;
    tt_wl_lock();
    struct tt_wl_window *ww = wl.keyboard_focus;
    /* without the focus: the window that had it last, else the first that is shown (bug: monitor 0, so a program on a
     * 144 Hz monitor went on at the 60 Hz of the first one as soon as the user clicked into another program) */
    static const struct tt_wl_window *last;   /* compared only */
    if (ww) last = ww;
    else for (struct tt_wl_window *w : wl.toplevels)
        if (w->shown && w->out_last && (!ww || w == last)) ww = w;
    int i = ww ? mon_index(ww->out_last) : -1;
    if (i < 0 && ww && ww->fullscreen && ww->win) i = ww->win->fs_monitor;
    tt_wl_unlock();
    return i;
}

/* ------------------------------------------------------------------ seat / registry */

static void ensure_data_device(void)
{
    ensure_text_input();
    ensure_tablet_seat();
    if (wl.data_device || !wl.seat || !wl.data_device_mgr) return;
    snprintf(clip_marker, sizeof clip_marker, "application/x-titania-source;pid=%d", (int)getpid());
    drag_marker = clip_marker;
    wl.data_device = wl_data_device_manager_get_data_device(wl.data_device_mgr, wl.seat);
    wl_data_device_add_listener(wl.data_device, &data_device_listener, NULL);
    wl_mark_flush();
}
static void seat_caps(void *d, struct wl_seat *s, uint32_t caps)
{
    static bool pointer_lost;
    bool reapply_cursor = false;
    bool kbd_lost = false;
    bool ptr_had_buttons = false;
    bool need_flush = false;
    tt_window *ptr_win = NULL, *grab_win = NULL, *kbd_win = NULL;
    struct tt_wl_window *kbd_ww = NULL;
    tt_wl_lock();
    ensure_data_device();
    if ((caps & WL_SEAT_CAPABILITY_POINTER) && !wl.pointer) {
        wl.pointer = wl_seat_get_pointer(s);
        wl_pointer_add_listener(wl.pointer, &pointer_listener, NULL);
        if (wl.relptr_mgr) { wl.relptr = zwp_relative_pointer_manager_v1_get_relative_pointer(wl.relptr_mgr, wl.pointer); zwp_relative_pointer_v1_add_listener(wl.relptr, &relptr_listener, NULL); }
        reapply_cursor = pointer_lost;
        pointer_lost = false;
        need_flush = true;
    } else if (!(caps & WL_SEAT_CAPABILITY_POINTER) && wl.pointer) {
        ptr_win = wl.pointer_focus ? wl.pointer_focus->win : NULL;
        ptr_had_buttons = wl.buttons_down > 0;
        grab_win = wl.grab_ww ? wl.grab_ww->win : NULL;
        if (wl.locked) drop_lock(false);
        if (wl.confined) { zwp_confined_pointer_v1_destroy(wl.confined); wl.confined = NULL; wl.confined_surface = NULL; }
        clear_cursor_cache();
        reset_pointer_frame();
        if (wl.cursor_dev) { wp_cursor_shape_device_v1_destroy(wl.cursor_dev); wl.cursor_dev = NULL; }
        if (wl.relptr) { zwp_relative_pointer_v1_destroy(wl.relptr); wl.relptr = NULL; }
        if (wl_pointer_get_version(wl.pointer) >= WL_POINTER_RELEASE_SINCE_VERSION) wl_pointer_release(wl.pointer);
        else wl_pointer_destroy(wl.pointer);
        wl.pointer = NULL;
        wl.pointer_focus = NULL;
        wl.pointer_serial = 0;
        wl.buttons_down = 0;
        wl.button_serial = 0;
        wl.grab_ww = NULL;
        wl.grab_left = false;
        wl.grab_resizing = false;
        pointer_lost = true;
        need_flush = true;
    }
    if ((caps & WL_SEAT_CAPABILITY_KEYBOARD) && !wl.keyboard) {
        wl.keyboard = wl_seat_get_keyboard(s);
        wl_keyboard_add_listener(wl.keyboard, &keyboard_listener, NULL);
        need_flush = true;
    } else if (!(caps & WL_SEAT_CAPABILITY_KEYBOARD) && wl.keyboard) {
        stop_repeat();
        kbd_ww = wl.keyboard_focus;
        kbd_win = kbd_ww ? kbd_ww->win : NULL;
        wl.keyboard_focus = NULL;
        clear_grab_focus_loss_locked();
        if (kbd_ww) ksi_focus_lost(kbd_ww);
        if (wl.xkb_state) { xkb_state_unref(wl.xkb_state); wl.xkb_state = NULL; }
        if (wl.keymap) { xkb_keymap_unref(wl.keymap); wl.keymap = NULL; }
        if (wl_keyboard_get_version(wl.keyboard) >= WL_KEYBOARD_RELEASE_SINCE_VERSION) wl_keyboard_release(wl.keyboard);
        else wl_keyboard_destroy(wl.keyboard);
        wl.keyboard = NULL;
        kbd_lost = true;
        need_flush = true;
    }
    if ((caps & WL_SEAT_CAPABILITY_TOUCH) && !wl.touch) {
        wl.touch = wl_seat_get_touch(s);
        wl_touch_add_listener(wl.touch, &touch_listener, NULL);
        need_flush = true;
    } else if (!(caps & WL_SEAT_CAPABILITY_TOUCH) && wl.touch) {
        reset_touch_state();
        if (wl_touch_get_version(wl.touch) >= WL_TOUCH_RELEASE_SINCE_VERSION) wl_touch_release(wl.touch);
        else wl_touch_destroy(wl.touch);
        wl.touch = NULL;
        need_flush = true;
    }
    tt_wl_unlock();
    if (grab_win) tt_user_on_grab_end(grab_win);
    if (ptr_win) tt_user_on_pointer_enter(ptr_win, false);
    if (ptr_win || ptr_had_buttons) tt_user_on_pointer_buttons_lost();
    if (kbd_win) tt_user_on_focus(kbd_win, false);
    if (kbd_lost) {
        if (kbd_ww) update_inhibit(kbd_ww);
        update_constraint();
    }
    if (reapply_cursor) tt_user_cursor_reapply();
    if (need_flush) flush();
}
static void seat_name(void *d, struct wl_seat *s, const char *n) {}
static const struct wl_seat_listener seat_listener = { seat_caps, seat_name };

/* ---- KDE: kde_output_order_v1 --------------------------------------------------------
 * Wayland has no notion of a primary output, but Windows apps rely on one (fullscreen
 * placement, SM_CXSCREEN, monitor (0,0)). KWin publishes the user's output order with the
 * primary first. This is the only compositor-specific protocol Titania uses, and it is
 * optional: elsewhere the first advertised output is primary. */
static bool apply_primary(void)
{
    if (!wl.order_first[0]) return false;
    int pi = -1;
    for (int i = 0; i < wl.nmonitors; i++)
        if (!strcmp(wl.monitors[i]->name, wl.order_first)) { pi = i; break; }
    if (pi < 0) return false;   /* preserve current primary if order_first is not present */
    bool changed = !wl.monitors[pi]->primary || pi != 0;
    if (pi > 0) {
        std::swap(wl.monitors[0], wl.monitors[pi]);
        std::swap(wl.xdg_outputs[0], wl.xdg_outputs[pi]);
        std::swap(wl.cm_outputs[0], wl.cm_outputs[pi]);
        std::swap(wl.output_names[0], wl.output_names[pi]);
    }
    for (int i = 0; i < wl.nmonitors; i++) wl.monitors[i]->primary = (i == 0);
    return changed;
}
static void order_output(void *d, struct kde_output_order_v1 *o, const char *name)
{
    tt_wl_lock();
    if (!wl.order_pending[0]) snprintf(wl.order_pending, sizeof wl.order_pending, "%s", name);
    tt_wl_unlock();
}
static void order_done(void *d, struct kde_output_order_v1 *o)
{
    tt_wl_lock();
    snprintf(wl.order_first, sizeof wl.order_first, "%s", wl.order_pending);
    wl.order_pending[0] = 0;
    bool changed = apply_primary();
    if (changed) mon_publish();
    bool notify = changed && wl.ok;
    tt_wl_unlock();
    if (notify) tt_user_on_monitors_changed();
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
    tt_wl_lock();
    if (!strcmp(iface, wl_compositor_interface.name)) wl.compositor = BIND(wl_compositor_interface, 6);
    else if (!strcmp(iface, wl_subcompositor_interface.name)) wl.subcompositor = BIND(wl_subcompositor_interface, 1);
    else if (!strcmp(iface, wl_shm_interface.name)) wl.shm = BIND(wl_shm_interface, 1);
    else if (!strcmp(iface, zwp_text_input_manager_v3_interface.name)) { wl.ti_mgr = BIND(zwp_text_input_manager_v3_interface, 1); ensure_text_input(); }
    else if (!strcmp(iface, zwp_tablet_manager_v2_interface.name)) { wl.tablet_mgr = BIND(zwp_tablet_manager_v2_interface, 1); ensure_tablet_seat(); }
    else if (!strcmp(iface, wl_data_device_manager_interface.name)) { wl.data_device_mgr = BIND(wl_data_device_manager_interface, 3); ensure_data_device(); }
    else if (!strcmp(iface, wl_seat_interface.name) && !wl.seat) { wl.seat = BIND(wl_seat_interface, 9); wl_seat_add_listener(wl.seat, &seat_listener, NULL); ensure_idle_note(); }
    else if (!strcmp(iface, ext_idle_notifier_v1_interface.name)) { wl.idle_notifier = BIND(ext_idle_notifier_v1_interface, 2); ensure_idle_note(); }
    else if (!strcmp(iface, xdg_wm_base_interface.name)) { wl.wm_base = BIND(xdg_wm_base_interface, 6); xdg_wm_base_add_listener(wl.wm_base, &wm_base_listener, NULL); }
    else if (!strcmp(iface, zxdg_decoration_manager_v1_interface.name)) {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *n = getenv("TITANIA_TEST_NO_DECO_ANSWER");   /* tests: a compositor that never answers */
        wl.test_no_deco_answer = h && h[0] == '1' && n && n[0] == '1';
        wl.deco_mgr = BIND(zxdg_decoration_manager_v1_interface, 1);
    }
    else if (!strcmp(iface, wp_viewporter_interface.name)) wl.viewporter = BIND(wp_viewporter_interface, 1);
    else if (!strcmp(iface, wp_fractional_scale_manager_v1_interface.name)) wl.fscale_mgr = BIND(wp_fractional_scale_manager_v1_interface, 1);
    else if (!strcmp(iface, zwp_relative_pointer_manager_v1_interface.name)) {
        wl.relptr_mgr = BIND(zwp_relative_pointer_manager_v1_interface, 1);
        if (wl.relptr_mgr && wl.pointer && !wl.relptr) {
            wl.relptr = zwp_relative_pointer_manager_v1_get_relative_pointer(wl.relptr_mgr, wl.pointer);
            if (wl.relptr) zwp_relative_pointer_v1_add_listener(wl.relptr, &relptr_listener, NULL);
        }
    }
    else if (!strcmp(iface, zwp_pointer_constraints_v1_interface.name)) wl.constraints = BIND(zwp_pointer_constraints_v1_interface, 1);
    else if (!strcmp(iface, wp_cursor_shape_manager_v1_interface.name)) wl.cursor_mgr = BIND(wp_cursor_shape_manager_v1_interface, 1);
    else if (!strcmp(iface, zwp_idle_inhibit_manager_v1_interface.name)) { wl.idle_mgr = BIND(zwp_idle_inhibit_manager_v1_interface, 1); sync_idle_inhibit_locked(); }
    else if (!strcmp(iface, zxdg_output_manager_v1_interface.name)) {
        wl.xdg_output_mgr = BIND(zxdg_output_manager_v1_interface, 3);
        if (wl.xdg_output_mgr) {
            for (int i = 0; i < wl.nmonitors; i++) if (!wl.xdg_outputs[i] && wl.monitors[i] && wl.monitors[i]->output) {
                wl.xdg_outputs[i] = zxdg_output_manager_v1_get_xdg_output(wl.xdg_output_mgr, (struct wl_output *)wl.monitors[i]->output);
                if (wl.xdg_outputs[i]) zxdg_output_v1_add_listener(wl.xdg_outputs[i], &xdg_output_listener, wl.monitors[i]);
            }
        }
    }
    else if (!strcmp(iface, wp_tearing_control_manager_v1_interface.name)) wl.tearing_mgr = BIND(wp_tearing_control_manager_v1_interface, 1);
    else if (!strcmp(iface, wp_color_manager_v1_interface.name)) {
        wl.color_mgr = BIND(wp_color_manager_v1_interface, 2);
        if (wl.color_mgr) {
            for (int i = 0; i < wl.nmonitors; i++)
                if (!wl.cm_outputs[i] && wl.monitors[i] && wl.monitors[i]->output)
                    wl.cm_outputs[i] = cm_output_attach_locked(wl.monitors[i], (struct wl_output *)wl.monitors[i]->output);
        }
    }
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
    else if (!strcmp(iface, zwlr_layer_shell_v1_interface.name)) {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *n = getenv("TITANIA_TEST_NO_LAYER_SHELL");   /* tests: a compositor without it */
        if (!(h && h[0] == '1' && n && n[0] == '1')) wl.layer_shell = BIND(zwlr_layer_shell_v1_interface, 4);
    }
    else if (!strcmp(iface, wl_output_interface.name)) add_output(BIND(wl_output_interface, 4), name);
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
    tt_wl_unlock();
    wl_mark_flush();
}
static void reg_remove(void *d, struct wl_registry *r, uint32_t name)
{
    tt_wl_lock();
    bool removed = false;
    bool need_flush = false;
    std::vector<std::pair<tt_window *, uint32_t>> dpi_notes;
    for (int i = 0; i < wl.nmonitors; i++) {
        if (wl.output_names[i] != name) continue;
        tt_monitor *m = wl.monitors[i];
        if (wl.xdg_outputs[i]) { zxdg_output_v1_destroy(wl.xdg_outputs[i]); wl.xdg_outputs[i] = NULL; }
        if (wl.cm_outputs[i]) { cm_output_destroy_locked(wl.cm_outputs[i]); wl.cm_outputs[i] = NULL; }
        struct wl_output *o = NULL;
        bool was_primary = m && m->primary;
        if (m && m->name[0] && !strcmp(m->name, wl.order_first)) wl.order_first[0] = 0;
        if (m) { o = (struct wl_output *)m->output; m->output = NULL; }
        wl.monitors.erase(wl.monitors.begin() + i);
        wl.xdg_outputs.erase(wl.xdg_outputs.begin() + i);
        wl.cm_outputs.erase(wl.cm_outputs.begin() + i);
        wl.output_names.erase(wl.output_names.begin() + i);
        wl.nmonitors = (int)wl.monitors.size();
        if (was_primary && wl.nmonitors > 0) wl.monitors[0]->primary = true;
        mon_pool_free(m);   /* the slot serves the next output */
        if (was_primary && wl.nmonitors > 0) apply_primary();
        mon_publish();   /* before the output goes: who asks under tt_wl_lock never gets a released one */
        if (o) {
            fscale_out_remove_locked(o);
            for (struct tt_wl_window *ww : wl.toplevels) {
                if (!ww) continue;
                if (ww->fb_main && ww->fb_main->out == o) ww->fb_main->out = NULL;
                if (ww->fb_content && ww->fb_content->out == o) ww->fb_content->out = NULL;
                int w = 0;
                for (int k = 0; k < ww->nouts; k++)
                    if (ww->outs[k] != o && output_index(ww->outs[k]) >= 0) ww->outs[w++] = ww->outs[k];
                ww->nouts = w;
                struct wl_output *prev_out = ww->out_last;
                if (ww->out_last == o || (ww->out_last && output_index(ww->out_last) < 0))
                    ww->out_last = ww->nouts > 0 ? ww->outs[0] : NULL;
                if (ww->out_last != prev_out) {
                    int oi = ww->out_last ? output_index(ww->out_last) : -1;
                    if (ww->win && !ww->is_popup && !ww->is_layer)
                        tt_user_on_window_monitor(ww->win->hwnd, (oi >= 0 && ww->shown) ? (int)wl.monitors[oi]->id : -1);
                    if (oi >= 0) {
                        tt_window *notify_win = NULL;
                        uint32_t notify_dpi = 0;
                        output_scale_changed_locked(ww, oi, &need_flush, &notify_win, &notify_dpi);
                        if (notify_win && notify_dpi && tt::try_vec_grow(dpi_notes, dpi_notes.size() + 1u))
                            dpi_notes.push_back({ notify_win, notify_dpi });
                    }
                    if (wl.pointer_focus == ww) cursor_scale_changed();
                }
            }
            tt_vblank_remove(o);
            output_release(o);
        }
        removed = true;
        break;
    }
    tt_wl_unlock();
    if (removed || need_flush) wl_mark_flush();
    if (removed) tt_user_on_monitors_changed();
    for (const auto &n : dpi_notes) tt_user_on_dpi_changed(n.first, n.second);
}


static const struct wl_registry_listener registry_listener = { reg_global, reg_remove };

/* test hook, headless only: output hotplug through the real add_output/reg_remove, on a connection nobody answers.
 * op 0 removes every output, 1 adds one (no event sent yet), 2 its mode event w x h, 3 wl_output.done, 4 xdg_output's
 * logical size w x h (0: none) and done, 5 empties the first output's geometry. Returns the topology id, 0 when it cannot */
uint32_t tt_wl_test_hotplug(int op, int w, int h)
{
    if (op == 90) {
        /* Smooth-strafe P0 Wayland/vblank/T-6 self-test (TITANIA_TEST_HOOKS=1).
         * w == 0: before any DwmFlush (expect !tt_vblank_has_waiters); w == 1: right after DwmFlush (expect active). */
        uint32_t bits = 0;
        /* 0x01: tight CLOCK_MONOTONIC_RAW bracket populates seqlock cache */
        pres_clock_test_span_ns = 0;
        {
            tt::SysvScopedLock lk(pres_clock_mu);
            pres_clock_cache.seq = 0;
        }
        (void)tt_wl_pres_clock_mono_offset_ns(CLOCK_MONOTONIC_RAW);
        if ((__atomic_load_n(&pres_clock_cache.seq, __ATOMIC_ACQUIRE) & 1u) == 0 &&
            __atomic_load_n(&pres_clock_cache.seq, __ATOMIC_ACQUIRE) != 0 &&
            pres_clock_cache.clk == CLOCK_MONOTONIC_RAW)
            bits |= 0x01u;
        /* 0x02: preempted bracket (> 50 us) preserves previous valid cached offset */
        const int64_t sentinel_off = 0x123456789LL;
        int64_t now = mono_ns();
        {
            tt::SysvScopedLock lk(pres_clock_mu);
            pres_clock_cache.clk = CLOCK_MONOTONIC_RAW;
            pres_clock_cache.off_ns = sentinel_off;
            pres_clock_cache.mono_ns = now - 100000000LL;   /* expired (> 50 ms) */
            pres_clock_cache.sbias_ns = tt_suspend_bias_ns_at(now);
            pres_clock_cache.seq = 4u;
        }
        pres_clock_test_span_ns = PRES_CLOCK_MAX_SPAN_NS + 50000LL;
        int64_t got_rej = tt_wl_pres_clock_mono_offset_ns(CLOCK_MONOTONIC_RAW);
        bool kept = (got_rej == sentinel_off && pres_clock_cache.off_ns == sentinel_off);
        pres_clock_test_span_ns = 0;
        int64_t got_ok = tt_wl_pres_clock_mono_offset_ns(CLOCK_MONOTONIC_RAW);
        if (kept && got_ok != sentinel_off && pres_clock_cache.off_ns == got_ok)
            bits |= 0x02u;
        /* 0x04: preempted first sample with no previous cache does not poison cache */
        {
            tt::SysvScopedLock lk(pres_clock_mu);
            pres_clock_cache.seq = 0;
        }
        pres_clock_test_span_ns = PRES_CLOCK_MAX_SPAN_NS + 50000LL;
        (void)tt_wl_pres_clock_mono_offset_ns(CLOCK_MONOTONIC_RAW);
        bool unpoisoned = (__atomic_load_n(&pres_clock_cache.seq, __ATOMIC_ACQUIRE) == 0);
        pres_clock_test_span_ns = 0;
        if (unpoisoned) bits |= 0x04u;
        /* 0x08: tt_vblank_has_waiters matches w (0 = idle, 1 = active) */
        bool has_w = tt_vblank_has_waiters(mono_ns());
        if (has_w == (w != 0)) bits |= 0x08u;
        /* 0x10: tt_wl_pres_rearm_now gating (ignores <= 250 ms unless force; wakes backed-off 4 s) */
        int64_t saved_due = __atomic_load_n(&pres_next_due_ns, __ATOMIC_ACQUIRE);
        bool saved_urg = __atomic_load_n(&pres_rearm_urgent, __ATOMIC_ACQUIRE);
        int64_t tnow = mono_ns();
        __atomic_store_n(&pres_rearm_urgent, false, __ATOMIC_RELEASE);
        __atomic_store_n(&pres_next_due_ns, tnow + 100000000LL, __ATOMIC_RELEASE);
        tt_wl_pres_rearm_now(false);
        bool ok_short = !__atomic_load_n(&pres_rearm_urgent, __ATOMIC_ACQUIRE);
        tt_wl_pres_rearm_now(true);
        bool ok_force = __atomic_load_n(&pres_rearm_urgent, __ATOMIC_ACQUIRE);
        __atomic_store_n(&pres_rearm_urgent, false, __ATOMIC_RELEASE);
        __atomic_store_n(&pres_next_due_ns, tnow + PRES_REARM_IDLE_NS, __ATOMIC_RELEASE);
        tt_wl_pres_rearm_now(false);
        bool ok_idle = __atomic_load_n(&pres_rearm_urgent, __ATOMIC_ACQUIRE);
        __atomic_store_n(&pres_next_due_ns, saved_due, __ATOMIC_RELEASE);
        __atomic_store_n(&pres_rearm_urgent, saved_urg, __ATOMIC_RELEASE);
        if (ok_short && ok_force && ok_idle) bits |= 0x10u;
        /* 0x20: key_event_win works safely inside batch scope */
        {
            tt_user_input_batch_begin();
            key_event_win(NULL, 30, true, true);
            tt_user_input_batch_end();
        }
        bits |= 0x20u;
        /* 0x40: Dekker race pin — force == true while pres_next_due_ns == 0 sets pres_rearm_urgent
         * and pres_rearm_due() preserves it while due == 0 instead of swallowing it early. */
        __atomic_store_n(&pres_rearm_urgent, false, __ATOMIC_SEQ_CST);
        __atomic_store_n(&pres_next_due_ns, 0, __ATOMIC_SEQ_CST);
        tt_wl_pres_rearm_now(false);
        bool ok_noforce_zero = !__atomic_load_n(&pres_rearm_urgent, __ATOMIC_SEQ_CST);
        tt_wl_pres_rearm_now(true);
        bool ok_force_zero = __atomic_load_n(&pres_rearm_urgent, __ATOMIC_SEQ_CST);
        pres_rearm_due(NULL);
        bool ok_preserved = __atomic_load_n(&pres_rearm_urgent, __ATOMIC_SEQ_CST);
        __atomic_store_n(&pres_next_due_ns, saved_due, __ATOMIC_SEQ_CST);
        __atomic_store_n(&pres_rearm_urgent, saved_urg, __ATOMIC_SEQ_CST);
        if (ok_noforce_zero && ok_force_zero && ok_preserved) bits |= 0x40u;
        return bits;
    }
    if (op == 91) {
        /* H88-WSI-01 / H88-WSI-05 headless self-test (TITANIA_TEST_HOOKS=1). */
        if (tt_wl_available()) return 0x3Fu;
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv)) return 0;
        struct wl_display *dpy = wl_display_connect_to_fd(sv[0]);
        if (!dpy) { close(sv[0]); close(sv[1]); return 0; }
        struct wl_registry *lreg = wl_display_get_registry(dpy);
        struct wl_compositor *comp = lreg ? (struct wl_compositor *)wl_registry_bind(lreg, 1, &wl_compositor_interface, 4) : NULL;
        struct wl_surface *surf = comp ? wl_compositor_create_surface(comp) : NULL;
        uint32_t bits = 0;
        if (surf) {
            bool saved_ok = wl.ok;
            struct wl_compositor *saved_comp = wl.compositor;
            wl.ok = true;
            wl.compositor = comp;
            tt_window dummy_win = {};
            dummy_win.rect = { 0, 0, 800, 600 };
            tt_wl_window ww = {};
            ww.win = &dummy_win;
            ww.surface = surf;
            ww.configured = true;
            ww.shown = true;
            ww.want_show = true;
            ww.app_w = 800; ww.app_h = 600;
            ww.surf_w = 400; ww.surf_h = 300;
            pixman_region32_t rgn;
            pixman_region32_init_rect(&rgn, 10, 20, 300, 200);
            tt_wl_set_input_region(&ww, &rgn);
            if (ww.in_on && ww.input_rects == 1 &&
                ww.in_surf_w == 400 && ww.in_surf_h == 300 && ww.in_app_w == 800 && ww.in_app_h == 600)
                bits |= 0x01u;
            /* Scale change 200% -> 100%: identical region must NOT short-circuit. */
            ww.surf_w = 800; ww.surf_h = 600;
            tt_wl_set_input_region(&ww, &rgn);
            if (ww.in_surf_w == 800 && ww.in_surf_h == 600 && ww.in_app_w == 800 && ww.in_app_h == 600)
                bits |= 0x02u;
            /* Floating resize_for_scale_locked(2.0): surf -> 400x300, input region re-sent. */
            tt_wl_lock();
            bool r1 = resize_for_scale_locked(&ww, 2.0);
            tt_wl_unlock();
            if (r1 && ww.surf_w == 400 && ww.surf_h == 300 && ww.in_surf_w == 400 && ww.in_surf_h == 300)
                bits |= 0x04u;
            /* Maximized resize_for_scale_locked(1.5): app -> 600x450, input region re-sent. */
            ww.cfg_maximized = true;
            tt_wl_lock();
            bool r2 = resize_for_scale_locked(&ww, 1.5);
            tt_wl_unlock();
            if (r2 && ww.app_w == 600 && ww.app_h == 450 && ww.in_app_w == 600 && ww.in_app_h == 450)
                bits |= 0x08u;
            /* tt_wl_set_app_size updates surf & app and re-sends input region. */
            ww.cfg_maximized = false;
            tt_wl_set_app_size(&ww, 1000, 750, true);
            if (ww.app_w == 1000 && ww.app_h == 750 && ww.in_app_w == 1000 && ww.in_app_h == 750 &&
                ww.in_surf_w == ww.surf_w && ww.in_surf_h == ww.surf_h)
                bits |= 0x10u;
            pixman_region32_fini(&rgn);
            if (ww.in_on) pixman_region32_fini(&ww.in_rgn);
            wl.ok = saved_ok;
            wl.compositor = saved_comp;
            wl_surface_destroy(surf);
        }
        /* H88-WSI-05: late zwp_relative_pointer_manager_v1 arrival binds wl.relptr when wl.pointer exists. */
        if (lreg) {
            struct wl_seat *seat = (struct wl_seat *)wl_registry_bind(lreg, 2, &wl_seat_interface, 5);
            struct wl_pointer *ptr = seat ? wl_seat_get_pointer(seat) : NULL;
            if (ptr) {
                struct wl_pointer *sp = wl.pointer;
                struct zwp_relative_pointer_manager_v1 *sm = wl.relptr_mgr;
                struct zwp_relative_pointer_v1 *sr = wl.relptr;
                wl.pointer = ptr; wl.relptr_mgr = NULL; wl.relptr = NULL;
                reg_global(NULL, lreg, 42, zwp_relative_pointer_manager_v1_interface.name, 1);
                if (wl.relptr_mgr && wl.relptr) bits |= 0x20u;
                if (wl.relptr) zwp_relative_pointer_v1_destroy(wl.relptr);
                if (wl.relptr_mgr) zwp_relative_pointer_manager_v1_destroy(wl.relptr_mgr);
                wl.pointer = sp; wl.relptr_mgr = sm; wl.relptr = sr;
                wl_pointer_release(ptr);
            }
            if (seat) wl_seat_destroy(seat);
        }
        if (comp) wl_compositor_destroy(comp);
        if (lreg) wl_registry_destroy(lreg);
        wl_display_disconnect(dpy);
        close(sv[1]);
        return bits;
    }
    if (op == 92) {
        /* H89 P2-1 headless self-test (TITANIA_TEST_HOOKS=1): reg_remove scrubs wl_output* from wl.toplevels & fscale_outs. */
        if (tt_wl_available()) return 0x0Fu;
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv)) return 0;
        struct wl_display *dpy = wl_display_connect_to_fd(sv[0]);
        if (!dpy) { close(sv[0]); close(sv[1]); return 0; }
        struct wl_registry *lreg = wl_display_get_registry(dpy);
        struct wl_compositor *comp = lreg ? (struct wl_compositor *)wl_registry_bind(lreg, 1, &wl_compositor_interface, 4) : NULL;
        struct wl_surface *s1 = comp ? wl_compositor_create_surface(comp) : NULL;
        struct wl_surface *s2 = comp ? wl_compositor_create_surface(comp) : NULL;
        struct wl_surface *s3 = comp ? wl_compositor_create_surface(comp) : NULL;
        struct wl_surface *s4 = comp ? wl_compositor_create_surface(comp) : NULL;
        struct wl_output *o1 = lreg ? (struct wl_output *)wl_registry_bind(lreg, 9201, &wl_output_interface, 4) : NULL;
        struct wl_output *o2 = lreg ? (struct wl_output *)wl_registry_bind(lreg, 9202, &wl_output_interface, 4) : NULL;
        uint32_t bits = 0;
        if (s1 && s2 && s3 && s4 && o1 && o2) {
            bool saved_ok = wl.ok;
            struct tt_wl_window *saved_kf = wl.keyboard_focus;
            while (wl.nmonitors) reg_remove(NULL, NULL, wl.output_names[0]);
            tt_wl_lock();
            add_output(o1, 9201);
            add_output(o2, 9202);
            if (wl.nmonitors == 2) {
                wl_monitor *m1 = static_cast<wl_monitor *>(wl.monitors[0]);
                wl_monitor *m2 = static_cast<wl_monitor *>(wl.monitors[1]);
                m1->mode_w = m1->native_w = 3840; m1->mode_h = m1->native_h = 2160;
                m1->logical_w = 1920; m1->logical_h = 1080; m1->scale = 2.0; m1->scale120 = 240; m1->has_xdg_size = true;
                m2->mode_w = m2->native_w = m2->logical_w = 1920;
                m2->mode_h = m2->native_h = m2->logical_h = 1080; m2->scale = 1.0; m2->scale120 = 120; m2->has_xdg_size = true;
                mon_publish();
            }
            wl.ok = true;
            wl.keyboard_focus = NULL;
            tt_window w1 = {}, w2 = {}, w3 = {}, w4 = {};
            tt_wl_window ww_span = {}, ww_solo = {}, ww_pop = {}, ww_lay = {};
            ww_span.win = &w1; ww_span.surface = s1; ww_span.shown = true; ww_span.surf_serial = 92001;
            ww_solo.win = &w2; ww_solo.surface = s2; ww_solo.shown = true; ww_solo.surf_serial = 92002;
            ww_pop.win  = &w3; ww_pop.surface  = s3; ww_pop.shown  = true; ww_pop.is_popup = true; ww_pop.surf_serial = 92003;
            ww_lay.win  = &w4; ww_lay.surface  = s4; ww_lay.shown  = true; ww_lay.is_layer = true; ww_lay.surf_serial = 92004;
            size_t base_top = wl.toplevels.size();
            wl.toplevels.push_back(&ww_solo);
            wl.toplevels.push_back(&ww_span);
            wl.toplevels.push_back(&ww_pop);
            wl.toplevels.push_back(&ww_lay);
            tt_wl_unlock();

            /* ww_span enters o2 then o1 (out_last=o1, scale=2.0); ww_solo/pop/lay only on o1 */
            surf_enter(&ww_span, s1, o2);
            surf_enter(&ww_span, s1, o1);
            surf_enter(&ww_solo, s2, o1);
            surf_enter(&ww_pop, s3, o1);
            surf_enter(&ww_lay, s4, o1);
            test_fscale_preferred(&ww_span, 240);
            test_fscale_preferred(&ww_solo, 240);
            tt_wl_lock();
            bool pre_ok = (ww_span.out_last == o1 && ww_span.nouts == 2 &&
                           output_scale_locked(&ww_span) == 2.0 && output_scale_locked(&ww_solo) == 2.0);
            tt_wl_unlock();

            /* Unplug o1 WITHOUT surf_leave */
            reg_remove(NULL, NULL, 9201);
            o1 = NULL;   /* released by reg_remove */

            tt_wl_lock();
            /* 0x01: ww_span promoted to o2, stale fscale cleared -> output_scale_locked == 1.0 */
            if (pre_ok && ww_span.nouts == 1 && ww_span.outs[0] == o2 && ww_span.out_last == o2 &&
                ww_span.scale == 0.0 && ww_span.scale120 == 0 && output_scale_locked(&ww_span) == 1.0 &&
                mon_index(ww_span.out_last) == 0)
                bits |= 0x01u;
            /* 0x02: ww_solo cleared to NULL, focus monitor skips ww_solo and picks ww_span on o2 */
            bool solo_clear = (ww_solo.nouts == 0 && ww_solo.out_last == NULL &&
                               ww_solo.scale == 0.0 && ww_solo.scale120 == 0);
            /* 0x04: popup & layer scrubbed too */
            if (ww_pop.nouts == 0 && ww_pop.out_last == NULL && ww_lay.nouts == 0 && ww_lay.out_last == NULL)
                bits |= 0x04u;
            tt_wl_unlock();
            if (solo_clear && tt_wl_window_monitor(&ww_solo) == -1 && tt_wl_window_monitor(&ww_span) == 0 &&
                tt_wl_focus_monitor() == 0)
                bits |= 0x02u;

            /* 0x08: entering o2 on ww_solo uses o2's 1.0 scale (no stale 2.0 from unplugged o1) */
            surf_enter(&ww_solo, s2, o2);
            tt_wl_lock();
            if (ww_solo.out_last == o2 && output_scale_locked(&ww_solo) == 1.0)
                bits |= 0x08u;
            tt_wl_unlock();

            dpi_cb_after();
            tt_wl_lock();
            wl.toplevels.resize(base_top);
            wl.keyboard_focus = saved_kf;
            wl.ok = saved_ok;
            tt_wl_unlock();
            reg_remove(NULL, NULL, 9202);
            o2 = NULL;
        }
        if (o1) output_release(o1);
        if (o2) output_release(o2);
        if (s1) wl_surface_destroy(s1);
        if (s2) wl_surface_destroy(s2);
        if (s3) wl_surface_destroy(s3);
        if (s4) wl_surface_destroy(s4);
        if (comp) wl_compositor_destroy(comp);
        if (lreg) wl_registry_destroy(lreg);
        wl_display_disconnect(dpy);
        close(sv[1]);
        return bits;
    }
    if (op == 94 || op == 95) {
        extern uint32_t tt_user_test_h89_cursor(int op, int a, int b);
        return tt_user_test_h89_cursor(op, w, h);
    }
    if (op == 96) {
        extern uint32_t tt_audio_pw_test_h89(void);
        return tt_audio_pw_test_h89();
    }
    static struct wl_registry *reg;
    static uint32_t next_name = 1000;
    if (tt_wl_available()) return 0;
    if (!reg) {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv)) return 0;
        struct wl_display *dpy = wl_display_connect_to_fd(sv[0]);   /* sv[1] stays open: the requests go nowhere */
        if (!dpy) { close(sv[0]); close(sv[1]); return 0; }
        reg = wl_display_get_registry(dpy);
    }
    struct wl_output *o = wl.nmonitors ? (struct wl_output *)wl.monitors[0]->output : NULL;
    switch (op) {
    case 0: while (wl.nmonitors) reg_remove(NULL, NULL, wl.output_names[0]); break;
    case 1:
        tt_wl_lock();
        add_output((struct wl_output *)wl_registry_bind(reg, next_name, &wl_output_interface, 4), next_name);
        next_name++;
        tt_wl_unlock();
        break;
    case 2: out_mode(NULL, o, WL_OUTPUT_MODE_CURRENT, w, h, 144000); break;
    case 3: out_done(NULL, o); break;
    case 4: if (wl.nmonitors) xo_size(wl.monitors[0], NULL, w, h); xo_done(NULL, NULL); break;
    case 5: {
        if (!wl.nmonitors) return 0;
        tt_wl_lock();
        wl_monitor *m = static_cast<wl_monitor *>(wl.monitors[0]);
        m->native_w = m->native_h = m->logical_w = m->logical_h = 0;
        m->mode_w = 1;   /* (its size counts as told: it is published) */
        mon_publish();
        tt_wl_unlock();
        break;
    }
    case 93: {
        if (!wl.nmonitors) return 0;
        tt_wl_lock();
        wl_monitor *m = static_cast<wl_monitor *>(wl.monitors.back());
        m->x = w; m->y = h;
        m->mode_w = m->native_w = m->logical_w = 1920;
        m->mode_h = m->native_h = m->logical_h = 1080;
        m->has_xdg_size = true;
        mon_publish();
        tt_wl_unlock();
        tt_user_on_monitors_changed();
        break;
    }
    default: return 0;
    }
    return tt_user_monitor_topology();
}
/* Test hook (TITANIA_TEST_HOOKS=1): H18A-9 wl.monitors / mon_list support >16 outputs dynamically. */
int tt_wl_test_h18a_monitors(void)
{
    if (tt_wl_available()) return 0x20;   /* headless test only; skip mutating live compositor outputs */
    for (int i = 0; i < 20; i++) {
        tt_wl_test_hotplug(1, 0, 0);
        tt_wl_lock();
        if (wl.nmonitors > 0) {
            wl_monitor *m = static_cast<wl_monitor *>(wl.monitors[wl.nmonitors - 1]);
            m->mode_w = m->native_w = m->logical_w = 1920;
            m->mode_h = m->native_h = m->logical_h = 1080;
            m->has_xdg_size = true;
        }
        tt_wl_unlock();
    }
    tt_wl_lock();
    mon_publish();
    tt_wl_unlock();
    int cnt = tt_wl_monitor_count();
    tt_monitor *m19 = tt_wl_monitor(19);
    bool dev_ok = m19 && m19->device[11] == '2' && m19->device[12] == '0' && m19->device[13] == 0;
    tt_wl_test_hotplug(0, 0, 0);
    return (cnt == 20 && dev_ok) ? 0x20 : 0;
}

/* ------------------------------------------------------------------ event thread */

struct wl_input_batch_scope {
    wl_input_batch_scope() { tt_user_input_batch_begin(); }
    ~wl_input_batch_scope() { tt_user_input_batch_end(); }
};

/* Set once wl.display is exposed to external readers (Vulkan WSI / EGL). */
static uint8_t wl_display_shared;

bool tt_wl::in_cb_dispatch;

static int cb_dispatch(void)
{
    if (!wl.cb_queue) { clip_cb_after(); dpi_cb_after(); return 0; }   /* (its callbacks ran on the default queue) */
    if (wl_display_prepare_read_queue(wl.display, wl.cb_queue) == 0) {
        wl_display_cancel_read(wl.display);
        return 0;   /* empty: avoid taking tt_wl_lock() on default-queue traffic */
    }
    if (errno != EAGAIN) return -1;
    tt_wl_lock();
    in_cb_dispatch = true;
    int r = wl_display_dispatch_queue_pending(wl.display, wl.cb_queue);
    in_cb_dispatch = false;
    tt_wl_unlock();
    clip_cb_after();   /* user32 hooks a cb_queue listener left for after the lock (lock order: clip_lock before tt_wl_lock) */
    dpi_cb_after();
    return r;
}

static void *event_thread(void *p)
{
    pthread_setname_np(pthread_self(), "tt-wayland");
    int fd = wl_display_get_fd(wl.display);
    /* tests: a slow event thread (TITANIA_TEST_WL_SLOW_POLL_MS, a loaded machine): the compositor's
     * last events and its hangup arrive in the same poll */
    unsigned slow_poll_ms = 0;
    if (const char *h = getenv("TITANIA_TEST_HOOKS"); h && h[0] == '1')
        if (const char *v = getenv("TITANIA_TEST_WL_SLOW_POLL_MS")) slow_poll_ms = (unsigned)atoi(v);
    bool cb_pre_check = true;
    for (;;) {
        __atomic_store_n(&wl.wake_pending, false, __ATOMIC_SEQ_CST);
        int64_t poll_now = 0;
        pres_rearm_due(&poll_now);
        deco_run_due();
        __atomic_add_fetch(&wl.batch, 1, __ATOMIC_RELAXED);   /* a new read: events dispatched below came together */
        /* a protocol error (or a lost connection) makes prepare_read and dispatch fail for good:
         * this loop spun on them, and the process went on with windows that never got a configure */
        bool dead = false;
        bool want_out = false;
        bool shared_dpy = __atomic_load_n(&wl_display_shared, __ATOMIC_ACQUIRE) != 0;
        for (;;) {
            /* Flush outbound requests BEFORE wl_display_prepare_read() so we never hold
             * reader_count = 1 across socket I/O or display->mutex flush contention with Mesa WSI. */
            if (!want_out && __atomic_load_n(&wl.flush_needed, __ATOMIC_ACQUIRE) &&
                __atomic_exchange_n(&wl.flush_needed, false, __ATOMIC_ACQ_REL)) {
                if (wl_display_flush(wl.display) < 0 && errno == EAGAIN) {
                    __atomic_store_n(&wl.flush_needed, true, __ATOMIC_RELEASE);
                    want_out = true;
                }
            }
            bool dispatched = false;
            while (wl_display_prepare_read(wl.display) != 0) {
                wl_input_batch_scope batch;
                int dp = wl_display_dispatch_pending(wl.display);
                flush_pointer_rel();
                flush_layer_kb_leaves();
                if (dp < 0) { dead = true; break; }
                dispatched = true;
            }
            if (dead) break;
            if (dispatched && !want_out && __atomic_load_n(&wl.flush_needed, __ATOMIC_ACQUIRE)) {
                wl_display_cancel_read(wl.display);   /* flush requests queued by dispatch outside prepare_read */
                continue;
            }
            /* Check cb_queue while reader_count >= 1 only on initial entry or when an external
             * thread (Vulkan WSI / EGL) may read wl.display; when shared_dpy && wl.cb_queue we
             * skip the post-POLLIN cb_dispatch() below so each WSI wake runs one check, not two. */
            if (wl.cb_queue && (cb_pre_check || shared_dpy)) {
                cb_pre_check = false;
                if (wl_display_prepare_read_queue(wl.display, wl.cb_queue) == 0) {
                    wl_display_cancel_read(wl.display);   /* cb_queue empty; keep default reader_count */
                } else {
                    int e = errno;
                    wl_display_cancel_read(wl.display);   /* drop reader_count before locking */
                    if (e != EAGAIN || cb_dispatch() < 0) { dead = true; break; }
                    poll_now = 0;
                    continue;
                }
            }
            if (pw.queue && __atomic_load_n(&pw.pending, __ATOMIC_ACQUIRE)) {
                if (wl_display_prepare_read_queue(wl.display, pw.queue) == 0) {
                    wl_display_cancel_read(wl.display);   /* pw.queue empty; keep default reader_count */
                } else {
                    int e = errno;
                    wl_display_cancel_read(wl.display);   /* drop reader_count before locking */
                    if (e != EAGAIN) { dead = true; break; }
                    warp_dispatch();
                    continue;
                }
            }
            break;
        }
        if (dead) break;
        if (slow_poll_ms) usleep(slow_poll_ms * 1000);
        struct pollfd fds[3] = {
            { fd, (short)(POLLIN | (want_out ? POLLOUT : 0)), 0 },
            { wl.repeat_fd, POLLIN, 0 },
            { wl.wake_fd, POLLIN, 0 },
        };
        if (poll(fds, 3, pres_poll_timeout_ms(poll_now)) < 0) { wl_display_cancel_read(wl.display); if (errno == EINTR) continue; break; }
        if (wl.wake_fd >= 0 && (fds[2].revents & POLLIN)) {
            uint64_t n; ssize_t r;
            do { r = read(wl.wake_fd, &n, sizeof n); } while (r < 0 && errno == EINTR);
            (void)r;
            __atomic_store_n(&wl.wake_pending, false, __ATOMIC_SEQ_CST);
        }
        bool got_wl = (fds[0].revents & POLLIN) != 0;
        if (got_wl) { if (wl_display_read_events(wl.display) < 0) break; }
        else wl_display_cancel_read(wl.display);
        /* the compositor's last events (a protocol error is sent just before the hangup) are
         * dispatched before leaving: the error is only set when its event is dispatched (bug: a
         * hangup in the same poll as the error event left "Wayland connection lost" without the
         * cause, wl_display_get_error() 0) */
        int pending;
        {
            wl_input_batch_scope batch;
            pending = wl_display_dispatch_pending(wl.display);
            flush_pointer_rel();
            flush_layer_kb_leaves();
        }
        drain_deferred();
        if (pending < 0 || (fds[0].revents & (POLLERR | POLLHUP))) break;
        if (got_wl && !(shared_dpy && wl.cb_queue) && cb_dispatch() < 0) break;
        warp_dispatch();
        if (wl.repeat_fd >= 0 && (fds[1].revents & POLLIN)) {
            uint64_t n; ssize_t r;
            do { r = read(wl.repeat_fd, &n, sizeof n); } while (r < 0 && errno == EINTR);
            if (r == (ssize_t)sizeof n) {
                tt_wl_lock();
                struct tt_wl_window *ww = wl.keyboard_focus;
                uint32_t rkey = ww ? wl.repeat_key : 0;
                tt_window *rwin = ww ? ww->win : NULL;
                if (!ww) stop_repeat();
                tt_wl_unlock();
                if (rkey) {
                    wl_input_batch_scope batch;
                    key_event_win(rwin, rkey, true, true);
                }
            }
        }
    }
    /* the cause libwayland printed only to stderr, through TITANIA_LOG too */
    int err = wl_display_get_error(wl.display);
    const struct wl_interface *pi = NULL;
    uint32_t pid = 0, code = err == EPROTO ? wl_display_get_protocol_error(wl.display, &pi, &pid) : 0;
    /* the one-object-per-surface errors (bug 266): name the rule, the cause is a second presenter on a surface */
    const char *hint = "";
    if (err == EPROTO && pi && code == 0) {
        if (pi == &wp_fifo_manager_v1_interface) hint = " (already_exists: a second wp_fifo_v1 on one wl_surface)";
        else if (pi == &wp_commit_timing_manager_v1_interface) hint = " (commit_timer_exists: a second wp_commit_timer_v1 on one wl_surface)";
        else if (pi == &wp_tearing_control_manager_v1_interface) hint = " (tearing_control_exists: a second wp_tearing_control_v1 on one wl_surface)";
        else if (pi == &wp_linux_drm_syncobj_manager_v1_interface) hint = " (surface_exists: a second wp_linux_drm_syncobj_surface_v1 on one wl_surface)";
    }
    /* not bound by Titania (no header here): Mesa's WSI makes it per surface for non-sRGB colour spaces */
    if (err == EPROTO && pi && code == 1 && !strcmp(pi->name, "wp_color_manager_v1"))
        hint = " (surface_exists: a second wp_color_management_surface_v1 on one wl_surface)";
    if (err == EPROTO)
        tt_log("Wayland connection lost: protocol error %u on %s@%u%s\n", code, pi ? pi->name : "(unknown)", pid, hint);
    else if (err)
        tt_log("Wayland connection lost: %s\n", strerror(err));
    else
        tt_log("Wayland connection lost\n");
    tt_exit_process(1);
}

/* Headless synthetic multi-monitor topology for tests (TITANIA_TEST_MONITORS=WxH@Hz:scalePct,...):
 * populates wl.monitors[] with mixed-DPI outputs laid out horizontally so every user32/display path
 * runs unmodified inside headless bwrap sandboxes. */
static void init_headless_test_monitors(void)
{
    const char *spec = getenv("TITANIA_TEST_MONITORS");
    if (!spec || !*spec) return;
    int cur_x = 0, idx = 0;
    const char *p = spec;
    while (*p) {
        int w = 0, h = 0, hz = 60, pct = 100;
        int n = 0;
        if (sscanf(p, "%dx%d@%d:%d%n", &w, &h, &hz, &pct, &n) < 2 || w <= 0 || h <= 0) break;
        if (hz <= 0) hz = 60;
        if (pct < 100) pct = 100;
        wl_monitor *m = mon_pool_alloc();
        if (!m ||
            !tt::try_vec_grow(wl.monitors, wl.monitors.size() + 1u) ||
            !tt::try_vec_grow(wl.xdg_outputs, wl.xdg_outputs.size() + 1u) ||
            !tt::try_vec_grow(wl.cm_outputs, wl.cm_outputs.size() + 1u) ||
            !tt::try_vec_grow(wl.output_names, wl.output_names.size() + 1u)) {
            if (m) mon_pool_free(m);
            break;
        }
        snprintf(m->name, sizeof m->name, "HEADLESS-%d", idx + 1);
        char dev[32];
        snprintf(dev, sizeof dev, "\\\\.\\DISPLAY%d", idx + 1);
        for (int c = 0; c < 32; c++) m->device[c] = (WCHAR)dev[c];
        m->mode_w = m->native_w = w;
        m->mode_h = m->native_h = h;
        m->refresh_mhz = hz * 1000;
        m->scale = (double)pct / 100.0;
        m->scale120 = (uint32_t)((pct * 120 + 50) / 100);
        m->logical_w = std::max(1, (int)lround((double)w * 100.0 / (double)pct));
        m->logical_h = std::max(1, (int)lround((double)h * 100.0 / (double)pct));
        m->has_xdg_size = true;
        m->x = cur_x;
        m->y = 0;
        cur_x += m->logical_w;
        m->primary = (idx == 0);
        m->id = (uint32_t)idx;
        wl.monitors.push_back(m);
        wl.xdg_outputs.push_back(NULL);
        wl.cm_outputs.push_back(NULL);
        wl.output_names.push_back(0);
        idx++;
        p = strchr(p, ',');
        if (!p) break;
        p++;
    }
    wl.nmonitors = (int)wl.monitors.size();
}

static pthread_once_t init_once = PTHREAD_ONCE_INIT;
static void wl_init(void)
{
    const char *wl_disp = getenv("WAYLAND_DISPLAY");
    const char *wl_sock = getenv("WAYLAND_SOCKET");
    const char *gs_disp = getenv("GAMESCOPE_WAYLAND_DISPLAY");
    if ((!wl_disp || !*wl_disp) && (!wl_sock || !*wl_sock) && gs_disp && *gs_disp) {
        wl.display = wl_display_connect(gs_disp);
        if (wl.display) TT_TRACE("wayland: connected via GAMESCOPE_WAYLAND_DISPLAY=%s\n", gs_disp);
    }
    if (!wl.display) wl.display = wl_display_connect(NULL);
    if (!wl.display) {
        init_headless_test_monitors();
        mon_publish();
        tt_log("no Wayland compositor (WAYLAND_DISPLAY unset?) - windows will be headless\n");
        return;
    }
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
    if (!wl.compositor || !wl.wm_base || !wl.shm || !wl.subcompositor) { mon_publish(); tt_log("compositor lacks core globals (xdg_wm_base/wl_shm)\n"); return; }
    wl.repeat_fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    wl.wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    wl.cb_queue = wl_display_create_queue(wl.display);
    if (wl.cb_queue) {
        wl.cb_display = (struct wl_display *)wl_proxy_create_wrapper(wl.display);
        if (wl.cb_display) wl_proxy_set_queue((struct wl_proxy *)wl.cb_display, wl.cb_queue);
    }
    if (pw.mgr) {
        pw.queue = wl_display_create_queue(wl.display);
        pw.wrapper = (struct wl_display *)wl_proxy_create_wrapper(wl.display);
        wl_proxy_set_queue((struct wl_proxy *)pw.wrapper, pw.queue);
    }
    const char *tear = getenv("TITANIA_ALLOW_TEARING");
    wl.allow_tearing = wl.tearing_mgr && tear && *tear && strcmp(tear, "0") != 0;
    wl.ok = true;
    /* Windows code assumes the primary monitor is the first one (monitors[] holds stable heap pointers so listener user_data stays valid) */
    for (int i = 1; i < wl.nmonitors; i++) if (wl.monitors[i]->primary) {
        std::swap(wl.monitors[0], wl.monitors[i]);
        std::swap(wl.xdg_outputs[0], wl.xdg_outputs[i]);
        std::swap(wl.cm_outputs[0], wl.cm_outputs[i]);
        std::swap(wl.output_names[0], wl.output_names[i]);
        break;
    }
    mon_publish();
    TT_TRACE("wayland: %d outputs (primary %s%s), deco=%d viewporter=%d fscale=%d relptr=%d constraints=%d cursor-shape=%d tearing=%d color-mgmt=%d pointer-warp=%d content-type=%d shortcuts-inhibit=%d toplevel-icon=%d (sizes:%zu) dialog=%d layer-shell=%d\n",
             wl.nmonitors, wl.nmonitors ? wl.monitors[0]->name : "(none)", wl.kde_order ? " via kde_output_order_v1" : "", !!wl.deco_mgr, !!wl.viewporter, !!wl.fscale_mgr,
             !!wl.relptr_mgr, !!wl.constraints, !!wl.cursor_mgr, !!wl.tearing_mgr, !!wl.color_mgr, !!pw.mgr, !!ct.mgr, !!ks.mgr, !!ti_icon.mgr, ti_icon.sizes.size(), !!dlg.mgr, !!wl.layer_shell);
    /* no event thread: nothing would dispatch a configure, every window would wait for one for good */
    if (int e = pthread_create(&wl.thread, NULL, event_thread, NULL)) { tt_log("wayland: no event thread (%s): windows stay off the compositor\n", strerror(e)); wl.ok = false; }
}
bool tt_wl_available(void) { pthread_once(&init_once, wl_init); return wl.ok; }

void tt_wl::sync_idle_inhibit_locked(void)
{
    if (!wl.idle_mgr) return;
    if (!wl.want_idle_inhibit) {
        if (wl.idle_inhibitor) {
            zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor);
            wl.idle_inhibitor = NULL;
            wl.inhibit_surface = NULL;
            wl_mark_flush();
        }
        return;
    }
    struct wl_surface *target = (wl.keyboard_focus && wl.keyboard_focus->shown && wl.keyboard_focus->surface) ? wl.keyboard_focus->surface : NULL;
    if (!target) {
        for (struct tt_wl_window *w : wl.toplevels) {
            if (w && w->shown && w->surface) { target = w->surface; break; }
        }
    }
    if (wl.idle_inhibitor && wl.inhibit_surface == target) return;
    if (wl.idle_inhibitor) {
        zwp_idle_inhibitor_v1_destroy(wl.idle_inhibitor);
        wl.idle_inhibitor = NULL;
        wl.inhibit_surface = NULL;
        wl_mark_flush();
    }
    if (target) {
        wl.idle_inhibitor = zwp_idle_inhibit_manager_v1_create_inhibitor(wl.idle_mgr, target);
        wl.inhibit_surface = wl.idle_inhibitor ? target : NULL;
        if (wl.idle_inhibitor) wl_mark_flush();
    }
}

void tt_wl_idle_inhibit(bool on)
{
    if (!tt_wl_available()) return;
    tt_wl_lock();
    wl.want_idle_inhibit = on;
    sync_idle_inhibit_locked();
    tt_wl_unlock();
    flush();
}

void *tt_wl_display(void)
{
    if (!tt_wl_available()) return NULL;
    __atomic_store_n(&wl_display_shared, 1u, __ATOMIC_RELEASE);
    return wl.display;
}

/* Test hook (TITANIA_TEST_HOOKS=1): H15A-7 pace_commit & pres_request NULL feedback guards. */
int tt_wl_h15a_disconnect_test(HWND h)
{
    tt_window *w = tt_window_get(h);
    struct tt_wl_window *ww = w ? __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) : NULL;
    if (!ww || !ww->surface) return 0;
    int ok = 1;
    tt_wl_lock();
    tt_wl_h15a_fail_proxy = true;
    struct wp_presentation *saved_pres = wl.presentation;
    if (!wl.presentation) wl.presentation = (struct wp_presentation *)(uintptr_t)0x1;
    pres_req *saved_fb = ww->fb_main;
    ww->fb_main = NULL;
    pres_request(ww, false);
    if (ww->fb_main != NULL) ok = 0;
    ww->fb_main = saved_fb;

    int before_wait = ww->pace_waiting;
    int32_t before_out = ww->pace.outstanding;
    struct wp_fifo_v1 *saved_fifo = ww->fifo;
    bool saved_track = wl.pace_track;
    wl.pace_track = true;
    if (!ww->fifo) ww->fifo = (struct wp_fifo_v1 *)(uintptr_t)0x1;
    bool pc = pace_commit(ww);
    if (pc || ww->pace_waiting != before_wait || ww->pace.outstanding != before_out) ok = 0;
    ww->fifo = saved_fifo;
    wl.pace_track = saved_track;
    wl.presentation = saved_pres;
    tt_wl_h15a_fail_proxy = false;
    tt_wl_unlock();
    return ok;
}

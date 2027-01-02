/* gdi_dc.cpp: device contexts, attributes, coordinates, device capabilities, drawing views and the span painter, SelectObject (split from gdi.cpp) */
#include "gdi_internal.h"
#include "nt_io.h"
#include "util/dib.h"
#include "util/tls_pointer.h"
#include "util/try_alloc.h"
#include <cmath>
#include <cstddef>
#include <new>
#include <unordered_map>

static std::vector<std::pair<HDC, tt_page_metrics>> dc_ref_print_metrics;
static const tt_page_metrics *dc_ref_print_find(HDC h)
{
    const auto *p = dc_ref_print_metrics.data();
    for (size_t i = 0, n = dc_ref_print_metrics.size(); i < n; i++)
        if (p[i].first == h) return &p[i].second;
    return nullptr;
}
static void dc_ref_print_set(HDC h, tt_page_metrics m)
{
    for (auto &kv : dc_ref_print_metrics)
        if (kv.first == h) { kv.second = m; return; }
    if (tt::try_vec_grow(dc_ref_print_metrics, dc_ref_print_metrics.size() + 1u))
        dc_ref_print_metrics.emplace_back(h, m);
}
static void dc_ref_print_erase(HDC h)
{
    for (size_t i = 0, n = dc_ref_print_metrics.size(); i < n; i++) {
        if (dc_ref_print_metrics[i].first == h) {
            dc_ref_print_metrics[i] = dc_ref_print_metrics.back();
            dc_ref_print_metrics.pop_back();
            return;
        }
    }
}
static std::unordered_map<const gdi_dc *, std::vector<gdi_path>> dc_saved_paths;
gdi_dc *tt_gdi::win_dc_head = nullptr;
extern "C" {
uint32_t tt_gdi_held_dirty = 0;
bool tt_gdi_is_own_dc(HDC h);
}
RECT tt_user_monitor_rect(int i);   /* user32.cpp */
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static inline __attribute__((always_inline)) TT_NOSP bool poke_pt(POINT *p, POINT v) { return tt_poke(&p->x, v.x) && tt_poke(&p->y, v.y); }
static inline TT_NOSP bool poke_sz(SIZE *p, SIZE v) { return tt_poke(&p->cx, v.cx) && tt_poke(&p->cy, v.cy); }

/* ------------------------------------------------------------------ device contexts */

static gdi_bitmap *screen_surface;
static gdi_bitmap *get_screen_surface()
{
    if (!screen_surface) {
        tt_monitor *m = tt_wl_monitor(0);
        int ew = __atomic_load_n(&m->emu_w, __ATOMIC_RELAXED), eh = __atomic_load_n(&m->emu_h, __ATOMIC_RELAXED);
        int w = ew ? ew : m->logical_w, h = eh ? eh : m->logical_h;
        screen_surface = new_bitmap(w > 0 ? w : 1920, h > 0 ? h : 1080, 32);
        if (!screen_surface) screen_surface = new_bitmap(1, 1, 32);
        screen_surface->stock = true;
    }
    return screen_surface;
}
extern "C" WINAPI bool tt_gdi_icm_has_entries(void);
extern "C" WINAPI bool tt_mf_has_mapper_flags(void);

static WINAPI void state_init(gdi_dcstate &s);
static void reset_memdc_in_place(gdi_dc *dc)
{
    dc->type = G_MEMDC;
    dc->stock = false;
    dc->selected = 0;
    dc->doomed = false;
    dc->kind = 0;
    dc->hwnd = nullptr;
    dc->whole_window = false;
    dc->desktop = false;
    dc->monitor = 0;
    dc->surface = default_bitmap;
    dc->origin = {};
    dc->vis = { 0, 0, default_bitmap->w, default_bitmap->h };
    state_init(dc->s);
    dc->path.open = dc->path.closed = dc->path.widened = dc->path.use_fig_start = false;
    dc->path.new_fig = true;
    dc->path.fx = dc->path.fy = 0;
    dc->bounds = {};
    dc->track_bounds = false;
    dc->dirty = {};
    dc->has_dirty = false;
    dc->owner_thread = 0;
    dc->in_paint = false;
    dc->playing = 0;
    dc->owner_kind = 0;
    static const int16_t def_cadj[12] = { 24, 0, 0, 10000, 10000, 10000, 0, 10000, 0, 0, 0, 0 };
    memcpy(dc->color_adj, def_cadj, sizeof def_cadj);
}

/* Per-thread pool of recycled G_MEMDC objects and (optional) exclusively-owned handle slots.
 * Pure POD in .tbss (zero TLS guard/atexit overhead); explicitly drained by tt_gdi_thread_exit(). */
static __thread bool dc_pool_used;
struct dc_tls_pool {
    struct entry { gdi_dc *dc; uint32_t slot; int stripe; };
    entry items[2];
    int n;
    gdi_dc *win_dcs[2];
    int nwin;
    bool pop_with_slot(gdi_dc **out_dc, uint32_t *out_slot, int *out_stripe)
    {
        for (int i = n - 1; i >= 0; i--) {
            if (items[i].slot != 0u) {
                *out_dc = items[i].dc;
                *out_slot = items[i].slot;
                *out_stripe = items[i].stripe;
                items[i] = items[--n];
                return true;
            }
        }
        return false;
    }
    gdi_dc *alloc_slow()
    {
        for (int i = n - 1; i >= 0; i--) {
            if (items[i].slot == 0u) {
                gdi_dc *dc = items[i].dc;
                items[i] = items[--n];
                reset_memdc_in_place(dc);
                return dc;
            }
        }
        gdi_dc *dc = new (std::nothrow) gdi_dc();
        if (!dc) return nullptr;
        dc->type = G_MEMDC;
        dc->kind = 0;
        state_init(dc->s);
        dc->surface = default_bitmap;
        dc->vis = { 0, 0, default_bitmap->w, default_bitmap->h };
        return dc;
    }
    bool can_push() const { return n < 2; }
    void push_with_slot(gdi_dc *dc, uint32_t slot, int stripe) { items[n++] = { dc, slot, stripe }; dc_pool_used = true; }
    void free_dc_no_slot(gdi_dc *dc)
    {
        if (!dc) return;
        if (n < 2 && dc->saved.empty() && dc->path.x.empty() && dc->path.y.empty() && dc->path.type.empty()) {
            items[n++] = { dc, 0u, -1 };
            dc_pool_used = true;
        } else delete dc;
    }
    void drain()
    {
        if (!n && !nwin) return;
        gdi_lock_hold g;
        for (int i = 0; i < n; i++) {
            if (items[i].slot != 0u) gdi_return_cached_slot_locked(items[i].slot, items[i].stripe);
            delete items[i].dc;
        }
        n = 0;
        for (int i = 0; i < nwin; i++) {
            if (win_dcs[i]->visrgn) { pixman_region32_fini(win_dcs[i]->visrgn); delete win_dcs[i]->visrgn; }
            delete win_dcs[i];
        }
        nwin = 0;
    }
};
static __thread dc_tls_pool g_dc_pool;
void tt_gdi_thread_exit(void) { if (dc_pool_used) g_dc_pool.drain(); }

static WINAPI void state_init(gdi_dcstate &s)
{
    ensure_stock();
    s = gdi_dcstate();
    /* Default pen/brush/font/palette/bitmap are immortal stock objects: no refcount needed. */
    s.pen = stock[7]; s.brush = stock[0]; s.font = stock[13]; s.palette = stock[15]; s.bitmap = stock[21];
}
static void state_release(gdi_dcstate &s)
{
    for (HGDIOBJ h : { s.pen, s.brush, s.font, s.palette })
        if (((uint32_t)(uintptr_t)h & 0x00800000u) == 0u) deselect(gdi_get_locked(h));
    if (s.clip) { delete s.clip; s.clip = nullptr; }
    if (s.meta) { delete s.meta; s.meta = nullptr; }
}
static bool dc_saved_has_bitmap(const gdi_dc *dc, HGDIOBJ h)
{
    for (const gdi_dcstate &s : dc->saved)
        if (s.bitmap == h) return true;
    return false;
}
static void release_saved_bitmap(gdi_dc *dc, HGDIOBJ h, gdi_late_bits *late)
{
    if (dc->kind != 0 || ((uint32_t)(uintptr_t)h & 0x00800000u) != 0u) return;
    if (auto *b = static_cast<gdi_bitmap *>(gdi_get_locked(h, G_BITMAP))) {
        if (b->in_dc == dc && dc->surface != b && !dc_saved_has_bitmap(dc, h))
            b->in_dc = nullptr;
        deselect(b, late);
    }
}
gdi_region *tt_gdi::region_copy(const gdi_region *r)
{
    if (!r) return nullptr;
    gdi_region *c = new (std::nothrow) gdi_region();
    if (!c) return nullptr;
    c->type = G_REGION;
    pixman_region32_copy(&c->r, &r->r);
    return c;   /* not in the handle table: owned by the DC state */
}
static void set_vis(gdi_dc *dc)
{
    if (dc->kind == 0) dc->vis = { 0, 0, dc->surface ? dc->surface->w : 1, dc->surface ? dc->surface->h : 1 };
}
/* Per-thread recycled kind==1 window DCs (in g_dc_pool): keeps dc->visrgn allocated and L1-hot
 * on the owning thread without cross-core cache-line migration or heap alloc/free under gdi_lock. */
static void reset_windc_in_place(gdi_dc *dc)
{
    dc->type = G_DC;
    dc->stock = false;
    dc->selected = 0;
    dc->doomed = false;
    dc->fast_mu = 0;
    dc->handle = nullptr;
    dc->kind = 1;
    dc->hwnd = nullptr;
    dc->whole_window = false;
    dc->desktop = false;
    dc->monitor = 0;
    dc->surface = nullptr;
    dc->origin = {};
    dc->vis = {};
    state_init(dc->s);
    dc->path.open = dc->path.closed = dc->path.widened = dc->path.use_fig_start = false;
    dc->path.new_fig = true;
    dc->path.fx = dc->path.fy = 0;
    dc->bounds = {};
    dc->track_bounds = false;
    dc->dirty = {};
    dc->has_dirty = false;
    dc->dcex_rgn = nullptr;
    dc->dcex_flags = 0;
    dc->owner_thread = 0;
    dc->in_paint = false;
    dc->clear_paint_rgn();
    dc->mf = nullptr;
    dc->print = nullptr;
    dc->playing = 0;
    static const int16_t def_cadj[12] = { 24, 0, 0, 10000, 10000, 10000, 0, 10000, 0, 0, 0, 0 };
    memcpy(dc->color_adj, def_cadj, sizeof def_cadj);
    dc->owner_kind = 0;
}

gdi_dc *tt_gdi::new_dc(int kind)
{
    gdi_dc *dc = nullptr;
    if (kind == 1 && dc_pool_used && g_dc_pool.nwin > 0) {
        dc = g_dc_pool.win_dcs[--g_dc_pool.nwin];
        dc->win_dc_next = nullptr;
        dc->win_dc_prev = nullptr;
        reset_windc_in_place(dc);
    } else {
        dc = new (std::nothrow) gdi_dc();
        if (!dc) return nullptr;
        dc->type = kind == 0 ? G_MEMDC : kind == 4 ? G_ENHMETADC : kind == 5 ? G_METADC : G_DC;
        dc->kind = kind;
        state_init(dc->s);
    }
    if (kind == 1) {
        dc->win_dc_next = win_dc_head;
        if (win_dc_head) win_dc_head->win_dc_prev = dc;
        __atomic_store_n(&win_dc_head, dc, __ATOMIC_RELEASE);
        dc->in_win_dcs = true;
    }
    return dc;
}
static WINAPI __attribute__((noinline, cold)) HDC create_compatible_dc_slow(HDC ref, gdi_dc *cached_dc, uint32_t cached_slot, int cached_stripe)
{
    if (cached_dc) {
        /* Writer active: return cached slot under gdi_lock and allocate normally. */
        gdi_lock_hold g;
        gdi_return_cached_slot_locked(cached_slot, cached_stripe);
        reset_memdc_in_place(cached_dc);
        HDC h = (HDC)gdi_add_locked(cached_dc);
        if (!h) { delete cached_dc; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        return h;
    }
    gdi_dc *dc = g_dc_pool.alloc_slow();
    if (!dc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    HDC h = nullptr;
    {
        gdi_lock_hold g;
        gdi_dc *rdc = ref ? gdi_get_dc_locked(ref) : nullptr;
        if (ref && (!rdc || rdc->type == G_METADC)) goto fail_locked;
        if (rdc) dc->monitor = rdc->monitor;
        h = (HDC)gdi_add_locked(dc);
        if (!h) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            goto fail_locked;
        }
        if (rdc) {
            if (rdc->print) dc_ref_print_set(h, rdc->print->m);
            else if (!dc_ref_print_metrics.empty()) {
                if (const tt_page_metrics *pm = dc_ref_print_find(ref)) dc_ref_print_set(h, *pm);
            }
        }
        return h;
    fail_locked:;
    }
    g_dc_pool.free_dc_no_slot(dc);
    return nullptr;
}
static WINAPI TT_NOSP HDC tt_CreateCompatibleDC(HDC ref)
{
    tt_tls_pointer_check();
    ensure_stock();
    /* Lock-free parallel path when ref == NULL and this thread has a cached (dc, slot) pair. */
    if (!ref) {
        gdi_dc *dc = nullptr;
        uint32_t slot = 0;
        int prev_stripe = -1;
        if (g_dc_pool.pop_with_slot(&dc, &slot, &prev_stripe)) {
            {
                gdi_shared_guard_ms sg;
                if (__builtin_expect((bool)sg, 1)) {
                    gdi_obj_fast_lock(dc);
                    reset_memdc_in_place(dc);
                    HDC h = (HDC)gdi_add_memdc_shared(dc, slot, sg.stripe);
                    gdi_obj_fast_unlock(dc);
                    return h;
                }
            }
            return create_compatible_dc_slow(nullptr, dc, slot, prev_stripe);
        }
    }
    return create_compatible_dc_slow(ref, nullptr, 0u, -1);
}
HDC tt_gdi::screen_dc(int kind, int monitor)
{
    gdi_guard g;
    gdi_dc *dc = new_dc(kind);
    if (!dc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    dc->monitor = monitor;
    dc->surface = get_screen_surface();
    dc->vis = { 0, 0, dc->surface->w, dc->surface->h };
    return (HDC)gdi_add(dc);
}
static bool is_display_prefix(LPCWSTR s)
{
    if (!s) return false;
    tt::U8 n(s);
    return n.c_str() && !strncasecmp(n.c_str(), "\\\\.\\DISPLAY", 11);
}
static bool display_name(LPCWSTR s)
{
    if (!s) return false;
    tt::U8 n(s);
    return n.c_str() && (!strcasecmp(n.c_str(), "DISPLAY") || !strncasecmp(n.c_str(), "\\\\.\\DISPLAY", 11));
}
/* "\\.\DISPLAYn": that monitor (-1 when there is no such display), anything else the primary */
static int display_monitor(LPCWSTR s)
{
    if (!s) return 0;
    tt::U8 n(s);
    if (!n.c_str() || strncasecmp(n.c_str(), "\\\\.\\DISPLAY", 11)) return 0;
    for (int i = 0; i < tt_wl_monitor_count(); i++) {
        tt::U8 d(tt_wl_monitor(i)->device);
        if (d.c_str() && !strcasecmp(d.c_str(), n.c_str())) return i;
    }
    return -1;
}
void tt_gdi::print_set_vis(gdi_dc *dc)
{
    dc->origin = { dc->print->m.off_x, dc->print->m.off_y };
    dc->vis = { 0, 0, dc->print->m.res_w, dc->print->m.res_h };
    if (dc->handle) dc_fast_publish(dc);
}
extern void tt_user_ensure_gui_thread(void);
static WINAPI HDC create_dc(LPCWSTR driver, LPCWSTR device, const void *dm, bool wide, bool ic = false)
{
    if (__builtin_expect(tt_thread_has_teb(), 1)) {
        tt_thread *me = tt_current();
        if (__builtin_expect(me != nullptr && !__atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE), 0))
            tt_user_ensure_gui_thread();
    }
    if (!driver && !device) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    bool drv_disp = driver && display_name(driver);
    bool dev_disp_pfx = device && is_display_prefix(device);
    bool display = drv_disp || (!driver && dev_disp_pfx);
    if (display) {
        /* a named display's DC reports that display's caps (resolution, VREFRESH) */
        int mon = display_monitor(dev_disp_pfx ? device : driver);
        if (mon < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        return screen_dc(ic ? 3 : 2, mon);
    }
    /* a printer: CreateDC("WINSPOOL", name, NULL, dm), CreateDC(NULL, name, ...) or CreateDC(name, NULL, ...) */
    const WCHAR *name = device && *device ? device : driver;
    /* Windows printer names never use a drive prefix (e.g. "Z:\...") or non-UNC backslashes;
     * reject immediately without blocking on CUPS discovery. */
    bool bad_printer_name = !name || !*name;
    if (!bad_printer_name) {
        bool unc = name[0] == u'\\' && name[1] == u'\\';
        for (const WCHAR *q = name; *q; q++) {
            if (*q == u':' || (*q == u'\\' && !unc)) { bad_printer_name = true; break; }
        }
    }
    if (bad_printer_name) { tt_set_last_error(1801 /* ERROR_INVALID_PRINTER_NAME */); return nullptr; }
    tt_printer_desc pd;
    gdi_print *p = new (std::nothrow) gdi_print();
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!tt_printer_find(name, &pd) || !tt_printer_devmode(name, dm, wide, &p->dm)) { delete p; tt_set_last_error(1801 /* ERROR_INVALID_PRINTER_NAME */); return nullptr; }
    p->printer = pd.name;
    tt_devmode_metrics(&p->dm, &p->m);
    if (!(p->idle = new_bitmap(1, 1, 32))) { delete p; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    gdi_guard g;
    gdi_dc *dc = new_dc(ic ? 3 : 6);
    if (!dc) { destroy(p->idle); delete p; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    dc->print = p;
    dc->surface = p->idle;
    print_set_vis(dc);
    return (HDC)gdi_add(dc);
}
static WINAPI HDC tt_CreateDCW(LPCWSTR driver, LPCWSTR device, LPCWSTR out, const void *dm) { (void)out; return create_dc(driver, device, dm, true); }
static WINAPI HDC tt_CreateDCA(LPCSTR driver, LPCSTR device, LPCSTR out, const void *dm)
{
    (void)out;
    tt::A16 a(driver), b(device);
    if ((driver && !a.c_str()) || (device && !b.c_str())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return create_dc(driver ? a.c_str() : nullptr, device ? b.c_str() : nullptr, dm, false);
}
static WINAPI HDC tt_CreateICW(LPCWSTR driver, LPCWSTR device, LPCWSTR out, const void *dm) { (void)out; return create_dc(driver, device, dm, true, true); }
static WINAPI HDC tt_CreateICA(LPCSTR driver, LPCSTR device, LPCSTR out, const void *dm)
{
    (void)out;
    tt::A16 a(driver), b(device);
    if ((driver && !a.c_str()) || (device && !b.c_str())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return create_dc(driver ? a.c_str() : nullptr, device ? b.c_str() : nullptr, dm, false, true);
}
extern "C" bool tt_gdi_get_virtual_resolution(HDC hdc, DWORD *horz_res, DWORD *vert_res, DWORD *horz_size, DWORD *vert_size);
void tt_mf_discard(gdi_dc *dc);
/* Lock-free seqlock cache for hot read-only DC state & current-object getters (0 locks, 0 XMM6-15 spills on hit).
 * All writes to these fields happen under gdi_lock; dc_free() invalidates the slot. */
enum {
    DC_FAST_TEXT = 0, DC_FAST_BK, DC_FAST_BKMODE, DC_FAST_ROP2, DC_FAST_POLYFILL,
    DC_FAST_STRETCH, DC_FAST_TEXTALIGN, DC_FAST_GRAPHICS, DC_FAST_MAPMODE,
    DC_FAST_DC_BRUSH, DC_FAST_DC_PEN, DC_FAST_ORG_X, DC_FAST_ORG_Y,
    DC_FAST_COUNT,
};
enum { DC_OBJ_PEN = 0, DC_OBJ_BRUSH, DC_OBJ_FONT, DC_OBJ_PAL, DC_OBJ_BITMAP, DC_OBJ_COUNT };
struct alignas(64) dc_fast_slot {
    uint32_t seq;
    uint32_t handle;
    int type;
    uint8_t fast_caps_ok;
    uint32_t vals[DC_FAST_COUNT];
    HGDIOBJ objs[DC_OBJ_COUNT];
};
static dc_fast_slot g_dc_fast[DC_FAST_SLOTS];
dc_blt_slot tt_gdi::g_dc_blt[DC_FAST_SLOTS];

static inline __attribute__((always_inline)) bool is_fast_blt_dc(const gdi_dc *dc)
{
    const gdi_bitmap *b = dc->surface;
    return dc->kind == 0 && dc->type == G_MEMDC && !dc->mf && !dc->track_bounds &&
           !dc->visrgn && !dc->s.clip && !dc->s.meta &&
           dc->origin.x == 0 && dc->origin.y == 0 &&
           !(dc->s.layout & 1u) && dc->s.mapmode == 1 &&
           dc->s.wnd_org.x == 0 && dc->s.wnd_org.y == 0 &&
           dc->s.vp_org.x == 0 && dc->s.vp_org.y == 0 &&
           dc->s.wnd_ext.cx == 1 && dc->s.wnd_ext.cy == 1 &&
           dc->s.vp_ext.cx == 1 && dc->s.vp_ext.cy == 1 &&
           dc->s.world.m11 == 1.0 && dc->s.world.m22 == 1.0 &&
           dc->s.world.m12 == 0.0 && dc->s.world.m21 == 0.0 &&
           dc->s.world.dx == 0.0 && dc->s.world.dy == 0.0 &&
           b && b->handle && !b->window_surface && !b->kmt &&
           b->bpp == 32 && (!b->bitfields || std_bgra_masks(b->masks)) && !(b->pitch & 3) &&
           b->top != nullptr && b->w > 0 && b->h > 0 &&
           dc->vis.left == 0 && dc->vis.top == 0 &&
           dc->vis.right == b->w && dc->vis.bottom == b->h;
}

static inline __attribute__((always_inline)) uint32_t seqlock_write_begin(uint32_t *seqp)
{
    uint32_t s = __atomic_load_n(seqp, __ATOMIC_RELAXED);
    for (;;) {
        if (s & 1u) { __builtin_ia32_pause(); s = __atomic_load_n(seqp, __ATOMIC_RELAXED); continue; }
        if (__atomic_compare_exchange_n(seqp, &s, s + 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            __atomic_thread_fence(__ATOMIC_RELEASE);
            return s;
        }
    }
}

static WINAPI TT_NOSP __attribute__((noinline, cold)) uint8_t dc_fast_caps_slow(HDC h)
{
    const auto *p = dc_ref_print_metrics.data();
    for (size_t i = 0, n = dc_ref_print_metrics.size(); i < n; i++)
        if (p[i].first == h) return 0u;
    return 1u;
}
WINAPI TT_NOSP void tt_gdi::dc_fast_publish(const gdi_dc *dc)
{
    if (!dc || !dc->handle) return;
    uint32_t v = (uint32_t)(uintptr_t)dc->handle;
    uint32_t idx = v & (DC_FAST_SLOTS - 1u);
    dc_fast_slot &s = g_dc_fast[idx];
    uint8_t caps_ok = (!dc->print && dc->type != G_METADC)
        ? (__builtin_expect(dc_ref_print_metrics.empty(), 1) ? 1u : dc_fast_caps_slow((HDC)dc->handle))
        : 0u;
    uint32_t seq = seqlock_write_begin(&s.seq);
    __atomic_store_n(&s.handle, v, __ATOMIC_RELAXED);
    __atomic_store_n(&s.type, dc->type, __ATOMIC_RELAXED);
    __atomic_store_n(&s.fast_caps_ok, caps_ok, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_TEXT], (uint32_t)dc->s.text, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_BK], (uint32_t)dc->s.bk, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_BKMODE], (uint32_t)dc->s.bkmode, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_ROP2], (uint32_t)dc->s.rop2, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_POLYFILL], (uint32_t)dc->s.polyfill, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_STRETCH], (uint32_t)dc->s.stretch, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_TEXTALIGN], (uint32_t)dc->s.textalign, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_GRAPHICS], (uint32_t)dc->s.graphics, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_MAPMODE], (uint32_t)dc->s.mapmode, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_DC_BRUSH], (uint32_t)dc->s.dc_brush, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_DC_PEN], (uint32_t)dc->s.dc_pen, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_ORG_X], (uint32_t)dc->origin.x, __ATOMIC_RELAXED);
    __atomic_store_n(&s.vals[DC_FAST_ORG_Y], (uint32_t)dc->origin.y, __ATOMIC_RELAXED);
    __atomic_store_n(&s.objs[DC_OBJ_PEN], dc->s.pen, __ATOMIC_RELAXED);
    __atomic_store_n(&s.objs[DC_OBJ_BRUSH], dc->s.brush, __ATOMIC_RELAXED);
    __atomic_store_n(&s.objs[DC_OBJ_FONT], dc->s.font, __ATOMIC_RELAXED);
    __atomic_store_n(&s.objs[DC_OBJ_PAL], dc->s.palette, __ATOMIC_RELAXED);
    __atomic_store_n(&s.objs[DC_OBJ_BITMAP], dc->s.bitmap, __ATOMIC_RELAXED);
    __atomic_store_n(&s.seq, seq + 2u, __ATOMIC_RELEASE);

    dc_blt_slot &bs = g_dc_blt[idx];
    if (is_fast_blt_dc(dc)) {
        const gdi_bitmap *b = dc->surface;
        uint32_t bseq = seqlock_write_begin(&bs.seq);
        __atomic_store_n(&bs.handle, v, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.top, b->top, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.pitch, (int32_t)b->pitch, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.w, (int32_t)b->w, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.h, (int32_t)b->h, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.bmp_handle, (uint32_t)(uintptr_t)b->handle, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.seq, bseq + 2u, __ATOMIC_RELEASE);
    } else if (__atomic_load_n(&bs.handle, __ATOMIC_RELAXED) == v) {
        uint32_t bseq = seqlock_write_begin(&bs.seq);
        if (__atomic_load_n(&bs.handle, __ATOMIC_RELAXED) == v)
            __atomic_store_n(&bs.handle, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.seq, bseq + 2u, __ATOMIC_RELEASE);
    }
}
static WINAPI void dc_fast_invalidate(HGDIOBJ h)
{
    uint32_t v = (uint32_t)(uintptr_t)h;
    if (!v) return;
    uint32_t idx = v & (DC_FAST_SLOTS - 1u);
    dc_fast_slot &s = g_dc_fast[idx];
    if (__atomic_load_n(&s.handle, __ATOMIC_RELAXED) == v) {
        uint32_t seq = seqlock_write_begin(&s.seq);
        if (__atomic_load_n(&s.handle, __ATOMIC_RELAXED) == v)
            __atomic_store_n(&s.handle, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&s.seq, seq + 2u, __ATOMIC_RELEASE);
    }
    dc_blt_slot &bs = g_dc_blt[idx];
    if (__atomic_load_n(&bs.handle, __ATOMIC_RELAXED) == v) {
        uint32_t bseq = seqlock_write_begin(&bs.seq);
        if (__atomic_load_n(&bs.handle, __ATOMIC_RELAXED) == v)
            __atomic_store_n(&bs.handle, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.seq, bseq + 2u, __ATOMIC_RELEASE);
    }
}
static WINAPI __attribute__((noinline, cold)) uint32_t dc_get_state_slow(HDC h, int field, uint32_t def, bool reject_metadc)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) {
        if (field == DC_FAST_MAPMODE) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return def;
    }
    dc_fast_publish(dc);
    if (reject_metadc && dc->type == G_METADC) return def;
    switch (field) {
    case DC_FAST_TEXT:      return (uint32_t)dc->s.text;
    case DC_FAST_BK:        return (uint32_t)dc->s.bk;
    case DC_FAST_BKMODE:    return (uint32_t)dc->s.bkmode;
    case DC_FAST_ROP2:      return (uint32_t)dc->s.rop2;
    case DC_FAST_POLYFILL:  return (uint32_t)dc->s.polyfill;
    case DC_FAST_STRETCH:   return (uint32_t)dc->s.stretch;
    case DC_FAST_TEXTALIGN: return (uint32_t)dc->s.textalign;
    case DC_FAST_GRAPHICS:  return (uint32_t)dc->s.graphics;
    case DC_FAST_MAPMODE:   return (uint32_t)dc->s.mapmode;
    case DC_FAST_DC_BRUSH:  return (uint32_t)dc->s.dc_brush;
    case DC_FAST_DC_PEN:    return (uint32_t)dc->s.dc_pen;
    default:                return def;
    }
}
static inline __attribute__((always_inline)) uint32_t dc_get_state_fast(HDC h, int field, uint32_t def, bool reject_metadc)
{
    uint32_t v = (uint32_t)(uintptr_t)h;
    if (__builtin_expect(!v, 0))
        return field == DC_FAST_MAPMODE ? dc_get_state_slow(h, field, def, reject_metadc) : def;
    const dc_fast_slot &s = g_dc_fast[v & (DC_FAST_SLOTS - 1u)];
    uint32_t seq1 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!(seq1 & 1u) && __atomic_load_n(&s.handle, __ATOMIC_RELAXED) == v, 1)) {
        int type = __atomic_load_n(&s.type, __ATOMIC_RELAXED);
        uint32_t val = __atomic_load_n(&s.vals[field], __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__builtin_expect(__atomic_load_n(&s.seq, __ATOMIC_RELAXED) == seq1, 1))
            return (reject_metadc && type == G_METADC) ? def : val;
    }
    return dc_get_state_slow(h, field, def, reject_metadc);
}

/* Multi-slot companion to gdi_late_bits: zero heap allocs for 0-1 bitmaps, uncapped off-lock
 * teardown when DeleteDC/RestoreDC releases multiple doomed bitmaps (or printer page + idle). */
struct dc_late_bits {
    gdi_late_bits first;
    struct node { gdi_late_bits b; node *next; explicit node(node *nx) : next(nx) {} };
    node *extra = nullptr;
    ~dc_late_bits() { while (node *n = extra) { extra = n->next; delete n; } }
    gdi_late_bits *slot()
    {
        if (!first.taken) return &first;
        if (extra && !extra->b.taken) return &extra->b;
        node *n = new (std::nothrow) node(extra);
        if (n) { extra = n; return &n->b; }
        return nullptr;
    }
};

static void dc_detach_locked(gdi_dc *dc, gdi_late_bits *late, bool keep_visrgn = false, dc_late_bits *multi = nullptr)
{
    auto late_slot = [&]() -> gdi_late_bits * { return multi ? multi->slot() : late; };
    if (dc->in_win_dcs) {
        if (dc->win_dc_prev) dc->win_dc_prev->win_dc_next = dc->win_dc_next;
        else __atomic_store_n(&win_dc_head, dc->win_dc_next, __ATOMIC_RELEASE);
        if (dc->win_dc_next) dc->win_dc_next->win_dc_prev = dc->win_dc_prev;
        dc->win_dc_prev = dc->win_dc_next = nullptr;
        dc->in_win_dcs = false;
    }
    dc_fast_invalidate(dc->handle);
    if (!dc_ref_print_metrics.empty() && dc->handle) dc_ref_print_erase((HDC)dc->handle);
    if (!dc_saved_paths.empty()) dc_saved_paths.erase(dc);
    if (dc->mf) tt_mf_discard(dc);
    if (!dc->saved.empty()) {
        while (!dc->saved.empty()) {
            gdi_dcstate s = dc->saved.back();
            dc->saved.pop_back();
            state_release(s);
            release_saved_bitmap(dc, s.bitmap, late_slot());
        }
    }
    if (dc->visrgn) {
        if (keep_visrgn) pixman_region32_clear(dc->visrgn);
        else { pixman_region32_fini(dc->visrgn); delete dc->visrgn; dc->visrgn = nullptr; }
    }
    dc->clear_paint_rgn();
    if (dc->dcex_rgn) { if (gdi_obj *o = gdi_get_locked(dc->dcex_rgn)) destroy(o); dc->dcex_rgn = nullptr; dc->dcex_flags = 0; }
    if (dc->kind == 0 && dc->surface && dc->surface != default_bitmap) { dc->surface->in_dc = nullptr; deselect(dc->surface, late_slot()); }
    if (gdi_print *p = dc->print) {   /* an unfinished document is cancelled */
        if (dc->surface && dc->surface != default_bitmap && dc->surface != p->idle) destroy(dc->surface, late_slot());   /* the page */
        if (p->idle) destroy(p->idle, late_slot());
        p->idle = nullptr;
        dc->surface = default_bitmap;
        if (p->busy) p->orphan = true;
        else { if (p->job) tt_print_job_abort(p->job); delete p; }
        dc->print = nullptr;
    }
    state_release(dc->s);
    destroy_unlink_locked(dc);
}
void tt_gdi::dc_free(gdi_dc *dc, gdi_late_bits *late)
{
    bool recycle = dc->kind == 1 && g_dc_pool.nwin < 2 &&
                   !dc->mf && !dc->print && dc->saved.capacity() == 0 &&
                   dc->path.x.capacity() == 0 && dc->path.y.capacity() == 0 && dc->path.type.capacity() == 0;
    dc_detach_locked(dc, late, recycle);
    if (recycle) {
        g_dc_pool.win_dcs[g_dc_pool.nwin++] = dc;
        dc_pool_used = true;
        return;
    }
    delete dc;
}
/* for metafile.cpp: recording DCs (kind 4 enhanced, 5 Windows metafile) draw nowhere */
gdi_dc *gdi_new_metadc(bool emf)
{
    gdi_dc *dc = new_dc(emf ? 4 : 5);
    if (!dc) return nullptr;
    dc->surface = default_bitmap;
    if (emf) {
        tt_monitor *m = tt_wl_monitor(0);
        int ew = __atomic_load_n(&m->emu_w, __ATOMIC_RELAXED), eh = __atomic_load_n(&m->emu_h, __ATOMIC_RELAXED);
        int w = ew ? ew : m->logical_w, h = eh ? eh : m->logical_h;
        dc->vis = { 0, 0, w > 0 ? w : 1920, h > 0 ? h : 1080 };
    } else {
        dc->vis = { 0, 0, 1, 1 };
    }
    return dc;
}
extern "C" void tt_gdi_copy_ref_caps(HDC dst, HDC ref)
{
    gdi_guard g;
    gdi_dc *ddc = gdi_get_dc(dst), *rdc = ref ? gdi_get_dc(ref) : nullptr;
    if (!ddc || !rdc) return;
    ddc->monitor = rdc->monitor;
    if (rdc->print) {
        dc_ref_print_set(dst, rdc->print->m);
        ddc->vis = { 0, 0, rdc->print->m.res_w, rdc->print->m.res_h };
        dc_fast_publish(ddc);
    } else {
        if (const tt_page_metrics *pm = dc_ref_print_find(ref)) {
            tt_page_metrics m = *pm;
            dc_ref_print_set(dst, m);
            ddc->vis = { 0, 0, m.res_w, m.res_h };
            dc_fast_publish(ddc);
        } else {
            tt_monitor *m = tt_wl_monitor(rdc->monitor < tt_wl_monitor_count() ? rdc->monitor : 0);
            int ew = __atomic_load_n(&m->emu_w, __ATOMIC_RELAXED), eh = __atomic_load_n(&m->emu_h, __ATOMIC_RELAXED);
            int w = ew ? ew : m->logical_w, h = eh ? eh : m->logical_h;
            ddc->vis = { 0, 0, w > 0 ? w : 1920, h > 0 ? h : 1080 };
        }
    }
}
void gdi_free_dc(gdi_dc *dc) { dc_free(dc); }
void gdi_destroy_obj(gdi_obj *o) { destroy(o); }
static WINAPI __attribute__((noinline, cold)) BOOL delete_dc_slow(HDC h)
{
    HANDLE fh = (HANDLE)(intptr_t)-1;
    gdi_dc *recycle = nullptr;
    dc_late_bits late;
    {
        gdi_lock_hold g;
        gdi_dc *dc = gdi_get_dc_locked(h);
        if (!dc || dc->type == G_METADC) {
            uint8_t ext = (uint8_t)(((uint32_t)(uintptr_t)h >> 16) & 0x7Fu);
            if (!h || (ext != 0x01u && ext != 0x21u)) tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }   /* (CloseMetaFile ends G_METADC: sweep118; DC-typed invalid handles preserve LastError: S120-GSA-14) */
        if (dc->owner_kind != 0) return TRUE;
        if (dc->mf) fh = tt_mf_detach_fh(dc);
        dc_detach_locked(dc, nullptr, false, &late);
        recycle = dc;
    }
    g_dc_pool.free_dc_no_slot(recycle);
    if (fh != (HANDLE)(intptr_t)-1) tt_mf_close_fh(fh);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_DeleteDC(HDC h)
{
    tt_tls_pointer_check();
    /* Lock-free parallel path for clean memory DCs with only stock objects selected. */
    if (h && g_dc_pool.can_push()) {
        gdi_dc *recycled = nullptr;
        uint32_t slot = 0u;
        int rec_stripe = -1;
        {
            gdi_shared_guard_ms sg;
            if (__builtin_expect((bool)sg && dc_ref_print_metrics.empty() && dc_saved_paths.empty() &&
                                 !tt_gdi_icm_has_entries() && !tt_mf_has_mapper_flags(), 1)) {
                uint32_t v = (uint32_t)(uintptr_t)h;
                uint32_t i = v & 0xFFFFu;
                gdi_obj *o = gdi_get_shared(h, G_MEMDC);
                if (o && gdi_obj_fast_trylock(o)) {
                    gdi_dc *dc = static_cast<gdi_dc *>(o);
                    if (__atomic_load_n(&gdi_slots[i].obj, __ATOMIC_RELAXED) == dc &&
                        dc->handle == (HGDIOBJ)(uintptr_t)v &&
                        dc->type == G_MEMDC && dc->kind == 0 && dc->owner_kind == 0 &&
                        !dc->mf && !dc->print && !dc->in_win_dcs &&
                        !dc->visrgn && !dc->has_paint_rgn && !dc->dcex_rgn &&
                        dc->saved.empty() && dc->s.clip == nullptr && dc->s.meta == nullptr &&
                        dc->surface == default_bitmap &&
                        dc->path.x.empty() && dc->path.y.empty() && dc->path.type.empty() &&
                        (((uint32_t)(uintptr_t)dc->s.pen & 0x00800000u) != 0u) &&
                        (((uint32_t)(uintptr_t)dc->s.brush & 0x00800000u) != 0u) &&
                        (((uint32_t)(uintptr_t)dc->s.font & 0x00800000u) != 0u) &&
                        (((uint32_t)(uintptr_t)dc->s.palette & 0x00800000u) != 0u)) {
                        dc_fast_invalidate(dc->handle);
                        gdi_remove_memdc_shared(dc, i, sg.stripe);
                        recycled = dc;
                        slot = i;
                        rec_stripe = sg.stripe;
                    }
                    gdi_obj_fast_unlock(o);
                }
            }
        }
        if (__builtin_expect(recycled != nullptr, 1)) {
            g_dc_pool.push_with_slot(recycled, slot, rec_stripe);
            return TRUE;
        }
    }
    return delete_dc_slow(h);
}
/* a printer DC takes the new DEVMODE (the printer's defaults where it sets nothing) from the next page on;
 * not during a page (NULL, as on Windows). The DEVMODE is resolved (CUPS) outside the GDI lock */
static WINAPI HDC reset_dc(HDC h, const void *dm, bool wide)
{
    tt_wstr printer;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(h);
        if (!dc) return nullptr;
        gdi_print *p = dc->print;
        if (!p || !dm) return h;
        if (p->in_page) return nullptr;
        printer = p->printer;
    }
    tt_devmodew d;
    if (!tt_printer_devmode(printer.c_str(), dm, wide, &d)) return nullptr;
    tt_page_metrics m;
    tt_devmode_metrics(&d, &m);
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !dc->print) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }   /* deleted meanwhile */
    gdi_print *p = dc->print;
    if (p->in_page) return nullptr;   /* a page started meanwhile */
    p->dm = d; p->m = m;
    print_set_vis(dc);
    return h;
}
static WINAPI HDC tt_ResetDCW(HDC h, const void *dm) { return reset_dc(h, dm, true); }
static WINAPI HDC tt_ResetDCA(HDC h, const void *dm) { return reset_dc(h, dm, false); }

static inline __attribute__((always_inline)) bool path_is_default(const gdi_path &p)
{
    return !p.open && !p.closed && !p.widened && !p.use_fig_start && p.new_fig &&
           p.fx == 0.0 && p.fy == 0.0 && p.x.empty() && p.y.empty() && p.type.empty();
}
static inline __attribute__((always_inline)) void select_ref_fast(HGDIOBJ h)
{
    if (((uint32_t)(uintptr_t)h & 0x00800000u) != 0u) return;
    if (gdi_obj *o = gdi_get_locked_raw(h)) if (!o->stock) o->selected++;
}
static inline __attribute__((always_inline)) bool can_deselect_fast(HGDIOBJ h)
{
    if (((uint32_t)(uintptr_t)h & 0x00800000u) != 0u) return true;
    gdi_obj *o = gdi_get_locked_raw(h);
    return !o || o->stock || !o->doomed || o->selected > 1;
}
static inline __attribute__((always_inline)) void deselect_fast(HGDIOBJ h)
{
    if (((uint32_t)(uintptr_t)h & 0x00800000u) != 0u) return;
    if (gdi_obj *o = gdi_get_locked_raw(h)) if (!o->stock && --o->selected < 0) o->selected = 0;
}
static WINAPI __attribute__((noinline, cold)) int save_dc_locked_slow(gdi_dc *dc)
{
    if (dc->type == G_METADC) { if (dc->mf) tt_mf_int(dc, MF_SAVEDC, 0); return 1; }
    gdi_dcstate c = dc->s;
    c.clip = region_copy(dc->s.clip);
    c.meta = region_copy(dc->s.meta);
    if ((dc->s.clip && !c.clip) || (dc->s.meta && !c.meta) ||
        (dc->saved.size() == dc->saved.capacity() &&
         !dc->saved.reserve(std::max<size_t>(dc->saved.capacity() * 2, 4)))) {
        delete c.clip;
        delete c.meta;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    if (dc->mf) tt_mf_int(dc, MF_SAVEDC, 0);
    for (HGDIOBJ o : { c.pen, c.brush, c.font, c.palette }) select_ref(o);
    if (dc->kind == 0) select_ref(c.bitmap);
    dc->saved.push_back_unchecked(c);
    if (!path_is_default(dc->path) || (!dc_saved_paths.empty() && dc_saved_paths.find(dc) != dc_saved_paths.end())) {
        auto &pv = dc_saved_paths[dc];
        if (pv.size() + 1 < dc->saved.size()) pv.resize(dc->saved.size() - 1);
        pv.push_back(dc->path);
    }
    return (int)dc->saved.size();
}
static WINAPI TT_NOSP int tt_SaveDC(HDC h)
{
    gdi_guard_ms g;
    gdi_dc *dc = gdi_get_dc_locked(h);
    if (__builtin_expect(!dc, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (__builtin_expect(dc->type == G_METADC || dc->mf || dc->s.clip || dc->s.meta ||
                         !path_is_default(dc->path) || !dc_saved_paths.empty() ||
                         dc->saved.size() >= dc->saved.capacity(), 0))
        return save_dc_locked_slow(dc);
    dc->saved.push_back_unchecked(dc->s);
    select_ref_fast(dc->s.pen);
    select_ref_fast(dc->s.brush);
    select_ref_fast(dc->s.font);
    select_ref_fast(dc->s.palette);
    if (dc->kind == 0) select_ref_fast(dc->s.bitmap);
    return (int)dc->saved.size();
}
static void attach_bitmap(gdi_dc *dc, gdi_bitmap *b, gdi_late_bits *late = nullptr);
static WINAPI __attribute__((noinline, cold)) BOOL restore_dc_slow(HDC h, int level)
{
    dc_late_bits late;
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->type == G_METADC) { if (dc->mf) tt_mf_int(dc, MF_RESTOREDC, level); return TRUE; }
    int n = (int)dc->saved.size();
    int target = level < 0 ? n + level : level - 1;   /* index of the state to restore */
    if (target < 0 || target >= n) { if (TT_64 && dc->type != G_ENHMETADC) tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* (WOW64 and a DC that records leave the error alone: sweep187, mark.*) */
    if (dc->mf) tt_mf_int(dc, MF_RESTOREDC, target - n);   /* EMF EMR_RESTOREDC always stores negative relative offset */
    while ((int)dc->saved.size() > target + 1) {
        gdi_dcstate disc = dc->saved.back();
        dc->saved.pop_back();
        state_release(disc);
        release_saved_bitmap(dc, disc.bitmap, late.slot());
    }
    gdi_dcstate s = dc->saved.back();
    dc->saved.pop_back();
    auto pit = dc_saved_paths.find(dc);
    if (pit != dc_saved_paths.end()) {
        if ((size_t)target < pit->second.size()) {
            dc->path = std::move(pit->second[target]);
            pit->second.resize((size_t)target);
        } else if (!path_is_default(dc->path)) {
            dc->path = gdi_path();
        }
        if (pit->second.empty()) dc_saved_paths.erase(pit);
    } else if (!path_is_default(dc->path)) {
        dc->path = gdi_path();
    }
    state_release(dc->s);
    dc->s = s;
    if (dc->kind == 0) {   /* the bitmap of the restored state */
        gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get_locked(s.bitmap, G_BITMAP));
        if (b && b != dc->surface && (!b->in_dc || b->in_dc == dc)) attach_bitmap(dc, b, late.slot());
        else if (dc->surface) dc->s.bitmap = dc->surface->handle;
        release_saved_bitmap(dc, s.bitmap, late.slot());
    }
    dc_fast_publish(dc);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_RestoreDC(HDC h, int level)
{
    {
        gdi_guard_ms g;
        gdi_dc *dc = gdi_get_dc_locked(h);
        if (__builtin_expect(!dc, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (__builtin_expect(dc->type == G_METADC || dc->mf || !dc_saved_paths.empty() || !path_is_default(dc->path), 0))
            goto slow;
        int n = (int)dc->saved.size();
        int target = level < 0 ? n + level : level - 1;
        if (__builtin_expect(target < 0 || target >= n, 0)) {
            if (TT_64 && dc->type != G_ENHMETADC) tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (__builtin_expect(target != n - 1 || dc->s.clip || dc->s.meta, 0)) goto slow;
        const gdi_dcstate &s = dc->saved.back();
        if (dc->kind == 0) {
            if (__builtin_expect(dc->s.bitmap != s.bitmap, 0)) goto slow;
            if (((uint32_t)(uintptr_t)s.bitmap & 0x00800000u) == 0u) {
                gdi_obj *bo = gdi_get_locked_raw(s.bitmap, G_BITMAP);
                if (__builtin_expect(!bo || bo != dc->surface || (!bo->stock && bo->doomed && bo->selected <= 1), 0))
                    goto slow;
            }
        }
        if (__builtin_expect(!can_deselect_fast(dc->s.pen) || !can_deselect_fast(dc->s.brush) ||
                             !can_deselect_fast(dc->s.font) || !can_deselect_fast(dc->s.palette), 0))
            goto slow;
        HGDIOBJ op = dc->s.pen, ob = dc->s.brush, of = dc->s.font, opl = dc->s.palette, obm = s.bitmap;
        dc->s = s;
        if (__builtin_expect(!dc->saved.empty(), 1)) dc->saved.pop_back();
        deselect_fast(op);
        deselect_fast(ob);
        deselect_fast(of);
        deselect_fast(opl);
        if (dc->kind == 0) deselect_fast(obm);
        dc_fast_publish(dc);
        return TRUE;
    }
slow:
    return restore_dc_slow(h, level);
}

/* ---- attributes */
/* metafile DCs record the colours they are given */
static WINAPI __attribute__((noinline, cold)) void mf_color_cold(gdi_dc *dc, int rec, COLORREF c) { tt_mf_color(dc, rec, c); }
static WINAPI __attribute__((noinline, cold)) void mf_int_cold(gdi_dc *dc, int rec, int v) { tt_mf_int(dc, rec, v); }
static WINAPI __attribute__((noinline, cold)) void mf_select_cold(gdi_dc *dc, HGDIOBJ obj, gdi_obj *o) { tt_mf_select(dc, obj, o); }
static inline void mf_hook_text(gdi_dc *dc, COLORREF c) { if (__builtin_expect(dc->mf != nullptr, 0)) mf_color_cold(dc, MF_TEXTCOLOR, c); }
static inline void mf_hook_bk(gdi_dc *dc, COLORREF c) { if (__builtin_expect(dc->mf != nullptr, 0)) mf_color_cold(dc, MF_BKCOLOR, c); }
template <class T> static inline void mf_hook_none(gdi_dc *, T) {}
#define mf_hook_charextra mf_hook_none
#define mf_hook_layout mf_hook_none
static inline __attribute__((always_inline)) bool dc_fast_noop_val(HDC h, int fast_id, uint32_t want)
{
    uint32_t v = (uint32_t)(uintptr_t)h;
    if (__builtin_expect(!v, 0)) return false;
    const dc_fast_slot &s = g_dc_fast[v & (DC_FAST_SLOTS - 1u)];
    uint32_t seq1 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!(seq1 & 1u) && __atomic_load_n(&s.handle, __ATOMIC_RELAXED) == v, 1)) {
        int dtype = __atomic_load_n(&s.type, __ATOMIC_RELAXED);
        uint32_t cur = __atomic_load_n(&s.vals[fast_id], __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__builtin_expect(__atomic_load_n(&s.seq, __ATOMIC_RELAXED) == seq1, 1))
            return dtype != G_METADC && dtype != G_ENHMETADC && cur == want;
    }
    return false;
}
#define DC_GETSET(name, field, fast_id, T, def)                                                                     \
    static WINAPI TT_NOSP T tt_Get##name(HDC h) { return (T)dc_get_state_fast(h, fast_id, (uint32_t)(def), true); } \
    static WINAPI __attribute__((noinline)) T set_##field##_slow(HDC h, T v) { gdi_lock_hold g; gdi_dc *dc = gdi_get_dc_locked(h); if (!dc) return (T)def; mf_hook_##field(dc, v); T o = (T)dc->s.field; dc->s.field = v; dc_fast_publish(dc); return o; } \
    static WINAPI TT_NOSP T tt_Set##name(HDC h, T v) { if (__builtin_expect(dc_fast_noop_val(h, fast_id, (uint32_t)v), 0)) return v; return set_##field##_slow(h, v); }
DC_GETSET(TextColor, text, DC_FAST_TEXT, COLORREF, 0xFFFFFFFF)
DC_GETSET(BkColor, bk, DC_FAST_BK, COLORREF, 0xFFFFFFFF)
static WINAPI __attribute__((noinline, cold)) void dc_mf_dc_color_cold(gdi_dc *dc, bool pen, COLORREF c) { tt_mf_dc_color(dc, pen, c); }
static WINAPI __attribute__((noinline, cold)) void dc_mf_layout_cold(gdi_dc *dc, DWORD v) { tt_mf_layout(dc, v); }
static WINAPI __attribute__((noinline, cold)) void dc_mf_miter_cold(gdi_dc *dc, float l) { tt_mf_miter(dc, l); }
static WINAPI __attribute__((noinline, cold)) void dc_mf_xform_cold(gdi_dc *dc, const float xf[6], DWORD mode, bool modify) { tt_mf_xform(dc, xf, mode, modify); }
static WINAPI __attribute__((noinline, cold)) void dc_mf_int_cold(gdi_dc *dc, int kind, int val) { tt_mf_int(dc, kind, val); }
static WINAPI TT_NOSP COLORREF tt_GetDCBrushColor(HDC h) { return (COLORREF)dc_get_state_fast(h, DC_FAST_DC_BRUSH, 0xFFFFFFFFu, false); }
static WINAPI COLORREF tt_SetDCBrushColor(HDC h, COLORREF v)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || dc->type == G_METADC) return 0xFFFFFFFFu;
    COLORREF o = dc->s.dc_brush; dc->s.dc_brush = v;
    dc_fast_publish(dc);
    if (__builtin_expect(dc->mf && dc->type == G_ENHMETADC, 0)) dc_mf_dc_color_cold(dc, false, v);
    return o;
}
static WINAPI TT_NOSP COLORREF tt_GetDCPenColor(HDC h) { return (COLORREF)dc_get_state_fast(h, DC_FAST_DC_PEN, 0xFFFFFFFFu, false); }
static WINAPI COLORREF tt_SetDCPenColor(HDC h, COLORREF v)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || dc->type == G_METADC) return 0xFFFFFFFFu;
    COLORREF o = dc->s.dc_pen; dc->s.dc_pen = v;
    dc_fast_publish(dc);
    if (__builtin_expect(dc->mf && dc->type == G_ENHMETADC, 0)) dc_mf_dc_color_cold(dc, true, v);
    return o;
}
/* Shared-lock reader for pure-read DC getters: acquires gdi_shared_guard_ms (or reuses an outer
 * exclusive gdi_lock when stripe < 0). For G_MEMDC under shared mode, also takes dc->fast_mu and
 * re-validates the slot so concurrent shared DeleteDC/CreateCompatibleDC or SelectObject cannot race.
 * Callers snapshot POD fields before unlock and touch guest pointers only after this guard exits. */
struct dc_shared_reader {
    gdi_shared_guard_ms sg;
    gdi_dc *dc = nullptr;
    gdi_obj *fast_locked = nullptr;
    __attribute__((always_inline)) explicit dc_shared_reader(HDC h)
    {
        uint32_t v = (uint32_t)(uintptr_t)h, i = v & 0xFFFFu;
        if (__builtin_expect(!i, 0)) return;
        const gdi_slot &sl = gdi_slots[i];
        uint32_t meta = __atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE);
        if (__builtin_expect((meta >> 16) != (v >> 16), 0)) return;
        int ty = (int)(meta & 0xFFu);
        if (__builtin_expect(!gdi_type_matches(G_DC, ty), 0)) return;
        gdi_obj *o = __atomic_load_n(&sl.obj, __ATOMIC_ACQUIRE);
        if (__builtin_expect(!o, 0)) return;
        if (sg.stripe >= 0 && ty == G_MEMDC) {
            gdi_obj_fast_lock(o);
            if (__builtin_expect(__atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE) != meta ||
                                 __atomic_load_n(&sl.obj, __ATOMIC_RELAXED) != o, 0)) {
                gdi_obj_fast_unlock(o);
                return;
            }
            fast_locked = o;
        }
        dc = static_cast<gdi_dc *>(o);
    }
    __attribute__((always_inline)) ~dc_shared_reader()
    {
        if (fast_locked) gdi_obj_fast_unlock(fast_locked);
    }
    dc_shared_reader(const dc_shared_reader &) = delete;
    dc_shared_reader &operator=(const dc_shared_reader &) = delete;
};

static WINAPI int tt_GetTextCharacterExtra(HDC h) { dc_shared_reader r(h); return r.dc ? r.dc->s.charextra : (int)0x80000000; }
static WINAPI int tt_SetTextCharacterExtra(HDC h, int v)
{
    if (v == (int)0x80000000) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (int)0x80000000; }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (int)0x80000000; }
    int o = dc->s.charextra; dc->s.charextra = v; return o;
}
/* layout is also mutated outside gdi_dc.cpp (SetLayoutWidth in gdi_opm_icm_dpi.cpp, WS_EX_LAYOUTRTL in gdi_region.cpp),
 * so read it under the shared GDI reader lock while keeping tt_GetLayout TT_NOSP with 0 XMM6-15 spills. */
static WINAPI __attribute__((no_stack_protector)) DWORD tt_GetLayout(HDC h)
{
    if (__builtin_expect(!h, 0)) return 0xFFFFFFFFu;
    dc_shared_reader r(h);
    return (!r.dc || r.dc->type == G_METADC) ? 0xFFFFFFFFu : r.dc->s.layout;
}
static WINAPI DWORD tt_SetLayout(HDC h, DWORD v)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0xFFFFFFFFu;
    if (dc->type == G_METADC) { if (dc->mf) dc_mf_layout_cold(dc, v); return 1 /* LAYOUT_RTL */; }
    DWORD o = dc->s.layout;
    dc->s.layout = v;
    if (v & 1 /* LAYOUT_RTL */) dc->s.mapmode = 8 /* MM_ANISOTROPIC */;
    dc_fast_publish(dc);
    return o;
}
static WINAPI __attribute__((no_stack_protector)) int tt_GetBkMode(HDC h) { return (int)dc_get_state_fast(h, DC_FAST_BKMODE, 0u, true); }
static WINAPI __attribute__((noinline)) int set_bkmode_slow(HDC h, int m)
{
    gdi_lock_hold g; gdi_dc *dc = gdi_get_dc_locked(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (__builtin_expect(dc->mf != nullptr, 0)) mf_int_cold(dc, MF_BKMODE, m);
    if (dc->type == G_METADC) return 1;
    int o = dc->s.bkmode; dc->s.bkmode = m; dc_fast_publish(dc); return o;
}
static WINAPI TT_NOSP int tt_SetBkMode(HDC h, int m)
{
    if (__builtin_expect(dc_fast_noop_val(h, DC_FAST_BKMODE, (uint32_t)m), 0)) return m;
    return set_bkmode_slow(h, m);
}
static WINAPI __attribute__((no_stack_protector)) int tt_GetROP2(HDC h) { return (int)dc_get_state_fast(h, DC_FAST_ROP2, 0u, true); }
static WINAPI __attribute__((noinline)) int set_rop2_slow(HDC h, int r)
{
    gdi_lock_hold g; gdi_dc *dc = gdi_get_dc_locked(h);
    if (!dc) return 0;
    if (__builtin_expect(dc->mf != nullptr, 0)) mf_int_cold(dc, MF_ROP2, r);
    if (dc->type == G_METADC) return 1;
    int o = dc->s.rop2; dc->s.rop2 = r; dc_fast_publish(dc); return o;
}
static WINAPI TT_NOSP int tt_SetROP2(HDC h, int r)
{
    if (__builtin_expect(dc_fast_noop_val(h, DC_FAST_ROP2, (uint32_t)r), 0)) return r;
    return set_rop2_slow(h, r);
}
static WINAPI __attribute__((no_stack_protector)) int tt_GetPolyFillMode(HDC h) { return (int)dc_get_state_fast(h, DC_FAST_POLYFILL, 0u, true); }
/* Win11 takes any mode, 0 included (7 returns the previous mode); fills treat all but WINDING (2) as ALTERNATE */
static WINAPI int tt_SetPolyFillMode(HDC h, int m) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || m < 0) return 0; if (__builtin_expect(dc->mf != nullptr, 0)) dc_mf_int_cold(dc, MF_POLYFILL, m); if (dc->type == G_METADC) return 1; int o = dc->s.polyfill; dc->s.polyfill = m; dc_fast_publish(dc); return o; }
static WINAPI __attribute__((no_stack_protector)) int tt_GetStretchBltMode(HDC h) { return (int)dc_get_state_fast(h, DC_FAST_STRETCH, 0u, true); }
static WINAPI TT_NOSP int tt_SetStretchBltMode(HDC h, int m)
{
    gdi_guard_ms g; gdi_dc *dc = gdi_get_dc_locked(h);
    if (!dc) return 0;
    if (__builtin_expect(dc->mf != nullptr, 0)) dc_mf_int_cold(dc, MF_STRETCH, m);
    if (__builtin_expect(dc->type == G_METADC, 0)) return 1;
    int o = dc->s.stretch; dc->s.stretch = m; dc_fast_publish(dc); return o;
}
static WINAPI __attribute__((no_stack_protector)) UINT tt_GetTextAlign(HDC h) { return (UINT)dc_get_state_fast(h, DC_FAST_TEXTALIGN, (uint32_t)-1, true); }
static WINAPI TT_NOSP UINT tt_SetTextAlign(HDC h, UINT a)
{
    gdi_guard_ms g; gdi_dc *dc = gdi_get_dc_locked(h);
    if (!dc) return (UINT)-1;
    if (__builtin_expect(dc->mf != nullptr, 0)) dc_mf_int_cold(dc, MF_TEXTALIGN, (int)a);
    if (__builtin_expect(dc->type == G_METADC, 0)) return 1;
    UINT o = dc->s.textalign; dc->s.textalign = a; dc_fast_publish(dc); return o;
}
static WINAPI int tt_GetArcDirection(HDC h) { dc_shared_reader r(h); return r.dc ? r.dc->s.arcdir : 0; }
static WINAPI int tt_SetArcDirection(HDC h, int d)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    if (d != 1 && d != 2) {
#ifdef __x86_64__
        tt_set_last_error(ERROR_INVALID_PARAMETER);   /* Win11 x64; the 32-bit gdi32 leaves the last error alone */
#endif
        return 0;
    }
    int o = dc->s.arcdir; dc->s.arcdir = d; return o;
}
static WINAPI __attribute__((no_stack_protector)) int tt_GetGraphicsMode(HDC h) { return (int)dc_get_state_fast(h, DC_FAST_GRAPHICS, 0u, false); }
static WINAPI int tt_SetGraphicsMode(HDC h, int m)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    if (m != 1 && m != 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    int o = dc->s.graphics;
    dc->s.graphics = m;
    dc_fast_publish(dc);
    return o;
}
static WINAPI int tt_GetRelAbs(HDC h, DWORD f) { (void)f; dc_shared_reader r(h); return r.dc ? r.dc->s.relabs : 0; }
static WINAPI int tt_SetRelAbs(HDC h, int m) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc) return 0; int o = dc->s.relabs; dc->s.relabs = m; return o; }
static WINAPI TT_NOSP BOOL tt_SetMiterLimit(HDC h, float l, float *old)
{
    uint32_t lb;
    memcpy(&lb, &l, sizeof lb);
    if (old && !tt_mem_writable(old, sizeof *old)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (lb < 0x3F800000u || lb >= 0x7F800000u) { if (TT_64) tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (old) tt_poke_struct(old, dc->s.miter);
    memcpy(&dc->s.miter, &lb, sizeof lb);
    if (__builtin_expect(dc->mf && dc->type == G_ENHMETADC, 0)) {
        float lv;
        memcpy(&lv, &lb, sizeof lv);
        dc_mf_miter_cold(dc, lv);
    }
    return TRUE;
}
static WINAPI BOOL tt_GetMiterLimit(HDC h, float *l)
{
    if (!l) return FALSE;
    if (!tt_mem_writable(l, sizeof *l)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    float miter;
    {
        dc_shared_reader r(h);
        if (!r.dc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        miter = r.dc->s.miter;
    }
    return tt_poke_struct(l, miter);
}
static WINAPI __attribute__((noinline, cold)) BOOL get_brush_org_ex_slow(HDC h, POINT *p)
{
    if (!p || !tt_mem_writable(p, sizeof *p)) return FALSE;
    POINT v;
    {
        dc_shared_reader r(h);
        if (!r.dc) return FALSE;
        v = r.dc->s.brush_org;
    }
    return poke_pt(p, v);
}
static WINAPI TT_NOSP BOOL tt_GetBrushOrgEx(HDC h, POINT *p)
{
    if (__builtin_expect(!p || (((uintptr_t)p & 0xFFFu) > 0xFF8u), 0))
        return get_brush_org_ex_slow(h, p);
    POINT v;
    {
        dc_shared_reader r(h);
        if (!r.dc) return FALSE;
        v = r.dc->s.brush_org;
    }
    return tt_poke(&p->x, v.x) && tt_poke(&p->y, v.y);
}
static WINAPI __attribute__((noinline, cold)) BOOL set_brush_org_ex_slow(HDC h, int x, int y, POINT *old)
{
    if (old && !tt_mem_writable(old, sizeof *old)) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (old) poke_pt(old, dc->s.brush_org);
    dc->s.brush_org = { x, y };
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_SetBrushOrgEx(HDC h, int x, int y, POINT *old)
{
    if (__builtin_expect(old && (((uintptr_t)old & 0xFFFu) > 0xFF8u), 0))
        return set_brush_org_ex_slow(h, x, y, old);
    gdi_guard_ms g; gdi_dc *dc = gdi_get_dc_locked(h);
    if (!dc) return FALSE;
    if (old && (!tt_poke(&old->x, dc->s.brush_org.x) || !tt_poke(&old->y, dc->s.brush_org.y))) return FALSE;
    dc->s.brush_org = { x, y };
    return TRUE;
}
static WINAPI BOOL tt_SetTextJustification(HDC h, int extra, int count) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc) return FALSE; dc->s.break_extra = extra; dc->s.break_count = count; return TRUE; }
static WINAPI __attribute__((noinline, cold)) BOOL get_current_pos_ex_slow(HDC h, POINT *p)
{
    if (!p || !tt_mem_writable(p, sizeof *p)) return FALSE;
    double cx, cy;
    {
        dc_shared_reader r(h);
        if (!r.dc || r.dc->type == G_METADC) return FALSE;
        cx = r.dc->s.cur_x; cy = r.dc->s.cur_y;
    }
    return poke_pt(p, POINT{ (LONG)lround(cx), (LONG)lround(cy) });
}
static WINAPI TT_NOSP BOOL tt_GetCurrentPositionEx(HDC h, POINT *p)
{
    if (__builtin_expect(!p || (((uintptr_t)p & 0xFFFu) > 0xFF8u), 0))
        return get_current_pos_ex_slow(h, p);
    LONG ix = 0, iy = 0;
    bool exact = false;
    {
        dc_shared_reader r(h);
        if (!r.dc || r.dc->type == G_METADC) return FALSE;
        double cx = r.dc->s.cur_x, cy = r.dc->s.cur_y;
        ix = (LONG)cx; iy = (LONG)cy;
        exact = ((double)ix == cx && (double)iy == cy);
    }
    if (__builtin_expect(exact, 1))
        return tt_poke(&p->x, ix) && tt_poke(&p->y, iy);
    return get_current_pos_ex_slow(h, p);
}
static WINAPI __attribute__((noinline, cold)) BOOL get_dc_org_ex_slow(HDC h, POINT *p)
{
    if (!p || !tt_mem_writable(p, sizeof *p)) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    dc_fast_publish(dc);
    return poke_pt(p, dc->origin);
}
static WINAPI TT_NOSP BOOL tt_GetDCOrgEx(HDC h, POINT *p)
{
    uint32_t v = (uint32_t)(uintptr_t)h;
    if (__builtin_expect(!v || !p || (((uintptr_t)p & 0xFFFu) > 0xFF8u), 0))
        return get_dc_org_ex_slow(h, p);
    const dc_fast_slot &s = g_dc_fast[v & (DC_FAST_SLOTS - 1u)];
    uint32_t seq1 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!(seq1 & 1u) && __atomic_load_n(&s.handle, __ATOMIC_RELAXED) == v, 1)) {
        LONG ox = (LONG)__atomic_load_n(&s.vals[DC_FAST_ORG_X], __ATOMIC_RELAXED);
        LONG oy = (LONG)__atomic_load_n(&s.vals[DC_FAST_ORG_Y], __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__builtin_expect(__atomic_load_n(&s.seq, __ATOMIC_RELAXED) == seq1, 1)) {
            if (__builtin_expect(!tt_poke(&p->x, ox) || !tt_poke(&p->y, oy), 0)) return FALSE;
            return TRUE;
        }
    }
    return get_dc_org_ex_slow(h, p);
}

/* ---- coordinates */
static inline __attribute__((always_inline)) void mapping_s(const gdi_dcstate &s, const RECT &vis, double *sx, double *sy, double *ox, double *oy)
{
    double sx0 = s.wnd_ext.cx ? (double)s.vp_ext.cx / s.wnd_ext.cx : 1;
    double sy0 = s.wnd_ext.cy ? (double)s.vp_ext.cy / s.wnd_ext.cy : 1;
    if (s.layout & 1 /* LAYOUT_RTL */) {
        int w = vis.right - vis.left;
        *sx = -sx0;
        *sy = sy0;
        *ox = (double)(w - 1) - s.vp_org.x - s.wnd_org.x * *sx;
        *oy = s.vp_org.y - s.wnd_org.y * sy0;
    } else {
        *sx = sx0;
        *sy = sy0;
        *ox = s.vp_org.x - s.wnd_org.x * sx0;
        *oy = s.vp_org.y - s.wnd_org.y * sy0;
    }
}
static void mapping(const gdi_dc *dc, double *sx, double *sy, double *ox, double *oy)
{
    mapping_s(dc->s, dc->vis, sx, sy, ox, oy);
}
static void lp_to_dp_s(const gdi_dcstate &s, const RECT &vis, double x, double y, double *ox, double *oy)
{
    { const gdi_xform &w = s.world; double nx = x * w.m11 + y * w.m21 + w.dx; y = x * w.m12 + y * w.m22 + w.dy; x = nx; }
    double sx, sy, tx, ty; mapping_s(s, vis, &sx, &sy, &tx, &ty);
    *ox = x * sx + tx; *oy = y * sy + ty;
}
TT_NOSP void gdi_lp_to_dp(const gdi_dc *dc, double x, double y, double *ox, double *oy)
{
    lp_to_dp_s(dc->s, dc->vis, x, y, ox, oy);
}
static void dp_to_lp_s(const gdi_dcstate &s, const RECT &vis, double x, double y, double *ox, double *oy)
{
    double sx, sy, tx, ty; mapping_s(s, vis, &sx, &sy, &tx, &ty);
    x = (x - tx) / sx; y = (y - ty) / sy;
    {
        const gdi_xform &w = s.world;
        double det = w.m11 * w.m22 - w.m12 * w.m21;
        if (det != 0) { double px = x - w.dx, py = y - w.dy; x = (px * w.m22 - py * w.m21) / det; y = (py * w.m11 - px * w.m12) / det; }
    }
    *ox = x; *oy = y;
}
TT_NOSP void gdi_dp_to_lp(const gdi_dc *dc, double x, double y, double *ox, double *oy)
{
    dp_to_lp_s(dc->s, dc->vis, x, y, ox, oy);
}
/* Observed Win11 DPtoLP/GetClipBox: the device-to-logical matrix keeps float coefficients and a
 * translation rounded to whole logical units. A half rounds up on an axis whose device-to-logical
 * scale is positive and down where it is negative (DPtoLP of 5.5 under a -0.5 scale gives 5); a
 * turned matrix rounds half up. */
static POINT dp_to_lp_api_s(const gdi_dcstate &s, const RECT &vis, double x, double y)
{
    const gdi_xform &w = s.world;
    double sx, sy, tx, ty; mapping_s(s, vis, &sx, &sy, &tx, &ty);
    double a = w.m11 * sx, b = w.m12 * sy, c = w.m21 * sx, d = w.m22 * sy, e = w.dx * sx + tx, f = w.dy * sy + ty;
    double det = a * d - b * c;
    bool axis = !b && !c;
    double ox, oy;
    if (det == 0) dp_to_lp_s(s, vis, x, y, &ox, &oy);
    else {
        double ia = d / det, ib = -b / det, ic = -c / det, id = a / det;
        double tx0 = -(e * ia + f * ic), ty0 = -(e * ib + f * id);
        /* Win32k lCvtWithRound rounds the inverse translation half away from zero (sweep105 D5 xfm). */
        double itx = tx0 >= 0 ? floor(tx0 + 0.5) : ceil(tx0 - 0.5);
        double ity = ty0 >= 0 ? floor(ty0 + 0.5) : ceil(ty0 - 0.5);
        ox = x * (float)ia + y * (float)ic + itx;
        oy = x * (float)ib + y * (float)id + ity;
    }
    return { (LONG)(long long)(axis && a < 0 ? ceil(ox - 0.5) : floor(ox + 0.5)), (LONG)(long long)(axis && d < 0 ? ceil(oy - 0.5) : floor(oy + 0.5)) };
}
POINT gdi_dp_to_lp_api(const gdi_dc *dc, double x, double y)
{
    return dp_to_lp_api_s(dc->s, dc->vis, x, y);
}
bool gdi_axis_aligned(const gdi_dc *dc) { return dc->s.world.m12 == 0 && dc->s.world.m21 == 0; }
TT_NOSP double gdi_scale_x(const gdi_dc *dc) { double sx, sy, ox, oy; mapping(dc, &sx, &sy, &ox, &oy); return fabs(sx * hypot(dc->s.world.m11, dc->s.world.m12)); }
TT_NOSP double gdi_scale_y(const gdi_dc *dc) { double sx, sy, ox, oy; mapping(dc, &sx, &sy, &ox, &oy); return fabs(sy * hypot(dc->s.world.m21, dc->s.world.m22)); }
RECT gdi_rect_to_dev(const gdi_dc *dc, const RECT *lr)
{
    double x0, y0, x1, y1;
    gdi_lp_to_dp(dc, lr->left, lr->top, &x0, &y0);
    gdi_lp_to_dp(dc, lr->right, lr->bottom, &x1, &y1);
    if (dc->s.layout & 1 /* LAYOUT_RTL */) { x0 += 1.0; x1 += 1.0; }
    /* saturated to 32 bits: a rectangle scaled far off the surface wrapped back into view (and the
     * out-of-range cast was undefined, i386's gave INT_MIN) */
    RECT r = { (LONG)rnd(std::min(x0, x1)), (LONG)rnd(std::min(y0, y1)), (LONG)rnd(std::max(x0, x1)), (LONG)rnd(std::max(y0, y1)) };
    return r;
}
/* the program's points in place, a part at a time through ours: they can go away while the lock is held */
template <class F> static bool map_points(POINT *pts, int n, F f)
{
    POINT part[64];
    *(volatile LONG *)&part[0].x = 0; *(volatile LONG *)&part[63].y = 0;   /* a fresh stack page's fault is not the program's */
    for (int c; n > 0; n -= c, pts += c) {
        c = std::min(n, 64);
        if (!tt_copy_short(part, pts, (size_t)c * sizeof(POINT))) return false;
        for (int i = 0; i < c; i++) part[i] = f(part[i]);
        if (!tt_copy_short(pts, part, (size_t)c * sizeof(POINT))) return false;
    }
    return true;
}
static inline __attribute__((always_inline)) bool dc_is_identity_scale(const gdi_dc *dc)
{
    const gdi_dcstate &s = dc->s;
    return !(s.layout & 1u) &&
           ((s.wnd_ext.cx == s.vp_ext.cx && s.wnd_ext.cy == s.vp_ext.cy) || (!s.wnd_ext.cx && !s.wnd_ext.cy)) &&
           s.world.m11 == 1.0 && s.world.m22 == 1.0 &&
           s.world.m12 == 0.0 && s.world.m21 == 0.0 &&
           s.world.dx == 0.0 && s.world.dy == 0.0;
}
static inline __attribute__((always_inline)) bool dc_writable_2page(void *p, size_t n)
{
    uintptr_t a = (uintptr_t)p, last = a + n - 1u;
    if (__builtin_expect(!a || last < a || !tt_touch_write_byte((void *)a), 0)) return false;
    uintptr_t next = (a | 4095u) + 1u;
    if (__builtin_expect(next <= last && next > a, 0))
        if (!tt_touch_write_byte((void *)next)) return false;
    return true;
}
static WINAPI __attribute__((noinline, cold)) BOOL lptodp_slow(HDC h, POINT *pts, int n)
{
    if (n > 0) {
        size_t bytes = 0;
        if (!pts || !tt::checked_mul((size_t)n, sizeof *pts, &bytes) || !tt_mem_writable(pts, bytes)) {
            tt_set_last_error(pts ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    gdi_dcstate st; RECT vis;
    {
        dc_shared_reader r(h);
        if (!r.dc || !pts) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        st = r.dc->s; vis = r.dc->vis;
    }
    return map_points(pts, n, [&](POINT p) { double x, y; lp_to_dp_s(st, vis, p.x, p.y, &x, &y); return POINT{ (LONG)rnd(x), (LONG)rnd(y) }; });
}
static WINAPI TT_NOSP BOOL tt_LPtoDP(HDC h, POINT *pts, int n)
{
    if (__builtin_expect(n == 0, 0)) return TRUE;
    if (__builtin_expect(n < 0 || n > 64 || !pts, 0)) return lptodp_slow(h, pts, n);
    if (__builtin_expect(!dc_writable_2page(pts, (size_t)n * sizeof *pts), 0)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    bool is_id = false;
    int64_t dx = 0, dy = 0;
    {
        dc_shared_reader r(h);
        if (__builtin_expect(!r.dc, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        is_id = dc_is_identity_scale(r.dc);
        if (__builtin_expect(is_id, 1)) {
            dx = (int64_t)r.dc->s.vp_org.x - (int64_t)r.dc->s.wnd_org.x;
            dy = (int64_t)r.dc->s.vp_org.y - (int64_t)r.dc->s.wnd_org.y;
        }
    }
    if (__builtin_expect(is_id, 1)) {
        if (dx == 0 && dy == 0) return TRUE;
        for (int i = 0; i < n; i++) {
            uint32_t ux, uy;
            if (__builtin_expect(!tt_peek_u32(&pts[i].x, &ux) || !tt_peek_u32(&pts[i].y, &uy), 0)) return FALSE;
            int64_t nx = (int64_t)(int32_t)ux + dx, ny = (int64_t)(int32_t)uy + dy;
            if (nx < INT_MIN) nx = INT_MIN; else if (nx > INT_MAX) nx = INT_MAX;
            if (ny < INT_MIN) ny = INT_MIN; else if (ny > INT_MAX) ny = INT_MAX;
            if (__builtin_expect(!tt_poke(&pts[i].x, (LONG)nx) || !tt_poke(&pts[i].y, (LONG)ny), 0)) return FALSE;
        }
        return TRUE;
    }
    return lptodp_slow(h, pts, n);
}
static WINAPI __attribute__((noinline, cold)) BOOL dptolp_slow(HDC h, POINT *pts, int n)
{
    if (n > 0) {
        size_t bytes = 0;
        if (!pts || !tt::checked_mul((size_t)n, sizeof *pts, &bytes) || !tt_mem_writable(pts, bytes)) {
            tt_set_last_error(pts ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    gdi_dcstate st; RECT vis;
    {
        dc_shared_reader r(h);
        if (!r.dc || !pts) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        st = r.dc->s; vis = r.dc->vis;
    }
    return map_points(pts, n, [&](POINT p) { return dp_to_lp_api_s(st, vis, p.x, p.y); });
}
static WINAPI TT_NOSP BOOL tt_DPtoLP(HDC h, POINT *pts, int n)
{
    if (__builtin_expect(n == 0, 0)) return TRUE;
    if (__builtin_expect(n < 0 || n > 64 || !pts, 0)) return dptolp_slow(h, pts, n);
    if (__builtin_expect(!dc_writable_2page(pts, (size_t)n * sizeof *pts), 0)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    bool is_id = false;
    int64_t dx = 0, dy = 0;
    {
        dc_shared_reader r(h);
        if (__builtin_expect(!r.dc, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        is_id = dc_is_identity_scale(r.dc);
        if (__builtin_expect(is_id, 1)) {
            dx = (int64_t)r.dc->s.wnd_org.x - (int64_t)r.dc->s.vp_org.x;
            dy = (int64_t)r.dc->s.wnd_org.y - (int64_t)r.dc->s.vp_org.y;
        }
    }
    if (__builtin_expect(is_id, 1)) {
        if (dx == 0 && dy == 0) return TRUE;
        for (int i = 0; i < n; i++) {
            uint32_t ux, uy;
            if (__builtin_expect(!tt_peek_u32(&pts[i].x, &ux) || !tt_peek_u32(&pts[i].y, &uy), 0)) return FALSE;
            LONG nx = (LONG)((int64_t)(int32_t)ux + dx), ny = (LONG)((int64_t)(int32_t)uy + dy);
            if (__builtin_expect(!tt_poke(&pts[i].x, nx) || !tt_poke(&pts[i].y, ny), 0)) return FALSE;
        }
        return TRUE;
    }
    return dptolp_slow(h, pts, n);
}
static int caps(gdi_dc *dc, int idx);
static WINAPI void fix_isotropic(gdi_dc *dc)
{
    gdi_dcstate &s = dc->s;
    if (s.mapmode != 7 || !s.wnd_ext.cx || !s.wnd_ext.cy) return;
    double xr = (double)s.vp_ext.cx / s.wnd_ext.cx, yr = (double)s.vp_ext.cy / s.wnd_ext.cy;
    auto mround = [](double v, double sign) { return (LONG)(floor(fabs(v) + 0.5) * (sign < 0 ? -1.0 : 1.0)); };
    if (fabs(xr) < fabs(yr)) s.vp_ext.cy = mround(s.wnd_ext.cy * fabs(xr), s.vp_ext.cy);
    else s.vp_ext.cx = mround(s.wnd_ext.cx * fabs(yr), s.vp_ext.cx);
}
static WINAPI __attribute__((noinline)) void set_map_mode_metric(HDC h, gdi_dc *dc, int m)
{
    gdi_dcstate &s = dc->s;
    int hs = caps(dc, 4), vs = caps(dc, 6), hr = caps(dc, 8), vr = caps(dc, 10);
    DWORD vhr = 0, vvr = 0, vhs = 0, vvs = 0;
    bool has_vres = tt_gdi_get_virtual_resolution(h, &vhr, &vvr, &vhs, &vvs);
    if (has_vres) {
        hr = (int)vhr; vr = (int)vvr; hs = (int)vhs; vs = (int)vvs;
    }
    int dx = caps(dc, 88), dy = caps(dc, 90);
    auto mdiv = [](int a, int b, int c) -> LONG { return c ? (LONG)(((long long)a * b + c / 2) / c) : 0; };
    switch (m) {
    case 7:   /* MM_ISOTROPIC initializes to MM_LOMETRIC when entering from another mode */
    case 2: s.wnd_ext = has_vres ? SIZE{ hs * 10, vs * 10 } : SIZE{ mdiv(hr, 254, dx), mdiv(vr, 254, dy) }; s.vp_ext = { hr, -vr }; break;
    case 3: s.wnd_ext = has_vres ? SIZE{ hs * 100, vs * 100 } : SIZE{ mdiv(hr, 2540, dx), mdiv(vr, 2540, dy) }; s.vp_ext = { hr, -vr }; break;
    case 4: s.wnd_ext = has_vres ? SIZE{ (LONG)rnd(hs * 1000 / 254.0), (LONG)rnd(vs * 1000 / 254.0) } : SIZE{ mdiv(hr, 100, dx), mdiv(vr, 100, dy) }; s.vp_ext = { hr, -vr }; break;
    case 5: s.wnd_ext = has_vres ? SIZE{ (LONG)rnd(hs * 10000 / 254.0), (LONG)rnd(vs * 10000 / 254.0) } : SIZE{ mdiv(hr, 1000, dx), mdiv(vr, 1000, dy) }; s.vp_ext = { hr, -vr }; break;
    case 6: s.wnd_ext = has_vres ? SIZE{ (LONG)rnd(hs * 14400 / 254.0), (LONG)rnd(vs * 14400 / 254.0) } : SIZE{ mdiv(hr, 1440, dx), mdiv(vr, 1440, dy) }; s.vp_ext = { hr, -vr }; break;
    }
}
static WINAPI __attribute__((no_stack_protector)) int tt_GetMapMode(HDC h) { return (int)dc_get_state_fast(h, DC_FAST_MAPMODE, 0u, false); }
static WINAPI TT_NOSP int tt_SetMapMode(HDC h, int m)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    if (__builtin_expect(dc->mf != nullptr, 0)) dc_mf_int_cold(dc, MF_MAPMODE, m);   /* recorded before it is checked: a bad mode fails at play time (Win11 26100) */
    if (m < 1 || m > 8) return 0;
    int o = dc->s.mapmode;
    gdi_dcstate &s = dc->s;
    if (m == 1) {
        s.wnd_ext = { 1, 1 };
        s.vp_ext = { 1, 1 };
    } else if (m != 8 && !(m == 7 && o == 7)) {
        set_map_mode_metric(h, dc, m);
    }
    s.mapmode = (s.layout & 1 /* LAYOUT_RTL */) ? 8 /* MM_ANISOTROPIC */ : m;
    dc_fast_publish(dc);
    return o;
}
static WINAPI __attribute__((noinline, cold)) BOOL get_window_org_ex_slow(HDC h, POINT *p)
{
    if (!p || !tt_mem_writable(p, sizeof *p)) return FALSE;
    POINT v;
    {
        dc_shared_reader r(h);
        if (!r.dc || r.dc->type == G_METADC) return FALSE;
        v = r.dc->s.wnd_org;
    }
    return poke_pt(p, v);
}
static WINAPI TT_NOSP BOOL tt_GetWindowOrgEx(HDC h, POINT *p)
{
    if (__builtin_expect(!p || (((uintptr_t)p & 0xFFFu) > 0xFF8u), 0))
        return get_window_org_ex_slow(h, p);
    POINT v;
    {
        dc_shared_reader r(h);
        if (!r.dc || r.dc->type == G_METADC) return FALSE;
        v = r.dc->s.wnd_org;
    }
    return tt_poke(&p->x, v.x) && tt_poke(&p->y, v.y);
}
static WINAPI __attribute__((noinline, cold)) BOOL set_window_org_ex_slow(HDC h, int x, int y, POINT *old)
{
    if (old && !tt_mem_writable(old, sizeof *old)) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (dc->mf) tt_mf_xy(dc, MF_WINORG, x, y);
    if (dc->type == G_METADC) return TRUE;
    if (old) poke_pt(old, dc->s.wnd_org);
    dc->s.wnd_org = { x, y };
    dc_fast_publish(dc);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_SetWindowOrgEx(HDC h, int x, int y, POINT *old)
{
    if (__builtin_expect(old && (((uintptr_t)old & 0xFFFu) > 0xFF8u), 0))
        return set_window_org_ex_slow(h, x, y, old);
    {
        gdi_guard_ms g; gdi_dc *dc = gdi_get_dc_locked(h);
        if (!dc) return FALSE;
        if (__builtin_expect(dc->mf || dc->type == G_METADC, 0)) goto slow;
        if (old && (!tt_poke(&old->x, dc->s.wnd_org.x) || !tt_poke(&old->y, dc->s.wnd_org.y))) return FALSE;
        dc->s.wnd_org = { x, y };
        dc_fast_publish(dc);
        return TRUE;
    }
slow:
    return set_window_org_ex_slow(h, x, y, old);
}
static WINAPI __attribute__((noinline, cold)) BOOL offset_window_org_ex_slow(HDC h, int x, int y, POINT *old)
{
    if (old && !tt_mem_writable(old, sizeof *old)) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (dc->mf) tt_mf_xy(dc, MF_WINORG, dc->s.wnd_org.x + x, dc->s.wnd_org.y + y);
    if (dc->type == G_METADC) return TRUE;
    if (old) poke_pt(old, dc->s.wnd_org);
    dc->s.wnd_org.x += x; dc->s.wnd_org.y += y;
    dc_fast_publish(dc);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_OffsetWindowOrgEx(HDC h, int x, int y, POINT *old)
{
    if (__builtin_expect(old && (((uintptr_t)old & 0xFFFu) > 0xFF8u), 0))
        return offset_window_org_ex_slow(h, x, y, old);
    {
        gdi_guard_ms g; gdi_dc *dc = gdi_get_dc_locked(h);
        if (!dc) return FALSE;
        if (__builtin_expect(dc->mf || dc->type == G_METADC, 0)) goto slow;
        if (old && (!tt_poke(&old->x, dc->s.wnd_org.x) || !tt_poke(&old->y, dc->s.wnd_org.y))) return FALSE;
        dc->s.wnd_org.x += x; dc->s.wnd_org.y += y;
        dc_fast_publish(dc);
        return TRUE;
    }
slow:
    return offset_window_org_ex_slow(h, x, y, old);
}
static WINAPI __attribute__((noinline, cold)) BOOL get_viewport_org_ex_slow(HDC h, POINT *p)
{
    if (!p || !tt_mem_writable(p, sizeof *p)) return FALSE;
    POINT v;
    {
        dc_shared_reader r(h);
        if (!r.dc || r.dc->type == G_METADC) return FALSE;
        v = r.dc->s.vp_org;
    }
    return poke_pt(p, v);
}
static WINAPI TT_NOSP BOOL tt_GetViewportOrgEx(HDC h, POINT *p)
{
    if (__builtin_expect(!p || (((uintptr_t)p & 0xFFFu) > 0xFF8u), 0))
        return get_viewport_org_ex_slow(h, p);
    POINT v;
    {
        dc_shared_reader r(h);
        if (!r.dc || r.dc->type == G_METADC) return FALSE;
        v = r.dc->s.vp_org;
    }
    return tt_poke(&p->x, v.x) && tt_poke(&p->y, v.y);
}
static WINAPI __attribute__((noinline, cold)) BOOL set_viewport_org_ex_slow(HDC h, int x, int y, POINT *old)
{
    if (old && !tt_mem_writable(old, sizeof *old)) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (dc->mf) tt_mf_xy(dc, MF_VPORG, x, y);
    if (dc->type == G_METADC) return TRUE;
    if (old) poke_pt(old, dc->s.vp_org);
    dc->s.vp_org = { x, y };
    dc_fast_publish(dc);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_SetViewportOrgEx(HDC h, int x, int y, POINT *old)
{
    if (__builtin_expect(old && (((uintptr_t)old & 0xFFFu) > 0xFF8u), 0))
        return set_viewport_org_ex_slow(h, x, y, old);
    {
        gdi_guard_ms g; gdi_dc *dc = gdi_get_dc_locked(h);
        if (!dc) return FALSE;
        if (__builtin_expect(dc->mf || dc->type == G_METADC, 0)) goto slow;
        if (old && (!tt_poke(&old->x, dc->s.vp_org.x) || !tt_poke(&old->y, dc->s.vp_org.y))) return FALSE;
        dc->s.vp_org = { x, y };
        dc_fast_publish(dc);
        return TRUE;
    }
slow:
    return set_viewport_org_ex_slow(h, x, y, old);
}
static WINAPI __attribute__((noinline, cold)) BOOL offset_viewport_org_ex_slow(HDC h, int x, int y, POINT *old)
{
    if (old && !tt_mem_writable(old, sizeof *old)) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (dc->mf) tt_mf_xy(dc, MF_VPORG, dc->s.vp_org.x + x, dc->s.vp_org.y + y);
    if (dc->type == G_METADC) return TRUE;
    if (old) poke_pt(old, dc->s.vp_org);
    dc->s.vp_org.x += x; dc->s.vp_org.y += y;
    dc_fast_publish(dc);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_OffsetViewportOrgEx(HDC h, int x, int y, POINT *old)
{
    if (__builtin_expect(old && (((uintptr_t)old & 0xFFFu) > 0xFF8u), 0))
        return offset_viewport_org_ex_slow(h, x, y, old);
    {
        gdi_guard_ms g; gdi_dc *dc = gdi_get_dc_locked(h);
        if (!dc) return FALSE;
        if (__builtin_expect(dc->mf || dc->type == G_METADC, 0)) goto slow;
        if (old && (!tt_poke(&old->x, dc->s.vp_org.x) || !tt_poke(&old->y, dc->s.vp_org.y))) return FALSE;
        dc->s.vp_org.x += x; dc->s.vp_org.y += y;
        dc_fast_publish(dc);
        return TRUE;
    }
slow:
    return offset_viewport_org_ex_slow(h, x, y, old);
}
static WINAPI __attribute__((noinline, cold)) BOOL get_window_ext_ex_slow(HDC h, SIZE *p)
{
    if (!p || !tt_mem_writable(p, sizeof *p)) return FALSE;
    SIZE v;
    {
        dc_shared_reader r(h);
        if (!r.dc || r.dc->type == G_METADC) return FALSE;
        v = r.dc->s.wnd_ext;
    }
    return poke_sz(p, v);
}
static WINAPI TT_NOSP BOOL tt_GetWindowExtEx(HDC h, SIZE *p)
{
    if (__builtin_expect(!p || (((uintptr_t)p & 0xFFFu) > 0xFF8u), 0))
        return get_window_ext_ex_slow(h, p);
    SIZE v;
    {
        dc_shared_reader r(h);
        if (!r.dc || r.dc->type == G_METADC) return FALSE;
        v = r.dc->s.wnd_ext;
    }
    return tt_poke(&p->cx, v.cx) && tt_poke(&p->cy, v.cy);
}
static WINAPI __attribute__((noinline, cold)) BOOL get_viewport_ext_ex_slow(HDC h, SIZE *p)
{
    if (!p || !tt_mem_writable(p, sizeof *p)) return FALSE;
    SIZE v;
    {
        dc_shared_reader r(h);
        if (!r.dc || r.dc->type == G_METADC) return FALSE;
        v = r.dc->s.vp_ext;
    }
    return poke_sz(p, v);
}
static WINAPI TT_NOSP BOOL tt_GetViewportExtEx(HDC h, SIZE *p)
{
    if (__builtin_expect(!p || (((uintptr_t)p & 0xFFFu) > 0xFF8u), 0))
        return get_viewport_ext_ex_slow(h, p);
    SIZE v;
    {
        dc_shared_reader r(h);
        if (!r.dc || r.dc->type == G_METADC) return FALSE;
        v = r.dc->s.vp_ext;
    }
    return tt_poke(&p->cx, v.cx) && tt_poke(&p->cy, v.cy);
}
static WINAPI __attribute__((noinline, cold)) BOOL set_window_ext_ex_slow(HDC h, int x, int y, SIZE *old)
{
    if (old && !tt_mem_writable(old, sizeof *old)) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (dc->type == G_METADC) { if (dc->mf && x && y) tt_mf_xy(dc, MF_WINEXT, x, y); return TRUE; }
    if (old) poke_sz(old, dc->s.wnd_ext);
    if (dc->mf && x && y) tt_mf_xy(dc, MF_WINEXT, x, y);
    if (dc->s.mapmode < 7) return TRUE;   /* fixed mapping modes ignore extents */
    if (!x || !y) return FALSE;
    dc->s.wnd_ext = { x, y }; fix_isotropic(dc);
    dc_fast_publish(dc);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_SetWindowExtEx(HDC h, int x, int y, SIZE *old)
{
    if (__builtin_expect(old && (((uintptr_t)old & 0xFFFu) > 0xFF8u), 0))
        return set_window_ext_ex_slow(h, x, y, old);
    {
        gdi_guard_ms g; gdi_dc *dc = gdi_get_dc_locked(h);
        if (!dc) return FALSE;
        if (__builtin_expect(dc->type == G_METADC || dc->mf || dc->s.mapmode == 7, 0)) goto slow;
        if (old && (!tt_poke(&old->cx, dc->s.wnd_ext.cx) || !tt_poke(&old->cy, dc->s.wnd_ext.cy))) return FALSE;
        if (dc->s.mapmode < 7) return TRUE;
        if (!x || !y) return FALSE;
        dc->s.wnd_ext = { x, y };
        dc_fast_publish(dc);
        return TRUE;
    }
slow:
    return set_window_ext_ex_slow(h, x, y, old);
}
static WINAPI __attribute__((noinline, cold)) BOOL set_viewport_ext_ex_slow(HDC h, int x, int y, SIZE *old)
{
    if (old && !tt_mem_writable(old, sizeof *old)) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (dc->type == G_METADC) { if (dc->mf && x && y) tt_mf_xy(dc, MF_VPEXT, x, y); return TRUE; }
    if (old) poke_sz(old, dc->s.vp_ext);
    if (dc->mf && x && y) tt_mf_xy(dc, MF_VPEXT, x, y);
    if (dc->s.mapmode < 7) return TRUE;
    if (!x || !y) return FALSE;
    dc->s.vp_ext = { x, y }; fix_isotropic(dc);
    dc_fast_publish(dc);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_SetViewportExtEx(HDC h, int x, int y, SIZE *old)
{
    if (__builtin_expect(old && (((uintptr_t)old & 0xFFFu) > 0xFF8u), 0))
        return set_viewport_ext_ex_slow(h, x, y, old);
    {
        gdi_guard_ms g; gdi_dc *dc = gdi_get_dc_locked(h);
        if (!dc) return FALSE;
        if (__builtin_expect(dc->type == G_METADC || dc->mf || dc->s.mapmode == 7, 0)) goto slow;
        if (old && (!tt_poke(&old->cx, dc->s.vp_ext.cx) || !tt_poke(&old->cy, dc->s.vp_ext.cy))) return FALSE;
        if (dc->s.mapmode < 7) return TRUE;
        if (!x || !y) return FALSE;
        dc->s.vp_ext = { x, y };
        dc_fast_publish(dc);
        return TRUE;
    }
slow:
    return set_viewport_ext_ex_slow(h, x, y, old);
}
static WINAPI BOOL tt_ScaleViewportExtEx(HDC h, int xn, int xd, int yn, int yd, SIZE *old)
{
    if (old && !tt_mem_writable(old, sizeof *old)) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !xd || !yd) return FALSE;
    if (old) poke_sz(old, dc->s.vp_ext);
    if (dc->s.mapmode < 7) return TRUE;
    /* the product has 32 bits, as recorded (own test wave_980.c:89, 91, 94 on Windows) */
    int64_t nx = (int64_t)(int32_t)((uint32_t)dc->s.vp_ext.cx * (uint32_t)xn) / xd, ny = (int64_t)(int32_t)((uint32_t)dc->s.vp_ext.cy * (uint32_t)yn) / yd;
    if (!nx || !ny || nx < INT_MIN || nx > INT_MAX || ny < INT_MIN || ny > INT_MAX) return FALSE;
    dc->s.vp_ext = { (LONG)nx, (LONG)ny }; fix_isotropic(dc);
    dc_fast_publish(dc);
    return TRUE;
}
static WINAPI BOOL tt_ScaleWindowExtEx(HDC h, int xn, int xd, int yn, int yd, SIZE *old)
{
    if (old && !tt_mem_writable(old, sizeof *old)) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !xd || !yd) return FALSE;
    if (old) poke_sz(old, dc->s.wnd_ext);
    if (dc->s.mapmode < 7) return TRUE;
    int64_t nx = (int64_t)dc->s.wnd_ext.cx * xn / xd, ny = (int64_t)dc->s.wnd_ext.cy * yn / yd;
    if (!nx || !ny || nx < INT_MIN || nx > INT_MAX || ny < INT_MIN || ny > INT_MAX) return FALSE;
    dc->s.wnd_ext = { (LONG)nx, (LONG)ny }; fix_isotropic(dc);
    dc_fast_publish(dc);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetWorldTransform(HDC h, XFORM_ *x)
{
    if (!x || !tt_mem_writable(x, sizeof *x)) return FALSE;
    gdi_xform w;
    {
        dc_shared_reader r(h);
        if (!r.dc) return FALSE;
        w = r.dc->s.world;
    }
    return tt_poke_struct(x, XFORM_{ (float)w.m11, (float)w.m12, (float)w.m21, (float)w.m22, (float)w.dx, (float)w.dy });
}
/* GetTransform (undocumented, used by gdiplus): 0x203 world-to-page, 0x304 page-to-device, 0x204 world-to-device,
 * 0x402 device-to-world (the inverse of 0x204) */
static WINAPI TT_NOSP __attribute__((noinline)) BOOL get_transform_inv_ms(const gdi_dcstate &st, const RECT &vis, XFORM_ *x)
{
    double sx, sy, tx, ty;
    mapping_s(st, vis, &sx, &sy, &tx, &ty);
    const gdi_xform &w = st.world;
    double m11 = w.m11 * sx, m12 = w.m12 * sy, m21 = w.m21 * sx, m22 = w.m22 * sy;
    double dx = w.dx * sx + tx, dy = w.dy * sy + ty;
    double det = m11 * m22 - m12 * m21;
    if (det == 0) return FALSE;
    XFORM_ out = { (float)(m22 / det), (float)(-m12 / det), (float)(-m21 / det), (float)(m11 / det),
                   (float)((m21 * dy - m22 * dx) / det), (float)((m12 * dx - m11 * dy) / det) };
    return tt_poke_struct(x, out);
}
static WINAPI TT_NOSP __attribute__((noinline)) BOOL get_transform_page_ms(DWORD which, const gdi_dcstate &st, const RECT &vis, XFORM_ *x)
{
    if (which == 0x402) return get_transform_inv_ms(st, vis, x);
    if (which != 0x304 && which != 0x204) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    double sx, sy, tx, ty;
    mapping_s(st, vis, &sx, &sy, &tx, &ty);
    XFORM_ out;
    if (which == 0x304) {
        out = { (float)sx, 0.0f, 0.0f, (float)sy, (float)tx, (float)ty };
    } else {
        const gdi_xform &w = st.world;
        out = { (float)(w.m11 * sx), (float)(w.m12 * sy), (float)(w.m21 * sx), (float)(w.m22 * sy),
                (float)(w.dx * sx + tx), (float)(w.dy * sy + ty) };
    }
    return tt_poke_struct(x, out);
}
static WINAPI TT_NOSP BOOL tt_GetTransform(HDC h, DWORD which, XFORM_ *x)
{
    if (!x || !tt_mem_writable(x, sizeof *x)) return FALSE;
    gdi_dcstate st; RECT vis;
    {
        dc_shared_reader r(h);
        if (!r.dc) return FALSE;
        st = r.dc->s; vis = r.dc->vis;
    }
    if (which == 0x203) {
        const gdi_xform &w = st.world;
        return tt_poke_struct(x, XFORM_{ (float)w.m11, (float)w.m12, (float)w.m21, (float)w.m22, (float)w.dx, (float)w.dy });
    }
    return get_transform_page_ms(which, st, vis, x);
}
static WINAPI TT_NOSP bool valid_xform(const gdi_xform &m)
{
    if (!std::isfinite(m.m11) || !std::isfinite(m.m12) || !std::isfinite(m.m21) ||
        !std::isfinite(m.m22) || !std::isfinite(m.dx) || !std::isfinite(m.dy)) return false;
    /* Win11 rounds the two products to float precision (24-bit significand) without float range clamping:
     * 0.9999999 * 1.0000001 against 1 * 1 is singular, a 1.2e-38 diagonal is not; bit-rounding avoids libm spills */
    auto prod = [](double a, double b) -> double {
        double p = a * b;
        uint64_t u;
        memcpy(&u, &p, sizeof u);
        uint64_t exp = (u >> 52) & 0x7FFu;
        if (__builtin_expect(exp == 0 || exp == 0x7FFu, 0)) {
            if (exp == 0 && (u & ((1ull << 52) - 1u))) {
                p *= 0x1p54;
                memcpy(&u, &p, sizeof u);
                u = (u + ((1ull << 28) - 1u) + ((u >> 29) & 1u)) & ~((1ull << 29) - 1u);
                memcpy(&p, &u, sizeof p);
                return p * 0x1p-54;
            }
            return p;
        }
        u = (u + ((1ull << 28) - 1u) + ((u >> 29) & 1u)) & ~((1ull << 29) - 1u);
        memcpy(&p, &u, sizeof p);
        return p;
    };
    double det = prod(m.m11, m.m22) - prod(m.m12, m.m21);
    return std::isfinite(det) && det != 0;
}
static WINAPI TT_NOSP BOOL tt_SetWorldTransform(HDC h, const XFORM_ *x)
{
    float f[6];   /* the program's XFORM, read once */
    if (!x || !tt_peek_copy(f, x, sizeof f)) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || dc->s.graphics != 2) return FALSE;
    gdi_xform t = { f[0], f[1], f[2], f[3], f[4], f[5] };
    if (!valid_xform(t)) return FALSE;
    dc->s.world = t;
    dc_fast_publish(dc);
    if (__builtin_expect(dc->mf && dc->type == G_ENHMETADC, 0)) dc_mf_xform_cold(dc, f, 0, false);
    return TRUE;
}
/* an offset term: a zero offset adds nothing, even through an INF/NaN factor (Win11 CombineTransform) */
static inline double off_term(double d, double m) { return d ? d * m : 0; }
static WINAPI __attribute__((noinline, cold)) TT_NOSP void mul_xform_general_ms(gdi_xform *__restrict r, const gdi_xform *__restrict a, const gdi_xform *__restrict b)
{
    r->m11 = a->m11 * b->m11 + a->m12 * b->m21; r->m12 = a->m11 * b->m12 + a->m12 * b->m22;
    r->m21 = a->m21 * b->m11 + a->m22 * b->m21; r->m22 = a->m21 * b->m12 + a->m22 * b->m22;
    r->dx = off_term(a->dx, b->m11) + off_term(a->dy, b->m21) + b->dx;
    r->dy = off_term(a->dx, b->m12) + off_term(a->dy, b->m22) + b->dy;
}
static WINAPI __attribute__((noinline)) TT_NOSP void mul_xform_ms(gdi_xform *__restrict r, const gdi_xform *__restrict a, const gdi_xform *__restrict b)   /* a then b */
{
    if (__builtin_expect(!a->m12 && !a->m21 && !b->m12 && !b->m21, 1)) {   /* two scales: Windows' fast path, the off-diagonal stays +0 */
        r->m11 = a->m11 * b->m11; r->m12 = 0; r->m21 = 0; r->m22 = a->m22 * b->m22;
        r->dx = off_term(a->dx, b->m11) + b->dx; r->dy = off_term(a->dy, b->m22) + b->dy;
        return;
    }
    mul_xform_general_ms(r, a, b);
}
static WINAPI TT_NOSP BOOL tt_ModifyWorldTransform(HDC h, const XFORM_ *x, DWORD mode)
{
    if (mode < 1 || mode > 4) return FALSE;
    float f[6];
    if (mode != 1 && (!x || !tt_peek_copy(f, x, sizeof f))) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || dc->s.graphics != 2) return FALSE;
    if (mode == 1) {
        dc->s.world = gdi_xform();                                                                                        /* MWT_IDENTITY */
    } else {
        gdi_xform t = { f[0], f[1], f[2], f[3], f[4], f[5] };
        if (mode == 2) { gdi_xform r; mul_xform_ms(&r, &t, &dc->s.world); if (!valid_xform(r)) return FALSE; dc->s.world = r; }         /* MWT_LEFTMULTIPLY */
        else if (mode == 3) { gdi_xform r; mul_xform_ms(&r, &dc->s.world, &t); if (!valid_xform(r)) return FALSE; dc->s.world = r; }    /* MWT_RIGHTMULTIPLY */
        else { if (!valid_xform(t)) return FALSE; dc->s.world = t; }                                                      /* MWT_SET */
    }
    dc_fast_publish(dc);
    if (__builtin_expect(dc->mf && dc->type == G_ENHMETADC, 0)) {
        static const float id_f[6] = { 1, 0, 0, 1, 0, 0 };
        dc_mf_xform_cold(dc, mode == 1 ? id_f : f, mode, true);
    }
    return TRUE;
}
static WINAPI __attribute__((noinline)) TT_NOSP BOOL combine_transform_scale(XFORM_ *out, const XFORM_ *sa, const XFORM_ *sb)
{
    XFORM_ r;
    double bm11 = (double)sb->eM11;
    r.eM11 = (float)((double)sa->eM11 * bm11);
    r.eM12 = 0.0f;
    r.eM21 = 0.0f;
    r.eDx = (float)(off_term(sa->eDx, bm11) + (double)sb->eDx);
    double bm22 = (double)sb->eM22;
    r.eM22 = (float)((double)sa->eM22 * bm22);
    r.eDy = (float)(off_term(sa->eDy, bm22) + (double)sb->eDy);
    return tt_poke_copy(out, &r, sizeof r) ? TRUE : FALSE;
}
static WINAPI __attribute__((noinline)) TT_NOSP BOOL combine_transform_slow(XFORM_ *out, const XFORM_ *sa, const XFORM_ *sb)
{
    gdi_xform a = { sa->eM11, sa->eM12, sa->eM21, sa->eM22, sa->eDx, sa->eDy };
    gdi_xform b = { sb->eM11, sb->eM12, sb->eM21, sb->eM22, sb->eDx, sb->eDy };
    gdi_xform r;
    mul_xform_ms(&r, &a, &b);
    XFORM_ res = { (float)r.m11, (float)r.m12, (float)r.m21, (float)r.m22, (float)r.dx, (float)r.dy };
    return tt_poke_copy(out, &res, sizeof res) ? TRUE : FALSE;
}
static WINAPI TT_NOSP BOOL tt_CombineTransform(XFORM_ *out, const XFORM_ *a, const XFORM_ *b)
{
    uint32_t sa[6], sb[6];
    if (!out || !a || !b || !tt_peek_copy(sa, a, sizeof sa) || !tt_peek_copy(sb, b, sizeof sb)) return FALSE;
    /* Win11 (x64 and WOW64) fails a first offset of 2^32 or more (including +/-Inf, excluding NaN). */
    uint32_t dx_abs = sa[4] & 0x7FFFFFFFu, dy_abs = sa[5] & 0x7FFFFFFFu;
    if ((dx_abs >= 0x4F800000u && dx_abs <= 0x7F800000u) ||
        (dy_abs >= 0x4F800000u && dy_abs <= 0x7F800000u)) return FALSE;
    XFORM_ xa, xb;
    memcpy(&xa, sa, sizeof xa);
    memcpy(&xb, sb, sizeof xb);
    if (((sa[1] | sa[2] | sb[1] | sb[2]) & 0x7FFFFFFFu) != 0)
        return combine_transform_slow(out, &xa, &xb);
    return combine_transform_scale(out, &xa, &xb);
}

/* ---- device capabilities */
static int print_caps(const tt_page_metrics &m, int idx)
{
    switch (idx) {
    case 0: return 0x4000;                                 /* DRIVERVERSION */
    case 2: return 2;                                      /* TECHNOLOGY: DT_RASPRINTER */
    case 4: return (int)((m.res_w * 254LL / m.dpi_x + 5) / 10); case 6: return (int)((m.res_h * 254LL / m.dpi_y + 5) / 10);   /* HORZSIZE/VERTSIZE (mm) */
    case 8: return m.res_w; case 10: return m.res_h;       /* HORZRES/VERTRES */
    case 12: return m.color ? 24 : 1;                      /* BITSPIXEL */
    case 14: return 1;                                     /* PLANES */
    case 16: return -1; case 18: return -1; case 20: return 0; case 22: return 0;   /* NUMBRUSHES, NUMPENS, NUMMARKERS, NUMFONTS */
    case 24: return m.color ? -1 : 2;                      /* NUMCOLORS */
    case 26: return 0;                                     /* PDEVICESIZE */
    case 28: return 0xFF; case 30: return 0x1FF; case 32: return 0xFF; case 34: return 0x7FFF; case 36: return 0x1;   /* CURVE/LINE/POLYGONAL/TEXT/CLIPCAPS */
    case 38: return 0x2E99;                                /* RASTERCAPS: BITBLT, BITMAP64, GDI20_OUTPUT, DI_BITMAP, DIBTODEV, BIGFONT, STRETCHBLT, STRETCHDIB */
    case 40: return m.dpi_y; case 42: return m.dpi_x; case 44: return (int)(sqrt((double)m.dpi_x * m.dpi_x + (double)m.dpi_y * m.dpi_y) + 0.5);   /* ASPECTX/Y/XY */
    case 88: return m.dpi_x; case 90: return m.dpi_y;      /* LOGPIXELSX/Y */
    case 104: case 106: return 0; case 108: return m.color ? 24 : 1;   /* SIZEPALETTE, NUMRESERVED, COLORRES */
    case 110: return m.phys_w; case 111: return m.phys_h;  /* PHYSICALWIDTH/HEIGHT */
    case 112: return m.off_x; case 113: return m.off_y;    /* PHYSICALOFFSETX/Y */
    case 114: case 115: return 0;                          /* SCALINGFACTORX/Y */
    case 117: return m.res_h; case 118: return m.res_w;    /* DESKTOPVERTRES/HORZRES */
    case 120: return 0x3;                                  /* SHADEBLENDCAPS */
    }
    return 0;
}
static WINAPI __attribute__((noinline)) TT_NOSP int display_logpixels_ms(void)
{
    static void *slot = nullptr;
    auto fn = (UINT (WINAPI *)(void))tt_cached_builtin(&slot, "user32", "GetDpiForSystem");
    UINT dpi = fn ? fn() : 96u;
    return dpi ? (int)dpi : 96;
}
static int caps(gdi_dc *dc, int idx)
{
    if (dc && dc->print) return print_caps(dc->print->m, idx);
    if (dc && dc->handle) {
        if (const tt_page_metrics *pm = dc_ref_print_find((HDC)dc->handle)) return print_caps(*pm, idx);
    }
    int mon = dc && dc->monitor < tt_wl_monitor_count() ? dc->monitor : 0;
    tt_monitor *m = tt_wl_monitor(mon);
    if (dc && dc->type == G_METADC) return idx == 2 ? 5 : 0;
    int ew = __atomic_load_n(&m->emu_w, __ATOMIC_RELAXED), eh = __atomic_load_n(&m->emu_h, __ATOMIC_RELAXED);
    int eb = __atomic_load_n(&m->emu_bpp, __ATOMIC_RELAXED);
    RECT mr = tt_user_monitor_rect(mon);
    int w = (mr.right > mr.left) ? (mr.right - mr.left) : (ew ? ew : m->logical_w);
    int h = (mr.bottom > mr.top) ? (mr.bottom - mr.top) : (eh ? eh : m->logical_h);
    int dw = ew ? ew : m->native_w, dh = eh ? eh : m->native_h;
    int bpp = eb ? eb : 32;   /* the emulated mode's depth (DirectDraw), this process only */
    switch (idx) {
    case 0: return 0x4000;                                 /* DRIVERVERSION */
    case 2: return 1;                                      /* TECHNOLOGY: DT_RASDISPLAY */
    case 4: { int dpi = display_logpixels_ms(); return (int)((w * 254LL + (int64_t)dpi * 5) / ((int64_t)dpi * 10)); }   /* HORZSIZE (mm) */
    case 6: { int dpi = display_logpixels_ms(); return (int)((h * 254LL + (int64_t)dpi * 5) / ((int64_t)dpi * 10)); }   /* VERTSIZE (mm) */
    case 8: return w; case 10: return h;                   /* HORZRES/VERTRES */
    case 12: return bpp;                                   /* BITSPIXEL */
    case 14: return 1;                                     /* PLANES */
    case 16: return -1; case 18: return -1; case 20: return 0; case 22: return 0;   /* NUMBRUSHES, NUMPENS, NUMMARKERS, NUMFONTS */
    case 24: return bpp == 8 ? 20 : -1;                    /* NUMCOLORS: the static colours of a palette device */
    case 28: return 0x1FF; case 30: return 0xFE; case 32: return 0xFF; case 34: return 0xFF; case 36: return 0x7;   /* CURVE/LINE/POLYGONAL/TEXT/CLIPCAPS */
    case 38: return bpp == 8 ? 0x7F99 : 0x7E99;            /* RASTERCAPS (+ RC_PALETTE at 8 bpp): BITBLT, BITMAP64, GDI20, DI_BITMAP, DIBTODEV, BIGFONT, STRETCHBLT, FLOODFILL, STRETCHDIB */
    case 40: return 36; case 42: return 36; case 44: return 51;   /* ASPECTX/Y/XY */
    case 88: case 90: return display_logpixels_ms();       /* LOGPIXELSX/Y */
    case 104: return bpp == 8 ? 256 : 0; case 106: return 20; case 108: return bpp == 8 ? 18 : 24;   /* SIZEPALETTE, NUMRESERVED, COLORRES */
    case 116: return (m->refresh_mhz + 500) / 1000;        /* VREFRESH */
    case 117: return dh; case 118: return dw;              /* DESKTOPVERTRES/HORZRES */
    case 119: return 1;                                    /* BLTALIGNMENT */
    case 120: return 0;                                    /* SHADEBLENDCAPS (Win11 screen DC) */
    case 121: return 0;                                    /* COLORMGMTCAPS (Win11 screen DC) */
    }
    return 0;
}
/* an invalid or NULL DC answers 0, as on Windows */
static WINAPI __attribute__((noinline)) int get_device_caps_slow(HDC h, int idx)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    dc_fast_publish(dc);
    return caps(dc, idx);
}
static WINAPI TT_NOSP int tt_GetDeviceCaps(HDC h, int idx)
{
    uint32_t v = (uint32_t)(uintptr_t)h;
    if (__builtin_expect(v != 0u, 1)) {
        const dc_fast_slot &s = g_dc_fast[v & (DC_FAST_SLOTS - 1u)];
        uint32_t seq1 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect(!(seq1 & 1u) && __atomic_load_n(&s.handle, __ATOMIC_RELAXED) == v, 1)) {
            uint8_t ok = __atomic_load_n(&s.fast_caps_ok, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&s.seq, __ATOMIC_RELAXED) == seq1 && ok, 1)) {
                switch (idx) {
                case 0: return 0x4000;
                case 2: case 14: case 119: return 1;
                case 88: case 90: return display_logpixels_ms();
                case 120: case 121: return 0;
                default: break;
                }
            }
        }
    }
    return get_device_caps_slow(h, idx);
}

/* ------------------------------------------------------------------ drawing views and the span painter */

/* the 32 bpp shadow of a bitmap of another depth; only 'shadow_valid' holds its pixels */
struct shadow_buf {   /* malloc'd, not zero-filled: only shadow_valid is ever read */
    uint32_t *px = nullptr; size_t n = 0;
    ~shadow_buf() { free(px); }
    bool reserve(unsigned long long want)
    {
        if (want <= n) return true;
        if (want > SIZE_MAX / sizeof(uint32_t)) return false;
        uint32_t *p = (uint32_t *)malloc((size_t)want * sizeof(uint32_t));
        if (!p) return false;
        free(px); px = p; n = (size_t)want;
        return true;
    }
};
static thread_local shadow_buf shadow;
static thread_local RECT shadow_valid;
static thread_local bool shadow_overwrite;
bool gdi_begin(gdi_dc *dc, gdi_view *v, const RECT *need, bool overwrite)
{
    if (!dc || dc->kind == 3 || dc->kind == 4 || (dc->kind == 6 && dc->print && !dc->print->in_page)) return false;
    gdi_bitmap *b = dc->surface;
    if (!b || !b->top || b->w <= 0 || b->h <= 0) return false;
    if (__builtin_expect(b->kmt, 0) && !dib_writable(b, need ? *need : RECT{ 0, 0, b->w, b->h })) return false;   /* nothing of it is drawn */
    if (b->argb()) { v->px = (uint32_t *)b->top; v->pitch = b->pitch / 4; v->w = b->w; v->h = b->h; return true; }
    /* a monochrome bitmap too big for a 32 bpp copy draws nothing (it aborted the process) */
    if (!shadow.reserve((unsigned long long)b->w * b->h)) return false;
    RECT r = { 0, 0, b->w, b->h };
    if (need) { r.left = std::max<LONG>(need->left, 0); r.top = std::max<LONG>(need->top, 0); r.right = std::min<LONG>(need->right, b->w); r.bottom = std::min<LONG>(need->bottom, b->h); }
    if (r.right < r.left) r.right = r.left;
    if (r.bottom < r.top) r.bottom = r.top;
    shadow_valid = r;
    shadow_overwrite = overwrite;
    if (r.right > r.left && !overwrite && !bitmap_to32(b, r.left, r.top, r.right - r.left, r.bottom - r.top, shadow.px + (size_t)r.top * b->w + r.left, b->w)) return false;
    v->px = shadow.px; v->pitch = b->w; v->w = b->w; v->h = b->h;
    return true;
}
void gdi_end_pinned(gdi_bitmap *b, HDC dst_h, const RECT *changed)
{
    if (!b) return;
    RECT r = changed ? *changed : RECT{ 0, 0, b->w, b->h };
    if (!b->argb()) {   /* only what gdi_begin converted goes back */
        r.left = std::max(r.left, shadow_valid.left); r.top = std::max(r.top, shadow_valid.top);
        r.right = std::min(r.right, shadow_valid.right); r.bottom = std::min(r.bottom, shadow_valid.bottom);
    }
    r.left = std::max<LONG>(r.left, 0); r.top = std::max<LONG>(r.top, 0); r.right = std::min<LONG>(r.right, b->w); r.bottom = std::min<LONG>(r.bottom, b->h);
    if (r.left >= r.right || r.top >= r.bottom) return;
    if (!b->argb() && shadow.n >= (unsigned long long)b->w * b->h)
        bitmap_from32(b, r.left, r.top, r.right - r.left, r.bottom - r.top, shadow.px + (size_t)r.top * b->w + r.left, b->w, !shadow_overwrite);
    if (gdi_dc *dc_now = gdi_get_dc_locked(dst_h); dc_now && dc_now->surface == b) gdi_touched(dc_now, &r);
}
void gdi_end(gdi_dc *dc, const RECT *changed)
{
    gdi_bitmap *b = dc->surface;
    RECT r = changed ? *changed : RECT{ 0, 0, b->w, b->h };
    if (!b->argb()) {   /* only what gdi_begin converted goes back */
        r.left = std::max(r.left, shadow_valid.left); r.top = std::max(r.top, shadow_valid.top);
        r.right = std::min(r.right, shadow_valid.right); r.bottom = std::min(r.bottom, shadow_valid.bottom);
    }
    r.left = std::max<LONG>(r.left, 0); r.top = std::max<LONG>(r.top, 0); r.right = std::min<LONG>(r.right, b->w); r.bottom = std::min<LONG>(r.bottom, b->h);
    if (r.left >= r.right || r.top >= r.bottom) return;
    if (!b->argb() && shadow.n >= (unsigned long long)b->w * b->h)
        bitmap_from32(b, r.left, r.top, r.right - r.left, r.bottom - r.top, shadow.px + (size_t)r.top * b->w + r.left, b->w, !shadow_overwrite);
    gdi_touched(dc, &r);
}
/* surface pixels changed without a view: presentation and SetBoundsRect */
void gdi_touched(gdi_dc *dc, const RECT *changed)
{
    gdi_bitmap *b = dc->surface;
    RECT r = *changed;
    r.left = std::max<LONG>(r.left, 0); r.top = std::max<LONG>(r.top, 0); r.right = std::min<LONG>(r.right, b->w); r.bottom = std::min<LONG>(r.bottom, b->h);
    if (r.left >= r.right || r.top >= r.bottom) return;
    gdi_mark_dirty(dc, r.left, r.top, r.right, r.bottom);
    if (dc->track_bounds) {   /* what the clip region let through, as Windows accumulates it */
        pixman_region32_t clip; gdi_clip_region(dc, &clip);
        pixman_box32_t *e = pixman_region32_extents(&clip);
        r.left = std::max<LONG>(r.left, e->x1); r.top = std::max<LONG>(r.top, e->y1); r.right = std::min<LONG>(r.right, e->x2); r.bottom = std::min<LONG>(r.bottom, e->y2);
        pixman_region32_fini(&clip);
        if (r.left >= r.right || r.top >= r.bottom) return;
        RECT d = { r.left - dc->origin.x, r.top - dc->origin.y, r.right - dc->origin.x, r.bottom - dc->origin.y };
        if (dc->bounds.left >= dc->bounds.right) dc->bounds = d;
        else { dc->bounds.left = std::min(dc->bounds.left, d.left); dc->bounds.top = std::min(dc->bounds.top, d.top); dc->bounds.right = std::max(dc->bounds.right, d.right); dc->bounds.bottom = std::max(dc->bounds.bottom, d.bottom); }
    }
}
void gdi_mark_dirty(gdi_dc *dc, int x0, int y0, int x1, int y1)
{
    if (!dc->surface || !dc->surface->window_surface) return;
    /* only what the DC can reach changed (a BeginPaint DC: the update region; also clip region and surface bounds);
     * compute translated bounds in int64_t so INT_MAX/INT_MIN clip regions on child windows cannot overflow */
    int64_t lx0 = x0, ly0 = y0, lx1 = x1, ly1 = y1;
    lx0 = std::max<int64_t>(lx0, std::max<int64_t>(0, (int64_t)dc->origin.x + dc->vis.left));
    ly0 = std::max<int64_t>(ly0, std::max<int64_t>(0, (int64_t)dc->origin.y + dc->vis.top));
    lx1 = std::min<int64_t>(lx1, std::min<int64_t>(dc->surface->w, (int64_t)dc->origin.x + dc->vis.right));
    ly1 = std::min<int64_t>(ly1, std::min<int64_t>(dc->surface->h, (int64_t)dc->origin.y + dc->vis.bottom));
    if (dc->visrgn) {
        pixman_box32_t *e = pixman_region32_extents(dc->visrgn);
        lx0 = std::max<int64_t>(lx0, e->x1); ly0 = std::max<int64_t>(ly0, e->y1);
        lx1 = std::min<int64_t>(lx1, e->x2); ly1 = std::min<int64_t>(ly1, e->y2);
    }
    if (dc->s.clip) {
        if (!pixman_region32_not_empty(&dc->s.clip->r)) return;
        pixman_box32_t *ce = pixman_region32_extents(&dc->s.clip->r);
        lx0 = std::max<int64_t>(lx0, (int64_t)dc->origin.x + ce->x1);
        ly0 = std::max<int64_t>(ly0, (int64_t)dc->origin.y + ce->y1);
        lx1 = std::min<int64_t>(lx1, (int64_t)dc->origin.x + ce->x2);
        ly1 = std::min<int64_t>(ly1, (int64_t)dc->origin.y + ce->y2);
    }
    if (dc->s.meta) {
        if (!pixman_region32_not_empty(&dc->s.meta->r)) return;
        pixman_box32_t *me = pixman_region32_extents(&dc->s.meta->r);
        lx0 = std::max<int64_t>(lx0, (int64_t)dc->origin.x + me->x1);
        ly0 = std::max<int64_t>(ly0, (int64_t)dc->origin.y + me->y1);
        lx1 = std::min<int64_t>(lx1, (int64_t)dc->origin.x + me->x2);
        ly1 = std::min<int64_t>(ly1, (int64_t)dc->origin.y + me->y2);
    }
    if (lx0 >= lx1 || ly0 >= ly1) return;
    x0 = (int)lx0; y0 = (int)ly0; x1 = (int)lx1; y1 = (int)ly1;
    if (!dc->has_dirty) {
        dc->dirty = { x0, y0, x1, y1 };
        dc->has_dirty = true;
        if (!dc->in_paint) __atomic_store_n(&tt_gdi_held_dirty, 1u, __ATOMIC_RELEASE);
        return;
    }
    dc->dirty.left = std::min<LONG>(dc->dirty.left, x0); dc->dirty.top = std::min<LONG>(dc->dirty.top, y0);
    dc->dirty.right = std::max<LONG>(dc->dirty.right, x1); dc->dirty.bottom = std::max<LONG>(dc->dirty.bottom, y1);
    if (!dc->in_paint && !__atomic_load_n(&tt_gdi_held_dirty, __ATOMIC_RELAXED))
        __atomic_store_n(&tt_gdi_held_dirty, 1u, __ATOMIC_RELEASE);
}
void gdi_clip_region(gdi_dc *dc, pixman_region32_t *out, bool clip_to_surface)
{
    bool virtual_vis = !clip_to_surface || dc->kind == 4 || (dc->kind == 6 && dc->print && !dc->print->in_page);
    int sw = virtual_vis ? dc->origin.x + dc->vis.right : (dc->surface ? dc->surface->w : 0);
    int sh = virtual_vis ? dc->origin.y + dc->vis.bottom : (dc->surface ? dc->surface->h : 0);
    int x0 = virtual_vis ? dc->origin.x + dc->vis.left : std::max<int>(0, dc->origin.x + dc->vis.left);
    int y0 = virtual_vis ? dc->origin.y + dc->vis.top : std::max<int>(0, dc->origin.y + dc->vis.top);
    int x1 = std::min<int>(sw, dc->origin.x + dc->vis.right), y1 = std::min<int>(sh, dc->origin.y + dc->vis.bottom);
    pixman_region32_init_rect(out, x0, y0, (unsigned)std::max(0, x1 - x0), (unsigned)std::max(0, y1 - y0));
    if (dc->visrgn) pixman_region32_intersect(out, out, dc->visrgn);   /* window DCs: children, siblings, the update region */
    if (dc->s.clip || dc->s.meta) {
        /* Translate the bounded surface rect out instead of dc->s.clip->r / dc->s.meta->r so INT_MAX/INT_MIN
         * clip regions on child windows cannot overflow pixman_region32_translate (also avoids copying clip). */
        pixman_region32_translate(out, -dc->origin.x, -dc->origin.y);
        if (dc->s.clip) pixman_region32_intersect(out, out, &dc->s.clip->r);
        if (dc->s.meta) pixman_region32_intersect(out, out, &dc->s.meta->r);
        pixman_region32_translate(out, dc->origin.x, dc->origin.y);
    }
}
static inline uint32_t rop2(int r, uint32_t p, uint32_t d) { return gdi_rop2(r, p, d); }
extern "C" void tt_gdi_brush_resolve_pal(gdi_dc *dc, gdi_brush *b);
bool gdi_brush_paint(gdi_dc *dc, gdi_paint *p)
{
    gdi_brush *b = static_cast<gdi_brush *>(gdi_get_shared(dc->s.brush, G_BRUSH));
    if (!b || b->style == 1) return false;
    *p = gdi_paint();
    p->rop2 = dc->s.rop2;
    p->org_x = dc->origin.x + dc->s.brush_org.x; p->org_y = dc->origin.y + dc->s.brush_org.y;
    if (b->handle == stock[18]) { p->color = gdi_dc_pixel(dc, dc->s.dc_brush, true); return true; }
    if (b->style == 0) { p->color = gdi_dc_pixel(dc, b->color, true); return true; }
    if (b->style != 2 && (b->pw <= 0 || b->ph <= 0)) return false;
    if (b->style == 5) tt_gdi_brush_resolve_pal(dc, b);
    p->solid = false; p->brush = b;
    p->fg = gdi_dc_pixel(dc, b->style == 2 ? b->color : dc->s.text, true);
    p->bg = gdi_dc_pixel(dc, dc->s.bk, false);
    if (b->mono && dc->surface && dc->surface->bpp == 1) { p->fg = dc->surface->pal[0] & 0xFFFFFF; p->bg = dc->surface->pal[1] & 0xFFFFFF; }   /* a mono pattern on a mono bitmap: its bits */
    p->bg_transparent = b->style == 2 && dc->s.bkmode == 1;
    return true;
}
bool gdi_pen_paint(gdi_dc *dc, gdi_paint *p)
{
    gdi_pen *pen = static_cast<gdi_pen *>(gdi_get_shared(dc->s.pen, G_PEN));
    if (!pen || (pen->style & 0xF) == 5) return false;
    *p = gdi_paint();
    p->rop2 = dc->s.rop2;
    p->color = gdi_dc_pixel(dc, pen->handle == stock[19] ? dc->s.dc_pen : pen->color, true);
    return true;
}
static void paint_span(gdi_view *v, const gdi_paint *p, int y, int x0, int x1)
{
    uint32_t *row = v->px + (long)y * v->pitch;
    if (p->solid && p->rop2 == 13) { for (int x = x0; x < x1; x++) row[x] = p->color; return; }
    for (int x = x0; x < x1; x++) {
        uint32_t c;
        if (!brush_px(p, x, y, &c)) continue;
        row[x] = rop2(p->rop2, c, row[x]);
    }
}
void gdi_paint_box(gdi_view *v, pixman_region32_t *clip, const gdi_paint *p, int x0, int y0, int x1, int y1)
{
    if (x0 >= x1 || y0 >= y1) return;
    int n; pixman_box32_t *b = pixman_region32_rectangles(clip, &n);
    for (int i = 0; i < n; i++) {
        int bx0 = std::max(x0, b[i].x1), by0 = std::max(y0, b[i].y1), bx1 = std::min(x1, b[i].x2), by1 = std::min(y1, b[i].y2);
        for (int y = by0; y < by1; y++) paint_span(v, p, y, bx0, bx1);
    }
}
void gdi_paint_mask(gdi_view *v, pixman_region32_t *clip, const gdi_paint *p, const uint8_t *mask, long ms, int mx, int my, int mw, int mh)
{
    int n; pixman_box32_t *b = pixman_region32_rectangles(clip, &n);
    for (int i = 0; i < n; i++) {
        int bx0 = std::max(mx, b[i].x1), by0 = std::max(my, b[i].y1), bx1 = std::min(mx + mw, b[i].x2), by1 = std::min(my + mh, b[i].y2);
        for (int y = by0; y < by1; y++) {
            const uint8_t *m = mask + (long)(y - my) * ms - mx;
            uint32_t *row = v->px + (long)y * v->pitch;
            for (int x = bx0; x < bx1; x++) {
                if (m[x] < 128) continue;
                uint32_t c;
                if (!brush_px(p, x, y, &c)) continue;
                row[x] = rop2(p->rop2, c, row[x]);
            }
        }
    }
}
void gdi_paint_pixel(gdi_view *v, pixman_region32_t *clip, const gdi_paint *p, int x, int y)
{
    if (!pixman_region32_contains_point(clip, x, y, nullptr)) return;
    uint32_t c;
    if (!brush_px(p, x, y, &c)) return;
    uint32_t *px = v->px + (long)y * v->pitch + x;
    *px = p->rop2 == 13 ? c : rop2(p->rop2, c, *px);
}

/* ------------------------------------------------------------------ SelectObject */

static WINAPI void dc_fast_publish_blt_only(const gdi_dc *dc)
{
    if (!dc || !dc->handle) return;
    uint32_t v = (uint32_t)(uintptr_t)dc->handle;
    uint32_t idx = v & (DC_FAST_SLOTS - 1u);
    dc_fast_slot &s = g_dc_fast[idx];
    if (__atomic_load_n(&s.handle, __ATOMIC_RELAXED) == v) {
        uint32_t seq = seqlock_write_begin(&s.seq);
        if (__atomic_load_n(&s.handle, __ATOMIC_RELAXED) == v)
            __atomic_store_n(&s.objs[DC_OBJ_BITMAP], dc->s.bitmap, __ATOMIC_RELAXED);
        __atomic_store_n(&s.seq, seq + 2u, __ATOMIC_RELEASE);
    }
    dc_blt_slot &bs = g_dc_blt[idx];
    if (is_fast_blt_dc(dc)) {
        const gdi_bitmap *b = dc->surface;
        uint32_t bseq = seqlock_write_begin(&bs.seq);
        __atomic_store_n(&bs.handle, v, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.top, b->top, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.pitch, (int32_t)b->pitch, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.w, (int32_t)b->w, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.h, (int32_t)b->h, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.bmp_handle, (uint32_t)(uintptr_t)b->handle, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.seq, bseq + 2u, __ATOMIC_RELEASE);
    } else if (__atomic_load_n(&bs.handle, __ATOMIC_RELAXED) == v) {
        uint32_t bseq = seqlock_write_begin(&bs.seq);
        if (__atomic_load_n(&bs.handle, __ATOMIC_RELAXED) == v)
            __atomic_store_n(&bs.handle, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&bs.seq, bseq + 2u, __ATOMIC_RELEASE);
    }
}

static void attach_bitmap(gdi_dc *dc, gdi_bitmap *b, gdi_late_bits *late)
{
    gdi_bitmap *prev = (dc->surface && dc->surface != default_bitmap) ? dc->surface : nullptr;
    dc->surface = b;
    if (b != default_bitmap) { b->in_dc = dc; b->selected++; }
    dc->s.bitmap = b->handle;
    set_vis(dc);
    dc_fast_publish_blt_only(dc);
    if (prev) {
        if (!dc_saved_has_bitmap(dc, prev->handle)) prev->in_dc = nullptr;
        deselect(prev, late);
    }
}
/* Parallel SelectObject(memdc, bitmap) under gdi_shared_guard + dc->fast_mu (no gdi_lock).
 * Returns true if handled (with *out_old set); false to fall back to select_object_slow. */
static WINAPI bool select_bitmap_shared(HDC h, HGDIOBJ obj, HGDIOBJ *out_old)
{
    gdi_shared_guard_ms sg;
    if (!sg) return false;
    uint32_t dv = (uint32_t)(uintptr_t)h, di = dv & 0xFFFFu;
    uint32_t bv = (uint32_t)(uintptr_t)obj, bi = bv & 0xFFFFu;
    gdi_obj *do_ = gdi_get_shared(h, G_MEMDC);
    gdi_obj *bo_ = gdi_get_shared(obj, G_BITMAP);
    if (!do_ || !bo_) return false;
    if (!gdi_obj_fast_trylock(do_)) return false;
    gdi_dc *dc = static_cast<gdi_dc *>(do_);
    gdi_bitmap *b = static_cast<gdi_bitmap *>(bo_);
    bool ok = false;
    if (__atomic_load_n(&gdi_slots[di].obj, __ATOMIC_RELAXED) == dc && dc->handle == (HGDIOBJ)(uintptr_t)dv &&
        __atomic_load_n(&gdi_slots[bi].obj, __ATOMIC_RELAXED) == b && b->handle == (HGDIOBJ)(uintptr_t)bv &&
        dc->kind == 0 && dc->type == G_MEMDC && !dc->mf && dc->saved.empty() && !b->window_surface &&
        !(dc->surface && dc->surface->kmt) && (b->dib || b->bpp == 1)) {
        HGDIOBJ old = dc->s.bitmap;
        if (b == dc->surface) {
            *out_old = old;
            ok = true;
        } else {
            gdi_bitmap *prev = (dc->surface && dc->surface != default_bitmap) ? dc->surface : nullptr;
            if (!prev || !__atomic_load_n(&prev->doomed, __ATOMIC_ACQUIRE)) {
                bool busy = false;
                if (b != default_bitmap) {
                    gdi_dc *expected = nullptr;
                    if (!__atomic_compare_exchange_n(&b->in_dc, &expected, dc, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                        busy = (expected != dc);
                    } else {
                        __atomic_fetch_add(&b->selected, 1, __ATOMIC_ACQ_REL);
                    }
                }
                if (busy) {
                    *out_old = nullptr;
                    ok = true;
                } else {
                    dc->surface = b;
                    dc->s.bitmap = b->handle;
                    set_vis(dc);
                    dc_fast_publish_blt_only(dc);
                    if (prev) {
                        __atomic_fetch_sub(&prev->selected, 1, __ATOMIC_ACQ_REL);
                        __atomic_store_n(&prev->in_dc, nullptr, __ATOMIC_RELEASE);
                    }
                    *out_old = old;
                    ok = true;
                }
            }
        }
    }
    gdi_obj_fast_unlock(do_);
    return ok;
}
extern "C" HANDLE tt_gdi_get_colorspace(HDC hdc);
extern "C" HANDLE tt_gdi_select_colorspace_if_valid(HDC hdc, HANDLE hcs);

static WINAPI __attribute__((noinline)) HGDIOBJ select_object_slow(HDC h, HGDIOBJ obj)
{
    gdi_late_bits late;
    gdi_lock_hold g;
    gdi_dc *dc = gdi_get_dc_locked(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (!obj) return nullptr;
    gdi_obj *o = gdi_get_locked(obj);
    if (!o) {
        if (HANDLE prev_cs = tt_gdi_select_colorspace_if_valid(dc->handle, obj)) return prev_cs;
        return nullptr;
    }
    obj = o->handle;
    HGDIOBJ *slot = nullptr;
    switch (o->type) {
    case G_PEN: case G_EXTPEN: slot = &dc->s.pen; break;
    case G_BRUSH: slot = &dc->s.brush; break;
    case G_FONT: slot = &dc->s.font; break;
    case G_REGION: return (HGDIOBJ)(intptr_t)tt_SelectClipRgn(h, obj);
    case G_BITMAP: {
        gdi_bitmap *b = static_cast<gdi_bitmap *>(o);
        if (dc->kind != 0) return nullptr;
        if (b->in_dc && b->in_dc != dc) return nullptr;   /* a bitmap is in one DC at a time */
        if (b->window_surface) return nullptr;
        if (dc->surface && dc->surface->kmt && b != dc->surface) return nullptr;   /* a D3DKMT DC keeps its memory */
        if (!b->dib && b->bpp != 1 && b->bpp != caps(dc, 12 /* BITSPIXEL */)) return nullptr;
        HGDIOBJ old = dc->s.bitmap;
        if (b != dc->surface) attach_bitmap(dc, b, &late);
        return old;
    }
    case G_PAL: tt_set_last_error(ERROR_INVALID_FUNCTION); return nullptr;
    default: return nullptr;
    }
    if (__builtin_expect(dc->mf != nullptr, 0)) mf_select_cold(dc, obj, o);
    HGDIOBJ old = *slot;
    if (old == obj) return old;
    if (!o->stock) o->selected++;
    *slot = obj;
    if (((uint32_t)(uintptr_t)old & 0x00800000u) == 0u) deselect(gdi_get_locked(old));
    dc_fast_publish(dc);
    return old;
}
static WINAPI __attribute__((noinline)) HGDIOBJ select_object_bitmap_or_slow(HDC h, HGDIOBJ obj)
{
    /* Fast parallel path for SelectObject(memdc, HBITMAP) — type 0x05 of ntgdi_ext_type(). */
    if ((((uint32_t)(uintptr_t)obj >> 16) & 0x7Fu) == 0x05u) {
        HGDIOBJ old = nullptr;
        if (select_bitmap_shared(h, obj, &old)) return old;
    }
    return select_object_slow(h, obj);
}
static WINAPI TT_NOSP HGDIOBJ tt_SelectObject(HDC h, HGDIOBJ obj)
{
    uint32_t v = (uint32_t)(uintptr_t)h;
    HGDIOBJ obj32 = (HGDIOBJ)(uintptr_t)(uint32_t)(uintptr_t)obj;
    if (__builtin_expect(v != 0 && obj32 != nullptr, 1)) {
        const dc_fast_slot &s = g_dc_fast[v & (DC_FAST_SLOTS - 1u)];
        uint32_t seq1 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect(!(seq1 & 1u) && __atomic_load_n(&s.handle, __ATOMIC_RELAXED) == v, 1)) {
            int dtype = __atomic_load_n(&s.type, __ATOMIC_RELAXED);
            HGDIOBJ pen = __atomic_load_n(&s.objs[DC_OBJ_PEN], __ATOMIC_RELAXED);
            HGDIOBJ br  = __atomic_load_n(&s.objs[DC_OBJ_BRUSH], __ATOMIC_RELAXED);
            HGDIOBJ fnt = __atomic_load_n(&s.objs[DC_OBJ_FONT], __ATOMIC_RELAXED);
            HGDIOBJ bmp = __atomic_load_n(&s.objs[DC_OBJ_BITMAP], __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&s.seq, __ATOMIC_RELAXED) == seq1, 1) &&
                dtype != G_METADC && dtype != G_ENHMETADC &&
                (obj32 == pen || obj32 == br || obj32 == fnt || (dtype == G_MEMDC && obj32 == bmp)))
                return obj32;
        }
    }
    return select_object_bitmap_or_slow(h, obj);
}
/* Shared display DC bitmap (32-bpp virtual screen DDB): regenerated on resolution/bpp changes,
 * replacing and invalidating the previous handle as Windows does (Wine user32:monitor). */
uint32_t tt_gdi::display_bmp_handle;
static HGDIOBJ display_bmp;
static int display_bmp_w, display_bmp_h, display_bmp_bpp;
static void display_mode_dims(int *vw, int *vh, int *bpp)
{
    int n = tt_wl_monitor_count();
    if (n <= 0) n = 1;
    RECT v = tt_user_monitor_rect(0);
    for (int k = 1; k < n; k++) {
        RECT r = tt_user_monitor_rect(k);
        if (r.left < v.left) v.left = r.left;
        if (r.top < v.top) v.top = r.top;
        if (r.right > v.right) v.right = r.right;
        if (r.bottom > v.bottom) v.bottom = r.bottom;
    }
    *vw = v.right > v.left ? (v.right - v.left) : 1;
    *vh = v.bottom > v.top ? (v.bottom - v.top) : 1;
    tt_monitor *m0 = tt_wl_monitor(0);
    int eb = m0 ? __atomic_load_n(&m0->emu_bpp, __ATOMIC_RELAXED) : 0;
    *bpp = eb ? eb : 32;
}
static void destroy_display_bitmap_locked(gdi_obj *cur, gdi_late_bits *late = nullptr)
{
    __atomic_store_n(&tt_gdi::display_bmp_handle, 0u, __ATOMIC_RELEASE);
    display_bmp = nullptr;
    display_bmp_w = display_bmp_h = display_bmp_bpp = 0;
    if (cur) {
        cur->stock = false;
        cur->selected = 0;
        cur->doomed = false;
        destroy(cur, late);
    }
}
bool tt_gdi::display_bitmap_stale_invalidate_locked()
{
    if (!display_bmp) return false;
    int vw, vh, bpp;
    display_mode_dims(&vw, &vh, &bpp);
    if (display_bmp_w == vw && display_bmp_h == vh && display_bmp_bpp == bpp) return false;
    gdi_obj *cur = gdi_get_locked(display_bmp, G_BITMAP);
    destroy_display_bitmap_locked(cur);
    return true;
}
static HGDIOBJ get_display_bitmap_locked(gdi_late_bits *late = nullptr)
{
    int vw, vh, bpp;
    display_mode_dims(&vw, &vh, &bpp);
    gdi_obj *cur = display_bmp ? gdi_get_locked(display_bmp, G_BITMAP) : nullptr;
    if (cur && display_bmp_w == vw && display_bmp_h == vh && display_bmp_bpp == bpp) return display_bmp;
    destroy_display_bitmap_locked(cur, late);
    gdi_bitmap *b = new_bitmap(vw, vh, 32);
    if (!b) return nullptr;
    b->window_surface = true;
    b->selected = 1;
    HGDIOBJ h = gdi_add_locked(b);
    if (!h) { destroy(b, late); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    display_bmp = h;
    display_bmp_w = vw;
    display_bmp_h = vh;
    display_bmp_bpp = bpp;
    __atomic_store_n(&tt_gdi::display_bmp_handle, (uint32_t)(uintptr_t)h, __ATOMIC_RELEASE);
    return h;
}
/* Allocate/replace the virtual-screen display bitmap outside gdi_lock (LONG-7). */
static HGDIOBJ get_display_bitmap_offlock(gdi_late_bits *late)
{
    int vw, vh, bpp;
    display_mode_dims(&vw, &vh, &bpp);
    gdi_bitmap *b = new_bitmap(vw, vh, 32);
    if (!b) return nullptr;
    b->window_surface = true;
    b->selected = 1;
    HGDIOBJ h = nullptr;
    bool retry = false;
    {
        gdi_lock_hold g;
        int vw2, vh2, bpp2;
        display_mode_dims(&vw2, &vh2, &bpp2);
        gdi_obj *cur = display_bmp ? gdi_get_locked(display_bmp, G_BITMAP) : nullptr;
        if (cur && display_bmp_w == vw2 && display_bmp_h == vh2 && display_bmp_bpp == bpp2) {
            h = display_bmp;
        } else if (vw2 == vw && vh2 == vh && bpp2 == bpp) {
            destroy_display_bitmap_locked(cur, late);
            h = gdi_add_locked(b);
            if (h) {
                display_bmp = h;
                display_bmp_w = vw;
                display_bmp_h = vh;
                display_bmp_bpp = bpp;
                __atomic_store_n(&tt_gdi::display_bmp_handle, (uint32_t)(uintptr_t)h, __ATOMIC_RELEASE);
                b = nullptr;
            } else {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            }
        } else {
            retry = true;
        }
    }
    if (b) { free(b->mem); delete b; }
    if (!retry) return h;
    gdi_lock_hold g;
    return get_display_bitmap_locked(late);
}
static WINAPI __attribute__((noinline, cold)) HGDIOBJ get_current_object_slow(HDC h, UINT type)
{
    if (type != G_PEN && type != G_EXTPEN && type != G_BRUSH && type != G_FONT &&
        type != G_PAL && type != G_BITMAP && type != 14) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    gdi_late_bits late;
    bool need_display_bmp = false;
    {
        gdi_lock_hold g;
        gdi_dc *dc = gdi_get_dc_locked(h);
        if (!dc || dc->type == G_METADC) return nullptr;
        dc_fast_publish(dc);
        switch (type) {
        case G_PEN: case G_EXTPEN: return dc->s.pen;
        case G_BRUSH: return dc->s.brush;
        case G_FONT: return dc->s.font;
        case G_PAL: return dc->s.palette;
        case G_BITMAP:
            if (dc->kind == 0) return dc->s.bitmap;
            if ((dc->kind == 1 || dc->kind == 2 || dc->kind == 3) && !dc->print) {
                int vw, vh, bpp;
                display_mode_dims(&vw, &vh, &bpp);
                if (display_bmp && gdi_get_locked(display_bmp, G_BITMAP) &&
                    display_bmp_w == vw && display_bmp_h == vh && display_bmp_bpp == bpp)
                    return display_bmp;
                need_display_bmp = true;
                break;
            }
            return nullptr;
        case 14: return tt_gdi_get_colorspace(dc->handle); /* OBJ_COLORSPACE */
        }
    }
    if (need_display_bmp) return get_display_bitmap_offlock(&late);
    return nullptr;
}
static WINAPI TT_NOSP HGDIOBJ tt_GetCurrentObject(HDC h, UINT type)
{
    int slot;
    switch (type) {
    case G_PEN: case G_EXTPEN: slot = DC_OBJ_PEN; break;
    case G_BRUSH: slot = DC_OBJ_BRUSH; break;
    case G_FONT: slot = DC_OBJ_FONT; break;
    case G_PAL: slot = DC_OBJ_PAL; break;
    case G_BITMAP: slot = DC_OBJ_BITMAP; break;
    default: return get_current_object_slow(h, type);
    }
    uint32_t v = (uint32_t)(uintptr_t)h;
    if (__builtin_expect(!v, 0)) return nullptr;
    const dc_fast_slot &s = g_dc_fast[v & (DC_FAST_SLOTS - 1u)];
    uint32_t seq1 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!(seq1 & 1u) && __atomic_load_n(&s.handle, __ATOMIC_RELAXED) == v, 1)) {
        int dtype = __atomic_load_n(&s.type, __ATOMIC_RELAXED);
        HGDIOBJ val = __atomic_load_n(&s.objs[slot], __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__builtin_expect(__atomic_load_n(&s.seq, __ATOMIC_RELAXED) == seq1, 1)) {
            if (dtype == G_METADC) return nullptr;
            if (slot == DC_OBJ_BITMAP && dtype != G_MEMDC) return get_current_object_slow(h, type);
            return val;
        }
    }
    return get_current_object_slow(h, type);
}
static WINAPI __attribute__((noinline)) HGDIOBJ select_palette_slow(HDC h, HGDIOBJ pal, BOOL bg)
{
    (void)bg;
    gdi_lock_hold g;
    gdi_dc *dc = gdi_get_dc_locked(h);
    gdi_obj *p = gdi_get_locked(pal, G_PAL);
    if (!dc || !p) return nullptr;
    pal = p->handle;
    if (__builtin_expect(dc->mf != nullptr, 0)) mf_select_cold(dc, pal, p);
    HGDIOBJ old = dc->s.palette;
    if (old != pal) {
        if (!p->stock) p->selected++;
        dc->s.palette = pal;
        if (((uint32_t)(uintptr_t)old & 0x00800000u) == 0u) deselect(gdi_get_locked(old));
        dc_fast_publish(dc);
    }
    return dc->type == G_METADC ? (HGDIOBJ)(uintptr_t)1 : old;
}
static WINAPI TT_NOSP HGDIOBJ tt_SelectPalette(HDC h, HGDIOBJ pal, BOOL bg)
{
    uint32_t v = (uint32_t)(uintptr_t)h;
    HGDIOBJ pal32 = (HGDIOBJ)(uintptr_t)(uint32_t)(uintptr_t)pal;
    if (__builtin_expect(!v || !pal32, 0)) return nullptr;
    const dc_fast_slot &s = g_dc_fast[v & (DC_FAST_SLOTS - 1u)];
    uint32_t seq1 = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!(seq1 & 1u) && __atomic_load_n(&s.handle, __ATOMIC_RELAXED) == v, 1)) {
        int dtype = __atomic_load_n(&s.type, __ATOMIC_RELAXED);
        HGDIOBJ cur = __atomic_load_n(&s.objs[DC_OBJ_PAL], __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__builtin_expect(__atomic_load_n(&s.seq, __ATOMIC_RELAXED) == seq1, 1) &&
            dtype != G_METADC && dtype != G_ENHMETADC && cur == pal32)
            return pal32;
    }
    return select_palette_slow(h, pal, bg);
}
static WINAPI __attribute__((noinline, cold)) UINT realize_palette_mf(HDC h)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return (UINT)-1;
    if (dc->mf) {
        if (dc->type == G_METADC || dc->s.palette != stock[15]) tt_mf_realize_palette(dc);
        return dc->type == G_METADC ? 1u : 0u;
    }
    return 0;
}
static WINAPI TT_NOSP UINT tt_RealizePalette(HDC h)
{
    bool is_mf = false;
    {
        dc_shared_reader r(h);
        if (!r.dc) return (UINT)-1;
        is_mf = (r.dc->mf != nullptr);
    }
    return __builtin_expect(is_mf, 0) ? realize_palette_mf(h) : 0u;   /* 32 bpp: nothing to realise */
}
static WINAPI __attribute__((noinline, cold)) bool get_sys_pal_entries_slow(DWORD def20[20])
{
    ensure_stock();
    gdi_guard g;
    gdi_palette *def = static_cast<gdi_palette *>(gdi_get(stock[15], G_PAL));
    if (!def || def->entries.size() < 20) return false;
    for (UINT i = 0; i < 20; i++) def20[i] = def->entries[i] & 0xFFFFFFu;
    return true;
}
/* a true colour display has no system palette (0 entries), but Windows fills in the static colours
 * (the first and last ten of the default palette, black between): 8 bit games copy them */
static WINAPI TT_NOSP UINT tt_GetSystemPaletteEntries(HDC h, UINT start, UINT n, DWORD *out)
{
    (void)h;   /* filled in for any handle, as Windows does */
    UINT count = start < 256u ? (n < 256u - start ? n : 256u - start) : 0u;
    if (!out || !count) return 0;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, (size_t)count * sizeof(DWORD), &pst)) return 0;
    DWORD def20[20];
    bool have = false;
    HGDIOBJ sp = __atomic_load_n(&stock[15], __ATOMIC_ACQUIRE);
    if (__builtin_expect(sp != nullptr, 1)) {
        gdi_shared_guard_ms sg;
        if (__builtin_expect((bool)sg, 1)) {
            gdi_palette *def = static_cast<gdi_palette *>(gdi_get_shared(sp, G_PAL));
            if (def && def->entries.size() >= 20) {
                const DWORD *e = def->entries.data();
                for (UINT i = 0; i < 20; i++) def20[i] = e[i] & 0xFFFFFFu;
                have = true;
            }
        }
    }
    if (__builtin_expect(!have, 0) && !get_sys_pal_entries_slow(def20)) return 0;
    for (UINT i = 0; i < count; i++) {
        UINT k = start + i;
        DWORD c = k < 10 ? def20[k] : k >= 246 ? def20[k - 236] : 0u;
        if (!tt_poke(out + i, c)) break;
    }
    return 0;
}
static WINAPI __attribute__((noinline, cold)) COLORREF get_nearest_color_slow(HDC h, COLORREF c)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0xFFFFFFFF;
    uint32_t px = gdi_dc_pixel(dc, c, false);
    if (dc->surface && dc->surface->bpp <= 8 && dc->surface->ncolors) px = bitmap_repr(dc->surface, px);   /* what the bitmap can hold */
    return gdi_colorref(px);
}
static WINAPI TT_NOSP COLORREF tt_GetNearestColor(HDC h, COLORREF c)
{
    bool indexed = false;
    {
        dc_shared_reader r(h);
        if (!r.dc) return 0xFFFFFFFF;
        if (!r.dc->surface || r.dc->surface->bpp > 8) {
            uint32_t hi = c >> 24;
            if (hi == 0x00u || hi == 0x02u) return c & 0xFFFFFFu;
            if (hi == 0x01u) {
                gdi_palette *p = static_cast<gdi_palette *>(gdi_get_shared(r.dc->s.palette, G_PAL));
                if (!p || p->entries.empty()) return 0;
                uint32_t idx = c & 0xFFFFu;
                return p->entries.data()[idx < p->entries.size() ? idx : 0] & 0xFFFFFFu;
            }
            return 0;
        }
        indexed = true;
    }
    return indexed ? get_nearest_color_slow(h, c) : 0xFFFFFFFF;
}

/* ------------------------------------------------------------------ D3DKMTCreateDCFromMemory */

/* a memory DC over the caller's top-down pixels (DXVK's d3d9 GetDC). Windows reports the bitmap with a positive
 * biHeight, the stride of the width (not Pitch) and no image size; the caller keeps the memory */
struct kmt_create_dc { void *pMemory; UINT Format, Width, Height, Pitch; HDC hDeviceDc; const uint8_t *pColorTable; HDC hDc; HANDLE hBitmap; };
struct kmt_destroy_dc { HDC hDc; HANDLE hBitmap; };
static_assert(sizeof(kmt_create_dc) == (sizeof(void *) == 8 ? 56 : 36) && offsetof(kmt_create_dc, hDeviceDc) == (sizeof(void *) == 8 ? 24 : 20));
static_assert(sizeof(kmt_destroy_dc) == 2 * sizeof(void *));
static WINAPI NTSTATUS tt_D3DKMTCreateDCFromMemory(kmt_create_dc *desc)
{
    const NTSTATUS bad = (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    struct fmt { UINT id, bpp; uint32_t r, g, b; };
    static const fmt fmts[] = {   /* D3DDDIFMT_*: R8G8B8, A8R8G8B8, X8R8G8B8, R5G6B5, X1R5G5B5, A1R5G5B5, A4R4G4B4, X4R4G4B4, P8 */
        { 20, 24, 0, 0, 0 }, { 21, 32, 0, 0, 0 }, { 22, 32, 0, 0, 0 }, { 23, 16, 0xF800, 0x07E0, 0x001F }, { 24, 16, 0x7C00, 0x03E0, 0x001F },
        { 25, 16, 0x7C00, 0x03E0, 0x001F }, { 26, 16, 0x0F00, 0x00F0, 0x000F }, { 30, 16, 0x0F00, 0x00F0, 0x000F }, { 41, 8, 0, 0, 0 } };
    kmt_create_dc d;
    if (!desc || !tt_mem_writable(desc, sizeof d) || !tt_peek_copy(&d, desc, sizeof d)) return bad;
    const fmt *f = nullptr;
    for (const fmt &e : fmts) if (e.id == d.Format) f = &e;
    if (!d.pMemory || !f || !d.Width || d.Width > 0x7FFFFFF || !d.Height || d.Height > INT32_MAX || !d.Pitch || d.Pitch > INT32_MAX) return bad;
    uint64_t stride64 = 0, total64 = 0;
    if (!tt_dib_stride(d.Width, f->bpp, &stride64) || stride64 > INT32_MAX ||
        (uint64_t)d.Pitch < stride64 || !tt_dib_bytes(d.Pitch, d.Height, &total64, UINT32_MAX) ||
        !tt_mem_writable(d.pMemory, (size_t)total64)) return bad;
    UINT stride = (UINT)stride64;
    uint8_t table[256 * 4];   /* PALETTEENTRY { peRed, peGreen, peBlue, peFlags } */
    if (d.pColorTable && f->bpp == 8 && !tt_peek_copy(table, d.pColorTable, sizeof table)) return bad;
    gdi_guard g;
    if (!d.hDeviceDc) return bad;
    HDC hdc = tt_CreateCompatibleDC(d.hDeviceDc);
    if (!hdc) return bad;
    gdi_bitmap *b = new (std::nothrow) gdi_bitmap();
    if (!b) { tt_DeleteDC(hdc); return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */ }
    b->type = G_BITMAP; b->dib = true; b->kmt = true;
    b->w = (int)d.Width; b->h = (int)d.Height; b->bpp = (int)f->bpp; b->stride = (int)stride;
    b->mem = b->top = (uint8_t *)d.pMemory; b->pitch = (int)d.Pitch;
    if (f->r) { b->bitfields = true; b->masks[0] = f->r; b->masks[1] = f->g; b->masks[2] = f->b; }
    if (f->bpp == 8) {
        b->ncolors = 256;
        if (!d.pColorTable) default_color_table(8, b->pal);
        else for (int i = 0; i < 256; i++) {
            const uint8_t *e = table + i * 4;
            b->pal[i] = (uint32_t)e[0] << 16 | (uint32_t)e[1] << 8 | e[2];
        }
    }
    b->pal_id = gdi_new_pal_id();
    HGDIOBJ hb = gdi_add(b);   /* (frees b when it fails) */
    gdi_dc *dc = gdi_get_dc(hdc);
    if (!hb || !dc) { if (hb) tt_DeleteObject(hb); tt_DeleteDC(hdc); return (NTSTATUS)0xC0000017; }
    attach_bitmap(dc, b);
    tt_poke_copy(&desc->hDc, &hdc, sizeof hdc); tt_poke_copy(&desc->hBitmap, &hb, sizeof hb);
    return 0;
}
static WINAPI NTSTATUS tt_D3DKMTDestroyDCFromMemory(const kmt_destroy_dc *desc)
{
    kmt_destroy_dc d;
    if (!desc || !tt_peek_copy(&d, desc, sizeof d)) return (NTSTATUS)0xC000000D;
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(d.hDc);
    gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(d.hBitmap, G_BITMAP));
    /* only the pair D3DKMTCreateDCFromMemory made: anything else is not deleted */
    if (!dc || dc->type != G_MEMDC || !b || !b->kmt || dc->surface != b) return (NTSTATUS)0xC000000D;
    tt_DeleteDC(d.hDc);   /* first: it lets go of the bitmap */
    tt_DeleteObject(d.hBitmap);
    return 0;
}

TT_EXPORTS("gdi32", gdi32_core_dc, TT_X(D3DKMTCreateDCFromMemory), TT_X(D3DKMTDestroyDCFromMemory), TT_X(CreateCompatibleDC), TT_X(CreateDCW), TT_X(CreateDCA), TT_X(CreateICW), TT_X(CreateICA), TT_X(DeleteDC),
    TT_X(ResetDCW), TT_X(ResetDCA), TT_X(SaveDC), TT_X(RestoreDC), TT_X(GetTextColor), TT_X(SetTextColor), TT_X(GetBkColor), TT_X(SetBkColor), TT_X(GetDCBrushColor),
    TT_X(SetDCBrushColor), TT_X(GetDCPenColor), TT_X(SetDCPenColor), TT_X(GetTextCharacterExtra), TT_X(SetTextCharacterExtra), TT_X(GetLayout),
    TT_X(SetLayout), TT_X(GetBkMode), TT_X(SetBkMode), TT_X(GetROP2), TT_X(SetROP2), TT_X(GetPolyFillMode), TT_X(SetPolyFillMode),
    TT_X(GetStretchBltMode), TT_X(SetStretchBltMode), TT_X(GetTextAlign), TT_X(SetTextAlign), TT_X(GetArcDirection), TT_X(SetArcDirection),
    TT_X(GetGraphicsMode), TT_X(SetGraphicsMode), TT_X(GetRelAbs), TT_X(SetRelAbs), TT_X(SetMiterLimit), TT_X(GetMiterLimit), TT_X(GetBrushOrgEx),
    TT_X(SetBrushOrgEx), TT_X(SetTextJustification), TT_X(GetCurrentPositionEx), TT_X(GetDCOrgEx), TT_X(LPtoDP), TT_X(DPtoLP), TT_X(GetMapMode),
    TT_X(SetMapMode), TT_X(GetWindowOrgEx), TT_X(SetWindowOrgEx), TT_X(OffsetWindowOrgEx), TT_X(GetViewportOrgEx), TT_X(SetViewportOrgEx),
    TT_X(OffsetViewportOrgEx), TT_X(GetWindowExtEx), TT_X(GetViewportExtEx), TT_X(SetWindowExtEx), TT_X(SetViewportExtEx), TT_X(ScaleViewportExtEx),
    TT_X(ScaleWindowExtEx), TT_X(GetWorldTransform), TT_X(GetTransform), TT_X(SetWorldTransform), TT_X(ModifyWorldTransform), TT_X(CombineTransform),
    TT_X(GetDeviceCaps), TT_X(SelectObject), TT_X(GetCurrentObject), TT_X(SelectPalette), TT_X(RealizePalette), TT_X(GetSystemPaletteEntries),
    TT_X(GetNearestColor))

/* gdi_internal.h: declarations shared by the gdi.cpp group (gdi, gdi_dc, gdi_region, gdi_blit, gdi_misc; see gdi.cpp) */
#pragma once

#include "gdi.h"
#include "print.h"
#include "xwindow.h"
#include "util/guest_array.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
/* a rectangle user32 reads without a check: the program's access violation, and the load again when a handler goes on */
static inline RECT rect_arg(const RECT *r)
{
    RECT rc;
    while (!tt_copy_short(&rc, r, sizeof rc)) tt_raise_guest_fault(false);
    return rc;
}
#include <math.h>
#include <limits.h>
#include <sys/mman.h>
#include <algorithm>
#include <memory>

/* ---- printer DCs: the page is a 32 bpp bitmap of the whole sheet at the printer's resolution, made by
 * StartPage and handed to the job (winspool.cpp) by EndPage; between pages drawing lands nowhere.
 * Calls that run outside the GDI lock (the save dialog, encoding a page) mark the DC busy: a DeleteDC
 * meanwhile leaves the gdi_print to them (orphan) */
struct gdi_print {
    tt_devmodew dm;
    tt_page_metrics m;
    tt_wstr printer;
    tt_print_job *job = nullptr;
    bool in_page = false, busy = false, orphan = false;
    int (WINAPI *abort_proc)(HDC, int) = nullptr;
    gdi_bitmap *idle = nullptr;   /* the DC's own 1x1 surface between pages: drawing there touches no shared bitmap */
};

extern "C" void *tt_gdi_shared_table_init(void);
extern "C" uint32_t tt_gdi_held_dirty;

namespace tt_gdi {
typedef struct { UINT lopnStyle; POINT lopnWidth; COLORREF lopnColor; } LOGPEN_;
typedef struct { UINT lbStyle; COLORREF lbColor; ULONG_PTR lbHatch; } LOGBRUSH_;
typedef struct { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG biXPelsPerMeter, biYPelsPerMeter; DWORD biClrUsed, biClrImportant; } BIH;
struct dib_info {
    int w = 0, h = 0;              /* h > 0: bottom-up */
    int bpp = 0; DWORD compression = 0, size_image = 0;
    int stride = 0;
    uint32_t pal[256] = {}; int ncolors = 0;
    uint32_t masks[4] = {}; bool bitfields = false;
    size_t info_size = 0;          /* header, masks and colour table: where packed bits start */
    bool core = false;
};
typedef struct { float eM11, eM12, eM21, eM22, eDx, eDy; } XFORM_;
/* mono_ddb: a 1 bpp DDB source (no colour table) into a colour destination: 0 is the destination's
 * text colour, 1 its background. to_mono: a source of another format into a 1 bpp DDB: what has the
 * source DC's background colour (src_bk, as the source can hold it) becomes 1, the rest 0. */
struct src_info { const gdi_bitmap *b; int ox, oy; bool mono_ddb; uint32_t text, bk, src_bk; bool to_mono; };
static const uint8_t hatches[6][8] = {
    { 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00 },   /* HS_HORIZONTAL */
    { 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08 },   /* HS_VERTICAL */
    { 0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01 },   /* HS_FDIAGONAL */
    { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80 },   /* HS_BDIAGONAL */
    { 0x08, 0x08, 0x08, 0xFF, 0x08, 0x08, 0x08, 0x08 },   /* HS_CROSS */
    { 0x81, 0x42, 0x24, 0x18, 0x18, 0x24, 0x42, 0x81 },   /* HS_DIAGCROSS */
};
/* the brush colour at a surface pixel; false where a hatch background is transparent */
static inline bool brush_px(const gdi_paint *p, int x, int y, uint32_t *out)
{
    if (p->solid) { *out = p->color; return true; }
    const gdi_brush *b = p->brush;
    int px = x - p->org_x, py = y - p->org_y;
    if (b->style == 2) {
        int hx = ((px % 8) + 8) % 8, hy = ((py % 8) + 8) % 8;
        if ((hatches[b->hatch][hy] >> (7 - hx)) & 1) { *out = p->fg; return true; }
        if (p->bg_transparent) return false;
        *out = p->bg; return true;
    }
    int bx = ((px % b->pw) + b->pw) % b->pw, by = ((py % b->ph) + b->ph) % b->ph;
    uint32_t v = b->pattern[(size_t)by * b->pw + bx];
    *out = b->mono ? (v ? p->bg : p->fg) : v;
    return true;
}

/* defined in one file of the gdi.cpp group and used by the others */
/* false: a row of the program's own memory (b->kmt) could not be written */
bool bitmap_from32(gdi_bitmap *b, int x, int y, int w, int h, const uint32_t *in, long ipitch, bool preserve = false);
uint32_t bitmap_repr(const gdi_bitmap *b, uint32_t px);
/* false: a row of the program's own memory (b->kmt) could not be read; 'out' has the rows that could, and must be memory already written once */
bool bitmap_to32(const gdi_bitmap *b, int x, int y, int w, int h, uint32_t *out, long opitch);
extern gdi_bitmap *default_bitmap;
/* The memory of a bitmap that a call destroys, given back after gdi_lock() (bug: unmapping 32 MB held up every other thread's
 * GDI calls for up to 5 ms). Stands in front of the guard; the thread is not stopped or ended while it still has the memory */
struct gdi_late_bits {
    bool taken = false;
    void *map, *view;   /* (set by take) */
    uint8_t *mem;
    gdi_late_bits() {}
    void take(const gdi_bitmap *b);
    void give_back();
    ~gdi_late_bits() { if (__builtin_expect(taken, 0)) give_back(); }
    gdi_late_bits(const gdi_late_bits &) = delete;
    gdi_late_bits &operator=(const gdi_late_bits &) = delete;
};
void deselect(gdi_obj *o, gdi_late_bits *late = nullptr);
void destroy(gdi_obj *o, gdi_late_bits *late = nullptr);
extern int stock_ready;
WINAPI __attribute__((noinline, cold)) void ensure_stock_slow();
static inline __attribute__((always_inline)) void ensure_stock()
{
    if (__builtin_expect(!__atomic_load_n(&stock_ready, __ATOMIC_ACQUIRE) ||
                         (tt_thread_has_teb() && tt_current() && !__atomic_load_n(&tt_current()->msgq, __ATOMIC_ACQUIRE)), 0))
        ensure_stock_slow();
}
gdi_bitmap *new_bitmap(int w, int h, int bpp);
void select_ref(HGDIOBJ h);
extern HGDIOBJ stock[22];
bool bitmap_size(long long w, long long h, int bpp, int *stride, size_t *size);
void dc_free(gdi_dc *dc, gdi_late_bits *late = nullptr);
void print_set_vis(gdi_dc *dc);
gdi_dc *new_dc(int kind);
gdi_region *region_copy(const gdi_region *r);
static inline long rnd(double v) { return gdi_rnd(v); }
HDC screen_dc(int kind, int monitor = 0);
gdi_region *get_region(HGDIOBJ h);
/* a program's BITMAPINFO (header, masks and colour table), copied before the GDI lock is taken; false: it cannot be read */
struct dib_header { alignas(8) uint8_t b[124 + 256 * 4]; const BIH *bih() const { return (const BIH *)b; } };
bool dib_fetch(const BIH *bi, UINT usage, dib_header *out);
bool dib_parse(const BIH *bi, UINT usage, gdi_dc *dc, bool allow_rle, dib_info *d, bool *bad_param = nullptr);
void dib_to_view(const dib_info &d, const void *bits, gdi_bitmap *out);
uint32_t gdi_new_pal_id();
void default_color_table(int bpp, uint32_t *pal);
BOOL blit(gdi_dc *dc, int x, int y, int w, int h, const src_info *src, double sx, double sy, double sw, double sh, DWORD rop, int mode, bool stretch_blt_exc = false, bool device_coords = false);
HGDIOBJ create_dib_pattern_brush_hglobal(void *g, UINT usage);
WINAPI HGDIOBJ tt_CreateDIBPatternBrushPt(const void *packed, UINT usage);
WINAPI HGDIOBJ tt_CreateSolidBrush(COLORREF c);
WINAPI BOOL tt_DeleteObject(HGDIOBJ h);
WINAPI int tt_FillRect(HDC h, const RECT *r, HGDIOBJ hb);
WINAPI int tt_FrameRect(HDC h, const RECT *r, HGDIOBJ hb);
src_info dib_source(gdi_dc *dc, const gdi_bitmap *view);
WINAPI UINT tt_GetDIBColorTable(HDC h, UINT start, UINT n, uint8_t *out);
WINAPI UINT tt_SetDIBColorTable(HDC h, UINT start, UINT n, const uint8_t *in);
WINAPI int tt_SelectClipRgn(HDC h, HGDIOBJ rgn);
uint8_t ntgdi_ext_type(int type);
static constexpr uint32_t GDI_MAX_HANDLES = 0x10000u;
struct alignas(64) gdi_slot {
    gdi_obj *obj;
    uint32_t fast_meta;
    uint8_t  gen;
};
extern gdi_slot gdi_slots[GDI_MAX_HANDLES];
extern gdi_dc *win_dc_head;
void gdi_flush_held_dc(HDC h);
struct gdi_held_present {
    HDC h;
    bool active = false;
    explicit gdi_held_present(HDC dc) : h(dc) {}
    void arm(const gdi_dc *dc) {
        if (dc && dc->has_dirty && !dc->in_paint && dc->surface && dc->surface->window_surface) active = true;
    }
    ~gdi_held_present() { if (__builtin_expect(active, 0)) gdi_flush_held_dc(h); }
    gdi_held_present(const gdi_held_present &) = delete;
    gdi_held_present &operator=(const gdi_held_present &) = delete;
};
extern uint32_t display_bmp_handle;
bool display_bitmap_stale_invalidate_locked();
WINAPI void dc_fast_publish(const gdi_dc *dc);
WINAPI HGDIOBJ gdi_add_locked(gdi_obj *o);
void destroy_unlink_locked(gdi_obj *o, gdi_late_bits *late = nullptr);
/* 64-stripe asymmetric reader-writer lock: gdi_lock() is exclusive writer, gdi_shared_try_enter()
 * is a zero-contention parallel reader (used by fast BitBlt, CreateCompatibleDC, SelectObject, DeleteDC). */
WINAPI void gdi_lock_ms(void);
WINAPI void gdi_unlock_ms(void);
WINAPI int  gdi_shared_try_enter_ms(void);
WINAPI void gdi_shared_leave_ms(int stripe);
int  gdi_shared_try_enter(void);
void gdi_shared_leave(int stripe);
void gdi_shared_leave_unwind(void *stripe_ptr);   /* the entry of gdi_shared_guard: the fault handler knows it by its address (seh_diag.h) */
void gdi_obj_fast_unlock_unwind(void *p);
WINAPI HGDIOBJ gdi_add_memdc_shared(gdi_dc *dc, uint32_t slot_idx, int stripe);
WINAPI void gdi_remove_memdc_shared(gdi_dc *dc, uint32_t slot_idx, int stripe);
void gdi_return_cached_slot_locked(uint32_t slot_idx, int stripe);
static inline __attribute__((always_inline)) bool gdi_type_matches(int want, int have)
{
    if (!want || want == have) return true;
    if (want == G_DC) return have == G_MEMDC || have == G_ENHMETADC || have == G_METADC;
    if (want == G_PEN) return have == G_EXTPEN;
    return false;
}
/* Caller holds gdi_shared_guard: validates handle via gdi_slots[i].fast_meta before touching object. */
static inline __attribute__((always_inline)) gdi_obj *gdi_get_shared(HGDIOBJ h, int type = 0)
{
    uint32_t v = (uint32_t)(uintptr_t)h, i = v & 0xFFFFu;
    if (!i) return nullptr;
    const gdi_slot &sl = gdi_slots[i];
    uint32_t meta = __atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE);
    if ((meta >> 16) != (v >> 16)) return nullptr;
    if (!gdi_type_matches(type, (int)(meta & 0xFFu))) return nullptr;
    return __atomic_load_n(&sl.obj, __ATOMIC_ACQUIRE);
}
struct gdi_lock_hold_ms {
    __attribute__((always_inline)) gdi_lock_hold_ms() { gdi_lock_ms(); }
    __attribute__((always_inline)) ~gdi_lock_hold_ms() { gdi_unlock_ms(); }
};
struct gdi_guard_ms {
    gdi_lock_hold_ms lock;
    tt_unwind_entry on_unwind;
    __attribute__((always_inline)) gdi_guard_ms() : on_unwind(nullptr, gdi_unlock_unwind) {}
    gdi_guard_ms(const gdi_guard_ms &) = delete;
    gdi_guard_ms &operator=(const gdi_guard_ms &) = delete;
};
static WINAPI __attribute__((noinline, cold)) void gdi_obj_fast_lock_slow(uint32_t *mu)
{
    int spin = tt_wait_spin_budget() > 0 ? 32 : 0;
    for (int i = 0; i < spin; i++) {
        uint32_t v = __atomic_load_n(mu, __ATOMIC_RELAXED);
        if (v == 0u) {
            if (__atomic_compare_exchange_n(mu, &v, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return;
            continue;
        }
        if (v == 2u) break;
        __builtin_ia32_pause();
    }
    /* No tt_ns_blocked: caller holds a GDI reader stripe (gdi_shared_guard) and must not be suspended before releasing it. */
    while (__atomic_exchange_n(mu, 2u, __ATOMIC_ACQUIRE) != 0u)
        tt_futex_wait(mu, 2u, nullptr);
}
static WINAPI __attribute__((noinline, cold)) void gdi_obj_fast_wake(uint32_t *mu)
{
    tt_futex_wake(mu, 1);
}
static inline __attribute__((always_inline)) void gdi_obj_fast_lock(gdi_obj *o)
{
    uint32_t z = 0u;
    if (__builtin_expect(__atomic_load_n(&o->fast_mu, __ATOMIC_RELAXED) != 0u ||
                         !__atomic_compare_exchange_n(&o->fast_mu, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
        gdi_obj_fast_lock_slow(&o->fast_mu);
}
static inline __attribute__((always_inline)) bool gdi_obj_fast_trylock(gdi_obj *o)
{
    if (__builtin_expect(__atomic_load_n(&o->fast_mu, __ATOMIC_RELAXED) != 0u, 0)) return false;
    uint32_t z = 0u;
    return __atomic_compare_exchange_n(&o->fast_mu, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}
static inline __attribute__((always_inline)) void gdi_obj_fast_unlock(gdi_obj *o)
{
    if (__builtin_expect(__atomic_exchange_n(&o->fast_mu, 0u, __ATOMIC_RELEASE) == 2u, 0))
        gdi_obj_fast_wake(&o->fast_mu);
}
static constexpr uint32_t DC_FAST_SLOTS = 4096u;
struct alignas(64) dc_blt_slot {
    uint32_t seq;
    uint32_t handle;
    uint8_t *top;
    int32_t  pitch;
    int32_t  w, h;
    uint32_t bmp_handle;
};
extern dc_blt_slot g_dc_blt[DC_FAST_SLOTS];
struct gdi_shared_hold {
    int stripe = gdi_shared_try_enter();
    __attribute__((always_inline)) gdi_shared_hold() {}
    __attribute__((always_inline)) ~gdi_shared_hold() { if (stripe >= 0) gdi_shared_leave(stripe); }
};
/* the entry goes first: a thread that was ended stops in gdi_shared_leave and runs the entries that are left (bug: the
 * stripe was given back twice, the next gdi_lock() waited for ever) */
struct gdi_shared_guard : gdi_shared_hold {
    tt_unwind_entry on_unwind;
    __attribute__((always_inline)) gdi_shared_guard() : on_unwind((void *)(intptr_t)stripe, gdi_shared_leave_unwind, stripe >= 0) {}
    explicit operator bool() const { return stripe >= 0; }
    gdi_shared_guard(const gdi_shared_guard &) = delete;
    gdi_shared_guard &operator=(const gdi_shared_guard &) = delete;
};
struct gdi_shared_hold_ms {
    int stripe = gdi_shared_try_enter_ms();
    __attribute__((always_inline)) gdi_shared_hold_ms() {}
    __attribute__((always_inline)) ~gdi_shared_hold_ms() { if (stripe >= 0) gdi_shared_leave_ms(stripe); }
};
struct gdi_shared_guard_ms : gdi_shared_hold_ms {
    tt_unwind_entry on_unwind;
    __attribute__((always_inline)) gdi_shared_guard_ms() : on_unwind((void *)(intptr_t)stripe, gdi_shared_leave_unwind, stripe >= 0) {}
    __attribute__((always_inline)) ~gdi_shared_guard_ms() {}
    explicit operator bool() const { return stripe >= 0; }
    gdi_shared_guard_ms(const gdi_shared_guard_ms &) = delete;
    gdi_shared_guard_ms &operator=(const gdi_shared_guard_ms &) = delete;
};
/* Unwind-safe per-object fast_mu guard (must be declared after gdi_shared_guard* so unwind unlocks fast_mu before leaving the stripe). */
struct gdi_fast_mu_hold {
    gdi_obj *o = nullptr;
    __attribute__((always_inline)) explicit gdi_fast_mu_hold(gdi_obj *obj = nullptr) : o(obj) {}
    __attribute__((always_inline)) ~gdi_fast_mu_hold() { if (o) gdi_obj_fast_unlock(o); }
    gdi_fast_mu_hold(const gdi_fast_mu_hold &) = delete;
    gdi_fast_mu_hold &operator=(const gdi_fast_mu_hold &) = delete;
};
struct gdi_fast_mu_unwind : tt_unwind_entry {
    __attribute__((always_inline)) explicit gdi_fast_mu_unwind(void *obj = nullptr) : tt_unwind_entry(obj, gdi_obj_fast_unlock_unwind) {}
    __attribute__((always_inline)) void arm(void *obj)
    {
        if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) tt_unwind_locks.e[at].obj = obj;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
};
struct gdi_fast_mu_guard {
    gdi_fast_mu_hold hold;
    gdi_fast_mu_unwind on_unwind;
    __attribute__((always_inline)) gdi_fast_mu_guard() = default;
    __attribute__((always_inline)) explicit gdi_fast_mu_guard(gdi_obj *obj) : hold(obj), on_unwind(obj) {}
    __attribute__((always_inline)) void set(gdi_obj *obj) { hold.o = obj; on_unwind.arm(obj); }
    __attribute__((always_inline)) ~gdi_fast_mu_guard() = default;
    gdi_fast_mu_guard(const gdi_fast_mu_guard &) = delete;
    gdi_fast_mu_guard &operator=(const gdi_fast_mu_guard &) = delete;
};
static inline uint32_t gdi_rop2(int r, uint32_t p, uint32_t d)
{
    switch (r) {
    case 13: return p;
    case 1: return 0;
    case 16: return 0xFFFFFFFF;
    case 11: return d;
    case 7: return p ^ d;
    case 6: return ~d;
    }
    unsigned t = (unsigned)(r - 1);
    uint32_t o = 0;
    if (t & 1) o |= ~p & ~d;
    if (t & 2) o |= ~p & d;
    if (t & 4) o |= p & ~d;
    if (t & 8) o |= p & d;
    return o;   /* all 32 bits, alpha too, as Windows' DIB engine */
}
static inline __attribute__((always_inline)) bool gdi_brush_shared_safe(HGDIOBJ hb)
{
    gdi_brush *b = static_cast<gdi_brush *>(gdi_get_shared(hb, G_BRUSH));
    return !b || b->style != 5;
}
/* Shared-lock guard for private G_MEMDC draw/blit operations: acquires gdi_shared_guard_ms
 * + per-DC fast_mu via trylock (so contention or two-DC ordering falls back cleanly to exclusive gdi_lock). */
struct memdc_shared_lock {
    gdi_shared_guard_ms sg;
    gdi_fast_mu_guard mu;
    gdi_dc *dc = nullptr;
    __attribute__((always_inline)) explicit memdc_shared_lock(HDC h)
    {
        if (__builtin_expect(!sg, 0)) return;
        gdi_obj *o = gdi_get_shared(h, G_MEMDC);
        if (!o || !gdi_obj_fast_trylock(o)) return;
        gdi_dc *d = static_cast<gdi_dc *>(o);
        if (__builtin_expect(gdi_get_shared(h, G_MEMDC) == o && d->kind == 0 && d->type == G_MEMDC &&
                             !d->mf && !d->print &&
                             (!d->surface || (d->surface != default_bitmap && !d->surface->window_surface && !d->surface->kmt)), 1)) {
            mu.set(o);
            dc = d;
            return;
        }
        gdi_obj_fast_unlock(o);
    }
    __attribute__((always_inline)) ~memdc_shared_lock() = default;
    memdc_shared_lock(const memdc_shared_lock &) = delete;
    memdc_shared_lock &operator=(const memdc_shared_lock &) = delete;
};
struct memdc_shared_pair {
    gdi_shared_guard_ms sg;
    gdi_fast_mu_guard mu_d, mu_s;
    gdi_dc *dc = nullptr, *sdc = nullptr;
    __attribute__((always_inline)) memdc_shared_pair(HDC hd, HDC hs)
    {
        if (__builtin_expect(!sg, 0)) return;
        gdi_obj *od = gdi_get_shared(hd, G_MEMDC);
        if (!od || !gdi_obj_fast_trylock(od)) return;
        gdi_dc *d = static_cast<gdi_dc *>(od);
        if (__builtin_expect(gdi_get_shared(hd, G_MEMDC) != od || d->kind != 0 || d->type != G_MEMDC ||
                             d->mf || d->print ||
                             (d->surface && (d->surface == default_bitmap || d->surface->window_surface || d->surface->kmt)), 0)) {
            gdi_obj_fast_unlock(od);
            return;
        }
        if ((uint32_t)(uintptr_t)hd == (uint32_t)(uintptr_t)hs) {
            mu_d.set(od);
            dc = d; sdc = d;
            return;
        }
        gdi_obj *os = gdi_get_shared(hs, G_MEMDC);
        if (!os || os == od || !gdi_obj_fast_trylock(os)) {
            gdi_obj_fast_unlock(od);
            return;
        }
        gdi_dc *s = static_cast<gdi_dc *>(os);
        if (__builtin_expect(gdi_get_shared(hs, G_MEMDC) != os || s->kind != 0 || s->type != G_MEMDC ||
                             s->mf || s->print ||
                             (s->surface && (s->surface == default_bitmap || s->surface->window_surface || s->surface->kmt)), 0)) {
            gdi_obj_fast_unlock(os);
            gdi_obj_fast_unlock(od);
            return;
        }
        mu_d.set(od);
        mu_s.set(os);
        dc = d; sdc = s;
    }
    __attribute__((always_inline)) ~memdc_shared_pair() = default;
    memdc_shared_pair(const memdc_shared_pair &) = delete;
    memdc_shared_pair &operator=(const memdc_shared_pair &) = delete;
};
static constexpr uint32_t SURFACE_DRAW_WAITED = 1u << 31;
WINAPI __attribute__((noinline, cold)) void gdi_surface_draw_wait(gdi_bitmap *b);
static inline __attribute__((always_inline)) void gdi_surface_wait_idle(gdi_bitmap *b)
{
    if (__builtin_expect(b && __atomic_load_n(&b->draw_inflight, __ATOMIC_ACQUIRE) != 0u, 0))
        gdi_surface_draw_wait(b);
}
std::shared_ptr<uint8_t> gdi_surface_pin_draw(gdi_bitmap *b);
void gdi_surface_unpin_draw(gdi_bitmap *b, std::shared_ptr<uint8_t> backing);
static inline __attribute__((always_inline)) gdi_obj *gdi_get_locked_raw(HGDIOBJ h, int type = 0)
{
    /* Windows GDI handles are 32-bit values; upper 32 bits on x64 are ignored (Wine gdi32:gdiobj). */
    uint32_t v = (uint32_t)(uintptr_t)h, i = v & 0xFFFFu;
    gdi_obj *o = i ? gdi_slots[i].obj : nullptr;
    if (!o || o->handle != (HGDIOBJ)(uintptr_t)v) return nullptr;
    return gdi_type_matches(type, o->type) ? o : nullptr;
}
static inline __attribute__((always_inline)) gdi_obj *gdi_get_locked(HGDIOBJ h, int type = 0)
{
    gdi_obj *o = gdi_get_locked_raw(h, type);
    if (__builtin_expect(o && o->type == G_DC, 0)) {
        gdi_dc *dc = static_cast<gdi_dc *>(o);
        if (__builtin_expect(dc->kind == 1 && dc->surface &&
            __atomic_load_n(&dc->surface->draw_inflight, __ATOMIC_ACQUIRE) != 0u, 0))
            gdi_surface_draw_wait(dc->surface);
    }
    return o;
}
static inline gdi_dc *gdi_get_dc_locked(HDC h) { return static_cast<gdi_dc *>(gdi_get_locked(h, G_DC)); }
static inline gdi_dc *gdi_get_dc_nowait(HDC h) { return static_cast<gdi_dc *>(gdi_get_locked_raw(h, G_DC)); }
} // namespace tt_gdi
extern "C" int tt_gdi_lock_depth(void);
namespace tt_gdi {
static inline bool mem_bitmap_pinnable(const gdi_bitmap *b)
{
    return b && b->handle && !b->window_surface && !b->kmt && !b->view;
}
/* Whether r (surface pixels) of a bitmap can be written: the program can protect or free memory of its own that it draws in
 * (D3DKMTCreateDCFromMemory; not a DIB section's bits). Row by row where a row spans pages: the pages beside r do not count. */
static inline bool dib_writable(const gdi_bitmap *b, const RECT &r)
{
    if (!b || !b->kmt || !b->top) return true;
    int64_t x0 = std::max<LONG>(r.left, 0), y0 = std::max<LONG>(r.top, 0), x1 = std::min<LONG>(r.right, b->w), y1 = std::min<LONG>(r.bottom, b->h);
    if (x0 >= x1 || y0 >= y1) return true;
    size_t lead = (size_t)(x0 * b->bpp / 8), len = (size_t)((x1 * b->bpp + 7) / 8) - lead, step = (size_t)std::abs(b->pitch);
    uint8_t *lo = b->top + (ptrdiff_t)(b->pitch >= 0 ? y0 : y1 - 1) * b->pitch + lead;
    size_t rows = (size_t)(y1 - y0);
    if (step < 4096) return tt_mem_writable(lo, (rows - 1) * step + len);
    for (size_t k = 0; k < rows; k++) if (!tt_mem_writable(lo + k * step, len)) return false;
    return true;
}
struct blit_pin {
    gdi_bitmap *db = nullptr;
    gdi_bitmap *sb = nullptr;
    gdi_brush *br = nullptr;
    bool active = false;
    void pin(gdi_bitmap *d, const gdi_bitmap *s, const gdi_brush *b)
    {
        db = d && d->handle && !d->stock ? d : nullptr;
        sb = s && s->handle && !s->stock ? const_cast<gdi_bitmap *>(s) : nullptr;
        br = b && b->handle && !b->stock ? const_cast<gdi_brush *>(b) : nullptr;
        if (db) db->selected++;
        if (sb) sb->selected++;
        if (br) br->selected++;
        active = true;
    }
    void unpin()   /* caller must hold gdi_lock */
    {
        if (!active) return;
        active = false;
        if (br) deselect(br);
        if (sb) deselect(sb);
        if (db) deselect(db);
    }
    ~blit_pin() { unpin(); }
};
/* do these bytes overlap b's pixels? */
static inline bool bitmap_overlaps(const gdi_bitmap *b, const void *p, size_t n)
{
    uintptr_t lo = (uintptr_t)b->top, span = (size_t)(b->h - 1) * (size_t)std::abs(b->pitch);
    if (b->pitch < 0) lo -= span;
    return (uintptr_t)p < lo + span + (size_t)b->stride && lo < (uintptr_t)p + n;
}
static inline void snapshot_bitmap(const gdi_bitmap *b, gdi_bitmap *out)
{
    out->w = b->w; out->h = b->h; out->bpp = b->bpp; out->stride = b->stride;
    out->top = b->top; out->pitch = b->pitch; out->dib = b->dib;
    out->kmt = b->kmt;
    out->ncolors = b->ncolors;
    if (b->bpp <= 8) memcpy(out->pal, b->pal, sizeof out->pal);
    out->bitfields = b->bitfields;
    memcpy(out->masks, b->masks, sizeof out->masks);
}
} // namespace tt_gdi
using namespace tt_gdi;

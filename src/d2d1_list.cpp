/* d2d1_list.cpp: ID2D1CommandList: what a device context draws while a list is its target, kept as
 * one ListOp per call and replayed into an ID2D1CommandSink: the application's (Stream) or one of the
 * two here, which draw the list on a context (list_play) or measure it (list_bounds).
 *
 * Brushes are copied (the application may change them afterwards), other objects are referenced.
 * The drawing state is recorded when a drawing call finds it changed, so the setters cost nothing.
 * Only closed lists can be drawn and nothing is added to a closed one: lists cannot contain themselves. */
#include "d2d1_effect.h"
#include "util/call_refs.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <float.h>

extern bool tt_process_is_shutting_down(void);

namespace d2d {

static tt::FiberVal<bool> tl_cmdlist_draining;
static tt::FiberObj<std::vector<tt::IUnknown *>> tl_cmdlist_pending;

static void cmdlist_drain(CommandList *self)
{
    if (!self->refs.empty() || (!tl_cmdlist_draining.get() && tl_cmdlist_pending.peek() && !tl_cmdlist_pending.peek()->empty())) {
        if (tl_cmdlist_draining.get()) {
            if (auto *pending = tl_cmdlist_pending.get();
                pending && tt::try_vec_grow(*pending, pending->size() + self->refs.size())) {
                while (!self->refs.empty()) {
                    tt::IUnknown *o = self->refs.back();
                    self->refs.pop_back();
                    if (o) pending->push_back(o);
                }
            }
        } else if (tl_cmdlist_draining.set(true)) {
            tt::UnwindUndo drain_undo((void *)1, [](void *) {
                if (!tt_unwind_ending && tt_cur_fiber_tls) tl_cmdlist_draining.set(false);
            });
            for (;;) {
                tt::IUnknown *o = nullptr;
                if (auto *pending = tl_cmdlist_pending.peek(); pending && !pending->empty()) {
                    o = pending->back();
                    pending->pop_back();
                } else if (!self->refs.empty()) {
                    o = self->refs.back();
                    self->refs.pop_back();
                } else {
                    break;
                }
                if (o) tt::com_release_safe(o);
            }
            drain_undo.end();
            tl_cmdlist_draining.set(false);
        }
        while (!self->refs.empty()) {
            tt::IUnknown *o = self->refs.back();
            self->refs.pop_back();
            if (o) tt::com_release_safe(o);
        }
    }
    while (!self->blocks.empty()) {
        void *b = self->blocks.back();
        self->blocks.pop_back();
        free(b);
    }
    if (Device *d = self->dev) {
        self->dev = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        d->Release();
    }
}

void CommandList::destroy(void *p)
{
    auto *self = static_cast<CommandList *>(p);
    if (!self || tt_unwind_ending) return;
    self->unpublish();
    /* H81-DLK-04: pin & unlock any held FLock across BOTH refs drain and dev->Release()
     * (and before constructing UnwindUndo) so Device::destroy never runs under Factory::lock. */
    Factory *f = t_flock_factory.get();
    if (f) f->AddRef();
    {
        FUnlock u(f, /*defer_drain=*/true);
        tt::UnwindUndo f_u(f, [](void *q) { if (q && !tt_unwind_ending) static_cast<Factory *>(q)->Release(); });
        tt::UnwindUndo retry(self, destroy);
        u.drain();
        cmdlist_drain(self);
        retry.end();
        f_u.end();
    }
    if (f) pin_release(static_cast<ID2D1Factory8 *>(f));
    delete self;
}

CommandList::~CommandList()
{
    while (!blocks.empty()) {
        void *b = blocks.back();
        blocks.pop_back();
        free(b);
    }
}
HRESULT WINAPI CommandList::Close()
{
    HRESULT hr;
    {
        FLock l(dev->factory);
        if (closed) return D2DERR_WRONG_STATE;
        balance();
        closed = true;
        AddRef();   /* the target's reference may be the last one */
        if (attached) rt_detach_list(attached);
        hr = error;
    }
    Release();
    return hr;
}

/* ---- recording ---- */
#define TRY(e) do { HRESULT hr_ = (e); if (FAILED(hr_)) return hr_; } while (0)
void CommandList::sync(const ListState &s)
{
    bool all = !synced;   /* everything once: a sink has no state before that */
    synced = true;
    if (all || s.aa != st.aa) add(ListOp::AA).u = s.aa;
    if (all || s.blend != st.blend) add(ListOp::BLEND).u = s.blend;
    if (all || s.unit != st.unit) add(ListOp::UNIT).u = s.unit;
    if (all || s.text_aa != st.text_aa) add(ListOp::TEXT_AA).u = s.text_aa;
    if (all || s.t1 != st.t1 || s.t2 != st.t2) { ListOp &o = add(ListOp::TAGS); o.t[0] = s.t1; o.t[1] = s.t2; }
    if (all || memcmp(&s.xf, &st.xf, sizeof s.xf)) add(ListOp::TRANSFORM).m = s.xf;
    if (s.params != st.params) add(ListOp::PARAMS).o[0] = keep(s.params);
    st = s;
}
/* a copy of the brush as it is now */
HRESULT CommandList::brush(ID2D1Brush *b, void **out)
{
    auto c = brush_core(b);
    if (!c) return E_INVALIDARG;
    if (c->factory != dev->factory) return D2DERR_WRONG_FACTORY;
    if (c->bmp && c->bmp->dev->factory != dev->factory) return D2DERR_WRONG_FACTORY;
    if (c->bmp && c->bmp->dev->dev != dev->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    BrushCore k = *c;
    if (k.img) TRY(take_image(k.img));
    ID2D1Brush *n = brush_clone(k);
    if (!n) return E_OUTOFMEMORY;
    if (auto nc = brush_core(n)) nc->frozen = true;
    refs.push_back(n);
    *out = n;
    return S_OK;
}
HRESULT CommandList::stroke_style(ID2D1StrokeStyle *s)
{
    StrokeProps sp;
    return !s || stroke_props_of(s, &sp) ? S_OK : E_INVALIDARG;
}
HRESULT CommandList::check_geometry(ID2D1Geometry *g)
{
    GeometryImpl *gi = geometry_impl(g);
    if (!gi) return E_INVALIDARG;
    HRESULT hr = geometry_factory(gi) == dev->factory ? S_OK : D2DERR_WRONG_FACTORY;
    geometry_release(gi);
    return hr;
}
static HRESULT check_bitmap(Device *dev, ID2D1Image *img)
{
    auto b = bitmap_of(img, dev->factory);
    return !b ? E_INVALIDARG : b->dev->factory != dev->factory ? D2DERR_WRONG_FACTORY : b->dev->dev == dev->dev ? S_OK : D2DERR_WRONG_RESOURCE_DOMAIN;
}
HRESULT CommandList::take_image(ID2D1Image *&img)
{
    if (bitmap_of(img, dev->factory)) return check_bitmap(dev, img);
    if (auto e = effect_of(img)) {
        /* as it is now, like a brush: the list does not change with the effect */
        Effect *copy;
        int below = -1;   /* the deepest list in the graph */
        TRY(effect_snapshot(e.get(), dev, &copy, &below));
        refs.push_back(&copy->output);
        depth = std::max(depth, below + 1);
        img = &copy->output;
        return S_OK;
    }
    auto l = list_of(img);
    if (!l) return not_image(img, dev->factory);
    if (l->dev->factory != dev->factory) return D2DERR_WRONG_FACTORY;   /* its lock is not the one held */
    if (l->dev->dev != dev->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    TRY(l->usable());
    if (l.get() == this) return D2DERR_CYCLIC_GRAPH;
    if (depth <= l->depth) depth = l->depth + 1;
    return S_OK;
}
static void rects(ListOp &o, const D2D1_RECT_F *a, const D2D1_RECT_F *b)
{
    if (a) { o.r[0] = *a; o.has0 = true; }
    if (b) { o.r[1] = *b; o.has1 = true; }
}
HRESULT CommandList::clear(const D2D1_COLOR_F *c)
{
    D2D1_COLOR_F col = c ? *c : D2D1_COLOR_F{ 0, 0, 0, 0 };
    if (drawn || col.a != 0) group = true;   /* the usual transparent Clear at the start changes nothing */
    if (col.a != 0) drawn = true;
    add(ListOp::CLEAR).c = col;
    return S_OK;
}
HRESULT CommandList::glyphs(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, ID2D1Brush *b, UINT32 measuring)
{
    if (!run) return S_OK;   /* like drawing it */
    DWRITE_GLYPH_RUN rsnap;
    memset(&rsnap, 0, sizeof rsnap);
    if (!tt_probe_peek_copy(&rsnap, run, sizeof rsnap)) return E_INVALIDARG;
    if (!rsnap.fontFace || !rsnap.glyphCount) return S_OK;
    if (!rsnap.glyphIndices) return E_INVALIDARG;
    IDWriteFontFace *face = rsnap.fontFace;
    if (!tt_probe_com_slots(face, { 8, 10, 14 }, true)) return E_INVALIDARG;
    /* the runs and their arrays in one block, the arrays by falling alignment */
    struct Block { DWRITE_GLYPH_RUN run; DWRITE_GLYPH_RUN_DESCRIPTION desc; };
    size_t n = rsnap.glyphCount, chars = 0, map = 0, loc = 0;
    DWRITE_GLYPH_RUN_DESCRIPTION dsnap;
    memset(&dsnap, 0, sizeof dsnap);
    if (desc) {
        if (!tt_peek_copy(&dsnap, desc, sizeof dsnap)) return E_INVALIDARG;
        chars = dsnap.string ? dsnap.stringLength : 0;
        map = dsnap.clusterMap ? dsnap.stringLength : 0;
        if (dsnap.localeName) {
            size_t slen = 0;
            if (!tt_peek_len(dsnap.localeName, &slen)) return E_INVALIDARG;
            loc = slen + 1;
        }
    }
    size_t idx_bytes = 0, adv_bytes = 0, off_bytes = 0, str_bytes = 0, map_bytes = 0;
    if (!tt::checked_mul(n, sizeof(UINT16), &idx_bytes) || !tt_mem_readable(rsnap.glyphIndices, idx_bytes) ||
        (rsnap.glyphAdvances && (!tt::checked_mul(n, sizeof(FLOAT), &adv_bytes) || !tt_mem_readable(rsnap.glyphAdvances, adv_bytes))) ||
        (rsnap.glyphOffsets && (!tt::checked_mul(n, sizeof(DWRITE_GLYPH_OFFSET), &off_bytes) || !tt_mem_readable(rsnap.glyphOffsets, off_bytes))) ||
        (chars && (!tt::checked_mul(chars, sizeof(WCHAR), &str_bytes) || !tt_mem_readable(dsnap.string, str_bytes))) ||
        (map && (!tt::checked_mul(map, sizeof(UINT16), &map_bytes) || !tt_mem_readable(dsnap.clusterMap, map_bytes))))
        return E_INVALIDARG;
    size_t per_glyph = sizeof(DWRITE_GLYPH_OFFSET) + sizeof(FLOAT) + sizeof(UINT16);
    size_t glyph_bytes = 0, text_units = 0, text_bytes = 0, size_total = 0;
    if (!tt::checked_mul(n, per_glyph, &glyph_bytes) ||
        !tt::checked_add(chars, map, &text_units) || !tt::checked_add(text_units, loc, &text_units) ||
        !tt::checked_mul(text_units, sizeof(WCHAR), &text_bytes) ||
        !tt::checked_add(sizeof(Block), glyph_bytes, &size_total) ||
        !tt::checked_add(size_total, text_bytes, &size_total) ||
        !tt::can_alloc_hw(size_total))
        return E_OUTOFMEMORY;
    uint8_t *raw = (uint8_t *)malloc(size_total);
    if (!raw) return E_OUTOFMEMORY;
    uint8_t *p = raw;
    Block *k = (Block *)p;
    memset(k, 0, sizeof *k);
    p += sizeof *k;
    auto copy = [&p](auto *&field, size_t count) -> bool {
        if (!field) return true;
        size_t bytes = count * sizeof *field;
        if (bytes && !tt_peek_copy(p, field, bytes)) return false;
        field = (decltype(+field))p;
        p += bytes;
        return true;
    };
    k->run = rsnap;
    bool ok = copy(k->run.glyphOffsets, n) && copy(k->run.glyphAdvances, n) && copy(k->run.glyphIndices, n);
    if (ok && desc) {
        k->desc = dsnap;
        ok = copy(k->desc.clusterMap, map) && copy(k->desc.string, chars) && copy(k->desc.localeName, loc);
        if (ok && loc) ((WCHAR *)k->desc.localeName)[loc - 1] = 0;
    }
    if (!ok) { free(raw); return E_INVALIDARG; }
    AddRef();
    bool alive = true;
    {
        FUnlock u(dev->factory, /*defer_drain=*/true);
        tt::UnwindUndo self_u(static_cast<ID2D1CommandList *>(this), [](void *p) {
            if (p && !tt_unwind_ending) static_cast<ID2D1CommandList *>(p)->Release();
        });
        tt::UnwindUndo raw_u(raw, [](void *p) {
            if (p && !tt_unwind_ending) free(p);
        });
        tt::UnwindUndo face_u(nullptr, [](void *p) {
            if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p));
        });
        u.drain();
        { tt::AppCall ac; face->AddRef(); }
        face_u.held(face);
        self_u.end();
        alive = (Release() != 0);
        if (!alive) {
            raw_u.end();
            free(raw);
            face_u.end();
            tt::com_release_safe(face);
        } else {
            face_u.end();
            raw_u.end();
        }
    }
    if (!alive) return D2DERR_WRONG_STATE;
    void *br = nullptr;
    HRESULT hr = (closed || !attached) ? D2DERR_WRONG_STATE : brush(b, &br);
    if (FAILED(hr)) {
        free(raw);
        FUnlock u(dev->factory, /*defer_drain=*/true);
        tt::UnwindUndo face_u(face, [](void *p) {
            if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p));
        });
        u.drain();
        face_u.end();
        tt::com_release_safe(face);
        return hr;
    }
    blocks.push_back(raw);
    refs.push_back(face);
    ListOp &o = add_draw(ListOp::GLYPHS);
    o.p[0] = origin;
    o.u = measuring;
    o.o[0] = &k->run;
    o.o[1] = desc ? &k->desc : nullptr;
    o.o[2] = br;
    return S_OK;
}
HRESULT CommandList::line(D2D1_POINT_2F p0, D2D1_POINT_2F p1, ID2D1Brush *b, float w, ID2D1StrokeStyle *s)
{
    void *br;
    TRY(stroke_style(s));
    TRY(brush(b, &br));
    ListOp &o = add_draw(ListOp::LINE);
    o.p[0] = p0; o.p[1] = p1; o.f = w;
    o.o[1] = br; o.o[2] = keep(s);
    return S_OK;
}
HRESULT CommandList::geometry(ID2D1Geometry *g, ID2D1Brush *b, float w, ID2D1StrokeStyle *s)
{
    void *br;
    TRY(check_geometry(g));
    TRY(stroke_style(s));
    TRY(brush(b, &br));
    ListOp &o = add_draw(ListOp::GEOMETRY);
    o.f = w;
    o.o[0] = keep(g); o.o[1] = br; o.o[2] = keep(s);
    return S_OK;
}
HRESULT CommandList::rectangle(const D2D1_RECT_F &r, ID2D1Brush *b, float w, ID2D1StrokeStyle *s)
{
    void *br;
    TRY(stroke_style(s));
    TRY(brush(b, &br));
    ListOp &o = add_draw(ListOp::RECTANGLE);
    o.r[0] = r; o.f = w;
    o.o[1] = br; o.o[2] = keep(s);
    return S_OK;
}
HRESULT CommandList::bitmap(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, float opacity, UINT32 interp, const D2D1_RECT_F *src, const D2D1_MATRIX_4X4_F *persp)
{
    TRY(check_bitmap(dev, bmp));
    void *block = nullptr;
    if (persp) {
        if (!(block = malloc(sizeof *persp))) return E_OUTOFMEMORY;
        memcpy(block, persp, sizeof *persp);
        blocks.push_back(block);
    }
    ListOp &o = add_draw(ListOp::BITMAP);
    rects(o, dst, src);
    o.f = opacity; o.u = interp;
    o.o[0] = keep(bmp); o.o[1] = block;
    return S_OK;
}
HRESULT CommandList::image(ID2D1Image *img, const D2D1_POINT_2F *offset, const D2D1_RECT_F *rect, UINT32 interp, UINT32 composite)
{
    TRY(take_image(img));
    ListOp &o = add_draw(ListOp::IMAGE);
    if (composite != D2D1_COMPOSITE_MODE_SOURCE_OVER) group = true;
    rects(o, nullptr, rect);
    if (offset) { o.p[0] = *offset; o.has0 = true; }
    o.u = interp; o.u2 = composite;
    o.o[0] = keep(img);
    return S_OK;
}
HRESULT CommandList::opacity_mask(ID2D1Bitmap *mask, ID2D1Brush *b, const D2D1_RECT_F *dst, const D2D1_RECT_F *src)
{
    if (st.aa != D2D1_ANTIALIAS_MODE_ALIASED) return D2DERR_WRONG_STATE;
    void *br;
    TRY(check_bitmap(dev, mask));
    TRY(brush(b, &br));
    ListOp &o = add_draw(ListOp::OPACITY_MASK);
    rects(o, dst, src);
    o.o[0] = keep(mask); o.o[1] = br;
    return S_OK;
}
HRESULT CommandList::mesh(tt::IUnknown *m, ID2D1Brush *b)
{
    MeshTriangles t;
    void *br;
    TRY(mesh_triangles(m, dev->factory, t));
    if (st.aa != D2D1_ANTIALIAS_MODE_ALIASED) return D2DERR_WRONG_STATE;
    TRY(brush(b, &br));
    ListOp &o = add_draw(ListOp::MESH);
    o.o[0] = keep(t.keep.get()); o.o[1] = br;
    return S_OK;
}
HRESULT CommandList::ink(tt::IUnknown *i, ID2D1Brush *b, tt::IUnknown *style)
{
    void *br;
    TRY(ink_polys(i, style, dev->factory, IDENTITY, 1, nullptr));
    TRY(brush(b, &br));
    ListOp &o = add_draw(ListOp::INK);
    o.o[0] = keep(i); o.o[1] = br; o.o[2] = keep(style);
    return S_OK;
}
HRESULT CommandList::sprites(tt::IUnknown *batch, UINT32 start, UINT32 n, ID2D1Bitmap *bmp, UINT32 interp, UINT32 options)
{
    const Sprite *s;
    if (st.aa != D2D1_ANTIALIAS_MODE_ALIASED) return D2DERR_WRONG_STATE;
    TRY(sprites_of(batch, dev, start, n, &s));
    TRY(check_bitmap(dev, bmp));
    ListOp &o = add_draw(ListOp::SPRITES);
    o.n[0] = start; o.n[1] = n; o.u = interp; o.u2 = options;
    o.o[0] = keep(batch); o.o[1] = keep(bmp);
    return S_OK;
}
HRESULT CommandList::gradient_mesh(tt::IUnknown *mesh)
{
    TRY(gradient_mesh_patches(mesh, dev, nullptr, nullptr));
    ListOp &o = add_draw(ListOp::GRADIENT_MESH);
    o.o[0] = keep(mesh);
    return S_OK;
}
HRESULT CommandList::gdi_metafile(tt::IUnknown *mf, const D2D1_POINT_2F *offset)
{
    TRY(gdi_metafile_check(mf, dev->factory));
    ListOp &o = add_draw(ListOp::GDI_METAFILE);
    o.o[0] = keep(mf);
    if (offset) { o.has0 = true; o.p[0] = *offset; }
    return S_OK;
}
HRESULT CommandList::gdi_metafile1(tt::IUnknown *mf, const D2D1_RECT_F *dst, const D2D1_RECT_F *src)
{
    TRY(gdi_metafile_check(mf, dev->factory));
    ListOp &o = add_draw(ListOp::GDI_METAFILE1);
    o.o[0] = keep(mf);
    if (dst) { o.has0 = true; o.r[0] = *dst; }
    if (src) { o.has1 = true; o.r[1] = *src; }
    return S_OK;
}
HRESULT CommandList::fill_geometry(ID2D1Geometry *g, ID2D1Brush *b, ID2D1Brush *opacity)
{
    void *br, *ob = nullptr;
    TRY(check_geometry(g));
    auto c = brush_core(b);
    if (opacity && c && c->kind != BR_BITMAP) return D2DERR_INCOMPATIBLE_BRUSH_TYPES;
    TRY(brush(b, &br));
    if (opacity) TRY(brush(opacity, &ob));
    ListOp &o = add_draw(ListOp::FILL_GEOMETRY);
    o.o[0] = keep(g); o.o[1] = br; o.o[2] = ob;
    return S_OK;
}
HRESULT CommandList::fill_rectangle(const D2D1_RECT_F &r, ID2D1Brush *b)
{
    void *br;
    TRY(brush(b, &br));
    ListOp &o = add_draw(ListOp::FILL_RECTANGLE);
    o.r[0] = r; o.o[1] = br;
    return S_OK;
}
HRESULT CommandList::push_clip(const D2D1_RECT_F &r, UINT32 aa)
{
    ListOp &o = add(ListOp::PUSH_CLIP);
    o.r[0] = r; o.u = aa;
    open.push_back(ListOp::PUSH_CLIP);
    return S_OK;
}
HRESULT CommandList::push_layer(const D2D1_LAYER_PARAMETERS &p, ID2D1Layer *layer)
{
    Pin<Layer> lpin;
    if (layer) {
        lpin = live_pin<Layer>(layer, ObjKind::Layer);
        if (!lpin) return E_INVALIDARG;
        if (lpin->factory != dev->factory) return D2DERR_WRONG_FACTORY;
    }
    void *ob = nullptr;
    if (p.geometricMask) TRY(check_geometry(p.geometricMask));
    if (p.opacityBrush) TRY(brush(p.opacityBrush, &ob));
    auto *block = (D2D1_LAYER_PARAMETERS *)malloc(sizeof p);
    if (!block) return E_OUTOFMEMORY;
    blocks.push_back(block);
    memset(block, 0, sizeof *block);
    block->contentBounds = p.contentBounds;
    block->geometricMask = p.geometricMask;
    block->maskAntialiasMode = p.maskAntialiasMode;
    block->maskTransform = p.maskTransform;
    block->opacity = p.opacity;
    block->opacityBrush = (ID2D1Brush *)ob;
    block->layerOptions = p.layerOptions;
    keep(p.geometricMask);
    ListOp &o = add(ListOp::PUSH_LAYER);
    o.o[0] = block; o.o[1] = keep(layer);
    open.push_back(ListOp::PUSH_LAYER);
    return S_OK;
}
HRESULT CommandList::pop(UINT32 push)
{
    if (open.empty()) return D2DERR_PUSH_POP_UNBALANCED;   /* as on a target */
    if (open.back() != push) return D2DERR_POP_CALL_DID_NOT_MATCH_PUSH;
    open.pop_back();
    add(push == ListOp::PUSH_CLIP ? ListOp::POP_CLIP : ListOp::POP_LAYER);
    return S_OK;
}
bool CommandList::balance()
{
    bool any = !open.empty();
    while (!open.empty()) pop(open.back());
    return any;
}

/* ---- replay ---- */
static void release_sink_guest(void *p) { tt::AppCall ac; ((tt::IUnknown *)p)->Release(); }
/* blend modes the first sink version does not know go to the version that does; without it source over */
static HRESULT sink_blend(ID2D1CommandSink *sink, UINT32 b, tt::CallRefs *refs)
{
    if (b <= D2D1_PRIMITIVE_BLEND_COPY) {
        if (refs) { tt::AppCall ac; return sink->SetPrimitiveBlend(b); }
        return sink->SetPrimitiveBlend(b);
    }
    HRESULT hr;
    void *s = nullptr;
    auto qi_call = [&](const GUID &iid) {
        if (refs) { GUID local_iid = iid; tt::AppCall ac; return sink->QueryInterface(local_iid, &s); }
        return sink->QueryInterface(iid, &s);
    };
    if (b == D2D1_PRIMITIVE_BLEND_MAX) {
        if (SUCCEEDED(qi_call(IID_ID2D1CommandSink4)) && s) {
            if (refs) {
                if (!tt_probe_com_iface(s, 34, true)) {
                    if (tt_probe_com_iface(s, 3, true)) release_sink_guest(s);
                    return E_INVALIDARG;
                }
                refs->hold(s, release_sink_guest);
                { tt::AppCall ac; hr = ((ID2D1CommandSink4 *)s)->SetPrimitiveBlend2(b); }
                refs->undo(s);
            } else {
                hr = ((ID2D1CommandSink4 *)s)->SetPrimitiveBlend2(b);
                ((ID2D1CommandSink4 *)s)->Release();
            }
            return hr;
        }
    } else if (SUCCEEDED(qi_call(IID_ID2D1CommandSink1)) && s) {
        if (refs) {
            if (!tt_probe_com_iface(s, 29, true)) {
                if (tt_probe_com_iface(s, 3, true)) release_sink_guest(s);
                return E_INVALIDARG;
            }
            refs->hold(s, release_sink_guest);
            { tt::AppCall ac; hr = ((ID2D1CommandSink1 *)s)->SetPrimitiveBlend1(b); }
            refs->undo(s);
        } else {
            hr = ((ID2D1CommandSink1 *)s)->SetPrimitiveBlend1(b);
            ((ID2D1CommandSink1 *)s)->Release();
        }
        return hr;
    }
    if (refs) { tt::AppCall ac; return sink->SetPrimitiveBlend(D2D1_PRIMITIVE_BLEND_SOURCE_OVER); }
    return sink->SetPrimitiveBlend(D2D1_PRIMITIVE_BLEND_SOURCE_OVER);
}
/* a drawing call of a later sink version; shortcut: a sink without that version is not given it */
template <class S, size_t Slots, class F> static HRESULT sink_later(ID2D1CommandSink *k, const GUID &iid, tt::CallRefs *refs, F call)
{
    void *s = nullptr;
    HRESULT qhr;
    if (refs) { GUID local_iid = iid; tt::AppCall ac; qhr = k->QueryInterface(local_iid, &s); }
    else qhr = k->QueryInterface(iid, &s);
    if (FAILED(qhr) || !s) return S_OK;
    HRESULT hr;
    if (refs) {
        if (!tt_probe_com_iface(s, Slots, true)) {
            if (tt_probe_com_iface(s, 3, true)) release_sink_guest(s);
            return E_INVALIDARG;
        }
        refs->hold(s, release_sink_guest);
        { tt::AppCall ac; hr = call((S *)s); }
        refs->undo(s);
    } else {
        hr = call((S *)s);
        ((S *)s)->Release();
    }
    return hr;
}
static HRESULT sink_glyphs_guest(ID2D1CommandSink *k, const ListOp &o)
{
    const auto *src_run = (const DWRITE_GLYPH_RUN *)o.o[0];
    const auto *src_desc = (const DWRITE_GLYPH_RUN_DESCRIPTION *)o.o[1];
    struct Block { DWRITE_GLYPH_RUN run; DWRITE_GLYPH_RUN_DESCRIPTION desc; };
    size_t n = src_run->glyphCount;
    size_t chars = (src_desc && src_desc->string) ? src_desc->stringLength : 0;
    size_t map = (src_desc && src_desc->clusterMap) ? src_desc->stringLength : 0;
    size_t loc = 0;
    if (src_desc && src_desc->localeName) {
        const WCHAR *s = src_desc->localeName;
        while (s[loc]) loc++;
        loc++;
    }
    size_t per_glyph = sizeof(DWRITE_GLYPH_OFFSET) + sizeof(FLOAT) + sizeof(UINT16);
    size_t glyph_bytes = 0, text_units = 0, text_bytes = 0, total = 0;
    if (!tt::checked_mul(n, per_glyph, &glyph_bytes) ||
        !tt::checked_add(chars, map, &text_units) || !tt::checked_add(text_units, loc, &text_units) ||
        !tt::checked_mul(text_units, sizeof(WCHAR), &text_bytes) ||
        !tt::checked_add(sizeof(Block), glyph_bytes, &total) ||
        !tt::checked_add(total, text_bytes, &total))
        return E_OUTOFMEMORY;
    uint8_t *raw = (uint8_t *)tt_heap_alloc(total, true);
    if (!raw) return E_OUTOFMEMORY;
    tt::UnwindUndo raw_undo(raw, [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
    uint8_t *p = raw;
    Block *bk = (Block *)p;
    p += sizeof *bk;
    auto stage = [&p](auto *&field, size_t count) {
        if (!field) return;
        size_t bytes = count * sizeof *field;
        if (bytes) memcpy(p, field, bytes);
        field = (decltype(+field))p;
        p += bytes;
    };
    bk->run = *src_run;
    stage(bk->run.glyphOffsets, n);
    stage(bk->run.glyphAdvances, n);
    stage(bk->run.glyphIndices, n);
    if (src_desc) {
        bk->desc = *src_desc;
        stage(bk->desc.clusterMap, map);
        stage(bk->desc.string, chars);
        stage(bk->desc.localeName, loc);
    }
    HRESULT hr;
    { tt::AppCall ac; hr = k->DrawGlyphRun(o.p[0], &bk->run, src_desc ? &bk->desc : nullptr, (ID2D1Brush *)o.o[2], o.u); }
    raw_undo.end();
    tt_heap_free(raw);
    return hr;
}
static HRESULT sink_op(ID2D1CommandSink *k, const ListOp &o, tt::CallRefs *refs)
{
    D2D1_RECT_F sr0 = {}, sr1 = {};
    const D2D1_RECT_F *r0 = o.has0 ? (refs ? &(sr0 = o.r[0]) : &o.r[0]) : nullptr;
    const D2D1_RECT_F *r1 = o.has1 ? (refs ? &(sr1 = o.r[1]) : &o.r[1]) : nullptr;
    auto *b1 = (ID2D1Brush *)o.o[1];
    auto *s2 = (ID2D1StrokeStyle *)o.o[2];
    switch (o.op) {
    case ListOp::BLEND: return sink_blend(k, o.u, refs);
    case ListOp::INK:
        return sink_later<ID2D1CommandSink2, 32>(k, IID_ID2D1CommandSink2, refs, [&](ID2D1CommandSink2 *s) { return s->DrawInk((tt::IUnknown *)o.o[0], b1, (tt::IUnknown *)o.o[2]); });
    case ListOp::SPRITES:
        return sink_later<ID2D1CommandSink3, 33>(k, IID_ID2D1CommandSink3, refs, [&](ID2D1CommandSink3 *s) {
            return s->DrawSpriteBatch((tt::IUnknown *)o.o[0], o.n[0], o.n[1], (ID2D1Bitmap *)o.o[1], o.u, o.u2);
        });
    case ListOp::GRADIENT_MESH:
        return sink_later<ID2D1CommandSink2, 32>(k, IID_ID2D1CommandSink2, refs, [&](ID2D1CommandSink2 *s) {
            return s->DrawGradientMesh((tt::IUnknown *)o.o[0]);
        });
    case ListOp::GDI_METAFILE1:
        return sink_later<ID2D1CommandSink2, 32>(k, IID_ID2D1CommandSink2, refs, [&](ID2D1CommandSink2 *s) {
            return s->DrawGdiMetafile1((tt::IUnknown *)o.o[0], r0, r1);
        });
    case ListOp::GLYPHS:
        if (refs) return sink_glyphs_guest(k, o);
        break;
    default: break;
    }
    D2D1_MATRIX_3X2_F sm = {};
    D2D1_COLOR_F sc = {};
    D2D1_POINT_2F sp0 = {};
    D2D1_MATRIX_4X4_F spersp = {};
    D2D1_LAYER_PARAMETERS slp;
    memset(&slp, 0, sizeof slp);
    if (refs) {
        if (o.op == ListOp::TRANSFORM) sm = o.m;
        else if (o.op == ListOp::CLEAR) sc = o.c;
        else if (o.op == ListOp::RECTANGLE || o.op == ListOp::FILL_RECTANGLE || o.op == ListOp::PUSH_CLIP) sr0 = o.r[0];
        else if (o.op == ListOp::IMAGE || o.op == ListOp::GDI_METAFILE) sp0 = o.p[0];
        else if (o.op == ListOp::BITMAP && o.o[1]) spersp = *(const D2D1_MATRIX_4X4_F *)o.o[1];
        else if (o.op == ListOp::PUSH_LAYER) slp = *(const D2D1_LAYER_PARAMETERS *)o.o[0];
    }
    auto run_direct = [&]() -> HRESULT {
        switch (o.op) {
        case ListOp::AA: return k->SetAntialiasMode(o.u);
        case ListOp::TEXT_AA: return k->SetTextAntialiasMode(o.u);
        case ListOp::TAGS: return k->SetTags(o.t[0], o.t[1]);
        case ListOp::PARAMS: return k->SetTextRenderingParams((IDWriteRenderingParams *)o.o[0]);
        case ListOp::TRANSFORM: return k->SetTransform(refs ? &sm : &o.m);
        case ListOp::UNIT: return k->SetUnitMode(o.u);
        case ListOp::CLEAR: return k->Clear(refs ? &sc : &o.c);
        case ListOp::GLYPHS: return k->DrawGlyphRun(o.p[0], (DWRITE_GLYPH_RUN *)o.o[0], (DWRITE_GLYPH_RUN_DESCRIPTION *)o.o[1], (ID2D1Brush *)o.o[2], o.u);
        case ListOp::LINE: return k->DrawLine(o.p[0], o.p[1], b1, o.f, s2);
        case ListOp::GEOMETRY: return k->DrawGeometry((ID2D1Geometry *)o.o[0], b1, o.f, s2);
        case ListOp::RECTANGLE: return k->DrawRectangle(refs ? &sr0 : &o.r[0], b1, o.f, s2);
        case ListOp::BITMAP: return k->DrawBitmap((ID2D1Bitmap *)o.o[0], r0, o.f, o.u, r1, o.o[1] ? (refs ? &spersp : (D2D1_MATRIX_4X4_F *)o.o[1]) : nullptr);
        case ListOp::IMAGE: return k->DrawImage((ID2D1Image *)o.o[0], o.has0 ? (refs ? &sp0 : &o.p[0]) : nullptr, r1, o.u, o.u2);
        case ListOp::OPACITY_MASK: return k->FillOpacityMask((ID2D1Bitmap *)o.o[0], b1, r0, r1);
        case ListOp::MESH: return k->FillMesh((tt::IUnknown *)o.o[0], b1);
        case ListOp::FILL_GEOMETRY: return k->FillGeometry((ID2D1Geometry *)o.o[0], b1, (ID2D1Brush *)o.o[2]);
        case ListOp::FILL_RECTANGLE: return k->FillRectangle(refs ? &sr0 : &o.r[0], b1);
        case ListOp::PUSH_CLIP: return k->PushAxisAlignedClip(refs ? &sr0 : &o.r[0], o.u);
        case ListOp::PUSH_LAYER: return k->PushLayer(refs ? &slp : (D2D1_LAYER_PARAMETERS *)o.o[0], (ID2D1Layer *)o.o[1]);
        case ListOp::POP_CLIP: return k->PopAxisAlignedClip();
        case ListOp::POP_LAYER: return k->PopLayer();
        case ListOp::GDI_METAFILE:
            return k->DrawGdiMetafile((tt::IUnknown *)o.o[0], o.has0 ? (refs ? &sp0 : &o.p[0]) : nullptr);
        default: return D2DERR_INTERNAL_ERROR;
        }
    };
    if (refs) { tt::AppCall ac; return run_direct(); }
    return run_direct();
}
/* a closed list does not change any more: no lock while the application's sink runs */
HRESULT WINAPI CommandList::Stream(ID2D1CommandSink *sink)
{
    if (!sink || !tt_probe_com_iface(sink, 28, true)) return E_INVALIDARG;
    {
        FLock l(dev->factory);
        TRY(usable());
    }
    tt::CallRefs refs;
    AddRef();   /* the sink may release the list; CallRefs releases even on SEH unwind */
    refs.hold(static_cast<ID2D1CommandList *>(this));
    HRESULT hr;
    { tt::AppCall ac; hr = sink->BeginDraw(); }
    for (size_t i = 0; SUCCEEDED(hr) && i < ops.size(); i++) hr = sink_op(sink, ops[i], &refs);
    if (SUCCEEDED(hr)) { tt::AppCall ac; hr = sink->EndDraw(); }
    return hr;
}

/* Titania's own sinks: the transform of the coordinates, nothing for the rest */
template <class D> struct SinkT : tt::Com<D, ID2D1CommandSink4> {
    const Mat *base;
    Mat m = IDENTITY;
    UINT32 unit = 0;
    explicit SinkT(const Mat *b) : base(b) {}
    Mat xf() const { return mul(m, base[unit]); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return this->qi(iid, out, { &IID_ID2D1CommandSink, &IID_ID2D1CommandSink1, &IID_ID2D1CommandSink2, &IID_ID2D1CommandSink3, &IID_ID2D1CommandSink4 }); }
    HRESULT WINAPI BeginDraw() override { return S_OK; }
    HRESULT WINAPI EndDraw() override { return S_OK; }
    HRESULT WINAPI SetAntialiasMode(UINT32) override { return S_OK; }
    HRESULT WINAPI SetTags(D2D1_TAG, D2D1_TAG) override { return S_OK; }
    HRESULT WINAPI SetTextAntialiasMode(UINT32) override { return S_OK; }
    HRESULT WINAPI SetTextRenderingParams(IDWriteRenderingParams *) override { return S_OK; }
    HRESULT WINAPI SetTransform(const D2D1_MATRIX_3X2_F *x) override { m = *x; return S_OK; }
    HRESULT WINAPI SetPrimitiveBlend(UINT32) override { return S_OK; }
    HRESULT WINAPI SetUnitMode(UINT32 u) override { unit = u == D2D1_UNIT_MODE_PIXELS; return S_OK; }
    HRESULT WINAPI SetPrimitiveBlend1(UINT32 b) override { return this->SetPrimitiveBlend(b); }
    HRESULT WINAPI SetPrimitiveBlend2(UINT32 b) override { return this->SetPrimitiveBlend(b); }
};
/* ---- bounds ---- */
D2D1_RECT_F bounds_of(const Mat &m, const D2D1_RECT_F &r)
{
    Pt c[4] = { apply(m, { r.left, r.top }), apply(m, { r.right, r.top }), apply(m, { r.left, r.bottom }), apply(m, { r.right, r.bottom }) };
    D2D1_RECT_F o = { INFINITY, INFINITY, -INFINITY, -INFINITY };
    for (Pt q : c) o = { fminf(o.left, q.x), fminf(o.top, q.y), fmaxf(o.right, q.x), fmaxf(o.bottom, q.y) };
    return o;
}
struct Measure final : SinkT<Measure> {
    static constexpr D2D1_RECT_F NOTHING = { INFINITY, INFINITY, -INFINITY, -INFINITY };
    D2D1_RECT_F acc = NOTHING;
    std::vector<D2D1_RECT_F> clips;
    const float dpix, dpiy;
    Factory *const factory;   /* of the list: its image sources */
    CommandList *pending_sub = nullptr;
    Mat pending_world = IDENTITY;
    Measure(const Mat *b, float dx, float dy, Factory *f) : SinkT(b), dpix(dx), dpiy(dy), factory(f) {}
    float pen(float w) const { return unit ? w : w * (dpix / 96); }   /* like RT::stroke_polys */
    static D2D1_RECT_F cut(const D2D1_RECT_F &a, const D2D1_RECT_F &b)
    { return { fmaxf(a.left, b.left), fmaxf(a.top, b.top), fminf(a.right, b.right), fminf(a.bottom, b.bottom) }; }
    HRESULT put(D2D1_RECT_F r)
    {
        if (!clips.empty()) r = cut(r, clips.back());
        if (r.left < r.right && r.top < r.bottom)
            acc = { fminf(acc.left, r.left), fminf(acc.top, r.top), fmaxf(acc.right, r.right), fmaxf(acc.bottom, r.bottom) };
        return S_OK;
    }
    HRESULT push(D2D1_RECT_F r)
    {
        if (!clips.empty()) r = cut(r, clips.back());
        if (!tt::try_vec_grow(clips, clips.size() + 1u)) return E_OUTOFMEMORY;
        clips.push_back(r);
        return S_OK;
    }
    HRESULT stroked(ID2D1Geometry *g, float w, ID2D1StrokeStyle *s)
    {
        D2D1_RECT_F r;
        Mat x = xf();
        float h = 0;
        HRESULT hr = g->GetWidenedBounds(fixed_pen(s, h) ? pen(w) : w, s, &x, 0.25f, &r);
        return FAILED(hr) ? hr : put(r);
    }
    static D2D1_RECT_F grow(const D2D1_RECT_F &r, float h) { return { r.left - h, r.top - h, r.right + h, r.bottom + h }; }
    /* the transform moves the line, not the pen (h: half its width, becomes device pixels) */
    bool fixed_pen(ID2D1StrokeStyle *s, float &h) const
    {
        StrokeProps sp;
        if (!s || !stroke_props_of(s, &sp) || sp.transform_type == D2D1_STROKE_TRANSFORM_TYPE_NORMAL) return false;
        h = sp.transform_type == D2D1_STROKE_TRANSFORM_TYPE_HAIRLINE ? 0.5f : pen(h);
        return true;
    }
    HRESULT WINAPI Clear(const D2D1_COLOR_F *c) override
    {
        if (c->a != 0) return put({ -FLT_MAX, -FLT_MAX, FLT_MAX, FLT_MAX });
        if (clips.empty()) acc = NOTHING;   /* what was drawn before is gone */
        return S_OK;
    }
    HRESULT WINAPI DrawGlyphRun(D2D1_POINT_2F o, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *, ID2D1Brush *, UINT32) override
    {
        if (!run || !run->fontFace || !tt_probe_com_slots(run->fontFace, { 8, 10, 14 }, true)) return E_INVALIDARG;
        PathSink *ps = path_sink_create();
        if (!ps) return E_OUTOFMEMORY;
        HRESULT hr;
        {
            FUnlock u(factory, /*defer_drain=*/true);
            tt::UnwindUndo ps_u(ps, [](void *p) { if (p && !tt_unwind_ending) path_sink_release((PathSink *)p); });
            u.drain();
            {
                tt::AppCall ac;
                hr = run->fontFace->GetGlyphRunOutline(run->fontEmSize, run->glyphIndices, run->glyphAdvances, run->glyphOffsets, run->glyphCount,
                                                      run->isSideways, run->bidiLevel & 1, path_sink_iface(ps));
            }
            ps_u.end();
        }
        if (SUCCEEDED(hr)) {
            std::vector<Poly> polys;
            flatten(path_sink_path(ps), mul(Mat{ 1, 0, 0, 1, o.x, o.y }, xf()), 0.1f, polys, false);
            D2D1_RECT_F r;
            poly_bounds(polys, &r);
            if (!polys.empty()) put(r);
        }
        path_sink_release(ps);
        return hr;
    }
    HRESULT WINAPI DrawLine(D2D1_POINT_2F p0, D2D1_POINT_2F p1, ID2D1Brush *, FLOAT w, ID2D1StrokeStyle *s) override
    {
        Mat x = xf();
        float h = fabsf(w) / 2;
        if (fixed_pen(s, h)) {
            Pt a = apply(x, { p0.x, p0.y }), b = apply(x, { p1.x, p1.y });
            p0 = { a.x, a.y }; p1 = { b.x, b.y }; x = IDENTITY;
        }
        /* shortcut: the box around a square cap (its corners stick out of a slanted line), too big for the others;
         * exact bounds need the stroked outline */
        float dx = fabsf(p1.x - p0.x), dy = fabsf(p1.y - p0.y), d = hypotf(dx, dy);
        h *= d > 0 ? (dx + dy) / d : 1;
        return put(bounds_of(x, { fminf(p0.x, p1.x) - h, fminf(p0.y, p1.y) - h, fmaxf(p0.x, p1.x) + h, fmaxf(p0.y, p1.y) + h }));
    }
    HRESULT WINAPI DrawGeometry(ID2D1Geometry *g, ID2D1Brush *, FLOAT w, ID2D1StrokeStyle *s) override { return stroked(g, w, s); }
    HRESULT WINAPI DrawRectangle(const D2D1_RECT_F *r, ID2D1Brush *, FLOAT w, ID2D1StrokeStyle *s) override
    {
        Mat x = xf();
        float h = fabsf(w) / 2;
        if (!fixed_pen(s, h)) return put(bounds_of(x, grow(*r, h)));
        /* turned or skewed: GetWidenedBounds knows where the corners' miters end */
        if ((x._12 || x._21) && (x._11 || x._22)) {
            ID2D1Factory *f = nullptr;
            ID2D1RectangleGeometry *g = nullptr;
            s->GetFactory(&f);
            HRESULT hr = f->CreateRectangleGeometry(r, &g);
            if (SUCCEEDED(hr)) { hr = stroked(g, w, s); g->Release(); }
            f->Release();
            return hr;
        }
        return put(grow(bounds_of(x, *r), h));
    }
    HRESULT WINAPI DrawBitmap(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT, UINT32, const D2D1_RECT_F *, const D2D1_MATRIX_4X4_F *) override
    {
        D2D1_RECT_F all = { 0, 0, 0, 0 };
        if (auto b = bitmap_of(bmp)) all = { 0, 0, b->w * 96.f / b->dpix, b->h * 96.f / b->dpiy };
        return put(bounds_of(xf(), dst ? *dst : all));
    }
    HRESULT WINAPI DrawImage(ID2D1Image *img, const D2D1_POINT_2F *o, const D2D1_RECT_F *r, UINT32, UINT32) override
    {
        D2D1_RECT_F b;
        float dx = (o ? o->x : 0) - (r ? r->left : 0), dy = (o ? o->y : 0) - (r ? r->top : 0);
        if (r) b = *r;
        else if (auto bm = bitmap_of(img, factory)) b = { 0, 0, bm->w * 96.f / bm->dpix, bm->h * 96.f / bm->dpiy };
        else if (auto l = list_of(img)) {
            /* with its place in this list: its pens may not scale with it. xf() is for the unit now set, like
             * the one the context plays it under; pushed onto list_bounds's iterative frame stack */
            Mat w = mul(Mat{ 1, 0, 0, 1, dx, dy }, xf());
            pending_sub = l.get();
            pending_sub->AddRef();
            pending_world = unit ? mul(Mat{ dpix / 96, 0, 0, dpiy / 96, 0, 0 }, w) : w;
            return S_OK;
        } else if (auto e = effect_of(img)) {
            tt::CallRefs refs;
            Effect *ep = e.get();
            refs.hold(e.ref_obj, pin_release_v);
            e.detach();
            HRESULT hr = effect_bounds(EffectHost(ep->dev, dpix, dpiy, unit != 0), ep, &b);
            if (FAILED(hr)) return hr;
        } else return E_INVALIDARG;
        return put(bounds_of(mul(Mat{ 1, 0, 0, 1, dx, dy }, xf()), b));
    }
    HRESULT WINAPI FillOpacityMask(ID2D1Bitmap *mk, ID2D1Brush *, const D2D1_RECT_F *dst, const D2D1_RECT_F *src) override { return DrawBitmap(mk, dst, 1, 0, src, nullptr); }
    HRESULT WINAPI FillMesh(tt::IUnknown *m, ID2D1Brush *) override
    {
        MeshTriangles t;
        D2D1_RECT_F r;
        HRESULT hr = mesh_triangles(m, nullptr, t);
        return FAILED(hr) ? hr : mesh_bounds(t, xf(), r) ? put(r) : S_OK;
    }
    HRESULT WINAPI DrawInk(tt::IUnknown *i, ID2D1Brush *, tt::IUnknown *st) override
    {
        std::vector<Poly> polys;
        D2D1_RECT_F r;
        HRESULT hr = ink_polys(i, st, nullptr, xf(), 0.25f, &polys);
        if (FAILED(hr) || polys.empty()) return hr;
        poly_bounds(polys, &r);
        return put(r);
    }
    HRESULT WINAPI DrawSpriteBatch(tt::IUnknown *sb, UINT32 a, UINT32 n, ID2D1Bitmap *, UINT32, UINT32) override
    {
        const Sprite *s;
        tt::ComPtr<tt::IUnknown> pin;
        HRESULT hr = sprites_of(sb, nullptr, a, n, &s, &pin);
        for (UINT32 i = 0; SUCCEEDED(hr) && i < n; i++) put(bounds_of(mul(s[i].xf, xf()), s[i].dst));
        return hr;
    }
    HRESULT WINAPI DrawGradientMesh(tt::IUnknown *m) override
    {
        D2D1_RECT_F r;
        HRESULT hr = gradient_mesh_bounds(m, nullptr, xf(), &r);
        return FAILED(hr) ? hr : put(r);
    }
    HRESULT WINAPI DrawGdiMetafile(tt::IUnknown *mf, const D2D1_POINT_2F *o) override
    {
        D2D1_RECT_F b;
        HRESULT hr = gdi_metafile_check(mf, factory, &b);
        if (FAILED(hr)) return hr;
        Mat m = o ? mul(Mat{ 1, 0, 0, 1, o->x, o->y }, xf()) : xf();
        return put(bounds_of(m, b));
    }
    HRESULT WINAPI DrawGdiMetafile1(tt::IUnknown *mf, const D2D1_RECT_F *dst, const D2D1_RECT_F *src) override
    {
        D2D1_RECT_F b;
        HRESULT hr = gdi_metafile_check(mf, factory, &b);
        if (FAILED(hr)) return hr;
        D2D1_RECT_F r = dst ? *dst : (src ? D2D1_RECT_F{ 0.0f, 0.0f, src->right - src->left, src->bottom - src->top } : b);
        return put(bounds_of(xf(), r));
    }
    HRESULT WINAPI FillGeometry(ID2D1Geometry *g, ID2D1Brush *, ID2D1Brush *) override
    {
        D2D1_RECT_F r;
        Mat x = xf();
        HRESULT hr = g->GetBounds(&x, &r);
        return FAILED(hr) ? hr : put(r);
    }
    HRESULT WINAPI FillRectangle(const D2D1_RECT_F *r, ID2D1Brush *) override { return put(bounds_of(xf(), *r)); }
    HRESULT WINAPI PushAxisAlignedClip(const D2D1_RECT_F *r, UINT32) override { return push(bounds_of(xf(), *r)); }
    HRESULT WINAPI PushLayer(const D2D1_LAYER_PARAMETERS *p, ID2D1Layer *) override
    {
        const D2D1_RECT_F &c = p->contentBounds;
        D2D1_RECT_F r = { -FLT_MAX, -FLT_MAX, FLT_MAX, FLT_MAX };
        if (isfinite(c.left) && isfinite(c.top) && isfinite(c.right) && isfinite(c.bottom)) r = bounds_of(xf(), c);
        if (p->geometricMask) {
            D2D1_RECT_F g;
            Mat x = mul(p->maskTransform, xf());
            HRESULT hr = p->geometricMask->GetBounds(&x, &g);
            if (FAILED(hr)) return hr;
            r = cut(r, g);
        }
        return push(r);
    }
    HRESULT WINAPI PopAxisAlignedClip() override { clips.pop_back(); return S_OK; }
    HRESULT WINAPI PopLayer() override { clips.pop_back(); return S_OK; }
};
struct BoundsFrame {
    CommandList *cl = nullptr;
    size_t idx = 0;
    Mat base[2] = { IDENTITY, IDENTITY };
    Mat m = IDENTITY;
    UINT32 unit = 0;
    D2D1_RECT_F acc = Measure::NOTHING;
    std::vector<D2D1_RECT_F> clips;
};
static tt::FiberObj<std::vector<const CommandList *>> tl_list_bounds;

struct BoundsState {
    size_t active_prev = 0;
    std::vector<BoundsFrame> frames;
    Measure *measure = nullptr;
    BoundsState *next_retired = nullptr;
    bool shrink_tls = true;
};
void d2d_drain_retired_play_states();

static constexpr unsigned BOUNDS_STATE_POOL_CAP = 64;
static BoundsState *g_bounds_state_pool[BOUNDS_STATE_POOL_CAP];
static int32_t g_bounds_state_pool_n = 0;
static uint32_t g_bounds_state_pool_hint = 0;

static BoundsState *bounds_state_pool_try_pop()
{
    if (__atomic_load_n(&g_bounds_state_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_bounds_state_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < BOUNDS_STATE_POOL_CAP; i++) {
        unsigned idx = (start + i) & (BOUNDS_STATE_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_bounds_state_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (BoundsState *st = __atomic_exchange_n(&g_bounds_state_pool[idx], (BoundsState *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_bounds_state_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_bounds_state_pool_hint, idx, __ATOMIC_RELAXED);
            return st;
        }
    }
    return nullptr;
}

static bool bounds_state_pool_try_push(BoundsState *st)
{
    if (!st || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_bounds_state_pool_n, __ATOMIC_RELAXED) >= (int32_t)BOUNDS_STATE_POOL_CAP) return false;
    st->active_prev = 0;
    st->frames.clear();
    st->measure = nullptr;
    st->next_retired = nullptr;
    st->shrink_tls = true;
    unsigned start = __atomic_load_n(&g_bounds_state_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < BOUNDS_STATE_POOL_CAP; i++) {
        unsigned idx = (start + i) & (BOUNDS_STATE_POOL_CAP - 1u);
        if (__atomic_load_n(&g_bounds_state_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        BoundsState *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_bounds_state_pool[idx], &exp, st, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_bounds_state_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_bounds_state_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}

static BoundsState *g_d2d_retired_bounds_states = nullptr;

static void bounds_state_repush_list(BoundsState *list)
{
    if (!list) return;
    BoundsState *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    BoundsState *h = __atomic_load_n(&g_d2d_retired_bounds_states, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_d2d_retired_bounds_states, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void bounds_state_repush_cb(void *p) { bounds_state_repush_list(static_cast<BoundsState *>(p)); }
static void bounds_state_end_cleanup(void *raw)
{
    auto *st = static_cast<BoundsState *>(raw);
    if (!st || !tt_unwind_ending) return;
    st->shrink_tls = false;
    bounds_state_repush_list(st);
}
static void bounds_state_cleanup(void *raw);
static void bounds_state_cleanup_handoff(BoundsState *st, tt::UnwindUndo *outer_end, tt::UnwindUndo *outer_st)
{
    if (!st) return;
    if (tt_unwind_ending) { bounds_state_end_cleanup(st); return; }
    tt::UnwindUndo again((void *)nullptr, bounds_state_cleanup);
    tt::UnwindUndo again_end((void *)nullptr, bounds_state_end_cleanup, /*at_end=*/true);
    {
        tt::NoStop ns;
        again.held(st);
        again_end.held(st);
        if (outer_end) outer_end->end();
        if (outer_st) outer_st->end();
    }
    if (Measure *m = st->measure) {
        if (CommandList *sub = m->pending_sub) {
            m->pending_sub = nullptr;
            pin_release(static_cast<ID2D1CommandList *>(sub));
        }
        st->measure = nullptr;
        pin_release(static_cast<ID2D1CommandSink4 *>(m));
    }
    while (!st->frames.empty()) {
        CommandList *cl = st->frames.back().cl;
        st->frames.pop_back();
        if (cl) pin_release(static_cast<ID2D1CommandList *>(cl));
    }
    if (st->shrink_tls && !tt_unwind_ending && tt_cur_fiber_tls) {
        if (auto *bv = tl_list_bounds.peek(); bv && bv->size() > st->active_prev) bv->resize(st->active_prev);
    }
    if (st->frames.capacity() > 64) std::vector<BoundsFrame>().swap(st->frames);
    bool pushed = false;
    {
        tt::NoStop ns;
        again_end.end();
        again.end();
        pushed = bounds_state_pool_try_push(st);
    }
    if (!pushed) delete st;
}
static void bounds_state_cleanup(void *raw)
{
    bounds_state_cleanup_handoff(static_cast<BoundsState *>(raw), nullptr, nullptr);
}
/* Drained strictly from unlocked D2D1 entry points (never inside TT_RETIRE_DRAIN_HOOK, as pin_release invokes guest COM). */
void d2d_drain_retired_bounds_states()
{
    if (__builtin_expect(!__atomic_load_n(&g_d2d_retired_bounds_states, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb() || t_flock_factory.get() != nullptr, 0))
        return;
    tt::UnwindUndo repush((void *)nullptr, bounds_state_repush_cb, /*at_end=*/true);
    BoundsState *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_d2d_retired_bounds_states, (BoundsState *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        BoundsState *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        bounds_state_cleanup(cur);
    }
    repush.end();
}
HRESULT list_bounds(CommandList *l, const Mat &world, float dpix, float dpiy, D2D1_RECT_F *out)
{
    d2d_drain_retired_bounds_states();
    d2d_drain_retired_play_states();
    auto *bv0 = tl_list_bounds.get();
    if (!bv0) return E_OUTOFMEMORY;
    if (std::find(bv0->begin(), bv0->end(), l) != bv0->end())
        return D2DERR_CYCLIC_GRAPH;
    if (tt_stack_ends(65536)) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo((void *)nullptr, bounds_state_cleanup);
    tt::UnwindUndo end_undo((void *)nullptr, bounds_state_end_cleanup, /*at_end=*/true);
    BoundsState *st = nullptr;
    {
        tt::NoStop ns;
        st = bounds_state_pool_try_pop();
        if (!st) st = new (std::nothrow) BoundsState();
        if (st) {
            st->active_prev = bv0->size();
            st->frames.clear();
            st->measure = nullptr;
            st->next_retired = nullptr;
            st->shrink_tls = true;
            st_undo.held(st);
            end_undo.held(st);
        }
    }
    if (!st) return E_OUTOFMEMORY;

    const Mat dpi_scale = { 96 / dpix, 0, 0, 96 / dpiy, 0, 0 };
    auto push_frame = [&](CommandList *cl, const Mat &w) -> HRESULT {
        {
            FLock lk(cl->dev->factory);
            TRY(cl->usable());
        }
        auto *bv = tl_list_bounds.get();
        if (!bv) return E_OUTOFMEMORY;
        if (std::find(bv->begin(), bv->end(), cl) != bv->end())
            return D2DERR_CYCLIC_GRAPH;
        if (!tt::try_vec_grow(*bv, bv->size() + 1u) ||
            !tt::try_vec_grow(st->frames, st->frames.size() + 1u))
            return E_OUTOFMEMORY;
        cl->AddRef();
        bv->push_back(cl);
        BoundsFrame fr;
        fr.cl = cl;
        fr.base[0] = w;
        fr.base[1] = mul(dpi_scale, w);
        st->frames.push_back(std::move(fr));
        return S_OK;
    };

    HRESULT hr = push_frame(l, world);
    if (SUCCEEDED(hr)) {
        st->measure = new (std::nothrow) Measure(st->frames.back().base, dpix, dpiy, l->dev->factory);
        if (!st->measure) hr = E_OUTOFMEMORY;
    }
    while (SUCCEEDED(hr) && !st->frames.empty()) {
        Measure *m = st->measure;
        BoundsFrame &cur = st->frames.back();
        m->base = cur.base;
        if (cur.idx < cur.cl->ops.size()) {
            const ListOp &op = cur.cl->ops[cur.idx++];
            hr = sink_op(m, op, nullptr);
            if (SUCCEEDED(hr) && m->pending_sub) {
                CommandList *sub = m->pending_sub;
                Mat sub_world = m->pending_world;
                m->pending_sub = nullptr;
                cur.m = m->m;
                cur.unit = m->unit;
                cur.acc = m->acc;
                cur.clips.swap(m->clips);
                hr = push_frame(sub, sub_world);
                pin_release(static_cast<ID2D1CommandList *>(sub));
                if (SUCCEEDED(hr)) {
                    m->base = st->frames.back().base;
                    m->m = IDENTITY;
                    m->unit = 0;
                    m->acc = Measure::NOTHING;
                    m->clips.clear();
                }
            }
            continue;
        }
        D2D1_RECT_F done = m->acc.left < m->acc.right ? m->acc : D2D1_RECT_F{ 0, 0, 0, 0 };
        CommandList *finished = cur.cl;
        st->frames.pop_back();
        if (auto *bv = tl_list_bounds.peek(); bv && bv->size() > st->active_prev) bv->pop_back();
        pin_release(static_cast<ID2D1CommandList *>(finished));
        if (st->frames.empty()) {
            if (!d2d_poke_copy_ms(out, &done, sizeof done)) hr = E_INVALIDARG;
            break;
        }
        BoundsFrame &parent = st->frames.back();
        m->base = parent.base;
        m->m = parent.m;
        m->unit = parent.unit;
        m->acc = parent.acc;
        m->clips.swap(parent.clips);
        m->put(done);
    }
    bounds_state_cleanup_handoff(st, &end_undo, &st_undo);
    return hr;
}

} // namespace d2d

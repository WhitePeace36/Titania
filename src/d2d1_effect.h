/* d2d1_effect.h: Direct2D's built-in effects, shared between src/d2d1_effect.cpp (the effects' properties and
 * ID2D1Effect), src/d2d1_effect_render.cpp (the graph: bounds and drawing) and their users, the device context
 * and the command list. Design: docs/arch/graphics.md, "Direct2D", "Effects". */
#pragma once
#include "d2d1_internal.h"
#include <string>

namespace d2d {
struct ID2D1Properties : tt::IUnknown {
    virtual UINT32 WINAPI GetPropertyCount() = 0;
    virtual HRESULT WINAPI GetPropertyName(UINT32 i, WCHAR *name, UINT32 n) = 0;
    virtual UINT32 WINAPI GetPropertyNameLength(UINT32 i) = 0;
    virtual UINT32 WINAPI GetType(UINT32 i) = 0;
    virtual UINT32 WINAPI GetPropertyIndex(const WCHAR *name) = 0;
    virtual HRESULT WINAPI SetValueByName(const WCHAR *name, UINT32 type, const BYTE *v, UINT32 n) = 0;
    virtual HRESULT WINAPI SetValue(UINT32 i, UINT32 type, const BYTE *v, UINT32 n) = 0;
    virtual HRESULT WINAPI GetValueByName(const WCHAR *name, UINT32 type, BYTE *v, UINT32 n) = 0;
    virtual HRESULT WINAPI GetValue(UINT32 i, UINT32 type, BYTE *v, UINT32 n) = 0;
    virtual UINT32 WINAPI GetValueSize(UINT32 i) = 0;
    virtual HRESULT WINAPI GetSubProperties(UINT32 i, ID2D1Properties **out) = 0;
};
struct ID2D1Effect : ID2D1Properties {
    virtual void WINAPI SetInput(UINT32 i, ID2D1Image *img, BOOL invalidate) = 0;
    virtual HRESULT WINAPI SetInputCount(UINT32 n) = 0;
    virtual void WINAPI GetInput(UINT32 i, ID2D1Image **img) = 0;
    virtual UINT32 WINAPI GetInputCount() = 0;
    virtual void WINAPI GetOutput(ID2D1Image **img) = 0;
};
TT_GUID(IID_ID2D1Properties, 0x483473d7, 0xcd46, 0x4f9d, 0x9d, 0x3a, 0x31, 0x12, 0xaa, 0x80, 0x15, 0x9d);
TT_GUID(IID_ID2D1Effect, 0x28211a43, 0x7d89, 0x476f, 0x81, 0x81, 0x2d, 0x61, 0x59, 0xb2, 0x20, 0xad);

/* ---- properties (src/d2d1_effect.cpp) ---- */
enum : UINT32 {   /* D2D1_PROPERTY_TYPE */
    T_UNKNOWN, T_STRING, T_BOOL, T_UINT32, T_INT32, T_FLOAT, T_VECTOR2, T_VECTOR3, T_VECTOR4, T_BLOB, T_IUNKNOWN, T_ENUM, T_ARRAY, T_CLSID,
    T_MATRIX_3X2, T_MATRIX_4X3, T_MATRIX_4X4, T_MATRIX_5X4, T_COLOR_CONTEXT
};
enum : UINT32 {   /* D2D1_PROPERTY, the properties every effect has; D2D1_SUBPROPERTY */
    P_CLSID = 0x80000000, P_DISPLAYNAME, P_AUTHOR, P_CATEGORY, P_DESCRIPTION, P_INPUTS, P_CACHED, P_PRECISION, P_MIN_INPUTS, P_MAX_INPUTS,
    SP_DISPLAYNAME = 0x80000000, SP_ISREADONLY, SP_MIN, SP_MAX, SP_DEFAULT, SP_FIELDS
};
enum EffectKind {
    FX_AFFINE, FX_PERSPECTIVE, FX_3D, FX_ALPHA_MASK, FX_ARITHMETIC, FX_BLEND, FX_BORDER, FX_BRIGHTNESS, FX_COLOR_MANAGEMENT, FX_COLOR_MATRIX,
    FX_COMPOSITE, FX_CROP, FX_DIRECTIONAL_BLUR, FX_FLOOD, FX_GAMMA_TRANSFER, FX_BLUR, FX_GRAYSCALE, FX_HUE, FX_LINEAR_TRANSFER, FX_LUMINANCE, FX_MORPHOLOGY,
    FX_OPACITY, FX_POINT_SPECULAR, FX_PREMULTIPLY, FX_SATURATION, FX_SCALE, FX_SHADOW, FX_TILE, FX_TINT, FX_UNPREMULTIPLY
};
struct Prop {
    const char *name;
    UINT32 type;
    float def[4];          /* also of UINT32, BOOL and ENUM; matrices begin as identity */
    float lo, hi;          /* the documented range, when hi > lo */
    const char *fields;    /* ENUM: the fields' names, separated by | */
    UINT32 first;          /* the first one's value */
};
struct EffectDesc {
    GUID clsid;
    EffectKind kind;
    const char *name, *category, *description;
    UINT32 inputs, min, max;
    const char *input_names;   /* separated by | */
    const Prop *props;
    UINT32 count;
};
struct Entry {   /* one property of an object */
    UINT32 index = 0, type = 0, size = 0;
    bool ro = true;
    union { float f[20]; UINT32 u[20]; GUID id; ColorContext *color /* IUNKNOWN */; BYTE b[80]; };
    std::string name, str;                 /* str: a STRING's value */
    const Prop *prop = nullptr;            /* of an effect: what its sub-properties tell */
    std::string list;                      /* names of sub-properties: the inputs, the fields, separated by | */
    Entry() : f() {}
};
/* ID2D1Properties over a list of entries */
template <class I> struct PropsT : I {
    std::vector<Entry> entries;            /* the object's own ones first, at their index */
    UINT32 own = 0;
    Entry *find(UINT32 i);
    UINT32 WINAPI GetPropertyCount() override { return own; }
    HRESULT WINAPI GetPropertyName(UINT32 i, WCHAR *name, UINT32 n) override;
    UINT32 WINAPI GetPropertyNameLength(UINT32 i) override;
    UINT32 WINAPI GetType(UINT32 i) override;
    UINT32 WINAPI GetPropertyIndex(const WCHAR *name) override;
    HRESULT WINAPI SetValueByName(const WCHAR *name, UINT32 type, const BYTE *v, UINT32 n) override { return this->SetValue(GetPropertyIndex(name), type, v, n); }
    HRESULT WINAPI SetValue(UINT32 i, UINT32, const BYTE *, UINT32) override;
    HRESULT WINAPI GetValueByName(const WCHAR *name, UINT32 type, BYTE *v, UINT32 n) override { return this->GetValue(GetPropertyIndex(name), type, v, n); }
    HRESULT WINAPI GetValue(UINT32 i, UINT32 type, BYTE *v, UINT32 n) override;
    UINT32 WINAPI GetValueSize(UINT32 i) override;
    HRESULT WINAPI GetSubProperties(UINT32 i, ID2D1Properties **out) override;
};

struct Effect final : PropsT<ID2D1Effect> {
    /* the output as an image: the same object (reference count, QueryInterface) with the second interface */
    struct Output final : ID2D1Image {
        Effect *e;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return e->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return e->AddRef(); }
        ULONG WINAPI Release() override { return e->Release(); }
        void WINAPI GetFactory(ID2D1Factory **f) override { if (!f || !tt_mem_writable(f, sizeof *f)) return; *f = e->dev->factory; e->dev->factory->AddRef(); }
    } output;
    LONG refs = 1;
    Device *dev;
    const EffectDesc &desc;
    std::vector<ID2D1Image *> inputs;
    bool frozen = false;                   /* a command list's copy: sinks get it, but may not change the list */
    /* what changed since the effect was drawn last, in its output's DIPs; all: everything */
    std::vector<D2D1_RECT_F> dirty;
    bool dirty_all = true;
    Effect(Device *d, const EffectDesc &k);
    Effect(const Effect &o);               /* the same properties, no inputs */
    void publish();
    void unpublish();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    ~Effect();
    const float *f(UINT32 i) const { return entries[i].f; }
    UINT32 u(UINT32 i) const { return entries[i].u[0]; }
    UINT32 precision() const { return entries[desc.count + (P_PRECISION - P_CLSID)].u[0]; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override
    {
        if (__builtin_expect(t_qi_top.get() != nullptr, 0)) qi_note_addref(&output);
        return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL);
    }
    ULONG WINAPI Release() override;
    bool try_addref()
    {
        LONG r = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&refs, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    HRESULT WINAPI SetValue(UINT32 i, UINT32 type, const BYTE *v, UINT32 n) override;
    HRESULT WINAPI GetValue(UINT32 i, UINT32 type, BYTE *v, UINT32 n) override { FLock l(dev->factory); return PropsT::GetValue(i, type, v, n); }
    HRESULT WINAPI GetSubProperties(UINT32 i, ID2D1Properties **out) override { FLock l(dev->factory); return PropsT::GetSubProperties(i, out); }
    void WINAPI SetInput(UINT32 i, ID2D1Image *img, BOOL invalidate) override;
    HRESULT WINAPI SetInputCount(UINT32 n) override;
    void WINAPI GetInput(UINT32 i, ID2D1Image **img) override;
    UINT32 WINAPI GetInputCount() override { return (UINT32)inputs.size(); }
    void WINAPI GetOutput(ID2D1Image **img) override { if (!img) return; AddRef(); *img = &output; }
};
/* the effect whose interface (or whose output) this is, or NULL */
struct VertexBufferCache {
    std::unordered_map<GUID, tt::IUnknown *, BytesHash<GUID>> buffers;
    ~VertexBufferCache() { for (auto &kv : buffers) if (kv.second) kv.second->Release(); }
};
static inline __attribute__((always_inline)) Pin<Effect> effect_of(tt::IUnknown *o)
{
    return live_pin<Effect>(o, ObjKind::Effect);
}
bool is_custom_effect(tt::IUnknown *o);
HRESULT effect_create(Device *d, const GUID &clsid, tt::IUnknown **out, std::shared_ptr<VertexBufferCache> vb_cache = {});
/* a frozen copy of the effect and all effects below it, for a command list on `dev`; *depth: of the lists in it */
HRESULT effect_snapshot(Effect *e, Device *dev, Effect **out, int *depth);

/* ---- drawing (src/d2d1_effect_render.cpp) ---- */
/* Textures of finished steps, kept for the next ones of the same size. */
struct EffectPool {
    struct Tex { Bitmap *b; bool deep; UINT32 frame; };
    std::vector<Tex> free;                 /* the last returned at the end */
    size_t bytes = 0;
    UINT32 frame = 0;
    Bitmap *take(Device *dev, UINT32 w, UINT32 h, bool deep, HRESULT *hr);
    void give(Bitmap *b, bool deep);
    void end_frame();                      /* gives up what two frames did not use */
    void trim(size_t budget, size_t count);
    ~EffectPool() { trim(0, 0); }
};
/* What the graph is drawn for. Everything is measured in pixels of a target with this context's DPI. */
struct EffectHost {
    Device *dev;
    float dpix, dpiy;
    bool pixels;                           /* the unit mode: properties and bitmaps are in pixels, not in DIPs */
    bool linear = false;                   /* the target stores linear light: so do the colours in the graph */
    EffectPool *pool = nullptr;
    /* drawn into, here or by a context this one draws for: not an input */
    virtual bool is_target(const Bitmap *) const { return false; }
    EffectHost(Device *d, float dx, float dy, bool px) : dev(d), dpix(dx), dpiy(dy), pixels(px) {}
    double sx() const { return pixels ? 1 : dpix / 96.0; }
    double sy() const { return pixels ? 1 : dpiy / 96.0; }
    /* the bitmap or list into dst (cleared): pixel (x, y) is its first texel, kx and ky texels per pixel */
    virtual HRESULT leaf(ID2D1Image *, Bitmap * /* dst */, double /* x */, double /* y */, double /* kx */, double /* ky */) { return E_FAIL; }
};
/* in the units of the context (host.pixels); infinite sides: +-2^31, like Windows */
HRESULT effect_bounds(const EffectHost &h, Effect *e, D2D1_RECT_F *out);
struct EffectResult {
    Bitmap *b = nullptr;                   /* NULL: nothing to see. Its DPI is 96; the caller gives it back to the pool */
    bool deep = false;
    double x = 0, y = 0, kx = 1, ky = 1;   /* the pixel of the first texel, texels per pixel */
};
/* at least the part `region` (pixels) of the output */
HRESULT effect_render(EffectHost &h, Effect *e, const D2D1_RECT_F &region, EffectResult *out);
/* D2D1_EFFECT_INPUT_DESCRIPTION */
struct EffectInput { ID2D1Effect *effect; UINT32 index; D2D1_RECT_F rect; };
HRESULT effect_required(const EffectHost &h, Effect *e, const D2D1_RECT_F &region, const EffectInput *in, D2D1_RECT_F *out, UINT32 n);
HRESULT effect_invalidate(const EffectHost &h, Effect *e, UINT32 input, const D2D1_RECT_F &r);
/* the rectangles that changed since the effect was drawn */
HRESULT effect_dirty(const EffectHost &h, Effect *e, std::vector<D2D1_RECT_F> *out);
HRESULT custom_effect_bounds(const EffectHost &h, tt::IUnknown *o, D2D1_RECT_F *out);
HRESULT custom_effect_draw(ID2D1DeviceContext *dc, const EffectHost &h, tt::IUnknown *o, D2D1_POINT_2F offset, const D2D1_RECT_F *rect, UINT32 interp, UINT32 composite);
HRESULT custom_effect_invalidate(const EffectHost &h, tt::IUnknown *o, UINT32 input, const D2D1_RECT_F &r);
HRESULT custom_effect_dirty(const EffectHost &h, tt::IUnknown *o, std::vector<D2D1_RECT_F> *out);
HRESULT custom_effect_required(const EffectHost &h, tt::IUnknown *o, const D2D1_RECT_F &region, const EffectInput *in, D2D1_RECT_F *out, UINT32 n);
} // namespace d2d

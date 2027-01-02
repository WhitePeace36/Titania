/* d2d1_target.cpp: render targets: the drawing core, text, the ID2D1RenderTarget and ID2D1DeviceContext
 * interfaces, the target kinds (DXGI, HWND, DC, WIC, bitmap, context) and their creation (split from d2d1.cpp) */
#include "d2d1_effect.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include <array>
#include <float.h>
#include <new>
#include <type_traits>
#include <unordered_set>

extern bool tt_process_is_shutting_down(void);

namespace d2d {
TT_GUID(CLSID_D2D1Blend_, 0x81c5b77b, 0x13f8, 0x4cdd, 0xad, 0x20, 0xc8, 0x90, 0x54, 0x7a, 0xc6, 0x5d);
TT_GUID(CLSID_D2D13DTransform_, 0xe8467b04, 0xec61, 0x4b8a, 0xb5, 0xde, 0xd4, 0xd7, 0x3d, 0xeb, 0xea, 0x5a);
TT_GUID(CLSID_D2D1Crop_, 0xe23f7110, 0x0e9a, 0x4324, 0xaf, 0x47, 0x6a, 0x2c, 0x0c, 0x46, 0xf3, 0x5b);
TT_GUID(CLSID_D2D1Opacity_, 0x811d79a4, 0xde28, 0x4454, 0x80, 0x94, 0xc6, 0x46, 0x85, 0xf8, 0xbd, 0x4c);
TT_GUID(IID_ID2D1LookupTable3D_, 0x53dd9855, 0xa3b0, 0x4d5b, 0x82, 0xe1, 0x26, 0xe2, 0x5c, 0x5e, 0x57, 0x97);
TT_GUID(IID_IDWriteFontFace4_, 0x27f2a904, 0x4eb8, 0x441d, 0x96, 0x78, 0x05, 0x63, 0xf5, 0x3e, 0x3e, 0x2f);

struct ComPin {
    tt::IUnknown *u;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit ComPin(tt::IUnknown *x = nullptr)
        : u(x), undo(x, [](void *p) { if (p && !tt_unwind_ending) ((tt::IUnknown *)p)->Release(); })
    { if (u) u->AddRef(); }
    __attribute__((always_inline)) void pin(tt::IUnknown *x) { u = x; if (u) { u->AddRef(); undo.held(u); } }
    __attribute__((always_inline)) ~ComPin() { undo.end(); if (u) u->Release(); }
    ComPin(const ComPin &) = delete;
    ComPin &operator=(const ComPin &) = delete;
};

/* ---- ID2D1LookupTable3D ---- */
struct ID2D1LookupTable3D_ : ID2D1Resource {};
static pthread_mutex_t g_lut3d_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<const void *> g_lut3d_live;

struct LookupTable3D final : Com<LookupTable3D, ID2D1LookupTable3D_> {
    Factory *factory;
    UINT32 ext[3];
    std::vector<float> rgba; /* ext[0] * ext[1] * ext[2] * 4 normalized [0,1] RGBA */
    bool published = false;
    LookupTable3D(Factory *f, const UINT32 e[3], std::vector<float> data) : factory(f), rgba(std::move(data))
    {
        ext[0] = e[0]; ext[1] = e[1]; ext[2] = e[2];
        f->AddRef();
    }
    bool publish()
    {
        tt::SysvScopedLock l(g_lut3d_lock);
        if (!tt::try_hash_insert_probe(g_lut3d_live)) return false;
        g_lut3d_live.insert(static_cast<const void *>(this));
        published = true;
        return true;
    }
    ~LookupTable3D()
    {
        if (published) { tt::SysvScopedLock l(g_lut3d_lock); g_lut3d_live.erase(static_cast<const void *>(this)); }
        factory->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1Resource_, &IID_ID2D1LookupTable3D_ });
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override
    {
        (void)tt::com_publish(f, static_cast<ID2D1Factory *>(factory), factory);
    }
};

static float f16_to_f32(uint16_t h)
{
    uint32_t s = (uint32_t)(h & 0x8000u) << 16;
    uint32_t e = (h >> 10) & 0x1Fu, m = h & 0x3FFu;
    uint32_t f;
    if (e == 0) {
        if (m == 0) f = s;
        else {
            e = 1;
            while (!(m & 0x400u)) { m <<= 1; e--; }
            f = s | ((e + 112u) << 23) | ((m & 0x3FFu) << 13);
        }
    } else if (e == 31) f = s | 0x7F800000u | (m << 13);
    else f = s | ((e + 112u) << 23) | (m << 13);
    float out;
    memcpy(&out, &f, 4);
    return out;
}

bool lut3d_check_and_addref(tt::IUnknown *u, Factory *f, tt::IUnknown **out)
{
    if (!u || !out) return false;
    LookupTable3D *lut = nullptr;
    {
        tt::SysvScopedLock l(g_lut3d_lock);
        if (!g_lut3d_live.count(static_cast<const void *>(u))) return false;
        auto *cand = static_cast<LookupTable3D *>(u);
        if (f && cand->factory != f) return false;
        if (!cand->try_addref()) return false;
        lut = cand;
    }
    *out = lut;
    return true;
}

bool lut3d_sample_pinned(const tt::IUnknown *u, float r, float g, float b, float out_rgb[3])
{
    if (!u) return false;
    auto *lut = static_cast<const LookupTable3D *>(u);
    UINT32 ex = lut->ext[0], ey = lut->ext[1], ez = lut->ext[2];
    if (ex < 2 || ey < 2 || ez < 2) return false;
    /* Direct2D CreateLookupTable3D maps extents[0]=B (innermost), [1]=G, [2]=R (outermost). */
    float fx = std::clamp(b, 0.f, 1.f) * (float)(ex - 1);
    float fy = std::clamp(g, 0.f, 1.f) * (float)(ey - 1);
    float fz = std::clamp(r, 0.f, 1.f) * (float)(ez - 1);
    UINT32 x0 = std::min((UINT32)fx, ex - 1), x1 = std::min(x0 + 1, ex - 1);
    UINT32 y0 = std::min((UINT32)fy, ey - 1), y1 = std::min(y0 + 1, ey - 1);
    UINT32 z0 = std::min((UINT32)fz, ez - 1), z1 = std::min(z0 + 1, ez - 1);
    float tx = fx - (float)x0, ty = fy - (float)y0, tz = fz - (float)z0;
    auto at = [&](UINT32 x, UINT32 y, UINT32 z, int c) -> float {
        return lut->rgba[((size_t)(z * ey + y) * ex + x) * 4u + (size_t)c];
    };
    for (int c = 0; c < 3; c++) {
        float c00 = at(x0, y0, z0, c) * (1 - tx) + at(x1, y0, z0, c) * tx;
        float c10 = at(x0, y1, z0, c) * (1 - tx) + at(x1, y1, z0, c) * tx;
        float c01 = at(x0, y0, z1, c) * (1 - tx) + at(x1, y0, z1, c) * tx;
        float c11 = at(x0, y1, z1, c) * (1 - tx) + at(x1, y1, z1, c) * tx;
        float c0 = c00 * (1 - ty) + c10 * ty;
        float c1 = c01 * (1 - ty) + c11 * ty;
        out_rgb[c] = c0 * (1 - tz) + c1 * tz;
    }
    return true;
}

/* External-linkage COM helpers for GetColorBitmapGlyphImage / GetSvgGlyphImage (matches src/dwrite.h:280) */
struct GlyphImageData_ {
    const void *imageData;
    UINT32 imageDataSize;
    UINT32 uniqueDataId;
    UINT32 pixelsPerEm;
    D2D1_SIZE_U pixelSize;
    POINT horizontalLeftOrigin;
    POINT horizontalRightOrigin;
    POINT verticalTopOrigin;
    POINT verticalBottomOrigin;
};
static_assert(sizeof(GlyphImageData_) == (sizeof(void *) == 8 ? 64 : 56));
struct TargetWicStream_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *, ULONG, ULONG *) = 0;
    virtual HRESULT WINAPI Write(const void *, ULONG, ULONG *) = 0;
    virtual HRESULT WINAPI Seek(int64_t, DWORD, uint64_t *) = 0;
    virtual HRESULT WINAPI SetSize(uint64_t) = 0;
    virtual HRESULT WINAPI CopyTo(void *, uint64_t, uint64_t *, uint64_t *) = 0;
    virtual HRESULT WINAPI Commit(DWORD) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) = 0;
    virtual HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) = 0;
    virtual HRESULT WINAPI Stat(void *, DWORD) = 0;
    virtual HRESULT WINAPI Clone(void **) = 0;
    virtual HRESULT WINAPI InitializeFromIStream(void *) = 0;
    virtual HRESULT WINAPI InitializeFromFilename(const WCHAR *, DWORD) = 0;
    virtual HRESULT WINAPI InitializeFromMemory(BYTE *, DWORD) = 0;
};
struct TargetWicDecoder_ : tt::IUnknown {
    virtual HRESULT WINAPI QueryCapability(void *, DWORD *) = 0;
    virtual HRESULT WINAPI Initialize(void *, DWORD) = 0;
    virtual HRESULT WINAPI GetContainerFormat(GUID *) = 0;
    virtual HRESULT WINAPI GetDecoderInfo(void **) = 0;
    virtual HRESULT WINAPI CopyPalette(void *) = 0;
    virtual HRESULT WINAPI GetMetadataQueryReader(void **) = 0;
    virtual HRESULT WINAPI GetPreview(void **) = 0;
    virtual HRESULT WINAPI GetColorContexts(UINT, void **, UINT *) = 0;
    virtual HRESULT WINAPI GetThumbnail(void **) = 0;
    virtual HRESULT WINAPI GetFrameCount(UINT *) = 0;
    virtual HRESULT WINAPI GetFrame(UINT, IWICBitmapSource_ **) = 0;
};
struct TargetWicConverter_ : IWICBitmapSource_ {
    virtual HRESULT WINAPI Initialize(IWICBitmapSource_ *, const GUID &, DWORD, void *, double, DWORD) = 0;
};
struct TargetWicFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateDecoderFromFilename(const WCHAR *, const GUID *, DWORD, DWORD, TargetWicDecoder_ **) = 0;
    virtual HRESULT WINAPI CreateDecoderFromStream(void *, const GUID *, DWORD, TargetWicDecoder_ **) = 0;
    virtual HRESULT WINAPI CreateDecoderFromFileHandle(ULONG_PTR, const GUID *, DWORD, TargetWicDecoder_ **) = 0;
    virtual HRESULT WINAPI CreateComponentInfo(const GUID &, void **) = 0;
    virtual HRESULT WINAPI CreateDecoder(const GUID &, const GUID *, TargetWicDecoder_ **) = 0;
    virtual HRESULT WINAPI CreateEncoder(const GUID &, const GUID *, void **) = 0;
    virtual HRESULT WINAPI CreatePalette(void **) = 0;
    virtual HRESULT WINAPI CreateFormatConverter(TargetWicConverter_ **) = 0;
    virtual HRESULT WINAPI CreateBitmapScaler(void **) = 0;
    virtual HRESULT WINAPI CreateBitmapClipper(void **) = 0;
    virtual HRESULT WINAPI CreateBitmapFlipRotator(void **) = 0;
    virtual HRESULT WINAPI CreateStream(TargetWicStream_ **) = 0;
};

/* ---- render targets ---- */
enum RTKind { RT_DXGI, RT_HWND, RT_DC, RT_WIC, RT_BITMAP, RT_CONTEXT };
struct ClipInfo { IRect sc; D2D1_RECT_F clip; bool aa; };
static void WINAPI __attribute__((noinline, cold)) mask_delete_ms(Mask *m) { delete m; }
struct MaskPtr {
    Mask *p = nullptr;
    MaskPtr() = default;
    ~MaskPtr() { if (__builtin_expect(p != nullptr, 0)) mask_delete_ms(p); }
    MaskPtr(MaskPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    MaskPtr &operator=(MaskPtr &&o) noexcept
    {
        if (this != &o) {
            if (__builtin_expect(p != nullptr, 0)) mask_delete_ms(p);
            p = o.p;
            o.p = nullptr;
        }
        return *this;
    }
    MaskPtr(const MaskPtr &) = delete;
    MaskPtr &operator=(const MaskPtr &) = delete;
    explicit operator bool() const { return p != nullptr; }
    Mask *operator->() const { return p; }
    Mask &operator*() const { return *p; }
};
struct ClipEntry {
    bool layer = false, aa = false;
    D2D1_RECT_F r = {};
    /* layers */
    Bitmap *saved = nullptr, *tex = nullptr;
    Layer *layer_obj = nullptr;
    float opacity = 1;
    bool has_mask = false;
    MaskPtr mask;
    ID2D1Brush *opacity_brush = nullptr;   /* a snapshot, with the device transform PushLayer was called under */
    Mat brush_xf = IDENTITY;   /* the context's transform, units and DPI at PushLayer, for it */
    UINT32 brush_unit = 0;
    float brush_dpix = 96, brush_dpiy = 96;
    UINT blend = 0;   /* how PopLayer composites it (Device::blend) */
};
static tt::IUnknown *dwrite_factory()
{
    /* the shared factory, once (no thread-safe statics: a racing second one is released) */
    static tt::IUnknown *shared;
    tt::IUnknown *f = __atomic_load_n(&shared, __ATOMIC_ACQUIRE);
    if (f) return f;
    typedef HRESULT (WINAPI *create_t)(UINT32, const GUID &, tt::IUnknown **);
    static void *s_dw_create = nullptr;
    auto create = (create_t)tt_cached_builtin(&s_dw_create, "dwrite", "DWriteCreateFactory");
    GUID iid_dw = IID_IDWriteFactory_;
    if (!create || FAILED(create(0 /* SHARED */, iid_dw, &f)) || !f) return nullptr;
    tt::IUnknown *expected = nullptr;
    if (!__atomic_compare_exchange_n(&shared, &expected, f, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { f->Release(); f = expected; }
    return f;
}

struct GdiUserFns {
    void *(WINAPI *SelectObject)(HDC, void *);
    BOOL (WINAPI *DeleteObject)(void *);
    BOOL (WINAPI *DeleteDC)(HDC);
    BOOL (WINAPI *BitBlt)(HDC, int, int, int, int, HDC, int, int, DWORD);
    HDC (WINAPI *CreateCompatibleDC)(HDC);
    void *(WINAPI *CreateDIBSection)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    DWORD (WINAPI *GetObjectType)(void *);
    BOOL (WINAPI *IsIconic)(HWND);
    BOOL (WINAPI *IsWindow)(HWND);
    BOOL (WINAPI *GetClientRect)(HWND, RECT *);
    int (WINAPI *SaveDC)(HDC);
    BOOL (WINAPI *RestoreDC)(HDC, int);
};
static const GdiUserFns *g_gdi_user_fns = nullptr;
static WINAPI __attribute__((noinline, cold)) const GdiUserFns *gdi_user_init()
{
    static const GdiUserFns f = {
        (void *(WINAPI *)(HDC, void *))tt_builtin_lookup("gdi32", "SelectObject"),
        (BOOL (WINAPI *)(void *))tt_builtin_lookup("gdi32", "DeleteObject"),
        (BOOL (WINAPI *)(HDC))tt_builtin_lookup("gdi32", "DeleteDC"),
        (BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD))tt_builtin_lookup("gdi32", "BitBlt"),
        (HDC (WINAPI *)(HDC))tt_builtin_lookup("gdi32", "CreateCompatibleDC"),
        (void *(WINAPI *)(HDC, const void *, UINT, void **, HANDLE, DWORD))tt_builtin_lookup("gdi32", "CreateDIBSection"),
        (DWORD (WINAPI *)(void *))tt_builtin_lookup("gdi32", "GetObjectType"),
        (BOOL (WINAPI *)(HWND))tt_builtin_lookup("user32", "IsIconic"),
        (BOOL (WINAPI *)(HWND))tt_builtin_lookup("user32", "IsWindow"),
        (BOOL (WINAPI *)(HWND, RECT *))tt_builtin_lookup("user32", "GetClientRect"),
        (int (WINAPI *)(HDC))tt_builtin_lookup("gdi32", "SaveDC"),
        (BOOL (WINAPI *)(HDC, int))tt_builtin_lookup("gdi32", "RestoreDC"),
    };
    __atomic_store_n(&g_gdi_user_fns, &f, __ATOMIC_RELEASE);
    return &f;
}
static inline const GdiUserFns &gdi_user()
{
    const GdiUserFns *p = __atomic_load_n(&g_gdi_user_fns, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *gdi_user_init();
}

struct TextRenderer;
static void tr_release(TextRenderer *tr);
static void scratch_release(struct ContextObj *c);
/* Non-COMDAT vtable helper (routes through out-of-line tt_probe_peek_copy). */
static inline bool probe_com_vtable(const void *obj)
{
    void *vptr = nullptr, *qi_fn = nullptr;
    return obj && tt_probe_peek_copy(&vptr, obj, sizeof(vptr)) && vptr &&
           tt_probe_peek_copy(&qi_fn, vptr, sizeof(qi_fn)) && tt_code_callable(qi_fn);
}

struct RT {
    tt::IUnknown *self = nullptr;   /* the object that owns this core */
    Factory *factory = nullptr;
    Device *dev = nullptr;
    Bitmap *target = nullptr;
    CommandList *list = nullptr;   /* the target of a context that records (target is NULL then) */
    RTKind kind;
    float dpix = 96, dpiy = 96;
    UINT32 usage = 0;
    UINT32 rt_type = D2D1_RENDER_TARGET_TYPE_HARDWARE;
    D2D1_PIXEL_FORMAT pf = { DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
    Mat xf = IDENTITY;
    UINT32 aa = D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, text_aa = D2D1_TEXT_ANTIALIAS_MODE_DEFAULT, blend = 0, unit = D2D1_UNIT_MODE_DIPS;
    D2D1_TAG tag1 = 0, tag2 = 0, etag1 = 0, etag2 = 0;
    tt::ComBox<IDWriteRenderingParams> params;
    D2D1_RENDERING_CONTROLS controls = { 1, { 1024, 1024 } };
    bool drawing = false;
    HRESULT error = S_OK;
    std::vector<ClipEntry> clips;
    std::vector<Bitmap *> pool;   /* layer textures, the last used at the end */
    size_t pool_max = 8;
    struct ContextObj *scratch = nullptr;   /* draws the tiles of image brushes and the images below effects */
    const RT *outer = nullptr;              /* of a scratch context while it draws: the context it draws for */
    struct PrebakedTile {
        const ID2D1Brush *brush = nullptr;
        Bitmap *tile = nullptr;
        Mat to_brush = IDENTITY;
    };
    const PrebakedTile *prebaked = nullptr;
    size_t prebaked_count = 0;
    const std::vector<const Bitmap *> *tile_targets = nullptr;
    /* what this context and those it draws for are drawing into cannot be read: D2DERR_BITMAP_BOUND_AS_TARGET.
     * shortcut: a context's own target is only refused through effects, lists and brushes drawn for it */
    bool bound_as_target(const Bitmap *b, bool own) const
    {
        if (!b) return false;
        for (const RT *x = own ? this : outer; x; x = x->outer) {
            if (x->target == b) return true;
            if (x->tile_targets) {
                for (const Bitmap *tb : *x->tile_targets)
                    if (tb == b) return true;
            }
        }
        return false;
    }
    static constexpr size_t TILE_CACHE_MAX = 64;
    static constexpr uint64_t TILE_CACHE_BYTES = 64ull << 20;
    struct TileEntry { Bitmap *b; UINT32 frame; };
    std::vector<TileEntry> tiles;           /* LRU-ordered image-brush tiles (MRU at back) */
    uint64_t tiles_bytes = 0;
    UINT32 tile_frame = 0;
    std::vector<TextRenderer *> tr_pool;    /* reusable TextRenderer instances (up to 4) */
    std::vector<Mat> sprite_saved_xfs;      /* unwind-safe transform stack for DrawSpriteBatch */
    std::vector<Sprite> sprite_scratch;     /* reusable scratch for MT/rotated DrawSpriteBatch */
    bool sprite_scratch_busy = false;
    Path line_scratch;                      /* reusable scratch Path for draw_line_locked */
    bool line_scratch_busy = false;
    static uint64_t tile_bytes(const Bitmap *b)
    {
        return (uint64_t)b->w * (uint64_t)b->h * (b->pf.format == (UINT32)FMT_RGBA16F ? 8ull : 4ull);
    }
    Bitmap *tile_pop(UINT32 w, UINT32 h, UINT32 fmt)
    {
        for (size_t i = tiles.size(); i-- > 0;) {
            if (tiles[i].b->w == w && tiles[i].b->h == h && tiles[i].b->pf.format == fmt) {
                Bitmap *t = tiles[i].b;
                uint64_t tb = tile_bytes(t);
                tiles_bytes = tiles_bytes >= tb ? tiles_bytes - tb : 0;
                tiles.erase(tiles.begin() + i);
                return t;
            }
        }
        return nullptr;
    }
    void tile_trim(uint64_t add_bytes, size_t max_entries)
    {
        while (!tiles.empty() && (tiles.size() >= max_entries || add_bytes > TILE_CACHE_BYTES || tiles_bytes > TILE_CACHE_BYTES - add_bytes)) {
            Bitmap *old = tiles.front().b;
            uint64_t ob = tile_bytes(old);
            tiles_bytes = tiles_bytes >= ob ? tiles_bytes - ob : 0;
            tiles.erase(tiles.begin());
            pin_release(static_cast<ID2D1Bitmap1 *>(old));
        }
    }
    void tiles_end_frame()
    {
        tile_frame++;
        while (!tiles.empty() && tile_frame - tiles.front().frame > 1u) {
            Bitmap *old = tiles.front().b;
            uint64_t ob = tile_bytes(old);
            tiles_bytes = tiles_bytes >= ob ? tiles_bytes - ob : 0;
            tiles.erase(tiles.begin());
            pin_release(static_cast<ID2D1Bitmap1 *>(old));
        }
    }
    EffectPool effects;
    Mask *mask_scratch = nullptr;           /* reusable rasterize() scratch owned by RT (taken by MaskBox, returned on exit) */
    Mask *take_mask_scratch()
    {
        Mask *p = mask_scratch;
        mask_scratch = nullptr;
        return p ? p : new (std::nothrow) Mask();
    }
    void put_mask_scratch(Mask *p)
    {
        if (!p) return;
        p->x0 = p->y0 = p->w = p->h = 0;
        p->a.clear();
        /* Trim retained vector buffer only when oversized (>4 MiB) so huge one-off fills do not stay pinned. */
        if (p->a.capacity() > (4u << 20)) std::vector<uint8_t>().swap(p->a);
        if (!mask_scratch) mask_scratch = p;
        else delete p;
    }
    std::shared_ptr<VertexBufferCache> vb_cache = tt::try_make_shared<VertexBufferCache>();
    bool opacity = false;   /* the current draw has an opacity brush: */
    Params op;
    void *op_srv = nullptr, *op_samp = nullptr;
    tt::IUnknown *srv_own = nullptr, *op_own = nullptr;
    void set_srv_own(tt::IUnknown *o) { if (o) o->AddRef(); if (srv_own) srv_own->Release(); srv_own = o; }
    void set_op_own(tt::IUnknown *o) { if (o) o->AddRef(); if (op_own) op_own->Release(); op_own = o; }
    /* HWND */
    HWND hwnd = nullptr;
    void *swapchain = nullptr;
    UINT32 present = 0;
    bool occluded = false;
    /* DC and WIC */
    HDC hdc = nullptr, memdc = nullptr;
    RECT dc_rect = {};
    void *dib = nullptr, *old_bmp = nullptr, *staging = nullptr;
    BYTE *bits = nullptr;
    UINT32 dib_w = 0, dib_h = 0;
    IWICBitmap_ *wic = nullptr;
    IWICBitmapLock_ *wic_lock = nullptr;
    /* ID2D1GdiInteropRenderTarget: the DC handed out by GetDC, over a DIB with the target's pixels */
    HDC gdi_dc = nullptr;
    void *gdi_dib = nullptr, *gdi_old = nullptr;
    BYTE *gdi_bits = nullptr;
    UINT32 gdi_w = 0, gdi_h = 0;
    /* Reusable cached DC/DIB across GetDC/ReleaseDC pairs (recreated only on resize, freed in ~RT). */
    HDC gdi_cache_dc = nullptr;
    void *gdi_cache_dib = nullptr, *gdi_cache_old = nullptr;
    BYTE *gdi_cache_bits = nullptr;
    UINT32 gdi_cache_w = 0, gdi_cache_h = 0;
    bool gdi_compat = false;
    HRESULT get_dc(UINT32 mode, HDC *out);
    HRESULT release_dc(const RECT *update);
    void gdi_free();
    void gdi_cache_free();
    bool destroy_submitted = false;
    void destroy_members();

    ~RT();
    UINT32 width() const { return target ? target->w : 0; }
    UINT32 height() const { return target ? target->h : 0; }
    void set_error(HRESULT hr)
    {
        if (error == S_OK) { error = hr; etag1 = tag1; etag2 = tag2; }
        if (list && list->error == S_OK) list->error = hr;
    }
    struct BrushSpace { Mat xf; UINT32 unit; float dpix, dpiy; };
    Mat dev_xf_for(const BrushSpace &s) const
    {
        if (s.unit == D2D1_UNIT_MODE_PIXELS) return s.xf;
        return mul(s.xf, Mat{ s.dpix / 96, 0, 0, s.dpiy / 96, 0, 0 });
    }
    Mat dev_xf() const
    {
        if (unit == D2D1_UNIT_MODE_PIXELS) return xf;
        return mul(xf, Mat{ dpix / 96, 0, 0, dpiy / 96, 0, 0 });
    }
    Bitmap *swap_target(Bitmap *b, void **old_staging)
    {
        if (gdi_dc) gdi_free();
        if (b) b->AddRef();
        Bitmap *old = target;
        target = b;
        *old_staging = staging;
        staging = nullptr;
        if (dev && dev->bound == this) dev->bound = nullptr;   /* the next draw records the new one */
        return old;
    }
    void set_target(Bitmap *b)
    {
        void *old_staging = nullptr;
        Bitmap *old = swap_target(b, &old_staging);
        if (old || old_staging) {
            FUnlock u(factory, /*defer_drain=*/true);
            tt::UnwindUndo ou(old, [](void *p) { if (p) static_cast<Bitmap *>(p)->Release(); });
            tt::UnwindUndo su(old_staging, d3d::rel_unwind);
            u.drain();
            ou.end();
            if (old) old->Release();
            su.end();
            d3d::release(old_staging);
        }
    }
    CommandList *swap_list(CommandList *l)
    {
        if (l == list) return nullptr;
        if (l) { l->AddRef(); l->attached = this; }
        CommandList *old = list;
        if (old) old->attached = nullptr;
        list = l;
        return old;
    }
    void set_list(CommandList *l)
    {
        if (CommandList *old = swap_list(l)) pin_release(static_cast<ID2D1CommandList *>(old));
    }
    void sync_list() { list->sync({ aa, blend, unit, text_aa, tag1, tag2, xf, params.get() }); }
    /* the commands recorded next draw into this target */
    void enter()
    {
        if (dev->bound == this) return;
        if (target) dev->keep_owner(target);
        auto &c = dev->record(Device::C_TARGET, target ? target->rtv : nullptr);
        c.x1 = (int)width(); c.y1 = (int)height();
        dev->bound = this;
    }
    /* everything recorded so far onto the device */
    void leave() { dev->submit(); }
    /* the drawing call may draw: inside BeginDraw/EndDraw with a target */
    bool can_draw()
    {
        if (!drawing || FAILED(error)) return false;
        if (gdi_dc || !target || !target->rtv) { set_error(D2DERR_WRONG_STATE); return false; }
        return true;
    }
    bool clip_info(ClipInfo &ci, bool snap_all)
    {
        D2D1_RECT_F c = { 0, 0, (float)width(), (float)height() };
        bool aa_clip = false;
        for (const ClipEntry &e : clips) {
            D2D1_RECT_F r = e.r;
            bool frac = r.left != floorf(r.left) || r.top != floorf(r.top) || r.right != floorf(r.right) || r.bottom != floorf(r.bottom);
            if (!e.aa || snap_all) { r = { ceilf(r.left - 0.5f), ceilf(r.top - 0.5f), ceilf(r.right - 0.5f), ceilf(r.bottom - 0.5f) }; }
            else if (frac) aa_clip = true;
            c = { fmaxf(c.left, r.left), fmaxf(c.top, r.top), fminf(c.right, r.right), fminf(c.bottom, r.bottom) };
        }
        if (!(c.left < c.right && c.top < c.bottom)) return false;
        ci.clip = c;
        ci.aa = aa_clip;
        ci.sc = { (int)floorf(c.left), (int)floorf(c.top), (int)ceilf(c.right), (int)ceilf(c.bottom) };
        return ci.sc.l < ci.sc.r && ci.sc.t < ci.sc.b;
    }
    void draw_quad(Params &p, void *srv, void *samp, const ClipInfo &ci, IRect q, void *mask_srv = nullptr, UINT instances = 0,
                   const float *inst = nullptr, bool in_batch = false)
    {
        q = { std::max(q.l, ci.sc.l), std::max(q.t, ci.sc.t), std::min(q.r, ci.sc.r), std::min(q.b, ci.sc.b) };
        if (q.l >= q.r || q.t >= q.b) return;
        if (!in_batch) {
            if (!samp) samp = dev->sampler(false, 0, 0);
            if (dev->full()) dev->submit();
        }
        if (!target || !target->rtv) return;
        enter();
        p.vp[0] = 2.0f / width(); p.vp[1] = -2.0f / height();
        p.quad[0] = (float)q.l; p.quad[1] = (float)q.t; p.quad[2] = (float)q.r; p.quad[3] = (float)q.b;
        if (ci.aa) { memcpy(p.clip, &ci.clip, sizeof p.clip); p.mode[3] = 1; }
        p.misc[2] = fmt_linear(target->pf.format) ? 1.f : 0.f;
        size_t off = dev->push_data(&p, sizeof p);
        if (instances) dev->push_data(inst, instances * 32);
        if (__builtin_expect(opacity, 0)) {
            if (op_srv) dev->keep_owner(op_own);
            size_t ooff = dev->push_data(&op, sizeof op);
            dev->record(Device::C_OPACITY, nullptr, op_srv, op_samp).off = ooff;
        }
        if (srv) dev->keep_owner(srv_own);
        auto &c = dev->record(Device::C_DRAW, nullptr, srv, samp,
                              mask_srv ? mask_srv : p.mode[1] == 1 ? dev->mask_srv : nullptr);
        c.off = off;
        c.inst = instances;
        c.len = instances * 32;
        c.blend = blend;
        c.x0 = q.l; c.y0 = q.t; c.x1 = q.r; c.y1 = q.b;
        if (__builtin_expect(opacity, 0)) dev->record(Device::C_OPACITY_END);
    }
    void draw_mask(Params &p, void *srv, void *samp, const ClipInfo &ci, const Mask &m)
    {
        if (!samp) samp = dev->sampler(false, 0, 0);
        if (!target || !target->rtv) return;
        p.mode[1] = 1;
        for (int ty = 0; ty < m.h; ty += MASK_SIZE)
            for (int tx = 0; tx < m.w; tx += MASK_SIZE) {
                int tw = std::min((int)MASK_SIZE, m.w - tx), th = std::min((int)MASK_SIZE, m.h - ty);
                IRect q = { m.x0 + tx, m.y0 + ty, m.x0 + tx + tw, m.y0 + ty + th };
                if (q.r <= ci.sc.l || q.b <= ci.sc.t || q.l >= ci.sc.r || q.t >= ci.sc.b) continue;
                if (dev->full()) dev->submit();
                if (!target || !target->rtv) return;
                /* a place in the mask texture: shelves, from the top again when full (D3D11 orders the
                 * update after the draws that read the old contents) */
                if (dev->mask_x + tw > MASK_SIZE) { dev->mask_x = 0; dev->mask_y += dev->mask_h; dev->mask_h = 0; }
                if (dev->mask_y + th > MASK_SIZE) dev->mask_x = dev->mask_y = dev->mask_h = 0;
                int ax = dev->mask_x, ay = dev->mask_y;
                dev->mask_x += tw;
                dev->mask_h = std::max(dev->mask_h, th);
                size_t off = dev->data.size();
                size_t add = ((size_t)tw * th + 15u) & ~(size_t)15u;
                size_t need = 0;
                if (!tt::checked_add(off, add, &need) || !tt::try_vec_grow(dev->data, need)) {
                    set_error(E_OUTOFMEMORY);
                    return;
                }
                dev->data.resize(need);
                for (int y = 0; y < th; y++) memcpy(&dev->data[off + (size_t)y * tw], &m.a[(size_t)(ty + y) * m.w + tx], tw);
                auto &u = dev->record(Device::C_UPDATE, dev->mask);
                u.x0 = ax; u.y0 = ay; u.x1 = ax + tw; u.y1 = ay + th; u.off = off; u.inst = (UINT)tw;
                p.vp[2] = (float)(q.l - ax); p.vp[3] = (float)(q.t - ay);
                draw_quad(p, srv, samp, ci, q, nullptr, 0, nullptr, true);
            }
    }
    /* the brush into the constant buffer; false: nothing to draw */
    bool setup_brush(ID2D1Brush *b, Params &p, void **srv, void **samp, bool for_op = false, const BrushSpace *space = nullptr)
    {
        memset(&p, 0, sizeof p);
        *srv = nullptr; *samp = nullptr;
        if (for_op) set_op_own(nullptr); else set_srv_own(nullptr);
        auto c = brush_core(b);
        if (!c) { set_error(E_INVALIDARG); return false; }
        if (c->factory != factory) { set_error(D2DERR_WRONG_FACTORY); return false; }
        p.misc[0] = std::clamp(c->opacity, 0.f, 1.f);
        Mat m = mul(c->xf, space ? dev_xf_for(*space) : dev_xf()), inv;
        switch (c->kind) {
        case BR_SOLID: {
            float a = c->color.a;
            p.color[0] = c->color.r * a; p.color[1] = c->color.g * a; p.color[2] = c->color.b * a; p.color[3] = a;
            return true;
        }
        case BR_LINEAR: {
            if (!invert(m, &inv)) return false;
            float dx = c->p1.x - c->p0.x, dy = c->p1.y - c->p0.y, L2 = dx * dx + dy * dy;
            if (L2 > 0) {
                p.m0[0] = (inv._11 * dx + inv._12 * dy) / L2;
                p.m0[1] = (inv._21 * dx + inv._22 * dy) / L2;
                p.m0[2] = ((inv._31 - c->p0.x) * dx + (inv._32 - c->p0.y) * dy) / L2;
            }
            p.mode[0] = 1;
            p.mode[2] = c->stops->extend;
            *srv = c->stops->srv_for(dev);
            *samp = dev->sampler(true, 0, 0);
            if (*srv) { if (for_op) set_op_own(c->stops); else set_srv_own(c->stops); }
            return *srv != nullptr;
        }
        case BR_RADIAL: {
            if (!invert(m, &inv) || c->rx == 0 || c->ry == 0) return false;
            float rx = c->rx, ry = c->ry;
            p.m0[0] = inv._11 / rx; p.m0[1] = inv._21 / rx; p.m0[2] = (inv._31 - c->p0.x) / rx;
            p.m1[0] = inv._12 / ry; p.m1[1] = inv._22 / ry; p.m1[2] = (inv._32 - c->p0.y) / ry;
            Pt f = { c->p1.x / rx, c->p1.y / ry };
            float fl = len(f);
            if (fl > 0.999f) f = f * (0.999f / fl);   /* the origin stays inside the ellipse */
            p.grad[0] = f.x; p.grad[1] = f.y;
            p.mode[0] = 2;
            p.mode[2] = c->stops->extend;
            *srv = c->stops->srv_for(dev);
            *samp = dev->sampler(true, 0, 0);
            if (*srv) { if (for_op) set_op_own(c->stops); else set_srv_own(c->stops); }
            return *srv != nullptr;
        }
        case BR_BITMAP: return bitmap_brush(c.get(), c->bmp, m, p, srv, samp, for_op);
        case BR_IMAGE: {
            if (!space && prebaked_count) {
                for (size_t i = 0; i < prebaked_count; i++) {
                    if (prebaked[i].brush == b)
                        return bitmap_brush(c.get(), prebaked[i].tile, mul(prebaked[i].to_brush, m), p, srv, samp, for_op);
                }
            }
            auto bm = bitmap_of(c->img, factory);
            if (bm && c->src.left == 0 && c->src.top == 0 && c->src.right == bm->w * 96.f / bm->dpix && c->src.bottom == bm->h * 96.f / bm->dpiy)
                return bitmap_brush(c.get(), bm.get(), m, p, srv, samp, for_op);
            bm.reset();
            Mat t;
            Bitmap *tile = image_tile(*c, m, &t, space);
            return tile && bitmap_brush(c.get(), tile, mul(t, m), p, srv, samp, for_op);
        }
        }
        return false;
    }
    /* m: the bitmap's DIPs to device pixels */
    bool bitmap_brush(const BrushCore *c, Bitmap *bm, const Mat &m, Params &p, void **srv, void **samp, bool for_op = false)
    {
        Mat inv;
        if (!bm) return false;
        if (bm->dev->factory != factory) { set_error(D2DERR_WRONG_FACTORY); return false; }
        if (bm->dev->dev != dev->dev) { set_error(D2DERR_WRONG_RESOURCE_DOMAIN); return false; }
        if (!bm->w || !bm->h) return false;
        if (bound_as_target(bm, false)) { set_error(D2DERR_BITMAP_BOUND_AS_TARGET); return false; }
        if (!bm->srv) { set_error(D2DERR_INVALID_CALL); return false; }
        if (!invert(m, &inv)) return false;
        float W = bm->w * 96.f / bm->dpix, H = bm->h * 96.f / bm->dpiy;
        p.m0[0] = inv._11 / W; p.m0[1] = inv._21 / W; p.m0[2] = inv._31 / W;
        p.m1[0] = inv._12 / H; p.m1[1] = inv._22 / H; p.m1[2] = inv._32 / H;
        p.mode[0] = 3;
        p.misc[1] = bm->pf.alphaMode == D2D1_ALPHA_MODE_IGNORE ? 1.f : 0.f;
        p.misc[3] = fmt_linear(bm->pf.format) ? 1.f : 0.f;
        *srv = bm->srv;
        *samp = dev->sampler(c->interp != 0, c->exx, c->exy);
        if (for_op) set_op_own(bm); else set_srv_own(bm);
        return true;
    }
    Bitmap *image_tile(const BrushCore &c, const Mat &m, Mat *to_brush, const BrushSpace *space = nullptr);
    template <class F> HRESULT on_texture(Bitmap *t, F draw, const BrushSpace *space = nullptr);   /* draw(scratch) onto the cleared texture */
    void effects_end_frame();
    /* the alpha of b on top of the brush already in p, until the caller has drawn and clears `opacity`;
     * false: nothing to draw */
    bool setup_opacity(ID2D1Brush *b, Params &p, const BrushSpace *space = nullptr)
    {
        if (!setup_brush(b, op, &op_srv, &op_samp, true, space)) return false;
        if (op.mode[0] == 0) { p.misc[0] *= op.misc[0] * op.color[3]; return true; }   /* solid: only a factor */
        return use_opacity();
    }
    bool use_opacity()
    {
        opacity = dev->opacity_pipeline();
        if (!opacity) set_error(E_FAIL);
        return opacity;
    }
    struct MaskBox {
        RT *rt;
        Mask *m;
        tt::UnwindUndo u;
        __attribute__((always_inline)) explicit MaskBox(RT *owner)
            : rt(owner), m(owner->take_mask_scratch()),
              u(m, [](void *p) { delete static_cast<Mask *>(p); }) {}
        __attribute__((always_inline)) ~MaskBox() { u.end(); rt->put_mask_scratch(m); }
        MaskBox(const MaskBox &) = delete;
        MaskBox &operator=(const MaskBox &) = delete;
    };
    void fill_polys(const std::vector<Poly> &polys, bool nonzero, bool aliased, Params &p, void *srv, void *samp)
    {
        ClipInfo ci;
        if (!clip_info(ci, false)) return;
        MaskBox mb(this);
        if (!mb.m) { set_error(E_OUTOFMEMORY); return; }
        if (!rasterize(polys, nonzero, ci.sc, aliased, *mb.m)) return;
        draw_mask(p, srv, samp, ci, *mb.m);
    }
    void fill_path(const Path &path, ID2D1Brush *b, bool aliased, ID2D1Brush *opacity_brush = nullptr)
    {
        if (!can_draw()) return;
        Params p; void *srv, *samp;
        if (!setup_brush(b, p, &srv, &samp)) return;
        if (opacity_brush && !setup_opacity(opacity_brush, p)) return;
        std::vector<Poly> polys;
        flatten(path, dev_xf(), 0.05f, polys, false);
        fill_polys(polys, path.fill_mode == D2D1_FILL_MODE_WINDING, aliased, p, srv, samp);
        opacity = false;
    }
    /* a user-space rectangle with an already set-up brush: analytic coverage when it stays axis-aligned */
    void fill_rect_params(const D2D1_RECT_F &r, Params &p, void *srv, void *samp)
    {
        Mat m = dev_xf();
        if (m._12 == 0 && m._21 == 0) {
            Pt a = apply(m, { r.left, r.top }), c = apply(m, { r.right, r.bottom });
            D2D1_RECT_F d = { fminf(a.x, c.x), fminf(a.y, c.y), fmaxf(a.x, c.x), fmaxf(a.y, c.y) };
            if (!(d.left < d.right && d.top < d.bottom)) return;
            ClipInfo ci;
            if (!clip_info(ci, false)) return;
            memcpy(p.rect, &d, sizeof p.rect);
            p.mode[1] = aa == D2D1_ANTIALIAS_MODE_ALIASED ? 3 : 2;
            auto clamp_f = [](float v) { return fminf(fmaxf(v, -1e8f), 1e8f); };
            IRect q = { (int)floorf(clamp_f(d.left)), (int)floorf(clamp_f(d.top)), (int)ceilf(clamp_f(d.right)), (int)ceilf(clamp_f(d.bottom)) };
            draw_quad(p, srv, samp, ci, q);
            return;
        }
        Path path;
        path_rect(path, r);
        std::vector<Poly> polys;
        flatten(path, m, 0.2f, polys, false);
        fill_polys(polys, true, aa == D2D1_ANTIALIAS_MODE_ALIASED, p, srv, samp);
    }
    /* the stroke's polygons in device space (m: user to device); vis: where dashes are needed (device) */
    void stroke_polys(const Path &path, const Mat &m, float width_, const StrokeProps &sp, const D2D1_RECT_F *dev_vis, std::vector<Poly> &polys)
    {
        std::vector<Poly> lines;
        /* dashes only where they can be seen: the clip, grown by how far a stroke reaches from its line */
        float reach = fmaxf(sp.miter_limit, 1.f) * 0.5f + 1;
        D2D1_RECT_F vis;
        bool has_vis = dev_vis && sp.dash_style != D2D1_DASH_STYLE_SOLID;
        if (sp.transform_type == D2D1_STROKE_TRANSFORM_TYPE_NORMAL) {
            float sc = max_scale(m), tol = 0.2f / (sc > 0 ? sc : 1);
            Mat inv;
            if (has_vis && invert(m, &inv)) {
                Pt c[4] = { apply(inv, { dev_vis->left, dev_vis->top }), apply(inv, { dev_vis->right, dev_vis->top }),
                            apply(inv, { dev_vis->left, dev_vis->bottom }), apply(inv, { dev_vis->right, dev_vis->bottom }) };
                vis = { INFINITY, INFINITY, -INFINITY, -INFINITY };
                for (Pt q : c) { vis.left = fminf(vis.left, q.x); vis.top = fminf(vis.top, q.y); vis.right = fmaxf(vis.right, q.x); vis.bottom = fmaxf(vis.bottom, q.y); }
                float g = fabsf(width_) * reach;
                vis = { vis.left - g, vis.top - g, vis.right + g, vis.bottom + g };
            } else has_vis = false;
            /* Adaptive Linf flattening (Direct2D 0.25 px default) in device space with exact curve tangents for widening. */
            flatten(path, IDENTITY, 0.25f, lines, true, SIZE_MAX, true, &m);
            stroke(lines, width_, sp, tol, polys, has_vis ? &vis : nullptr);
            for (Poly &q : polys) for (Pt &pt : q.p) pt = apply(m, pt);
        } else {
            flatten(path, m, 0.2f, lines, true);
            float w = sp.transform_type == D2D1_STROKE_TRANSFORM_TYPE_HAIRLINE ? 1.f : width_ * (unit == D2D1_UNIT_MODE_PIXELS ? 1.f : dpix / 96);
            if (has_vis) {
                float g = fabsf(w) * reach;
                vis = { dev_vis->left - g, dev_vis->top - g, dev_vis->right + g, dev_vis->bottom + g };
            }
            stroke(lines, w, sp, 0.2f, polys, has_vis ? &vis : nullptr);
        }
    }
    void stroke_path(const Path &path, ID2D1Brush *b, float width_, ID2D1StrokeStyle *style)
    {
        if (!can_draw()) return;
        StrokeProps sp;
        if (style && !stroke_props_of(style, &sp)) { set_error(E_INVALIDARG); return; }
        Params p; void *srv, *samp;
        if (!setup_brush(b, p, &srv, &samp)) return;
        ClipInfo ci;
        if (!clip_info(ci, false)) return;
        D2D1_RECT_F dev_vis = { (float)ci.sc.l, (float)ci.sc.t, (float)ci.sc.r, (float)ci.sc.b };
        std::vector<Poly> polys;
        stroke_polys(path, dev_xf(), width_, sp, &dev_vis, polys);
        fill_polys(polys, true, aa == D2D1_ANTIALIAS_MODE_ALIASED, p, srv, samp);
    }
    /* rounded rectangles and ellipses that stay axis-aligned: coverage computed in the pixel shader,
     * no mask. stroke_w < 0: fill. false: not possible here, draw the path */
    bool draw_shape(const D2D1_ROUNDED_RECT &rr, ID2D1Brush *b, float stroke_w, ID2D1StrokeStyle *style)
    {
        Mat m = dev_xf();
        if (m._12 != 0 || m._21 != 0) return false;
        float sx = fabsf(m._11), sy = fabsf(m._22);
        if (!(sx > 0 && sy > 0) || !isfinite(sx) || !isfinite(sy)) return false;
        float hw = 0;
        bool sharp = rr.radiusX == 0 || rr.radiusY == 0;
        if (stroke_w >= 0) {
            StrokeProps sp;
            if (style && !stroke_props_of(style, &sp)) return false;
            if (sp.dash_style != D2D1_DASH_STYLE_SOLID) return false;
            /* square corners: only a miter join that is not cut (sqrt 2 times the half width) */
            if (sharp && !((sp.join == D2D1_LINE_JOIN_MITER || sp.join == D2D1_LINE_JOIN_MITER_OR_BEVEL) && sp.miter_limit >= 1.4143f)) return false;
            if (sp.transform_type == D2D1_STROKE_TRANSFORM_TYPE_NORMAL) {
                if (fabsf(sx - sy) > 1e-5f * sx) return false;   /* non-uniform scale: the stroke's width varies */
                hw = stroke_w * sx / 2;
            } else hw = sp.transform_type == D2D1_STROKE_TRANSFORM_TYPE_HAIRLINE ? 0.5f : stroke_w * (unit == D2D1_UNIT_MODE_PIXELS ? 1.f : dpix / 96) / 2;
            if (!(hw > 0)) { can_draw(); return true; }   /* zero width: nothing */
        }
        if (!can_draw()) return true;
        const D2D1_RECT_F &r = rr.rect;
        Pt a = apply(m, { r.left, r.top }), c = apply(m, { r.right, r.bottom });
        float cx = (a.x + c.x) / 2, cy = (a.y + c.y) / 2, hx = fabsf(c.x - a.x) / 2, hy = fabsf(c.y - a.y) / 2;
        float rx = fminf(fabsf(rr.radiusX) * sx, hx), ry = fminf(fabsf(rr.radiusY) * sy, hy);
        if (!isfinite(cx) || !isfinite(cy) || !isfinite(hx) || !isfinite(hy) || !isfinite(hw) || hx > 1e7f || hy > 1e7f) return false;
        if (stroke_w < 0 && (hx == 0 || hy == 0)) return true;
        /* under a pixel the first-order distance is far off (r = 0.25: 0.75 instead of 0.196) */
        if (hx < 1 || hy < 1) return false;
        /* the shader's corner distance is first order: off by about hw^2 / (2 * curvature radius),
         * so wide strokes on tight curves take the exact path */
        if (hw > 0 && rx > 0 && ry > 0 && hw > 0.25f * fminf(rx, ry) * fminf(rx, ry) / fmaxf(rx, ry) + 0.5f) return false;
        float g = hw + 1;
        if (!isfinite(g)) return false;
        Params p; void *srv, *samp;
        if (!setup_brush(b, p, &srv, &samp)) return true;
        ClipInfo ci;
        if (!clip_info(ci, false)) return true;
        float s0[4] = { cx, cy, hx, hy }, s1[4] = { rx, ry, hw, aa == D2D1_ANTIALIAS_MODE_ALIASED ? 1.f : 0.f };
        memcpy(p.shp0, s0, sizeof s0);
        memcpy(p.shp1, s1, sizeof s1);
        p.mode[1] = 4;
        auto clamp_f = [](float v) { return fminf(fmaxf(v, -1e8f), 1e8f); };
        IRect q = { (int)floorf(clamp_f(cx - hx - g)), (int)floorf(clamp_f(cy - hy - g)),
                    (int)ceilf(clamp_f(cx + hx + g)), (int)ceilf(clamp_f(cy + hy + g)) };
        draw_quad(p, srv, samp, ci, q);
        return true;
    }
    /* FillGeometry/DrawGeometry through the mask cache: the coverage of an immutable geometry is
     * rasterised once per 2x2 transform, fractional offset and stroke, and drawn from its own
     * texture at any integer offset. false: not cacheable, draw it directly */
    bool draw_cached(GeometryImpl *gi, ID2D1Brush *b, bool stroke_it, float width_, ID2D1StrokeStyle *style, tt::UnwindUndo &tile_u, ID2D1Brush *opacity_brush = nullptr)
    {
        uint64_t id = geometry_id(gi);
        if (!id) return false;
        StrokeProps sp;
        if (stroke_it && style && !stroke_props_of(style, &sp)) return false;
        if (stroke_it && sp.dash_style != D2D1_DASH_STYLE_SOLID) return false;   /* dashes depend on the clip */
        Mat m = dev_xf();
        float ix = floorf(m._31), iy = floorf(m._32);
        if (!isfinite(ix) || !isfinite(iy) || fabsf(ix) > 1e7f || fabsf(iy) > 1e7f) return false;
        MaskKey k;
        memset(&k, 0, sizeof k);
        k.geom = id;
        k.m[0] = m._11; k.m[1] = m._12; k.m[2] = m._21; k.m[3] = m._22;
        /* sixteenths of a pixel: moving geometry does not make a mask per frame */
        k.fx = roundf((m._31 - ix) * 16) / 16; k.fy = roundf((m._32 - iy) * 16) / 16;
        k.width = stroke_it ? width_ : 0;
        if (stroke_it) { k.miter = sp.miter_limit; k.caps = sp.start_cap | sp.end_cap << 8 | sp.join << 16 | sp.transform_type << 24; }
        k.kind = (stroke_it ? 1 : 0) | (aa == D2D1_ANTIALIAS_MODE_ALIASED ? 2 : 0);
        if (stroke_it && sp.transform_type != D2D1_STROKE_TRANSFORM_TYPE_NORMAL) k.width *= unit == D2D1_UNIT_MODE_PIXELS ? 1.f : dpix / 96;
        auto it = dev->masks.find(k);
        if (it == dev->masks.end()) {
            MaskSlot slot = {};
            slot.seen = true;
            dev->mask_insert(k, slot);
            return false;
        }
        if (it->second.big) { dev->lru.splice(dev->lru.end(), dev->lru, it->second.pos); return false; }
        if (it->second.seen) {
            dev->mask_erase(it);
            Mat mf = m;
            mf._31 = k.fx; mf._32 = k.fy;
            std::vector<Poly> polys;
            const Path &path = geometry_path(gi);
            if (stroke_it) stroke_polys(path, mf, width_, sp, nullptr, polys);
            else flatten(path, mf, 0.2f, polys, false);
            D2D1_RECT_F bb;
            poly_bounds(polys, &bb);
            MaskSlot slot = {};
            if (!polys.empty() && !((double)(bb.right - bb.left + 2) * (bb.bottom - bb.top + 2) <= (double)MASK_CACHE_MAX_AREA)) {
                slot.big = true;
                dev->mask_insert(k, slot);
                return false;
            }
            Mask mk;
            IRect all = { -(1 << 24), -(1 << 24), 1 << 24, 1 << 24 };
            slot.empty = polys.empty() || !rasterize(polys, stroke_it || path.fill_mode == D2D1_FILL_MODE_WINDING, all, aa == D2D1_ANTIALIAS_MODE_ALIASED, mk);
            polys.clear();
            polys.shrink_to_fit();
            if (!slot.empty) {
                d3d::TEX2D_DESC td = { (UINT)mk.w, (UINT)mk.h, 1, 1, DXGI_FORMAT_R8_UNORM_, 1, 0, d3d::USAGE_DEFAULT, d3d::BIND_SHADER_RESOURCE, 0, 0 };
                Device *d = dev;
                d->AddRef();
                bool ok = false;
                {
                    FUnlock unl(factory, /*defer_drain=*/true);
                    tt::UnwindUndo dev_u(static_cast<ID2D1Device7 *>(d),
                                         [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
                    tt::BoxVec<uint8_t> mkb;
                    if (mkb.v) mkb.v->swap(mk.a);
                    tt::UnwindUndo tex_u(nullptr, d3d::rel_unwind);
                    unl.drain();
                    if (mkb.v) {
                        d3d::SUBRESOURCE_DATA init = { mkb.v->data(), (UINT)mk.w, 0 };
                        if (SUCCEEDED(d3d::create_tex2d(d->dev, &td, &init, &slot.tex)) && slot.tex) {
                            tex_u.held(slot.tex);
                            if (SUCCEEDED(d3d::create_srv(d->dev, slot.tex, &slot.srv)) && slot.srv) {
                                tex_u.end();
                                ok = true;
                            } else {
                                tex_u.end();
                                d3d::release(slot.tex);
                                slot.tex = slot.srv = nullptr;
                            }
                        }
                    }
                    dev_u.end();
                }
                pin_release(static_cast<ID2D1Device7 *>(d));
                if (!ok) return false;
                slot.x0 = mk.x0; slot.y0 = mk.y0; slot.w = mk.w; slot.h = mk.h;
                auto ex = dev->masks.find(k);
                if (ex != dev->masks.end()) {
                    if (!ex->second.seen && !ex->second.big) {
                        dev->lru.splice(dev->lru.end(), dev->lru, ex->second.pos);
                        MaskSlot use = ex->second;
                        /* H81-DLK-04: never call guest D3D11 Release or construct UnwindUndo under FLock. */
                        Factory *fl = t_flock_factory.get();
                        if (fl && tt::try_vec_grow(fl->dropped_faces, fl->dropped_faces.size() + 2u)) {
                            fl->dropped_faces.push_back(static_cast<tt::IUnknown *>(slot.srv));
                            fl->dropped_faces.push_back(static_cast<tt::IUnknown *>(slot.tex));
                        } else {
                            d->AddRef();
                            {
                                FUnlock unl(fl, /*defer_drain=*/true);
                                tt::UnwindUndo dev_ru(static_cast<ID2D1Device7 *>(d),
                                                      [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
                                tt::UnwindUndo srv_ru(slot.srv, d3d::rel_unwind), tex_ru(slot.tex, d3d::rel_unwind);
                                unl.drain();
                                srv_ru.end();
                                d3d::release(slot.srv);
                                tex_ru.end();
                                d3d::release(slot.tex);
                                dev_ru.end();
                            }
                            pin_release(static_cast<ID2D1Device7 *>(d));
                            auto ex2 = dev->masks.find(k);
                            if (ex2 == dev->masks.end() || ex2->second.seen || ex2->second.big) return false;
                            use = ex2->second;
                        }
                        return draw_slot(use, ix, iy, b, opacity_brush, tile_u);
                    }
                    dev->mask_erase(ex);
                }
            }
            return draw_slot(dev->mask_insert(k, slot), ix, iy, b, opacity_brush, tile_u);
        }
        dev->lru.splice(dev->lru.end(), dev->lru, it->second.pos);
        return draw_slot(it->second, ix, iy, b, opacity_brush, tile_u);
    }
    bool draw_slot(MaskSlot sl, float ix, float iy, ID2D1Brush *b, ID2D1Brush *opacity_brush, tt::UnwindUndo &tile_u)
    {
        if (sl.empty) return true;
        {
            tt::NoStop ns;
            __atomic_add_fetch(&dev->tiles, 1, __ATOMIC_ACQ_REL);
            tile_u.held(this);
        }
        auto done = [&]() {
            tt::NoStop ns;
            tile_u.end();
            __atomic_sub_fetch(&dev->tiles, 1, __ATOMIC_ACQ_REL);
        };
        Params p; void *srv, *samp;
        if (!setup_brush(b, p, &srv, &samp)) { done(); return true; }
        ClipInfo ci;
        if (!clip_info(ci, false)) { done(); return true; }
        if (opacity_brush && !setup_opacity(opacity_brush, p)) { done(); return true; }
        int x = (int)ix + sl.x0, y = (int)iy + sl.y0;
        p.mode[1] = 1;
        p.vp[2] = (float)x; p.vp[3] = (float)y;
        draw_quad(p, srv, samp, ci, { x, y, x + sl.w, y + sl.h }, sl.srv);
        __atomic_store_n(&opacity, false, __ATOMIC_RELEASE);
        done();
        return true;
    }
    /* tint: a colour the pixels are multiplied with (sprites); clamp_src: clamp linear UVs to src rect in shader */
    void WINAPI __attribute__((noipa)) draw_bitmap(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, float alpha, bool linear, const D2D1_RECT_F *src, const D2D1_COLOR_F *tint = nullptr, bool clamp_src = false)
    {
        Params p; D2D1_RECT_F d; Pin<Bitmap> bm_pin;
        if (!can_draw() || !setup_bitmap(bmp, dst, src, p, &d, &bm_pin, clamp_src)) return;
        Bitmap *bm = bm_pin.get();
        p.misc[0] = std::clamp(alpha, 0.f, 1.f);
        if (tint) { p.grad[0] = 1 - tint->r * tint->a; p.grad[1] = 1 - tint->g * tint->a; p.grad[2] = 1 - tint->b * tint->a; p.grad[3] = 1 - tint->a; }
        set_srv_own(bm);
        fill_rect_params(d, p, bm->srv, dev->sampler(linear, 0, 0));
    }
    /* the bitmap's src rectangle stretched to dst (NULL: all of it, at its size) as a brush; false: nothing to draw */
    bool setup_bitmap(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, const D2D1_RECT_F *src, Params &p, D2D1_RECT_F *out, Pin<Bitmap> *obm, bool clamp_src = false)
    {
        auto bm = bitmap_of(bmp);
        if (!bm) { set_error(E_INVALIDARG); return false; }
        if (bm->dev->factory != factory) { set_error(D2DERR_WRONG_FACTORY); return false; }
        if (bm->dev->dev != dev->dev) { set_error(D2DERR_WRONG_RESOURCE_DOMAIN); return false; }
        if (!bm->w || !bm->h) return false;
        if (bound_as_target(bm.get(), false)) { set_error(D2DERR_BITMAP_BOUND_AS_TARGET); return false; }
        if (!bm->srv) { set_error(D2DERR_INVALID_CALL); return false; }
        float W = bm->w * 96.f / bm->dpix, H = bm->h * 96.f / bm->dpiy;
        D2D1_RECT_F d = dst ? *dst : D2D1_RECT_F{ 0, 0, W, H }, s = src ? *src : D2D1_RECT_F{ 0, 0, W, H };
        if (d.left > d.right) std::swap(d.left, d.right);
        if (d.top > d.bottom) std::swap(d.top, d.bottom);
        if (s.left > s.right) std::swap(s.left, s.right);
        if (s.top > s.bottom) std::swap(s.top, s.bottom);
        if (d.right == d.left || d.bottom == d.top || s.right == s.left || s.bottom == s.top) return false;
        s = { fmaxf(s.left, 0.f), fmaxf(s.top, 0.f), fminf(s.right, W), fminf(s.bottom, H) };
        if (!(s.left < s.right && s.top < s.bottom)) return false;
        /* source rectangle: DIPs of the bitmap -> texture coordinates */
        float sl = s.left / W, sr = s.right / W, st = s.top / H, sb = s.bottom / H;
        Mat inv;
        if (!invert(dev_xf(), &inv)) return false;
        float kx = (sr - sl) / (d.right - d.left), ox = sl - d.left * kx;
        float ky = (sb - st) / (d.bottom - d.top), oy = st - d.top * ky;
        memset(&p, 0, sizeof p);
        p.m0[0] = inv._11 * kx; p.m0[1] = inv._21 * kx; p.m0[2] = inv._31 * kx + ox;
        p.m1[0] = inv._12 * ky; p.m1[1] = inv._22 * ky; p.m1[2] = inv._32 * ky + oy;
        p.mode[0] = 3;
        if (clamp_src) {
            float hx = 0.5f / (float)bm->w, hy = 0.5f / (float)bm->h;
            float u0 = sl + hx, u1 = sr - hx;
            float v0 = st + hy, v1 = sb - hy;
            if (u0 > u1) u0 = u1 = 0.5f * (sl + sr);
            if (v0 > v1) v0 = v1 = 0.5f * (st + sb);
            p.color[0] = u0; p.color[1] = v0; p.color[2] = u1; p.color[3] = v1;
            p.mode[2] = 1;
        }
        p.misc[0] = 1;
        p.misc[1] = bm->pf.alphaMode == D2D1_ALPHA_MODE_IGNORE ? 1.f : 0.f;
        p.misc[3] = fmt_linear(bm->pf.format) ? 1.f : 0.f;
        *out = d;
        *obm = std::move(bm);
        return true;
    }
    /* the brush through the alpha of a bitmap */
    void WINAPI __attribute__((noipa)) fill_opacity_mask(ID2D1Bitmap *mask, ID2D1Brush *b, const D2D1_RECT_F *dst, const D2D1_RECT_F *src)
    {
        if (!can_draw()) return;
        if (aa != D2D1_ANTIALIAS_MODE_ALIASED) { set_error(D2DERR_WRONG_STATE); return; }   /* as documented */
        Params p; void *srv, *samp; D2D1_RECT_F d; Pin<Bitmap> bm_pin;
        if (!setup_brush(b, p, &srv, &samp) || !setup_bitmap(mask, dst, src, op, &d, &bm_pin)) return;
        Bitmap *bm = bm_pin.get();
        op_srv = bm->srv;
        set_op_own(bm);
        op_samp = dev->sampler(true, 0, 0);
        if (use_opacity()) fill_rect_params(d, p, srv, samp);
        opacity = false;
    }
    static GlyphKey face_pin_key(void *face)
    {
        GlyphKey fk;
        memset(&fk, 0, sizeof fk);
        fk.face = face;
        fk.flags = 0xFF;   /* sentinel: real glyph keys use flags 0/1 and em > 0 */
        return fk;
    }
    /* a glyph's coverage in the atlas (rasterised on first use); false: it does not fit */
    bool glyph_slot(const GlyphKey &k, const Mat &m, GlyphSlot *out, bool *reset, bool *unlocked)
    {
        auto it = dev->glyph_slots.find(k);
        if (it != dev->glyph_slots.end()) { *out = it->second; return true; }
        *unlocked = true;
        PathSink *ps = path_sink_create();
        if (!ps) { set_error(E_OUTOFMEMORY); return false; }
        MaskBox mk_box(this);
        if (!mk_box.m) { path_sink_release(ps); set_error(E_OUTOFMEMORY); return false; }
        Mask &mk = *mk_box.m;
        IDWriteFontFace *face = (IDWriteFontFace *)k.face;
        const GlyphKey fk = face_pin_key(face);
        bool had_face = dev->glyph_slots.find(fk) != dev->glyph_slots.end();
        bool took_ref = false, addref_failed = false;
        HRESULT hr = S_OK;
        bool have_mask = false, too_big = false;
        {
            FUnlock u(factory, /*defer_drain=*/true);
            tt::UnwindUndo ps_u(ps, [](void *x) { path_sink_release((PathSink *)x); });
            u.drain();
            { tt::AppCall ac; hr = face->GetGlyphRunOutline(k.em, &k.glyph, nullptr, nullptr, 1, FALSE, FALSE, path_sink_iface(ps)); }
            if (SUCCEEDED(hr)) {
                {
                    std::vector<Poly> polys;
                    Mat g = { m._11, m._12, m._21, m._22, (k.sub & 3) * 0.25f, (k.sub >> 2) * 0.25f };
                    flatten(path_sink_path(ps), g, 0.1f, polys, false);
                    IRect all = { -4096, -4096, 4096, 4096 };
                    if (rasterize(polys, path_sink_path(ps).fill_mode == D2D1_FILL_MODE_WINDING, all, k.flags & 1, mk)) {
                        if (mk.w > 512 || mk.h > 512) too_big = true;
                        else have_mask = true;
                    }
                }
                if (!too_big && !had_face) {
                    if (tt::com_addref_safe(face)) took_ref = true;
                    else addref_failed = true;
                }
            }
            ps_u.end();
            path_sink_release(ps);
        }
        auto drop_ref = [&]() {
            if (took_ref) {
                took_ref = false;
                FUnlock u(factory, /*defer_drain=*/true);
                tt::UnwindUndo fu(face, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
                u.drain();
                fu.end();
                tt::com_release_safe(face);
            }
        };
        if (FAILED(hr)) { drop_ref(); set_error(hr); return false; }
        if (addref_failed) { set_error(E_INVALIDARG); return false; }
        if (too_big) { drop_ref(); return false; }
        /* Converge face-pinning BEFORE touching atlas shelf/C_UPDATE so no unlock can occur between C_UPDATE and emplace. */
        for (;;) {
            if (auto it2 = dev->glyph_slots.find(k); it2 != dev->glyph_slots.end()) { drop_ref(); *out = it2->second; return true; }
            if (dev->glyph_slots.size() >= 65536 + dev->faces.size()) { drop_ref(); *reset = true; return false; }   /* empty glyphs take no atlas space */
            bool in_faces = dev->glyph_slots.find(fk) != dev->glyph_slots.end();
            if (in_faces && took_ref) {
                drop_ref();
                continue;
            }
            if (!in_faces && !took_ref) {
                bool ok_ar;
                { FUnlock u(factory); ok_ar = tt::com_addref_safe(face); }
                if (!ok_ar) { set_error(E_INVALIDARG); return false; }
                took_ref = true;
                continue;
            }
            break;
        }
        int nx = dev->shelf_x, ny = dev->shelf_y, nh = dev->shelf_h;
        if (have_mask) {
            if (nx + mk.w > ATLAS_SIZE) { nx = 0; ny += nh; nh = 0; }
            if (ny + mk.h > ATLAS_SIZE) {
                /* full: the caller draws what it queued, empties the atlas and asks again (draws
                 * already issued keep what they read: D3D11 orders the update after them) */
                drop_ref();
                *reset = true;
                return false;
            }
        }
        /* Reserve all vectors (faces, cmds, data) BEFORE probing glyph_slots so zero allocations occur between probe and emplace. */
        if (took_ref && !tt::try_vec_grow(dev->faces, dev->faces.size() + 1)) {
            drop_ref();
            set_error(E_OUTOFMEMORY);
            return false;
        }
        if (have_mask) {
            size_t aligned_a = 0, data_need = 0;
            if (mk.a.size() > SIZE_MAX - 15u ||
                (aligned_a = (mk.a.size() + 15u) & ~(size_t)15u, !tt::checked_add(dev->data.size(), aligned_a, &data_need)) ||
                !tt::try_vec_grow(dev->cmds, dev->cmds.size() + 1) ||
                !tt::try_vec_grow(dev->data, data_need)) {
                drop_ref();
                set_error(E_OUTOFMEMORY);
                return false;
            }
        }
        bool added_face = false;
        if (took_ref) {
            if (!tt::try_hash_insert_probe(dev->glyph_slots)) {
                drop_ref();
                set_error(E_OUTOFMEMORY);
                return false;
            }
            dev->glyph_slots.emplace(fk, GlyphSlot{});
            dev->faces.push_back(face);
            took_ref = false;
            added_face = true;
        }
        if (!tt::try_hash_insert_probe(dev->glyph_slots)) {
            if (added_face) {
                dev->glyph_slots.erase(fk);
                dev->faces.pop_back();
                took_ref = true;
                drop_ref();
            }
            set_error(E_OUTOFMEMORY);
            return false;
        }
        GlyphSlot sl = {};
        if (have_mask)
            sl = { (int16_t)mk.x0, (int16_t)mk.y0, (uint16_t)mk.w, (uint16_t)mk.h, (uint16_t)nx, (uint16_t)ny };
        dev->glyph_slots.emplace(k, sl);
        if (have_mask) {
            dev->shelf_x = nx + mk.w + 1;
            dev->shelf_y = ny;
            dev->shelf_h = std::max(nh, mk.h + 1);
            auto &u = dev->record(Device::C_UPDATE, dev->atlas);
            u.x0 = sl.ax; u.y0 = sl.ay; u.x1 = sl.ax + mk.w; u.y1 = sl.ay + mk.h; u.inst = (UINT)mk.w;
            u.off = dev->push_data(mk.a.data(), mk.a.size());
        }
        *out = sl;
        return true;
    }
    /* a glyph run from the atlas, as instanced quads; false: draw its outline instead */
    bool glyph_run_atlas(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *b, Params &p, void *srv, void *samp)
    {
        Mat m = mul(Mat{ 1, 0, 0, 1, origin.x, origin.y }, dev_xf());
        float em = run->fontEmSize;
        if (!(em > 0) || !(em * max_scale(m) <= 200)) return false;   /* big text: outlines (sharper, rarely repeated) */
        UINT32 n = run->glyphCount;
        if (!n || n > (1u << 24) || !run->glyphIndices) return false;
        struct { UINT16 upem, rest[9]; } fm = {};
        if (!run->glyphAdvances) {
            { FUnlock u(factory); d3d::call<void>(run->fontFace, 8 /* GetMetrics */, (void *)&fm); }
            if (!fm.upem) return false;
            if (!can_draw() || !setup_brush(b, p, &srv, &samp)) return true;
        }
        ClipInfo ci;
        if (!clip_info(ci, false)) return true;
        p.mode[1] = 5;
        GlyphKey k;
        memset(&k, 0, sizeof k);
        k.face = run->fontFace;
        k.em = em;
        k.m[0] = m._11; k.m[1] = m._12; k.m[2] = m._21; k.m[3] = m._22;
        k.flags = text_aa == D2D1_TEXT_ANTIALIAS_MODE_ALIASED ? 1 : 0;
        bool rtl = run->bidiLevel & 1;
        float reach = 3 * em * max_scale(m) + 4;
        dev->ginst.resize(GLYPH_BATCH * 8);
        float *inst = dev->ginst.data();
        UINT count = 0;
        auto flush = [&]() {
            if (!count) return;
            draw_quad(p, srv, samp, ci, ci.sc, dev->atlas_srv, count, inst);
            count = 0;
        };
        auto rebind = [&]() -> bool {
            if (!can_draw() || !setup_brush(b, p, &srv, &samp) || !clip_info(ci, false)) return false;
            p.mode[1] = 5;
            if (dev->ginst.size() < GLYPH_BATCH * 8) dev->ginst.resize(GLYPH_BATCH * 8);
            inst = dev->ginst.data();
            return true;
        };
        /* process in fixed stack chunks (< 4 KiB frame) so large glyphCount never allocates O(n) throwing vectors */
        constexpr UINT32 CHUNK = 64;
        struct GM { int32_t lsb; UINT32 aw; int32_t rsb, tsb; UINT32 ah; int32_t bsb, voy; };
        using GOff = std::remove_cv_t<std::remove_reference_t<decltype(*run->glyphOffsets)>>;
        UINT16 gbuf[CHUNK];
        float abuf[CHUNK];
        GOff obuf[CHUNK];
        GM gm[CHUNK];
        float pen = 0;
        for (UINT32 base = 0; base < n; base += CHUNK) {
            UINT32 cn = std::min(CHUNK, n - base);
            if (!tt_probe_peek_copy(gbuf, run->glyphIndices + base, (size_t)cn * sizeof(UINT16))) {
                flush(); set_error(E_INVALIDARG); return true;
            }
            if (run->glyphAdvances) {
                if (!tt_probe_peek_copy(abuf, run->glyphAdvances + base, (size_t)cn * sizeof(float))) {
                    flush(); set_error(E_INVALIDARG); return true;
                }
            } else {
                flush();
                HRESULT hr;
                { FUnlock u(factory); hr = d3d::call<HRESULT>(run->fontFace, 10 /* GetDesignGlyphMetrics */, gbuf, cn, gm, FALSE); }
                if (FAILED(hr)) {
                    if (!base) return false;
                    set_error(hr); return true;
                }
                if (!rebind()) return true;
                for (UINT32 j = 0; j < cn; j++) abuf[j] = gm[j].aw * em / fm.upem;
            }
            if (run->glyphOffsets && !tt_probe_peek_copy(obuf, run->glyphOffsets + base, (size_t)cn * sizeof(obuf[0]))) {
                flush(); set_error(E_INVALIDARG); return true;
            }
            for (UINT32 j = 0; j < cn; j++) {
                float a = abuf[j];
                float gx = rtl ? pen - a : pen, gy = 0;
                if (run->glyphOffsets) { gx += rtl ? -obuf[j].advanceOffset : obuf[j].advanceOffset; gy -= obuf[j].ascenderOffset; }
                pen += rtl ? -a : a;
                Pt pos = apply(m, { gx, gy });
                float qx = floorf(pos.x * 4 + 0.5f), qy = floorf(pos.y * 4 + 0.5f);
                if (!(fabsf(qx) < 1e8f && fabsf(qy) < 1e8f)) continue;
                float ix = floorf(qx / 4), iy = floorf(qy / 4);
                /* far outside the clip: not even rasterised (a glyph stays within a few em of its origin) */
                if (ix > ci.sc.r + reach || iy > ci.sc.b + reach || ix < ci.sc.l - reach || iy < ci.sc.t - reach) continue;
                k.glyph = gbuf[j];
                k.sub = (uint8_t)((int)(qx - ix * 4) | (int)(qy - iy * 4) << 2);
                if (dev->glyph_slots.find(k) == dev->glyph_slots.end()) flush();
                GlyphSlot sl;
                bool reset = false, unlocked = false, ok = glyph_slot(k, m, &sl, &reset, &unlocked);
                if (unlocked && !rebind()) return true;
                if (reset) {
                    flush();
                    dev->atlas_reset();
                    reset = false;
                    unlocked = false;
                    ok = glyph_slot(k, m, &sl, &reset, &unlocked);
                    if (unlocked && !rebind()) return true;
                }
                if (!ok) {
                    /* bigger than 512 pixels (or no outline): this glyph alone as an outline */
                    flush();
                    DWRITE_GLYPH_RUN one = { run->fontFace, em, 1, &gbuf[j], nullptr, nullptr, FALSE, 0 };
                    outline_run({ origin.x + gx, origin.y + gy }, &one, b);
                    if (!rebind()) return true;
                    continue;
                }
                if (!sl.w) continue;
                float x = ix + sl.x0, y = iy + sl.y0;
                if (x >= ci.sc.r || y >= ci.sc.b || x + sl.w <= ci.sc.l || y + sl.h <= ci.sc.t) continue;
                float *d = &inst[count * 8];
                d[0] = x; d[1] = y; d[2] = x + sl.w; d[3] = y + sl.h;
                d[4] = x - sl.ax; d[5] = y - sl.ay; d[6] = d[7] = 0;
                if (++count == GLYPH_BATCH) flush();
            }
        }
        flush();
        return true;
    }
    void glyph_run(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *b)
    {
        if (!can_draw()) return;
        if (!run) return;
        DWRITE_GLYPH_RUN gr;
        if (!tt_probe_peek_copy(&gr, run, sizeof gr)) { set_error(E_INVALIDARG); return; }
        if (!gr.fontFace || !gr.glyphCount) return;
        if (!gr.glyphIndices || !tt_probe_com_slots(gr.fontFace, { 8, 10, 14 }, true)) { set_error(E_INVALIDARG); return; }
        size_t idx_bytes = 0, adv_bytes = 0, off_bytes = 0;
        if (!tt::checked_mul((size_t)gr.glyphCount, sizeof(UINT16), &idx_bytes) ||
            !tt_mem_readable(gr.glyphIndices, idx_bytes) ||
            (gr.glyphAdvances && (!tt::checked_mul((size_t)gr.glyphCount, sizeof(float), &adv_bytes) ||
                                  !tt_mem_readable(gr.glyphAdvances, adv_bytes))) ||
            (gr.glyphOffsets && (!tt::checked_mul((size_t)gr.glyphCount, sizeof(*gr.glyphOffsets), &off_bytes) ||
                                 !tt_mem_readable(gr.glyphOffsets, off_bytes)))) {
            set_error(E_INVALIDARG);
            return;
        }
        Params p; void *srv, *samp;
        if (!setup_brush(b, p, &srv, &samp)) return;
        if (!gr.isSideways && glyph_run_atlas(origin, &gr, b, p, srv, samp)) return;
        outline_run(origin, &gr, b);
    }
    void WINAPI __attribute__((noipa)) draw_glyphs(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, ID2D1Brush *b, UINT32 measuring)
    {
        if (__builtin_expect(list != nullptr, 0)) record([&] { return list->glyphs(origin, run, desc, b, measuring); });
        else glyph_run(origin, run, b);
    }
    void WINAPI __attribute__((noipa)) fill_rect(const D2D1_RECT_F &rc, ID2D1Brush *b)
    {
        if (__builtin_expect(list != nullptr, 0)) { record([&] { return list->fill_rectangle(rc, b); }); return; }
        if (!can_draw()) return;
        Params p; void *srv, *samp;
        if (setup_brush(b, p, &srv, &samp)) fill_rect_params(rc, p, srv, samp);
    }
    /* a drawing call while a command list is the target */
    template <class F> void record(F f)
    {
        if (!drawing) return;
        sync_list();
        HRESULT hr = f();
        if (FAILED(hr)) set_error(hr);
    }
    void outline_run(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *b)
    {
        if (!tt_probe_com_slots(run->fontFace, { 8, 10, 14 }, true)) { set_error(E_INVALIDARG); return; }
        PathSink *ps = path_sink_create();
        if (!ps) { set_error(E_OUTOFMEMORY); return; }
        HRESULT hr;
        {
            FUnlock u(factory, /*defer_drain=*/true);
            tt::UnwindUndo ps_u(ps, [](void *x) { path_sink_release((PathSink *)x); });
            u.drain();
            {
                tt::AppCall ac;
                hr = run->fontFace->GetGlyphRunOutline(run->fontEmSize, run->glyphIndices, run->glyphAdvances, run->glyphOffsets,
                                                       run->glyphCount, run->isSideways, run->bidiLevel & 1, path_sink_iface(ps));
            }
            ps_u.end();
        }
        if (SUCCEEDED(hr)) {
            Params p; void *srv, *samp;
            if (can_draw() && setup_brush(b, p, &srv, &samp)) {
                Path &path = path_sink_path(ps);
                std::vector<Poly> polys;
                flatten(path, mul(Mat{ 1, 0, 0, 1, origin.x, origin.y }, dev_xf()), 0.1f, polys, false);
                fill_polys(polys, path.fill_mode == D2D1_FILL_MODE_WINDING, text_aa == D2D1_TEXT_ANTIALIAS_MODE_ALIASED, p, srv, samp);
            }
        } else set_error(hr);
        path_sink_release(ps);
    }
    void WINAPI __attribute__((noipa)) clear(const D2D1_COLOR_F *col)
    {
        if (__builtin_expect(list != nullptr, 0)) { record([&] { return list->clear(col); }); return; }
        if (!can_draw()) return;
        D2D1_COLOR_F c = col ? *col : D2D1_COLOR_F{ 0, 0, 0, 0 };
        bool ignore_alpha = (target ? target->pf.alphaMode : pf.alphaMode) == D2D1_ALPHA_MODE_IGNORE;
        float a = ignore_alpha ? 1.f : c.a;
        float v[4] = { c.r * a, c.g * a, c.b * a, a };
        if (clips.empty()) {
            dev->keep_owner(target);
            auto &k = dev->record(Device::C_CLEAR, target->rtv);
            if (fmt_linear(target->pf.format)) {   /* ClearRenderTargetView takes linear values there */
                float l[4] = { srgb_to_linear(c.r) * a, srgb_to_linear(c.g) * a, srgb_to_linear(c.b) * a, a };
                memcpy(k.col, l, sizeof l);
            } else memcpy(k.col, v, sizeof v);
            return;
        }
        ClipInfo ci;
        if (!clip_info(ci, true)) return;
        Params p;
        memset(&p, 0, sizeof p);
        memcpy(p.color, v, sizeof v);
        p.misc[0] = 1;
        UINT32 saved = blend;
        blend = D2D1_PRIMITIVE_BLEND_COPY;
        draw_quad(p, nullptr, nullptr, ci, ci.sc);
        blend = saved;
    }
    void WINAPI __attribute__((noipa)) push_clip(const D2D1_RECT_F *r, UINT32 mode)
    {
        if (!r) { set_error(E_INVALIDARG); return; }
        if (list) { record([&] { return list->push_clip(*r, mode); }); return; }
        ClipEntry e;
        e.r = bounds_of(dev_xf(), *r);
        e.aa = mode == D2D1_ANTIALIAS_MODE_PER_PRIMITIVE;
        clips.push_back(std::move(e));
    }
    void WINAPI __attribute__((noinline, cold)) pop_clip_list()
    {
        record([&] { return list->pop(ListOp::PUSH_CLIP); });
    }
    void WINAPI TT_NOSP pop_clip()
    {
        if (__builtin_expect(list != nullptr, 0)) { pop_clip_list(); return; }
        /* nothing pushed: unbalanced; a layer on top: the wrong pop (Win11 26100) */
        if (clips.empty()) { set_error(D2DERR_PUSH_POP_UNBALANCED); return; }
        if (clips.back().layer) { set_error(D2DERR_POP_CALL_DID_NOT_MATCH_PUSH); return; }
        clips.pop_back();
    }
    void WINAPI __attribute__((noipa)) push_layer(const D2D1_LAYER_PARAMETERS *lp, ID2D1Layer *layer, UINT blend_ = 0);
    void WINAPI __attribute__((noinline, cold)) pop_layer_list();
    void WINAPI __attribute__((noinline)) pop_layer_active();
    void WINAPI TT_NOSP __attribute__((noipa)) pop_layer();
    void unwind_layer(ClipEntry &e, bool composite);
    void WINAPI __attribute__((noipa)) draw_text_layout(D2D1_POINT_2F origin, IDWriteTextLayout *layout, ID2D1Brush *b, UINT32 options);
    void WINAPI __attribute__((noipa)) draw_text(const WCHAR *s, UINT32 n, IDWriteTextFormat *fmt, const D2D1_RECT_F *rect, ID2D1Brush *b, UINT32 options);
    void WINAPI __attribute__((noinline, cold)) begin_draw_dc_wic();
    void WINAPI TT_NOSP __attribute__((noipa)) begin_draw();
    HRESULT WINAPI __attribute__((noinline)) end_draw_active(D2D1_TAG *t1, D2D1_TAG *t2, tt::UnwindUndo &draw_u, tt::UnwindUndo &draw_end_u);
    HRESULT WINAPI TT_NOSP __attribute__((noipa)) end_draw(D2D1_TAG *t1, D2D1_TAG *t2, tt::UnwindUndo &draw_u, tt::UnwindUndo &draw_end_u);
    HRESULT WINAPI __attribute__((noinline)) flush_active(D2D1_TAG *t1, D2D1_TAG *t2)
    {
        leave();
        { FUnlock unl(factory); OwnCtxLock cl(dev); d3d::flush(dev->ctx); }
        HRESULT hr = error;
        if (t1) *t1 = FAILED(hr) ? etag1 : 0;
        if (t2) *t2 = FAILED(hr) ? etag2 : 0;
        return hr;
    }
    HRESULT WINAPI TT_NOSP __attribute__((noipa)) flush(D2D1_TAG *t1, D2D1_TAG *t2)
    {
        if (!drawing) {   /* outside BeginDraw/EndDraw (Win11 26100); the error state is untouched */
            if (t1) *t1 = 0;
            if (t2) *t2 = 0;
            return D2DERR_WRONG_STATE;
        }
        return flush_active(t1, t2);
    }
    void WINAPI __attribute__((noipa)) draw_line_locked(D2D1_POINT_2F p0, D2D1_POINT_2F p1, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s);
    void WINAPI __attribute__((noipa)) draw_rect_locked(const D2D1_RECT_F *rc, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s);
    void WINAPI __attribute__((noipa)) draw_rounded_rect_locked(const D2D1_ROUNDED_RECT *rr, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s);
    void WINAPI __attribute__((noipa)) fill_rounded_rect_locked(const D2D1_ROUNDED_RECT *rr, ID2D1Brush *b);
    void WINAPI __attribute__((noipa)) draw_ellipse_locked(const D2D1_ELLIPSE *e, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s);
    void WINAPI __attribute__((noipa)) fill_ellipse_locked(const D2D1_ELLIPSE *e, ID2D1Brush *b);
    void WINAPI __attribute__((noipa)) draw_geometry_locked(ID2D1Geometry *g, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s, tt::UnwindUndo &gi_u, tt::UnwindUndo &tile_u);
    void WINAPI __attribute__((noipa)) fill_geometry_locked(ID2D1Geometry *g, ID2D1Brush *b, const BrushCore *bc, ID2D1Brush *opacity, tt::UnwindUndo &gi_u, tt::UnwindUndo &tile_u);
    void WINAPI __attribute__((noipa)) fill_mesh_locked(tt::IUnknown *mesh, ID2D1Brush *b);
    void WINAPI __attribute__((noinline, cold)) record_opacity_mask(ID2D1Bitmap *mask, ID2D1Brush *b, const D2D1_RECT_F *dst, const D2D1_RECT_F *src);
    void WINAPI __attribute__((noinline, cold)) record_bitmap(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT opacity, UINT32 interp, const D2D1_RECT_F *src);
    HRESULT readback(BYTE *dst, UINT pitch);
    void set_dpi(float x, float y)
    {
        if (x < 0 || y < 0 || (x == 0) != (y == 0)) return;
        if (x == 0) x = y = (float)system_dpi();
        dpix = x; dpiy = y;
    }
};

void WINAPI __attribute__((noipa)) RT::push_layer(const D2D1_LAYER_PARAMETERS *lp, ID2D1Layer *layer, UINT blend_)
{
    if (!lp) { set_error(E_INVALIDARG); return; }
    if (list) { record([&] { return list->push_layer(*lp, layer); }); return; }
    Pin<Layer> lpin;
    if (layer) {
        lpin = live_pin<Layer>(layer, ObjKind::Layer);
        if (!lpin) { set_error(E_INVALIDARG); return; }
        if (lpin->factory != factory) { set_error(D2DERR_WRONG_FACTORY); return; }
    }
    if (lpin && lpin->in_use) { set_error(D2DERR_LAYER_ALREADY_IN_USE); return; }
    if (!can_draw()) return;
    auto ob = lp->opacityBrush ? brush_core(lp->opacityBrush) : Pin<BrushCore>{};
    if (lp->opacityBrush && (!ob || ob->factory != factory)) { set_error(ob ? D2DERR_WRONG_FACTORY : E_INVALIDARG); return; }
    Layer *lo = lpin.detach();
    ClipEntry e;
    e.layer = true;
    e.aa = true;
    e.layer_obj = lo;
    if (lo) lo->in_use = true;
    e.opacity = lp->opacity;
    e.blend = blend_;
    /* content bounds (infinite by default) */
    const D2D1_RECT_F &cb = lp->contentBounds;
    if (isfinite(cb.left) && isfinite(cb.top) && isfinite(cb.right) && isfinite(cb.bottom)) {
        e.r = bounds_of(dev_xf(), cb);
    } else e.r = { -1e9f, -1e9f, 1e9f, 1e9f };
    if (lp->geometricMask) {
        GeometryImpl *g = geometry_impl(lp->geometricMask);
        if (!g) { if (lo) { lo->in_use = false; lo->Release(); } set_error(E_INVALIDARG); return; }
        if (geometry_factory(g) != factory) { geometry_release(g); if (lo) { lo->in_use = false; lo->Release(); } set_error(D2DERR_WRONG_FACTORY); return; }
        e.mask.p = new (std::nothrow) Mask();
        if (!e.mask.p) { geometry_release(g); if (lo) { lo->in_use = false; lo->Release(); } set_error(E_OUTOFMEMORY); return; }
        std::vector<Poly> polys;
        flatten(geometry_path(g), mul(lp->maskTransform, dev_xf()), 0.2f, polys, false);
        IRect all = { 0, 0, (int)width(), (int)height() };
        e.has_mask = true;
        rasterize(polys, geometry_path(g).fill_mode == D2D1_FILL_MODE_WINDING, all, lp->maskAntialiasMode == D2D1_ANTIALIAS_MODE_ALIASED, *e.mask);
        geometry_release(g);
    }
    /* the layer's own texture, transparent */
    Bitmap *t = nullptr;
    D2D1_PIXEL_FORMAT f = { target->pf.format, D2D1_ALPHA_MODE_PREMULTIPLIED };
    if (f.format == DXGI_FORMAT_B8G8R8X8_UNORM_) f.format = DXGI_FORMAT_B8G8R8A8_UNORM_;
    for (size_t i = 0; i < pool.size(); i++)
        if (pool[i]->w == width() && pool[i]->h == height() && pool[i]->pf.format == f.format) { t = pool[i]; pool.erase(pool.begin() + i); break; }
    if (!t) {
        HRESULT hr = bitmap_create(dev, { width(), height() }, nullptr, 0, f, dpix, dpiy, D2D1_BITMAP_OPTIONS_TARGET, &t);
        if (FAILED(hr)) {
            if (lo) lo->in_use = false;
            set_error(hr);
            if (lo) {
                FUnlock u(factory, /*defer_drain=*/true);
                tt::UnwindUndo lu(lo, [](void *p) { if (p) static_cast<Layer *>(p)->Release(); });
                u.drain();
                lu.end();
                lo->Release();
            }
            return;
        }
    }
    dev->keep_owner(t);
    dev->record(Device::C_CLEAR, t->rtv);   /* transparent */
    if (ob) {
        e.opacity_brush = brush_clone(*ob);
        if (!e.opacity_brush) {
            if (lo) lo->in_use = false;
            set_error(E_OUTOFMEMORY);
            {
                FUnlock u(factory, /*defer_drain=*/true);
                tt::UnwindUndo tu(t, [](void *p) { if (p) static_cast<Bitmap *>(p)->Release(); });
                tt::UnwindUndo lu(lo, [](void *p) { if (p) static_cast<Layer *>(p)->Release(); });
                u.drain();
                tu.end();
                t->Release();
                lu.end();
                if (lo) lo->Release();
            }
            return;
        }
        e.brush_xf = xf; e.brush_unit = unit; e.brush_dpix = dpix; e.brush_dpiy = dpiy;
    }
    e.tex = t;
    e.saved = target;   /* keeps the reference */
    target = nullptr;
    set_target(t);
    clips.push_back(std::move(e));
}
struct LayerUnwindState {
    RT *rt;
    ClipEntry e;
    UINT32 saved_blend;
    bool restore_state = false;
};
static void layer_unwind_cleanup(void *p)
{
    auto *st = static_cast<LayerUnwindState *>(p);
    if (!st) return;
    tt::UnwindUndo again(st, layer_unwind_cleanup);
    if (!tt_unwind_ending) {
        Bitmap *rel_bmp = nullptr;
        ID2D1Brush *rel_brush = nullptr;
        Layer *rel_layer = nullptr;
        {
            FLock l(st->rt->factory);
            if (st->restore_state) {
                st->restore_state = false;
                st->rt->blend = st->saved_blend;
                st->rt->opacity = false;
            }
            if (st->e.tex) {
                Bitmap *lt = st->e.tex;
                st->e.tex = nullptr;
                if (tt::try_vec_grow(st->rt->pool, st->rt->pool.size() + 1)) {
                    st->rt->pool.push_back(lt);
                    if (st->rt->pool.size() > st->rt->pool_max) {
                        rel_bmp = st->rt->pool.front();
                        st->rt->pool.erase(st->rt->pool.begin());
                    }
                } else {
                    rel_bmp = lt;
                }
            }
            if (st->e.opacity_brush) {
                rel_brush = st->e.opacity_brush;
                st->e.opacity_brush = nullptr;
            }
            if (st->e.layer_obj) {
                rel_layer = st->e.layer_obj;
                st->e.layer_obj = nullptr;
                rel_layer->in_use = false;
            }
        }
        if (rel_bmp || rel_brush || rel_layer) {
            FUnlock u(st->rt->factory, /*defer_drain=*/true);
            tt::UnwindUndo lu(rel_layer, [](void *q) { if (q && !tt_unwind_ending) static_cast<Layer *>(q)->Release(); });
            tt::UnwindUndo bu(rel_brush, [](void *q) { if (q && !tt_unwind_ending) static_cast<ID2D1Brush *>(q)->Release(); });
            u.drain();
            if (rel_bmp) rel_bmp->Release();
            bu.end();
            if (rel_brush) rel_brush->Release();
            lu.end();
            if (rel_layer) rel_layer->Release();
        }
    }
    again.end();
    delete st;
}
void RT::unwind_layer(ClipEntry &e, bool composite)
{
    Bitmap *layer_tex = e.tex;
    /* back to the previous target (set_target adds a reference; drop the one the entry held) */
    Bitmap *saved = e.saved;
    e.saved = nullptr;
    set_target(saved);
    if (saved) { FUnlock u(factory); saved->Release(); }
    auto release_entry = [&](Bitmap *lt, ID2D1Brush *ob, Layer *lo) {
        Bitmap *rel_bmp = nullptr;
        if (lt) {
            if (tt::try_vec_grow(pool, pool.size() + 1)) {
                pool.push_back(lt);
                if (pool.size() > pool_max) { rel_bmp = pool.front(); pool.erase(pool.begin()); }   /* the target's size may never come back */
            } else {
                rel_bmp = lt;
            }
        }
        if (lo) lo->in_use = false;
        if (rel_bmp || ob || lo) {
            FUnlock u(factory, /*defer_drain=*/true);
            tt::UnwindUndo lu(lo, [](void *q) { if (q && !tt_unwind_ending) static_cast<Layer *>(q)->Release(); });
            tt::UnwindUndo bu(ob, [](void *q) { if (q && !tt_unwind_ending) static_cast<ID2D1Brush *>(q)->Release(); });
            u.drain();
            if (rel_bmp) rel_bmp->Release();
            bu.end();
            if (ob) ob->Release();
            lu.end();
            if (lo) lo->Release();
        }
    };
    if (composite && !(e.has_mask && (!e.mask || e.mask->a.empty()))) {
        auto *st = new (std::nothrow) LayerUnwindState{ this, std::move(e), blend, false };
        if (!st) {
            set_error(E_OUTOFMEMORY);
            ID2D1Brush *ob = e.opacity_brush; e.opacity_brush = nullptr;
            Layer *lo = e.layer_obj; e.layer_obj = nullptr;
            e.tex = nullptr;
            release_entry(layer_tex, ob, lo);
            return;
        }
        tt::IUnknown *self_r = self;
        self_r->AddRef();
        {
            FUnlock unl(factory, /*defer_drain=*/true);
            tt::UnwindUndo self_u(self_r, pin_release_v);
            tt::UnwindUndo st_u(st, layer_unwind_cleanup);
            unl.drain();
            {
                FLock rl(factory);
                st->saved_blend = blend;
                Params p;
                memset(&p, 0, sizeof p);
                p.m0[0] = 1.0f / layer_tex->w; p.m1[1] = 1.0f / layer_tex->h;
                p.mode[0] = 3;
                p.misc[0] = st->e.opacity;
                p.misc[3] = fmt_linear(layer_tex->pf.format) ? 1.f : 0.f;
                ClipInfo ci;
                st->restore_state = true;
                bool visible = true;
                if (st->e.opacity_brush) {
                    BrushSpace bs = { st->e.brush_xf, st->e.brush_unit, st->e.brush_dpix, st->e.brush_dpiy };
                    visible = setup_opacity(st->e.opacity_brush, p, &bs);
                }
                if (visible && clip_info(ci, false)) {
                    void *samp = dev->sampler(false, 0, 0);
                    blend = st->e.blend;
                    set_srv_own(layer_tex);
                    if (st->e.has_mask && st->e.mask) draw_mask(p, layer_tex->srv, samp, ci, *st->e.mask);
                    else draw_quad(p, layer_tex->srv, samp, ci, ci.sc);
                }
                blend = st->saved_blend;
                opacity = false;
                st->restore_state = false;
            }
            st_u.end();
            layer_unwind_cleanup(st);
            self_u.end();
            self_r->Release();
        }
        return;
    }
    ID2D1Brush *ob = e.opacity_brush; e.opacity_brush = nullptr;
    Layer *lo = e.layer_obj; e.layer_obj = nullptr;
    e.tex = nullptr;
    release_entry(layer_tex, ob, lo);
}
void WINAPI __attribute__((noinline, cold)) RT::pop_layer_list()
{
    record([&] { return list->pop(ListOp::PUSH_LAYER); });
}
void WINAPI __attribute__((noinline)) RT::pop_layer_active()
{
    ClipEntry e = std::move(clips.back());
    clips.pop_back();
    unwind_layer(e, drawing);
}
void WINAPI TT_NOSP __attribute__((noipa)) RT::pop_layer()
{
    if (__builtin_expect(list != nullptr, 0)) { pop_layer_list(); return; }
    if (clips.empty()) { set_error(D2DERR_PUSH_POP_UNBALANCED); return; }   /* as pop_clip */
    if (!clips.back().layer) { set_error(D2DERR_POP_CALL_DID_NOT_MATCH_PUSH); return; }
    pop_layer_active();
}
void RT::destroy_members()
{
    if (!destroy_submitted) {
        destroy_submitted = true;
        if (dev) leave();
    }
    /* All member releases run OUTSIDE FLock so DXVK/guest D3D11 Release() never runs under factory->lock,
     * and every pointer is detached before Release() so chained-SEH destroy(void*) never leaks on unwind. */
    while (!clips.empty()) {
        ClipEntry &e = clips.back();
        if (Bitmap *sb = e.saved) { e.saved = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); sb->Release(); }
        if (tt::IUnknown *ob = e.opacity_brush) { e.opacity_brush = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); ob->Release(); }
        if (Layer *lo = e.layer_obj) { e.layer_obj = nullptr; lo->in_use = false; __atomic_signal_fence(__ATOMIC_SEQ_CST); lo->Release(); }
        clips.pop_back();
    }
    while (!pool.empty()) {
        Bitmap *b = pool.back();
        pool.pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (b) b->Release();
    }
    tiles_bytes = 0;
    while (!tiles.empty()) {
        Bitmap *b = tiles.back().b;
        tiles.pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (b) b->Release();
    }
    while (!tr_pool.empty()) {
        TextRenderer *tr = tr_pool.back();
        tr_pool.pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (tr) tr_release(tr);
    }
    sprite_saved_xfs.clear();
    sprite_scratch.clear();
    sprite_scratch_busy = false;
    while (!effects.free.empty()) {
        Bitmap *b = effects.free.back().b;
        effects.free.pop_back();
        effects.bytes = 0;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (b) b->Release();
    }
    if (Mask *ms = mask_scratch) { mask_scratch = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); delete ms; }
    if (ContextObj *sc = scratch) { scratch = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); scratch_release(sc); }
    if (tt::IUnknown *so = srv_own) { srv_own = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); so->Release(); }
    if (tt::IUnknown *oo = op_own) { op_own = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); oo->Release(); }
    if (Bitmap *t = target) { target = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); t->Release(); }
    if (CommandList *cl = list) { list = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); cl->Release(); }
    if (auto *pn = params.detach()) { __atomic_signal_fence(__ATOMIC_SEQ_CST); pn->release(); }
    if (void *sc = swapchain) { swapchain = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(sc); }
    if (void *st = staging) { staging = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d3d::release(st); }
    gdi_free();
    gdi_cache_free();
    if (HDC mdc = memdc) {
        void *ob = old_bmp, *db = dib;
        memdc = nullptr; old_bmp = nullptr; dib = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        const auto &gu = gdi_user();
        gu.SelectObject(mdc, ob);
        gu.DeleteObject(db);
        gu.DeleteDC(mdc);
    }
    if (IWICBitmapLock_ *wl = wic_lock) {
        wic_lock = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (tt_probe_com_iface(wl, 3, true)) { tt::AppCall ac; wl->Release(); }
    }
    if (IWICBitmap_ *wb = wic) {
        wic = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (tt_probe_com_iface(wb, 3, true)) { tt::AppCall ac; wb->Release(); }
    }
    if (Device *d = dev) { dev = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); d->Release(); }
    if (Factory *f = factory) { factory = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); f->Release(); }
}
RT::~RT()
{
    destroy_members();
}

/* the target's pixels (B8G8R8A8 rows) through a staging copy; runs D3D11 calls off FLock with UnwindUndo */
struct ReadbackState {
    Device *dev = nullptr;
    Bitmap *tgt = nullptr;
    void *stg = nullptr;
    bool mapped = false;
};
static void readback_state_cleanup(void *p)
{
    auto *rs = static_cast<ReadbackState *>(p);
    if (!rs) return;
    tt::UnwindUndo again(rs, readback_state_cleanup);
    if (rs->mapped) {
        rs->mapped = false;
        if (!tt_unwind_ending && rs->dev && rs->stg) { OwnCtxLock cl(rs->dev); d3d::unmap(rs->dev->ctx, rs->stg); }
    }
    if (rs->stg) {
        void *s = rs->stg;
        rs->stg = nullptr;
        if (!tt_unwind_ending) d3d::release(s);
    }
    if (rs->tgt) {
        Bitmap *t = rs->tgt;
        rs->tgt = nullptr;
        if (!tt_unwind_ending) t->Release();
    }
    if (rs->dev) {
        Device *d = rs->dev;
        rs->dev = nullptr;
        if (!tt_unwind_ending) d->Release();
    }
    again.end();
    delete rs;
}
HRESULT RT::readback(BYTE *dst, UINT pitch)
{
    if (!target || !target->tex) return D2DERR_WRONG_STATE;
    UINT h = height(), w = width(), fmt = target->pf.format;
    if (h && w) {
        uint64_t need = (uint64_t)(h - 1) * pitch + (uint64_t)w * 4u;
        if (need > (uint64_t)SIZE_MAX || !tt_mem_writable(dst, (size_t)need)) return E_INVALIDARG;
    }
    auto *rs = new (std::nothrow) ReadbackState();
    if (!rs) return E_OUTOFMEMORY;
    Bitmap *tgt_ptr = target;
    rs->dev = dev; dev->AddRef();
    rs->tgt = target; target->AddRef();
    rs->stg = staging; staging = nullptr;
    void *keep_stg = nullptr;
    HRESULT hr = S_OK;
    {
        FUnlock unl(factory, /*defer_drain=*/true);
        tt::UnwindUndo keep_u(nullptr, d3d::rel_unwind);
        tt::UnwindUndo rsu(rs, readback_state_cleanup);
        unl.drain();
        if (!rs->stg) {
            d3d::TEX2D_DESC td = { w, h, 1, 1, fmt, 1, 0, d3d::USAGE_STAGING, 0, d3d::CPU_READ, 0 };
            hr = d3d::create_tex2d(rs->dev->dev, &td, nullptr, &rs->stg);
            if (FAILED(hr)) rs->stg = nullptr;
        }
        if (SUCCEEDED(hr) && rs->stg) {
            rs->dev->submit();
            OwnCtxLock cl(rs->dev);
            d3d::copy_resource(rs->dev->ctx, rs->stg, rs->tgt->tex);
            d3d::MAPPED m = {};
            hr = d3d::map(rs->dev->ctx, rs->stg, d3d::MAP_READ, &m);
            if (SUCCEEDED(hr)) {
                rs->mapped = true;
                for (UINT y = 0; y < h; y++) {
                    if (!tt_poke_copy(dst + (size_t)y * pitch, (BYTE *)m.pData + (size_t)y * m.RowPitch, (size_t)w * 4)) {
                        hr = E_INVALIDARG;
                        break;
                    }
                }
                rs->mapped = false;
                d3d::unmap(rs->dev->ctx, rs->stg);
            }
        }
        if (SUCCEEDED(hr)) { keep_stg = rs->stg; rs->stg = nullptr; keep_u.held(keep_stg); }
        rsu.end();
        readback_state_cleanup(rs);
        keep_u.end();
    }
    if (keep_stg) {
        if (!staging && target == tgt_ptr && width() == w && height() == h && target->pf.format == fmt) {
            staging = keep_stg;
        } else {
            FUnlock unl(factory, /*defer_drain=*/true);
            tt::UnwindUndo ku(keep_stg, d3d::rel_unwind);
            unl.drain();
            ku.end();
            d3d::release(keep_stg);
        }
    }
    return hr;
}

typedef BOOL (WINAPI *bitblt_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
static const DWORD SRCCOPY_ = 0x00CC0020;
static const HRESULT WINCODEC_ERR_INSUFFICIENTBUFFER_ = (HRESULT)0x88982F8C;
/* an app-implemented IWICBitmapLock is untrusted: w*bpp bytes per row at data + y*stride must lie in the buffer */
static HRESULT wic_lock_fits(UINT w, UINT h, UINT stride, UINT size, const BYTE *data, UINT bpp = 4)
{
    if (!data) return E_POINTER;
    if (!w || !h) return S_OK;
    uint64_t row = (uint64_t)w * bpp;
    return stride >= row && size >= (uint64_t)stride * (h - 1) + row ? S_OK : WINCODEC_ERR_INSUFFICIENTBUFFER_;
}
void WINAPI TT_NOSP __attribute__((noipa)) RT::begin_draw()
{
    if (drawing) { set_error(D2DERR_WRONG_STATE); return; }
    drawing = true;
    error = S_OK;
    etag1 = etag2 = 0;
    if (__builtin_expect(kind == RT_DC || kind == RT_WIC, 0)) begin_draw_dc_wic();
}
void WINAPI __attribute__((noinline, cold)) RT::begin_draw_dc_wic()
{
    if (target) dev->submit();
    if (kind == RT_DC && hdc && memdc && target) {
        /* GDI content below the drawing: DC render targets compose over what the DC has */
        gdi_user().BitBlt(memdc, 0, 0, dib_w, dib_h, hdc, dc_rect.left, dc_rect.top, SRCCOPY_);
        if (pf.alphaMode == D2D1_ALPHA_MODE_IGNORE)
            for (size_t i = 0; i < (size_t)dib_w * dib_h; i++) bits[i * 4 + 3] = 0xff;
        Bitmap *tgt = target;
        BYTE *bptr = bits;
        UINT32 bw = dib_w;
        tgt->AddRef();
        {
            FUnlock unl(factory, /*defer_drain=*/true);
            tt::UnwindUndo tgt_u(static_cast<ID2D1Bitmap1 *>(tgt), [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Bitmap1 *>(p)->Release(); });
            unl.drain();
            { OwnCtxLock cl(dev); d3d::update(dev->ctx, tgt->tex, nullptr, bptr, bw * 4); }
            tgt_u.end();
            tgt->Release();
        }
    } else if (kind == RT_WIC) {
        if (wic_lock) {
            IWICBitmapLock_ *old = wic_lock;
            wic_lock = nullptr;
            FUnlock u(factory);
            if (tt_probe_com_iface(old, 3, true)) { tt::AppCall ac; old->Release(); }
        }
        if (drawing && wic && target && target->wic_target) {
            WICRect r = { 0, 0, (INT)width(), (INT)height() };
            IWICBitmap_ *wb = wic;
            IWICBitmapLock_ *lk = nullptr;
            UINT stride = 0, size = 0;
            BYTE *data = nullptr;
            HRESULT hr = E_INVALIDARG;
            tt::IUnknown *self_r = self;
            self_r->AddRef();
            {
                FUnlock unl(factory, /*defer_drain=*/true);
                tt::UnwindUndo self_u(self_r, pin_release_v);
                tt::UnwindUndo lk_u(nullptr, [](void *p) {
                    if (p && !tt_unwind_ending) {
                        FUnlock u(t_flock_factory.get());
                        if (tt_probe_com_iface(p, 3, true)) { tt::AppCall ac; static_cast<IWICBitmapLock_ *>(p)->Release(); }
                    }
                });
                unl.drain();
                if (tt_probe_com_iface(wb, 11, true)) {
                    tt::CallRefs refs;
                    { tt::AppCall ac; wb->AddRef(); }
                    refs.hold(wb, [](void *p) { if (tt_probe_com_iface(p, 3, true)) { tt::AppCall ac; ((IWICBitmap_ *)p)->Release(); } });
                    { tt::AppCall ac; hr = wb->Lock(&r, 3 /* WICBitmapLockRead | WICBitmapLockWrite */, &lk); }
                    if (SUCCEEDED(hr) && lk) {
                        if (!tt_probe_com_iface(lk, 7, true)) {
                            if (tt_probe_com_iface(lk, 3, true)) { tt::AppCall ac; lk->Release(); }
                            lk = nullptr;
                            hr = E_INVALIDARG;
                        } else {
                            refs.hold(lk, [](void *p) { if (tt_probe_com_iface(p, 3, true)) { tt::AppCall ac; ((IWICBitmapLock_ *)p)->Release(); } });
                            { tt::AppCall ac; hr = lk->GetStride(&stride); }
                            if (SUCCEEDED(hr)) { tt::AppCall ac; hr = lk->GetDataPointer(&size, &data); }
                            if (SUCCEEDED(hr)) { lk_u.held(lk); refs.give(lk); }
                            else lk = nullptr;
                        }
                    } else {
                        lk = nullptr;
                    }
                }
                if (SUCCEEDED(hr) && lk) {
                    bool keep_lk = false;
                    {
                        FLock rl(factory);
                        if (wic_lock) {
                            IWICBitmapLock_ *old = wic_lock;
                            wic_lock = nullptr;
                            FUnlock u(factory);
                            if (tt_probe_com_iface(old, 3, true)) { tt::AppCall ac; old->Release(); }
                        }
                        if (drawing && target && target->wic_target && (INT)width() == r.Width && (INT)height() == r.Height) {
                            hr = wic_lock_fits(width(), height(), stride, size, data);
                            if (SUCCEEDED(hr) && target->tex) {
                                if (!tt_mem_readable(data, size)) set_error(E_INVALIDARG);
                                else {
                                    Bitmap *tgt = target;
                                    tgt->AddRef();
                                    {
                                        FUnlock unl2(factory, /*defer_drain=*/true);
                                        tt::UnwindUndo tgt_u(static_cast<ID2D1Bitmap1 *>(tgt), [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Bitmap1 *>(p)->Release(); });
                                        unl2.drain();
                                        { OwnCtxLock cl(dev); d3d::update(dev->ctx, tgt->tex, nullptr, data, stride); }
                                        tgt_u.end();
                                        tgt->Release();
                                    }
                                }
                            } else if (FAILED(hr)) set_error(hr);
                            if (wic_lock) {
                                IWICBitmapLock_ *old = wic_lock;
                                wic_lock = nullptr;
                                FUnlock u(factory);
                                if (tt_probe_com_iface(old, 3, true)) { tt::AppCall ac; old->Release(); }
                            }
                            if (drawing && target && target->wic_target && (INT)width() == r.Width && (INT)height() == r.Height) {
                                wic_lock = lk;
                                lk_u.held(nullptr);
                                keep_lk = true;
                            }
                        }
                    }
                    if (!keep_lk) {
                        lk_u.end();
                        if (tt_probe_com_iface(lk, 3, true)) { tt::AppCall ac; lk->Release(); }
                    }
                } else {
                    FLock rl(factory);
                    set_error(FAILED(hr) ? hr : E_FAIL);
                }
                lk_u.end();
                self_u.end();
                self_r->Release();
            }
        }
    }
}
HRESULT WINAPI TT_NOSP __attribute__((noipa)) RT::end_draw(D2D1_TAG *t1, D2D1_TAG *t2, tt::UnwindUndo &draw_u, tt::UnwindUndo &draw_end_u)
{
    if (t1) *t1 = 0;
    if (t2) *t2 = 0;
    if (!drawing) return D2DERR_WRONG_STATE;
    return end_draw_active(t1, t2, draw_u, draw_end_u);
}
HRESULT WINAPI __attribute__((noinline)) RT::end_draw_active(D2D1_TAG *t1, D2D1_TAG *t2, tt::UnwindUndo &draw_u, tt::UnwindUndo &draw_end_u)
{
    if (gdi_dc) { gdi_free(); set_error(D2DERR_WRONG_STATE); }
    if (kind == RT_DC && !hdc) { if (error == S_OK) error = D2DERR_WRONG_STATE; }
    if (list && list->balance()) set_error(D2DERR_PUSH_POP_UNBALANCED);
    if (!clips.empty()) {
        while (!clips.empty()) {
            ClipEntry e = std::move(clips.back());
            clips.pop_back();
            if (e.layer) unwind_layer(e, true);
        }
        if (list) set_target(nullptr);   /* the layer was pushed before the list became the target */
        set_error(D2DERR_PUSH_POP_UNBALANCED);
    }
    leave();
    set_srv_own(nullptr);
    set_op_own(nullptr);
    /* Keep drawing = true across off-FLock present/readback/flush so concurrent BeginDraw()/BindDC()
     * cannot race with frame teardown; caller-hoisted draw_u/draw_end_u clear drawing on SEH / thread end. */
    {
        tt::NoStop ns;
        draw_end_u.held(this);
        draw_u.held(this);
    }
    effects_end_frame();
    HRESULT frame_err = error;
    D2D1_TAG et1 = etag1, et2 = etag2;
    auto note_err = [&](HRESULT hr) {
        if (frame_err == S_OK) { frame_err = hr; et1 = tag1; et2 = tag2; }
    };
    if (kind == RT_HWND && swapchain && target) {
        auto iconic = gdi_user().IsIconic;
        /* minimised: nothing to show and no waiting on a hidden surface; CheckWindowState asks
         * IsIconic itself, so the state ends when the window comes back */
        if (iconic && iconic(hwnd)) {}
        else {
            void *sc = swapchain;
            UINT sync = present & D2D1_PRESENT_OPTIONS_IMMEDIATELY ? 0 : 1;
            Bitmap *tgt = target;
            tgt->AddRef();
            HRESULT hr = S_OK;
            {
                FUnlock u(factory, /*defer_drain=*/true);
                tt::UnwindUndo tgt_u(static_cast<ID2D1Bitmap1 *>(tgt), [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Bitmap1 *>(p)->Release(); });
                u.drain();
                void *back = nullptr;
                GUID iid_tex = IID_ID3D11Texture2D_;
                hr = d3d::sc_buffer(sc, iid_tex, &back);
                if (SUCCEEDED(hr) && back) {
                    tt::UnwindUndo back_u(back, d3d::rel_unwind);
                    { OwnCtxLock cl(dev); d3d::copy_resource(dev->ctx, back, tgt->tex); }
                    back_u.end();
                    d3d::release(back);
                    hr = d3d::sc_present(sc, sync, 0);
                }
                tgt_u.end();
                tgt->Release();
            }
            occluded = hr == d3d::DXGI_STATUS_OCCLUDED;
            if (hr == d3d::DXGI_ERROR_DEVICE_REMOVED || hr == d3d::DXGI_ERROR_DEVICE_RESET || hr == d3d::DXGI_ERROR_DEVICE_HUNG) note_err(D2DERR_RECREATE_TARGET);
            else if (FAILED(hr)) note_err(hr);
        }
    } else if (kind == RT_DC && hdc && memdc && target) {
        HRESULT hr = readback(bits, dib_w * 4);
        if (SUCCEEDED(hr)) gdi_user().BitBlt(hdc, dc_rect.left, dc_rect.top, dib_w, dib_h, memdc, 0, 0, SRCCOPY_);
        else note_err(hr);
    } else if (kind == RT_WIC) {
        if (wic_lock) {
            IWICBitmapLock_ *old = wic_lock;
            wic_lock = nullptr;
            HRESULT hr = S_OK;
            UINT stride = 0, size = 0;
            BYTE *data = nullptr;
            bool want_readback = target && target->wic_target;
            {
                FUnlock u(factory, /*defer_drain=*/true);
                tt::UnwindUndo old_u(old, [](void *p) {
                    if (p && !tt_unwind_ending) {
                        FUnlock fu(t_flock_factory.get());
                        if (tt_probe_com_iface(p, 3, true)) { tt::AppCall ac; static_cast<IWICBitmapLock_ *>(p)->Release(); }
                    }
                });
                u.drain();
                if (want_readback) {
                    {
                        tt::AppCall ac;
                        hr = old->GetStride(&stride);
                        if (SUCCEEDED(hr)) hr = old->GetDataPointer(&size, &data);
                    }
                    if (SUCCEEDED(hr)) {
                        FLock rl(factory);
                        if (target && target->wic_target) {
                            hr = wic_lock_fits(width(), height(), stride, size, data);
                            if (SUCCEEDED(hr)) hr = readback(data, stride);
                        }
                    }
                }
                old_u.end();
                if (tt_probe_com_iface(old, 3, true)) { tt::AppCall ac; old->Release(); }
            }
            if (FAILED(hr)) note_err(hr);
        }
    } else { FUnlock u(factory); OwnCtxLock cl(dev); d3d::flush(dev->ctx); }
    HRESULT rem_hr;
    { FUnlock u(factory); rem_hr = d3d::removed_reason(dev->dev); }
    {
        tt::NoStop ns;
        draw_end_u.held(nullptr);
        draw_u.held(nullptr);
        __atomic_store_n(&drawing, false, __ATOMIC_RELEASE);
    }
    if (rem_hr != S_OK) { frame_err = D2DERR_RECREATE_TARGET; et1 = tag1; et2 = tag2; }
    if (t1) *t1 = FAILED(frame_err) ? et1 : 0;
    if (t2) *t2 = FAILED(frame_err) ? et2 : 0;
    return frame_err;
}

/* ---- text: IDWriteTextLayout::Draw calls back into this renderer ---- */
struct TextRenderer final : tt::Com<TextRenderer, IDWriteTextRenderer1> {
    RT *rt;
    ID2D1Brush *brush;
    UINT32 options;
    std::vector<Mat> saved_xfs;
    TextRenderer(RT *r, ID2D1Brush *b, UINT32 o) : rt(r), brush(b), options(o) {}
    void reset(RT *r, ID2D1Brush *b, UINT32 o) { rt = r; brush = b; options = o; saved_xfs.clear(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { return qi(iid, out, { &IID_IDWritePixelSnapping_, &IID_IDWriteTextRenderer_, &IID_IDWriteTextRenderer1_ }); }
    HRESULT WINAPI IsPixelSnappingDisabled(void *, BOOL *d) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(d), (options & D2D1_DRAW_TEXT_OPTIONS_NO_SNAP) ? 1u : 0u)
                   ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetCurrentTransform(void *, DWRITE_MATRIX *m) override
    {
        if (!m) return E_INVALIDARG;
        Mat x;
        { FLock l(rt->factory); x = rt->xf; }
        DWRITE_MATRIX dm = { x._11, x._12, x._21, x._22, x._31, x._32 };
        return tt_poke_copy(m, &dm, sizeof dm) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetPixelsPerDip(void *, FLOAT *ppd) override
    {
        if (!ppd) return E_INVALIDARG;
        FLOAT v;
        { FLock l(rt->factory); v = rt->unit == D2D1_UNIT_MODE_PIXELS ? 1.f : rt->dpix / 96; }
        uint32_t bits = 0;
        memcpy(&bits, &v, sizeof bits);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ppd), bits) ? S_OK : E_INVALIDARG;
    }
    __attribute__((always_inline)) Pin<BrushCore> brush_of(tt::IUnknown *effect, ID2D1Brush **out)
    {
        LiveEntry e{};
        if (effect && live_pin_raw(effect, ObjKind::Brush, &e)) {
            auto *c = static_cast<BrushCore *>(e.obj);
            *out = static_cast<ID2D1Brush *>(c->self);
            return Pin<BrushCore>(c, e.ref_obj);
        }
        *out = brush;
        return {};
    }
    HRESULT WINAPI DrawGlyphRun(void *, FLOAT x, FLOAT y, UINT32 measuring, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, tt::IUnknown *effect) override
    {
        DWRITE_GLYPH_RUN rv;
        DWRITE_GLYPH_RUN_DESCRIPTION dv;
        const DWRITE_GLYPH_RUN *rp = nullptr;
        const DWRITE_GLYPH_RUN_DESCRIPTION *dp = nullptr;
        if (run) {
            if (!tt_probe_peek_copy(&rv, run, sizeof rv)) return E_INVALIDARG;
            if (rv.fontFace && !tt_probe_com_slots(rv.fontFace, { 8, 10, 14 }, true)) return E_INVALIDARG;
            rp = &rv;
        }
        if (desc) {
            if (!tt_probe_peek_copy(&dv, desc, sizeof dv)) return E_INVALIDARG;
            dp = &dv;
        }
        ID2D1Brush *b;
        auto pin = brush_of(effect, &b);
        FLock l(rt->factory);
        rt->draw_glyphs({ x, y }, rp, dp, b, measuring);
        return S_OK;
    }
    HRESULT WINAPI DrawUnderline(void *, FLOAT x, FLOAT y, const DWRITE_UNDERLINE *u, tt::IUnknown *effect) override
    {
        if (u) {
            DWRITE_UNDERLINE uv;
            if (!tt_probe_peek_copy(&uv, u, sizeof uv)) return E_INVALIDARG;
            ID2D1Brush *b;
            auto pin = brush_of(effect, &b);
            FLock l(rt->factory);
            rt->fill_rect({ x, y + uv.offset, x + uv.width, y + uv.offset + uv.thickness }, b);
        }
        return S_OK;
    }
    HRESULT WINAPI DrawStrikethrough(void *, FLOAT x, FLOAT y, const DWRITE_STRIKETHROUGH *s, tt::IUnknown *effect) override
    {
        if (s) {
            DWRITE_STRIKETHROUGH sv;
            if (!tt_probe_peek_copy(&sv, s, sizeof sv)) return E_INVALIDARG;
            ID2D1Brush *b;
            auto pin = brush_of(effect, &b);
            FLock l(rt->factory);
            rt->fill_rect({ x, y + sv.offset, x + sv.width, y + sv.offset + sv.thickness }, b);
        }
        return S_OK;
    }
    HRESULT WINAPI DrawInlineObject(void *ctx, FLOAT x, FLOAT y, IDWriteInlineObject *o, BOOL sideways, BOOL rtl, tt::IUnknown *effect) override
    {
        if (!o || !tt_probe_com_iface(o, 4, true)) return E_INVALIDARG;
        FUnlock u(rt->factory);
        tt::AppCall ac;
        return o->Draw(ctx, this, x, y, sideways, rtl, effect);
    }
    /* IDWriteTextRenderer1 (vertical text): draws turned about the origin as IDWriteTextAnalyzer2::GetGlyphOrientationTransform
     * says (sideways glyph runs a quarter further) */
    template <class F> HRESULT turned(UINT32 angle, BOOL sideways, FLOAT x, FLOAT y, F draw)
    {
        static const Mat rot[4] = { { 1, 0, 0, 1, 0, 0 }, { 0, 1, -1, 0, 0, 0 }, { -1, 0, 0, -1, 0, 0 }, { 0, -1, 1, 0, 0, 0 } };
        if (angle > 3) return E_INVALIDARG;
        tt::UnwindUndo xf_undo((void *)nullptr, [](void *p) {
            auto *tr = static_cast<TextRenderer *>(p);
            if (!tr) return;
            FLock fl(tr->rt->factory);
            if (!tr->saved_xfs.empty()) {
                tr->rt->xf = tr->saved_xfs.back();
                tr->saved_xfs.pop_back();
            }
        });
        FLock l(rt->factory);
        Mat m = rot[(angle + (sideways ? 1 : 0)) & 3], saved = rt->xf;
        if (!tt::try_vec_grow(saved_xfs, saved_xfs.size() + 1u)) return E_OUTOFMEMORY;
        saved_xfs.push_back(saved);
        m._31 = x - (m._11 * x + m._21 * y); m._32 = y - (m._12 * x + m._22 * y);
        rt->xf = mul(m, saved);
        xf_undo.held(this);
        HRESULT hr = draw();
        xf_undo.end();
        if (!saved_xfs.empty()) {
            rt->xf = saved_xfs.back();
            saved_xfs.pop_back();
        }
        return hr;
    }
    HRESULT WINAPI DrawGlyphRun(void *ctx, FLOAT x, FLOAT y, UINT32 angle, UINT32 measuring, const DWRITE_GLYPH_RUN *run,
                                const DWRITE_GLYPH_RUN_DESCRIPTION *desc, tt::IUnknown *effect) override
    {
        DWRITE_GLYPH_RUN rv;
        DWRITE_GLYPH_RUN_DESCRIPTION dv;
        if (!run || !tt_probe_peek_copy(&rv, run, sizeof rv)) return E_INVALIDARG;
        if (rv.fontFace && !tt_probe_com_slots(rv.fontFace, { 8, 10, 14 }, true)) return E_INVALIDARG;
        const DWRITE_GLYPH_RUN_DESCRIPTION *dp = nullptr;
        if (desc) {
            if (!tt_probe_peek_copy(&dv, desc, sizeof dv)) return E_INVALIDARG;
            dp = &dv;
        }
        ID2D1Brush *b;
        auto pin = brush_of(effect, &b);
        return turned(angle, rv.isSideways, x, y, [&] { rt->draw_glyphs({ x, y }, &rv, dp, b, measuring); return S_OK; });
    }
    HRESULT WINAPI DrawUnderline(void *ctx, FLOAT x, FLOAT y, UINT32 angle, const DWRITE_UNDERLINE *u, tt::IUnknown *effect) override
    {
        if (!u) return S_OK;
        DWRITE_UNDERLINE uv;
        if (!tt_probe_peek_copy(&uv, u, sizeof uv)) return E_INVALIDARG;
        ID2D1Brush *b;
        auto pin = brush_of(effect, &b);
        return turned(angle, FALSE, x, y, [&] { rt->fill_rect({ x, y + uv.offset, x + uv.width, y + uv.offset + uv.thickness }, b); return S_OK; });
    }
    HRESULT WINAPI DrawStrikethrough(void *ctx, FLOAT x, FLOAT y, UINT32 angle, const DWRITE_STRIKETHROUGH *s, tt::IUnknown *effect) override
    {
        if (!s) return S_OK;
        DWRITE_STRIKETHROUGH sv;
        if (!tt_probe_peek_copy(&sv, s, sizeof sv)) return E_INVALIDARG;
        ID2D1Brush *b;
        auto pin = brush_of(effect, &b);
        return turned(angle, FALSE, x, y, [&] { rt->fill_rect({ x, y + sv.offset, x + sv.width, y + sv.offset + sv.thickness }, b); return S_OK; });
    }
    HRESULT WINAPI DrawInlineObject(void *ctx, FLOAT x, FLOAT y, UINT32, IDWriteInlineObject *o, BOOL sideways, BOOL rtl, tt::IUnknown *effect) override
    { return DrawInlineObject(ctx, x, y, o, sideways, rtl, effect); }
};
static void tr_release(TextRenderer *tr) { if (tr) tr->Release(); }
struct RenderingParamsPin {
    tt::ComBoxNode<IDWriteRenderingParams> *node = nullptr;
    Factory *fac = nullptr;
    tt::UnwindUndo undo;
    static void drop_node(void *p)
    {
        if (!p || tt_unwind_ending) return;
        auto *n = static_cast<tt::ComBoxNode<IDWriteRenderingParams> *>(p);
        FUnlock u(t_flock_factory.get());
        n->release();
    }
    __attribute__((always_inline)) explicit RenderingParamsPin(Factory *f)
        : fac(f), undo(nullptr, drop_node) {}
    __attribute__((always_inline)) void pin_from(const tt::ComBox<IDWriteRenderingParams> &box)
    {
        auto *n = box.node();
        if (n) {
            n->pin();
            node = n;
            undo.held(n);
        }
    }
    __attribute__((always_inline)) IDWriteRenderingParams *get() const { return node ? node->ptr : nullptr; }
    __attribute__((always_inline)) explicit operator bool() const { return node != nullptr && node->ptr != nullptr; }
    __attribute__((always_inline)) void release_now()
    {
        undo.back();
        undo.end();
        if (auto *n = node) {
            node = nullptr;
            if (!tt_unwind_ending) {
                FUnlock u(fac);
                n->release();
            }
        }
    }
    __attribute__((always_inline)) ~RenderingParamsPin() { release_now(); }
    RenderingParamsPin(const RenderingParamsPin &) = delete;
    RenderingParamsPin &operator=(const RenderingParamsPin &) = delete;
};

void WINAPI __attribute__((noipa)) RT::draw_text_layout(D2D1_POINT_2F origin, IDWriteTextLayout *layout, ID2D1Brush *b, UINT32 options)
{
    if (!layout || !tt_probe_com_slots(layout, { 58 }, true)) { FLock l(factory); set_error(E_INVALIDARG); return; }
    UINT32 taa = 0;
    TextRenderer *r = nullptr;
    {
        RenderingParamsPin rp_pin(factory);
        {
            FLock l(factory);
            if (!list && !can_draw()) return;
            rp_pin.pin_from(params);
            taa = text_aa;
            if (!rp_pin && !tr_pool.empty()) {
                r = tr_pool.back();
                tr_pool.pop_back();
            }
        }
        if (rp_pin && tt_probe_com_iface(rp_pin.get(), 8, true)) {
            int rm;
            { FUnlock u(factory); rm = d3d::call<int>(rp_pin.get(), 7 /* IDWriteRenderingParams::GetRenderingMode */); }
            rp_pin.release_now();
            bool bad = (taa == 1 /* CLEARTYPE */ && (rm == 1 /* ALIASED */ || rm == 6 /* OUTLINE */))
                    || (taa == 2 /* GRAYSCALE */ && rm == 1 /* ALIASED */)
                    || (taa == 3 /* ALIASED */ && rm >= 2 && rm <= 5 /* CLEARTYPE_* */);
            if (bad) { FLock l(factory); set_error(E_INVALIDARG); return; }
        }
    }
    if (!r) {
        FLock l(factory);
        if (!tr_pool.empty()) {
            r = tr_pool.back();
            tr_pool.pop_back();
        }
    }
    if (r) {
        r->reset(this, b, options);
    } else {
        r = new (std::nothrow) TextRenderer(this, b, options);
        if (!r) { FLock l(factory); set_error(E_OUTOFMEMORY); return; }
    }
    HRESULT hr;
    {
        FUnlock u(factory, /*defer_drain=*/true);
        tt::UnwindUndo r_u(r, [](void *p) { if (p && !tt_unwind_ending) static_cast<TextRenderer *>(p)->Release(); });
        u.drain();
        hr = d3d::call<HRESULT>(layout, 58 /* IDWriteTextLayout::Draw */, (void *)nullptr, (IDWriteTextRenderer *)r, origin.x, origin.y);
        r_u.end();
    }
    r->AddRef();
    bool solo = (r->Release() == 1);
    if (solo) {
        r->reset(nullptr, nullptr, 0);
        if (r->saved_xfs.capacity() > 64) std::vector<Mat>().swap(r->saved_xfs);
    }
    {
        FLock l(factory);
        if (FAILED(hr)) set_error(hr);
        if (solo && tr_pool.size() < 4 && tt::try_vec_grow(tr_pool, tr_pool.size() + 1u)) {
            tr_pool.push_back(r);
            r = nullptr;
        }
    }
    if (r) r->Release();
}
void WINAPI __attribute__((noipa)) RT::draw_text(const WCHAR *s, UINT32 n, IDWriteTextFormat *fmt, const D2D1_RECT_F *rect, ID2D1Brush *b, UINT32 options)
{
    D2D1_RECT_F rv;
    if ((!s && n) || !fmt || !rect || !tt_peek_copy(&rv, rect, sizeof rv) || !tt_probe_com_iface(fmt, 3, true)) {
        FLock l(factory);
        set_error(E_INVALIDARG);
        return;
    }
    {
        FLock l(factory);
        if ((!list && !can_draw()) || !n) return;
    }
    tt::IUnknown *f = dwrite_factory();
    if (!f) return;
    tt::IUnknown *layout = nullptr;
    HRESULT hr;
    {
        FUnlock u(factory);
        hr = d3d::call<HRESULT>(f, 18 /* IDWriteFactory::CreateTextLayout */, s, n, (tt::IUnknown *)fmt,
                                fmaxf(rv.right - rv.left, 0.f), fmaxf(rv.bottom - rv.top, 0.f), &layout);
    }
    if (FAILED(hr) || !layout) {
        TT_FIXME("d2d1: DrawText: IDWriteFactory::CreateTextLayout failed (%#x)\n", (unsigned)hr);
        return;
    }
    if (!tt_probe_com_slots(layout, { 58 }, true)) {
        { FUnlock u(factory); tt::com_release_safe(layout); }
        FLock l(factory);
        set_error(E_INVALIDARG);
        return;
    }
    tt::CallRefs refs;
    refs.hold(layout, [](void *p) { FUnlock u(t_flock_factory.get()); tt::com_release_safe((tt::IUnknown *)p); });
    if (options & D2D1_DRAW_TEXT_OPTIONS_CLIP) {
        { FLock l(factory); push_clip(&rv, aa); }
        refs.hold(this, [](void *p) { RT *rt = (RT *)p; FLock l(rt->factory); rt->pop_clip(); });
    }
    draw_text_layout({ rv.left, rv.top }, (IDWriteTextLayout *)layout, b, options);
    if (options & D2D1_DRAW_TEXT_OPTIONS_CLIP) refs.undo(this);
}

/* ---- resource creation shared by every render target ---- */
static D2D1_ROUNDED_RECT ellipse_rr(const D2D1_ELLIPSE &e)
{
    float rx = fabsf(e.radiusX), ry = fabsf(e.radiusY);
    return { { e.point.x - rx, e.point.y - ry, e.point.x + rx, e.point.y + ry }, rx, ry };
}
static bool dpi_pair(float x, float y, float *ox, float *oy, float defx, float defy)
{
    if (x < 0 || y < 0 || (x == 0) != (y == 0)) return false;
    *ox = x ? x : defx; *oy = y ? y : defy;
    return true;
}
static bool dpi_pair(float x, float y, float *ox, float *oy, float def)
{ return dpi_pair(x, y, ox, oy, def, def); }
static HRESULT rt_create_bitmap(RT *r, D2D1_SIZE_U size, const void *data, UINT32 pitch, D2D1_PIXEL_FORMAT pf, float dx, float dy, UINT32 options, Bitmap **out)
{
    if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = r->pf.format;
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = pf.format == DXGI_FORMAT_B8G8R8X8_UNORM_ ? D2D1_ALPHA_MODE_IGNORE : D2D1_ALPHA_MODE_PREMULTIPLIED;
    HRESULT hr = bitmap_create(r->dev, size, data, pitch, pf, dx, dy, options, out);
    if (SUCCEEDED(hr) && *out && !(*out)->tex) {
        /* Zero-sized bitmaps still expose a 1x1 backing DXGI surface on Windows D2D1. */
        Bitmap *b = *out;
        d3d::TEX2D_DESC td = { 1, 1, 1, 1, pf.format, 1, 0, d3d::USAGE_DEFAULT, 0, 0, 0 };
        if (options & D2D1_BITMAP_OPTIONS_CPU_READ) { td.Usage = d3d::USAGE_STAGING; td.CPUAccessFlags = d3d::CPU_READ; }
        else {
            if (!(options & D2D1_BITMAP_OPTIONS_CANNOT_DRAW)) td.BindFlags |= d3d::BIND_SHADER_RESOURCE;
            if (options & D2D1_BITMAP_OPTIONS_TARGET) td.BindFlags |= d3d::BIND_RENDER_TARGET;
            if (options & D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE) td.MiscFlags |= 0x200;
        }
        HRESULT thr;
        {
            FUnlock unl(r->factory, /*defer_drain=*/true);
            tt::UnwindUndo b_u(static_cast<ID2D1Bitmap1 *>(b), [](void *p) { static_cast<ID2D1Bitmap1 *>(p)->Release(); });
            unl.drain();
            thr = d3d::create_tex2d(r->dev->dev, &td, nullptr, &b->tex);
            if (SUCCEEDED(thr) && (td.BindFlags & d3d::BIND_SHADER_RESOURCE)) thr = d3d::create_srv(r->dev->dev, b->tex, &b->srv);
            if (SUCCEEDED(thr) && (td.BindFlags & d3d::BIND_RENDER_TARGET)) thr = d3d::create_rtv(r->dev->dev, b->tex, &b->rtv);
            b_u.end();
            if (FAILED(thr)) b->Release();
        }
        if (FAILED(thr)) { *out = nullptr; return thr; }
    }
    return hr;
}
static bool probe_bitmap_data(D2D1_SIZE_U size, const void *data, UINT32 pitch, D2D1_PIXEL_FORMAT pf)
{
    if (!data || !size.width || !size.height) return true;
    if (!format_ok(pf) || size.width > MAX_BITMAP || size.height > MAX_BITMAP) return true;   /* let bitmap_create return exact error */
    UINT32 bpp = pf.format == DXGI_FORMAT_A8_UNORM_ ? 1u : pf.format == FMT_RGBA16F ? 8u : 4u;
    UINT32 rb = size.width * bpp;
    if (pitch < rb) return false;
    uint64_t need = (uint64_t)(size.height - 1) * pitch + rb;
    return need <= (uint64_t)SIZE_MAX && tt_mem_readable(data, (size_t)need);
}
static void safe_guest_rel(void *p)
{
    if (p && tt_probe_com_iface(p, 3, true)) { tt::AppCall ac; ((tt::IUnknown *)p)->Release(); }
}
static HRESULT rt_bitmap_from_wic(RT *r, IWICBitmapSource_ *src, const D2D1_PIXEL_FORMAT *want, float dx, float dy, UINT32 options, Bitmap **out)
{
    *out = nullptr;
    if (!src) return E_INVALIDARG;
    ComPin pin(r->self);
    return bitmap_from_wic(r->dev, src, want, dx, dy, options, out);
}
HRESULT bitmap_from_wic(Device *d, IWICBitmapSource_ *src, const D2D1_PIXEL_FORMAT *want, float dx, float dy, UINT32 options, Bitmap **out)
{
    *out = nullptr;
    if (!tt_probe_com_iface(src, 8, true)) return E_INVALIDARG;
    GUID sfmt = {};
    D2D1_PIXEL_FORMAT def_pf = { DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
    HRESULT pfh;
    { tt::AppCall ac; pfh = src->GetPixelFormat(&sfmt); }
    if (SUCCEEDED(pfh)) {
        if (sfmt == GUID_WICPixelFormat32bppPRGBA) def_pf = { DXGI_FORMAT_R8G8B8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
        else if (sfmt == GUID_WICPixelFormat32bppBGR) def_pf = { DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_IGNORE };
        else if (sfmt == GUID_WICPixelFormat32bppRGB) def_pf = { DXGI_FORMAT_R8G8B8A8_UNORM_, D2D1_ALPHA_MODE_IGNORE };
    }
    D2D1_PIXEL_FORMAT pf = want ? *want : def_pf;
    if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = def_pf.format;
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = def_pf.alphaMode;
    if ((pf.format != DXGI_FORMAT_B8G8R8A8_UNORM_ && pf.format != DXGI_FORMAT_R8G8B8A8_UNORM_) || !format_ok(pf))
        return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    wic_buf buf;
    UINT w = 0, h = 0, stride = 0;
    const GUID &read_fmt = (pf.format == DXGI_FORMAT_R8G8B8A8_UNORM_) ? GUID_WICPixelFormat32bppPRGBA : GUID_WICPixelFormat32bppPBGRA;
    HRESULT hr = wic_read_source(src, wic_pf_find(read_fmt), buf, w, h, stride);
    if (FAILED(hr)) return hr;
    BYTE *px = buf.p;
    buf.p = nullptr;
    tt::UnwindUndo buf_u(px, free);
    Bitmap *bm = nullptr;
    hr = bitmap_create(d, { w, h }, px, stride, pf, dx, dy, options, &bm);
    buf_u.end();
    free(px);
    *out = bm;
    return hr;
}
static inline __attribute__((always_inline)) Pin<GradientStops> stops_of(ID2D1GradientStopCollection *g)
{
    return live_pin<GradientStops>(g, ObjKind::GradientStops);
}
static inline __attribute__((always_inline)) Pin<RT> rt_of(tt::IUnknown *o)
{
    return live_pin<RT>(o, ObjKind::RenderTarget);
}
HRESULT WINAPI Bitmap::CopyFromRenderTarget(const D2D1_POINT_2U *dst, tt::IUnknown *rto, const D2D1_RECT_U *src)
{
    D2D1_POINT_2U p = { 0, 0 };
    D2D1_RECT_U sr = {};
    if (dst && !tt_peek_copy(&p, dst, sizeof p)) return E_INVALIDARG;
    if (src && !tt_peek_copy(&sr, src, sizeof sr)) return E_INVALIDARG;
    ComPin self_pin(static_cast<ID2D1Bitmap1 *>(this));
    auto r = rt_of(rto);
    if (!r) return E_INVALIDARG;
    tt::CallRefs refs;
    refs.hold(r.ref_obj, pin_release_v);
    RT *rt = r.get();
    r.detach();
    Bitmap *src_bmp = nullptr;
    D2D1_RECT_U s{};
    UINT32 cw = 0, ch = 0;
    {
        FLock l(dev->factory);
        if (rt->factory != dev->factory) return D2DERR_WRONG_FACTORY;
        if (!rt->target) return D2DERR_RECREATE_TARGET;   /* also when it records into a command list */
        if (!rt->target->tex) return D2DERR_WRONG_STATE;
        if (rt->dev != dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
        if (rt->target->pf.format != pf.format) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
        s = src ? sr : D2D1_RECT_U{ 0, 0, rt->width(), rt->height() };
        if (s.left >= s.right || s.top >= s.bottom) return S_OK;
        if (s.right > rt->width() || s.bottom > rt->height() || p.x > w || p.y > h) return E_INVALIDARG;
        if (src && (s.right - s.left > w - p.x || s.bottom - s.top > h - p.y)) return E_INVALIDARG;
        cw = std::min(s.right - s.left, w - p.x);
        ch = std::min(s.bottom - s.top, h - p.y);
        if (!cw || !ch || !tex) return S_OK;
        src_bmp = rt->target;
        src_bmp->AddRef();
    }
    refs.hold(static_cast<ID2D1Bitmap1 *>(src_bmp));
    return copy_in(p.x, p.y, { s.left, s.top, 0, s.left + cw, s.top + ch, 1 }, src_bmp->tex);
}

void rt_detach_list(RT *rt) { rt->set_list(nullptr); }

struct BitmapRTObj;
static HRESULT make_compatible_rt(RT *parent, const D2D1_SIZE_F *size, const D2D1_SIZE_U *px, const D2D1_PIXEL_FORMAT *fmt, UINT32 options, tt::IUnknown **out);

/* ---- ID2D1RenderTarget: every method forwards to the core (under the factory lock) ---- */
#define RTL FLock lock_(r->factory)
/* while a command list is the target, the call goes into it instead */
#define RECORD(call) do { if (__builtin_expect(r->list != nullptr, 0)) { r->record([&] { return r->list->call; }); return; } } while (0)

static inline __attribute__((always_inline)) Pin<BrushCore> rt_pin_brush(ID2D1Brush *&b)
{
    LiveEntry e;
    if (!b || !live_pin_or_qi_raw(b, IID_ID2D1Brush, ObjKind::Brush, &e)) return {};
    auto *c = static_cast<BrushCore *>(e.obj);
    b = static_cast<ID2D1Brush *>(c->self);
    return Pin<BrushCore>(c, e.ref_obj);
}

static float WINAPI __attribute__((noinline, cold)) rt_system_dpi_ms()
{
    return (float)system_dpi();
}

/* Non-COMDAT WINAPI helpers for hot RTFront<...> state & draw methods:
 * avoids COMDAT tt_peek_table relocations and eliminates XMM6-15 spills & stack canaries across all 5 RTFront vtables. */
static void WINAPI TT_NOSP __attribute__((noinline)) rt_set_transform(RT *r, const D2D1_MATRIX_3X2_F *m)
{
    if (!m) return;
    D2D1_MATRIX_3X2_F v;
    if (!tt_peek_copy(&v, m, sizeof v)) return;
    RTL;
    r->xf = v;
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_get_transform(RT *r, D2D1_MATRIX_3X2_F *m)
{
    if (!m) return;
    D2D1_MATRIX_3X2_F v;
    { RTL; v = r->xf; }
    tt_poke_copy(m, &v, sizeof v);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_get_tags(RT *r, D2D1_TAG *t1, D2D1_TAG *t2)
{
    D2D1_TAG a, b;
    { RTL; a = r->tag1; b = r->tag2; }
    if (t1) tt_poke_copy(t1, &a, sizeof a);
    if (t2) tt_poke_copy(t2, &b, sizeof b);
}

static D2D1_PIXEL_FORMAT *WINAPI TT_NOSP __attribute__((noinline)) rt_get_pixel_format(RT *r, D2D1_PIXEL_FORMAT *ret)
{
    if (ret) {
        D2D1_PIXEL_FORMAT pf = r->pf;
        tt_poke_copy(ret, &pf, sizeof pf);
    }
    return ret;
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_set_dpi(RT *r, FLOAT x, FLOAT y)
{
    RTL;
    if (x < 0 || y < 0 || (x == 0) != (y == 0)) return;
    if (__builtin_expect(x == 0, 0)) x = y = rt_system_dpi_ms();
    r->dpix = x;
    r->dpiy = y;
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_get_dpi(RT *r, FLOAT *x, FLOAT *y)
{
    FLOAT dx = r->dpix, dy = r->dpiy;
    if (x) tt_poke_copy(x, &dx, sizeof dx);
    if (y) tt_poke_copy(y, &dy, sizeof dy);
}

static D2D1_SIZE_F *WINAPI TT_NOSP __attribute__((noinline)) rt_get_size(RT *r, D2D1_SIZE_F *ret)
{
    if (ret) {
        D2D1_SIZE_F sz = { r->width() * 96.f / r->dpix, r->height() * 96.f / r->dpiy };
        tt_poke_copy(ret, &sz, sizeof sz);
    }
    return ret;
}

static D2D1_SIZE_U *WINAPI TT_NOSP __attribute__((noinline)) rt_get_pixel_size(RT *r, D2D1_SIZE_U *ret)
{
    if (ret) {
        D2D1_SIZE_U sz = { r->width(), r->height() };
        tt_poke_copy(ret, &sz, sizeof sz);
    }
    return ret;
}

static BOOL WINAPI TT_NOSP __attribute__((noinline)) rt_is_supported(RT *r, const D2D1_RENDER_TARGET_PROPERTIES *p)
{
    if (!p) return FALSE;
    D2D1_RENDER_TARGET_PROPERTIES v;
    if (!tt_peek_copy(&v, p, sizeof v)) return FALSE;
    if (v.type > 2 || v.usage > 3) return FALSE;
    if (v.type != D2D1_RENDER_TARGET_TYPE_DEFAULT && v.type != r->rt_type) return FALSE;
    const D2D1_PIXEL_FORMAT &cur_pf = r->target ? r->target->pf : r->pf;
    if (v.pixelFormat.format != DXGI_FORMAT_UNKNOWN_ && v.pixelFormat.format != cur_pf.format) return FALSE;
    if (v.pixelFormat.alphaMode != D2D1_ALPHA_MODE_UNKNOWN && v.pixelFormat.alphaMode != cur_pf.alphaMode) return FALSE;
    if ((r->usage & v.usage) != v.usage) return FALSE;
    if (v.minLevel > 0xa000) return FALSE;
    return TRUE;
}

static HRESULT rt_record_shape(RT *r, const D2D1_ROUNDED_RECT *rr, const D2D1_ELLIPSE *e, bool fill, ID2D1Brush *b, float w, ID2D1StrokeStyle *s)
{
    ID2D1Geometry *g = nullptr;
    HRESULT hr = rr ? r->factory->CreateRoundedRectangleGeometry(rr, (ID2D1RoundedRectangleGeometry **)&g)
                    : r->factory->CreateEllipseGeometry(e, (ID2D1EllipseGeometry **)&g);
    if (FAILED(hr)) return hr;
    hr = fill ? r->list->fill_geometry(g, b, nullptr) : r->list->geometry(g, b, w, s);
    g->Release();
    return hr;
}

#define RT_RECORD_SHAPE(...) do { if (__builtin_expect(r->list != nullptr, 0)) { r->record([&] { return rt_record_shape(r, __VA_ARGS__); }); return; } } while (0)

void WINAPI __attribute__((noipa)) RT::draw_line_locked(D2D1_POINT_2F p0, D2D1_POINT_2F p1, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s)
{
    RT *r = this;
    RECORD(line(p0, p1, b, w, s));
    auto fill_line = [&](Path &p) -> bool {
        p.fill_mode = D2D1_FILL_MODE_ALTERNATE;
        if (p.figs.empty()) {
            if (!tt::try_vec_grow(p.figs, 1)) return false;
            p.figs.emplace_back();
        } else {
            p.figs.resize(1);
        }
        Figure &f = p.figs[0];
        f.pts.clear();
        f.segs.clear();
        if (!tt::try_vec_grow(f.pts, 2) || !tt::try_vec_grow(f.segs, 1)) return false;
        f.pts.push_back({ p0.x, p0.y });
        f.pts.push_back({ p1.x, p1.y });
        f.segs.push_back(SEG_LINE);
        f.closed = false;
        f.filled = true;
        return true;
    };
    if (!line_scratch_busy) {
        if (!fill_line(line_scratch)) { set_error(E_OUTOFMEMORY); return; }
        line_scratch_busy = true;
        struct BusyGuard { bool &b; ~BusyGuard() { b = false; } } guard{ line_scratch_busy };
        stroke_path(line_scratch, b, w, s);
        return;
    }
    Path p;
    if (!fill_line(p)) { set_error(E_OUTOFMEMORY); return; }
    stroke_path(p, b, w, s);
}

void WINAPI __attribute__((noipa)) RT::draw_rect_locked(const D2D1_RECT_F *rc, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s)
{
    RT *r = this;
    const D2D1_RECT_F &v_ = *rc;
    RECORD(rectangle(v_, b, w, s));
    if ((v_.left == v_.right || v_.top == v_.bottom) && !s && fabsf(w) > 0) {
        float hw = fabsf(w) * 0.5f;
        float l = fminf(v_.left, v_.right) - hw, t = fminf(v_.top, v_.bottom) - hw;
        float R = fmaxf(v_.left, v_.right) + hw, B = fmaxf(v_.top, v_.bottom) + hw;
        fill_rect({ l, t, R, B }, b);
        return;
    }
    Path p;
    path_rect(p, v_);
    stroke_path(p, b, w, s);
}

void WINAPI __attribute__((noipa)) RT::draw_rounded_rect_locked(const D2D1_ROUNDED_RECT *rr, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s)
{
    RT *r = this;
    const D2D1_ROUNDED_RECT &v_ = *rr;
    RT_RECORD_SHAPE(&v_, nullptr, false, b, w, s);
    if ((v_.rect.left == v_.rect.right || v_.rect.top == v_.rect.bottom) && !s && fabsf(w) > 0) {
        float hw = fabsf(w) * 0.5f;
        if (v_.radiusX != 0 && v_.radiusY != 0) {
            if (v_.rect.left == v_.rect.right && v_.rect.top == v_.rect.bottom) {
                D2D1_ELLIPSE e = { { v_.rect.left, v_.rect.top }, hw, hw };
                Path p; path_ellipse(p, e); p.fill_mode = D2D1_FILL_MODE_WINDING;
                fill_path(p, b, aa == D2D1_ANTIALIAS_MODE_ALIASED);
            } else {
                D2D1_ROUNDED_RECT cap = {
                    { fminf(v_.rect.left, v_.rect.right) - hw, fminf(v_.rect.top, v_.rect.bottom) - hw,
                      fmaxf(v_.rect.left, v_.rect.right) + hw, fmaxf(v_.rect.top, v_.rect.bottom) + hw },
                    hw, hw
                };
                Path p; path_rounded_rect(p, cap); p.fill_mode = D2D1_FILL_MODE_WINDING;
                fill_path(p, b, aa == D2D1_ANTIALIAS_MODE_ALIASED);
            }
            return;
        }
        float l = fminf(v_.rect.left, v_.rect.right) - hw, t = fminf(v_.rect.top, v_.rect.bottom) - hw;
        float R = fmaxf(v_.rect.left, v_.rect.right) + hw, B = fmaxf(v_.rect.top, v_.rect.bottom) + hw;
        fill_rect({ l, t, R, B }, b);
        return;
    }
    if (draw_shape(v_, b, fabsf(w), s)) return;
    Path p;
    path_rounded_rect(p, v_);
    stroke_path(p, b, w, s);
}

void WINAPI __attribute__((noipa)) RT::fill_rounded_rect_locked(const D2D1_ROUNDED_RECT *rr, ID2D1Brush *b)
{
    RT *r = this;
    const D2D1_ROUNDED_RECT &v_ = *rr;
    RT_RECORD_SHAPE(&v_, nullptr, true, b, 0, nullptr);
    if (draw_shape(v_, b, -1, nullptr)) return;
    Path p;
    path_rounded_rect(p, v_);
    p.fill_mode = D2D1_FILL_MODE_WINDING;
    fill_path(p, b, aa == D2D1_ANTIALIAS_MODE_ALIASED);
}

void WINAPI __attribute__((noipa)) RT::draw_ellipse_locked(const D2D1_ELLIPSE *e, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s)
{
    RT *r = this;
    const D2D1_ELLIPSE &v_ = *e;
    RT_RECORD_SHAPE(nullptr, &v_, false, b, w, s);
    if ((v_.radiusX == 0 || v_.radiusY == 0) && !s && fabsf(w) > 0) {
        float hw = fabsf(w) * 0.5f, rx = fabsf(v_.radiusX), ry = fabsf(v_.radiusY);
        if (rx == 0 && ry == 0) {
            D2D1_ELLIPSE disk = { v_.point, hw, hw };
            Path p; path_ellipse(p, disk); p.fill_mode = D2D1_FILL_MODE_WINDING;
            fill_path(p, b, aa == D2D1_ANTIALIAS_MODE_ALIASED);
        } else {
            D2D1_ROUNDED_RECT cap = {
                { v_.point.x - rx - hw, v_.point.y - ry - hw, v_.point.x + rx + hw, v_.point.y + ry + hw },
                hw, hw
            };
            Path p; path_rounded_rect(p, cap); p.fill_mode = D2D1_FILL_MODE_WINDING;
            fill_path(p, b, aa == D2D1_ANTIALIAS_MODE_ALIASED);
        }
        return;
    }
    if (draw_shape(ellipse_rr(v_), b, fabsf(w), s)) return;
    Path p;
    path_ellipse(p, v_);
    stroke_path(p, b, w, s);
}

void WINAPI __attribute__((noipa)) RT::fill_ellipse_locked(const D2D1_ELLIPSE *e, ID2D1Brush *b)
{
    RT *r = this;
    const D2D1_ELLIPSE &v_ = *e;
    RT_RECORD_SHAPE(nullptr, &v_, true, b, 0, nullptr);
    if (draw_shape(ellipse_rr(v_), b, -1, nullptr)) return;
    Path p;
    path_ellipse(p, v_);
    p.fill_mode = D2D1_FILL_MODE_WINDING;
    fill_path(p, b, aa == D2D1_ANTIALIAS_MODE_ALIASED);
}

void WINAPI __attribute__((noipa)) RT::draw_geometry_locked(ID2D1Geometry *g, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s, tt::UnwindUndo &gi_u, tt::UnwindUndo &tile_u)
{
    RT *r = this;
    RECORD(geometry(g, b, w, s));
    GeometryImpl *gi = geometry_impl(g);
    if (!gi) { set_error(E_INVALIDARG); return; }
    gi_u.held(gi);
    ID2D1Factory *gf = nullptr;
    g->GetFactory(&gf);
    bool same_f = (gf == factory);
    if (gf) gf->Release();
    if (!same_f) set_error(D2DERR_WRONG_FACTORY);
    else if (!can_draw()) {}
    else if (!draw_cached(gi, b, true, w, s, tile_u)) stroke_path(geometry_path(gi), b, w, s);
    gi_u.end();
    geometry_release(gi);
}

void WINAPI __attribute__((noipa)) RT::fill_geometry_locked(ID2D1Geometry *g, ID2D1Brush *b, const BrushCore *bc, ID2D1Brush *opacity, tt::UnwindUndo &gi_u, tt::UnwindUndo &tile_u)
{
    RT *r = this;
    RECORD(fill_geometry(g, b, opacity));
    GeometryImpl *gi = geometry_impl(g);
    if (!gi) { set_error(E_INVALIDARG); return; }
    gi_u.held(gi);
    ID2D1Factory *gf = nullptr;
    g->GetFactory(&gf);
    bool same_f = (gf == factory);
    if (gf) gf->Release();
    if (!same_f) set_error(D2DERR_WRONG_FACTORY);
    else if (!can_draw()) {}
    else if (opacity && bc && bc->kind != BR_BITMAP) set_error(D2DERR_INCOMPATIBLE_BRUSH_TYPES);   /* only bitmap brushes take an opacity brush */
    else if (!draw_cached(gi, b, false, 0, nullptr, tile_u, opacity)) fill_path(geometry_path(gi), b, aa == D2D1_ANTIALIAS_MODE_ALIASED, opacity);
    gi_u.end();
    geometry_release(gi);
}

void WINAPI __attribute__((noipa)) RT::fill_mesh_locked(tt::IUnknown *mesh, ID2D1Brush *b)
{
    RT *r = this;
    RECORD(mesh(mesh, b));
    MeshTriangles t;
    HRESULT hr = mesh_triangles(mesh, factory, t);
    if (SUCCEEDED(hr) && aa != D2D1_ANTIALIAS_MODE_ALIASED) hr = D2DERR_WRONG_STATE;   /* documented: only aliased */
    if (FAILED(hr)) { set_error(hr); return; }
    if (!can_draw()) return;
    Params p; void *srv, *samp;
    ClipInfo ci;
    Mask count, m;
    if (!setup_brush(b, p, &srv, &samp) || !clip_info(ci, false)) return;
    for (int layer = 0, n = rasterize_triangles(t, dev_xf(), ci.sc, count); layer < n; layer++) {
        mask_layer(count, layer, m);
        draw_mask(p, srv, samp, ci, m);
    }
}

void WINAPI __attribute__((noinline, cold)) RT::record_opacity_mask(ID2D1Bitmap *mask, ID2D1Brush *b, const D2D1_RECT_F *dst, const D2D1_RECT_F *src)
{
    record([&] { return list->opacity_mask(mask, b, dst, src); });
}

void WINAPI __attribute__((noinline, cold)) RT::record_bitmap(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT opacity, UINT32 interp, const D2D1_RECT_F *src)
{
    record([&] { return list->bitmap(bmp, dst, opacity, interp, src, nullptr); });
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_draw_line(RT *r, D2D1_POINT_2F p0, D2D1_POINT_2F p1, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s)
{
    ComPin pin(r->self);
    auto bp_ = rt_pin_brush(b);
    RTL;
    r->draw_line_locked(p0, p1, b, w, s);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_draw_rect(RT *r, const D2D1_RECT_F *rc, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s)
{
    D2D1_RECT_F v_;
    if (!rc || !tt_peek_copy(&v_, rc, sizeof v_)) { RTL; r->set_error(E_INVALIDARG); return; }
    ComPin pin(r->self);
    auto bp_ = rt_pin_brush(b);
    RTL;
    r->draw_rect_locked(&v_, b, w, s);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_fill_rect(RT *r, const D2D1_RECT_F *rc, ID2D1Brush *b)
{
    D2D1_RECT_F v_;
    if (!rc || !tt_peek_copy(&v_, rc, sizeof v_)) { RTL; r->set_error(E_INVALIDARG); return; }
    ComPin pin(r->self);
    auto bp_ = rt_pin_brush(b);
    RTL;
    r->fill_rect(v_, b);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_draw_rounded_rect(RT *r, const D2D1_ROUNDED_RECT *rr, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s)
{
    D2D1_ROUNDED_RECT v_;
    if (!rr || !tt_peek_copy(&v_, rr, sizeof v_)) { RTL; r->set_error(E_INVALIDARG); return; }
    ComPin pin(r->self);
    auto bp_ = rt_pin_brush(b);
    RTL;
    r->draw_rounded_rect_locked(&v_, b, w, s);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_fill_rounded_rect(RT *r, const D2D1_ROUNDED_RECT *rr, ID2D1Brush *b)
{
    D2D1_ROUNDED_RECT v_;
    if (!rr || !tt_peek_copy(&v_, rr, sizeof v_)) { RTL; r->set_error(E_INVALIDARG); return; }
    ComPin pin(r->self);
    auto bp_ = rt_pin_brush(b);
    RTL;
    r->fill_rounded_rect_locked(&v_, b);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_draw_ellipse(RT *r, const D2D1_ELLIPSE *e, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s)
{
    D2D1_ELLIPSE v_;
    if (!e || !tt_peek_copy(&v_, e, sizeof v_)) { RTL; r->set_error(E_INVALIDARG); return; }
    ComPin pin(r->self);
    auto bp_ = rt_pin_brush(b);
    RTL;
    r->draw_ellipse_locked(&v_, b, w, s);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_fill_ellipse(RT *r, const D2D1_ELLIPSE *e, ID2D1Brush *b)
{
    D2D1_ELLIPSE v_;
    if (!e || !tt_peek_copy(&v_, e, sizeof v_)) { RTL; r->set_error(E_INVALIDARG); return; }
    ComPin pin(r->self);
    auto bp_ = rt_pin_brush(b);
    RTL;
    r->fill_ellipse_locked(&v_, b);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_push_clip(RT *r, const D2D1_RECT_F *rc, UINT32 mode)
{
    D2D1_RECT_F v;
    if (!rc || !tt_peek_copy(&v, rc, sizeof v)) { RTL; r->set_error(E_INVALIDARG); return; }
    RTL;
    r->push_clip(&v, mode);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_pop_clip(RT *r)
{
    RTL;
    r->pop_clip();
}

/* Fault-safe non-clamped read (works for both guest and host-stack pointers) before taking FLock. */
template <class T> static inline __attribute__((always_inline)) bool rt_probe_opt(const T *p, T &v, const T *&out_p)
{
    if (!p) { out_p = nullptr; return true; }
    if (!tt_peek_copy(&v, p, sizeof(T))) return false;
    out_p = &v;
    return true;
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_get_factory(RT *r, ID2D1Factory **f)
{
    (void)tt::com_publish(f, static_cast<ID2D1Factory *>(r->factory), r->factory);
}

static HRESULT WINAPI __attribute__((noinline)) rt_create_bitmap_pub(RT *r, D2D1_SIZE_U size, const void *data, UINT32 pitch, const D2D1_BITMAP_PROPERTIES *props, ID2D1Bitmap **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_BITMAP_PROPERTIES p;
    if (!props || !tt_peek_copy(&p, props, sizeof(p))) return E_INVALIDARG;
    if (p.pixelFormat.format != DXGI_FORMAT_UNKNOWN_ && p.pixelFormat.alphaMode == D2D1_ALPHA_MODE_UNKNOWN)
        return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    float dx, dy;
    if (!dpi_pair(p.dpiX, p.dpiY, &dx, &dy, 96)) return E_INVALIDARG;
    D2D1_PIXEL_FORMAT pf = p.pixelFormat;
    if (pf.format == DXGI_FORMAT_UNKNOWN_) { RTL; pf.format = r->pf.format; }
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = pf.format == DXGI_FORMAT_B8G8R8X8_UNORM_ ? D2D1_ALPHA_MODE_IGNORE : D2D1_ALPHA_MODE_PREMULTIPLIED;
    if (!probe_bitmap_data(size, data, pitch, pf)) return E_INVALIDARG;
    ComPin pin(r->self);
    Bitmap *bm = nullptr;
    HRESULT hr;
    { RTL; hr = rt_create_bitmap(r, size, data, pitch, pf, dx, dy, 0, &bm); }
    if (FAILED(hr)) { if (bm) bm->Release(); return hr; }
    return tt::com_publish_owned(out, static_cast<ID2D1Bitmap *>(bm), bm);
}

static HRESULT WINAPI __attribute__((noinline)) rt_create_bitmap_from_wic(RT *r, IWICBitmapSource_ *src, const D2D1_BITMAP_PROPERTIES *props, ID2D1Bitmap **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_BITMAP_PROPERTIES p = {};
    if (props && !tt_probe_peek_copy(&p, props, sizeof p)) return E_INVALIDARG;
    float dx = 96, dy = 96;
    if (props && !dpi_pair(p.dpiX, p.dpiY, &dx, &dy, 96)) return E_INVALIDARG;
    Bitmap *bm = nullptr;
    HRESULT hr = rt_bitmap_from_wic(r, src, props ? &p.pixelFormat : nullptr, dx, dy, 0, &bm);
    if (FAILED(hr)) { if (bm) bm->Release(); return hr; }
    return tt::com_publish_owned(out, static_cast<ID2D1Bitmap *>(bm), bm);
}

static HRESULT WINAPI __attribute__((noinline)) rt_create_shared_bitmap(RT *r, const GUID &iid, void *data, const D2D1_BITMAP_PROPERTIES *props, ID2D1Bitmap **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g;
    if (!tt_probe_read_guid_ms(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
    if (!probe_com_vtable(data)) return E_INVALIDARG;
    D2D1_BITMAP_PROPERTIES p = {};
    if (props && !tt_probe_peek_copy(&p, props, sizeof p)) return E_INVALIDARG;
    D2D1_PIXEL_FORMAT pf = props ? p.pixelFormat : D2D1_PIXEL_FORMAT{ 0, 0 };
    float dx = 96, dy = 96;
    if (props && !dpi_pair(p.dpiX, p.dpiY, &dx, &dy, 96)) return E_INVALIDARG;
    if (g == IID_ID2D1Bitmap || g == IID_ID2D1Bitmap1) {
        auto b = bitmap_of((ID2D1Bitmap *)data);
        if (!b) return E_INVALIDARG;
        ComPin pin(r->self);
        Bitmap *bm = nullptr;
        HRESULT hr;
        {
            RTL;
            if (b->dev->factory != r->factory) return D2DERR_WRONG_FACTORY;
            if (b->dev->dev != r->dev->dev) return D2DERR_UNSUPPORTED_OPERATION;
            if (!props) { pf = b->pf; dx = b->dpix; dy = b->dpiy; }
            hr = b->tex ? bitmap_wrap(r->dev, b->tex, pf, dx, dy, &bm) : E_INVALIDARG;
        }
        if (FAILED(hr)) { if (bm) bm->Release(); return hr; }
        return tt::com_publish_owned(out, static_cast<ID2D1Bitmap *>(bm), bm);
    }
    if (g == IID_IDXGISurface_ || g == IID_IDXGISurface1_ || g == IID_IDXGISurface2_) {
        if (props && p.pixelFormat.alphaMode == D2D1_ALPHA_MODE_UNKNOWN)
            return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
        ComPin pin(r->self);
        void *tex = nullptr;
        GUID iid_tex = IID_ID3D11Texture2D_;
        HRESULT qhr = d3d::qi(data, iid_tex, &tex);
        if (FAILED(qhr) || !tex) return E_INVALIDARG;
        tt::UnwindUndo tex_undo(tex, safe_guest_rel);
        if (!tt_probe_com_iface(tex, 11, true)) { tex_undo.end(); safe_guest_rel(tex); return E_INVALIDARG; }
        void *d = d3d::device_of(tex);
        tt::UnwindUndo d_undo(d, safe_guest_rel);
        Bitmap *bm = nullptr;
        HRESULT hr;
        { RTL; hr = d == r->dev->dev ? bitmap_wrap(r->dev, tex, pf, dx, dy, &bm) : D2DERR_UNSUPPORTED_OPERATION; }
        tt::UnwindUndo bm_undo(bm, [](void *p) { if (p) ((Bitmap *)p)->Release(); });
        d_undo.end();
        safe_guest_rel(d);
        tex_undo.end();
        safe_guest_rel(tex);
        bm_undo.end();
        if (FAILED(hr)) { if (bm) bm->Release(); return hr; }
        return tt::com_publish_owned(out, static_cast<ID2D1Bitmap *>(bm), bm);
    }
    if (g == IID_IWICBitmapLock) {
        ComPin pin(r->self);
        IWICBitmapLock_ *lock = nullptr;
        HRESULT hr;
        GUID iid_lock = IID_IWICBitmapLock;
        { tt::AppCall ac; hr = ((tt::IUnknown *)data)->QueryInterface(iid_lock, (void **)&lock); }
        if (FAILED(hr) || !lock) return E_INVALIDARG;
        if (!tt_probe_com_iface(lock, 7, true)) {
            safe_guest_rel(lock);
            return E_INVALIDARG;
        }
        tt::UnwindUndo lock_undo(lock, safe_guest_rel);
        UINT w = 0, h = 0, stride = 0, bsz = 0;
        BYTE *bytes = nullptr;
        GUID sfmt = {};
        {
            tt::AppCall ac;
            hr = lock->GetSize(&w, &h);
            if (SUCCEEDED(hr)) hr = lock->GetStride(&stride);
            if (SUCCEEDED(hr)) hr = lock->GetDataPointer(&bsz, &bytes);
            if (SUCCEEDED(hr)) hr = lock->GetPixelFormat(&sfmt);
        }
        if (FAILED(hr)) { lock_undo.end(); safe_guest_rel(lock); return hr; }
        D2D1_PIXEL_FORMAT def_pf = { DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
        if (sfmt == GUID_WICPixelFormat32bppPRGBA) def_pf = { DXGI_FORMAT_R8G8B8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
        else if (sfmt == GUID_WICPixelFormat32bppBGR) def_pf = { DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_IGNORE };
        else if (sfmt == GUID_WICPixelFormat32bppRGB) def_pf = { DXGI_FORMAT_R8G8B8A8_UNORM_, D2D1_ALPHA_MODE_IGNORE };
        if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = def_pf.format;
        if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = def_pf.alphaMode;
        UINT bpp = pf.format == DXGI_FORMAT_A8_UNORM_ ? 1u : pf.format == FMT_RGBA16F ? 8u : 4u;
        hr = wic_lock_fits(w, h, stride, bsz, bytes, bpp);
        if (SUCCEEDED(hr) && !probe_bitmap_data({ w, h }, bytes, stride, pf)) hr = E_INVALIDARG;
        if (FAILED(hr)) { lock_undo.end(); safe_guest_rel(lock); return hr; }
        Bitmap *bm = nullptr;
        { RTL; hr = bitmap_create(r->dev, { w, h }, bytes, stride, pf, dx, dy, 0, &bm); }
        if (FAILED(hr)) { lock_undo.end(); safe_guest_rel(lock); return hr; }
        bm->shared_lock = lock;
        lock_undo.end();
        return tt::com_publish_owned(out, static_cast<ID2D1Bitmap *>(bm), bm);
    }
    return E_INVALIDARG;
}

static HRESULT WINAPI __attribute__((noinline)) rt_create_bitmap_brush(RT *r, ID2D1Bitmap *b, const D2D1_BITMAP_BRUSH_PROPERTIES *bp, const D2D1_BRUSH_PROPERTIES *p, ID2D1BitmapBrush **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_BITMAP_BRUSH_PROPERTIES d = { 0, 0, 1 };
    const D2D1_BITMAP_BRUSH_PROPERTIES *bpv = nullptr;
    D2D1_BRUSH_PROPERTIES pv;
    const D2D1_BRUSH_PROPERTIES *pp = nullptr;
    if (!rt_probe_opt(bp, d, bpv) || !rt_probe_opt(p, pv, pp)) return E_INVALIDARG;
    if (d.extendModeX > 2 || d.extendModeY > 2 || d.interpolationMode > 1) return E_INVALIDARG;
    auto bm = bitmap_of(b);
    if (b && !bm) return E_INVALIDARG;
    if (bm && bm->dev->factory != r->factory) return D2DERR_WRONG_FACTORY;
    if (bm && bm->dev->dev != r->dev->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    auto *br = new (std::nothrow) BitmapBrush(r->factory, bm.get(), d.extendModeX, d.extendModeY, d.interpolationMode, pp);
    if (!br) return E_OUTOFMEMORY;
    br->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1BitmapBrush *>(br), br);
}

static HRESULT WINAPI __attribute__((noinline)) rt_create_solid_color_brush(RT *r, const D2D1_COLOR_F *c, const D2D1_BRUSH_PROPERTIES *p, ID2D1SolidColorBrush **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_COLOR_F cv;
    D2D1_BRUSH_PROPERTIES pv;
    const D2D1_COLOR_F *cp = nullptr;
    const D2D1_BRUSH_PROPERTIES *pp = nullptr;
    if (!c || !rt_probe_opt(c, cv, cp) || !rt_probe_opt(p, pv, pp)) return E_INVALIDARG;
    auto *br = new (std::nothrow) SolidBrush(r->factory, cv, pp);
    if (!br) return E_OUTOFMEMORY;
    br->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1SolidColorBrush *>(br), br);
}

static HRESULT WINAPI __attribute__((noinline)) rt_create_gradient_stop_collection(RT *r, const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 gamma, UINT32 extend, ID2D1GradientStopCollection **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    return create_stops(r->factory, s, n, gamma, extend, (GradientStops **)out);
}

static HRESULT WINAPI __attribute__((noinline)) rt_create_linear_gradient_brush(RT *r, const D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES *lp, const D2D1_BRUSH_PROPERTIES *p, ID2D1GradientStopCollection *g, ID2D1LinearGradientBrush **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lpv;
    D2D1_BRUSH_PROPERTIES pv;
    const D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES *lpp = nullptr;
    const D2D1_BRUSH_PROPERTIES *pp = nullptr;
    auto gs = stops_of(g);
    if (!lp || !rt_probe_opt(lp, lpv, lpp) || !rt_probe_opt(p, pv, pp) || !gs) return E_INVALIDARG;
    if (gs->factory != r->factory) return D2DERR_WRONG_FACTORY;
    auto *br = new (std::nothrow) LinearBrush(r->factory, lpv, pp, gs.get());
    if (!br) return E_OUTOFMEMORY;
    br->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1LinearGradientBrush *>(br), br);
}

static HRESULT WINAPI __attribute__((noinline)) rt_create_radial_gradient_brush(RT *r, const D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES *rp, const D2D1_BRUSH_PROPERTIES *p, ID2D1GradientStopCollection *g, ID2D1RadialGradientBrush **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES rpv;
    D2D1_BRUSH_PROPERTIES pv;
    const D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES *rpp = nullptr;
    const D2D1_BRUSH_PROPERTIES *pp = nullptr;
    auto gs = stops_of(g);
    if (!rp || !rt_probe_opt(rp, rpv, rpp) || !rt_probe_opt(p, pv, pp) || !gs) return E_INVALIDARG;
    if (gs->factory != r->factory) return D2DERR_WRONG_FACTORY;
    auto *br = new (std::nothrow) RadialBrush(r->factory, rpv, pp, gs.get());
    if (!br) return E_OUTOFMEMORY;
    br->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1RadialGradientBrush *>(br), br);
}

static HRESULT WINAPI __attribute__((noinline)) rt_create_compatible_rt(RT *r, const D2D1_SIZE_F *size, const D2D1_SIZE_U *px, const D2D1_PIXEL_FORMAT *fmt, UINT32 options, tt::IUnknown **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_SIZE_F sv; D2D1_SIZE_U pv; D2D1_PIXEL_FORMAT fv;
    const D2D1_SIZE_F *sp = nullptr; const D2D1_SIZE_U *pp = nullptr; const D2D1_PIXEL_FORMAT *fp = nullptr;
    if (!rt_probe_opt(size, sv, sp) || !rt_probe_opt(px, pv, pp) || !rt_probe_opt(fmt, fv, fp)) return E_INVALIDARG;
    ComPin pin(r->self);
    tt::IUnknown *o = nullptr;
    HRESULT hr;
    { RTL; hr = make_compatible_rt(r, sp, pp, fp, options, &o); }
    if (FAILED(hr)) { if (o) o->Release(); return hr; }
    return tt::com_publish_owned(out, o);
}

static HRESULT WINAPI __attribute__((noinline)) rt_create_layer(RT *r, const D2D1_SIZE_F *size, ID2D1Layer **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_SIZE_F sv = { 0, 0 };
    const D2D1_SIZE_F *sp = nullptr;
    if (!rt_probe_opt(size, sv, sp)) return E_INVALIDARG;
    auto *la = new (std::nothrow) Layer(r->factory, sv);
    if (!la) return E_OUTOFMEMORY;
    la->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1Layer *>(la), la);
}

static HRESULT WINAPI __attribute__((noinline)) rt_create_mesh(RT *r, tt::IUnknown **out)
{
    return create_mesh(r->factory, out);
}

static void draw_slot_tile_undo(void *p)
{
    auto *rt = static_cast<RT *>(p);
    if (!rt) return;
    __atomic_store_n(&rt->opacity, false, __ATOMIC_RELEASE);
    __atomic_sub_fetch(&rt->dev->tiles, 1, __ATOMIC_ACQ_REL);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_draw_geometry(RT *r, ID2D1Geometry *g, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s)
{
    ComPin pin(r->self);
    auto bp_ = rt_pin_brush(b);
    tt::UnwindUndo gi_u((void *)nullptr, [](void *p) { if (p) geometry_release(static_cast<GeometryImpl *>(p)); });
    tt::UnwindUndo tile_u((void *)nullptr, draw_slot_tile_undo, /*at_end=*/true);
    RTL;
    r->draw_geometry_locked(g, b, w, s, gi_u, tile_u);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_fill_geometry(RT *r, ID2D1Geometry *g, ID2D1Brush *b, ID2D1Brush *opacity)
{
    ComPin pin(r->self);
    auto bp_ = rt_pin_brush(b);
    auto op_ = rt_pin_brush(opacity);
    tt::UnwindUndo gi_u((void *)nullptr, [](void *p) { if (p) geometry_release(static_cast<GeometryImpl *>(p)); });
    tt::UnwindUndo tile_u((void *)nullptr, draw_slot_tile_undo, /*at_end=*/true);
    RTL;
    r->fill_geometry_locked(g, b, bp_.get(), opacity, gi_u, tile_u);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_fill_mesh(RT *r, tt::IUnknown *mesh, ID2D1Brush *b)
{
    ComPin pin(r->self);
    auto mp_ = live_pin<tt::IUnknown>(mesh, ObjKind::Mesh);
    auto bp_ = rt_pin_brush(b);
    RTL;
    r->fill_mesh_locked(mesh, b);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_fill_opacity_mask(RT *r, ID2D1Bitmap *mask, ID2D1Brush *b, UINT32 content, const D2D1_RECT_F *dst, const D2D1_RECT_F *src)
{
    D2D1_RECT_F dv, sv;
    if (!rt_probe_opt(dst, dv, dst) || !rt_probe_opt(src, sv, src)) { RTL; r->set_error(E_INVALIDARG); return; }
    ComPin pin(r->self);
    auto bp_ = rt_pin_brush(b);
    RTL;
    if (content > 2) { r->set_error(E_INVALIDARG); return; }
    if (__builtin_expect(r->list != nullptr, 0)) { r->record_opacity_mask(mask, b, dst, src); return; }
    r->fill_opacity_mask(mask, b, dst, src);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_draw_bitmap(RT *r, ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT opacity, UINT32 interp, const D2D1_RECT_F *src)
{
    D2D1_RECT_F dv, sv;
    if (!rt_probe_opt(dst, dv, dst) || !rt_probe_opt(src, sv, src)) { RTL; r->set_error(E_INVALIDARG); return; }
    ComPin pin(r->self);
    RTL;
    if (interp > 1) { r->set_error(E_INVALIDARG); return; }
    if (__builtin_expect(r->list != nullptr, 0)) { r->record_bitmap(bmp, dst, opacity, interp, src); return; }
    r->draw_bitmap(bmp, dst, opacity, interp == 1, src);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_draw_text(RT *r, tt::IUnknown *self, const WCHAR *s, UINT32 n, IDWriteTextFormat *fmt, const D2D1_RECT_F *rect, ID2D1Brush *b, UINT32 options)
{
    tt::CallRefs self_ref;
    self->AddRef();
    self_ref.hold(self);
    auto bp_ = rt_pin_brush(b);
    r->draw_text(s, n, fmt, rect, b, options);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_draw_text_layout(RT *r, tt::IUnknown *self, D2D1_POINT_2F origin, IDWriteTextLayout *layout, ID2D1Brush *b, UINT32 options)
{
    tt::CallRefs self_ref;
    self->AddRef();
    self_ref.hold(self);
    auto bp_ = rt_pin_brush(b);
    r->draw_text_layout(origin, layout, b, options);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_draw_glyph_run(RT *r, tt::IUnknown *self, D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *b, UINT32 measuring)
{
    DWRITE_GLYPH_RUN rv;
    const DWRITE_GLYPH_RUN *rp = nullptr;
    if (run) {
        if (!tt_probe_peek_copy(&rv, run, sizeof rv)) { RTL; r->set_error(E_INVALIDARG); return; }
        if (rv.fontFace && !tt_probe_com_slots(rv.fontFace, { 8, 10, 14 }, true)) { RTL; r->set_error(E_INVALIDARG); return; }
        rp = &rv;
    }
    tt::CallRefs self_ref;
    self->AddRef();
    self_ref.hold(self);
    auto bp_ = rt_pin_brush(b);
    RTL;
    r->draw_glyphs(origin, rp, nullptr, b, measuring);
}

/* params may be the program's object: ComBox pins atomically under FLock; AddRef/Release run off-lock under AppCall
 * (FUnlock also drops nested FLock when called from CommandList replay inside DrawImage). */
static void WINAPI __attribute__((noinline, cold)) rt_set_text_rendering_params_slow(RT *r, IDWriteRenderingParams *p)
{
    ComPin pin(r->self);
    tt::ComBox<IDWriteRenderingParams> next, old;
    if (p) { FUnlock u(r->factory); next = tt::ComBox<IDWriteRenderingParams>::retain(p); }
    { RTL; old = std::move(r->params); r->params = std::move(next); }
    if (old) { FUnlock u(r->factory); old.reset(); }
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_set_text_rendering_params(RT *r, IDWriteRenderingParams *p)
{
    if (!p) {
        RTL;
        if (__builtin_expect(!r->params.get(), 1)) return;
    }
    rt_set_text_rendering_params_slow(r, p);
}

static void WINAPI __attribute__((noinline, cold)) rt_get_text_rendering_params_slow(RT *r, IDWriteRenderingParams **p)
{
    ComPin pin(r->self);
    IDWriteRenderingParams *raw = nullptr;
    bool addref_ok = false;
    {
        RenderingParamsPin rp_pin(r->factory);
        { RTL; rp_pin.pin_from(r->params); }
        raw = rp_pin.get();
        if (raw) {
            FUnlock u(r->factory);
            addref_ok = tt::com_addref_safe(raw);
            if (!addref_ok) raw = nullptr;
        }
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(p), raw) && addref_ok) {
        FUnlock u(r->factory);
        tt::com_release_safe(raw);
    }
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_get_text_rendering_params(RT *r, IDWriteRenderingParams **p)
{
    if (!p) return;
    bool has = false;
    { RTL; has = r->params.get() != nullptr; }
    if (__builtin_expect(!has, 1)) {
        (void)tt::com_clear(p);
        return;
    }
    rt_get_text_rendering_params_slow(r, p);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_push_layer(RT *r, const D2D1_LAYER_PARAMETERS *p, ID2D1Layer *layer)
{
    if (!p || !tt_mem_readable(p, sizeof(*p))) { RTL; r->set_error(E_INVALIDARG); return; }
    D2D1_LAYER_PARAMETERS q = *p;
    q.layerOptions = 0;   /* D2D1_LAYER_OPTIONS (ClearType) is not D2D1_LAYER_OPTIONS1 */
    ComPin pin(r->self);
    auto op_ = rt_pin_brush(q.opacityBrush);
    RTL;
    r->push_layer(&q, layer);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_pop_layer(RT *r)
{
    ComPin pin(r->self);
    RTL;
    r->pop_layer();
}

extern SubmitBatch *g_d2d_retired_batches;
[[gnu::noinline]] void WINAPI d2d_drain_retired_batches_slow();
static inline void d2d_drain_retired_batches()
{
    if (__builtin_expect(__atomic_load_n(&g_d2d_retired_batches, __ATOMIC_ACQUIRE) != nullptr, 0))
        d2d_drain_retired_batches_slow();
}

static HRESULT WINAPI TT_NOSP __attribute__((noinline)) rt_flush(RT *r, D2D1_TAG *t1, D2D1_TAG *t2)
{
    if ((t1 && !tt_mem_writable(t1, sizeof *t1)) || (t2 && !tt_mem_writable(t2, sizeof *t2))) return E_POINTER;
    ComPin pin(r->self);
    d2d_drain_retired_batches();
    D2D1_TAG a = 0, b = 0;
    HRESULT hr;
    { RTL; hr = r->flush(&a, &b); }
    if (t1 && !tt_poke_copy(t1, &a, sizeof a)) return E_POINTER;
    if (t2 && !tt_poke_copy(t2, &b, sizeof b)) return E_POINTER;
    return hr;
}

static void WINAPI __attribute__((noinline, cold)) rt_save_drawing_state_params(RT *r, StateBlock *s)
{
    tt::ComBox<IDWriteRenderingParams> old;
    {
        RTL;
        s->d = { r->aa, r->text_aa, r->tag1, r->tag2, r->xf, r->blend, r->unit };
        old = std::move(s->params);
        s->params = r->params;
    }
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_save_drawing_state(RT *r, ID2D1DrawingStateBlock *b)
{
    auto s = state_block_of(b);
    if (!s) return;
    bool need_params = false;
    {
        RTL;
        if (__builtin_expect(s->params.get() != nullptr || r->params.get() != nullptr, 0)) need_params = true;
        else s->d = { r->aa, r->text_aa, r->tag1, r->tag2, r->xf, r->blend, r->unit };
    }
    if (__builtin_expect(need_params, 0)) rt_save_drawing_state_params(r, s.get());
}

static void WINAPI __attribute__((noinline, cold)) rt_restore_drawing_state_params(RT *r, StateBlock *s)
{
    tt::ComBox<IDWriteRenderingParams> old;
    {
        RTL;
        r->aa = s->d.antialiasMode; r->text_aa = s->d.textAntialiasMode; r->tag1 = s->d.tag1; r->tag2 = s->d.tag2;
        r->xf = s->d.transform; r->blend = s->d.primitiveBlend <= 4 ? s->d.primitiveBlend : 0; r->unit = s->d.unitMode;
        old = std::move(r->params);
        r->params = s->params;
    }
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_restore_drawing_state(RT *r, ID2D1DrawingStateBlock *b)
{
    auto s = state_block_of(b);
    if (!s) return;
    bool need_params = false;
    {
        RTL;
        if (__builtin_expect(s->params.get() != nullptr || r->params.get() != nullptr, 0)) need_params = true;
        else {
            r->aa = s->d.antialiasMode; r->text_aa = s->d.textAntialiasMode; r->tag1 = s->d.tag1; r->tag2 = s->d.tag2;
            r->xf = s->d.transform; r->blend = s->d.primitiveBlend <= 4 ? s->d.primitiveBlend : 0; r->unit = s->d.unitMode;
        }
    }
    if (__builtin_expect(need_params, 0)) rt_restore_drawing_state_params(r, s.get());
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_clear(RT *r, const D2D1_COLOR_F *c)
{
    D2D1_COLOR_F v;
    if (!rt_probe_opt(c, v, c)) { RTL; r->set_error(E_INVALIDARG); return; }
    ComPin pin(r->self);
    RTL;
    r->clear(c);
}

static void WINAPI TT_NOSP __attribute__((noinline)) rt_begin_draw(RT *r)
{
    ComPin pin(r->self);
    d2d_drain_retired_batches();
    RTL;
    r->begin_draw();
}

static void rt_draw_unwind(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *rt = static_cast<RT *>(p);
    FLock l(rt->factory);
    __atomic_store_n(&rt->drawing, false, __ATOMIC_RELEASE);
}
static void rt_draw_end_unwind(void *p)
{
    if (!p || !tt_unwind_ending) return;
    auto *rt = static_cast<RT *>(p);
    __atomic_store_n(&rt->drawing, false, __ATOMIC_RELEASE);
}

static HRESULT WINAPI TT_NOSP __attribute__((noinline)) rt_end_draw(RT *r, D2D1_TAG *t1, D2D1_TAG *t2)
{
    if ((t1 && !tt_mem_writable(t1, sizeof *t1)) || (t2 && !tt_mem_writable(t2, sizeof *t2))) return E_POINTER;
    tt::UnwindUndo draw_end_u(nullptr, rt_draw_end_unwind, /*at_end=*/true);
    ComPin pin(r->self);
    d2d_drain_retired_batches();
    tt::UnwindUndo draw_u(nullptr, rt_draw_unwind);
    D2D1_TAG a = 0, b = 0;
    HRESULT hr;
    { RTL; hr = r->end_draw(&a, &b, draw_u, draw_end_u); }
    if (t1 && !tt_poke_copy(t1, &a, sizeof a)) return E_POINTER;
    if (t2 && !tt_poke_copy(t2, &b, sizeof b)) return E_POINTER;
    return hr;
}

template <class I> struct RTFront : I {
    RT *r = nullptr;
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override { rt_get_factory(r, f); }
    HRESULT WINAPI TT_NOSP CreateBitmap(D2D1_SIZE_U size, const void *data, UINT32 pitch, const D2D1_BITMAP_PROPERTIES *props, ID2D1Bitmap **out) override
    { return rt_create_bitmap_pub(r, size, data, pitch, props, out); }
    HRESULT WINAPI TT_NOSP CreateBitmapFromWicBitmap(IWICBitmapSource_ *src, const D2D1_BITMAP_PROPERTIES *props, ID2D1Bitmap **out) override
    { return rt_create_bitmap_from_wic(r, src, props, out); }
    HRESULT WINAPI TT_NOSP CreateSharedBitmap(const GUID &iid, void *data, const D2D1_BITMAP_PROPERTIES *props, ID2D1Bitmap **out) override
    { return rt_create_shared_bitmap(r, iid, data, props, out); }
    HRESULT WINAPI TT_NOSP CreateBitmapBrush(ID2D1Bitmap *b, const D2D1_BITMAP_BRUSH_PROPERTIES *bp, const D2D1_BRUSH_PROPERTIES *p, ID2D1BitmapBrush **out) override
    { return rt_create_bitmap_brush(r, b, bp, p, out); }
    HRESULT WINAPI TT_NOSP CreateSolidColorBrush(const D2D1_COLOR_F *c, const D2D1_BRUSH_PROPERTIES *p, ID2D1SolidColorBrush **out) override
    { return rt_create_solid_color_brush(r, c, p, out); }
    HRESULT WINAPI TT_NOSP CreateGradientStopCollection(const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 gamma, UINT32 extend, ID2D1GradientStopCollection **out) override
    { return rt_create_gradient_stop_collection(r, s, n, gamma, extend, out); }
    HRESULT WINAPI TT_NOSP CreateLinearGradientBrush(const D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES *lp, const D2D1_BRUSH_PROPERTIES *p, ID2D1GradientStopCollection *g, ID2D1LinearGradientBrush **out) override
    { return rt_create_linear_gradient_brush(r, lp, p, g, out); }
    HRESULT WINAPI TT_NOSP CreateRadialGradientBrush(const D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES *rp, const D2D1_BRUSH_PROPERTIES *p, ID2D1GradientStopCollection *g, ID2D1RadialGradientBrush **out) override
    { return rt_create_radial_gradient_brush(r, rp, p, g, out); }
    HRESULT WINAPI TT_NOSP CreateCompatibleRenderTarget(const D2D1_SIZE_F *size, const D2D1_SIZE_U *px, const D2D1_PIXEL_FORMAT *fmt, UINT32 options, tt::IUnknown **out) override
    { return rt_create_compatible_rt(r, size, px, fmt, options, out); }
    HRESULT WINAPI TT_NOSP CreateLayer(const D2D1_SIZE_F *size, ID2D1Layer **out) override
    { return rt_create_layer(r, size, out); }
    HRESULT WINAPI TT_NOSP CreateMesh(tt::IUnknown **out) override { return rt_create_mesh(r, out); }
    void WINAPI TT_NOSP DrawLine(D2D1_POINT_2F p0, D2D1_POINT_2F p1, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) override
    { rt_draw_line(r, p0, p1, b, w, s); }
    void WINAPI TT_NOSP DrawRectangle(const D2D1_RECT_F *rc, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) override
    { rt_draw_rect(r, rc, b, w, s); }
    void WINAPI TT_NOSP FillRectangle(const D2D1_RECT_F *rc, ID2D1Brush *b) override
    { rt_fill_rect(r, rc, b); }
    void WINAPI TT_NOSP DrawRoundedRectangle(const D2D1_ROUNDED_RECT *rr, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) override
    { rt_draw_rounded_rect(r, rr, b, w, s); }
    void WINAPI TT_NOSP FillRoundedRectangle(const D2D1_ROUNDED_RECT *rr, ID2D1Brush *b) override
    { rt_fill_rounded_rect(r, rr, b); }
    void WINAPI TT_NOSP DrawEllipse(const D2D1_ELLIPSE *e, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) override
    { rt_draw_ellipse(r, e, b, w, s); }
    void WINAPI TT_NOSP FillEllipse(const D2D1_ELLIPSE *e, ID2D1Brush *b) override
    { rt_fill_ellipse(r, e, b); }
    void WINAPI TT_NOSP DrawGeometry(ID2D1Geometry *g, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *s) override
    { rt_draw_geometry(r, g, b, w, s); }
    void WINAPI TT_NOSP FillGeometry(ID2D1Geometry *g, ID2D1Brush *b, ID2D1Brush *opacity) override
    { rt_fill_geometry(r, g, b, opacity); }
    void WINAPI TT_NOSP FillMesh(tt::IUnknown *mesh, ID2D1Brush *b) override
    { rt_fill_mesh(r, mesh, b); }
    void WINAPI TT_NOSP FillOpacityMask(ID2D1Bitmap *mask, ID2D1Brush *b, UINT32 content, const D2D1_RECT_F *dst, const D2D1_RECT_F *src) override
    { rt_fill_opacity_mask(r, mask, b, content, dst, src); }
    void WINAPI TT_NOSP DrawBitmap(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT opacity, UINT32 interp, const D2D1_RECT_F *src) override
    { rt_draw_bitmap(r, bmp, dst, opacity, interp, src); }
    void WINAPI TT_NOSP DrawText(const WCHAR *s, UINT32 n, IDWriteTextFormat *fmt, const D2D1_RECT_F *rect, ID2D1Brush *b, UINT32 options, UINT32) override
    { rt_draw_text(r, static_cast<tt::IUnknown *>(this), s, n, fmt, rect, b, options); }
    void WINAPI TT_NOSP DrawTextLayout(D2D1_POINT_2F origin, IDWriteTextLayout *layout, ID2D1Brush *b, UINT32 options) override
    { rt_draw_text_layout(r, static_cast<tt::IUnknown *>(this), origin, layout, b, options); }
    void WINAPI TT_NOSP DrawGlyphRun(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *b, UINT32 measuring) override
    { rt_draw_glyph_run(r, static_cast<tt::IUnknown *>(this), origin, run, b, measuring); }
    void WINAPI TT_NOSP SetTransform(const D2D1_MATRIX_3X2_F *m) override { rt_set_transform(r, m); }
    void WINAPI TT_NOSP GetTransform(D2D1_MATRIX_3X2_F *m) override { rt_get_transform(r, m); }
    void WINAPI TT_NOSP SetAntialiasMode(UINT32 m) override { RTL; if (m <= 1) r->aa = m; }
    UINT32 WINAPI TT_NOSP GetAntialiasMode() override { return r->aa; }
    void WINAPI TT_NOSP SetTextAntialiasMode(UINT32 m) override { RTL; if (m <= 3) r->text_aa = m; }
    UINT32 WINAPI TT_NOSP GetTextAntialiasMode() override { return r->text_aa; }
    void WINAPI TT_NOSP SetTextRenderingParams(IDWriteRenderingParams *p) override { rt_set_text_rendering_params(r, p); }
    void WINAPI TT_NOSP GetTextRenderingParams(IDWriteRenderingParams **p) override { rt_get_text_rendering_params(r, p); }
    void WINAPI TT_NOSP SetTags(D2D1_TAG t1, D2D1_TAG t2) override { RTL; r->tag1 = t1; r->tag2 = t2; }
    void WINAPI TT_NOSP GetTags(D2D1_TAG *t1, D2D1_TAG *t2) override { rt_get_tags(r, t1, t2); }
    void WINAPI TT_NOSP PushLayer(const D2D1_LAYER_PARAMETERS *p, ID2D1Layer *layer) override { rt_push_layer(r, p, layer); }
    void WINAPI TT_NOSP PopLayer() override { rt_pop_layer(r); }
    HRESULT WINAPI TT_NOSP Flush(D2D1_TAG *t1, D2D1_TAG *t2) override { return rt_flush(r, t1, t2); }
    void WINAPI TT_NOSP SaveDrawingState(ID2D1DrawingStateBlock *b) override { rt_save_drawing_state(r, b); }
    void WINAPI TT_NOSP RestoreDrawingState(ID2D1DrawingStateBlock *b) override { rt_restore_drawing_state(r, b); }
    void WINAPI TT_NOSP PushAxisAlignedClip(const D2D1_RECT_F *rc, UINT32 mode) override { rt_push_clip(r, rc, mode); }
    void WINAPI TT_NOSP PopAxisAlignedClip() override { rt_pop_clip(r); }
    void WINAPI TT_NOSP Clear(const D2D1_COLOR_F *c) override { rt_clear(r, c); }
    void WINAPI TT_NOSP BeginDraw() override { rt_begin_draw(r); }
    HRESULT WINAPI TT_NOSP EndDraw(D2D1_TAG *t1, D2D1_TAG *t2) override { return rt_end_draw(r, t1, t2); }
    D2D1_PIXEL_FORMAT *WINAPI TT_NOSP GetPixelFormat(D2D1_PIXEL_FORMAT *ret) override { return rt_get_pixel_format(r, ret); }
    void WINAPI TT_NOSP SetDpi(FLOAT x, FLOAT y) override { rt_set_dpi(r, x, y); }
    void WINAPI TT_NOSP GetDpi(FLOAT *x, FLOAT *y) override { rt_get_dpi(r, x, y); }
    D2D1_SIZE_F *WINAPI TT_NOSP GetSize(D2D1_SIZE_F *ret) override { return rt_get_size(r, ret); }
    D2D1_SIZE_U *WINAPI TT_NOSP GetPixelSize(D2D1_SIZE_U *ret) override { return rt_get_pixel_size(r, ret); }
    UINT32 WINAPI TT_NOSP GetMaximumBitmapSize() override { return MAX_BITMAP; }
    BOOL WINAPI TT_NOSP IsSupported(const D2D1_RENDER_TARGET_PROPERTIES *p) override { return rt_is_supported(r, p); }
};

/* ---- ID2D1DeviceContext and its versions 1..6 ---- */
/* the context an effect is drawn on (src/d2d1_effect_render.cpp) */
struct ContextHost final : EffectHost {
    RT *r;
    explicit ContextHost(RT *rt) : EffectHost(rt->dev, rt->dpix, rt->dpiy, rt->unit == D2D1_UNIT_MODE_PIXELS), r(rt)
    { linear = r->target && fmt_linear(r->target->pf.format); pool = &r->effects; }
    bool is_target(const Bitmap *b) const override { return r->bound_as_target(b, true); }
    HRESULT leaf(ID2D1Image *img, Bitmap *dst, double x, double y, double kx, double ky) override;
};
struct DCFront : RTFront<ID2D1DeviceContext7> {
    HRESULT WINAPI CreateBitmap1(D2D1_SIZE_U size, const void *data, UINT32 pitch, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out) override;
    HRESULT WINAPI CreateBitmapFromWicBitmap1(IWICBitmapSource_ *src, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out) override;
    HRESULT WINAPI CreateColorContext(UINT32 space, const BYTE *profile, UINT32 n, ID2D1ColorContext **out) override;
    HRESULT WINAPI CreateColorContextFromFilename(const WCHAR *name, ID2D1ColorContext **out) override;
    HRESULT WINAPI CreateColorContextFromWicColorContext(IWICColorContext_ *wic, ID2D1ColorContext **out) override;
    HRESULT WINAPI CreateBitmapFromDxgiSurface(tt::IUnknown *surface, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out) override;
    HRESULT WINAPI CreateEffect(const GUID &clsid, tt::IUnknown **out) override;
    HRESULT WINAPI CreateGradientStopCollection1(const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 pre, UINT32 post, UINT32 precision, UINT32 extend, UINT32 interp, ID2D1GradientStopCollection1 **out) override;
    HRESULT WINAPI CreateImageBrush(ID2D1Image *img, const D2D1_IMAGE_BRUSH_PROPERTIES *ip, const D2D1_BRUSH_PROPERTIES *p, ID2D1ImageBrush **out) override;
    HRESULT WINAPI CreateBitmapBrush1(ID2D1Bitmap *b, const D2D1_BITMAP_BRUSH_PROPERTIES1 *bp, const D2D1_BRUSH_PROPERTIES *p, ID2D1BitmapBrush1 **out) override;
    HRESULT WINAPI CreateCommandList(ID2D1CommandList **out) override;
    BOOL WINAPI IsDxgiFormatSupported(UINT32 f) override;
    BOOL WINAPI IsBufferPrecisionSupported(UINT32 p) override;
    void list_bases(const Mat &world, Mat out[2]);
    void play_list(CommandList *l, D2D1_POINT_2F o, const D2D1_RECT_F *rect, UINT32 composite);
    HRESULT image_bounds(CommandList *l, const Mat &world, D2D1_RECT_F *out);
    HRESULT WINAPI GetImageLocalBounds(ID2D1Image *img, D2D1_RECT_F *out) override;
    HRESULT WINAPI GetImageWorldBounds(ID2D1Image *img, D2D1_RECT_F *out) override;
    HRESULT WINAPI GetGlyphRunWorldBounds(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, UINT32, D2D1_RECT_F *out) override;
    void WINAPI TT_NOSP GetDevice(ID2D1Device **d) override;
    void WINAPI SetTarget(ID2D1Image *img) override;
    void WINAPI TT_NOSP GetTarget(ID2D1Image **img) override;
    void WINAPI TT_NOSP SetRenderingControls(const D2D1_RENDERING_CONTROLS *c) override;
    void WINAPI TT_NOSP GetRenderingControls(D2D1_RENDERING_CONTROLS *c) override;
    void WINAPI TT_NOSP SetPrimitiveBlend(UINT32 b) override;
    UINT32 WINAPI TT_NOSP GetPrimitiveBlend() override;
    void WINAPI TT_NOSP SetUnitMode(UINT32 m) override;
    UINT32 WINAPI TT_NOSP GetUnitMode() override;
    void WINAPI DrawGlyphRun1(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, ID2D1Brush *b, UINT32 measuring) override;
    void WINAPI DrawImage(ID2D1Image *img, const D2D1_POINT_2F *offset, const D2D1_RECT_F *rect, UINT32 interp, UINT32 composite) override;
    void draw_effect(Effect *e, D2D1_POINT_2F o, const D2D1_RECT_F *rect, UINT32 interp, UINT32 composite);
    void as_image(const Mat &world, const D2D1_RECT_F *rect, const D2D1_RECT_F *bounds, bool layer, UINT32 composite, void (*draw)(void *), void *ctx);
    HRESULT create_realization(ID2D1Geometry *g, bool stroked, float w, ID2D1StrokeStyle *s, ID2D1GeometryRealization **out);
    HRESULT WINAPI CreateFilledGeometryRealization(ID2D1Geometry *g, FLOAT, ID2D1GeometryRealization **out) override;
    HRESULT WINAPI CreateStrokedGeometryRealization(ID2D1Geometry *g, FLOAT, FLOAT w, ID2D1StrokeStyle *s, ID2D1GeometryRealization **out) override;
    void WINAPI DrawGeometryRealization(ID2D1GeometryRealization *gr, ID2D1Brush *b) override;
    void WINAPI DrawGdiMetafile(tt::IUnknown *mf, const D2D1_POINT_2F *offset) override;
    void WINAPI DrawBitmap1(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT opacity, UINT32 interp, const D2D1_RECT_F *src, const D2D1_MATRIX_4X4_F *persp) override;
    void WINAPI PushLayer1(const D2D1_LAYER_PARAMETERS *p, ID2D1Layer *layer) override;
    HRESULT WINAPI InvalidateEffectInputRectangle(tt::IUnknown *o, UINT32 i, const D2D1_RECT_F *rect) override;
    HRESULT WINAPI GetEffectInvalidRectangleCount(tt::IUnknown *o, UINT32 *n) override;
    HRESULT WINAPI GetEffectInvalidRectangles(tt::IUnknown *o, D2D1_RECT_F *out, UINT32 n) override;
    HRESULT WINAPI GetEffectRequiredInputRectangles(tt::IUnknown *o, const D2D1_RECT_F *rect, const void *in, D2D1_RECT_F *out, UINT32 n) override;
    void WINAPI FillOpacityMask1(ID2D1Bitmap *mask, ID2D1Brush *b, const D2D1_RECT_F *dst, const D2D1_RECT_F *src) override;
    WINAPI void not_ours();
    WINAPI bool check_svg_style_slow(tt::IUnknown *svg_style);
    HRESULT WINAPI CreateInk(const void *start, tt::IUnknown **out) override;
    HRESULT WINAPI CreateInkStyle(const void *props, tt::IUnknown **out) override;
    HRESULT WINAPI CreateGradientMesh(const void *patches, UINT32 n, tt::IUnknown **out) override;
    HRESULT WINAPI CreateImageSourceFromWic(IWICBitmapSource_ *src, UINT32 options, UINT32 alpha, tt::IUnknown **out) override;
    HRESULT WINAPI CreateLookupTable3D(UINT32 precision, const UINT32 *extents, const BYTE *data, UINT32 data_count, const UINT32 *strides, tt::IUnknown **out) override;
    HRESULT WINAPI CreateImageSourceFromDxgi(tt::IUnknown **surfaces, UINT32 n, UINT32 space, UINT32 options, tt::IUnknown **out) override;
    HRESULT WINAPI GetGradientMeshWorldBounds(tt::IUnknown *mesh, D2D1_RECT_F *bounds) override;
    void WINAPI DrawInk(tt::IUnknown *ink, ID2D1Brush *b, tt::IUnknown *style) override;
    void WINAPI DrawGradientMesh(tt::IUnknown *mesh) override;
    void WINAPI DrawGdiMetafile1(tt::IUnknown *mf, const D2D1_RECT_F *dst, const D2D1_RECT_F *src) override;
    HRESULT WINAPI CreateTransformedImageSource(tt::IUnknown *src, const void *props, tt::IUnknown **out) override;
    HRESULT WINAPI CreateSpriteBatch(tt::IUnknown **out) override;
    void WINAPI DrawSpriteBatch(tt::IUnknown *batch, UINT32 start, UINT32 n, ID2D1Bitmap *bmp, UINT32 interp, UINT32 options) override;
    HRESULT WINAPI CreateSvgGlyphStyle(tt::IUnknown **out) override;
    void WINAPI DrawText2(const WCHAR *s, UINT32 n, IDWriteTextFormat *fmt, const D2D1_RECT_F *rect, ID2D1Brush *b, tt::IUnknown *svg_style, UINT32, UINT32 options, UINT32 measuring) override;
    void WINAPI DrawTextLayout2(D2D1_POINT_2F origin, IDWriteTextLayout *layout, ID2D1Brush *b, tt::IUnknown *svg_style, UINT32, UINT32 options) override;
    static HRESULT query_glyph_image_data(IDWriteFontFace *face, UINT16 glyph, UINT32 ppem, UINT32 format,
                                          GlyphImageData_ *out_data, void **out_ctx, tt::IUnknown **out_ff4);
    static void release_glyph_image_data(tt::IUnknown *ff4, void *ctx);
    void WINAPI DrawColorBitmapGlyphRun(UINT32 format, D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, UINT32 measuring, UINT32 snap) override;
    void WINAPI DrawSvgGlyphRun(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *b, tt::IUnknown *svg_style, UINT32 palette, UINT32 measuring) override;
    HRESULT WINAPI GetColorBitmapGlyphImage(UINT32 format, D2D1_POINT_2F origin, IDWriteFontFace *face, FLOAT em, UINT16 glyph, BOOL sideways,
                                            const D2D1_MATRIX_3X2_F *world, FLOAT dpix, FLOAT dpiy, D2D1_MATRIX_3X2_F *glyph_xf, ID2D1Image **out) override;
    HRESULT WINAPI GetSvgGlyphImage(D2D1_POINT_2F origin, IDWriteFontFace *face, FLOAT em, UINT16 glyph, BOOL sideways, const D2D1_MATRIX_3X2_F *world,
                                    ID2D1Brush *b, tt::IUnknown *svg_style, UINT32 palette, D2D1_MATRIX_3X2_F *glyph_xf, ID2D1CommandList **out) override;
    HRESULT WINAPI CreateSvgDocument(tt::IUnknown *xml, D2D1_SIZE_F viewport, tt::IUnknown **out) override;
    void WINAPI DrawSvgDocument(tt::IUnknown *doc) override;
    HRESULT WINAPI CreateColorContextFromDxgiColorSpace(UINT32 space, ID2D1ColorContext1 **out) override;
    HRESULT WINAPI CreateColorContextFromSimpleColorProfile(const D2D1_SIMPLE_COLOR_PROFILE *p, ID2D1ColorContext1 **out) override;
    void WINAPI BlendImage(ID2D1Image *img, UINT32 mode, const D2D1_POINT_2F *offset, const D2D1_RECT_F *rect, UINT32 interp) override;
    UINT32 WINAPI GetPaintFeatureLevel() override;
    void WINAPI DrawPaintGlyphRun(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *brush, UINT32, UINT32 measuring) override;
    void WINAPI DrawGlyphRunWithColorSupport(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc,
                                             ID2D1Brush *brush, tt::IUnknown *svg_style, UINT32, UINT32 measuring, UINT32 snap) override;
};

template <class F> static inline void dc_as_image(DCFront *dc, const Mat &world, const D2D1_RECT_F *rect, const D2D1_RECT_F *bounds, bool layer, UINT32 composite, F &&fn)
{
    dc->as_image(world, rect, bounds, layer, composite, [](void *p) { (*static_cast<std::remove_reference_t<F> *>(p))(); }, &fn);
}

HRESULT WINAPI DCFront::CreateBitmap1(D2D1_SIZE_U size, const void *data, UINT32 pitch, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_BITMAP_PROPERTIES1 p;
    if (!props || !tt_probe_peek_copy(&p, props, sizeof p)) return E_INVALIDARG;
    if (p.pixelFormat.format != DXGI_FORMAT_UNKNOWN_ && p.pixelFormat.alphaMode == D2D1_ALPHA_MODE_UNKNOWN)
        return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    float def_dx, def_dy;
    D2D1_PIXEL_FORMAT pf = p.pixelFormat;
    { RTL; def_dx = r->dpix; def_dy = r->dpiy; if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = r->pf.format; }
    float dx, dy;
    if (!dpi_pair(p.dpiX, p.dpiY, &dx, &dy, def_dx, def_dy)) return E_INVALIDARG;
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = pf.format == DXGI_FORMAT_B8G8R8X8_UNORM_ ? D2D1_ALPHA_MODE_IGNORE : D2D1_ALPHA_MODE_PREMULTIPLIED;
    if (!probe_bitmap_data(size, data, pitch, pf)) return E_INVALIDARG;
    ComPin pin(r->self);
    ID2D1Bitmap1 *bm = nullptr;
    HRESULT hr;
    { RTL; hr = rt_create_bitmap(r, size, data, pitch, pf, dx, dy, p.bitmapOptions, (Bitmap **)&bm); }
    hr = bitmap_color(hr, &p, &bm);
    if (FAILED(hr)) { if (bm) bm->Release(); return hr; }
    return tt::com_publish_owned(out, bm);
}
HRESULT WINAPI DCFront::CreateBitmapFromWicBitmap1(IWICBitmapSource_ *src, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_BITMAP_PROPERTIES1 p = {};
    if (props && !tt_probe_peek_copy(&p, props, sizeof p)) return E_INVALIDARG;
    float dx, dy;
    { RTL; dx = r->dpix; dy = r->dpiy; }
    if (props && !dpi_pair(p.dpiX, p.dpiY, &dx, &dy, dx, dy)) return E_INVALIDARG;
    ID2D1Bitmap1 *bm = nullptr;
    HRESULT hr = rt_bitmap_from_wic(r, src, props ? &p.pixelFormat : nullptr, dx, dy, props ? p.bitmapOptions : 0, (Bitmap **)&bm);
    hr = bitmap_color(hr, props ? &p : nullptr, &bm);
    if (FAILED(hr)) { if (bm) bm->Release(); return hr; }
    return tt::com_publish_owned(out, bm);
}
HRESULT WINAPI DCFront::CreateColorContext(UINT32 space, const BYTE *profile, UINT32 n, ID2D1ColorContext **out) { return color_context_create(r->factory, space, profile, n, out); }
HRESULT WINAPI DCFront::CreateColorContextFromFilename(const WCHAR *name, ID2D1ColorContext **out) { return color_context_from_file(r->factory, name, out); }
HRESULT WINAPI DCFront::CreateColorContextFromWicColorContext(IWICColorContext_ *wic, ID2D1ColorContext **out) { return color_context_from_wic(r->factory, wic, out); }
HRESULT WINAPI DCFront::CreateBitmapFromDxgiSurface(tt::IUnknown *surface, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_BITMAP_PROPERTIES1 pv = {};
    const D2D1_BITMAP_PROPERTIES1 *pp = nullptr;
    if (!rt_probe_opt(props, pv, pp)) return E_INVALIDARG;
    if (!probe_com_vtable(surface)) return E_INVALIDARG;
    if (pp && pp->pixelFormat.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    if (pp && (!std::isfinite(pp->dpiX) || !std::isfinite(pp->dpiY))) return E_INVALIDARG;
    ComPin pin(r->self);
    void *tex = nullptr;
    GUID iid_tex = IID_ID3D11Texture2D_;
    HRESULT qhr = d3d::qi(surface, iid_tex, &tex);
    if (FAILED(qhr) || !tex) return E_INVALIDARG;
    tt::UnwindUndo tex_undo(tex, safe_guest_rel);
    if (!tt_probe_com_iface(tex, 11, true)) { tex_undo.end(); safe_guest_rel(tex); return E_INVALIDARG; }
    void *d = d3d::device_of(tex);
    tt::UnwindUndo d_undo(d, safe_guest_rel);
    float dx = pp ? pp->dpiX : 96.0f, dy = pp ? pp->dpiY : 96.0f;
    ID2D1Bitmap1 *bm_out = nullptr;
    HRESULT hr;
    if (d != r->dev->dev) hr = D2DERR_WRONG_RESOURCE_DOMAIN;
    else {
        RTL;
        hr = bitmap_wrap(r->dev, tex, pp ? pp->pixelFormat : D2D1_PIXEL_FORMAT{ 0, 0 }, dx, dy, (Bitmap **)&bm_out);
    }
    tt::UnwindUndo bm_undo(bm_out, [](void *p) { if (p) ((Bitmap *)p)->Release(); });
    if (SUCCEEDED(hr) && pp) {
        UINT32 req = pp->bitmapOptions;
        d3d::TEX2D_DESC td = {};
        d3d::tex_desc(tex, &td);
        bool bad = (req & ~0xFu) != 0
            || ((req & D2D1_BITMAP_OPTIONS_TARGET) && !(td.BindFlags & d3d::BIND_RENDER_TARGET))
            || (!(req & D2D1_BITMAP_OPTIONS_CANNOT_DRAW) && !(td.BindFlags & d3d::BIND_SHADER_RESOURCE))
            || ((req & D2D1_BITMAP_OPTIONS_CPU_READ) && (!(req & D2D1_BITMAP_OPTIONS_CANNOT_DRAW) || (req & D2D1_BITMAP_OPTIONS_TARGET) || td.Usage != d3d::USAGE_STAGING || !(td.CPUAccessFlags & d3d::CPU_READ)))
            || ((req & D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE) && (!(req & D2D1_BITMAP_OPTIONS_TARGET) || !(td.MiscFlags & 0x200)));
        if (bad) {
            bm_undo.end();
            ((Bitmap *)bm_out)->Release(); bm_out = nullptr; hr = E_INVALIDARG;
        } else {
            auto *bm = (Bitmap *)bm_out;
            bm->options = req;
            if (!(req & D2D1_BITMAP_OPTIONS_TARGET) && bm->rtv) { d3d::release(bm->rtv); bm->rtv = nullptr; }
            if ((req & D2D1_BITMAP_OPTIONS_CANNOT_DRAW) && bm->srv) { d3d::release(bm->srv); bm->srv = nullptr; }
        }
    }
    d_undo.end();
    safe_guest_rel(d);
    tex_undo.end();
    safe_guest_rel(tex);
    bm_undo.end();
    hr = bitmap_color(hr, pp, &bm_out);
    if (FAILED(hr)) { if (bm_out) bm_out->Release(); return hr; }
    return tt::com_publish_owned(out, bm_out);
}
HRESULT WINAPI DCFront::CreateEffect(const GUID &clsid, tt::IUnknown **out)
{
    return effect_create(r->dev, clsid, out, r->vb_cache);
}
HRESULT WINAPI DCFront::CreateGradientStopCollection1(const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 pre, UINT32 post, UINT32 precision, UINT32 extend, UINT32 interp, ID2D1GradientStopCollection1 **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (pre > 2 || post > 2 || precision > 5 || interp > 1) return E_INVALIDARG;
    GradientStops *g;
    HRESULT hr = create_stops(r->factory, s, n, pre == 2 /* SCRGB: linear */ ? D2D1_GAMMA_1_0 : D2D1_GAMMA_2_2, extend, &g);
    if (FAILED(hr)) return hr;
    g->pre = pre; g->post = post; g->precision = precision; g->interp = interp;
    return tt::com_publish_owned(out, static_cast<ID2D1GradientStopCollection1 *>(g), g);
}
HRESULT WINAPI DCFront::CreateImageBrush(ID2D1Image *img, const D2D1_IMAGE_BRUSH_PROPERTIES *ip, const D2D1_BRUSH_PROPERTIES *p, ID2D1ImageBrush **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_IMAGE_BRUSH_PROPERTIES ipv;
    D2D1_BRUSH_PROPERTIES pv;
    const D2D1_IMAGE_BRUSH_PROPERTIES *ipp = nullptr;
    const D2D1_BRUSH_PROPERTIES *pp = nullptr;
    if (!ip || !rt_probe_opt(ip, ipv, ipp) || !rt_probe_opt(p, pv, pp)) return E_INVALIDARG;
    if (ipv.extendModeX > 2 || ipv.extendModeY > 2 || ipv.interpolationMode > 5 || (img && !is_image(img))) return E_INVALIDARG;
    auto *br = new (std::nothrow) ImageBrush(r->factory, img, ipv, pp);
    if (!br) return E_OUTOFMEMORY;
    br->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1ImageBrush *>(br), br);
}
HRESULT WINAPI DCFront::CreateBitmapBrush1(ID2D1Bitmap *b, const D2D1_BITMAP_BRUSH_PROPERTIES1 *bp, const D2D1_BRUSH_PROPERTIES *p, ID2D1BitmapBrush1 **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_BITMAP_BRUSH_PROPERTIES1 d = { 0, 0, 1 };
    const D2D1_BITMAP_BRUSH_PROPERTIES1 *bpv = nullptr;
    D2D1_BRUSH_PROPERTIES pv;
    const D2D1_BRUSH_PROPERTIES *pp = nullptr;
    if (!rt_probe_opt(bp, d, bpv) || !rt_probe_opt(p, pv, pp)) return E_INVALIDARG;
    if (d.extendModeX > 2 || d.extendModeY > 2 || d.interpolationMode > 5) return E_INVALIDARG;
    auto bm = bitmap_of(b);
    if (b && !bm) return E_INVALIDARG;
    if (bm && bm->dev->factory != r->factory) return D2DERR_WRONG_FACTORY;
    if (bm && bm->dev->dev != r->dev->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    auto *br = new (std::nothrow) BitmapBrush(r->factory, bm.get(), d.extendModeX, d.extendModeY, d.interpolationMode, pp);
    if (!br) return E_OUTOFMEMORY;
    br->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1BitmapBrush1 *>(br), br);
}
void d2d_drain_retired_play_states();
void d2d_drain_retired_bounds_states();

HRESULT WINAPI DCFront::CreateCommandList(ID2D1CommandList **out)
{
    d2d_drain_retired_batches();
    d2d_drain_retired_play_states();
    d2d_drain_retired_bounds_states();
    if (!tt::com_clear(out)) return E_POINTER;
    auto *cl = new (std::nothrow) CommandList(r->dev, r);
    if (!cl) return E_OUTOFMEMORY;
    cl->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1CommandList *>(cl), cl);
}
BOOL WINAPI DCFront::IsDxgiFormatSupported(UINT32 f)
{
    return f == DXGI_FORMAT_B8G8R8A8_UNORM_ || f == DXGI_FORMAT_R8G8B8A8_UNORM_ || f == DXGI_FORMAT_B8G8R8X8_UNORM_ || f == DXGI_FORMAT_A8_UNORM_ ||
           f == FMT_BGRA8_SRGB || f == FMT_RGBA8_SRGB || f == FMT_RGBA16F;
}
BOOL WINAPI DCFront::IsBufferPrecisionSupported(UINT32 p) { return p == 1 /* 8BPC_UNORM */ || p == 2 /* 8BPC_UNORM_SRGB */ || p == 4 /* 16BPC_FLOAT */; }
/* world: a command list's units to this context's; out[unit]: the same for coordinates of a unit mode
 * (the pixels of a list are those of the context it is drawn on) */
void DCFront::list_bases(const Mat &world, Mat out[2])
{
    float sx = r->dpix / 96, sy = r->dpiy / 96;
    Mat up = { sx, 0, 0, sy, 0, 0 }, down = { 1 / sx, 0, 0, 1 / sy, 0, 0 };
    bool px = r->unit == D2D1_UNIT_MODE_PIXELS;
    out[px] = world;
    out[!px] = px ? mul(mul(up, world), down) : mul(mul(down, world), up);
}
/* of the image under world, in this context's units */
HRESULT DCFront::image_bounds(CommandList *l, const Mat &world, D2D1_RECT_F *out)
{
    if (l->dev->factory != r->factory) return D2DERR_WRONG_FACTORY;   /* streaming it takes its factory's lock */
    float sx = r->dpix / 96, sy = r->dpiy / 96;
    bool px = r->unit == D2D1_UNIT_MODE_PIXELS;
    Mat up = { sx, 0, 0, sy, 0, 0 };
    HRESULT hr = list_bounds(l, px ? mul(up, world) : mul(world, up), r->dpix, r->dpiy, out);
    /* everything stays everything */
    auto unit = [px](float &v, float s) { if (!px && fabsf(v) < FLT_MAX) v /= s; };
    if (SUCCEEDED(hr)) { unit(out->left, sx); unit(out->top, sy); unit(out->right, sx); unit(out->bottom, sy); }
    return hr;
}
HRESULT WINAPI DCFront::GetImageLocalBounds(ID2D1Image *img, D2D1_RECT_F *out)
{
    d2d_drain_retired_batches();
    d2d_drain_retired_play_states();
    d2d_drain_retired_bounds_states();
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    if (is_custom_effect(img)) {
        ComPin pin(r->self);
        float dx, dy; bool px;
        { RTL; dx = r->dpix; dy = r->dpiy; px = r->unit != 0; }
        D2D1_RECT_F res{};
        HRESULT hr = custom_effect_bounds(EffectHost(r->dev, dx, dy, px), img, &res);
        if (SUCCEEDED(hr) && !tt_probe_poke_copy(out, &res, sizeof res)) hr = E_INVALIDARG;
        return hr;
    }
    D2D1_RECT_F res{};
    HRESULT hr;
    tt::CallRefs refs;
    CommandList *l = nullptr;
    Effect *e = nullptr;
    Bitmap *b = nullptr;
    if (auto lp = list_of(img)) { l = lp.get(); refs.hold(lp.ref_obj, pin_release_v); lp.detach(); }
    else if (auto ep = effect_of(img)) { e = ep.get(); refs.hold(ep.ref_obj, pin_release_v); ep.detach(); }
    else if (auto bp = bitmap_of(img, r->factory)) { b = bp.get(); refs.hold(bp.ref_obj, pin_release_v); bp.detach(); }
    {
        RTL;
        if (l) hr = image_bounds(l, IDENTITY, &res);
        else if (e) hr = effect_bounds(EffectHost(r->dev, r->dpix, r->dpiy, r->unit != 0), e, &res);
        else if (b) {
            if (b->dev->factory != r->factory) hr = D2DERR_WRONG_FACTORY;
            else if (b->dev->dev != r->dev->dev) hr = D2DERR_WRONG_RESOURCE_DOMAIN;
            else {
                res = r->unit == D2D1_UNIT_MODE_PIXELS ? D2D1_RECT_F{ 0, 0, (float)b->w, (float)b->h }
                                                       : D2D1_RECT_F{ 0, 0, b->w * 96.f / b->dpix, b->h * 96.f / b->dpiy };
                hr = S_OK;
            }
        } else hr = not_image(img, r->factory);
    }
    if (SUCCEEDED(hr) && !tt_probe_poke_copy(out, &res, sizeof res)) hr = E_INVALIDARG;
    return hr;
}
HRESULT WINAPI DCFront::GetImageWorldBounds(ID2D1Image *img, D2D1_RECT_F *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    if (is_custom_effect(img)) {
        ComPin pin(r->self);
        D2D1_RECT_F l{};
        HRESULT hr = GetImageLocalBounds(img, &l);
        if (FAILED(hr)) return hr;
        Mat xf;
        { RTL; xf = r->xf; }
        D2D1_RECT_F wb = bounds_of(xf, l);
        return tt_probe_poke_copy(out, &wb, sizeof wb) ? S_OK : E_INVALIDARG;
    }
    tt::CallRefs refs;
    CommandList *cl = nullptr;
    Effect *ef = nullptr;
    if (auto clp = list_of(img)) { cl = clp.get(); refs.hold(clp.ref_obj, pin_release_v); clp.detach(); }
    else if (auto efp = effect_of(img)) { ef = efp.get(); refs.hold(efp.ref_obj, pin_release_v); efp.detach(); }
    D2D1_RECT_F res{};
    HRESULT hr;
    if (cl) {
        RTL;
        hr = image_bounds(cl, r->xf, &res);
    } else {
        D2D1_RECT_F l{};
        hr = GetImageLocalBounds(img, &l);
        if (SUCCEEDED(hr)) {
            Mat xf;
            { RTL; xf = r->xf; }
            res = bounds_of(xf, l);
            if (ef) for (float *v : { &res.left, &res.top, &res.right, &res.bottom }) *v = std::clamp(*v, -2147483648.f, 2147483648.f);
        }
    }
    if (SUCCEEDED(hr) && !tt_probe_poke_copy(out, &res, sizeof res)) hr = E_INVALIDARG;
    return hr;
}
HRESULT WINAPI DCFront::GetGlyphRunWorldBounds(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, UINT32, D2D1_RECT_F *out)
{
    DWRITE_GLYPH_RUN gr;
    if (!run || !out || !tt_probe_peek_copy(&gr, run, sizeof gr) || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    if (!gr.fontFace || !tt_probe_com_slots(gr.fontFace, { 14 }, true)) return E_INVALIDARG;
    ComPin pin(r->self);
    PathSink *ps = path_sink_create();
    if (!ps) return E_OUTOFMEMORY;
    tt::UnwindUndo ps_undo(ps, [](void *p) { path_sink_release((PathSink *)p); });
    HRESULT hr;
    {
        tt::AppCall ac;
        hr = gr.fontFace->GetGlyphRunOutline(gr.fontEmSize, gr.glyphIndices, gr.glyphAdvances, gr.glyphOffsets,
                                             gr.glyphCount, gr.isSideways, gr.bidiLevel & 1, path_sink_iface(ps));
    }
    if (SUCCEEDED(hr)) {
        Mat xf;
        { RTL; xf = r->xf; }
        std::vector<Poly> polys;
        flatten(path_sink_path(ps), mul(Mat{ 1, 0, 0, 1, origin.x, origin.y }, xf), 0.1f, polys, false);
        D2D1_RECT_F b;
        poly_bounds(polys, &b);
        if (polys.empty()) b = { origin.x, origin.y, origin.x, origin.y };
        if (!tt_probe_poke_copy(out, &b, sizeof b)) hr = E_INVALIDARG;
    }
    ps_undo.end();
    path_sink_release(ps);
    return hr;
}
void WINAPI TT_NOSP DCFront::GetDevice(ID2D1Device **d)
{
    (void)tt::com_publish(d, static_cast<ID2D1Device *>(r->dev), r->dev);
}
void WINAPI DCFront::SetTarget(ID2D1Image *img)
{
    ComPin pin(r->self);
    Bitmap *old_target = nullptr;
    void *old_staging = nullptr;
    CommandList *old_list = nullptr;
    auto l = img ? list_of(img) : Pin<CommandList>{};
    auto b = (img && !l) ? bitmap_of(img) : Pin<Bitmap>{};
    {
        RTL;
        if (!img) {
            old_target = r->swap_target(nullptr, &old_staging);
            old_list = r->swap_list(nullptr);
        } else if (l) {
            if (l->dev->factory != r->factory) { r->set_error(D2DERR_WRONG_FACTORY); return; }
            bool usable = l->owner == r && !l->closed;   /* only its context records into a list, until it is closed */
            old_target = r->swap_target(nullptr, &old_staging);
            old_list = r->swap_list(usable ? l.get() : nullptr);
            r->pf = { DXGI_FORMAT_UNKNOWN_, D2D1_ALPHA_MODE_UNKNOWN };
            if (!usable) r->set_error(D2DERR_INVALID_TARGET);
        } else {
            if (!b) { r->set_error(E_INVALIDARG); return; }
            if (b->dev->factory != r->factory) { r->set_error(D2DERR_WRONG_FACTORY); return; }
            if (b->dev->dev != r->dev->dev) { r->set_error(D2DERR_WRONG_RESOURCE_DOMAIN); return; }
            if (!b->rtv) { r->set_error(D2DERR_INVALID_TARGET); return; }
            old_list = r->swap_list(nullptr);
            old_target = r->swap_target(b.get(), &old_staging);
            r->pf = b->pf;
            if (!r->drawing) r->leave();
        }
    }
    if (old_list || old_target || old_staging) {
        tt::UnwindUndo su(old_staging, d3d::rel_unwind);
        tt::UnwindUndo tu(old_target, [](void *p) { if (p) static_cast<Bitmap *>(p)->Release(); });
        if (old_list) old_list->Release();
        tu.end();
        if (old_target) old_target->Release();
        su.end();
        d3d::release(old_staging);
    }
}
void WINAPI TT_NOSP DCFront::GetTarget(ID2D1Image **img)
{
    if (!img) return;
    ID2D1Image *v;
    { RTL; v = r->list ? (ID2D1Image *)r->list : r->target; if (v) v->AddRef(); }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(img), v) && v) v->Release();
}
void WINAPI TT_NOSP DCFront::SetRenderingControls(const D2D1_RENDERING_CONTROLS *c)
{
    D2D1_RENDERING_CONTROLS v;
    if (!c || !tt_peek_copy(&v, c, sizeof v)) return;
    RTL;
    r->controls = v;
}
void WINAPI TT_NOSP DCFront::GetRenderingControls(D2D1_RENDERING_CONTROLS *c)
{
    if (!c || !tt_mem_writable(c, sizeof *c)) return;
    D2D1_RENDERING_CONTROLS v;
    { RTL; v = r->controls; }
    (void)tt_poke_copy(c, &v, sizeof v);
}
void WINAPI TT_NOSP DCFront::SetPrimitiveBlend(UINT32 b) { RTL; if (b <= 4) r->blend = b; }
UINT32 WINAPI TT_NOSP DCFront::GetPrimitiveBlend() { return r->blend; }
void WINAPI TT_NOSP DCFront::SetUnitMode(UINT32 m) { RTL; if (m <= 1) r->unit = m; }
UINT32 WINAPI TT_NOSP DCFront::GetUnitMode() { return r->unit; }
void WINAPI DCFront::DrawGlyphRun1(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, ID2D1Brush *b, UINT32 measuring)
{
    DWRITE_GLYPH_RUN rv;
    DWRITE_GLYPH_RUN_DESCRIPTION dv;
    const DWRITE_GLYPH_RUN *rp = nullptr;
    const DWRITE_GLYPH_RUN_DESCRIPTION *dp = nullptr;
    if (run) {
        if (!tt_probe_peek_copy(&rv, run, sizeof rv)) { RTL; r->set_error(E_INVALIDARG); return; }
        if (rv.fontFace && !tt_probe_com_slots(rv.fontFace, { 8, 10, 14 }, true)) { RTL; r->set_error(E_INVALIDARG); return; }
        rp = &rv;
    }
    if (desc) {
        if (!tt_probe_peek_copy(&dv, desc, sizeof dv)) { RTL; r->set_error(E_INVALIDARG); return; }
        dp = &dv;
    }
    tt::CallRefs self_ref;
    this->AddRef();
    self_ref.hold(static_cast<tt::IUnknown *>(this));
    auto bp_ = rt_pin_brush(b);
    RTL;
    r->draw_glyphs(origin, rp, dp, b, measuring);
}
void WINAPI DCFront::DrawImage(ID2D1Image *img, const D2D1_POINT_2F *offset, const D2D1_RECT_F *rect, UINT32 interp, UINT32 composite)
{
    d2d_drain_retired_batches();
    d2d_drain_retired_play_states();
    d2d_drain_retired_bounds_states();
    tt::CallRefs self_ref;
    this->AddRef();
    self_ref.hold(static_cast<tt::IUnknown *>(this));
    D2D1_POINT_2F off_v = { 0, 0 };
    D2D1_RECT_F rect_v = {};
    if (offset && !tt_peek_copy(&off_v, offset, sizeof off_v)) { RTL; r->set_error(E_INVALIDARG); return; }
    if (rect && !tt_peek_copy(&rect_v, rect, sizeof rect_v)) { RTL; r->set_error(E_INVALIDARG); return; }
    const D2D1_POINT_2F *poff = offset ? &off_v : nullptr;
    const D2D1_RECT_F *prect = rect ? &rect_v : nullptr;
    if (is_custom_effect(img)) {
        if (interp > 5 || composite > D2D1_COMPOSITE_MODE_MASK_INVERT) { RTL; r->set_error(E_INVALIDARG); return; }
        float dx, dy; bool px;
        {
            RTL;
            RECORD(image(img, poff, prect, interp, composite));
            if (!r->can_draw()) return;
            dx = r->dpix; dy = r->dpiy; px = r->unit != 0;
        }
        HRESULT hr = custom_effect_draw(this, EffectHost(r->dev, dx, dy, px), img, off_v, prect, interp, composite);
        if (FAILED(hr)) { RTL; r->set_error(hr); }
        return;
    }
    tt::CallRefs refs;
    Bitmap *b = nullptr;
    CommandList *l = nullptr;
    Effect *e = nullptr;
    if (auto bp = bitmap_of(img, r->factory)) { b = bp.get(); refs.hold(bp.ref_obj, pin_release_v); bp.detach(); }
    else if (auto lp = list_of(img)) { l = lp.get(); refs.hold(lp.ref_obj, pin_release_v); lp.detach(); }
    else if (auto ep = effect_of(img)) { e = ep.get(); refs.hold(ep.ref_obj, pin_release_v); ep.detach(); }
    RTL;
    if (interp > 5 || composite > D2D1_COMPOSITE_MODE_MASK_INVERT) { r->set_error(E_INVALIDARG); return; }
    RECORD(image(img, poff, prect, interp, composite));
    if (!b && !l) {
        if (e) draw_effect(e, off_v, prect, interp, composite);
        else r->set_error(not_image(img, r->factory));
        return;
    }
    D2D1_POINT_2F o = off_v;
    if (b) {
        if (!r->can_draw()) return;
        if (b->dev->factory != r->factory) { r->set_error(D2DERR_WRONG_FACTORY); return; }
        if (b->dev->dev != r->dev->dev) { r->set_error(D2DERR_WRONG_RESOURCE_DOMAIN); return; }
        float W = b->w * 96.f / b->dpix, H = b->h * 96.f / b->dpiy;
        D2D1_RECT_F s = prect ? *prect : D2D1_RECT_F{ 0, 0, W, H };
        if (s.left > s.right) std::swap(s.left, s.right);
        if (s.top > s.bottom) std::swap(s.top, s.bottom);
        D2D1_RECT_F cs = { fmaxf(s.left, 0.f), fmaxf(s.top, 0.f), fminf(s.right, W), fminf(s.bottom, H) };
        if (!(cs.left < cs.right && cs.top < cs.bottom)) return;
        D2D1_RECT_F d = { o.x + (cs.left - s.left), o.y + (cs.top - s.top), o.x + (cs.right - s.left), o.y + (cs.bottom - s.top) };
        s = cs;
        if (!composite) { r->draw_bitmap(b, &d, 1, interp != 0, &s); return; }
        if (!r->can_draw()) return;
        D2D1_RECT_F box = bounds_of(r->xf, d);
        dc_as_image(this, r->xf, nullptr, &box, true, composite, [&] {
            UINT32 blend = r->blend;
            r->blend = D2D1_PRIMITIVE_BLEND_SOURCE_OVER;
            r->draw_bitmap(b, &d, 1, interp != 0, &s);
            r->blend = blend;
        });
        return;
    }
    play_list(l, o, rect, composite);
}
void DCFront::draw_effect(Effect *e, D2D1_POINT_2F o, const D2D1_RECT_F *rect, UINT32 interp, UINT32 composite)
{
    if (!r->can_draw()) return;
    Mat world = mul(Mat{ 1, 0, 0, 1, o.x - (rect ? rect->left : 0), o.y - (rect ? rect->top : 0) }, r->xf), xf = r->xf, inv;
    ContextHost h(r);
    /* the pixels of the output that can be seen, and those the filter reads around them */
    Mat px = mul(Mat{ (float)(1 / h.sx()), 0, 0, (float)(1 / h.sy()), 0, 0 }, mul(world, r->unit == D2D1_UNIT_MODE_PIXELS ? IDENTITY : Mat{ r->dpix / 96, 0, 0, r->dpiy / 96, 0, 0 }));
    ClipInfo ci;
    EffectResult res;
    D2D1_RECT_F d = { 0, 0, 0, 0 }, s = d;
    HRESULT hr = S_OK;
    if (r->clip_info(ci, false) && invert(px, &inv)) {
        D2D1_RECT_F v = bounds_of(inv, { (float)ci.sc.l, (float)ci.sc.t, (float)ci.sc.r, (float)ci.sc.b });
        v = { v.left - 2, v.top - 2, v.right + 2, v.bottom + 2 };
        if (rect) v = { fmaxf(v.left, (float)(rect->left * h.sx()) - 2), fmaxf(v.top, (float)(rect->top * h.sy()) - 2),
                        fminf(v.right, (float)(rect->right * h.sx()) + 2), fminf(v.bottom, (float)(rect->bottom * h.sy()) + 2) };
        hr = effect_render(h, e, v, &res);
    }
    if (SUCCEEDED(hr) && res.b) {
        /* where its texture is, in this context's units; only the part in rect */
        d = { (float)(res.x / h.sx()), (float)(res.y / h.sy()), (float)((res.x + res.b->w / res.kx) / h.sx()), (float)((res.y + res.b->h / res.ky) / h.sy()) };
        if (rect) d = { fmaxf(d.left, rect->left), fmaxf(d.top, rect->top), fminf(d.right, rect->right), fminf(d.bottom, rect->bottom) };
        auto texel = [](float v, double scale, double first, double k) { return (float)((v * scale - first) * k); };
        s = { texel(d.left, h.sx(), res.x, res.kx), texel(d.top, h.sy(), res.y, res.ky), texel(d.right, h.sx(), res.x, res.kx), texel(d.bottom, h.sy(), res.y, res.ky) };
    }
    D2D1_RECT_F box = { 0, 0, 0, 0 };
    if (SUCCEEDED(hr) && composite == D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY) {
        if (rect) box = *rect;
        else hr = effect_bounds(h, e, &box);
        box = bounds_of(world, box);
    }
    if (FAILED(hr)) {
        if (res.b) r->effects.give(res.b, res.deep);
        r->set_error(hr);
        return;
    }
    auto draw = [&] {
        if (!res.b || !(d.left < d.right && d.top < d.bottom)) return;
        r->xf = world;
        r->draw_bitmap(res.b, &d, 1, interp != 0 || res.kx != 1 || res.ky != 1, &s);
        r->xf = xf;
    };
    if (!composite) draw();
    else dc_as_image(this, xf, nullptr, &box, true, composite, [&] {
        UINT32 blend = r->blend;
        r->blend = D2D1_PRIMITIVE_BLEND_SOURCE_OVER;
        draw();
        r->blend = blend;
    });
    if (res.b) r->effects.give(res.b, res.deep);
}
static bool as_image_enter(RT *r, const Mat &world, const D2D1_RECT_F *rect, const D2D1_RECT_F *bounds, bool layer, UINT32 composite, size_t *out_depth)
{
    Mat xf = r->xf;
    bool bounded = composite == D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY, mask = rect && (world._12 != 0 || world._21 != 0);
    size_t depth = r->clips.size(), pushed = 0;
    static const D2D1_RECT_F everything = { -INFINITY, -INFINITY, INFINITY, INFINITY };
    D2D1_LAYER_PARAMETERS lp = { rect && !mask ? *rect : everything, nullptr, r->aa, IDENTITY, 1, nullptr, 0 };
    r->xf = IDENTITY;
    if (bounded) { r->push_clip(bounds, D2D1_ANTIALIAS_MODE_ALIASED); pushed++; }
    r->xf = world;
    /* a turned rectangle is the mask of a layer, which only touches the mask's box; the composite modes
     * also change what is around it and need a layer without one */
    if (composite || (layer && !mask)) { r->push_layer(&lp, nullptr, r->dev->composite_blend(composite)); pushed++; }
    else if (rect && !mask) { r->push_clip(rect, r->aa); pushed++; }
    if (mask) {
        ID2D1RectangleGeometry *g = nullptr;
        r->factory->CreateRectangleGeometry(rect, &g);
        lp.geometricMask = g;
        r->push_layer(&lp, nullptr);
        pushed++;
        if (g) g->Release();
    }
    r->xf = xf;
    *out_depth = depth;
    return r->clips.size() == depth + pushed;   /* fewer: no memory for a layer */
}
static void as_image_leave(RT *r, size_t depth)
{
    while (r->clips.size() > depth) {
        if (r->clips.back().layer) r->pop_layer();
        else r->pop_clip();
    }
}
/* draw() as one image: cut to rect (NULL: not at all; under world), through a layer of its own when layer is
 * set, composited with the mode; bounds: what BOUNDED_SOURCE_COPY replaces, transformed already */
void DCFront::as_image(const Mat &world, const D2D1_RECT_F *rect, const D2D1_RECT_F *bounds, bool layer, UINT32 composite, void (*draw)(void *), void *ctx)
{
    size_t depth = 0;
    if (as_image_enter(r, world, rect, bounds, layer, composite, &depth)) draw(ctx);
    as_image_leave(r, depth);
}
HRESULT DCFront::create_realization(ID2D1Geometry *g, bool stroked, float w, ID2D1StrokeStyle *s, ID2D1GeometryRealization **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    GeometryImpl *gi = geometry_impl(g);
    if (!gi) return E_INVALIDARG;
    bool ours = geometry_factory(gi) == r->factory;
    geometry_release(gi);
    if (!ours) return D2DERR_WRONG_FACTORY;
    StrokeProps sp;
    if (s && !stroke_props_of(s, &sp)) return E_INVALIDARG;
    D2D1_RECT_F b;
    HRESULT hr = g->GetBounds(nullptr, &b);   /* a path without its figures yet: D2DERR_WRONG_STATE */
    if (FAILED(hr)) return hr;
    auto *rz = new (std::nothrow) Realization(r->dev, g, stroked, w, s);
    if (!rz) return E_OUTOFMEMORY;
    rz->publish();
    *out = rz;
    return S_OK;
}
HRESULT WINAPI DCFront::CreateFilledGeometryRealization(ID2D1Geometry *g, FLOAT, ID2D1GeometryRealization **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    ID2D1GeometryRealization *res = nullptr;
    HRESULT hr;
    { RTL; hr = create_realization(g, false, 0, nullptr, &res); }
    if (FAILED(hr)) { if (res) res->Release(); return hr; }
    return tt::com_publish_owned(out, res);
}
HRESULT WINAPI DCFront::CreateStrokedGeometryRealization(ID2D1Geometry *g, FLOAT, FLOAT w, ID2D1StrokeStyle *s, ID2D1GeometryRealization **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    ID2D1GeometryRealization *res = nullptr;
    HRESULT hr;
    { RTL; hr = create_realization(g, true, w, s, &res); }
    if (FAILED(hr)) { if (res) res->Release(); return hr; }
    return tt::com_publish_owned(out, res);
}
void WINAPI DCFront::DrawGeometryRealization(ID2D1GeometryRealization *gr, ID2D1Brush *b)
{
    ComPin pin(r->self);
    auto z = live_pin<Realization>(gr, ObjKind::Realization);
    auto bp_ = rt_pin_brush(b);
    {
        RTL;
        if (!z) { r->set_error(E_INVALIDARG); }
        else if (z->dev->factory != r->factory) r->set_error(D2DERR_WRONG_FACTORY);
        else if (z->dev->dev != r->dev->dev) r->set_error(D2DERR_WRONG_RESOURCE_DOMAIN);
        else if (z->stroked) this->DrawGeometry(z->geometry, b, z->width, z->style);
        else this->FillGeometry(z->geometry, b, nullptr);
    }
}
void WINAPI DCFront::DrawGdiMetafile(tt::IUnknown *mf, const D2D1_POINT_2F *offset)
{
    D2D1_POINT_2F off_v = {};
    if (offset) {
        if (!tt_mem_readable(offset, sizeof(*offset))) { RTL; r->set_error(E_INVALIDARG); return; }
        off_v = *offset;
    }
    RTL;
    RECORD(gdi_metafile(mf, offset ? &off_v : nullptr));
    if (!r->can_draw()) return;
    HRESULT hr = gdi_metafile_play(mf, r->factory);
    if (FAILED(hr)) r->set_error(hr);
}
void WINAPI DCFront::DrawBitmap1(ID2D1Bitmap *bmp, const D2D1_RECT_F *dst, FLOAT opacity, UINT32 interp, const D2D1_RECT_F *src, const D2D1_MATRIX_4X4_F *persp)
{
    D2D1_RECT_F dv, sv; D2D1_MATRIX_4X4_F pv;
    if (!rt_probe_opt(dst, dv, dst) || !rt_probe_opt(src, sv, src) || !rt_probe_opt(persp, pv, persp)) { RTL; r->set_error(E_INVALIDARG); return; }
    ComPin pin(r->self);
    if (!persp) {
        RTL;
        if (interp > 5) { r->set_error(E_INVALIDARG); return; }
        RECORD(bitmap(bmp, dst, opacity, interp, src, persp));
        r->draw_bitmap(bmp, dst, opacity, interp != 0, src);
        return;
    }
    auto rel_u = [](void *p) { if (p) static_cast<tt::IUnknown *>(p)->Release(); };
    tt::UnwindUndo crop_pin(nullptr, rel_u), xf_pin(nullptr, rel_u), op_pin(nullptr, rel_u);
    tt::IUnknown *crop_u = nullptr, *xf_u = nullptr, *op_u = nullptr;
    {
        RTL;
        if (interp > 5) { r->set_error(E_INVALIDARG); return; }
        RECORD(bitmap(bmp, dst, opacity, interp, src, persp));
        if (!r->can_draw()) return;
        auto bm = bitmap_of(bmp);
        if (!bm) { r->set_error(E_INVALIDARG); return; }
        if (bm->dev->factory != r->factory) { r->set_error(D2DERR_WRONG_FACTORY); return; }
        if (bm->dev->dev != r->dev->dev) { r->set_error(D2DERR_WRONG_RESOURCE_DOMAIN); return; }
        if (!bm->w || !bm->h) return;
        if (r->bound_as_target(bm.get(), false)) { r->set_error(D2DERR_BITMAP_BOUND_AS_TARGET); return; }
        if (!bm->srv) { r->set_error(D2DERR_INVALID_CALL); return; }
        float W = bm->w * 96.f / bm->dpix, H = bm->h * 96.f / bm->dpiy;
        D2D1_RECT_F d = dst ? *dst : D2D1_RECT_F{ 0, 0, W, H };
        D2D1_RECT_F s = src ? *src : D2D1_RECT_F{ 0, 0, W, H };
        if (d.left > d.right) std::swap(d.left, d.right);
        if (d.top > d.bottom) std::swap(d.top, d.bottom);
        if (s.left > s.right) std::swap(s.left, s.right);
        if (s.top > s.bottom) std::swap(s.top, s.bottom);
        if (!(d.left < d.right && d.top < d.bottom && s.left < s.right && s.top < s.bottom)) return;
        float sx = (d.right - d.left) / (s.right - s.left), sy = (d.bottom - d.top) / (s.bottom - s.top);
        float tx = d.left - s.left * sx, ty = d.top - s.top * sy;
        /* M_sd (row-vector): maps source DIPs -> dst DIPs, then multiplied by *persp */
        float sd[4][4] = { { sx, 0, 0, 0 }, { 0, sy, 0, 0 }, { 0, 0, 1, 0 }, { tx, ty, 0, 1 } };
        float pm[4][4];
        memcpy(pm, persp, sizeof pm);
        float tot[4][4] = {};
        for (int i = 0; i < 4; i++)
            for (int j = 0; j < 4; j++)
                for (int k = 0; k < 4; k++) tot[i][j] += sd[i][k] * pm[k][j];
        ID2D1Image *in_img = bmp;
        HRESULT hr = S_OK;
        if (src) {
            hr = effect_create(r->dev, CLSID_D2D1Crop_, &crop_u);
            if (SUCCEEDED(hr)) {
                crop_pin.held(crop_u);
                auto ce = effect_of(crop_u);
                ce->SetInput(0, bmp, FALSE);
                float cr[4] = { s.left, s.top, s.right, s.bottom };
                UINT32 hard = 1;
                ce->SetValue(0, 0, (const BYTE *)cr, sizeof cr);
                ce->SetValue(1, 0, (const BYTE *)&hard, sizeof hard);
                in_img = &ce->output;
            }
        }
        if (SUCCEEDED(hr)) hr = effect_create(r->dev, CLSID_D2D13DTransform_, &xf_u);
        if (SUCCEEDED(hr)) {
            xf_pin.held(xf_u);
            auto xe = effect_of(xf_u);
            xe->SetInput(0, in_img, FALSE);
            UINT32 im = std::min(interp, 4u), hard = 1;
            xe->SetValue(0, 0, (const BYTE *)&im, sizeof im);
            xe->SetValue(1, 0, (const BYTE *)&hard, sizeof hard);
            xe->SetValue(2, 0, (const BYTE *)tot, sizeof tot);
            Effect *top = xe.get();
            float a = std::clamp(opacity, 0.f, 1.f);
            if (a < 1.f && SUCCEEDED(effect_create(r->dev, CLSID_D2D1Opacity_, &op_u))) {
                op_pin.held(op_u);
                auto oe = effect_of(op_u);
                oe->SetInput(0, &xe->output, FALSE);
                oe->SetValue(0, 0, (const BYTE *)&a, sizeof a);
                top = oe.get();
            }
            draw_effect(top, { 0, 0 }, nullptr, interp, D2D1_COMPOSITE_MODE_SOURCE_OVER);
        } else r->set_error(hr);
    }
    op_pin.end(); if (op_u) op_u->Release();
    xf_pin.end(); if (xf_u) xf_u->Release();
    crop_pin.end(); if (crop_u) crop_u->Release();
}
void WINAPI DCFront::PushLayer1(const D2D1_LAYER_PARAMETERS *p, ID2D1Layer *layer)
{
    if (!p || !tt_mem_readable(p, sizeof(*p))) { RTL; r->set_error(E_INVALIDARG); return; }
    D2D1_LAYER_PARAMETERS q = *p;
    ComPin pin(r->self);
    auto op_ = rt_pin_brush(q.opacityBrush);
    RTL;
    r->push_layer(&q, layer);
}
HRESULT WINAPI DCFront::InvalidateEffectInputRectangle(tt::IUnknown *o, UINT32 i, const D2D1_RECT_F *rect)
{
    if (!rect || !tt_mem_readable(rect, sizeof(*rect))) return E_INVALIDARG;
    D2D1_RECT_F rv = *rect;
    if (is_custom_effect(o)) {
        ComPin pin(r->self);
        float dx, dy; bool px;
        { RTL; dx = r->dpix; dy = r->dpiy; px = r->unit != 0; }
        return custom_effect_invalidate(EffectHost(r->dev, dx, dy, px), o, i, rv);
    }
    auto e = effect_of(o);
    if (!e) return E_INVALIDARG;
    RTL;
    return effect_invalidate(ContextHost(r), e.get(), i, rv);
}
HRESULT WINAPI DCFront::GetEffectInvalidRectangleCount(tt::IUnknown *o, UINT32 *n)
{
    if (!tt::com_poke_u32_ms(n, 0u)) return E_INVALIDARG;
    std::vector<D2D1_RECT_F> v;
    HRESULT hr;
    if (is_custom_effect(o)) {
        ComPin pin(r->self);
        float dx, dy; bool px;
        { RTL; dx = r->dpix; dy = r->dpiy; px = r->unit != 0; }
        hr = custom_effect_dirty(EffectHost(r->dev, dx, dy, px), o, &v);
    } else {
        auto e = effect_of(o);
        if (!e) return E_INVALIDARG;
        RTL;
        hr = effect_dirty(ContextHost(r), e.get(), &v);
    }
    if (!tt::com_poke_u32_ms(n, (UINT32)v.size())) return E_INVALIDARG;
    return hr;
}
HRESULT WINAPI DCFront::GetEffectInvalidRectangles(tt::IUnknown *o, D2D1_RECT_F *out, UINT32 n)
{
    size_t obytes = 0;
    if (n && (!out || !tt::checked_mul((size_t)n, sizeof(*out), &obytes) || !tt_mem_writable(out, obytes))) return E_INVALIDARG;
    std::vector<D2D1_RECT_F> v;
    HRESULT hr;
    if (is_custom_effect(o)) {
        ComPin pin(r->self);
        float dx, dy; bool px;
        { RTL; dx = r->dpix; dy = r->dpiy; px = r->unit != 0; }
        hr = custom_effect_dirty(EffectHost(r->dev, dx, dy, px), o, &v);
    } else {
        auto e = effect_of(o);
        if (!e) return E_INVALIDARG;
        RTL;
        hr = effect_dirty(ContextHost(r), e.get(), &v);
    }
    if (FAILED(hr)) return hr;
    if (n < v.size()) return D2DERR_INSUFFICIENT_BUFFER;
    if (n) {
        size_t copy_n = v.size();
        if (copy_n && !tt_poke_copy(out, v.data(), copy_n * sizeof(*out))) return E_INVALIDARG;
        if (copy_n < n && !tt_poke_zero(out + copy_n, ((size_t)n - copy_n) * sizeof(*out))) return E_INVALIDARG;
    }
    return S_OK;
}
HRESULT WINAPI DCFront::GetEffectRequiredInputRectangles(tt::IUnknown *o, const D2D1_RECT_F *rect, const void *in, D2D1_RECT_F *out, UINT32 n)
{
    size_t ibytes = 0, obytes = 0;
    if (n && (!in || !out || !tt::checked_mul((size_t)n, sizeof(EffectInput), &ibytes) || !tt_mem_readable(in, ibytes) ||
              !tt::checked_mul((size_t)n, sizeof(*out), &obytes) || !tt_mem_writable(out, obytes)))
        return E_INVALIDARG;
    static const D2D1_RECT_F all = { -INFINITY, -INFINITY, INFINITY, INFINITY };   /* documented: NULL is the whole output */
    D2D1_RECT_F rv = all;
    if (rect && !tt_probe_peek_copy(&rv, rect, sizeof(*rect))) return E_INVALIDARG;
    tt::guest_array<EffectInput, 8> in_copy(n);
    tt::guest_array<D2D1_RECT_F, 8> out_copy(n);
    if (n) {
        if (!in_copy.p || !out_copy.p) return E_OUTOFMEMORY;
        if (!in_copy.read(in, n)) return E_INVALIDARG;
    }
    HRESULT hr;
    if (is_custom_effect(o)) {
        ComPin pin(r->self);
        float dx, dy; bool px;
        { RTL; dx = r->dpix; dy = r->dpiy; px = r->unit != 0; }
        hr = custom_effect_required(EffectHost(r->dev, dx, dy, px), o, rv, n ? in_copy.p : nullptr, n ? out_copy.p : nullptr, n);
    } else {
        auto e = effect_of(o);
        if (!e) return E_INVALIDARG;
        RTL;
        hr = effect_required(ContextHost(r), e.get(), rv, n ? in_copy.p : nullptr, n ? out_copy.p : nullptr, n);
    }
    if (SUCCEEDED(hr) && n && !out_copy.write(out, n)) return E_INVALIDARG;
    return hr;
}
void WINAPI DCFront::FillOpacityMask1(ID2D1Bitmap *mask, ID2D1Brush *b, const D2D1_RECT_F *dst, const D2D1_RECT_F *src)
{
    D2D1_RECT_F dv, sv;
    if (!rt_probe_opt(dst, dv, dst) || !rt_probe_opt(src, sv, src)) { RTL; r->set_error(E_INVALIDARG); return; }
    ComPin pin(r->self);
    auto bp_ = rt_pin_brush(b);
    RTL;
    RECORD(opacity_mask(mask, b, dst, src));
    r->fill_opacity_mask(mask, b, dst, src);
}

/* ---- ID2D1DeviceContext2..6 ---- */
/* so whatever is drawn of them is not one of ours */
WINAPI __attribute__((noinline, cold)) void DCFront::not_ours() { RTL; r->set_error(E_INVALIDARG); }
WINAPI __attribute__((noinline, cold)) bool DCFront::check_svg_style_slow(tt::IUnknown *svg_style)
{
    HRESULT hr = svg_glyph_style_check(svg_style, r->factory);
    if (FAILED(hr)) { RTL; r->set_error(hr); return false; }
    return true;
}
HRESULT WINAPI DCFront::CreateInk(const void *start, tt::IUnknown **out) { return ink_create(r->factory, (const D2D1_INK_POINT *)start, out); }
HRESULT WINAPI DCFront::CreateInkStyle(const void *props, tt::IUnknown **out)
{ return ink_style_create(r->factory, (const D2D1_INK_STYLE_PROPERTIES *)props, out); }
HRESULT WINAPI DCFront::CreateGradientMesh(const void *patches, UINT32 n, tt::IUnknown **out)
{ return gradient_mesh_create(r->dev, (const D2D1_GRADIENT_MESH_PATCH *)patches, n, out); }
HRESULT WINAPI DCFront::CreateImageSourceFromWic(IWICBitmapSource_ *src, UINT32 options, UINT32 alpha, tt::IUnknown **out)
{ ComPin pin(r->self); return image_source_create(r->dev, src, options, alpha, out); }
HRESULT WINAPI DCFront::CreateLookupTable3D(UINT32 precision, const UINT32 *extents, const BYTE *data, UINT32 data_count, const UINT32 *strides, tt::IUnknown **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (precision < 1u || precision > 5u) return E_INVALIDARG;
    UINT32 ext[3], str[2];
    if (!extents || !tt_peek_copy(ext, extents, sizeof ext)) return E_INVALIDARG;
    if (!strides || !tt_peek_copy(str, strides, sizeof str)) return E_INVALIDARG;
    for (int i = 0; i < 3; i++) if (ext[i] < 2u || ext[i] > 256u) return E_INVALIDARG;
    UINT32 bpp = (precision <= 2u) ? 4u : (precision <= 4u ? 8u : 16u);
    uint64_t row_bytes = (uint64_t)ext[0] * bpp;
    if (str[0] < row_bytes || (uint64_t)str[1] < (uint64_t)str[0] * ext[1]) return E_INVALIDARG;
    uint64_t need = (uint64_t)str[1] * (ext[2] - 1) + (uint64_t)str[0] * (ext[1] - 1) + row_bytes;
    if (!data || (uint64_t)data_count < need || need > SIZE_MAX || !tt_mem_readable(data, (size_t)need))
        return E_INVALIDARG;
    size_t n_texels = (size_t)ext[0] * ext[1] * ext[2];
    std::vector<float> rgba;
    if (!tt::try_vec_grow(rgba, n_texels * 4u)) return E_OUTOFMEMORY;
    rgba.resize(n_texels * 4u);
    static const float *g_srgb8_lut = nullptr;
    struct Srgb8LutInit {
        static WINAPI __attribute__((noinline, cold)) const float *init()
        {
            static const std::array<float, 256> t = [] {
                std::array<float, 256> a{};
                for (int i = 0; i < 256; i++) a[i] = srgb_to_linear(i / 255.0f);
                return a;
            }();
            __atomic_store_n(&g_srgb8_lut, t.data(), __ATOMIC_RELEASE);
            return t.data();
        }
    };
    const float *srgb8_lut = nullptr;
    if (precision == 2u) {
        srgb8_lut = __atomic_load_n(&g_srgb8_lut, __ATOMIC_ACQUIRE);
        if (__builtin_expect(!srgb8_lut, 0)) srgb8_lut = Srgb8LutInit::init();
    }
    BYTE row_buf[256u * 16u];
    for (UINT32 z = 0; z < ext[2]; z++) {
        for (UINT32 y = 0; y < ext[1]; y++) {
            const BYTE *src_row = data + (size_t)z * str[1] + (size_t)y * str[0];
            if (!tt_peek_copy(row_buf, src_row, (size_t)row_bytes)) return E_INVALIDARG;
            for (UINT32 x = 0; x < ext[0]; x++) {
                const BYTE *px = row_buf + (size_t)x * bpp;
                float *dst = &rgba[((size_t)(z * ext[1] + y) * ext[0] + x) * 4u];
                if (precision == 1u) {
                    for (int c = 0; c < 4; c++) dst[c] = px[c] / 255.0f;
                } else if (precision == 2u) {
                    dst[0] = srgb8_lut[px[0]];
                    dst[1] = srgb8_lut[px[1]];
                    dst[2] = srgb8_lut[px[2]];
                    dst[3] = px[3] / 255.0f;
                } else if (precision == 3u) {
                    uint16_t u[4];
                    memcpy(u, px, 8);
                    for (int c = 0; c < 4; c++) dst[c] = u[c] / 65535.0f;
                } else if (precision == 4u) {
                    uint16_t h[4];
                    memcpy(h, px, 8);
                    for (int c = 0; c < 4; c++) dst[c] = f16_to_f32(h[c]);
                } else {
                    memcpy(dst, px, 16);
                }
            }
        }
    }
    auto *lut = new (std::nothrow) LookupTable3D(r->factory, ext, std::move(rgba));
    if (!lut) return E_OUTOFMEMORY;
    if (!lut->publish()) { lut->Release(); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<tt::IUnknown *>(lut), lut);
}
HRESULT WINAPI DCFront::CreateImageSourceFromDxgi(tt::IUnknown **surfaces, UINT32 n, UINT32 space, UINT32 options, tt::IUnknown **out)
{ ComPin pin(r->self); return image_source_from_dxgi(r->dev, surfaces, n, space, options, out); }
HRESULT WINAPI DCFront::GetGradientMeshWorldBounds(tt::IUnknown *mesh, D2D1_RECT_F *bounds)
{
    Mat xf;
    { RTL; xf = r->xf; }
    return gradient_mesh_bounds(mesh, r->dev, xf, bounds);
}
/* the nib swept along the Beziers, filled like a geometry */
void WINAPI DCFront::DrawInk(tt::IUnknown *ink, ID2D1Brush *b, tt::IUnknown *style)
{
    ComPin pin(r->self);
    auto bp_ = rt_pin_brush(b);
    tt::BoxVec<Poly> polys;
    RTL;
    RECORD(ink(ink, b, style));
    if (!r->can_draw()) return;
    if (!polys.v) { r->set_error(E_OUTOFMEMORY); return; }
    HRESULT hr = ink_polys(ink, style, r->factory, r->dev_xf(), 0.2f, polys.v);
    if (FAILED(hr)) { r->set_error(hr); return; }
    Params p; void *srv, *samp;
    if (r->setup_brush(b, p, &srv, &samp)) r->fill_polys(*polys.v, true, r->aa == D2D1_ANTIALIAS_MODE_ALIASED, p, srv, samp);
}
void WINAPI DCFront::DrawGradientMesh(tt::IUnknown *mesh)
{
    ComPin self_pin(r->self);
    ComPin mesh_pin;
    tt::BoxVec<Poly> polys;
    RTL;
    RECORD(gradient_mesh(mesh));
    if (!r->can_draw()) return;
    const D2D1_GRADIENT_MESH_PATCH *ps = nullptr;
    UINT32 n = 0;
    {
        tt::ComPtr<tt::IUnknown> pin;
        HRESULT hr = gradient_mesh_patches(mesh, r->dev, &ps, &n, &pin);
        if (FAILED(hr)) { r->set_error(hr); return; }
        if (pin) mesh_pin.pin(pin.get());
    }
    if (!polys.v || !tt::try_vec_grow(*polys.v, 1)) { r->set_error(E_OUTOFMEMORY); return; }
    polys.v->resize(1);
    Mat m = r->dev_xf();
    auto eval_pt = [](const D2D1_POINT_2F cp[16], float u, float v) -> Pt {
        float bu[4] = { (1 - u) * (1 - u) * (1 - u), 3 * u * (1 - u) * (1 - u), 3 * u * u * (1 - u), u * u * u };
        float bv[4] = { (1 - v) * (1 - v) * (1 - v), 3 * v * (1 - v) * (1 - v), 3 * v * v * (1 - v), v * v * v };
        float x = 0, y = 0;
        for (int r0 = 0; r0 < 4; r0++)
            for (int c0 = 0; c0 < 4; c0++) { float w = bv[r0] * bu[c0]; x += cp[r0 * 4 + c0].x * w; y += cp[r0 * 4 + c0].y * w; }
        return { x, y };
    };
    const int N = 4;
    for (UINT32 i = 0; i < n; i++) {
        const D2D1_GRADIENT_MESH_PATCH &pa = ps[i];
        const D2D1_POINT_2F *cp = &pa.point00;
        for (int iv = 0; iv < N; iv++) {
            float v0 = iv / (float)N, v1 = (iv + 1) / (float)N, vm = (v0 + v1) * 0.5f;
            for (int iu = 0; iu < N; iu++) {
                float u0 = iu / (float)N, u1 = (iu + 1) / (float)N, um = (u0 + u1) * 0.5f;
                float w00 = (1 - um) * (1 - vm), w03 = um * (1 - vm), w30 = (1 - um) * vm, w33 = um * vm;
                float cr = std::clamp(pa.color00.r * w00 + pa.color03.r * w03 + pa.color30.r * w30 + pa.color33.r * w33, 0.f, 1.f);
                float cg = std::clamp(pa.color00.g * w00 + pa.color03.g * w03 + pa.color30.g * w30 + pa.color33.g * w33, 0.f, 1.f);
                float cb = std::clamp(pa.color00.b * w00 + pa.color03.b * w03 + pa.color30.b * w30 + pa.color33.b * w33, 0.f, 1.f);
                float ca = std::clamp(pa.color00.a * w00 + pa.color03.a * w03 + pa.color30.a * w30 + pa.color33.a * w33, 0.f, 1.f);
                Params par = {};
                par.misc[0] = 1.0f;
                par.color[0] = cr * ca; par.color[1] = cg * ca; par.color[2] = cb * ca; par.color[3] = ca;
                (*polys.v)[0].p = { apply(m, eval_pt(cp, u0, v0)), apply(m, eval_pt(cp, u1, v0)),
                                    apply(m, eval_pt(cp, u1, v1)), apply(m, eval_pt(cp, u0, v1)) };
                r->fill_polys(*polys.v, false, r->aa == D2D1_ANTIALIAS_MODE_ALIASED, par, nullptr, nullptr);
            }
        }
    }
}
void WINAPI DCFront::DrawGdiMetafile1(tt::IUnknown *mf, const D2D1_RECT_F *dst, const D2D1_RECT_F *src)
{
    D2D1_RECT_F dst_v = {}, src_v = {};
    if (dst) {
        if (!tt_mem_readable(dst, sizeof(*dst))) { RTL; r->set_error(E_INVALIDARG); return; }
        dst_v = *dst;
    }
    if (src) {
        if (!tt_mem_readable(src, sizeof(*src))) { RTL; r->set_error(E_INVALIDARG); return; }
        src_v = *src;
    }
    RTL;
    RECORD(gdi_metafile1(mf, dst ? &dst_v : nullptr, src ? &src_v : nullptr));
    if (!r->can_draw()) return;
    HRESULT hr = gdi_metafile_play(mf, r->factory);
    if (FAILED(hr)) r->set_error(hr);
}
HRESULT WINAPI DCFront::CreateTransformedImageSource(tt::IUnknown *src, const void *props, tt::IUnknown **out)
{ ComPin pin(r->self); return transformed_image_source_create(r->dev, src, (const D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES *)props, out); }
HRESULT WINAPI DCFront::CreateSpriteBatch(tt::IUnknown **out) { return sprite_batch_create(r->dev, out); }
/* each sprite: its part of the bitmap into its rectangle, under its transform, times its colour;
 * CLAMP_TO_SOURCE_RECTANGLE clamps linear-filtered UVs to the sprite's source rectangle in the shader. */
void WINAPI DCFront::DrawSpriteBatch(tt::IUnknown *batch, UINT32 start, UINT32 n, ID2D1Bitmap *bmp, UINT32 interp, UINT32 options)
{
    ComPin self_pin(r->self);
    ComPin bm_pin;
    ComPin sb_pin_u;
    Bitmap *bm = nullptr;
    {
        auto b = bitmap_of(bmp);
        if (b) { bm = b.get(); bm_pin.pin(static_cast<ID2D1Bitmap1 *>(bm)); }
    }
    tt::BoxVec<Sprite> fallback_copy;
    tt::UnwindUndo scratch_u((void *)nullptr, [](void *p) {
        auto *rt = static_cast<RT *>(p);
        if (!tt_unwind_ending && rt) {
            FLock l(rt->factory);
            rt->sprite_scratch.clear();
            if (rt->sprite_scratch.capacity() > 4096) std::vector<Sprite>().swap(rt->sprite_scratch);
            rt->sprite_scratch_busy = false;
        }
    });
    tt::UnwindUndo xf_u((void *)nullptr, [](void *p) {
        auto *rt = static_cast<RT *>(p);
        if (!tt_unwind_ending && rt) {
            FLock l(rt->factory);
            if (!rt->sprite_saved_xfs.empty()) {
                rt->xf = rt->sprite_saved_xfs.back();
                rt->sprite_saved_xfs.pop_back();
            }
        }
    });
    RTL;
    if (interp > 1 /* D2D1_BITMAP_INTERPOLATION_MODE_LINEAR */ || options > 1 /* D2D1_SPRITE_OPTIONS_CLAMP_TO_SOURCE_RECTANGLE */) {
        r->set_error(E_INVALIDARG);
        return;
    }
    RECORD(sprites(batch, start, n, bmp, interp, options));
    if (!r->can_draw()) return;
    if (r->aa != D2D1_ANTIALIAS_MODE_ALIASED) { r->set_error(D2DERR_WRONG_STATE); return; }   /* as documented, like FillMesh */
    const Sprite *s = nullptr;
    {
        tt::ComPtr<tt::IUnknown> sb_pin;
        HRESULT hr = sprites_of(batch, r->dev, start, n, &s, &sb_pin);
        if (sb_pin) sb_pin_u.pin(sb_pin.get());   /* sb_pin_u outlives RTL so final Release() always runs off FLock */
        if (SUCCEEDED(hr) && !bm) hr = E_INVALIDARG;
        if (SUCCEEDED(hr) && bm->dev->factory != r->factory) hr = D2DERR_WRONG_FACTORY;
        if (SUCCEEDED(hr) && bm->dev->dev != r->dev->dev) hr = D2DERR_WRONG_RESOURCE_DOMAIN;
        if (FAILED(hr)) { r->set_error(hr); return; }
    }
    if (!n) return;
    void *samp = r->dev->samplers[interp != 0][0][0];
    if (!samp) {
        samp = r->dev->sampler(interp != 0, 0, 0);   /* pre-warm drops FLock; re-validate state and slice */
        if (!r->can_draw()) return;
        if (r->aa != D2D1_ANTIALIAS_MODE_ALIASED) { r->set_error(D2DERR_WRONG_STATE); return; }
        HRESULT hr = sprites_of(batch, r->dev, start, n, &s);
        if (FAILED(hr)) { r->set_error(hr); return; }
    }
    const Sprite *sprites = nullptr;
    bool using_rt_scratch = false;
    /* Direct slice when FLock is never dropped during the loop (sampler cached + ST factory, or axis-aligned batch
     * that fits without hitting dev->full()); otherwise copy into RT's reusable scratch to stay safe across submit(). */
    bool have_samp = (samp != nullptr);
    bool direct = have_samp && !r->factory->mt;
    if (!direct && have_samp && r->xf._12 == 0 && r->xf._21 == 0 &&
        r->dev->cmds.size() + (size_t)n + 2u < 16384u &&
        r->dev->data.size() + (size_t)n * sizeof(Params) + 256u < (32u << 20)) {
        direct = true;
        for (UINT32 i = 0; i < n; i++) {
            if (s[i].xf._12 != 0 || s[i].xf._21 != 0) { direct = false; break; }
        }
    }
    if (direct) {
        sprites = s;
    } else if (!r->sprite_scratch_busy) {
        if (!tt::try_vec_grow(r->sprite_scratch, n)) { r->set_error(E_OUTOFMEMORY); return; }
        r->sprite_scratch.assign(s, s + n);
        r->sprite_scratch_busy = true;
        using_rt_scratch = true;
        sprites = r->sprite_scratch.data();
    } else {
        if (!fallback_copy.v || !tt::try_vec_grow(*fallback_copy.v, n)) { r->set_error(E_OUTOFMEMORY); return; }
        fallback_copy.v->assign(s, s + n);
        sprites = fallback_copy.v->data();
    }
    if (!tt::try_vec_grow(r->sprite_saved_xfs, r->sprite_saved_xfs.size() + 1u)) {
        if (using_rt_scratch) {
            r->sprite_scratch.clear();
            if (r->sprite_scratch.capacity() > 4096) std::vector<Sprite>().swap(r->sprite_scratch);
            r->sprite_scratch_busy = false;
        }
        r->set_error(E_OUTOFMEMORY);
        return;
    }
    Mat xf = r->xf;
    r->sprite_saved_xfs.push_back(xf);
    if (using_rt_scratch) scratch_u.held(r);
    xf_u.held(r);
    float kx = 96.f / bm->dpix, ky = 96.f / bm->dpiy;   /* source pixels to the bitmap's DIPs */
    bool want_clamp = (options & 1u) != 0 && interp != 0;
    for (UINT32 i = 0; i < n; i++) {
        const Sprite &sp = sprites[i];
        D2D1_RECT_F src = { sp.src.left * kx, sp.src.top * ky, sp.src.right * kx, sp.src.bottom * ky };
        bool whole = !memcmp(&sp.src, &SPRITE_WHOLE, sizeof sp.src);
        r->xf = mul(sp.xf, xf);
        r->draw_bitmap(bmp, &sp.dst, 1, interp != 0, whole ? nullptr : &src, &sp.color, want_clamp && !whole);
    }
    r->xf = xf;
    if (!r->sprite_saved_xfs.empty()) r->sprite_saved_xfs.pop_back();
    xf_u.end();
    if (using_rt_scratch) {
        r->sprite_scratch.clear();
        if (r->sprite_scratch.capacity() > 4096) std::vector<Sprite>().swap(r->sprite_scratch);
        r->sprite_scratch_busy = false;
    }
    scratch_u.end();
}
HRESULT WINAPI DCFront::CreateSvgGlyphStyle(tt::IUnknown **out) { return svg_glyph_style_create(r->factory, out); }
/* the SVG glyph style and palette only change SVG and colour glyphs, which are drawn as outlines here */
void WINAPI TT_NOSP DCFront::DrawText2(const WCHAR *s, UINT32 n, IDWriteTextFormat *fmt, const D2D1_RECT_F *rect, ID2D1Brush *b, tt::IUnknown *svg_style, UINT32, UINT32 options, UINT32 measuring)
{
    if (__builtin_expect(svg_style != nullptr, 0) && !check_svg_style_slow(svg_style)) return;
    this->DrawText(s, n, fmt, rect, b, options, measuring);
}
void WINAPI TT_NOSP DCFront::DrawTextLayout2(D2D1_POINT_2F origin, IDWriteTextLayout *layout, ID2D1Brush *b, tt::IUnknown *svg_style, UINT32, UINT32 options)
{
    if (__builtin_expect(svg_style != nullptr, 0) && !check_svg_style_slow(svg_style)) return;
    this->DrawTextLayout(origin, layout, b, options);
}
HRESULT DCFront::query_glyph_image_data(IDWriteFontFace *face, UINT16 glyph, UINT32 ppem, UINT32 format,
                                        GlyphImageData_ *out_data, void **out_ctx, tt::IUnknown **out_ff4)
{
    *out_ctx = nullptr;
    *out_ff4 = nullptr;
    memset(out_data, 0, sizeof *out_data);
    if (!face || !tt_probe_com_iface(face, 3, true)) return E_INVALIDARG;
    struct QiBuf { GUID iid; void *p; };
    auto *qb = (QiBuf *)tt_heap_alloc(sizeof(QiBuf), true);
    if (!qb) return E_OUTOFMEMORY;
    qb->iid = IID_IDWriteFontFace4_;
    tt::UnwindUndo qbu(qb, tt_heap_free);
    HRESULT hr;
    { tt::AppCall ac; hr = ((tt::IUnknown *)face)->QueryInterface(qb->iid, &qb->p); }
    tt::IUnknown *ff4 = (tt::IUnknown *)qb->p;
    qbu.end();
    tt_heap_free(qb);
    void *get_raw = nullptr;
    if (FAILED(hr) || !ff4 || !tt_peek_com_slot(ff4, 51, &get_raw) || !tt_peek_com_slot(ff4, 52, nullptr, false)) {
        if (ff4) tt::com_release_safe(ff4);
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }
    tt::CallRefs refs;
    refs.hold(ff4, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    struct DataStage { GlyphImageData_ d; void *ctx; };
    auto *ds = (DataStage *)tt_heap_alloc(sizeof(DataStage), true);
    if (!ds) return E_OUTOFMEMORY;
    tt::UnwindUndo dsu(ds, tt_heap_free);
    typedef HRESULT (WINAPI *get_gid_t)(tt::IUnknown *, UINT16, UINT32, UINT32, GlyphImageData_ *, void **);
    auto fn = (get_gid_t)get_raw;
    { tt::AppCall ac; hr = fn(ff4, glyph, ppem, format, &ds->d, &ds->ctx); }
    *out_data = ds->d;
    *out_ctx = ds->ctx;
    dsu.end();
    tt_heap_free(ds);
    if (FAILED(hr)) return hr;
    refs.give(ff4);
    *out_ff4 = ff4;
    return S_OK;
}
void DCFront::release_glyph_image_data(tt::IUnknown *ff4, void *ctx)
{
    if (!ff4) return;
    void *rel_raw = nullptr;
    if (ctx && tt_peek_com_slot(ff4, 52, &rel_raw)) {
        typedef void (WINAPI *rel_gid_t)(tt::IUnknown *, void *);
        auto fn = (rel_gid_t)rel_raw;
        tt::AppCall ac;
        fn(ff4, ctx);
    }
    tt::com_release_safe(ff4);
}
void WINAPI DCFront::DrawColorBitmapGlyphRun(UINT32 format, D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, UINT32 measuring, UINT32 snap)
{
    (void)measuring; (void)snap;
    ComPin pin(r->self);
    DWRITE_GLYPH_RUN rv;
    if (!run || !tt_probe_peek_copy(&rv, run, sizeof rv) || !rv.fontFace) { not_ours(); return; }
    if (!rv.glyphCount) return;
    size_t ib = 0, ab = 0, ob = 0;
    if (!rv.glyphIndices || !tt::checked_mul((size_t)rv.glyphCount, sizeof(UINT16), &ib) || !tt_mem_readable(rv.glyphIndices, ib)) { not_ours(); return; }
    if (rv.glyphAdvances && (!tt::checked_mul((size_t)rv.glyphCount, sizeof(FLOAT), &ab) || !tt_mem_readable(rv.glyphAdvances, ab))) { not_ours(); return; }
    if (rv.glyphOffsets && (!tt::checked_mul((size_t)rv.glyphCount, sizeof(DWRITE_GLYPH_OFFSET), &ob) || !tt_mem_readable(rv.glyphOffsets, ob))) { not_ours(); return; }
    tt::guest_array<UINT16, 16> indices(rv.glyphCount);
    tt::guest_array<FLOAT, 16> advances(rv.glyphAdvances ? rv.glyphCount : 0);
    tt::guest_array<DWRITE_GLYPH_OFFSET, 16> offsets(rv.glyphOffsets ? rv.glyphCount : 0);
    if (!indices.p || !indices.read(rv.glyphIndices, rv.glyphCount)) { not_ours(); return; }
    if (rv.glyphAdvances && (!advances.p || !advances.read(rv.glyphAdvances, rv.glyphCount))) { not_ours(); return; }
    if (rv.glyphOffsets && (!offsets.p || !offsets.read(rv.glyphOffsets, rv.glyphCount))) { not_ours(); return; }
    float dx, dy; Mat saved_xf;
    { RTL; dx = r->dpix; dy = r->dpiy; saved_xf = r->xf; }
    D2D1_POINT_2F pen = origin;
    for (UINT32 i = 0; i < rv.glyphCount; i++) {
        D2D1_POINT_2F pos = pen;
        if (rv.glyphOffsets) { pos.x += offsets.p[i].advanceOffset; pos.y -= offsets.p[i].ascenderOffset; }
        D2D1_MATRIX_3X2_F gxf = IDENTITY;
        ID2D1Image *img = nullptr;
        if (SUCCEEDED(this->GetColorBitmapGlyphImage(format, pos, rv.fontFace, rv.fontEmSize, indices.p[i], rv.isSideways, nullptr, dx, dy, &gxf, &img)) && img) {
            D2D1_MATRIX_3X2_F nxf = mul(gxf, saved_xf);
            this->SetTransform(&nxf);
            this->DrawImage(img, nullptr, nullptr, 1, D2D1_COMPOSITE_MODE_SOURCE_OVER);
            this->SetTransform(&saved_xf);
            img->Release();
        }
        if (rv.glyphAdvances) pen.x += advances.p[i];
    }
}
void WINAPI DCFront::DrawSvgGlyphRun(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *b, tt::IUnknown *svg_style, UINT32 palette, UINT32 measuring)
{
    (void)measuring;
    ComPin pin(r->self);
    HRESULT hr = svg_glyph_style_check(svg_style, r->factory);
    if (FAILED(hr)) { RTL; r->set_error(hr); return; }
    DWRITE_GLYPH_RUN rv;
    if (!run || !tt_probe_peek_copy(&rv, run, sizeof rv) || !rv.fontFace) { not_ours(); return; }
    if (!rv.glyphCount) return;
    size_t ib = 0, ab = 0, ob = 0;
    if (!rv.glyphIndices || !tt::checked_mul((size_t)rv.glyphCount, sizeof(UINT16), &ib) || !tt_mem_readable(rv.glyphIndices, ib)) { not_ours(); return; }
    if (rv.glyphAdvances && (!tt::checked_mul((size_t)rv.glyphCount, sizeof(FLOAT), &ab) || !tt_mem_readable(rv.glyphAdvances, ab))) { not_ours(); return; }
    if (rv.glyphOffsets && (!tt::checked_mul((size_t)rv.glyphCount, sizeof(DWRITE_GLYPH_OFFSET), &ob) || !tt_mem_readable(rv.glyphOffsets, ob))) { not_ours(); return; }
    tt::guest_array<UINT16, 16> indices(rv.glyphCount);
    tt::guest_array<FLOAT, 16> advances(rv.glyphAdvances ? rv.glyphCount : 0);
    tt::guest_array<DWRITE_GLYPH_OFFSET, 16> offsets(rv.glyphOffsets ? rv.glyphCount : 0);
    if (!indices.p || !indices.read(rv.glyphIndices, rv.glyphCount)) { not_ours(); return; }
    if (rv.glyphAdvances && (!advances.p || !advances.read(rv.glyphAdvances, rv.glyphCount))) { not_ours(); return; }
    if (rv.glyphOffsets && (!offsets.p || !offsets.read(rv.glyphOffsets, rv.glyphCount))) { not_ours(); return; }
    Mat saved_xf;
    { RTL; saved_xf = r->xf; }
    D2D1_POINT_2F pen = origin;
    for (UINT32 i = 0; i < rv.glyphCount; i++) {
        D2D1_POINT_2F pos = pen;
        if (rv.glyphOffsets) { pos.x += offsets.p[i].advanceOffset; pos.y -= offsets.p[i].ascenderOffset; }
        D2D1_MATRIX_3X2_F gxf = IDENTITY;
        ID2D1CommandList *cl = nullptr;
        if (SUCCEEDED(this->GetSvgGlyphImage(pos, rv.fontFace, rv.fontEmSize, indices.p[i], rv.isSideways, nullptr, b, svg_style, palette, &gxf, &cl)) && cl) {
            D2D1_MATRIX_3X2_F nxf = mul(gxf, saved_xf);
            this->SetTransform(&nxf);
            this->DrawImage(cl, nullptr, nullptr, 1, D2D1_COMPOSITE_MODE_SOURCE_OVER);
            this->SetTransform(&saved_xf);
            cl->Release();
        }
        if (rv.glyphAdvances) pen.x += advances.p[i];
    }
}
HRESULT WINAPI DCFront::GetColorBitmapGlyphImage(UINT32 format, D2D1_POINT_2F origin, IDWriteFontFace *face, FLOAT em, UINT16 glyph, BOOL sideways,
                                                 const D2D1_MATRIX_3X2_F *world, FLOAT dpix, FLOAT dpiy, D2D1_MATRIX_3X2_F *glyph_xf, ID2D1Image **out)
{
    (void)sideways;
    if (!tt::com_clear(out)) return E_POINTER;
    if (!glyph_xf || !tt_mem_writable(glyph_xf, sizeof(*glyph_xf)) || !face || !(em > 0.0f)) return E_INVALIDARG;
    D2D1_MATRIX_3X2_F wm = IDENTITY;
    if (world && !tt_probe_peek_copy(&wm, world, sizeof wm)) return E_INVALIDARG;
    constexpr UINT32 BMP_FORMATS = 0x08u | 0x10u | 0x20u | 0x80u; /* PNG|JPEG|TIFF|PREMULTIPLIED_B8G8R8A8 */
    if (!format || (format & ~BMP_FORMATS) || (format & (format - 1u))) return E_INVALIDARG;
    ComPin pin(r->self);
    UINT32 ppem = (UINT32)fmaxf(1.0f, roundf(em * fmaxf(dpix, dpiy) / 96.0f));
    GlyphImageData_ gdata; void *ctx = nullptr; tt::IUnknown *ff4 = nullptr;
    HRESULT hr = query_glyph_image_data(face, glyph, ppem, format, &gdata, &ctx, &ff4);
    if (FAILED(hr)) return hr;
    if (!gdata.imageData || !gdata.imageDataSize || !tt_mem_readable(gdata.imageData, gdata.imageDataSize)) {
        release_glyph_image_data(ff4, ctx);
        return (HRESULT)0x8898500Eu; /* DWRITE_E_NOCOLOR */
    }
    Bitmap *bm = nullptr;
    if (format == 0x80u /* PREMULTIPLIED_B8G8R8A8 */) {
        uint64_t pitch = (uint64_t)gdata.pixelSize.width * 4u;
        if (!gdata.pixelSize.width || !gdata.pixelSize.height || pitch > UINT32_MAX ||
            (uint64_t)gdata.pixelSize.height > (uint64_t)gdata.imageDataSize / pitch) {
            release_glyph_image_data(ff4, ctx);
            return E_INVALIDARG;
        }
        D2D1_PIXEL_FORMAT pf = { DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
        hr = bitmap_create(r->dev, gdata.pixelSize, gdata.imageData, (UINT32)pitch, pf, 96.f, 96.f, 0, &bm);
    } else {
        typedef HRESULT (WINAPI *wic_fac_fn)(UINT, TargetWicFactory_ **);
        static void *s_wic_fac = nullptr;
        auto create_wic = (wic_fac_fn)tt_cached_builtin(&s_wic_fac, "windowscodecs", "WICCreateImagingFactory_Proxy");
        hr = E_FAIL;
        if (create_wic) {
            TargetWicFactory_ *wf = nullptr;
            if (SUCCEEDED(create_wic(0x236u, &wf)) && wf) {
                TargetWicStream_ *ws = nullptr;
                if (SUCCEEDED(wf->CreateStream(&ws)) && ws) {
                    std::vector<BYTE> copy;
                    if (!tt::try_vec_grow(copy, gdata.imageDataSize)) {
                        hr = E_OUTOFMEMORY;
                    } else {
                        copy.resize(gdata.imageDataSize);
                        if (!tt_probe_peek_copy(copy.data(), gdata.imageData, gdata.imageDataSize)) {
                            hr = (HRESULT)0x8898500Eu; /* DWRITE_E_NOCOLOR */
                        } else if (SUCCEEDED(ws->InitializeFromMemory(copy.data(), gdata.imageDataSize))) {
                            TargetWicDecoder_ *dec = nullptr;
                            if (SUCCEEDED(wf->CreateDecoderFromStream(ws, nullptr, 0, &dec)) && dec) {
                                IWICBitmapSource_ *fr = nullptr;
                                if (SUCCEEDED(dec->GetFrame(0, &fr)) && fr) {
                                    TargetWicConverter_ *conv = nullptr;
                                    if (SUCCEEDED(wf->CreateFormatConverter(&conv)) && conv) {
                                        if (SUCCEEDED(conv->Initialize(fr, GUID_WICPixelFormat32bppPBGRA, 0, nullptr, 0.0, 0)))
                                            hr = bitmap_from_wic(r->dev, conv, nullptr, 96.f, 96.f, 0, &bm);
                                        conv->Release();
                                    }
                                    fr->Release();
                                }
                                dec->Release();
                            }
                        }
                    }
                    ws->Release();
                }
                wf->Release();
            }
        }
    }
    float scale = gdata.pixelsPerEm ? (em / (float)gdata.pixelsPerEm) : 1.0f;
    Mat m = { scale, 0, 0, scale, origin.x - gdata.horizontalLeftOrigin.x * scale, origin.y - gdata.horizontalLeftOrigin.y * scale };
    if (world) m = mul(m, wm);
    release_glyph_image_data(ff4, ctx);
    if (FAILED(hr) || !bm) return FAILED(hr) ? hr : E_FAIL;
    if (!tt_probe_poke_copy(glyph_xf, &m, sizeof m) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<ID2D1Image *>(bm))) {
        bm->Release();
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI DCFront::GetSvgGlyphImage(D2D1_POINT_2F origin, IDWriteFontFace *face, FLOAT em, UINT16 glyph, BOOL sideways, const D2D1_MATRIX_3X2_F *world,
                                         ID2D1Brush *b, tt::IUnknown *svg_style, UINT32 palette, D2D1_MATRIX_3X2_F *glyph_xf, ID2D1CommandList **out)
{
    (void)sideways; (void)b; (void)palette;
    if (!tt::com_clear(out)) return E_POINTER;
    HRESULT shr = svg_glyph_style_check(svg_style, r->factory);
    if (FAILED(shr)) return shr;
    if (!glyph_xf || !tt_mem_writable(glyph_xf, sizeof(*glyph_xf)) || !face || !(em > 0.0f)) return E_INVALIDARG;
    D2D1_MATRIX_3X2_F wm = IDENTITY;
    if (world && !tt_probe_peek_copy(&wm, world, sizeof wm)) return E_INVALIDARG;
    ComPin pin(r->self);
    GlyphImageData_ gdata; void *ctx = nullptr; tt::IUnknown *ff4 = nullptr;
    HRESULT hr = query_glyph_image_data(face, glyph, (UINT32)fmaxf(1.0f, roundf(em)), 0x04u /* SVG */, &gdata, &ctx, &ff4);
    if (FAILED(hr)) return hr;
    if (!gdata.imageData || !gdata.imageDataSize || !tt_mem_readable(gdata.imageData, gdata.imageDataSize)) {
        release_glyph_image_data(ff4, ctx);
        return (HRESULT)0x8898500Eu; /* DWRITE_E_NOCOLOR */
    }
    typedef tt::IUnknown *(WINAPI *mem_stream_fn)(const BYTE *, UINT);
    static void *s_mem_stream = nullptr;
    auto make_stream = (mem_stream_fn)tt_cached_builtin(&s_mem_stream, "shlwapi", "SHCreateMemStream");
    if (!make_stream) { release_glyph_image_data(ff4, ctx); return E_FAIL; }
    tt::IUnknown *st = make_stream((const BYTE *)gdata.imageData, gdata.imageDataSize);
    float scale = gdata.pixelsPerEm ? (em / (float)gdata.pixelsPerEm) : 1.0f;
    release_glyph_image_data(ff4, ctx);
    if (!st) return E_OUTOFMEMORY;
    tt::IUnknown *doc = nullptr;
    hr = svg_create_document(r->factory, st, { em, em }, &doc);
    st->Release();
    if (FAILED(hr) || !doc) return FAILED(hr) ? hr : E_FAIL;
    ID2D1CommandList *cl = nullptr;
    ID2D1DeviceContext *tmp_dc = nullptr;
    hr = r->dev->CreateDeviceContext(0, &tmp_dc);
    if (SUCCEEDED(hr) && tmp_dc) {
        hr = tmp_dc->CreateCommandList(&cl);
        if (SUCCEEDED(hr) && cl) {
            tmp_dc->SetTarget(cl);
            tmp_dc->BeginDraw();
            hr = svg_draw_document(tmp_dc, r->factory, doc);
            HRESULT ehr = tmp_dc->EndDraw(nullptr, nullptr);
            if (SUCCEEDED(hr)) hr = ehr;
            tmp_dc->SetTarget(nullptr);
            if (SUCCEEDED(hr)) hr = cl->Close();
            if (FAILED(hr)) { cl->Release(); cl = nullptr; }
        }
        tmp_dc->Release();
    }
    doc->Release();
    if (FAILED(hr) || !cl) return FAILED(hr) ? hr : E_FAIL;
    Mat m = { scale, 0, 0, scale, origin.x, origin.y };
    if (world) m = mul(m, wm);
    if (!tt_probe_poke_copy(glyph_xf, &m, sizeof m) || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), cl)) {
        cl->Release();
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI DCFront::CreateSvgDocument(tt::IUnknown *xml, D2D1_SIZE_F viewport, tt::IUnknown **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    return svg_create_document(r->factory, xml, viewport, out);
}
void WINAPI DCFront::DrawSvgDocument(tt::IUnknown *doc)
{
    ComPin pin(r->self);
    HRESULT hr = svg_draw_document(this, r->factory, doc);
    if (FAILED(hr)) { RTL; r->set_error(hr); }
}
HRESULT WINAPI DCFront::CreateColorContextFromDxgiColorSpace(UINT32 space, ID2D1ColorContext1 **out) { return color_context_from_dxgi(r->factory, space, out); }
HRESULT WINAPI DCFront::CreateColorContextFromSimpleColorProfile(const D2D1_SIMPLE_COLOR_PROFILE *p, ID2D1ColorContext1 **out)
{ return color_context_simple(r->factory, p, out); }
/* documented: what the Blend effect makes of the target (destination) and the image (source, placed like DrawImage
 * places it). Both are copied into textures of the image's pixel box; the result replaces that box. */
void WINAPI DCFront::BlendImage(ID2D1Image *img, UINT32 mode, const D2D1_POINT_2F *offset, const D2D1_RECT_F *rect, UINT32 interp)
{
    tt::CallRefs self_ref;
    this->AddRef();
    self_ref.hold(static_cast<tt::IUnknown *>(this));
    D2D1_POINT_2F ov; D2D1_RECT_F rv;
    if (!rt_probe_opt(offset, ov, offset) || !rt_probe_opt(rect, rv, rect)) { RTL; r->set_error(E_INVALIDARG); return; }
    if (!img || mode > 25 /* D2D1_BLEND_MODE_DIVISION */ || interp > 5) { RTL; r->set_error(E_INVALIDARG); return; }
    D2D1_RECT_F lb;
    HRESULT lb_hr = this->GetImageLocalBounds(img, &lb);
    auto rel_u = [](void *p) { if (p) static_cast<tt::IUnknown *>(p)->Release(); };
    tt::UnwindUndo dst_pin(nullptr, rel_u), src_pin(nullptr, rel_u), fx_pin(nullptr, rel_u);
    Bitmap *dst = nullptr, *src = nullptr;
    tt::IUnknown *fx = nullptr;
    {
        RTL;
        if (r->list) { TT_FIXME("d2d1: BlendImage into a command list is not implemented\n"); r->set_error(E_NOTIMPL); return; }
        if (!r->can_draw()) return;
        HRESULT hr = lb_hr;
        if (FAILED(hr)) { r->set_error(hr); return; }
        if (rect) lb = { fmaxf(lb.left, rect->left), fmaxf(lb.top, rect->top), fminf(lb.right, rect->right), fminf(lb.bottom, rect->bottom) };
        if (!(lb.left < lb.right && lb.top < lb.bottom)) return;
        D2D1_POINT_2F o = offset ? *offset : D2D1_POINT_2F{ 0, 0 };
        D2D1_RECT_F px = bounds_of(mul(Mat{ 1, 0, 0, 1, o.x - (rect ? rect->left : 0), o.y - (rect ? rect->top : 0) }, r->dev_xf()), lb);
        /* NaN (an infinite image under a turn) is the whole target */
        float x0 = fmaxf(floorf(px.left), 0), y0 = fmaxf(floorf(px.top), 0);
        float x1 = fminf(ceilf(px.right), (float)r->width()), y1 = fminf(ceilf(px.bottom), (float)r->height());
        if (!(x0 < x1 && y0 < y1)) return;
        D2D1_SIZE_U size = { (UINT32)(x1 - x0), (UINT32)(y1 - y0) };
        D2D1_PIXEL_FORMAT f = { r->target->pf.format, D2D1_ALPHA_MODE_PREMULTIPLIED };
        if (f.format == DXGI_FORMAT_B8G8R8X8_UNORM_) f.format = DXGI_FORMAT_B8G8R8A8_UNORM_;
        hr = bitmap_create(r->dev, size, nullptr, 0, r->target->pf, r->dpix, r->dpiy, 0, &dst);
        if (SUCCEEDED(hr)) {
            dst_pin.held(static_cast<tt::IUnknown *>(static_cast<ID2D1Bitmap1 *>(dst)));
            D2D1_POINT_2U at = { 0, 0 };
            D2D1_RECT_U from = { (UINT32)x0, (UINT32)y0, (UINT32)x1, (UINT32)y1 };
            hr = dst->CopyFromBitmap(&at, r->target, &from);
        }
        if (SUCCEEDED(hr)) {
            hr = bitmap_create(r->dev, size, nullptr, 0, f, r->dpix, r->dpiy, D2D1_BITMAP_OPTIONS_TARGET, &src);
            if (SUCCEEDED(hr)) src_pin.held(static_cast<tt::IUnknown *>(static_cast<ID2D1Bitmap1 *>(src)));
        }
        float sx = r->unit == D2D1_UNIT_MODE_PIXELS ? 1 : r->dpix / 96, sy = r->unit == D2D1_UNIT_MODE_PIXELS ? 1 : r->dpiy / 96;
        Mat xf = r->xf;
        if (SUCCEEDED(hr)) hr = r->on_texture(src, [&](auto &c) {
            c.core.xf = mul(xf, Mat{ 1, 0, 0, 1, -x0 / sx, -y0 / sy });   /* the box's corner at the texture's */
            FUnlock du(r->factory);
            c.DrawImage(img, offset, rect, interp, D2D1_COMPOSITE_MODE_SOURCE_OVER);
        });
        if (SUCCEEDED(hr)) {
            hr = effect_create(r->dev, CLSID_D2D1Blend_, &fx);
            if (SUCCEEDED(hr)) fx_pin.held(fx);
        }
        if (SUCCEEDED(hr)) {
            auto e = effect_of(fx);
            e->SetInput(0, dst, FALSE);
            e->SetInput(1, src, FALSE);
            hr = e->SetValue(0 /* Mode */, 0, (const BYTE *)&mode, sizeof mode);
        }
        if (SUCCEEDED(hr)) {
            UINT32 unit = r->unit;
            r->xf = Mat{ 1, 0, 0, 1, x0, y0 };
            r->unit = D2D1_UNIT_MODE_PIXELS;
            D2D1_RECT_F all = { 0, 0, (float)size.width, (float)size.height };
            auto e = effect_of(fx);
            draw_effect(e.get(), { 0, 0 }, &all, 0, D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY);
            r->xf = xf;
            r->unit = unit;
        }
        if (FAILED(hr)) r->set_error(hr);
    }
    fx_pin.end(); if (fx) fx->Release();
    src_pin.end(); if (src) static_cast<ID2D1Bitmap1 *>(src)->Release();
    dst_pin.end(); if (dst) static_cast<ID2D1Bitmap1 *>(dst)->Release();
}
/* ---- ID2D1DeviceContext7 ---- */
UINT32 WINAPI DCFront::GetPaintFeatureLevel() { return DWRITE_PAINT_FEATURE_LEVEL_COLR_V1_; }
void WINAPI TT_NOSP DCFront::DrawPaintGlyphRun(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, ID2D1Brush *brush, UINT32, UINT32 measuring)
{
    if (__builtin_expect(!run, 0)) { not_ours(); return; }
    if (brush) this->DrawGlyphRun(origin, run, brush, measuring);
}
void WINAPI DCFront::DrawGlyphRunWithColorSupport(D2D1_POINT_2F origin, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc,
                                                  ID2D1Brush *brush, tt::IUnknown *svg_style, UINT32, UINT32 measuring, UINT32 snap)
{
    if (!run || snap > 1u) { not_ours(); return; }
    ID2D1Brush *svg_fill = nullptr;
    HRESULT hr = svg_glyph_style_check(svg_style, r->factory, &svg_fill);
    if (FAILED(hr)) { RTL; r->set_error(hr); return; }
    ID2D1Brush *use = brush ? brush : svg_fill;
    if (use) this->DrawGlyphRun1(origin, run, desc, use, measuring);
    if (svg_fill) svg_fill->Release();
}

/* every render target also answers ID2D1DeviceContext..ID2D1DeviceContext7, with a tear-off over the same core */
static bool is_context_iid(const GUID &iid)
{
    for (const GUID *g : { &IID_ID2D1DeviceContext, &IID_ID2D1DeviceContext1, &IID_ID2D1DeviceContext2, &IID_ID2D1DeviceContext3,
                           &IID_ID2D1DeviceContext4, &IID_ID2D1DeviceContext5, &IID_ID2D1DeviceContext6, &IID_ID2D1DeviceContext7 })
        if (iid == *g) return true;
    return false;
}
struct DCTearOff final : DCFront {
    tt::IUnknown *outer;
    LONG refs = 1;
    DCTearOff(RT *core, tt::IUnknown *o) : outer(o) { r = core; outer->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1DeviceContext7 *>(this), r, this, ObjKind::RenderTarget); }
    void unpublish() { live_unreg(static_cast<ID2D1DeviceContext7 *>(this)); }
    ~DCTearOff() { unpublish(); outer->Release(); }
    bool try_addref()
    {
        LONG c = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (c > 0) {
            if (__atomic_compare_exchange_n(&refs, &c, c + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (is_context_iid(g)) { AddRef(); return tt_com_qi_publish_ref(out, static_cast<ID2D1DeviceContext7 *>(this), static_cast<ID2D1DeviceContext7 *>(this)); }
        return outer->QueryInterface(g, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG n = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!n) { unpublish(); delete this; }
        return (ULONG)n;
    }
};
/* QueryInterface of the render target objects */
struct BMIH { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG biXPelsPerMeter, biYPelsPerMeter; DWORD biClrUsed, biClrImportant; };
typedef void *(WINAPI *gdi_so_t)(HDC, void *);
typedef BOOL (WINAPI *gdi_do_t)(void *);
typedef BOOL (WINAPI *gdi_dd_t)(HDC);

/* ID2D1GdiInteropRenderTarget on targets whose bitmap is GDI-compatible (usage GDI_COMPATIBLE, DC targets,
 * GDI-compatible bitmaps of contexts): GetDC hands out a memory DC over a DIB holding the target's pixels
 * (D2D1_DC_INITIALIZE_MODE_COPY) or transparent black (CLEAR); ReleaseDC writes the updated part back. */
static void gdi_destroy_dc(HDC dc, void *old, void *dib)
{
    if (!dc) return;
    const auto &gu = gdi_user();
    if (gu.RestoreDC) gu.RestoreDC(dc, 1);
    if (old) gu.SelectObject(dc, old);
    if (dib) gu.DeleteObject(dib);
    gu.DeleteDC(dc);
}
void RT::gdi_free()
{
    HDC dc = gdi_dc; void *old = gdi_old, *dib = gdi_dib;
    gdi_dc = nullptr; gdi_dib = gdi_old = nullptr; gdi_bits = nullptr;
    gdi_w = gdi_h = 0;
    gdi_destroy_dc(dc, old, dib);
}
void RT::gdi_cache_free()
{
    HDC dc = gdi_cache_dc; void *old = gdi_cache_old, *dib = gdi_cache_dib;
    gdi_cache_dc = nullptr; gdi_cache_dib = gdi_cache_old = nullptr; gdi_cache_bits = nullptr;
    gdi_cache_w = gdi_cache_h = 0;
    gdi_destroy_dc(dc, old, dib);
}
struct GdiDcCleanup {
    HDC dc = nullptr;
    void *old = nullptr, *dib = nullptr;
    Bitmap *tgt = nullptr;
};
static void gdi_dc_cleanup(void *p)
{
    auto *g = static_cast<GdiDcCleanup *>(p);
    if (!g) return;
    HDC dc = g->dc; void *old = g->old, *dib = g->dib;
    Bitmap *tgt = g->tgt;
    delete g;
    if (dc || dib) gdi_destroy_dc(dc, old, dib);
    if (tgt && !tt_unwind_ending) tgt->Release();
}
/* Called off FLock: reuses cached GDI DC/DIB on matching size (or creates one on first use/resize), runs readback/clear off FLock, then installs under FLock. */
HRESULT RT::get_dc(UINT32 mode, HDC *out)
{
    if (mode > 1u) return E_INVALIDARG;
    if (d3d::removed_reason(dev->dev) != S_OK) return D2DERR_RECREATE_TARGET;
    UINT32 w = 0, h = 0;
    HDC dc = nullptr;
    void *old = nullptr, *dib = nullptr, *bits = nullptr;
    UINT32 cw = 0, ch = 0;
    {
        FLock l(factory);
        if (gdi_dc || !target) return D2DERR_WRONG_STATE;   /* a DC is out, or a DC target is not bound yet */
        if (!(target->options & D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE) || !target->tex ||
            (target->pf.format != DXGI_FORMAT_B8G8R8A8_UNORM_ && target->pf.format != DXGI_FORMAT_B8G8R8X8_UNORM_))
            return D2DERR_TARGET_NOT_GDI_COMPATIBLE;
        if (!drawing) return D2DERR_WRONG_STATE;
        w = width(); h = height();
        if (gdi_cache_dc) {
            dc = gdi_cache_dc; old = gdi_cache_old; dib = gdi_cache_dib;
            bits = gdi_cache_bits; cw = gdi_cache_w; ch = gdi_cache_h;
            gdi_cache_dc = nullptr; gdi_cache_old = gdi_cache_dib = nullptr;
            gdi_cache_bits = nullptr; gdi_cache_w = gdi_cache_h = 0;
        }
    }
    const auto &gu = gdi_user();
    if (dc && (cw != w || ch != h)) {
        gdi_destroy_dc(dc, old, dib);
        dc = nullptr; old = dib = nullptr; bits = nullptr;
    }
    if (dc) {
        if (mode == 1 /* D2D1_DC_INITIALIZE_MODE_CLEAR */)
            memset(bits, 0, (size_t)w * (size_t)h * 4u);
    } else {
        dc = gu.CreateCompatibleDC(nullptr);
        if (!dc) return E_OUTOFMEMORY;
        BMIH bi = { sizeof bi, (LONG)w, -(LONG)h, 1, 32, 0, 0, 0, 0, 0, 0 };
        dib = gu.CreateDIBSection(dc, &bi, 0, &bits, nullptr, 0);
        old = dib ? gu.SelectObject(dc, dib) : nullptr;
        if (!dib || !bits) { gdi_destroy_dc(dc, old, dib); return E_OUTOFMEMORY; }
        if (gu.SaveDC) gu.SaveDC(dc);
    }
    auto *gc = new (std::nothrow) GdiDcCleanup{ dc, old, dib, nullptr };
    if (!gc) { gdi_destroy_dc(dc, old, dib); return E_OUTOFMEMORY; }
    tt::UnwindUndo gcu(gc, gdi_dc_cleanup);
    HDC res = nullptr;
    HRESULT hr = S_OK;
    {
        FLock l(factory);
        if (gdi_dc || !target || !drawing || width() != w || height() != h ||
            !(target->options & D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE) || !target->tex) {
            hr = D2DERR_WRONG_STATE;
        } else {
            /* CLEAR: fresh DIB is zeroed by CreateDIBSection; reused DIB was zeroed above */
            if (mode == 0 /* D2D1_DC_INITIALIZE_MODE_COPY */) hr = readback((BYTE *)bits, w * 4);
            if (SUCCEEDED(hr) && (gdi_dc || !target || !drawing || width() != w || height() != h ||
                !(target->options & D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE) || !target->tex)) {
                hr = D2DERR_WRONG_STATE;
            }
            if (SUCCEEDED(hr)) {
                gdi_dc = dc; gdi_old = old; gdi_dib = dib; gdi_bits = (BYTE *)bits;
                gdi_w = w; gdi_h = h;
                res = dc;
                gc->dc = nullptr; gc->old = gc->dib = nullptr;
            }
        }
    }
    gcu.end();
    gdi_dc_cleanup(gc);
    if (FAILED(hr)) return hr;
    *out = res;
    return S_OK;
}
/* Called off FLock: detaches GDI handles under FLock, updates D3D11 texture off FLock, then returns DC/DIB to cache (or destroys on resize). */
HRESULT RT::release_dc(const RECT *update)
{
    HDC old_dc = nullptr;
    void *old_obj = nullptr, *old_dib = nullptr;
    BYTE *old_bits = nullptr;
    UINT32 old_w = 0, old_h = 0;
    Bitmap *tgt = nullptr;
    d3d::BOX box = {};
    BYTE *src_bits = nullptr;
    UINT src_pitch = 0;
    {
        FLock l(factory);
        if (!gdi_dc) return D2DERR_WRONG_STATE;
        LONG w = (LONG)width(), h = (LONG)height();
        RECT r = update ? *update : RECT{ 0, 0, w, h };
        r = { std::max(r.left, (LONG)0), std::max(r.top, (LONG)0), std::min(r.right, w), std::min(r.bottom, h) };
        if (target && target->tex && r.left < r.right && r.top < r.bottom) {
            if (target->pf.alphaMode == D2D1_ALPHA_MODE_IGNORE) {
                for (LONG y = r.top; y < r.bottom; y++) {
                    BYTE *row = gdi_bits + (size_t)y * (size_t)w * 4u;
                    for (LONG x = r.left; x < r.right; x++) row[(size_t)x * 4u + 3u] = 0xffu;
                }
            }
            box = { (UINT)r.left, (UINT)r.top, 0, (UINT)r.right, (UINT)r.bottom, 1 };
            src_bits = gdi_bits + ((size_t)r.top * (size_t)w + (size_t)r.left) * 4;
            src_pitch = (UINT)w * 4;
            tgt = target;
            tgt->AddRef();
        }
        old_dc = gdi_dc; old_obj = gdi_old; old_dib = gdi_dib;
        old_bits = gdi_bits; old_w = gdi_w; old_h = gdi_h;
        gdi_dc = nullptr; gdi_dib = gdi_old = nullptr; gdi_bits = nullptr;
        gdi_w = gdi_h = 0;
    }
    auto stash_or_keep = [&](GdiDcCleanup *gc) {
        const auto &gu = gdi_user();
        if (!gu.RestoreDC || !gu.SaveDC || !gu.RestoreDC(old_dc, 1) || !gu.SaveDC(old_dc)) return;
        FLock l(factory);
        if (!gdi_cache_dc && width() == old_w && height() == old_h) {
            gdi_cache_dc = old_dc; gdi_cache_old = old_obj; gdi_cache_dib = old_dib;
            gdi_cache_bits = old_bits; gdi_cache_w = old_w; gdi_cache_h = old_h;
            old_dc = nullptr; old_obj = old_dib = nullptr;
            if (gc) { gc->dc = nullptr; gc->old = gc->dib = nullptr; }
        }
    };
    if (tgt) {
        auto *gc = new (std::nothrow) GdiDcCleanup{ old_dc, old_obj, old_dib, tgt };
        tt::UnwindUndo gcu(gc, gdi_dc_cleanup);
        dev->submit();   /* after the draws recorded before GetDC */
        { OwnCtxLock cl(dev); d3d::update(dev->ctx, tgt->tex, &box, src_bits, src_pitch); }
        stash_or_keep(gc);
        gcu.end();
        if (gc) gdi_dc_cleanup(gc);
        else { if (old_dc) gdi_destroy_dc(old_dc, old_obj, old_dib); tgt->Release(); }
    } else {
        stash_or_keep(nullptr);
        if (old_dc) gdi_destroy_dc(old_dc, old_obj, old_dib);
    }
    return S_OK;
}
TT_GUID(IID_ID2D1GdiInteropRenderTarget_, 0xe0db51c3, 0x6f77, 0x4bae, 0xb3, 0xd5, 0xe4, 0x75, 0x09, 0xb3, 0x58, 0x38);
struct ID2D1GdiInteropRenderTarget : tt::IUnknown {
    virtual HRESULT WINAPI GetDC(UINT32 mode, HDC *dc) = 0;
    virtual HRESULT WINAPI ReleaseDC(const RECT *update) = 0;
};
/* a tear-off over the target's core: QueryInterface answers as the target */
struct GdiTearOff final : ID2D1GdiInteropRenderTarget {
    RT *r;
    tt::IUnknown *outer;
    LONG refs = 1;
    GdiTearOff(RT *core, tt::IUnknown *o) : r(core), outer(o) { outer->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1GdiInteropRenderTarget *>(this), r, this, ObjKind::RenderTarget); }
    void unpublish() { live_unreg(static_cast<ID2D1GdiInteropRenderTarget *>(this)); }
    ~GdiTearOff() { unpublish(); outer->Release(); }
    bool try_addref()
    {
        LONG c = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (c > 0) {
            if (__atomic_compare_exchange_n(&refs, &c, c + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_ID2D1GdiInteropRenderTarget_) { AddRef(); return tt_com_qi_publish_ref(out, static_cast<ID2D1GdiInteropRenderTarget *>(this), static_cast<ID2D1GdiInteropRenderTarget *>(this)); }
        return outer->QueryInterface(g, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG n = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!n) { unpublish(); delete this; }
        return (ULONG)n;
    }
    /* the program's pointers are read and written outside the factory lock */
    HRESULT WINAPI GetDC(UINT32 mode, HDC *dc) override
    {
        if (!tt::com_clear(dc)) return E_POINTER;
        ComPin pin(outer);
        HDC v = nullptr;
        HRESULT hr = r->get_dc(mode, &v);
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(dc), v)) {
            if (SUCCEEDED(hr)) { RECT empty = {}; r->release_dc(&empty); }
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI ReleaseDC(const RECT *update) override
    {
        RECT u{};
        if (update && !tt_probe_peek_copy(&u, update, sizeof u)) return E_INVALIDARG;
        ComPin pin(outer);
        return r->release_dc(update ? &u : nullptr);
    }
};

/* Outlined cold tear-off creators so RT/Context QueryInterface has 0 BB0 XMM6-15 spills. */
static HRESULT WINAPI [[gnu::noinline, gnu::cold]] rt_qi_dc_cold(RT *core, tt::IUnknown *self, void **out)
{
    auto *d = new (std::nothrow) DCTearOff(core, self);
    if (!d) return E_OUTOFMEMORY;
    d->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1DeviceContext7 *>(d), d);
}
static HRESULT WINAPI [[gnu::noinline, gnu::cold]] rt_qi_gdi_cold(RT *core, tt::IUnknown *self, void **out)
{
    auto *g_obj = new (std::nothrow) GdiTearOff(core, self);
    if (!g_obj) return E_OUTOFMEMORY;
    g_obj->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1GdiInteropRenderTarget *>(g_obj), g_obj);
}

/* QueryInterface of the render target objects (g already probed by caller) */
template <class T>
static inline __attribute__((always_inline)) HRESULT rt_qi_probed(T *self, RT *core, const GUID &g, void **out, std::initializer_list<const GUID *> own, bool allow_dc = true)
{
    bool match = g == IID_IUnknown || g == IID_ID2D1Resource_ || g == IID_ID2D1RenderTarget;
    for (const GUID *og : own) match = match || g == *og;
    if (match) {
        self->AddRef();
        return tt_com_qi_publish_ref(out, static_cast<void *>(self), self);
    }
    if (allow_dc && is_context_iid(g)) return rt_qi_dc_cold(core, self, out);
    if (g == IID_ID2D1GdiInteropRenderTarget_) return rt_qi_gdi_cold(core, self, out);
    return E_NOINTERFACE;
}
template <class T>
static inline __attribute__((always_inline)) HRESULT rt_qi(T *self, RT *core, const GUID &iid, void **out, std::initializer_list<const GUID *> own)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
    return rt_qi_probed(self, core, g, out, own);
}

template <class T>
[[gnu::noinline, gnu::cold]] static void rt_obj_destroy(void *p)
{
    auto *self = static_cast<T *>(p);
    if (!self || tt_unwind_ending) return;
    self->unpublish();
    tt::UnwindUndo retry(self, rt_obj_destroy<T>, false, true);
    self->core.destroy_members();
    retry.end();
    delete self;
}
struct PlainRTObj final : Com<PlainRTObj, RTFront<ID2D1RenderTarget>> {
    RT core;
    PlainRTObj() { r = &core; core.self = this; }
    void publish() { live_reg_obj(static_cast<ID2D1RenderTarget *>(this), &core, this, ObjKind::RenderTarget); }
    void unpublish() { live_unreg(static_cast<ID2D1RenderTarget *>(this)); }
    static void destroy(void *p) { rt_obj_destroy<PlainRTObj>(p); }
    ~PlainRTObj() { unpublish(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return rt_qi(this, &core, iid, out, {}); }
};
struct BitmapRTObj final : Com<BitmapRTObj, RTFront<ID2D1BitmapRenderTarget>> {
    RT core;
    Bitmap *bitmap = nullptr;
    BitmapRTObj() { r = &core; core.self = this; }
    void publish() { live_reg_obj(static_cast<ID2D1BitmapRenderTarget *>(this), &core, this, ObjKind::RenderTarget); }
    void unpublish() { live_unreg(static_cast<ID2D1BitmapRenderTarget *>(this)); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<BitmapRTObj *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        tt::UnwindUndo retry(self, destroy, false, true);
        if (Bitmap *b = self->bitmap) { self->bitmap = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); b->Release(); }
        self->core.destroy_members();
        retry.end();
        delete self;
    }
    ~BitmapRTObj() { unpublish(); if (bitmap) bitmap->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return rt_qi(this, &core, iid, out, { &IID_ID2D1BitmapRenderTarget }); }
    HRESULT WINAPI GetBitmap(ID2D1Bitmap **b) override
    {
        if (!tt::com_clear(b)) return E_POINTER;
        if (!bitmap) return S_OK;
        return tt::com_publish(b, static_cast<ID2D1Bitmap *>(bitmap), bitmap);
    }
};
struct HwndRTObj final : Com<HwndRTObj, RTFront<ID2D1HwndRenderTarget>> {
    RT core;
    HwndRTObj() { r = &core; core.self = this; }
    void publish() { live_reg_obj(static_cast<ID2D1HwndRenderTarget *>(this), &core, this, ObjKind::RenderTarget); }
    void unpublish() { live_unreg(static_cast<ID2D1HwndRenderTarget *>(this)); }
    static void destroy(void *p) { rt_obj_destroy<HwndRTObj>(p); }
    ~HwndRTObj() { unpublish(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return rt_qi(this, &core, iid, out, { &IID_ID2D1HwndRenderTarget }); }
    UINT32 WINAPI TT_NOSP CheckWindowState() override
    {
        auto iconic = gdi_user().IsIconic;
        return (iconic && iconic(core.hwnd)) || core.occluded ? 1 /* D2D1_WINDOW_STATE_OCCLUDED */ : 0;
    }
    HRESULT WINAPI Resize(const D2D1_SIZE_U *size) override
    {
        D2D1_SIZE_U sz;
        if (!size || !tt_probe_peek_copy(&sz, size, sizeof sz)) return E_INVALIDARG;
        D2D1_SIZE_U px = { std::max(sz.width, 1u), std::max(sz.height, 1u) };
        if (px.width > MAX_BITMAP || px.height > MAX_BITMAP) return D2DERR_EXCEEDS_MAX_BITMAP_SIZE;
        tt::CallRefs self_ref;
        this->AddRef();
        self_ref.hold(static_cast<ID2D1HwndRenderTarget *>(this));
        FLock l(core.factory);
        auto unwind_clips = [&]() {
            while (!core.clips.empty()) {
                ClipEntry e = std::move(core.clips.back());
                core.clips.pop_back();
                if (e.layer) core.unwind_layer(e, false);
            }
        };
        auto abort_frame = [&]() {
            unwind_clips();
            core.set_target(nullptr);
            core.effects_end_frame();
            core.drawing = false;
        };
        if (core.gdi_dc) core.gdi_free();
        if (core.drawing) core.leave();
        unwind_clips();
        D2D1_PIXEL_FORMAT pf = core.pf;
        core.set_target(nullptr);
        void *sc = core.swapchain;
        if (!sc) { abort_frame(); return E_FAIL; }
        HRESULT hr;
        {
            FUnlock u(core.factory);
            d3d::addref(sc);
            tt::UnwindUndo sc_u(sc, d3d::rel_unwind);
            hr = d3d::sc_resize(sc, px.width, px.height);
            sc_u.end();
            d3d::release(sc);
        }
        if (FAILED(hr)) { abort_frame(); return hr; }
        Bitmap *b = nullptr;
        UINT32 bopts = D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW | (core.gdi_compat ? (UINT32)D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE : 0u);
        if (FAILED(hr = bitmap_create(core.dev, px, nullptr, 0, { pf.format, D2D1_ALPHA_MODE_PREMULTIPLIED }, core.dpix, core.dpiy, bopts, &b))) {
            abort_frame();
            return hr;
        }
        if (core.gdi_dc) core.gdi_free();
        if (core.drawing) core.leave();
        if (!core.clips.empty()) unwind_clips();
        b->pf = pf;
        core.set_target(b);
        { FUnlock u(core.factory); b->Release(); }
        return S_OK;
    }
    HWND WINAPI GetHwnd() override { return core.hwnd; }
};
struct DCRTObj final : Com<DCRTObj, RTFront<ID2D1DCRenderTarget>> {
    RT core;
    DCRTObj() { r = &core; core.self = this; }
    void publish() { live_reg_obj(static_cast<ID2D1DCRenderTarget *>(this), &core, this, ObjKind::RenderTarget); }
    void unpublish() { live_unreg(static_cast<ID2D1DCRenderTarget *>(this)); }
    static void destroy(void *p) { rt_obj_destroy<DCRTObj>(p); }
    ~DCRTObj() { unpublish(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return rt_qi(this, &core, iid, out, { &IID_ID2D1DCRenderTarget }); }
    HRESULT WINAPI BindDC(HDC dc, const RECT *rc) override;
};
struct ContextObj final : Com<ContextObj, DCFront> {
    RT core;
    ContextObj() { r = &core; core.self = this; }
    void publish() { live_reg_obj(static_cast<ID2D1DeviceContext7 *>(this), &core, this, ObjKind::RenderTarget); }
    void unpublish() { live_unreg(static_cast<ID2D1DeviceContext7 *>(this)); }
    static void destroy(void *p) { rt_obj_destroy<ContextObj>(p); }
    ~ContextObj() { unpublish(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (is_context_iid(g)) { AddRef(); return tt_com_qi_publish_ref(out, static_cast<ID2D1DeviceContext7 *>(this), static_cast<ID2D1DeviceContext7 *>(this)); }
        return rt_qi_probed(this, &core, g, out, {}, false);
    }
};

static void rt_setup(RT &c, Factory *f, Device *d, RTKind k, float dx, float dy);
static void scratch_release(ContextObj *c) { if (c) c->Release(); }
/* One axis of a tile: the brush's [0, len] at about `scale` texels per unit. With the clamp extend mode only
 * the part that can be seen (v0..v1) and the edges it needs, otherwise whole, as the sampler repeats it. */
struct TileAxis {
    double k = 1, first = 0;   /* texels per unit, the first texel */
    UINT32 n = 1;
    TileAxis(double len, double scale, bool clamp, double v0, double v1, double cap)
    {
        for (;;) {
            double all = fmax(1, round(len * scale)), hi = all;
            k = all / len;
            if (clamp) {
                first = fmin(fmax(floor(v0 * k) - 1, 0), all - 1);
                hi = fmin(fmax(ceil(v1 * k) + 1, first + 1), all);
            }
            if (hi - first <= cap) { n = (UINT32)fmax(1, hi - first); return; }   /* 0: positions doubles cannot tell apart */
            scale *= cap / (hi - first) * 0.99;
        }
    }
};
template <class F> HRESULT RT::on_texture(Bitmap *t, F draw, const BrushSpace *space)
{
    if (!scratch) {
        scratch = new (std::nothrow) ContextObj();
        if (!scratch) return E_OUTOFMEMORY;
        dev->AddRef();
        rt_setup(scratch->core, factory, dev, RT_CONTEXT, 96, 96);
        scratch->core.pool_max = 4;   /* its size changes with every texture */
        scratch->publish();
    }
    ContextObj *sc = scratch;
    tt::IUnknown *self_r = self;
    self_r->AddRef();
    sc->AddRef();
    HRESULT out_hr = S_OK;
    {
        FUnlock unl(factory, /*defer_drain=*/true);
        tt::UnwindUndo self_u(self_r, pin_release_v);
        tt::UnwindUndo sc_u(static_cast<ID2D1DeviceContext7 *>(sc), pin_release_v);
        tt::UnwindUndo tile_end_undo((void *)nullptr, [](void *p) {
            RT *st = (RT *)p;
            if (!st) return;
            __atomic_store_n(&st->drawing, false, __ATOMIC_RELEASE);
            __atomic_store_n(&st->outer, (RT *)nullptr, __ATOMIC_RELEASE);
            __atomic_sub_fetch(&st->dev->tiles, 1, __ATOMIC_ACQ_REL);
        }, /*at_end=*/true);
        tt::UnwindUndo tile_guest_undo((void *)nullptr, [](void *p) {
            RT *st = (RT *)p;
            if (!st) return;
            FLock l(st->factory);
            st->drawing = false;
            st->set_target(nullptr);
            st->outer = nullptr;
        });
        unl.drain();
        {
            FLock rl(factory);
            RT &s = sc->core;
            /* draw() drops FLock around DrawImage: another thread drawing with this scratch meanwhile is refused */
            if (s.drawing) out_hr = D2DERR_WRONG_STATE;
            else {
                s.set_target(t);
                s.outer = this;
                s.dpix = space ? space->dpix : dpix; s.dpiy = space ? space->dpiy : dpiy; s.unit = space ? space->unit : unit;   /* for lists with pixel units */
                s.error = S_OK;
                s.drawing = true;
                tile_guest_undo.held(&s);
                {
                    tt::NoStop ns;
                    __atomic_add_fetch(&dev->tiles, 1, __ATOMIC_ACQ_REL);
                    tile_end_undo.held(&s);
                }
                s.clear(nullptr);
                draw(*sc);
                s.set_target(nullptr);
                tile_guest_undo.end();
                {
                    tt::NoStop ns;
                    tile_end_undo.end();
                    __atomic_store_n(&s.drawing, false, __ATOMIC_RELEASE);
                    __atomic_store_n(&s.outer, (RT *)nullptr, __ATOMIC_RELEASE);
                    __atomic_sub_fetch(&dev->tiles, 1, __ATOMIC_ACQ_REL);
                }
                out_hr = s.error;
            }
        }
        sc_u.end();
        self_u.end();
    }
    pin_release(static_cast<ID2D1DeviceContext7 *>(sc));
    pin_release(self_r);
    return out_hr;
}
HRESULT ContextHost::leaf(ID2D1Image *img, Bitmap *dst, double x, double y, double kx, double ky)
{
    return r->on_texture(dst, [&](ContextObj &c) {
        if (auto b = bitmap_of(img, r->factory)) {   /* its texels are dst's */
            c.core.unit = D2D1_UNIT_MODE_PIXELS;
            c.core.xf = IDENTITY;
            float l = (float)round(-x * kx), t = (float)round(-y * ky);
            D2D1_RECT_F d = { l, t, l + b->w, t + b->h };
            c.core.draw_bitmap(b.get(), &d, 1, false, nullptr);
            return;
        }
        double ux = pixels ? 1 : 96 / r->dpix, uy = pixels ? 1 : 96 / r->dpiy;
        c.core.xf = { (float)kx, 0, 0, (float)ky, (float)(-x * kx * ux), (float)(-y * ky * uy) };
        FUnlock du(r->factory);
        c.DrawImage(img, nullptr, nullptr, 1, D2D1_COMPOSITE_MODE_SOURCE_OVER);
    });
}
/* also of the contexts that draw below this one */
void RT::effects_end_frame()
{
    for (RT *x = this; x; x = x->scratch ? &x->scratch->core : nullptr) {
        x->effects.end_frame();
        x->tiles_end_frame();
    }
}
/* The source rectangle of an image brush as a texture the sampler can extend (the upper left corner of the
 * rectangle is the brush's origin): bitmaps with their own pixels, command lists and effects with the device's.
 * Drawn again for every use: what a list or bitmap shows may have changed. m: brush to device;
 * to_brush: the tile's texels to the brush. NULL: nothing to draw.
 * shortcut: a repeated list is at most 4096 texels wide, then stretched; draw the visible repeats if that shows. */
Bitmap *RT::image_tile(const BrushCore &c, const Mat &m, Mat *to_brush, const BrushSpace *space)
{
    double w = (double)c.src.right - c.src.left, h = (double)c.src.bottom - c.src.top;
    Mat inv;
    ClipInfo ci;
    if (!c.img || !(w > 0 && h > 0) || !isfinite(w) || !isfinite(h) || !invert(m, &inv) || !clip_info(ci, false)) return nullptr;
    auto bm = bitmap_of(c.img, factory);
    D2D1_RECT_F vis = bounds_of(inv, { (float)ci.sc.l, (float)ci.sc.t, (float)ci.sc.r, (float)ci.sc.b });
    double sx = bm ? bm->dpix / 96 : hypot(m._11, m._12), sy = bm ? bm->dpiy / 96 : hypot(m._21, m._22);
    if (!isfinite(sx) || !isfinite(sy) || !isfinite(vis.left) || !isfinite(vis.top) || !isfinite(vis.right) || !isfinite(vis.bottom)) return nullptr;
    const double repeat = 4096, whole = MAX_BITMAP;
    TileAxis x(w, sx, c.exx == 0, vis.left, vis.right, c.exx == 0 ? whole : fmax(repeat, bm ? bm->w : 0));
    TileAxis y(h, sy, c.exy == 0, vis.top, vis.bottom, c.exy == 0 ? whole : fmax(repeat, bm ? bm->h : 0));

    bool deep = fmt_linear(target->pf.format) || (bm && bm->pf.format != DXGI_FORMAT_B8G8R8A8_UNORM_ && bm->pf.format != DXGI_FORMAT_B8G8R8X8_UNORM_ && bm->pf.format != DXGI_FORMAT_R8G8B8A8_UNORM_);
    bm.reset();
    D2D1_PIXEL_FORMAT f = { deep ? (UINT32)FMT_RGBA16F : (UINT32)DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
    Bitmap *t = tile_pop(x.n, y.n, f.format);
    if (!t) {
        HRESULT hr = bitmap_create(dev, { x.n, y.n }, nullptr, 0, f, 96, 96, D2D1_BITMAP_OPTIONS_TARGET, &t);
        if (FAILED(hr)) { set_error(hr); return nullptr; }
    }
    /* Hold t off tiles across on_texture() (which drops FLock) so no concurrent MT thread
     * can evict, destroy, or steal t before we publish it back to tiles and return it to setup_brush. */
    tt::IUnknown *self_r = self;
    self_r->AddRef();
    ID2D1Image *img = c.img;
    img->AddRef();
    UINT32 u = space ? space->unit : unit;
    float dx = space ? space->dpix : dpix, dy = space ? space->dpiy : dpiy;
    D2D1_RECT_F src_r = c.src;
    UINT32 interp = c.interp;
    HRESULT hr = S_OK;
    {
        FUnlock unl(factory, /*defer_drain=*/true);
        tt::UnwindUndo self_u(self_r, pin_release_v);
        tt::UnwindUndo img_u(img, pin_release_v);
        tt::UnwindUndo t_u(static_cast<ID2D1Bitmap1 *>(t), pin_release_v);
        unl.drain();
        {
            FLock rl(factory);
            hr = on_texture(t, [&](ContextObj &s) {
                bool px = u == D2D1_UNIT_MODE_PIXELS;
                double ux = px ? 1 : 96 / dx, uy = px ? 1 : 96 / dy;
                s.core.xf = { (float)(x.k * ux), 0, 0, (float)(y.k * uy), (float)((-src_r.left * x.k - x.first) * ux), (float)((-src_r.top * y.k - y.first) * uy) };
                FUnlock du(factory);
                s.DrawImage(img, nullptr, nullptr, interp, D2D1_COMPOSITE_MODE_SOURCE_OVER);
            }, space);
        }
        img_u.end();
        img->Release();
        t_u.end();
        if (FAILED(hr)) static_cast<ID2D1Bitmap1 *>(t)->Release();
        self_u.end();
    }
    pin_release(self_r);
    if (FAILED(hr)) { set_error(hr); return nullptr; }
    uint64_t tb = tile_bytes(t);
    tile_trim(tb, TILE_CACHE_MAX);
    if (!tt::try_vec_grow(tiles, tiles.size() + 1u)) {
        pin_release(static_cast<ID2D1Bitmap1 *>(t));
        set_error(E_OUTOFMEMORY);
        return nullptr;
    }
    tiles.push_back({ t, tile_frame });
    tiles_bytes += tb;
    *to_brush = { (float)(1 / x.k), 0, 0, (float)(1 / y.k), (float)(x.first / x.k), (float)(y.first / y.k) };
    return t;
}

/* Iterative CommandList replay on DCFront: handles arbitrarily deep nested CommandList DrawImage calls
 * and nested ImageBrush(CommandList) fills in O(1) C++ stack, O(1) scratch ContextObj, and O(1) FLock depth. */
struct PlayFrame {
    DCFront *dc = nullptr;
    CommandList *cl = nullptr;   /* AddRef'd */
    size_t idx = 0;
    Mat base[2] = { IDENTITY, IDENTITY };
    Mat m = IDENTITY;
    UINT32 unit = 0;
    bool drawn = false;
    UINT32 saved_aa = 0, saved_text_aa = 0, saved_blend = 0, saved_unit = 0;
    D2D1_TAG saved_t1 = 0, saved_t2 = 0;
    Mat saved_xf = IDENTITY;
    tt::ComBox<IDWriteRenderingParams> saved_params;
    size_t clip_depth = 0;
    RT::PrebakedTile prebaked[2];
    size_t prebaked_count = 0;
    /* tile frame state (when rendering an ImageBrush's CommandList onto root->scratch) */
    bool is_tile = false;
    const ID2D1Brush *tile_brush = nullptr;
    Bitmap *tile_bmp = nullptr;      /* AddRef'd; moved to parent prebaked on normal pop */
    Mat tile_to_brush = IDENTITY;
    Bitmap *prev_target = nullptr;   /* AddRef'd (swapped out of scratch) */
    const RT *prev_outer = nullptr;
    float prev_dpix = 96, prev_dpiy = 96;
    UINT32 prev_rt_unit = 0;
    HRESULT prev_error = S_OK;
    bool prev_drawing = false;
    std::vector<ClipEntry> prev_clips;
    const RT::PrebakedTile *prev_prebaked = nullptr;
    size_t prev_prebaked_count = 0;
    bool pushed_tile_target = false;
};
static tt::FiberObj<std::vector<const CommandList *>> tl_list_replay;

struct PlayState {
    RT *root_r = nullptr;
    Device *dev = nullptr;
    ContextObj *scratch = nullptr;   /* AddRef'd once when first tile frame activates */
    const std::vector<const Bitmap *> *prev_tile_targets = nullptr;
    std::vector<const Bitmap *> tile_targets;
    size_t active_prev = 0;
    std::vector<PlayFrame> frames;
    int active_tiles = 0;
    PlayState *next_retired = nullptr;
};
static void play_release_prebaked(PlayFrame &fr, RT *pool_rt, bool recycle)
{
    if (fr.dc && fr.dc->r && fr.dc->r->prebaked == fr.prebaked) {
        fr.dc->r->prebaked = nullptr;
        fr.dc->r->prebaked_count = 0;
    }
    for (size_t i = 0; i < fr.prebaked_count; i++) {
        Bitmap *t = fr.prebaked[i].tile;
        fr.prebaked[i].tile = nullptr;
        if (!t) continue;
        if (recycle && pool_rt) {
            uint64_t tb = RT::tile_bytes(t);
            if (tb <= RT::TILE_CACHE_BYTES) {
                pool_rt->tile_trim(tb, RT::TILE_CACHE_MAX);
                if (tt::try_vec_grow(pool_rt->tiles, pool_rt->tiles.size() + 1u)) {
                    pool_rt->tiles.push_back({ t, pool_rt->tile_frame });
                    pool_rt->tiles_bytes += tb;
                    continue;
                }
            }
        }
        pin_release(static_cast<ID2D1Bitmap1 *>(t));
    }
    fr.prebaked_count = 0;
}
static void play_pop_frame(PlayState *st, bool unwinding)
{
    PlayFrame &fr = st->frames.back();
    RT *cur_r = fr.dc->r;
    play_release_prebaked(fr, st->root_r, !unwinding);
    as_image_leave(cur_r, fr.clip_depth);
    cur_r->aa = fr.saved_aa;
    cur_r->text_aa = fr.saved_text_aa;
    cur_r->blend = fr.saved_blend;
    cur_r->unit = fr.saved_unit;
    cur_r->tag1 = fr.saved_t1;
    cur_r->tag2 = fr.saved_t2;
    cur_r->xf = fr.saved_xf;
    tt::ComBox<IDWriteRenderingParams> replaced = std::move(cur_r->params);
    cur_r->params = std::move(fr.saved_params);
    Bitmap *drop_t = nullptr, *prev_t = nullptr, *done_tile = nullptr;
    void *old_staging = nullptr;
    if (fr.is_tile) {
        HRESULT tile_hr = cur_r->error;
        cur_r->clips.swap(fr.prev_clips);
        prev_t = fr.prev_target;
        fr.prev_target = nullptr;
        drop_t = cur_r->swap_target(prev_t, &old_staging);
        if (fr.pushed_tile_target && !st->tile_targets.empty()) st->tile_targets.pop_back();
        cur_r->prebaked = fr.prev_prebaked;
        cur_r->prebaked_count = fr.prev_prebaked_count;
        cur_r->dpix = fr.prev_dpix;
        cur_r->dpiy = fr.prev_dpiy;
        cur_r->unit = fr.prev_rt_unit;
        cur_r->error = fr.prev_error;
        {
            tt::NoStop ns;
            __atomic_store_n(&cur_r->drawing, fr.prev_drawing, __ATOMIC_RELEASE);
            __atomic_store_n(&cur_r->outer, fr.prev_outer, __ATOMIC_RELEASE);
            if (__atomic_load_n(&st->active_tiles, __ATOMIC_ACQUIRE) > 0) {
                __atomic_sub_fetch(&st->dev->tiles, 1, __ATOMIC_ACQ_REL);
                __atomic_sub_fetch(&st->active_tiles, 1, __ATOMIC_ACQ_REL);
            }
        }
        done_tile = fr.tile_bmp;
        fr.tile_bmp = nullptr;
        if (!unwinding && st->frames.size() >= 2) {
            PlayFrame &parent = st->frames[st->frames.size() - 2];
            if (FAILED(tile_hr)) {
                parent.dc->r->set_error(tile_hr);
            } else if (done_tile && parent.prebaked_count < 2) {
                parent.prebaked[parent.prebaked_count++] = { fr.tile_brush, done_tile, fr.tile_to_brush };
                done_tile = nullptr;
            }
        }
    }
    CommandList *cl = fr.cl;
    fr.cl = nullptr;
    st->frames.pop_back();
    if (auto *rv = tl_list_replay.peek(); rv && rv->size() > st->active_prev) rv->pop_back();
    if (drop_t) pin_release(static_cast<ID2D1Bitmap1 *>(drop_t));
    if (prev_t) pin_release(static_cast<ID2D1Bitmap1 *>(prev_t));
    if (done_tile) pin_release(static_cast<ID2D1Bitmap1 *>(done_tile));
    if (cl) pin_release(static_cast<ID2D1CommandList *>(cl));
    if (replaced || old_staging) {
        auto *rep = replaced.detach();
        FUnlock u(cur_r->factory, /*defer_drain=*/true);
        tt::UnwindUndo ru(rep, [](void *p) { if (p && !tt_unwind_ending) static_cast<tt::ComBoxNode<IDWriteRenderingParams> *>(p)->release(); });
        tt::UnwindUndo su(old_staging, d3d::rel_unwind);
        u.drain();
        ru.end();
        if (rep) rep->release();
        su.end();
        d3d::release(old_staging);
    }
}
static constexpr unsigned PLAY_STATE_POOL_CAP = 64;
static PlayState *g_play_state_pool[PLAY_STATE_POOL_CAP];
static int32_t g_play_state_pool_n = 0;
static uint32_t g_play_state_pool_hint = 0;

static PlayState *play_state_pool_try_pop()
{
    if (__atomic_load_n(&g_play_state_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_play_state_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < PLAY_STATE_POOL_CAP; i++) {
        unsigned idx = (start + i) & (PLAY_STATE_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_play_state_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (PlayState *st = __atomic_exchange_n(&g_play_state_pool[idx], (PlayState *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_play_state_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_play_state_pool_hint, idx, __ATOMIC_RELAXED);
            return st;
        }
    }
    return nullptr;
}

static bool play_state_pool_try_push(PlayState *st)
{
    if (!st || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_play_state_pool_n, __ATOMIC_RELAXED) >= (int32_t)PLAY_STATE_POOL_CAP) return false;
    st->root_r = nullptr;
    st->dev = nullptr;
    st->scratch = nullptr;
    st->prev_tile_targets = nullptr;
    st->tile_targets.clear();
    st->active_prev = 0;
    st->frames.clear();
    st->active_tiles = 0;
    st->next_retired = nullptr;
    unsigned start = __atomic_load_n(&g_play_state_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < PLAY_STATE_POOL_CAP; i++) {
        unsigned idx = (start + i) & (PLAY_STATE_POOL_CAP - 1u);
        if (__atomic_load_n(&g_play_state_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        PlayState *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_play_state_pool[idx], &exp, st, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_play_state_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_play_state_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}

static PlayState *g_d2d_retired_play_states = nullptr;

static void play_state_repush_list(PlayState *list)
{
    if (!list) return;
    PlayState *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    PlayState *h = __atomic_load_n(&g_d2d_retired_play_states, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_d2d_retired_play_states, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void play_state_repush_cb(void *p) { play_state_repush_list(static_cast<PlayState *>(p)); }
static void play_state_repush_end_cb(void *p)
{
    if (tt_unwind_ending && p) play_state_repush_list(static_cast<PlayState *>(p));
}
static void play_state_drain_retired_one(void *raw)
{
    auto *st = static_cast<PlayState *>(raw);
    if (!st) return;
    if (tt_unwind_ending) { play_state_repush_list(st); return; }
    tt::UnwindUndo again(st, play_state_drain_retired_one);
    tt::UnwindUndo end_repush(st, play_state_repush_end_cb, /*at_end=*/true);
    while (!st->frames.empty()) {
        PlayFrame &fr = st->frames.back();
        for (size_t i = 0; i < fr.prebaked_count; i++) {
            if (Bitmap *t = fr.prebaked[i].tile) {
                fr.prebaked[i].tile = nullptr;
                pin_release(static_cast<ID2D1Bitmap1 *>(t));
            }
        }
        fr.prebaked_count = 0;
        while (!fr.prev_clips.empty()) {
            ClipEntry &e = fr.prev_clips.back();
            if (Bitmap *sb = e.saved) { e.saved = nullptr; pin_release(static_cast<ID2D1Bitmap1 *>(sb)); }
            if (Bitmap *tx = e.tex) { e.tex = nullptr; pin_release(static_cast<ID2D1Bitmap1 *>(tx)); }
            if (tt::IUnknown *ob = e.opacity_brush) { e.opacity_brush = nullptr; pin_release(ob); }
            if (Layer *lo = e.layer_obj) { e.layer_obj = nullptr; lo->in_use = false; pin_release(static_cast<ID2D1Layer *>(lo)); }
            fr.prev_clips.pop_back();
        }
        if (Bitmap *t = fr.tile_bmp) { fr.tile_bmp = nullptr; pin_release(static_cast<ID2D1Bitmap1 *>(t)); }
        if (Bitmap *pt = fr.prev_target) { fr.prev_target = nullptr; pin_release(static_cast<ID2D1Bitmap1 *>(pt)); }
        if (CommandList *cl = fr.cl) { fr.cl = nullptr; pin_release(static_cast<ID2D1CommandList *>(cl)); }
        fr.saved_params.reset();
        st->frames.pop_back();
    }
    if (ContextObj *sc = st->scratch) {
        st->scratch = nullptr;
        pin_release(static_cast<ID2D1DeviceContext7 *>(sc));
    }
    if (st->frames.capacity() > 64) std::vector<PlayFrame>().swap(st->frames);
    if (st->tile_targets.capacity() > 64) std::vector<const Bitmap *>().swap(st->tile_targets);
    bool pushed = false;
    {
        tt::NoStop ns;
        end_repush.end();
        again.end();
        pushed = play_state_pool_try_push(st);
    }
    if (!pushed) delete st;
}
/* Drained strictly from unlocked D2D1 entry points (never inside TT_RETIRE_DRAIN_HOOK, as pin_release invokes guest COM). */
void d2d_drain_retired_play_states()
{
    if (__builtin_expect(!__atomic_load_n(&g_d2d_retired_play_states, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb() || t_flock_factory.get() != nullptr, 0))
        return;
    tt::UnwindUndo repush((void *)nullptr, play_state_repush_cb, /*at_end=*/true);
    PlayState *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_d2d_retired_play_states, (PlayState *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        PlayState *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        play_state_drain_retired_one(cur);
    }
    repush.end();
}
static void play_state_end_cleanup(void *raw)
{
    auto *st = static_cast<PlayState *>(raw);
    if (!st || !tt_unwind_ending) return;
    int n = __atomic_exchange_n(&st->active_tiles, 0, __ATOMIC_ACQ_REL);
    if (n > 0) {
        if (st->dev) __atomic_sub_fetch(&st->dev->tiles, n, __ATOMIC_ACQ_REL);
        if (st->scratch) {
            __atomic_store_n(&st->scratch->core.drawing, false, __ATOMIC_RELEASE);
            __atomic_store_n(&st->scratch->core.outer, (const RT *)nullptr, __ATOMIC_RELEASE);
        }
    }
    if (st->scratch && st->scratch->core.tile_targets == &st->tile_targets)
        st->scratch->core.tile_targets = st->prev_tile_targets;
    st->root_r = nullptr;
    st->dev = nullptr;
    play_state_repush_list(st);
}
static void play_state_cleanup(void *raw);
static void play_state_cleanup_handoff(PlayState *st, tt::UnwindUndo *outer_end, tt::UnwindUndo *outer_guest)
{
    if (!st) return;
    if (tt_unwind_ending) { play_state_end_cleanup(st); return; }
    tt::UnwindUndo again((void *)nullptr, play_state_cleanup);
    tt::UnwindUndo again_end((void *)nullptr, play_state_end_cleanup, /*at_end=*/true);
    {
        tt::NoStop ns;
        again.held(st);
        again_end.held(st);
        if (outer_end) outer_end->end();
        if (outer_guest) outer_guest->end();
    }
    {
        FLock fl(st->root_r->factory);
        while (!st->frames.empty()) play_pop_frame(st, true);
        if (st->scratch) {
            st->scratch->core.tile_targets = st->prev_tile_targets;
            ContextObj *sc = st->scratch;
            st->scratch = nullptr;
            pin_release(static_cast<ID2D1DeviceContext7 *>(sc));
        }
    }
    if (!tt_unwind_ending && tt_cur_fiber_tls) {
        if (auto *rv = tl_list_replay.peek(); rv && rv->size() > st->active_prev) rv->resize(st->active_prev);
    }
    if (st->frames.capacity() > 64) std::vector<PlayFrame>().swap(st->frames);
    if (st->tile_targets.capacity() > 64) std::vector<const Bitmap *>().swap(st->tile_targets);
    bool pushed = false;
    {
        tt::NoStop ns;
        again_end.end();
        again.end();
        pushed = play_state_pool_try_push(st);
    }
    if (!pushed) delete st;
}
static void play_state_cleanup(void *raw)
{
    play_state_cleanup_handoff(static_cast<PlayState *>(raw), nullptr, nullptr);
}
void DCFront::play_list(CommandList *l, D2D1_POINT_2F o, const D2D1_RECT_F *rect, UINT32 composite)
{
    if (!r->can_draw()) return;
    if (l->dev->factory != r->factory) { r->set_error(D2DERR_WRONG_FACTORY); return; }   /* as image_bounds */
    if (l->dev->dev != r->dev->dev) { r->set_error(D2DERR_WRONG_RESOURCE_DOMAIN); return; }
    if (FAILED(l->usable())) { r->set_error(l->usable()); return; }
    auto *rv0 = tl_list_replay.get();
    if (!rv0) { r->set_error(E_OUTOFMEMORY); return; }
    if (std::find(rv0->begin(), rv0->end(), l) != rv0->end()) {
        r->set_error(D2DERR_CYCLIC_GRAPH);
        return;
    }
    if (tt_stack_ends(65536)) { r->set_error(E_OUTOFMEMORY); return; }

    Device *dev = r->dev;
    ComPin dev_pin(dev);
    tt::UnwindUndo guest_undo((void *)nullptr, play_state_cleanup);
    tt::UnwindUndo end_undo((void *)nullptr, play_state_end_cleanup, /*at_end=*/true);
    PlayState *st = nullptr;
    {
        tt::NoStop ns;
        st = play_state_pool_try_pop();
        if (!st) st = new (std::nothrow) PlayState();
        if (st) {
            st->root_r = r;
            st->dev = dev;
            st->scratch = nullptr;
            st->prev_tile_targets = nullptr;
            st->tile_targets.clear();
            st->active_prev = rv0->size();
            st->frames.clear();
            st->active_tiles = 0;
            st->next_retired = nullptr;
            guest_undo.held(st);
            end_undo.held(st);
        }
    }
    if (!st) { r->set_error(E_OUTOFMEMORY); return; }

    auto push_list = [&](DCFront *target_dc, CommandList *sub, D2D1_POINT_2F off, const D2D1_RECT_F *sub_rect, UINT32 comp) {
        RT *tr = target_dc->r;
        if (!tr->can_draw()) return;
        if (sub->dev->factory != tr->factory) { tr->set_error(D2DERR_WRONG_FACTORY); return; }
        if (sub->dev->dev != tr->dev->dev) { tr->set_error(D2DERR_WRONG_RESOURCE_DOMAIN); return; }
        if (FAILED(sub->usable())) { tr->set_error(sub->usable()); return; }
        auto *rv = tl_list_replay.get();
        if (!rv) { tr->set_error(E_OUTOFMEMORY); return; }
        if (std::find(rv->begin(), rv->end(), sub) != rv->end()) {
            tr->set_error(D2DERR_CYCLIC_GRAPH);
            return;
        }
        Mat world = mul(Mat{ 1, 0, 0, 1, off.x - (sub_rect ? sub_rect->left : 0), off.y - (sub_rect ? sub_rect->top : 0) }, tr->xf);
        D2D1_RECT_F bounds = { 0, 0, 0, 0 };
        if (comp == D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY) {
            HRESULT hr = sub_rect ? S_OK : target_dc->image_bounds(sub, world, &bounds);
            if (FAILED(hr)) { tr->set_error(hr); return; }
            if (sub_rect) bounds = bounds_of(world, *sub_rect);
            rv = tl_list_replay.get();
            if (!rv) { tr->set_error(E_OUTOFMEMORY); return; }
        }
        if (!tt::try_vec_grow(*rv, rv->size() + 1u) ||
            !tt::try_vec_grow(st->frames, st->frames.size() + 1u)) {
            tr->set_error(E_OUTOFMEMORY);
            return;
        }
        sub->AddRef();
        rv->push_back(sub);
        PlayFrame fr;
        fr.dc = target_dc;
        fr.cl = sub;
        target_dc->list_bases(world, fr.base);
        fr.saved_aa = tr->aa;
        fr.saved_text_aa = tr->text_aa;
        fr.saved_blend = tr->blend;
        fr.saved_unit = tr->unit;
        fr.saved_t1 = tr->tag1;
        fr.saved_t2 = tr->tag2;
        fr.saved_xf = tr->xf;
        fr.saved_params = tr->params;
        fr.clip_depth = tr->clips.size();
        st->frames.push_back(std::move(fr));
        size_t entered_depth = 0;
        if (!as_image_enter(tr, world, sub_rect, &bounds, sub->group || comp, comp, &entered_depth)) {
            st->frames.back().idx = sub->ops.size();
            return;
        }
        target_dc->SetTextRenderingParams(nullptr);
        Mat x = st->frames.back().base[0];
        target_dc->SetTransform(&x);
    };

    /* Returns: 1 = pushed child tile frame, -1 = error set (skip op), 0 = no prebake needed */
    auto try_prebake_brush = [&](PlayFrame &cur, ID2D1Brush *b) -> int {
        if (!b) return 0;
        RT *tr = cur.dc->r;
        if (!tr->can_draw()) return 0;
        for (size_t i = 0; i < cur.prebaked_count; i++)
            if (cur.prebaked[i].brush == b) return 0;
        auto bc = brush_core(b);
        if (!bc || bc->factory != tr->factory || bc->kind != BR_IMAGE) return 0;
        auto sub_pin = list_of(bc->img);
        if (!sub_pin) return 0;
        CommandList *sub = sub_pin.get();
        Mat m = mul(bc->xf, tr->dev_xf()), inv;
        double w = (double)bc->src.right - bc->src.left, h = (double)bc->src.bottom - bc->src.top;
        ClipInfo ci;
        if (!(w > 0 && h > 0) || !isfinite(w) || !isfinite(h) || !invert(m, &inv) || !tr->clip_info(ci, false)) return 0;
        D2D1_RECT_F vis = bounds_of(inv, { (float)ci.sc.l, (float)ci.sc.t, (float)ci.sc.r, (float)ci.sc.b });
        double sx = hypot(m._11, m._12), sy = hypot(m._21, m._22);
        if (!isfinite(sx) || !isfinite(sy) || !isfinite(vis.left) || !isfinite(vis.top) || !isfinite(vis.right) || !isfinite(vis.bottom)) return 0;
        if (sub->dev->factory != tr->factory) { tr->set_error(D2DERR_WRONG_FACTORY); return -1; }
        if (sub->dev->dev != tr->dev->dev) { tr->set_error(D2DERR_WRONG_RESOURCE_DOMAIN); return -1; }
        if (FAILED(sub->usable())) { tr->set_error(sub->usable()); return -1; }
        if (auto *rv_chk = tl_list_replay.peek(); rv_chk && std::find(rv_chk->begin(), rv_chk->end(), sub) != rv_chk->end()) {
            tr->set_error(D2DERR_CYCLIC_GRAPH);
            return -1;
        }
        const double repeat = 4096, whole = MAX_BITMAP;
        TileAxis x(w, sx, bc->exx == 0, vis.left, vis.right, bc->exx == 0 ? whole : repeat);
        TileAxis y(h, sy, bc->exy == 0, vis.top, vis.bottom, bc->exy == 0 ? whole : repeat);
        bool deep = fmt_linear(tr->target->pf.format);
        D2D1_PIXEL_FORMAT f = { deep ? (UINT32)FMT_RGBA16F : (UINT32)DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
        Bitmap *tile = r->tile_pop(x.n, y.n, f.format);
        if (!tile) {
            HRESULT hr = bitmap_create(dev, { x.n, y.n }, nullptr, 0, f, 96, 96, D2D1_BITMAP_OPTIONS_TARGET, &tile);
            if (FAILED(hr)) { tr->set_error(hr); return -1; }
        }
        if (!r->scratch) {
            r->scratch = new (std::nothrow) ContextObj();
            if (!r->scratch) { pin_release(static_cast<ID2D1Bitmap1 *>(tile)); tr->set_error(E_OUTOFMEMORY); return -1; }
            dev->AddRef();
            rt_setup(r->scratch->core, r->factory, dev, RT_CONTEXT, 96, 96);
            r->scratch->core.pool_max = 4;
            r->scratch->publish();
        }
        if (!st->scratch) {
            r->scratch->AddRef();
            st->scratch = r->scratch;
            st->prev_tile_targets = st->scratch->core.tile_targets;
            st->scratch->core.tile_targets = &st->tile_targets;
        }
        auto *rv_pb = tl_list_replay.get();
        if (!rv_pb || !tt::try_vec_grow(*rv_pb, rv_pb->size() + 1u) ||
            !tt::try_vec_grow(st->frames, st->frames.size() + 1u) ||
            !tt::try_vec_grow(st->tile_targets, st->tile_targets.size() + 1u)) {
            pin_release(static_cast<ID2D1Bitmap1 *>(tile));
            tr->set_error(E_OUTOFMEMORY);
            return -1;
        }
        RT &s = st->scratch->core;
        PlayFrame fr;
        fr.is_tile = true;
        fr.dc = st->scratch;
        fr.cl = sub;
        fr.tile_brush = b;
        fr.tile_bmp = tile;
        fr.tile_to_brush = { (float)(1 / x.k), 0, 0, (float)(1 / y.k), (float)(x.first / x.k), (float)(y.first / y.k) };
        void *old_staging = nullptr;
        fr.prev_target = s.swap_target(tile, &old_staging);
        if (fr.prev_target) {
            st->tile_targets.push_back(fr.prev_target);
            fr.pushed_tile_target = true;
        }
        fr.prev_outer = s.outer;
        fr.prev_dpix = s.dpix;
        fr.prev_dpiy = s.dpiy;
        fr.prev_rt_unit = s.unit;
        fr.prev_error = s.error;
        fr.prev_drawing = s.drawing;
        fr.prev_clips.swap(s.clips);
        fr.prev_prebaked = s.prebaked;
        fr.prev_prebaked_count = s.prebaked_count;
        fr.saved_aa = s.aa;
        fr.saved_text_aa = s.text_aa;
        fr.saved_blend = s.blend;
        fr.saved_unit = s.unit;
        fr.saved_t1 = s.tag1;
        fr.saved_t2 = s.tag2;
        fr.saved_xf = s.xf;
        fr.saved_params = s.params;
        fr.clip_depth = 0;
        s.aa = 0;
        s.text_aa = 0;
        s.blend = 0;
        s.dpix = tr->dpix;
        s.dpiy = tr->dpiy;
        s.unit = tr->unit;
        s.error = S_OK;
        s.prebaked = nullptr;
        s.prebaked_count = 0;
        {
            tt::NoStop ns;
            __atomic_store_n(&s.drawing, true, __ATOMIC_RELEASE);
            __atomic_store_n(&s.outer, r, __ATOMIC_RELEASE);
            __atomic_add_fetch(&dev->tiles, 1, __ATOMIC_ACQ_REL);
            __atomic_add_fetch(&st->active_tiles, 1, __ATOMIC_ACQ_REL);
        }
        bool px = tr->unit == D2D1_UNIT_MODE_PIXELS;
        double ux = px ? 1 : 96 / tr->dpix, uy = px ? 1 : 96 / tr->dpiy;
        Mat tile_xf = { (float)(x.k * ux), 0, 0, (float)(y.k * uy),
                        (float)((-bc->src.left * x.k - x.first) * ux), (float)((-bc->src.top * y.k - y.first) * uy) };
        s.xf = tile_xf;
        st->scratch->list_bases(tile_xf, fr.base);
        sub->AddRef();
        rv_pb->push_back(sub);
        st->frames.push_back(std::move(fr));
        if (old_staging) { FUnlock u(s.factory); d3d::release(old_staging); }
        s.clear(nullptr);
        D2D1_RECT_F dummy = { 0, 0, 0, 0 };
        size_t entered_depth = 0;
        if (!as_image_enter(&s, tile_xf, nullptr, &dummy, sub->group, D2D1_COMPOSITE_MODE_SOURCE_OVER, &entered_depth)) {
            st->frames.back().idx = sub->ops.size();
            return 1;
        }
        st->scratch->SetTextRenderingParams(nullptr);
        Mat xf0 = st->frames.back().base[0];
        st->scratch->SetTransform(&xf0);
        return 1;
    };

    push_list(this, l, o, rect, composite);

    while (!st->frames.empty()) {
        PlayFrame &cur = st->frames.back();
        if (cur.idx >= cur.cl->ops.size()) {
            play_pop_frame(st, false);
            continue;
        }
        const size_t op_idx = cur.idx++;
        const ListOp &op = cur.cl->ops[op_idx];
        DCFront *dc = cur.dc;
        RT *tr = dc->r;

        /* Prebake ImageBrush(CommandList) operands iteratively before running the op */
        ID2D1Brush *b0 = nullptr, *b1 = nullptr;
        switch (op.op) {
        case ListOp::GLYPHS: b0 = (ID2D1Brush *)op.o[2]; break;
        case ListOp::LINE: case ListOp::GEOMETRY: case ListOp::RECTANGLE: case ListOp::OPACITY_MASK:
        case ListOp::MESH: case ListOp::INK: case ListOp::FILL_RECTANGLE:
            b0 = (ID2D1Brush *)op.o[1]; break;
        case ListOp::FILL_GEOMETRY:
            b0 = (ID2D1Brush *)op.o[1]; b1 = (ID2D1Brush *)op.o[2]; break;
        default: break;
        }
        if (b0 || b1) {
            int pb = try_prebake_brush(cur, b0);
            if (pb == 0 && b1) pb = try_prebake_brush(cur, b1);
            if (pb == 1) {
                st->frames[st->frames.size() - 2].idx = op_idx;
                continue;
            }
            if (pb < 0) {
                play_release_prebaked(cur, r, true);
                continue;
            }
        }

        if (cur.prebaked_count) {
            tr->prebaked = cur.prebaked;
            tr->prebaked_count = cur.prebaked_count;
        }
        const D2D1_RECT_F *r0 = op.has0 ? &op.r[0] : nullptr;
        const D2D1_RECT_F *r1 = op.has1 ? &op.r[1] : nullptr;
        auto *sb1 = (ID2D1Brush *)op.o[1];
        auto *ss2 = (ID2D1StrokeStyle *)op.o[2];
        switch (op.op) {
        case ListOp::AA: dc->SetAntialiasMode(op.u); break;
        case ListOp::TEXT_AA: dc->SetTextAntialiasMode(op.u); break;
        case ListOp::TAGS: dc->SetTags(op.t[0], op.t[1]); break;
        case ListOp::PARAMS: dc->SetTextRenderingParams((IDWriteRenderingParams *)op.o[0]); break;
        case ListOp::TRANSFORM: {
            cur.m = op.m;
            Mat x = mul(cur.m, cur.base[cur.unit]);
            dc->SetTransform(&x);
            break;
        }
        case ListOp::BLEND: dc->SetPrimitiveBlend(op.u); break;
        case ListOp::UNIT: {
            cur.unit = op.u == D2D1_UNIT_MODE_PIXELS;
            dc->SetUnitMode(op.u);
            Mat x = mul(cur.m, cur.base[cur.unit]);
            dc->SetTransform(&x);
            break;
        }
        case ListOp::CLEAR:
            if (cur.drawn || op.c.a != 0) { dc->Clear(&op.c); cur.drawn = true; }
            break;
        case ListOp::GLYPHS:
            dc->DrawGlyphRun1(op.p[0], (const DWRITE_GLYPH_RUN *)op.o[0], (const DWRITE_GLYPH_RUN_DESCRIPTION *)op.o[1], (ID2D1Brush *)op.o[2], op.u);
            cur.drawn = true;
            break;
        case ListOp::LINE: dc->DrawLine(op.p[0], op.p[1], sb1, op.f, ss2); cur.drawn = true; break;
        case ListOp::GEOMETRY: dc->DrawGeometry((ID2D1Geometry *)op.o[0], sb1, op.f, ss2); cur.drawn = true; break;
        case ListOp::RECTANGLE: dc->DrawRectangle(&op.r[0], sb1, op.f, ss2); cur.drawn = true; break;
        case ListOp::BITMAP:
            dc->DrawBitmap1((ID2D1Bitmap *)op.o[0], r0, op.f, op.u, r1, (const D2D1_MATRIX_4X4_F *)op.o[1]);
            cur.drawn = true;
            break;
        case ListOp::IMAGE: {
            ID2D1Image *img = (ID2D1Image *)op.o[0];
            cur.drawn = true;
            if (auto sub = list_of(img)) {
                D2D1_POINT_2F sub_o = op.has0 ? op.p[0] : D2D1_POINT_2F{ 0, 0 };
                push_list(dc, sub.get(), sub_o, r1, op.u2);
            } else {
                dc->DrawImage(img, op.has0 ? &op.p[0] : nullptr, r1, op.u, op.u2);
            }
            break;
        }
        case ListOp::OPACITY_MASK: dc->FillOpacityMask1((ID2D1Bitmap *)op.o[0], sb1, r0, r1); cur.drawn = true; break;
        case ListOp::MESH: dc->FillMesh((tt::IUnknown *)op.o[0], sb1); cur.drawn = true; break;
        case ListOp::INK: dc->DrawInk((tt::IUnknown *)op.o[0], sb1, (tt::IUnknown *)op.o[2]); cur.drawn = true; break;
        case ListOp::SPRITES:
            dc->DrawSpriteBatch((tt::IUnknown *)op.o[0], op.n[0], op.n[1], (ID2D1Bitmap *)op.o[1], op.u, op.u2);
            cur.drawn = true;
            break;
        case ListOp::GRADIENT_MESH: dc->DrawGradientMesh((tt::IUnknown *)op.o[0]); cur.drawn = true; break;
        case ListOp::GDI_METAFILE: dc->DrawGdiMetafile((tt::IUnknown *)op.o[0], op.has0 ? &op.p[0] : nullptr); cur.drawn = true; break;
        case ListOp::GDI_METAFILE1: dc->DrawGdiMetafile1((tt::IUnknown *)op.o[0], r0, r1); cur.drawn = true; break;
        case ListOp::FILL_GEOMETRY: dc->FillGeometry((ID2D1Geometry *)op.o[0], sb1, (ID2D1Brush *)op.o[2]); cur.drawn = true; break;
        case ListOp::FILL_RECTANGLE: dc->FillRectangle(&op.r[0], sb1); cur.drawn = true; break;
        case ListOp::PUSH_CLIP: dc->PushAxisAlignedClip(&op.r[0], op.u); break;
        case ListOp::PUSH_LAYER: dc->PushLayer1((const D2D1_LAYER_PARAMETERS *)op.o[0], nullptr); break;
        case ListOp::POP_CLIP: dc->PopAxisAlignedClip(); break;
        case ListOp::POP_LAYER: dc->PopLayer(); break;
        default: tr->set_error(D2DERR_INTERNAL_ERROR); break;
        }
        /* Release prebaked tiles on the frame that just ran (note: IMAGE may have pushed a new frame) */
        if (op.op != ListOp::IMAGE) play_release_prebaked(st->frames.back(), r, true);
    }

    play_state_cleanup_handoff(st, &end_undo, &guest_undo);
}

HRESULT WINAPI DCRTObj::BindDC(HDC dc, const RECT *rc)
{
    if (!dc || !rc) return E_INVALIDARG;
    RECT r;
    memcpy(&r, rc, sizeof r);   /* Win11 26100 faults on bad rc before FLock */
    ComPin self_pin(static_cast<ID2D1DCRenderTarget *>(this));
    FLock l(core.factory);
    const auto &gu = gdi_user();
    if (gu.GetObjectType) { DWORD ot = gu.GetObjectType(dc); if (ot != 3 /* OBJ_DC */ && ot != 10 /* OBJ_MEMDC */ && ot != 12 /* OBJ_ENHMETADC */) return E_INVALIDARG; }
    if (core.drawing) return D2DERR_WRONG_STATE;
    int64_t w = (int64_t)r.right - r.left, h = (int64_t)r.bottom - r.top;   /* (32 bits wrap: {INT_MAX, 0, INT_MIN + 10, 10} was 11 wide) */
    if (w < 0 || h < 0 || w > MAX_BITMAP || h > MAX_BITMAP) return E_INVALIDARG;
    core.hdc = dc;
    core.dc_rect = r;
    if ((UINT32)w == core.dib_w && (UINT32)h == core.dib_h && core.memdc) return S_OK;
    if (!core.memdc) core.memdc = gu.CreateCompatibleDC(nullptr);
    if (!core.memdc) return E_FAIL;
    if (core.dib) { gu.SelectObject(core.memdc, core.old_bmp); gu.DeleteObject(core.dib); core.dib = nullptr; }
    core.set_target(nullptr);
    core.dib_w = core.dib_h = 0;
    if (!w || !h) return S_OK;
    BMIH bi = { sizeof bi, (LONG)w, -(LONG)h, 1, 32, 0, 0, 0, 0, 0, 0 };
    void *bits = nullptr;
    core.dib = gu.CreateDIBSection(core.memdc, &bi, 0, &bits, nullptr, 0);
    if (!core.dib || !bits) return E_OUTOFMEMORY;
    core.old_bmp = gu.SelectObject(core.memdc, core.dib);
    core.bits = (BYTE *)bits;
    Bitmap *b = nullptr;
    HRESULT hr = bitmap_create(core.dev, { (UINT32)w, (UINT32)h }, nullptr, 0, core.pf, core.dpix, core.dpiy,
                               D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW | D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE, &b);
    if (FAILED(hr)) return hr;
    core.set_target(b);
    core.dib_w = (UINT32)w; core.dib_h = (UINT32)h;
    { FUnlock u(core.factory); b->Release(); }
    return S_OK;
}

static void rt_setup(RT &c, Factory *f, Device *d, RTKind k, float dx, float dy)
{
    c.factory = f; f->AddRef();
    c.dev = d;   /* adopts the reference */
    c.kind = k;
    c.dpix = dx; c.dpiy = dy;
}
static HRESULT make_compatible_rt(RT *parent, const D2D1_SIZE_F *size, const D2D1_SIZE_U *px, const D2D1_PIXEL_FORMAT *fmt, UINT32 options, tt::IUnknown **out)
{
    if (options > 1) return E_INVALIDARG;
    D2D1_PIXEL_FORMAT pf = fmt ? *fmt : D2D1_PIXEL_FORMAT{ 0, 0 };
    if (pf.format == DXGI_FORMAT_UNKNOWN_) {
        if (parent->kind == RT_CONTEXT && !parent->target) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
        pf.format = parent->pf.format == DXGI_FORMAT_B8G8R8X8_UNORM_ || !parent->pf.format ? DXGI_FORMAT_B8G8R8A8_UNORM_ : parent->pf.format;
    }
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    if (!format_ok(pf) || pf.format == DXGI_FORMAT_A8_UNORM_) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    if (size && (!std::isfinite(size->width) || !std::isfinite(size->height) || size->width < 0 || size->height < 0))
        return E_INVALIDARG;
    float dx = parent->dpix, dy = parent->dpiy;
    D2D1_SIZE_U s;
    if (px) {
        s = *px;
        if (size) {
            if (px->width && size->width > 0) dx = px->width * 96.f / size->width;
            if (px->height && size->height > 0) dy = px->height * 96.f / size->height;
        }
    } else if (size) {
        double sw = ceil((double)size->width * dx / 96.0), sh = ceil((double)size->height * dy / 96.0);
        if (!std::isfinite(sw) || !std::isfinite(sh) || sw < 0 || sh < 0) return E_INVALIDARG;
        if (sw > (double)MAX_BITMAP || sh > (double)MAX_BITMAP) return D2DERR_EXCEEDS_MAX_BITMAP_SIZE;
        s = { (UINT32)sw, (UINT32)sh };
        if (s.width && size->width > 0) dx = s.width * 96.f / size->width;
        if (s.height && size->height > 0) dy = s.height * 96.f / size->height;
    } else {
        s = { parent->width(), parent->height() };
    }
    Bitmap *b = nullptr;
    HRESULT hr = rt_create_bitmap(parent, s, nullptr, 0, pf, dx, dy,
                                  D2D1_BITMAP_OPTIONS_TARGET | (options ? (UINT32)D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE : 0u), &b);   /* D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_GDI_COMPATIBLE */
    if (FAILED(hr)) return hr;
    auto *o = new (std::nothrow) BitmapRTObj();
    if (!o) { pin_release(static_cast<ID2D1Bitmap1 *>(b)); return E_OUTOFMEMORY; }
    parent->dev->AddRef();
    rt_setup(o->core, parent->factory, parent->dev, RT_BITMAP, dx, dy);
    o->core.rt_type = parent->rt_type;
    if (options & 1) o->core.usage = D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE;
    o->core.pf = pf;
    o->core.set_target(b);
    o->bitmap = b;   /* adopts */
    o->publish();
    *out = static_cast<ID2D1BitmapRenderTarget *>(o);
    return S_OK;
}
static bool rt_props(const D2D1_RENDER_TARGET_PROPERTIES *p, float *dx, float *dy)
{
    if (p->type > 2 || p->usage > 3) return false;
    return dpi_pair(p->dpiX, p->dpiY, dx, dy, (float)system_dpi());
}
/* the target bitmap option of D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE */
static UINT32 rt_gdi(const D2D1_RENDER_TARGET_PROPERTIES *p)
{ return (p->usage & D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE) ? (UINT32)D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE : 0u; }

HRESULT WINAPI Factory::CreateDxgiSurfaceRenderTarget(tt::IUnknown *surface, const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1RenderTarget **out)
{
    d2d_drain_retired_batches();
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_RENDER_TARGET_PROPERTIES rp;
    if (!safe_com_vtable(surface) || !p || !tt_peek_copy(&rp, p, sizeof rp)) return E_INVALIDARG;
    float dx, dy;
    if (!rt_props(&rp, &dx, &dy)) return E_INVALIDARG;
    ComPin pin(static_cast<ID2D1Factory1 *>(this));
    void *tex = nullptr;
    GUID iid_tex = IID_ID3D11Texture2D_;
    HRESULT qhr = d3d::qi(surface, iid_tex, &tex);
    if (FAILED(qhr) || !tex) return E_INVALIDARG;
    tt::UnwindUndo tex_undo(tex, safe_guest_rel);
    if (!tt_probe_com_iface(tex, 11, true)) { tex_undo.end(); safe_guest_rel(tex); return E_INVALIDARG; }
    bool need_gdi = (rp.usage & D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE) != 0;
    if (need_gdi) {
        d3d::TEX2D_DESC td = {};
        d3d::tex_desc(tex, &td);
        if (!(td.MiscFlags & 0x200)) { tex_undo.end(); safe_guest_rel(tex); return E_INVALIDARG; }
    }
    void *dd = d3d::device_of(tex);
    if (!dd || !safe_com_vtable(dd)) {
        tt::UnwindUndo dd_bad_undo(dd, safe_guest_rel);
        dd_bad_undo.end();
        safe_guest_rel(dd);
        tex_undo.end();
        safe_guest_rel(tex);
        return E_INVALIDARG;
    }
    tt::UnwindUndo dd_undo(dd, safe_guest_rel);
    HRESULT hr = S_OK;
    Device *dev = nullptr;
    Bitmap *b = nullptr;
    PlainRTObj *o = nullptr;
    hr = make_device(this, dd, false, &dev);
    tt::UnwindUndo dev_u(static_cast<ID2D1Device7 *>(dev), [](void *p) { if (p) static_cast<ID2D1Device7 *>(p)->Release(); });
    if (SUCCEEDED(hr)) hr = bitmap_wrap(dev, tex, rp.pixelFormat, dx, dy, &b);
    if (SUCCEEDED(hr) && need_gdi) b->options |= D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE;
    if (SUCCEEDED(hr) && !b->rtv) { b->Release(); b = nullptr; hr = E_INVALIDARG; }
    if (SUCCEEDED(hr)) {
        o = new (std::nothrow) PlainRTObj();
        if (!o) { b->Release(); b = nullptr; hr = E_OUTOFMEMORY; }
        else {
            rt_setup(o->core, this, dev, RT_DXGI, dx, dy);
            dev_u.end();
            o->core.rt_type = rp.type == D2D1_RENDER_TARGET_TYPE_SOFTWARE ? D2D1_RENDER_TARGET_TYPE_SOFTWARE : D2D1_RENDER_TARGET_TYPE_HARDWARE;
            o->core.usage = rp.usage;
            o->core.pf = b->pf;
            o->core.set_target(b);
            b->Release();
            b = nullptr;
        }
    }
    dev_u.end();
    tt::IUnknown *created = o ? static_cast<tt::IUnknown *>(static_cast<ID2D1RenderTarget *>(o))
                              : static_cast<tt::IUnknown *>(static_cast<ID2D1Device1 *>(dev));
    tt::UnwindUndo res_undo(created, [](void *p) { if (p) ((tt::IUnknown *)p)->Release(); });
    dd_undo.end();
    safe_guest_rel(dd);
    tex_undo.end();
    safe_guest_rel(tex);
    res_undo.end();
    if (FAILED(hr)) { if (dev) dev->Release(); return hr; }
    o->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1RenderTarget *>(o), o);
}
HRESULT WINAPI Factory::CreateHwndRenderTarget(const D2D1_RENDER_TARGET_PROPERTIES *p, const D2D1_HWND_RENDER_TARGET_PROPERTIES *hp, ID2D1HwndRenderTarget **out)
{
    d2d_drain_retired_batches();
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_RENDER_TARGET_PROPERTIES rp;
    D2D1_HWND_RENDER_TARGET_PROPERTIES rhp;
    if (!p || !hp || !tt_peek_copy(&rp, p, sizeof rp) || !tt_peek_copy(&rhp, hp, sizeof rhp)) return E_INVALIDARG;
    float dx, dy;
    if (!rt_props(&rp, &dx, &dy)) return E_INVALIDARG;
    const auto &gu = gdi_user();
    if (!rhp.hwnd || !gu.IsWindow(rhp.hwnd)) return (HRESULT)0x80070578;   /* ERROR_INVALID_WINDOW_HANDLE */
    D2D1_PIXEL_FORMAT pf = rp.pixelFormat;
    if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = DXGI_FORMAT_B8G8R8A8_UNORM_;
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = D2D1_ALPHA_MODE_IGNORE;
    if ((pf.format != DXGI_FORMAT_B8G8R8A8_UNORM_ && pf.format != DXGI_FORMAT_R8G8B8A8_UNORM_) || !format_ok(pf)) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    D2D1_SIZE_U size = rhp.pixelSize;
    if (!size.width || !size.height) {
        RECT rc = {};
        gu.GetClientRect(rhp.hwnd, &rc);
        size = { (UINT32)std::max<LONG>(rc.right - rc.left, 0), (UINT32)std::max<LONG>(rc.bottom - rc.top, 0) };
    }
    if (size.width > MAX_BITMAP || size.height > MAX_BITMAP) return D2DERR_EXCEEDS_MAX_BITMAP_SIZE;
    /* Acquire shared_device and create DXGI swapchain outside FLock (may enter DXVK/Wayland/user32). */
    ComPin pin(static_cast<ID2D1Factory1 *>(this));
    Device *dev = nullptr;
    HRESULT hr = shared_device(&dev);
    if (FAILED(hr)) return hr;
    tt::CallRefs refs;
    refs.hold(static_cast<ID2D1Device7 *>(dev));
    HwndRTObj *o = nullptr;
    void *sc = nullptr;
    {
        void *d3dev = dev->dev;
        d3d::addref(d3dev);
        refs.hold(d3dev, d3d::rel_unwind);
        void *dxgidev = nullptr, *adapter = nullptr, *dxgif = nullptr;
        GUID iid_dxgi = IID_IDXGIDevice_;
        hr = d3d::qi(d3dev, iid_dxgi, &dxgidev);
        if (SUCCEEDED(hr) && dxgidev) refs.hold(dxgidev, d3d::rel_unwind);
        if (SUCCEEDED(hr)) {
            hr = d3d::dxgi_adapter(dxgidev, &adapter);
            if (SUCCEEDED(hr) && adapter) refs.hold(adapter, d3d::rel_unwind);
        }
        if (SUCCEEDED(hr)) {
            GUID iid_fac = IID_IDXGIFactory_;
            hr = d3d::dxgi_parent(adapter, iid_fac, &dxgif);
            if (SUCCEEDED(hr) && dxgif) refs.hold(dxgif, d3d::rel_unwind);
        }
        if (SUCCEEDED(hr)) {
            d3d::SWAP_CHAIN_DESC sd = { std::max(size.width, 1u), std::max(size.height, 1u), 0, 0, pf.format, 0, 0, 1, 0, 0x20 /* RENDER_TARGET_OUTPUT */, 2,
                                        rhp.hwnd, TRUE, 4 /* FLIP_DISCARD */, 0 };
            hr = d3d::dxgi_create_swapchain(dxgif, d3dev, &sd, &sc);
            if (SUCCEEDED(hr) && sc) refs.hold(sc, d3d::rel_unwind);
        }
        if (dxgif) refs.undo(dxgif);
        if (adapter) refs.undo(adapter);
        if (dxgidev) refs.undo(dxgidev);
        refs.undo(d3dev);
    }
    if (SUCCEEDED(hr)) {
        /* D2D draws into its own texture, copied to the back buffer at EndDraw: the contents stay
         * between frames (D2D1_PRESENT_OPTIONS_RETAIN_CONTENTS, partial WM_PAINT updates) and the
         * application never holds a swap chain buffer that would make ResizeBuffers fail */
        Bitmap *b = nullptr;
        hr = bitmap_create(dev, { std::max(size.width, 1u), std::max(size.height, 1u) }, nullptr, 0,
                           { pf.format, D2D1_ALPHA_MODE_PREMULTIPLIED }, dx, dy, D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW | rt_gdi(&rp), &b);
        if (SUCCEEDED(hr)) {
            b->pf = pf;
            o = new (std::nothrow) HwndRTObj();
            if (!o) { b->Release(); hr = E_OUTOFMEMORY; }
            else {
                rt_setup(o->core, this, dev, RT_HWND, dx, dy);
                refs.give(static_cast<ID2D1Device7 *>(dev));
                dev = nullptr;
                o->core.rt_type = rp.type == D2D1_RENDER_TARGET_TYPE_SOFTWARE ? D2D1_RENDER_TARGET_TYPE_SOFTWARE : D2D1_RENDER_TARGET_TYPE_HARDWARE;
                o->core.usage = rp.usage;
                o->core.pf = pf;
                o->core.gdi_compat = (rp.usage & D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE) != 0;
                o->core.hwnd = rhp.hwnd;
                o->core.swapchain = sc;
                if (sc) refs.give(sc);
                sc = nullptr;
                o->core.present = rhp.presentOptions;
                o->core.set_target(b);
                b->Release();
            }
        }
    }
    if (FAILED(hr)) return hr;
    o->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1HwndRenderTarget *>(o), o);
}
HRESULT WINAPI Factory::CreateDCRenderTarget(const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1DCRenderTarget **out)
{
    d2d_drain_retired_batches();
    if (!tt::com_clear(out)) return E_POINTER;
    D2D1_RENDER_TARGET_PROPERTIES rp;
    if (!p || !tt_peek_copy(&rp, p, sizeof rp)) return E_INVALIDARG;
    float dx, dy;
    if (!rt_props(&rp, &dx, &dy)) return E_INVALIDARG;
    D2D1_PIXEL_FORMAT pf = rp.pixelFormat;
    if (pf.format != DXGI_FORMAT_B8G8R8A8_UNORM_ || (pf.alphaMode != D2D1_ALPHA_MODE_PREMULTIPLIED && pf.alphaMode != D2D1_ALPHA_MODE_IGNORE))
        return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    Device *dev = nullptr;
    HRESULT hr = shared_device(&dev);
    if (FAILED(hr)) return hr;
    DCRTObj *o = nullptr;
    {
        FLock l(this);
        o = new (std::nothrow) DCRTObj();
        if (o) {
            rt_setup(o->core, this, dev, RT_DC, dx, dy);
            dev = nullptr;
            o->core.rt_type = rp.type == D2D1_RENDER_TARGET_TYPE_SOFTWARE ? D2D1_RENDER_TARGET_TYPE_SOFTWARE : D2D1_RENDER_TARGET_TYPE_HARDWARE;
            o->core.usage = rp.usage | D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE;
            o->core.pf = pf;
        }
    }
    if (dev) dev->Release();
    if (!o) return E_OUTOFMEMORY;
    o->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1DCRenderTarget *>(o), o);
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
HRESULT WINAPI Factory::CreateWicBitmapRenderTarget(IWICBitmap_ *bmp, const D2D1_RENDER_TARGET_PROPERTIES *p, ID2D1RenderTarget **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!bmp) {
        /* Windows 10.0.26100 dereferences bmp before checking it (0xC0000005); raise before locking */
        ULONG_PTR info[2] = { 0, 0 };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return E_INVALIDARG;
    }
    if (!tt_probe_com_iface(bmp, 11, true)) return E_INVALIDARG;
    D2D1_RENDER_TARGET_PROPERTIES rp;
    if (!p || !tt_peek_copy(&rp, p, sizeof rp)) return E_INVALIDARG;
    d2d_drain_retired_batches();
    ComPin pin(static_cast<ID2D1Factory1 *>(this));
    float dx, dy;
    if (!rt_props(&rp, &dx, &dy)) return E_INVALIDARG;
    GUID fmt;
    UINT w = 0, h = 0;
    HRESULT hr;
    {
        tt::AppCall ac;
        hr = bmp->GetPixelFormat(&fmt);
        if (SUCCEEDED(hr)) hr = bmp->GetSize(&w, &h);
    }
    if (FAILED(hr)) return hr;
    D2D1_PIXEL_FORMAT pf = rp.pixelFormat;
    bool pbgra = fmt == GUID_WICPixelFormat32bppPBGRA, bgr = fmt == GUID_WICPixelFormat32bppBGR;
    bool prgba = fmt == GUID_WICPixelFormat32bppPRGBA, rgb = fmt == GUID_WICPixelFormat32bppRGB;
    if (!(pbgra || bgr || prgba || rgb)) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    UINT32 wic_dxgi = (pbgra || bgr) ? DXGI_FORMAT_B8G8R8A8_UNORM_ : DXGI_FORMAT_R8G8B8A8_UNORM_;
    UINT32 wic_alpha = (bgr || rgb) ? D2D1_ALPHA_MODE_IGNORE : D2D1_ALPHA_MODE_PREMULTIPLIED;
    if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = wic_dxgi;
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = wic_alpha;
    if (pf.format != wic_dxgi || pf.alphaMode != wic_alpha) return E_INVALIDARG;
    { tt::AppCall ac; bmp->AddRef(); }
    tt::UnwindUndo bmp_undo(bmp, safe_guest_rel);
    Device *dev = nullptr;
    hr = shared_device(&dev);
    PlainRTObj *o = nullptr;
    if (SUCCEEDED(hr)) {
        tt::UnwindUndo dev_undo(dev, [](void *p) { if (p) ((Device *)p)->Release(); });
        Bitmap *b = nullptr;
        hr = bitmap_create(dev, { w, h }, nullptr, 0, pf, dx, dy, D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW | rt_gdi(&rp), &b);
        if (SUCCEEDED(hr)) {
            b->wic_target = true;
            o = new (std::nothrow) PlainRTObj();
            if (!o) { b->Release(); hr = E_OUTOFMEMORY; }
            else {
                rt_setup(o->core, this, dev, RT_WIC, dx, dy);
                dev_undo.end();
                dev = nullptr;
                o->core.rt_type = rp.type == D2D1_RENDER_TARGET_TYPE_SOFTWARE ? D2D1_RENDER_TARGET_TYPE_SOFTWARE : D2D1_RENDER_TARGET_TYPE_HARDWARE;
                o->core.usage = rp.usage;
                o->core.pf = pf;
                o->core.wic = bmp;
                bmp_undo.end();
                o->core.set_target(b);
                b->Release();
            }
        }
        dev_undo.end();
    }
    if (dev) dev->Release();
    if (FAILED(hr)) { bmp_undo.end(); safe_guest_rel(bmp); return hr; }
    o->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1RenderTarget *>(o), o);
}
HRESULT WINAPI Device::CreateDeviceContext1(UINT32 options, ID2D1DeviceContext1 **out)
{
    d2d_drain_retired_batches();
    if (!tt::com_clear(out)) return E_POINTER;
    if (options > 1) return E_INVALIDARG;
    auto *o = new (std::nothrow) ContextObj();
    if (!o) return E_OUTOFMEMORY;
    AddRef();
    rt_setup(o->core, factory, this, RT_CONTEXT, 96, 96);
    o->publish();
    return tt::com_publish_owned(out, static_cast<ID2D1DeviceContext1 *>(o), o);
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

HRESULT WINAPI Factory::CreateDevice1(tt::IUnknown *dxgi_device, ID2D1Device1 **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!dxgi_device) {
        /* Win11 26100 d2d1.dll dereferences dxgiDevice directly (STATUS_ACCESS_VIOLATION).
         * Raise before acquiring FLock so guest SEH/VEH unwind cannot leak f->lock. */
        ULONG_PTR info[2] = { 0, 0 };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return E_INVALIDARG;
    }
    /* the device is the program's object: no factory lock around its calls (shared_device makes devices unlocked too) */
    if (!safe_com_vtable(dxgi_device)) return E_INVALIDARG;
    d2d_drain_retired_batches();
    ComPin pin(static_cast<ID2D1Factory1 *>(this));
    void *d = nullptr;
    GUID iid_d11 = IID_ID3D11Device_;
    HRESULT hr = d3d::qi(dxgi_device, iid_d11, &d);
    if (FAILED(hr) || !d) return E_INVALIDARG;
    tt::UnwindUndo d_undo(d, safe_guest_rel);
    Device *dev = nullptr;
    hr = make_device(this, d, false, &dev);
    tt::UnwindUndo dev_undo(dev, [](void *p) { if (p) ((Device *)p)->Release(); });
    d_undo.end();
    safe_guest_rel(d);
    dev_undo.end();
    if (FAILED(hr)) { if (dev) dev->Release(); return hr; }
    return tt::com_publish_owned(out, static_cast<ID2D1Device1 *>(dev), dev);
}

} // namespace d2d

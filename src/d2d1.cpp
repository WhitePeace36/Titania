/*
 * Direct2D (d2d1.dll) on Direct3D 11 (DXVK). Design: docs/arch/graphics.md, "Direct2D".
 * Files: d2d1_internal.h (GUIDs, D3D11/DXGI and D2D interfaces, the factory, device and resource classes),
 * d2d1.cpp (their code, exports), d2d1_target.cpp (render targets and their interfaces), d2d1_list.cpp (command lists),
 * d2d1_geom.cpp (geometries, strokes, masks), d2d1_clip.cpp (boolean operations), d2d1_mesh.cpp,
 * d2d1_ink.cpp (ink, sprite batches, WIC image sources),
 * d2d1_effect.h, d2d1_effect.cpp (effects and their properties), d2d1_effect_render.cpp (drawing them).
 *
 * Every drawing call becomes one quad on the target's D3D11 device: geometry (shapes, paths,
 * strokes, glyph outlines) is flattened and rasterised on the CPU into an 8-bit coverage mask
 * (src/d2d1_geom.cpp) that the pixel shader multiplies with the brush (solid, linear or radial
 * gradient through a 256-texel ramp, bitmap); axis-aligned rectangles and bitmaps get their
 * coverage analytically in the shader. The shaders are precompiled DXBC (src/d2d1_shaders.h).
 * On an application's device (DXGI surface targets, ID2D1DeviceContext) the drawing runs in
 * Direct2D's own ID3DDeviceContextState, swapped in for the first draw and out at EndDraw/Flush,
 * so the application's pipeline state is untouched. HWND, DC and WIC targets render on a D3D11
 * device the factory creates (DXVK's d3d11.dll) and present (swap chain), blit (DIB) or copy
 * (IWICBitmap::Lock) at EndDraw.
 *
 * Text: DrawGlyphRun fills the glyph outlines DirectWrite gives (IDWriteFontFace::GetGlyphRunOutline);
 * DrawText/DrawTextLayout go through IDWriteTextLayout::Draw with Titania's text renderer. DirectWrite
 * is used through its COM interfaces only.
 *
 * Not yet: custom effects (ID2D1EffectImpl), printing, SVG glyphs, gradient meshes, DXGI and transformed image sources, colour glyphs
 * (their ID2D1DeviceContext2..6 methods say E_NOTIMPL).
 */
#include "d2d1_effect.h"
namespace d2d {

/* ---- the factory ---- */
void factory_addref(Factory *f) { f->AddRef(); }
void factory_release(Factory *f) { f->Release(); }
ID2D1Factory *factory_iface(Factory *f) { return f; }

HRESULT WINAPI Factory::QueryInterface(const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid) { *out = nullptr; return E_POINTER; }
    if (*piid == IID_ID2D1Multithread) {
        auto *mt = new (std::nothrow) Multithread(this);
        if (!mt) { *out = nullptr; return E_OUTOFMEMORY; }
        *out = static_cast<ID2D1Multithread *>(mt);
        return S_OK;
    }
    return qi(*piid, out, { &IID_ID2D1Factory, &IID_ID2D1Factory1, &IID_ID2D1Factory2, &IID_ID2D1Factory3, &IID_ID2D1Factory4,
                            &IID_ID2D1Factory5, &IID_ID2D1Factory6, &IID_ID2D1Factory7 });
}

UINT system_dpi()
{
    typedef UINT (WINAPI *fn_t)(void);
    fn_t fn = (fn_t)tt_builtin_lookup("user32", "GetDpiForSystem");
    UINT d = fn ? fn() : 96;
    return d ? d : 96;
}
void WINAPI Factory::GetDesktopDpi(FLOAT *x, FLOAT *y)
{
    float d = (float)system_dpi();
    if (x) *x = d;
    if (y) *y = d;
}

/* DXVK's d3d11.dll (as d3d10.cpp finds d3d10core) */
static void *native_proc(const char *dll, const char *fn)
{
    DWORD err;
    tt_module *m = tt_load_library(dll, &err);
    if (m) {
        ::tt_process_attach_module(m);
        if (m->init_failed) { tt_free_library((HMODULE)m->base); m = nullptr; }
    }
    void *p = m ? tt_get_proc_address(m, fn, 0) : nullptr;
    if (!p) TT_FIXME("d2d1: %s!%s not available: put DXVK's %s next to the program or in TITANIA_DLL_PATH\n", dll, fn, dll);
    return p;
}
HRESULT Factory::internal_device(void **out)
{
    FLock l(this);
    /* a removed device stays removed: the targets the application recreates after
     * D2DERR_RECREATE_TARGET get a new one */
    if (d3d && d3d::removed_reason(d3d) != S_OK) { d3d::release(d3d); d3d = nullptr; }
    if (!d3d) {
        typedef HRESULT (WINAPI *create_t)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
        auto create = (create_t)native_proc("d3d11.dll", "D3D11CreateDevice");
        if (!create) return D2DERR_NO_HARDWARE_DEVICE;
        static const UINT levels[] = { 0xb000, 0xa100, 0xa000 };
        UINT fl = 0;
        HRESULT hr = create(nullptr, 1 /* HARDWARE */, nullptr, 0x20 /* BGRA_SUPPORT */, levels, 3, 7, &d3d, &fl, nullptr);
        if (FAILED(hr)) { d3d = nullptr; return hr; }
    }
    d3d::addref(d3d);
    *out = d3d;
    return S_OK;
}

/* ---- the device: Direct2D's pipeline objects on one D3D11 device ---- */
HRESULT Device::init(void *d3d_dev)
{
    dev = d3d_dev;
    d3d::addref(dev);
    ctx = d3d::immediate_context(dev);
    if (!ctx) return E_FAIL;
    HRESULT hr = d3d::create_vs(dev, d2d1_vs, sizeof d2d1_vs, &vs);
    if (SUCCEEDED(hr)) hr = d3d::create_ps(dev, d2d1_ps, sizeof d2d1_ps, &ps);
    if (FAILED(hr)) return hr;
    d3d::BUFFER_DESC bd = { sizeof(Params), d3d::USAGE_DYNAMIC, d3d::BIND_CONSTANT_BUFFER, d3d::CPU_WRITE, 0, 0 };
    if (FAILED(hr = d3d::create_buffer(dev, &bd, &cb))) return hr;
    d3d::RASTERIZER_DESC rd = { 3 /* SOLID */, 1 /* CULL_NONE */, FALSE, 0, 0, 0, TRUE, TRUE, FALSE, FALSE };
    if (FAILED(hr = d3d::create_rs(dev, &rd, &rs))) return hr;
    enum { ZERO = 1, ONE = 2, INV_SRC_ALPHA = 6, ADD = 1, MIN = 4, MAX = 5 };
    static const UINT modes[5][3] = { { ONE, INV_SRC_ALPHA, ADD }, { ONE, ZERO, ADD }, { ONE, ONE, MIN }, { ONE, ONE, ADD }, { ONE, ONE, MAX } };
    for (int i = 0; i < 5; i++) {
        d3d::BLEND_DESC b = {};
        b.RenderTarget[0] = { i != 1, modes[i][0], modes[i][1], modes[i][2], modes[i][0], modes[i][1], modes[i][2], 0xf };
        if (FAILED(hr = d3d::create_blend(dev, &b, &blend[i]))) return hr;
    }
    d3d::TEX2D_DESC td = { MASK_SIZE, MASK_SIZE, 1, 1, DXGI_FORMAT_R8_UNORM_, 1, 0, d3d::USAGE_DEFAULT, d3d::BIND_SHADER_RESOURCE, 0, 0 };
    if (FAILED(hr = d3d::create_tex2d(dev, &td, nullptr, &mask))) return hr;
    if (FAILED(hr = d3d::create_srv(dev, mask, &mask_srv))) return hr;
    td.Width = td.Height = ATLAS_SIZE;
    if (FAILED(hr = d3d::create_tex2d(dev, &td, nullptr, &atlas))) return hr;
    if (FAILED(hr = d3d::create_srv(dev, atlas, &atlas_srv))) return hr;
    d3d::BUFFER_DESC gd = { GLYPH_BATCH * 32, d3d::USAGE_DYNAMIC, d3d::BIND_SHADER_RESOURCE, d3d::CPU_WRITE, 0, 0 };
    if (FAILED(hr = d3d::create_buffer(dev, &gd, &gbuf))) return hr;
    d3d::SRV_DESC sd = { 2 /* R32G32B32A32_FLOAT */, 1 /* BUFFER */, { 0, GLYPH_BATCH * 2, 0, 0 } };
    if (FAILED(hr = d3d::create_srv_desc(dev, gbuf, &sd, &gbuf_srv))) return hr;
    if (!own) {
        /* Direct2D's own pipeline state on the application's device */
        void *dev1 = nullptr;
        if (SUCCEEDED(d3d::qi(dev, IID_ID3D11Device1_, &dev1)) && dev1) {
            if (SUCCEEDED(d3d::qi(ctx, IID_ID3D11DeviceContext1_, &ctx1)) && ctx1 && FAILED(d3d::create_state(dev1, d3d::feature_level(dev), &state)))
                state = nullptr;
            d3d::release(dev1);
        }
        if (!state) TT_FIXME("d2d1: no ID3DDeviceContextState: Direct2D changes the application's D3D11 state\n");
    }
    return S_OK;
}
void Device::setup_pipeline()
{
    /* D2D's own state object keeps the pipeline between batches; anywhere else it is bound for
     * every batch (a few calls), whatever else used the context in between */
    if (pipeline_set) return;
    if (state) pipeline_set = true;
    void *c = ctx;
    d3d::ia_topology(c, 5 /* TRIANGLESTRIP */);
    d3d::ia_layout(c);
    d3d::vs_shader(c, vs);
    d3d::ps_shader(c, ps);
    d3d::gs_shader(c);
    if (d3d::feature_level(dev) >= 0xb000) { d3d::hs_shader(c); d3d::ds_shader(c); }
    d3d::vs_cb(c, cb);
    d3d::ps_cb(c, cb);
    d3d::rs_state(c, rs);
    d3d::om_ds(c);
}
/* the shader for draws with an opacity brush and its constants, on first use */
bool Device::opacity_pipeline()
{
    if (!ps_op && FAILED(d3d::create_ps(dev, d2d1_ps_op, sizeof d2d1_ps_op, &ps_op))) ps_op = nullptr;
    d3d::BUFFER_DESC bd = { sizeof(Params), d3d::USAGE_DYNAMIC, d3d::BIND_CONSTANT_BUFFER, d3d::CPU_WRITE, 0, 0 };
    if (!cb_op && FAILED(d3d::create_buffer(dev, &bd, &cb_op))) cb_op = nullptr;
    return ps_op && cb_op;
}
/* the blend state of a composite mode (premultiplied source and destination); plain source over on failure */
UINT Device::composite_blend(UINT32 mode)
{
    enum { ZERO = 1, ONE = 2, SRC_A = 5, INV_SRC_A = 6, DST_A = 7, INV_DST_A = 8, INV_DST_COLOR = 10 };
    static const UINT f[13][2] = { { ONE, INV_SRC_A }, { INV_DST_A, ONE }, { DST_A, ZERO }, { ZERO, SRC_A }, { INV_DST_A, ZERO }, { ZERO, INV_SRC_A },
        { DST_A, INV_SRC_A }, { INV_DST_A, SRC_A }, { INV_DST_A, INV_SRC_A }, { ONE, ONE }, { ONE, ZERO }, { ONE, ZERO }, { INV_DST_COLOR, INV_SRC_A } };
    if (mode == 0 || mode >= 13) return 0;
    void *&s = blend[5 + mode];
    if (!s) {
        bool invert_mode = mode == D2D1_COMPOSITE_MODE_MASK_INVERT;   /* changes colours only */
        d3d::BLEND_DESC b = {};
        b.RenderTarget[0] = { TRUE, f[mode][0], f[mode][1], 1 /* ADD */, invert_mode ? (UINT)ZERO : f[mode][0], invert_mode ? (UINT)ONE : f[mode][1], 1, 0xf };
        if (FAILED(d3d::create_blend(dev, &b, &s))) { s = nullptr; return 0; }
    }
    return 5 + mode;
}
void Device::submit()
{
    fx_work = 0;
    fx_bytes = 0;
    if (cmds.empty()) { bound = nullptr; return; }
    void *c = ctx;
    if (state) d3d::swap_state(ctx1, state, &prev_state);
    setup_pipeline();
    void *cur_blend = nullptr, *cur_samp = nullptr;
    bool no_constants = false;   /* until C_OPACITY_END: the shader would run with stale ones (an effect's loop counts) */
    for (Cmd &k : cmds) {
        if (no_constants && k.op == C_DRAW) continue;
        switch (k.op) {
        case C_TARGET: {
            d3d::ps_srv(c, nullptr, nullptr);
            d3d::om_rt(c, k.res);
            d3d::VIEWPORT vp = { 0, 0, (float)k.x1, (float)k.y1, 0, 1 };
            d3d::rs_viewport(c, &vp);
            break;
        }
        case C_CLEAR: d3d::clear_rtv(c, k.res, k.col); break;
        case C_UPDATE: {
            d3d::BOX box = { (UINT)k.x0, (UINT)k.y0, 0, (UINT)k.x1, (UINT)k.y1, 1 };
            d3d::update(c, k.res, &box, &data[k.off], k.inst);
            break;
        }
        case C_DRAW: {
            d3d::MAPPED m;
            if (FAILED(d3d::map(c, cb, d3d::MAP_WRITE_DISCARD, &m))) break;
            memcpy(m.pData, &data[k.off], sizeof(Params));
            d3d::unmap(c, cb);
            if (k.inst) {
                if (FAILED(d3d::map(c, gbuf, d3d::MAP_WRITE_DISCARD, &m))) break;
                memcpy(m.pData, &data[k.off + sizeof(Params)], k.len);
                d3d::unmap(c, gbuf);
            }
            d3d::ps_srv(c, k.srv, k.mask);
            if (k.samp != cur_samp) { d3d::ps_sampler(c, k.samp); cur_samp = k.samp; }
            if (blend[k.blend] != cur_blend) { d3d::om_blend(c, blend[k.blend]); cur_blend = blend[k.blend]; }
            d3d::D3DRECT r = { k.x0, k.y0, k.x1, k.y1 };
            d3d::rs_scissor(c, &r);
            if (k.inst) { d3d::vs_srv(c, gbuf_srv); d3d::draw_instanced(c, 4, k.inst); }
            else d3d::draw(c, 4);
            break;
        }
        case C_OPACITY: {
            d3d::MAPPED m;
            no_constants = FAILED(d3d::map(c, cb_op, d3d::MAP_WRITE_DISCARD, &m));
            if (no_constants) break;
            memcpy(m.pData, &data[k.off], sizeof(Params));
            d3d::unmap(c, cb_op);
            d3d::ps_shader(c, k.res ? k.res : ps_op);   /* an effect's shader has its constants and second input there too */
            d3d::ps_opacity(c, cb_op, k.srv, k.samp);
            break;
        }
        case C_OPACITY_END:
            no_constants = false;
            d3d::ps_shader(c, ps);
            d3d::ps_opacity(c, cb_op, nullptr, nullptr);
            break;
        }
    }
    d3d::ps_srv(c, nullptr, nullptr);
    d3d::vs_srv(c, nullptr);
    d3d::om_rt(c, nullptr);
    if (state) { d3d::swap_state(ctx1, prev_state, nullptr); d3d::release(prev_state); prev_state = nullptr; }
    drop_cmds();
}
void *Device::sampler(bool linear, UINT ex, UINT ey)
{
    ex = std::min(ex, 3u); ey = std::min(ey, 3u);
    void *&s = samplers[linear][ex][ey];
    if (!s) {
        static const UINT addr[4] = { 3 /* CLAMP */, 1 /* WRAP */, 2 /* MIRROR */, 4 /* BORDER */ };
        d3d::SAMPLER_DESC d = { linear ? 0x15u : 0u, addr[ex], addr[ey], 3, 0, 1, 1 /* NEVER */, { 0, 0, 0, 0 }, 0, 0 };
        if (FAILED(d3d::create_sampler(dev, &d, &s))) s = nullptr;
    }
    return s;
}
HRESULT make_device(Factory *f, void *d3d_dev, bool own, Device **out)
{
    *out = nullptr;
    auto *d = new Device(f, own);
    HRESULT hr = d->init(d3d_dev);
    if (FAILED(hr)) { d->Release(); return hr; }
    *out = d;
    return S_OK;
}
/* the device of HWND, DC and WIC targets: one per factory and D3D11 device, so its targets share
 * the batch, the pipeline, the glyph atlas and the mask cache */
HRESULT Factory::shared_device(Device **out)
{
    *out = nullptr;
    FLock l(this);
    void *d3dev = nullptr;
    HRESULT hr = internal_device(&d3dev);
    if (FAILED(hr)) return hr;
    if (idev && idev->dev == d3dev) {
        idev->AddRef();
        *out = idev;
    } else if (SUCCEEDED(hr = make_device(this, d3dev, true, out))) idev = *out;
    d3d::release(d3dev);
    return hr;
}

/* ---- bitmaps ---- */
bool format_ok(const D2D1_PIXEL_FORMAT &pf)
{
    switch (pf.format) {
    case DXGI_FORMAT_B8G8R8A8_UNORM_: case DXGI_FORMAT_R8G8B8A8_UNORM_:
    case FMT_BGRA8_SRGB: case FMT_RGBA8_SRGB: case FMT_RGBA16F:
        return pf.alphaMode == D2D1_ALPHA_MODE_PREMULTIPLIED || pf.alphaMode == D2D1_ALPHA_MODE_IGNORE;
    case DXGI_FORMAT_B8G8R8X8_UNORM_: return pf.alphaMode == D2D1_ALPHA_MODE_IGNORE;
    case DXGI_FORMAT_A8_UNORM_: return pf.alphaMode == D2D1_ALPHA_MODE_PREMULTIPLIED || pf.alphaMode == D2D1_ALPHA_MODE_STRAIGHT;
    default: return false;
    }
}
static UINT bpp_of(UINT32 fmt) { return fmt == DXGI_FORMAT_A8_UNORM_ ? 1 : fmt == FMT_RGBA16F ? 8 : 4; }
/* a bitmap with its own texture; data may be NULL */
HRESULT bitmap_create(Device *d, D2D1_SIZE_U size, const void *data, UINT32 pitch, D2D1_PIXEL_FORMAT pf, float dx, float dy,
                             UINT32 options, Bitmap **out)
{
    *out = nullptr;
    if (!format_ok(pf)) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    if (size.width > MAX_BITMAP || size.height > MAX_BITMAP) return D2DERR_EXCEEDS_MAX_BITMAP_SIZE;
    if (options & ~0xFu) return E_INVALIDARG;
    if ((options & D2D1_BITMAP_OPTIONS_CPU_READ) && !(options & D2D1_BITMAP_OPTIONS_CANNOT_DRAW)) return E_INVALIDARG;
    if ((options & D2D1_BITMAP_OPTIONS_CPU_READ) && (options & D2D1_BITMAP_OPTIONS_TARGET)) return E_INVALIDARG;
    if ((options & D2D1_BITMAP_OPTIONS_CANNOT_DRAW) && !(options & (D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CPU_READ))) return E_INVALIDARG;
    if ((options & D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE) && !(options & D2D1_BITMAP_OPTIONS_TARGET)) return E_INVALIDARG;
    if (data && pitch < size.width * bpp_of(pf.format)) return E_INVALIDARG;
    auto *b = new Bitmap(d);
    b->w = size.width; b->h = size.height; b->pf = pf; b->dpix = dx; b->dpiy = dy; b->options = options;
    if (size.width && size.height) {
        d3d::TEX2D_DESC td = { size.width, size.height, 1, 1, pf.format, 1, 0, d3d::USAGE_DEFAULT, 0, 0, 0 };
        if (options & D2D1_BITMAP_OPTIONS_CPU_READ) { td.Usage = d3d::USAGE_STAGING; td.CPUAccessFlags = d3d::CPU_READ; }
        else {
            if (!(options & D2D1_BITMAP_OPTIONS_CANNOT_DRAW)) td.BindFlags |= d3d::BIND_SHADER_RESOURCE;
            if (options & D2D1_BITMAP_OPTIONS_TARGET) td.BindFlags |= d3d::BIND_RENDER_TARGET;
            if (options & D2D1_BITMAP_OPTIONS_GDI_COMPATIBLE) td.MiscFlags |= 0x200;
        }
        d3d::SUBRESOURCE_DATA init = { data, pitch, 0 };
        HRESULT hr = d3d::create_tex2d(d->dev, &td, data ? &init : nullptr, &b->tex);
        if (SUCCEEDED(hr) && (td.BindFlags & d3d::BIND_SHADER_RESOURCE)) hr = d3d::create_srv(d->dev, b->tex, &b->srv);
        if (SUCCEEDED(hr) && (td.BindFlags & d3d::BIND_RENDER_TARGET)) hr = d3d::create_rtv(d->dev, b->tex, &b->rtv);
        if (FAILED(hr)) { b->Release(); return hr; }
    }
    *out = b;
    return S_OK;
}
/* a bitmap over an existing texture (DXGI surfaces, swap chain buffers) */
HRESULT bitmap_wrap(Device *d, void *tex, D2D1_PIXEL_FORMAT pf, float dx, float dy, Bitmap **out)
{
    *out = nullptr;
    d3d::TEX2D_DESC td;
    d3d::tex_desc(tex, &td);
    if (pf.format == DXGI_FORMAT_UNKNOWN_) pf.format = td.Format;
    if (pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN) pf.alphaMode = pf.format == DXGI_FORMAT_B8G8R8X8_UNORM_ ? D2D1_ALPHA_MODE_IGNORE : D2D1_ALPHA_MODE_PREMULTIPLIED;
    if (pf.format != td.Format || !format_ok(pf)) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    if (td.SampleCount > 1) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    auto *b = new Bitmap(d);
    b->tex = tex; d3d::addref(tex);
    b->w = td.Width; b->h = td.Height; b->pf = pf; b->dpix = dx; b->dpiy = dy;
    HRESULT hr = S_OK;
    if (td.BindFlags & d3d::BIND_SHADER_RESOURCE) hr = d3d::create_srv(d->dev, tex, &b->srv);
    else b->options |= D2D1_BITMAP_OPTIONS_CANNOT_DRAW;
    if (SUCCEEDED(hr) && (td.BindFlags & d3d::BIND_RENDER_TARGET)) { hr = d3d::create_rtv(d->dev, tex, &b->rtv); b->options |= D2D1_BITMAP_OPTIONS_TARGET; }
    if (td.Usage == d3d::USAGE_STAGING && (td.CPUAccessFlags & d3d::CPU_READ)) b->options |= D2D1_BITMAP_OPTIONS_CPU_READ | D2D1_BITMAP_OPTIONS_CANNOT_DRAW;
    if (FAILED(hr)) { b->Release(); return hr; }
    *out = b;
    return S_OK;
}
HRESULT WINAPI Bitmap::CopyFromMemory(const D2D1_RECT_U *dst, const void *data, UINT32 pitch)
{
    if (!data) return E_INVALIDARG;
    if (dst && !tt_mem_readable(dst, sizeof(*dst))) return E_INVALIDARG;
    D2D1_RECT_U r = dst ? *dst : D2D1_RECT_U{ 0, 0, w, h };
    if (r.left >= r.right || r.top >= r.bottom) return S_OK;
    if (r.right > w || r.bottom > h) return E_INVALIDARG;
    UINT32 row_bytes = (r.right - r.left) * bpp_of(pf.format);
    UINT32 rows = r.bottom - r.top;
    if (pitch < row_bytes && rows > 1) return E_INVALIDARG;
    if (options & D2D1_BITMAP_OPTIONS_CPU_READ) return D2DERR_INVALID_CALL;   /* staging: read-only */
    uint64_t need = (uint64_t)(rows - 1) * pitch + row_bytes;
    if (need > (uint64_t)SIZE_MAX || !tt_mem_readable(data, (size_t)need)) return E_INVALIDARG;
    FLock l(dev->factory);
    d3d::BOX box = { r.left, r.top, 0, r.right, r.bottom, 1 };
    dev->submit();   /* after the recorded draws that read the old pixels */
    d3d::update(dev->ctx, tex, &box, data, pitch);
    return S_OK;
}
HRESULT Bitmap::copy_in(UINT x, UINT y, const d3d::BOX &box, void *src_tex)
{
    if (box.right > box.left && box.bottom > box.top) dev->submit();
    if (box.right > box.left && box.bottom > box.top) d3d::copy_region(dev->ctx, tex, x, y, src_tex, &box);
    return S_OK;
}
HRESULT WINAPI Bitmap::CopyFromBitmap(const D2D1_POINT_2U *dst, ID2D1Bitmap *bmp, const D2D1_RECT_U *src)
{
    if (dst && !tt_mem_readable(dst, sizeof(*dst))) return E_INVALIDARG;
    if (src && !tt_mem_readable(src, sizeof(*src))) return E_INVALIDARG;
    D2D1_POINT_2U p = dst ? *dst : D2D1_POINT_2U{ 0, 0 };
    D2D1_RECT_U sr = src ? *src : D2D1_RECT_U{};
    FLock l(dev->factory);
    Bitmap *s = bitmap_of(bmp);
    if (!s) return E_INVALIDARG;
    if (s->dev->dev != dev->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    if (s->pf.format != pf.format) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    D2D1_RECT_U r = src ? sr : D2D1_RECT_U{ 0, 0, s->w, s->h };
    if (r.left >= r.right || r.top >= r.bottom) return S_OK;
    if (r.right > s->w || r.bottom > s->h || p.x > w || p.y > h) return E_INVALIDARG;
    if (src && (r.right - r.left > w - p.x || r.bottom - r.top > h - p.y)) return E_INVALIDARG;
    UINT32 cw = std::min(r.right - r.left, w - p.x);
    UINT32 ch = std::min(r.bottom - r.top, h - p.y);
    if (!cw || !ch || !tex || !s->tex) return S_OK;
    return copy_in(p.x, p.y, { r.left, r.top, 0, r.left + cw, r.top + ch, 1 }, s->tex);
}
HRESULT WINAPI Bitmap::Map(UINT32 opts, D2D1_MAPPED_RECT *m)
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) return E_INVALIDARG;
    m->pitch = 0; m->bits = nullptr;
    D2D1_MAPPED_RECT out = {};
    {
        FLock l(dev->factory);
        if (!(options & D2D1_BITMAP_OPTIONS_CPU_READ) || !tex) return E_INVALIDARG;
        if (!opts || (opts & ~7u)) return E_INVALIDARG;
        if (opts & 4u /* D2D1_MAP_OPTIONS_DISCARD */) return E_INVALIDARG;   /* staging textures do not support DISCARD */
        d3d::TEX2D_DESC td;
        d3d::tex_desc(tex, &td);
        if ((opts & D2D1_MAP_OPTIONS_READ) && !(td.CPUAccessFlags & d3d::CPU_READ)) return E_INVALIDARG;
        if ((opts & D2D1_MAP_OPTIONS_WRITE) && !(td.CPUAccessFlags & d3d::CPU_WRITE)) return E_INVALIDARG;
        if (mapped) return D2DERR_WRONG_STATE;
        UINT d3d_map = (opts == (D2D1_MAP_OPTIONS_READ | D2D1_MAP_OPTIONS_WRITE)) ? 3u /* MAP_READ_WRITE */
                     : (opts == D2D1_MAP_OPTIONS_WRITE) ? (UINT)d3d::MAP_WRITE : (UINT)d3d::MAP_READ;
        dev->submit();
        d3d::MAPPED mp;
        HRESULT hr = d3d::map(dev->ctx, tex, d3d_map, &mp);
        if (FAILED(hr)) return hr;
        out.pitch = mp.RowPitch; out.bits = (BYTE *)mp.pData;
        mapped = true;
    }
    *m = out;
    return S_OK;
}
HRESULT WINAPI Bitmap::Unmap()
{
    FLock l(dev->factory);
    if (!mapped) return D2DERR_WRONG_STATE;
    d3d::unmap(dev->ctx, tex);
    mapped = false;
    return S_OK;
}

/* ---- gradient stop collections: a 256-texel premultiplied ramp per D3D device ---- */
HRESULT create_stops(Factory *f, const D2D1_GRADIENT_STOP *s, UINT32 n, UINT32 gamma, UINT32 extend, GradientStops **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!s || !n || n > 65536 || gamma > 1 || extend > 2) return E_INVALIDARG;
    if (!tt_mem_readable(s, (size_t)n * sizeof(*s))) return E_INVALIDARG;
    auto *g = new (std::nothrow) GradientStops(f);
    if (!g) return E_OUTOFMEMORY;
    g->stops.assign(s, s + n);
    std::stable_sort(g->stops.begin(), g->stops.end(), [](const D2D1_GRADIENT_STOP &a, const D2D1_GRADIENT_STOP &b) {
        bool na = std::isnan(a.position), nb = std::isnan(b.position);
        if (na != nb) return nb;
        return !na && a.position < b.position;
    });
    g->gamma = gamma;
    g->extend = extend;
    *out = g;
    return S_OK;
}

/* ---- brushes ---- */
BrushCore *brush_core(ID2D1Brush *b)
{
    BrushCore *c = nullptr;
    if (!safe_com_vtable(b) || FAILED(b->QueryInterface(IID_TT_D2D1Brush, (void **)&c))) return nullptr;
    c->self->Release();
    return c;
}
/* a brush of its own with the same properties (the application may change or release the original) */
bool is_image(ID2D1Image *img) { return bitmap_of(img) || list_of(img) || effect_of(img) || image_source_bitmap(img, nullptr, nullptr) == S_OK; }
ID2D1Brush *brush_clone(const BrushCore &c)
{
    D2D1_BRUSH_PROPERTIES p = { c.opacity, c.xf };
    switch (c.kind) {
    case BR_SOLID: return new SolidBrush(c.factory, c.color, &p);
    case BR_LINEAR: return new LinearBrush(c.factory, { c.p0, c.p1 }, &p, c.stops);
    case BR_RADIAL: return new RadialBrush(c.factory, { c.p0, c.p1, c.rx, c.ry }, &p, c.stops);
    case BR_IMAGE: return new ImageBrush(c.factory, c.img, { c.src, c.exx, c.exy, c.interp }, &p);
    default: return new BitmapBrush(c.factory, c.bmp, c.exx, c.exy, c.interp, &p);
    }
}
/* ---- colour contexts ---- */
HRESULT color_context_create(Factory *f, UINT32 space, const BYTE *profile, UINT32 n, ID2D1ColorContext **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    std::vector<BYTE> p;
    if (space == D2D1_COLOR_SPACE_CUSTOM) {
        if (!profile || n < 128 || n > (256u << 20)) return E_INVALIDARG;   /* no ICC header / oversized */
        if (!tt_mem_readable(profile, n) || memcmp(profile + 36, "acsp", 4)) return E_INVALIDARG;
        p.assign(profile, profile + n);
        /* documented: the header's model field tells sRGB and scRGB profiles. 'sRGB' is what the usual sRGB profile
         * has there; what Windows takes for scRGB is not documented, so such a profile stays custom */
        if (!memcmp(p.data() + 52, "sRGB", 4)) space = D2D1_COLOR_SPACE_SRGB;
    } else if (space > D2D1_COLOR_SPACE_SCRGB) return E_INVALIDARG;   /* the others ignore the profile */
    *out = new (std::nothrow) ColorContext(f, space, std::move(p));
    return *out ? S_OK : E_OUTOFMEMORY;
}
/* ID2D1DeviceContext5: colour contexts without an ICC profile (GetProfileSize 0); drawing ignores them like the others */
HRESULT color_context_from_dxgi(Factory *f, UINT32 space, ID2D1ColorContext1 **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    /* documented: RGB colour spaces only (DXGI_COLOR_SPACE_RGB_*); YCbCr, reserved and custom ones are refused */
    const UINT32 rgb = 1u << 0 | 1u << 1 | 1u << 2 | 1u << 3 | 1u << 12 | 1u << 14 | 1u << 17 | 1u << 20 | 1u << 21;
    if (space > 31 || !(rgb >> space & 1)) return E_INVALIDARG;
    UINT32 d2d_space = space == DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709_ ? D2D1_COLOR_SPACE_SRGB
                     : space == DXGI_COLOR_SPACE_RGB_FULL_G10_NONE_P709_ ? D2D1_COLOR_SPACE_SCRGB : D2D1_COLOR_SPACE_CUSTOM;
    auto *c = new (std::nothrow) ColorContext(f, d2d_space, {});
    if (!c) return E_OUTOFMEMORY;
    c->type = D2D1_COLOR_CONTEXT_TYPE_DXGI;
    c->dxgi = space;
    *out = c;
    return S_OK;
}
HRESULT color_context_simple(Factory *f, const D2D1_SIMPLE_COLOR_PROFILE *p, ID2D1ColorContext1 **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!p || !tt_mem_readable(p, sizeof(*p))) return E_INVALIDARG;
    D2D1_SIMPLE_COLOR_PROFILE sp;
    memcpy(&sp, p, sizeof sp);
    if (sp.gamma > D2D1_GAMMA1_G2084) return E_INVALIDARG;
    auto *c = new (std::nothrow) ColorContext(f, D2D1_COLOR_SPACE_CUSTOM, {});
    if (!c) return E_OUTOFMEMORY;
    c->type = D2D1_COLOR_CONTEXT_TYPE_SIMPLE;
    c->simple = sp;
    *out = c;
    return S_OK;
}
HRESULT color_context_from_file(Factory *f, const WCHAR *name, ID2D1ColorContext **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!name) return E_INVALIDARG;
    auto create = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))tt_builtin_lookup("kernel32", "CreateFileW");
    auto size_of = (BOOL (WINAPI *)(HANDLE, int64_t *))tt_builtin_lookup("kernel32", "GetFileSizeEx");
    auto read = (BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *))tt_builtin_lookup("kernel32", "ReadFile");
    auto close = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "CloseHandle");
    auto last_error = (DWORD (WINAPI *)(void))tt_builtin_lookup("kernel32", "GetLastError");
    auto failure = [&] { DWORD e = last_error(); return e ? (HRESULT)(0x80070000u | (e & 0xffff)) : E_FAIL; };
    HANDLE h = create(name, 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (h == (HANDLE)(intptr_t)-1) return failure();
    int64_t n = 0;
    DWORD got = 0;
    HRESULT hr = S_OK;
    std::vector<BYTE> p;
    if (!size_of(h, &n)) hr = failure();
    else if (n < 128 || n > 256 << 20) hr = E_INVALIDARG;   /* no profile */
    else {
        p.resize((size_t)n);
        if (!read(h, p.data(), (DWORD)n, &got, nullptr)) hr = failure();
    }
    close(h);
    return FAILED(hr) ? hr : color_context_create(f, D2D1_COLOR_SPACE_CUSTOM, p.data(), got, out);
}
HRESULT color_context_from_wic(Factory *f, IWICColorContext_ *wic, ID2D1ColorContext **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!wic) return E_INVALIDARG;
    DWORD type = 0;
    HRESULT hr = wic->GetType(&type);
    if (FAILED(hr)) return hr;
    if (type == 1 /* WICColorContextProfile */) {
        UINT n = 0, got = 0;
        if (FAILED(hr = wic->GetProfileBytes(0, nullptr, &n))) return hr;
        if (n < 128 || n > 256u << 20) return E_INVALIDARG;
        std::vector<BYTE> p(n);
        if (FAILED(hr = wic->GetProfileBytes(n, p.data(), &got))) return hr;
        return color_context_create(f, D2D1_COLOR_SPACE_CUSTOM, p.data(), std::min(n, got), out);
    }
    UINT exif = 0;
    if (type != 2 /* WICColorContextExifColorSpace */) return E_INVALIDARG;
    if (FAILED(hr = wic->GetExifColorSpace(&exif))) return hr;
    if (exif == 1) return color_context_create(f, D2D1_COLOR_SPACE_SRGB, nullptr, 0, out);
    TT_FIXME("d2d1: no colour context for EXIF colour space %u\n", exif);   /* 2, Adobe RGB, needs a profile of it */
    return E_INVALIDARG;
}
HRESULT bitmap_color(HRESULT hr, const D2D1_BITMAP_PROPERTIES1 *props, ID2D1Bitmap1 **b)
{
    if (FAILED(hr) || !props || !props->colorContext) return hr;
    ColorContext *c = nullptr;
    auto *bm = (Bitmap *)*b;
    if (!safe_com_vtable(props->colorContext) || FAILED(props->colorContext->QueryInterface(IID_TT_D2D1ColorContext, (void **)&c))) hr = E_INVALIDARG;
    else if (c->factory != bm->dev->factory) { c->Release(); hr = D2DERR_WRONG_FACTORY; }
    else { bm->color = c; return hr; }
    bm->Release();
    *b = nullptr;
    return hr;
}
/* ---- layers and drawing state blocks ---- */
StateBlock *state_block_of(ID2D1DrawingStateBlock *b)
{
    StateBlock *s = nullptr;
    if (!safe_com_vtable(b) || FAILED(b->QueryInterface(IID_TT_D2D1StateBlock, (void **)&s))) return nullptr;
    s->Release();
    return s;
}
HRESULT WINAPI Factory::CreateDrawingStateBlock(const D2D1_DRAWING_STATE_DESCRIPTION *d, IDWriteRenderingParams *p, ID2D1DrawingStateBlock **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    auto *s = new (std::nothrow) StateBlock(this);
    if (!s) return E_OUTOFMEMORY;
    s->SetDescription(d);
    s->SetTextRenderingParams(p);
    *out = s;
    return S_OK;
}
HRESULT WINAPI Factory::CreateDrawingStateBlock1(const D2D1_DRAWING_STATE_DESCRIPTION1 *d, IDWriteRenderingParams *p, ID2D1DrawingStateBlock1 **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    auto *s = new (std::nothrow) StateBlock(this);
    if (!s) return E_OUTOFMEMORY;
    s->SetDescription1(d);
    s->SetTextRenderingParams(p);
    *out = s;
    return S_OK;
}

} // namespace d2d
using namespace d2d;

/* ---- exports ---- */
static WINAPI HRESULT tt_D2D1CreateFactory(UINT32 type, const GUID *iid, const D2D1_FACTORY_OPTIONS *opts, void **out)
{
    (void)opts;
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!iid || type > D2D1_FACTORY_TYPE_MULTI_THREADED) return E_INVALIDARG;
    auto *f = new (std::nothrow) Factory(type == D2D1_FACTORY_TYPE_MULTI_THREADED);
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(*iid, out);
    f->Release();
    return hr;
}
static WINAPI HRESULT tt_D2D1CreateDevice(tt::IUnknown *dxgi_device, const D2D1_CREATION_PROPERTIES *props, ID2D1Device **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!dxgi_device) return E_INVALIDARG;
    if (props && props->threadingMode > 1) return E_INVALIDARG;
    auto *f = new (std::nothrow) Factory(props && props->threadingMode == 1);
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->CreateDevice(dxgi_device, out);
    f->Release();
    return hr;
}
static WINAPI HRESULT tt_D2D1CreateDeviceContext(tt::IUnknown *surface, const D2D1_CREATION_PROPERTIES *props, ID2D1DeviceContext **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!surface) return E_INVALIDARG;
    tt::IUnknown *dxgidev = nullptr;
    HRESULT hr = d3d::surface_device(surface, IID_IDXGIDevice_, (void **)&dxgidev);
    if (FAILED(hr) || !dxgidev) return FAILED(hr) ? hr : E_INVALIDARG;
    ID2D1Device *dev = nullptr;
    hr = tt_D2D1CreateDevice(dxgidev, props, &dev);
    dxgidev->Release();
    if (FAILED(hr)) return hr;
    ID2D1DeviceContext *ctx = nullptr;
    hr = dev->CreateDeviceContext(props ? props->options : 0, &ctx);
    dev->Release();
    if (FAILED(hr)) return hr;
    ID2D1Bitmap1 *b = nullptr;
    hr = ctx->CreateBitmapFromDxgiSurface(surface, nullptr, &b);
    if (FAILED(hr)) { ctx->Release(); return hr; }
    ctx->SetTarget(b);
    b->Release();
    *out = ctx;
    return S_OK;
}
static WINAPI void tt_D2D1MakeRotateMatrix(FLOAT angle, D2D1_POINT_2F c, D2D1_MATRIX_3X2_F *m)
{
    if (!m) return;
    float a = angle * 3.14159265358979f / 180, s = sinf(a), co = cosf(a);
    *m = { co, s, -s, co, c.x - c.x * co + c.y * s, c.y - c.x * s - c.y * co };
}
static WINAPI void tt_D2D1MakeSkewMatrix(FLOAT ax, FLOAT ay, D2D1_POINT_2F c, D2D1_MATRIX_3X2_F *m)
{
    if (!m) return;
    float tx = tanf(ax * 3.14159265358979f / 180), ty = tanf(ay * 3.14159265358979f / 180);
    *m = { 1, ty, tx, 1, -c.y * tx, -c.x * ty };
}
static WINAPI BOOL tt_D2D1IsMatrixInvertible(const D2D1_MATRIX_3X2_F *m) { Mat i; return m && invert(*m, &i); }
static WINAPI BOOL tt_D2D1InvertMatrix(D2D1_MATRIX_3X2_F *m)
{
    Mat i;
    if (!m || !invert(*m, &i)) return FALSE;
    *m = i;
    return TRUE;
}
static WINAPI void tt_D2D1SinCos(FLOAT a, FLOAT *s, FLOAT *c) { if (s) *s = sinf(a); if (c) *c = cosf(a); }
static WINAPI FLOAT tt_D2D1Tan(FLOAT a) { return tanf(a); }
static WINAPI FLOAT tt_D2D1Vec3Length(FLOAT x, FLOAT y, FLOAT z) { return sqrtf(x * x + y * y + z * z); }
static WINAPI FLOAT tt_D2D1ComputeMaximumScaleFactor(const D2D1_MATRIX_3X2_F *m) { return m ? max_scale(*m) : 0; }
static WINAPI D2D1_COLOR_F tt_D2D1ConvertColorSpace(UINT32 src, UINT32 dst, const D2D1_COLOR_F *c)
{
    /* D2D1_COLOR_SPACE_SRGB 1, SCRGB 2 (linear) */
    if (!c || src < 1 || src > 2 || dst < 1 || dst > 2) return { 0, 0, 0, 0 };
    D2D1_COLOR_F r = *c;
    if (src == dst) return r;
    float *ch[3] = { &r.r, &r.g, &r.b };
    for (float *v : ch) {
        float c0 = fminf(fmaxf(*v, 0.f), 1.f);
        *v = src == 1 ? srgb_to_linear(c0) : linear_to_srgb(c0);
    }
    return r;
}

static WINAPI void tt_D2D1GetGradientMeshInteriorPointsFromCoonsPatch(
    const D2D1_POINT_2F *p0, const D2D1_POINT_2F *p1, const D2D1_POINT_2F *p2, const D2D1_POINT_2F *p3,
    const D2D1_POINT_2F *p4, const D2D1_POINT_2F *p5, const D2D1_POINT_2F *p6, const D2D1_POINT_2F *p7,
    const D2D1_POINT_2F *p8, const D2D1_POINT_2F *p9, const D2D1_POINT_2F *p10, const D2D1_POINT_2F *p11,
    D2D1_POINT_2F *t11, D2D1_POINT_2F *t12, D2D1_POINT_2F *t21, D2D1_POINT_2F *t22)
{
    const D2D1_POINT_2F *in[12] = { p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11 };
    for (const D2D1_POINT_2F *q : in) if (!q || !tt_mem_readable(q, sizeof(*q))) return;
    auto coons = [](const D2D1_POINT_2F *c0, const D2D1_POINT_2F *a1, const D2D1_POINT_2F *a2,
                    const D2D1_POINT_2F *c1, const D2D1_POINT_2F *c2, const D2D1_POINT_2F *b1,
                    const D2D1_POINT_2F *b2, const D2D1_POINT_2F *c3) -> D2D1_POINT_2F {
        return {
            (-4.f * c0->x + 6.f * (a1->x + a2->x) - 2.f * (c1->x + c2->x) + 3.f * (b1->x + b2->x) - c3->x) / 9.f,
            (-4.f * c0->y + 6.f * (a1->y + a2->y) - 2.f * (c1->y + c2->y) + 3.f * (b1->y + b2->y) - c3->y) / 9.f
        };
    };
    if (t11 && tt_mem_writable(t11, sizeof(*t11))) *t11 = coons(p0, p11, p1, p9, p3, p8, p4, p6);
    if (t12 && tt_mem_writable(t12, sizeof(*t12))) *t12 = coons(p3, p2, p4, p0, p6, p11, p7, p9);
    if (t21 && tt_mem_writable(t21, sizeof(*t21))) *t21 = coons(p9, p10, p8, p0, p6, p1, p5, p3);
    if (t22 && tt_mem_writable(t22, sizeof(*t22))) *t22 = coons(p6, p5, p7, p3, p9, p2, p10, p0);
}

TT_EXPORTS("d2d1", d2d1, TT_X(D2D1CreateFactory), TT_X(D2D1CreateDevice), TT_X(D2D1CreateDeviceContext), TT_X(D2D1MakeRotateMatrix),
    TT_X(D2D1MakeSkewMatrix), TT_X(D2D1IsMatrixInvertible), TT_X(D2D1InvertMatrix), TT_X(D2D1SinCos), TT_X(D2D1Tan), TT_X(D2D1Vec3Length),
    TT_X(D2D1ComputeMaximumScaleFactor), TT_X(D2D1ConvertColorSpace), TT_X(D2D1GetGradientMeshInteriorPointsFromCoonsPatch))

/*
 * d3d10.dll / d3d10_1.dll: device creation on top of a native d3d10core.dll (DXVK).
 *
 * DXVK 2+ ships only d3d10core.dll (D3D10CoreCreateDevice); the d3d10.dll entry points games
 * import are a thin layer that Windows (and Wine) provide: find the DXGI factory and adapter,
 * create the device through d3d10core, and for the *AndSwapChain variants create the swap
 * chain through the factory. The ID3D10Device1 variants query the device for the newer
 * interface (DXVK's device implements both).
 *
 * Also here: D3D10CreateBlob, the shader-profile queries, the state-block mask helpers and the shader
 * helpers (compile, preprocess, disassemble, signature blobs, fx_4_0 effects: Titania's d3dcompiler), and state blocks.
 * The effects runtime (D3D10CreateEffectFromMemory) is not implemented and fails honestly. D3D10ReflectShader wraps
 * d3dcompiler's ID3D11ShaderReflection: the D3D10 interfaces are its prefixes, only some descriptions are shorter.
 */
#include "titania.h"
#include "com.h"
#include <new>
#include <vector>

#ifndef SUCCEEDED
#define SUCCEEDED(hr) ((HRESULT)(hr) >= 0)
#define FAILED(hr) ((HRESULT)(hr) < 0)
#endif

TT_GUID(IID_IDXGIFactory_, 0x7b7166ec, 0x21c7, 0x44ae, 0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69);
TT_GUID(IID_ID3D10Device1_, 0x9b7e4c8f, 0x342c, 0x4106, 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0);
TT_GUID(IID_ID3D10ShaderReflection_, 0xd40e20b6, 0xf8f7, 0x42ad, 0xab, 0x20, 0x4b, 0xaf, 0x8f, 0x15, 0xdf, 0xaa);
TT_GUID(IID_ID3D11ShaderReflection_, 0x8d536ca1, 0x0cca, 0x4956, 0xa8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84);
TT_GUID(IID_ID3D10Blob_, 0x8ba5fb08, 0x5195, 0x40e2, 0xac, 0x58, 0x0d, 0x98, 0x9c, 0x3a, 0x01, 0x02);

/* NOT in an anonymous namespace: with internal linkage GCC sees that no class in this file
 * overrides these methods and devirtualises calls on DXVK's objects to __cxa_pure_virtual */
namespace d3d10_ifaces {
struct IDXGIObject : tt::IUnknown {
    virtual HRESULT WINAPI SetPrivateData(const GUID &, UINT, const void *) = 0;
    virtual HRESULT WINAPI SetPrivateDataInterface(const GUID &, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI GetPrivateData(const GUID &, UINT *, void *) = 0;
    virtual HRESULT WINAPI GetParent(const GUID &iid, void **out) = 0;
};
struct IDXGIFactory : IDXGIObject {
    virtual HRESULT WINAPI EnumAdapters(UINT i, IDXGIObject **out) = 0;
    virtual HRESULT WINAPI MakeWindowAssociation(HWND, UINT) = 0;
    virtual HRESULT WINAPI GetWindowAssociation(HWND *) = 0;
    virtual HRESULT WINAPI CreateSwapChain(tt::IUnknown *device, void *desc, tt::IUnknown **out) = 0;
};
struct ID3D10Blob : tt::IUnknown {
    virtual void *WINAPI GetBufferPointer() = 0;
    virtual SIZE_T WINAPI GetBufferSize() = 0;
};
struct Blob final : tt::Com<Blob, ID3D10Blob> {
    void *data; SIZE_T size;
    explicit Blob(SIZE_T n) : data(calloc(1, n ? n : 1)), size(n) {}
    ~Blob() { free(data); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D10Blob_ }); }
    void *WINAPI GetBufferPointer() override { return data; }
    SIZE_T WINAPI GetBufferSize() override { return size; }
};
}
using namespace d3d10_ifaces;

typedef HRESULT (WINAPI *core_create_t)(IDXGIFactory *, IDXGIObject *, UINT, UINT, tt::IUnknown **);
typedef HRESULT (WINAPI *create_factory_t)(const GUID &, void **);
static const HRESULT DXGI_ERROR_UNSUPPORTED = (HRESULT)0x887A0004;
enum { D3D10_DRIVER_TYPE_HARDWARE = 0, D3D10_DRIVER_TYPE_WARP = 5 };

static void *native(const char *dll, const char *fn)
{
    DWORD err;
    tt_module *m = tt_load_library(dll, &err);
    if (m) {
        tt_process_attach_module(m);   /* DllMain: DXVK's globals */
        if (m->init_failed) { tt_free_library((HMODULE)m->base); m = nullptr; }
    }
    void *p = m ? tt_get_proc_address(m, fn, 0) : nullptr;
    if (!p) TT_FIXME("%s!%s not available: put DXVK's %s next to the game or in TITANIA_DLL_PATH\n", dll, fn, dll);
    return p;
}

/* the device (ID3D10Device or, for the *1 variants, ID3D10Device1) and optionally a swap chain */
static HRESULT create(IDXGIObject *adapter, UINT type, UINT flags, UINT level, void *sc_desc, tt::IUnknown **sc, bool v1, void **out)
{
    if (out) *out = nullptr;
    if (sc) *sc = nullptr;
    if (type != D3D10_DRIVER_TYPE_HARDWARE && type != D3D10_DRIVER_TYPE_WARP) return DXGI_ERROR_UNSUPPORTED;   /* reference, null, software rasterizers */
    auto core = (core_create_t)native("d3d10core.dll", "D3D10CoreCreateDevice");
    if (!core) return E_FAIL;
    IDXGIFactory *factory = nullptr;
    HRESULT hr;
    if (adapter) {
        hr = adapter->GetParent(IID_IDXGIFactory_, (void **)&factory);
        adapter->AddRef();
    } else {
        auto cf = (create_factory_t)native("dxgi.dll", "CreateDXGIFactory");
        if (!cf) return E_FAIL;
        hr = cf(IID_IDXGIFactory_, (void **)&factory);
            if (SUCCEEDED(hr)) hr = factory->EnumAdapters(0, &adapter);
    }
    if (FAILED(hr)) { if (factory) factory->Release(); return hr; }
    tt::IUnknown *dev = nullptr;
    hr = core(factory, adapter, flags, level, &dev);
    if (SUCCEEDED(hr) && v1) {
        tt::IUnknown *d1 = nullptr;
        hr = dev->QueryInterface(IID_ID3D10Device1_, (void **)&d1);
        dev->Release();
        dev = d1;
    }
    if (SUCCEEDED(hr) && sc_desc && sc) {
        hr = factory->CreateSwapChain(dev, sc_desc, sc);
            if (FAILED(hr)) { dev->Release(); dev = nullptr; }
    }
    adapter->Release();
    factory->Release();
    if (SUCCEEDED(hr)) { if (out) *out = dev; else dev->Release(); }
    return hr;
}

static WINAPI HRESULT tt_D3D10CreateDevice(IDXGIObject *a, UINT type, HMODULE sw, UINT flags, UINT sdk, void **out)
{ (void)sw; (void)sdk; return create(a, type, flags, 0xa000, nullptr, nullptr, false, out); }
static WINAPI HRESULT tt_D3D10CreateDeviceAndSwapChain(IDXGIObject *a, UINT type, HMODULE sw, UINT flags, UINT sdk, void *desc, tt::IUnknown **sc, void **out)
{ (void)sw; (void)sdk; return create(a, type, flags, 0xa000, desc, sc, false, out); }
static WINAPI HRESULT tt_D3D10CreateDevice1(IDXGIObject *a, UINT type, HMODULE sw, UINT flags, UINT level, UINT sdk, void **out)
{ (void)sw; (void)sdk; return create(a, type, flags, level, nullptr, nullptr, true, out); }
static WINAPI HRESULT tt_D3D10CreateDeviceAndSwapChain1(IDXGIObject *a, UINT type, HMODULE sw, UINT flags, UINT level, UINT sdk, void *desc, tt::IUnknown **sc, void **out)
{ (void)sw; (void)sdk; return create(a, type, flags, level, desc, sc, true, out); }

static WINAPI HRESULT tt_D3D10CreateBlob(SIZE_T n, ID3D10Blob **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
    Blob *b = new (std::nothrow) Blob(n);
    if (b && !b->data) { b->Release(); b = nullptr; }
    *out = b;
    return b ? S_OK : E_OUTOFMEMORY;
}
static const char *profile(const char *kind, void *dev)
{
    /* feature level 10.1 devices get *_4_1 */
    tt::IUnknown *d1 = nullptr;
    bool v41 = dev && SUCCEEDED(((tt::IUnknown *)dev)->QueryInterface(IID_ID3D10Device1_, (void **)&d1));
    if (d1) d1->Release();
    static const char *names[2][3] = { { "vs_4_0", "ps_4_0", "gs_4_0" }, { "vs_4_1", "ps_4_1", "gs_4_1" } };
    return names[v41][kind[0] == 'v' ? 0 : kind[0] == 'p' ? 1 : 2];
}
static WINAPI const char *tt_D3D10GetVertexShaderProfile(void *dev) { return profile("v", dev); }
static WINAPI const char *tt_D3D10GetPixelShaderProfile(void *dev) { return profile("p", dev); }
static WINAPI const char *tt_D3D10GetGeometryShaderProfile(void *dev) { return profile("g", dev); }

/* D3D10_STATE_BLOCK_MASK (d3d10effect.h): one bit per state slot, per-type byte arrays sized by the
 * slot count. The set operations work bytewise on the whole struct; the capture functions address a
 * range of slots of one D3D10_DEVICE_STATE_TYPES entry and refuse ranges past its slot count. */
struct D3D10_STATE_BLOCK_MASK_ {
    BYTE VS, VSSamplers[2], VSShaderResources[16], VSConstantBuffers[2];
    BYTE GS, GSSamplers[2], GSShaderResources[16], GSConstantBuffers[2];
    BYTE PS, PSSamplers[2], PSShaderResources[16], PSConstantBuffers[2];
    BYTE IAVertexBuffers[2], IAIndexBuffer, IAInputLayout, IAPrimitiveTopology;
    BYTE OMRenderTargets, OMDepthStencilState, OMBlendState;
    BYTE RSViewports, RSScissorRects, RSRasterizerState, SOBuffers, Predication;
};
static_assert(sizeof(D3D10_STATE_BLOCK_MASK_) == 76, "D3D10_STATE_BLOCK_MASK layout");

/* the byte field of a D3D10_DEVICE_STATE_TYPES value (1 = D3D10_DST_SO_BUFFERS .. 24 = D3D10_DST_PREDICATION) and its slot count */
static BYTE *mask_field(D3D10_STATE_BLOCK_MASK_ *m, UINT type, UINT *bits)
{
#define F(member, n) { (unsigned short)__builtin_offsetof(D3D10_STATE_BLOCK_MASK_, member), n }
    static const struct { unsigned short off, bits; } fields[] = {
        F(SOBuffers, 1), F(OMRenderTargets, 1), F(OMDepthStencilState, 1), F(OMBlendState, 1),
        F(VS, 1), F(VSSamplers, 16), F(VSShaderResources, 128), F(VSConstantBuffers, 14),
        F(GS, 1), F(GSSamplers, 16), F(GSShaderResources, 128), F(GSConstantBuffers, 14),
        F(PS, 1), F(PSSamplers, 16), F(PSShaderResources, 128), F(PSConstantBuffers, 14),
        F(IAVertexBuffers, 16), F(IAIndexBuffer, 1), F(IAInputLayout, 1), F(IAPrimitiveTopology, 1),
        F(RSViewports, 1), F(RSScissorRects, 1), F(RSRasterizerState, 1), F(Predication, 1),
    };
#undef F
    if (type < 1 || type > sizeof(fields) / sizeof(fields[0])) return nullptr;
    *bits = fields[type - 1].bits;
    return (BYTE *)m + fields[type - 1].off;
}

static HRESULT mask_capture(D3D10_STATE_BLOCK_MASK_ *m, UINT type, UINT start, UINT count, bool on)
{
    UINT bits;
    BYTE *f = m ? mask_field(m, type, &bits) : nullptr;
    if (!f || start >= bits || count > bits - start) return E_INVALIDARG;
    for (UINT i = start; i < start + count; i++) {
        if (on) f[i >> 3] |= (BYTE)(1u << (i & 7));
        else f[i >> 3] &= (BYTE)~(1u << (i & 7));
    }
    return S_OK;
}

enum mask_op { MASK_XOR, MASK_AND, MASK_OR };
static HRESULT mask_combine(const D3D10_STATE_BLOCK_MASK_ *x, const D3D10_STATE_BLOCK_MASK_ *y, D3D10_STATE_BLOCK_MASK_ *r, mask_op op)
{
    if (!x || !y || !r) return E_INVALIDARG;
    const BYTE *a = (const BYTE *)x, *b = (const BYTE *)y;
    BYTE *o = (BYTE *)r;
    for (size_t i = 0; i < sizeof(*r); i++) o[i] = op == MASK_XOR ? a[i] ^ b[i] : op == MASK_AND ? a[i] & b[i] : a[i] | b[i];
    return S_OK;
}

static WINAPI HRESULT tt_D3D10StateBlockMaskDifference(D3D10_STATE_BLOCK_MASK_ *x, D3D10_STATE_BLOCK_MASK_ *y, D3D10_STATE_BLOCK_MASK_ *r)
{ return mask_combine(x, y, r, MASK_XOR); }
static WINAPI HRESULT tt_D3D10StateBlockMaskIntersect(D3D10_STATE_BLOCK_MASK_ *x, D3D10_STATE_BLOCK_MASK_ *y, D3D10_STATE_BLOCK_MASK_ *r)
{ return mask_combine(x, y, r, MASK_AND); }
static WINAPI HRESULT tt_D3D10StateBlockMaskUnion(D3D10_STATE_BLOCK_MASK_ *x, D3D10_STATE_BLOCK_MASK_ *y, D3D10_STATE_BLOCK_MASK_ *r)
{ return mask_combine(x, y, r, MASK_OR); }
static WINAPI HRESULT tt_D3D10StateBlockMaskDisableAll(D3D10_STATE_BLOCK_MASK_ *m)
{
    if (!m) return E_INVALIDARG;
    memset(m, 0, sizeof(*m));
    return S_OK;
}
static WINAPI HRESULT tt_D3D10StateBlockMaskEnableAll(D3D10_STATE_BLOCK_MASK_ *m)
{
    if (!m) return E_INVALIDARG;
    memset(m, 0xff, sizeof(*m));   /* whole bytes, unused bits included, as on Windows */
    return S_OK;
}
static WINAPI HRESULT tt_D3D10StateBlockMaskDisableCapture(D3D10_STATE_BLOCK_MASK_ *m, UINT type, UINT start, UINT count)
{ return mask_capture(m, type, start, count, false); }
static WINAPI HRESULT tt_D3D10StateBlockMaskEnableCapture(D3D10_STATE_BLOCK_MASK_ *m, UINT type, UINT start, UINT count)
{ return mask_capture(m, type, start, count, true); }
/* returns the slot's bit itself (slot 3 of a byte gives 8), not a normalised TRUE */
static WINAPI BOOL tt_D3D10StateBlockMaskGetSetting(D3D10_STATE_BLOCK_MASK_ *m, UINT type, UINT idx)
{
    UINT bits;
    BYTE *f = m ? mask_field(m, type, &bits) : nullptr;
    if (!f || idx >= bits) return FALSE;
    return f[idx >> 3] & (1u << (idx & 7));
}

/* ID3D10StateBlock (as Wine's d3d10): Capture reads the masked device state through the ID3D10Device
 * getters (holding the references they return), Apply writes it back through the setters, slot by slot.
 * The device is DXVK's: its methods are called by d3d10.h vtable slot (IUnknown included). */
TT_GUID(IID_ID3D10StateBlock_, 0x0803425a, 0x57f5, 0x4dd6, 0x94, 0x65, 0xa8, 0x75, 0x70, 0x83, 0x4a, 0x08);
template <class... A> static void dev_call(tt::IUnknown *d, unsigned slot, A... a)
{
    typedef void (WINAPI *fn)(tt::IUnknown *, A...);
    (*(fn **)d)[slot](d, a...);
}
namespace d3d10_ifaces {
struct ID3D10StateBlock : tt::IUnknown {
    virtual HRESULT WINAPI Capture() = 0;
    virtual HRESULT WINAPI Apply() = 0;
    virtual HRESULT WINAPI ReleaseAllDeviceObjects() = 0;
    virtual HRESULT WINAPI GetDevice(tt::IUnknown **out) = 0;
};
struct StateBlock final : tt::Com<StateBlock, ID3D10StateBlock> {
    struct VP { INT x, y; UINT w, h; float zmin, zmax; };   /* D3D10_VIEWPORT */
    struct RC { LONG l, t, r, b; };                         /* D3D10_RECT */
    tt::IUnknown *dev;
    D3D10_STATE_BLOCK_MASK_ mask;
    struct Objs {   /* every captured reference: only pointers, released as one array */
        tt::IUnknown *shader[3], *samplers[3][16], *srv[3][128], *cb[3][14];
        tt::IUnknown *vb[16], *ib, *il, *rtv[8], *dsv, *dss, *blend, *rs, *so[4], *pred;
    } o = {};
    UINT vb_stride[16] = {}, vb_off[16] = {}, ib_fmt = 0, ib_off = 0, topology = 0, stencil_ref = 0, sample_mask = 0xffffffffu, so_off[4] = {};
    UINT n_vp = 0, n_sc = 0;
    BOOL pred_value = FALSE;
    float blend_factor[4] = { 1.0f, 1.0f, 1.0f, 1.0f };
    VP vp[16] = {};
    RC sc[16] = {};

    StateBlock(tt::IUnknown *d, const D3D10_STATE_BLOCK_MASK_ &m) : dev(d), mask(m) { dev->AddRef(); }
    ~StateBlock() { release(); dev->Release(); }
    void release()
    {
        tt::IUnknown **p = (tt::IUnknown **)&o;
        for (size_t i = 0; i < sizeof(o) / sizeof(*p); i++) if (p[i]) { p[i]->Release(); p[i] = nullptr; }
    }
    bool on(UINT type, UINT i)
    {
        UINT bits;
        BYTE *f = mask_field(&mask, type, &bits);
        return f && i < bits && (f[i >> 3] & (1u << (i & 7)));
    }
    /* VS/GS/PS: shader, samplers, shader resources, constant buffers (D3D10_DST_VS + 4 * stage ..) */
    static constexpr unsigned set_slot[3][4] = { { 7, 20, 19, 3 }, { 17, 23, 22, 16 }, { 5, 6, 4, 10 } };
    static constexpr unsigned get_slot[3][4] = { { 43, 52, 51, 39 }, { 49, 55, 54, 48 }, { 41, 42, 40, 44 } };
    void transfer(bool get)
    {
        for (UINT s = 0; s < 3; s++) {
            const unsigned *f = get ? get_slot[s] : set_slot[s];
            UINT t = 5 + 4 * s;
            if (on(t, 0)) { if (get) dev_call(dev, f[0], &o.shader[s]); else dev_call(dev, f[0], o.shader[s]); }
            for (UINT i = 0; i < 16; i++) if (on(t + 1, i)) dev_call(dev, f[1], i, 1u, &o.samplers[s][i]);
            for (UINT i = 0; i < 128; i++) if (on(t + 2, i)) dev_call(dev, f[2], i, 1u, &o.srv[s][i]);
            for (UINT i = 0; i < 14; i++) if (on(t + 3, i)) dev_call(dev, f[3], i, 1u, &o.cb[s][i]);
        }
        for (UINT i = 0; i < 16; i++)
            if (on(17, i)) dev_call(dev, get ? 46 : 12, i, 1u, &o.vb[i], &vb_stride[i], &vb_off[i]);
        if (on(18, 0)) { if (get) dev_call(dev, 47, &o.ib, &ib_fmt, &ib_off); else dev_call(dev, 13, o.ib, ib_fmt, ib_off); }
        if (on(19, 0)) { if (get) dev_call(dev, 45, &o.il); else dev_call(dev, 11, o.il); }
        if (on(20, 0)) { if (get) dev_call(dev, 50, &topology); else dev_call(dev, 18, topology); }
        if (on(2, 0)) { if (get) dev_call(dev, 56, 8u, o.rtv, &o.dsv); else dev_call(dev, 24, 8u, o.rtv, o.dsv); }
        if (on(3, 0)) { if (get) dev_call(dev, 58, &o.dss, &stencil_ref); else dev_call(dev, 26, o.dss, stencil_ref); }
        if (on(4, 0)) { if (get) dev_call(dev, 57, &o.blend, blend_factor, &sample_mask); else dev_call(dev, 25, o.blend, blend_factor, sample_mask); }
        if (on(21, 0)) {
            if (get) { n_vp = 0; dev_call(dev, 61, &n_vp, (VP *)nullptr); if (n_vp > 16) n_vp = 16; dev_call(dev, 61, &n_vp, vp); }
            else dev_call(dev, 30, n_vp, vp);
        }
        if (on(22, 0)) {
            if (get) { n_sc = 0; dev_call(dev, 62, &n_sc, (RC *)nullptr); if (n_sc > 16) n_sc = 16; dev_call(dev, 62, &n_sc, sc); }
            else dev_call(dev, 31, n_sc, sc);
        }
        if (on(23, 0)) { if (get) dev_call(dev, 60, &o.rs); else dev_call(dev, 29, o.rs); }
        if (on(1, 0)) { if (get) dev_call(dev, 59, 4u, o.so, so_off); else dev_call(dev, 27, 4u, o.so, so_off); }
        if (on(24, 0)) { if (get) dev_call(dev, 53, &o.pred, &pred_value); else dev_call(dev, 21, o.pred, pred_value); }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D10StateBlock_ }); }
    HRESULT WINAPI Capture() override { release(); transfer(true); return S_OK; }
    HRESULT WINAPI Apply() override { transfer(false); return S_OK; }
    HRESULT WINAPI ReleaseAllDeviceObjects() override { release(); return S_OK; }
    HRESULT WINAPI GetDevice(tt::IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        dev->AddRef();
        *out = dev;
        return S_OK;
    }
};
}
static WINAPI HRESULT tt_D3D10CreateStateBlock(tt::IUnknown *dev, D3D10_STATE_BLOCK_MASK_ *mask, ID3D10StateBlock **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    if (!dev || !tt_mem_readable(dev, sizeof(void *)) || !mask || !tt_mem_readable(mask, sizeof(D3D10_STATE_BLOCK_MASK_)))
        return E_INVALIDARG;
    StateBlock *sb = new (std::nothrow) StateBlock(dev, *mask);
    if (!sb) return E_OUTOFMEMORY;
    *out = sb;
    return S_OK;
}

/* the effects framework: not implemented, and it says so (validates arguments and zeroes *out first) */
static constexpr HRESULT D3DERR_INVALIDCALL_ = (HRESULT)0x8876086C;
static WINAPI HRESULT tt_D3D10CreateEffectFromMemory(void *data, SIZE_T len, UINT fx_flags, void *dev, void *pool, void **out)
{
    (void)fx_flags; (void)pool;
    if (out) {
        if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
    }
    if (!data || !len || !dev || !out) return D3DERR_INVALIDCALL_;
    TT_FIXME("D3D10CreateEffectFromMemory is not implemented\n");
    return E_NOTIMPL;
}
static WINAPI HRESULT tt_D3D10CreateEffectPoolFromMemory(void *data, SIZE_T len, UINT fx_flags, void *dev, void **out)
{
    (void)fx_flags;
    if (out) {
        if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
    }
    if (!data || !len || !dev || !out) return D3DERR_INVALIDCALL_;
    TT_FIXME("D3D10CreateEffectPoolFromMemory is not implemented\n");
    return E_NOTIMPL;
}

/* The shader helpers are d3dcompiler's functions under D3D10 names (D3D10_SHADER_* flags are D3DCOMPILE_*,
 * ID3D10Blob is ID3DBlob): Titania's builtin d3dcompiler (src/d3dcompiler.cpp) serves them, whatever
 * d3dcompiler_47.dll the program ships, as Windows' d3d10.dll carries its own compiler. */
template <class F> static F d3dc(const char *name) { return (F)tt_builtin_lookup("d3dcompiler_47", name); }
static WINAPI HRESULT tt_D3D10CompileShader(const char *src, SIZE_T n, const char *file, const void *defs, void *inc, const char *entry,
                                            const char *profile, UINT flags, void **shader, void **errors)
{
    return d3dc<HRESULT (WINAPI *)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, void **, void **)>(
        "D3DCompile")(src, n, file, defs, inc, entry, profile, flags, 0, shader, errors);
}
/* fx_4_0 effect compilation is d3dcompiler's too (vkd3d-shader), as on Wine */
static WINAPI HRESULT tt_D3D10CompileEffectFromMemory(void *src, SIZE_T n, const char *file, const void *defs, void *inc, UINT hlsl_flags,
                                                      UINT fx_flags, void **effect, void **errors)
{
    if (effect) {
        if (!tt_mem_writable(effect, sizeof(void *))) return E_INVALIDARG;
        *effect = nullptr;
    }
    if (errors) {
        if (!tt_mem_writable(errors, sizeof(void *))) return E_INVALIDARG;
        *errors = nullptr;
    }
    auto fn = d3dc<HRESULT (WINAPI *)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, void **, void **)>("D3DCompile");
    if (!fn) return E_FAIL;
    return fn(src, n, file, defs, inc, nullptr, "fx_4_0", hlsl_flags, fx_flags, effect, errors);
}
static WINAPI HRESULT tt_D3D10PreprocessShader(const char *src, SIZE_T n, const char *file, const void *defs, void *inc, void **text, void **errors)
{
    return d3dc<HRESULT (WINAPI *)(const void *, SIZE_T, const char *, const void *, void *, void **, void **)>("D3DPreprocess")(
        src, n, file, defs, inc, text, errors);
}
static WINAPI HRESULT tt_D3D10DisassembleShader(const void *code, SIZE_T n, BOOL colour, const char *comments, void **out)
{
    return d3dc<HRESULT (WINAPI *)(const void *, SIZE_T, UINT, const char *, void **)>("D3DDisassemble")(
        code, n, colour ? 1 /* D3D_DISASM_ENABLE_COLOR_CODE */ : 0, comments, out);
}
static WINAPI HRESULT tt_D3D10DisassembleEffect(void *effect, BOOL colour, void **out)
{
    return d3dc<HRESULT (WINAPI *)(void *, UINT, void **)>("D3DDisassemble10Effect")(
        effect, colour ? 1 /* D3D_DISASM_ENABLE_COLOR_CODE */ : 0, out);
}
/* ID3D10ShaderReflection over d3dcompiler's ID3D11ShaderReflection. The D3D10 vtables are prefixes of the
 * D3D11 ones; the shader, signature, variable and type descriptions are D3D11's without their last fields,
 * so those go through a full-size buffer and are cut. Constant buffers, variables and types are wrapped once
 * each (the same pointer every time, as on Windows) and live as long as the reflection object. */
namespace d3d10_ifaces {
struct Refl11Type {
    virtual HRESULT WINAPI GetDesc(void *) = 0;
    virtual Refl11Type *WINAPI GetMemberTypeByIndex(UINT) = 0;
    virtual Refl11Type *WINAPI GetMemberTypeByName(const char *) = 0;
    virtual const char *WINAPI GetMemberTypeName(UINT) = 0;
};
struct Refl11Var {
    virtual HRESULT WINAPI GetDesc(void *) = 0;
    virtual Refl11Type *WINAPI GetType() = 0;
};
struct Refl11CB {
    virtual HRESULT WINAPI GetDesc(void *) = 0;
    virtual Refl11Var *WINAPI GetVariableByIndex(UINT) = 0;
    virtual Refl11Var *WINAPI GetVariableByName(const char *) = 0;
};
struct Refl11 : tt::IUnknown {
    virtual HRESULT WINAPI GetDesc(void *) = 0;
    virtual Refl11CB *WINAPI GetConstantBufferByIndex(UINT) = 0;
    virtual Refl11CB *WINAPI GetConstantBufferByName(const char *) = 0;
    virtual HRESULT WINAPI GetResourceBindingDesc(UINT, void *) = 0;   /* D3D10's layout */
    virtual HRESULT WINAPI GetInputParameterDesc(UINT, void *) = 0;
    virtual HRESULT WINAPI GetOutputParameterDesc(UINT, void *) = 0;
};
/* the D3D10 descriptions (d3d10shader.h) up to where D3D11's go on */
struct shader_desc11 { UINT Version; const char *Creator; UINT counts[26]; UINT InputPrimitive; };
struct signature_desc11 { const char *SemanticName; UINT SemanticIndex, Register, SystemValueType, ComponentType; BYTE Mask, ReadWriteMask; UINT Stream; };
struct variable_desc11 { const char *Name; UINT StartOffset, Size, uFlags; void *DefaultValue; UINT StartTexture; };
const size_t SHADER_DESC10 = offsetof(shader_desc11, InputPrimitive), SIGNATURE_DESC10 = offsetof(signature_desc11, Stream),
             VARIABLE_DESC10 = offsetof(variable_desc11, StartTexture), TYPE_DESC10 = 7 * sizeof(UINT);
inline HRESULT cut_desc(HRESULT hr, const void *full, void *out, size_t n) { if (hr >= 0) memcpy(out, full, n); return hr; }

struct Refl10;
struct Type10 { virtual HRESULT WINAPI GetDesc(void *); virtual Type10 *WINAPI GetMemberTypeByIndex(UINT); virtual Type10 *WINAPI GetMemberTypeByName(const char *);
                virtual const char *WINAPI GetMemberTypeName(UINT); Refl10 *owner; Refl11Type *in; };
struct Var10 { virtual HRESULT WINAPI GetDesc(void *); virtual Type10 *WINAPI GetType(); Refl10 *owner; Refl11Var *in; };
struct CB10 { virtual HRESULT WINAPI GetDesc(void *); virtual Var10 *WINAPI GetVariableByIndex(UINT); virtual Var10 *WINAPI GetVariableByName(const char *);
              Refl10 *owner; Refl11CB *in; };
struct Refl10 final : tt::Com<Refl10, tt::IUnknown> {
    Refl11 *in;
    std::vector<void *> wrappers;   /* CB10 / Var10 / Type10, freed with this object */
    std::vector<void *> inner;      /* the D3D11 object each wraps */
    explicit Refl10(Refl11 *r) : in(r) {}
    ~Refl10() { for (void *w : wrappers) ::operator delete(w); in->Release(); }
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    template <class W, class I> W *wrap(I *i)
    {
        if (!i) return nullptr;
        pthread_mutex_lock(&lock);
        W *w = nullptr;
        for (size_t k = 0; k < inner.size() && !w; k++) if (inner[k] == i) w = (W *)wrappers[k];
        if (!w && (w = new (std::nothrow) W())) { w->owner = this; w->in = i; wrappers.push_back(w); inner.push_back(i); }
        pthread_mutex_unlock(&lock);
        return w;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D10ShaderReflection_ }); }
    virtual HRESULT WINAPI GetDesc(void *d)
    { if (!d) return E_INVALIDARG; UINT64 full[32] = {}; return cut_desc(in->GetDesc(full), full, d, SHADER_DESC10); }
    virtual CB10 *WINAPI GetConstantBufferByIndex(UINT i) { return wrap<CB10>(in->GetConstantBufferByIndex(i)); }
    virtual CB10 *WINAPI GetConstantBufferByName(const char *n) { return wrap<CB10>(in->GetConstantBufferByName(n)); }
    virtual HRESULT WINAPI GetResourceBindingDesc(UINT i, void *d) { return in->GetResourceBindingDesc(i, d); }
    virtual HRESULT WINAPI GetInputParameterDesc(UINT i, void *d)
    { if (!d) return E_INVALIDARG; UINT64 full[8] = {}; return cut_desc(in->GetInputParameterDesc(i, full), full, d, SIGNATURE_DESC10); }
    virtual HRESULT WINAPI GetOutputParameterDesc(UINT i, void *d)
    { if (!d) return E_INVALIDARG; UINT64 full[8] = {}; return cut_desc(in->GetOutputParameterDesc(i, full), full, d, SIGNATURE_DESC10); }
};
HRESULT WINAPI CB10::GetDesc(void *d) { return in->GetDesc(d); }   /* D3D10_SHADER_BUFFER_DESC is D3D11's */
Var10 *WINAPI CB10::GetVariableByIndex(UINT i) { return owner->wrap<Var10>(in->GetVariableByIndex(i)); }
Var10 *WINAPI CB10::GetVariableByName(const char *n) { return owner->wrap<Var10>(in->GetVariableByName(n)); }
HRESULT WINAPI Var10::GetDesc(void *d)
{ if (!d) return E_INVALIDARG; UINT64 full[16] = {}; return cut_desc(in->GetDesc(full), full, d, VARIABLE_DESC10); }
Type10 *WINAPI Var10::GetType() { return owner->wrap<Type10>(in->GetType()); }
HRESULT WINAPI Type10::GetDesc(void *d)
{ if (!d) return E_INVALIDARG; UINT64 full[8] = {}; return cut_desc(in->GetDesc(full), full, d, TYPE_DESC10); }
Type10 *WINAPI Type10::GetMemberTypeByIndex(UINT i) { return owner->wrap<Type10>(in->GetMemberTypeByIndex(i)); }
Type10 *WINAPI Type10::GetMemberTypeByName(const char *n) { return owner->wrap<Type10>(in->GetMemberTypeByName(n)); }
const char *WINAPI Type10::GetMemberTypeName(UINT i) { return in->GetMemberTypeName(i); }
}
static WINAPI HRESULT tt_D3D10ReflectShader(const void *code, SIZE_T n, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    Refl11 *r = nullptr;
    HRESULT hr = d3dc<HRESULT (WINAPI *)(const void *, SIZE_T, const GUID &, void **)>("D3DReflect")(code, n, IID_ID3D11ShaderReflection_, (void **)&r);
    if (FAILED(hr) || !r) return FAILED(hr) ? hr : E_FAIL;
    Refl10 *w = new (std::nothrow) Refl10(r);
    if (!w) { r->Release(); return E_OUTOFMEMORY; }
    *out = static_cast<tt::IUnknown *>(w);
    return S_OK;
}
typedef HRESULT (WINAPI *blob_part_t)(const void *, SIZE_T, void **);
static WINAPI HRESULT tt_D3D10GetInputSignatureBlob(const void *d, SIZE_T n, void **out) { return d3dc<blob_part_t>("D3DGetInputSignatureBlob")(d, n, out); }
static WINAPI HRESULT tt_D3D10GetOutputSignatureBlob(const void *d, SIZE_T n, void **out) { return d3dc<blob_part_t>("D3DGetOutputSignatureBlob")(d, n, out); }
static WINAPI HRESULT tt_D3D10GetInputAndOutputSignatureBlob(const void *d, SIZE_T n, void **out)
{ return d3dc<blob_part_t>("D3DGetInputAndOutputSignatureBlob")(d, n, out); }
static WINAPI HRESULT tt_D3D10GetShaderDebugInfo(const void *d, SIZE_T n, void **out) { return d3dc<blob_part_t>("D3DGetDebugInfo")(d, n, out); }

TT_EXPORTS("d3d10", d3d10,
    TT_X(D3D10CreateDevice), TT_X(D3D10CreateDeviceAndSwapChain), TT_X(D3D10CreateBlob), TT_X(D3D10GetVertexShaderProfile),
    TT_X(D3D10GetPixelShaderProfile), TT_X(D3D10GetGeometryShaderProfile), TT_X(D3D10CreateEffectFromMemory),
    TT_X(D3D10CreateEffectPoolFromMemory), TT_X(D3D10CompileEffectFromMemory), TT_X(D3D10CompileShader), TT_X(D3D10ReflectShader),
    TT_X(D3D10DisassembleShader), TT_X(D3D10DisassembleEffect), TT_X(D3D10CreateStateBlock), TT_X(D3D10PreprocessShader), TT_X(D3D10GetInputSignatureBlob),
    TT_X(D3D10GetOutputSignatureBlob), TT_X(D3D10GetInputAndOutputSignatureBlob), TT_X(D3D10GetShaderDebugInfo),
    TT_X(D3D10StateBlockMaskDifference), TT_X(D3D10StateBlockMaskDisableAll), TT_X(D3D10StateBlockMaskDisableCapture),
    TT_X(D3D10StateBlockMaskEnableAll), TT_X(D3D10StateBlockMaskEnableCapture), TT_X(D3D10StateBlockMaskGetSetting),
    TT_X(D3D10StateBlockMaskIntersect), TT_X(D3D10StateBlockMaskUnion))
TT_EXPORTS("d3d10_1", d3d10_1,
    TT_X(D3D10CreateDevice1), TT_X(D3D10CreateDeviceAndSwapChain1), TT_X(D3D10CreateBlob), TT_X(D3D10GetVertexShaderProfile),
    TT_X(D3D10GetPixelShaderProfile), TT_X(D3D10GetGeometryShaderProfile), TT_X(D3D10CreateEffectFromMemory),
    TT_X(D3D10CreateEffectPoolFromMemory), TT_X(D3D10CompileEffectFromMemory), TT_X(D3D10CompileShader), TT_X(D3D10ReflectShader),
    TT_X(D3D10DisassembleShader), TT_X(D3D10DisassembleEffect), TT_X(D3D10CreateStateBlock), TT_X(D3D10StateBlockMaskDifference),
    TT_X(D3D10StateBlockMaskDisableAll), TT_X(D3D10StateBlockMaskDisableCapture), TT_X(D3D10StateBlockMaskEnableAll),
    TT_X(D3D10StateBlockMaskEnableCapture), TT_X(D3D10StateBlockMaskGetSetting), TT_X(D3D10StateBlockMaskIntersect),
    TT_X(D3D10StateBlockMaskUnion))

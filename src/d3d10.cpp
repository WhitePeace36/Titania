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
#include <string>
#include <cstring>
#include <algorithm>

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

/* ---- Direct3D 10 Effects 10 (FX10) runtime ---- */
static constexpr HRESULT D3DERR_INVALIDCALL_ = (HRESULT)0x8876086C;

namespace d3d10_fx {

TT_GUID(IID_ID3D10Effect_,     0x51b0ca8b, 0xec0b, 0x4519, 0x87, 0x0d, 0x8e, 0xe1, 0xcb, 0x50, 0x17, 0xc7);
TT_GUID(IID_ID3D10EffectPool_, 0x9537ab04, 0x3250, 0x412e, 0x82, 0x13, 0xfc, 0xd2, 0xf8, 0x67, 0x79, 0x33);

struct D3D10_BUFFER_DESC_ { UINT ByteWidth, Usage, BindFlags, CPUAccessFlags, MiscFlags; };
struct D3D10_EFFECT_TYPE_DESC_ {
    const char *TypeName;
    UINT Class, Type, Elements, Members, Rows, Columns, PackedSize, UnpackedSize, Stride;
};
struct D3D10_EFFECT_VARIABLE_DESC_ {
    const char *Name, *Semantic;
    UINT Flags, Annotations, BufferOffset, ExplicitBindPoint;
};
struct D3D10_TECHNIQUE_DESC_ { const char *Name; UINT Passes, Annotations; };
struct D3D10_EFFECT_DESC_ {
    BOOL IsChildEffect;
    UINT ConstantBuffers, SharedConstantBuffers, GlobalVariables, SharedGlobalVariables, Techniques;
};
struct D3D10_EFFECT_SHADER_DESC_ {
    const BYTE *pInputSignature;
    BOOL IsInline;
    const BYTE *pBytecode;
    UINT BytecodeLength;
    const char *SODecl;
    UINT NumInputSignatureEntries, NumOutputSignatureEntries;
};
struct D3D10_PASS_DESC_ {
    const char *Name;
    UINT Annotations;
    BYTE *pIAInputSignature;
    SIZE_T IAInputSignatureSize;
    UINT StencilRef, SampleMask;
    float BlendFactor[4];
};
struct ID3D10EffectShaderVariable_;
struct D3D10_PASS_SHADER_DESC_ { ID3D10EffectShaderVariable_ *pShaderVariable; UINT ShaderIndex; };

struct ID3D10EffectType_ {
    virtual BOOL WINAPI IsValid() = 0;
    virtual HRESULT WINAPI GetDesc(D3D10_EFFECT_TYPE_DESC_ *desc) = 0;
    virtual ID3D10EffectType_ *WINAPI GetMemberTypeByIndex(UINT index) = 0;
    virtual ID3D10EffectType_ *WINAPI GetMemberTypeByName(const char *name) = 0;
    virtual ID3D10EffectType_ *WINAPI GetMemberTypeBySemantic(const char *semantic) = 0;
    virtual const char *WINAPI GetMemberName(UINT index) = 0;
    virtual const char *WINAPI GetMemberSemantic(UINT index) = 0;
};
struct ID3D10EffectConstantBuffer_;
struct ID3D10EffectScalarVariable_;
struct ID3D10EffectVectorVariable_;
struct ID3D10EffectMatrixVariable_;
struct ID3D10EffectStringVariable_;
struct ID3D10EffectShaderResourceVariable_;
struct ID3D10EffectRenderTargetViewVariable_;
struct ID3D10EffectDepthStencilViewVariable_;
struct ID3D10EffectBlendVariable_;
struct ID3D10EffectDepthStencilVariable_;
struct ID3D10EffectRasterizerVariable_;
struct ID3D10EffectSamplerVariable_;

struct ID3D10EffectVariable_ {
    virtual BOOL WINAPI IsValid() = 0;
    virtual ID3D10EffectType_ *WINAPI GetType() = 0;
    virtual HRESULT WINAPI GetDesc(D3D10_EFFECT_VARIABLE_DESC_ *desc) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT index) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *name) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetMemberByIndex(UINT index) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetMemberByName(const char *name) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetMemberBySemantic(const char *semantic) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetElement(UINT index) = 0;
    virtual ID3D10EffectConstantBuffer_ *WINAPI GetParentConstantBuffer() = 0;
    virtual ID3D10EffectScalarVariable_ *WINAPI AsScalar() = 0;
    virtual ID3D10EffectVectorVariable_ *WINAPI AsVector() = 0;
    virtual ID3D10EffectMatrixVariable_ *WINAPI AsMatrix() = 0;
    virtual ID3D10EffectStringVariable_ *WINAPI AsString() = 0;
    virtual ID3D10EffectShaderResourceVariable_ *WINAPI AsShaderResource() = 0;
    virtual ID3D10EffectRenderTargetViewVariable_ *WINAPI AsRenderTargetView() = 0;
    virtual ID3D10EffectDepthStencilViewVariable_ *WINAPI AsDepthStencilView() = 0;
    virtual ID3D10EffectConstantBuffer_ *WINAPI AsConstantBuffer() = 0;
    virtual ID3D10EffectShaderVariable_ *WINAPI AsShader() = 0;
    virtual ID3D10EffectBlendVariable_ *WINAPI AsBlend() = 0;
    virtual ID3D10EffectDepthStencilVariable_ *WINAPI AsDepthStencil() = 0;
    virtual ID3D10EffectRasterizerVariable_ *WINAPI AsRasterizer() = 0;
    virtual ID3D10EffectSamplerVariable_ *WINAPI AsSampler() = 0;
    virtual HRESULT WINAPI SetRawValue(void *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetRawValue(void *data, UINT offset, UINT count) = 0;
};
struct ID3D10EffectConstantBuffer_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetConstantBuffer(void *buf) = 0;
    virtual HRESULT WINAPI GetConstantBuffer(void **buf) = 0;
    virtual HRESULT WINAPI SetTextureBuffer(void *srv) = 0;
    virtual HRESULT WINAPI GetTextureBuffer(void **srv) = 0;
};
struct ID3D10EffectScalarVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetFloat(float value) = 0;
    virtual HRESULT WINAPI GetFloat(float *value) = 0;
    virtual HRESULT WINAPI SetFloatArray(float *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetFloatArray(float *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI SetInt(int value) = 0;
    virtual HRESULT WINAPI GetInt(int *value) = 0;
    virtual HRESULT WINAPI SetIntArray(int *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetIntArray(int *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI SetBool(BOOL value) = 0;
    virtual HRESULT WINAPI GetBool(BOOL *value) = 0;
    virtual HRESULT WINAPI SetBoolArray(BOOL *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetBoolArray(BOOL *data, UINT offset, UINT count) = 0;
};
struct ID3D10EffectVectorVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetBoolVector(BOOL *data) = 0;
    virtual HRESULT WINAPI SetIntVector(int *data) = 0;
    virtual HRESULT WINAPI SetFloatVector(float *data) = 0;
    virtual HRESULT WINAPI GetBoolVector(BOOL *data) = 0;
    virtual HRESULT WINAPI GetIntVector(int *data) = 0;
    virtual HRESULT WINAPI GetFloatVector(float *data) = 0;
    virtual HRESULT WINAPI SetBoolVectorArray(BOOL *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI SetIntVectorArray(int *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI SetFloatVectorArray(float *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetBoolVectorArray(BOOL *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetIntVectorArray(int *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetFloatVectorArray(float *data, UINT offset, UINT count) = 0;
};
struct ID3D10EffectMatrixVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetMatrix(float *data) = 0;
    virtual HRESULT WINAPI GetMatrix(float *data) = 0;
    virtual HRESULT WINAPI SetMatrixArray(float *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetMatrixArray(float *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI SetMatrixTranspose(float *data) = 0;
    virtual HRESULT WINAPI GetMatrixTranspose(float *data) = 0;
    virtual HRESULT WINAPI SetMatrixTransposeArray(float *data, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetMatrixTransposeArray(float *data, UINT offset, UINT count) = 0;
};
struct ID3D10EffectStringVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI GetString(const char **str) = 0;
    virtual HRESULT WINAPI GetStringArray(const char **strs, UINT offset, UINT count) = 0;
};
struct ID3D10EffectShaderResourceVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetResource(void *res) = 0;
    virtual HRESULT WINAPI GetResource(void **res) = 0;
    virtual HRESULT WINAPI SetResourceArray(void **res, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetResourceArray(void **res, UINT offset, UINT count) = 0;
};
struct ID3D10EffectRenderTargetViewVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetRenderTarget(void *rtv) = 0;
    virtual HRESULT WINAPI GetRenderTarget(void **rtv) = 0;
    virtual HRESULT WINAPI SetRenderTargetArray(void **rtv, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetRenderTargetArray(void **rtv, UINT offset, UINT count) = 0;
};
struct ID3D10EffectDepthStencilViewVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI SetDepthStencil(void *dsv) = 0;
    virtual HRESULT WINAPI GetDepthStencil(void **dsv) = 0;
    virtual HRESULT WINAPI SetDepthStencilArray(void **dsv, UINT offset, UINT count) = 0;
    virtual HRESULT WINAPI GetDepthStencilArray(void **dsv, UINT offset, UINT count) = 0;
};
struct ID3D10EffectShaderVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI GetShaderDesc(UINT index, D3D10_EFFECT_SHADER_DESC_ *desc) = 0;
    virtual HRESULT WINAPI GetVertexShader(UINT index, void **vs) = 0;
    virtual HRESULT WINAPI GetGeometryShader(UINT index, void **gs) = 0;
    virtual HRESULT WINAPI GetPixelShader(UINT index, void **ps) = 0;
    virtual HRESULT WINAPI GetInputSignatureElementDesc(UINT sidx, UINT eidx, void *desc) = 0;
    virtual HRESULT WINAPI GetOutputSignatureElementDesc(UINT sidx, UINT eidx, void *desc) = 0;
};
struct ID3D10EffectBlendVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI GetBlendState(UINT index, void **state) = 0;
    virtual HRESULT WINAPI GetBackingStore(UINT index, void *desc) = 0;
};
struct ID3D10EffectDepthStencilVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI GetDepthStencilState(UINT index, void **state) = 0;
    virtual HRESULT WINAPI GetBackingStore(UINT index, void *desc) = 0;
};
struct ID3D10EffectRasterizerVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI GetRasterizerState(UINT index, void **state) = 0;
    virtual HRESULT WINAPI GetBackingStore(UINT index, void *desc) = 0;
};
struct ID3D10EffectSamplerVariable_ : ID3D10EffectVariable_ {
    virtual HRESULT WINAPI GetSampler(UINT index, void **sampler) = 0;
    virtual HRESULT WINAPI GetBackingStore(UINT index, void *desc) = 0;
};
struct ID3D10EffectPass_ {
    virtual BOOL WINAPI IsValid() = 0;
    virtual HRESULT WINAPI GetDesc(D3D10_PASS_DESC_ *desc) = 0;
    virtual HRESULT WINAPI GetVertexShaderDesc(D3D10_PASS_SHADER_DESC_ *desc) = 0;
    virtual HRESULT WINAPI GetGeometryShaderDesc(D3D10_PASS_SHADER_DESC_ *desc) = 0;
    virtual HRESULT WINAPI GetPixelShaderDesc(D3D10_PASS_SHADER_DESC_ *desc) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT index) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *name) = 0;
    virtual HRESULT WINAPI Apply(UINT flags) = 0;
    virtual HRESULT WINAPI ComputeStateBlockMask(void *mask) = 0;
};
struct ID3D10EffectTechnique_ {
    virtual BOOL WINAPI IsValid() = 0;
    virtual HRESULT WINAPI GetDesc(D3D10_TECHNIQUE_DESC_ *desc) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT index) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *name) = 0;
    virtual ID3D10EffectPass_ *WINAPI GetPassByIndex(UINT index) = 0;
    virtual ID3D10EffectPass_ *WINAPI GetPassByName(const char *name) = 0;
    virtual HRESULT WINAPI ComputeStateBlockMask(void *mask) = 0;
};
struct ID3D10Effect_ : tt::IUnknown {
    virtual BOOL WINAPI IsValid() = 0;
    virtual BOOL WINAPI IsPool() = 0;
    virtual HRESULT WINAPI GetDevice(void **device) = 0;
    virtual HRESULT WINAPI GetDesc(D3D10_EFFECT_DESC_ *desc) = 0;
    virtual ID3D10EffectConstantBuffer_ *WINAPI GetConstantBufferByIndex(UINT index) = 0;
    virtual ID3D10EffectConstantBuffer_ *WINAPI GetConstantBufferByName(const char *name) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetVariableByIndex(UINT index) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetVariableByName(const char *name) = 0;
    virtual ID3D10EffectVariable_ *WINAPI GetVariableBySemantic(const char *semantic) = 0;
    virtual ID3D10EffectTechnique_ *WINAPI GetTechniqueByIndex(UINT index) = 0;
    virtual ID3D10EffectTechnique_ *WINAPI GetTechniqueByName(const char *name) = 0;
    virtual HRESULT WINAPI Optimize() = 0;
    virtual BOOL WINAPI IsOptimized() = 0;
};
struct ID3D10EffectPool_ : tt::IUnknown {
    virtual ID3D10Effect_ *WINAPI AsEffect() = 0;
};

struct EffectTypeImpl;
struct EffectVarImpl;
struct EffectPassImpl;
struct EffectTechniqueImpl;
struct EffectImpl;

static EffectTypeImpl *invalid_type();
static EffectVarImpl *invalid_var();
static EffectPassImpl *invalid_pass();
static EffectTechniqueImpl *invalid_technique();

struct TypeMember {
    std::string name, semantic;
    UINT offset = 0;
    EffectTypeImpl *type = nullptr;
};

struct EffectTypeImpl final : ID3D10EffectType_ {
    bool valid = false;
    std::string type_name;
    UINT cls = 0, ty = 0, elements = 0, rows = 0, cols = 0;
    UINT packed_size = 0, unpacked_size = 0, stride = 0;
    std::vector<TypeMember> members;

    BOOL WINAPI IsValid() override { return valid ? TRUE : FALSE; }
    HRESULT WINAPI GetDesc(D3D10_EFFECT_TYPE_DESC_ *d) override
    {
        if (!valid) return E_FAIL;
        if (!d || !tt_mem_writable(d, sizeof(*d))) return E_INVALIDARG;
        d->TypeName = type_name.c_str();
        d->Class = cls;
        d->Type = ty;
        d->Elements = elements;
        d->Members = (UINT)members.size();
        d->Rows = rows;
        d->Columns = cols;
        d->PackedSize = packed_size;
        d->UnpackedSize = unpacked_size;
        d->Stride = stride;
        return S_OK;
    }
    ID3D10EffectType_ *WINAPI GetMemberTypeByIndex(UINT i) override
    {
        if (!valid || i >= members.size() || !members[i].type) return invalid_type();
        return members[i].type;
    }
    ID3D10EffectType_ *WINAPI GetMemberTypeByName(const char *n) override
    {
        if (!valid || !n) return invalid_type();
        for (auto &m : members) if (m.name == n && m.type) return m.type;
        return invalid_type();
    }
    ID3D10EffectType_ *WINAPI GetMemberTypeBySemantic(const char *s) override
    {
        if (!valid || !s) return invalid_type();
        for (auto &m : members) if (!m.semantic.empty() && strcasecmp(m.semantic.c_str(), s) == 0 && m.type) return m.type;
        return invalid_type();
    }
    const char *WINAPI GetMemberName(UINT i) override { return (valid && i < members.size()) ? members[i].name.c_str() : nullptr; }
    const char *WINAPI GetMemberSemantic(UINT i) override
    {
        return (valid && i < members.size() && !members[i].semantic.empty()) ? members[i].semantic.c_str() : nullptr;
    }
};

template <class Base>
struct VarMixin : Base {
    EffectVarImpl *v;
    bool ok;
    VarMixin(EffectVarImpl *p, bool valid_cast) : v(p), ok(valid_cast) {}
    BOOL WINAPI IsValid() override;
    ID3D10EffectType_ *WINAPI GetType() override;
    HRESULT WINAPI GetDesc(D3D10_EFFECT_VARIABLE_DESC_ *d) override;
    ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT i) override;
    ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *n) override;
    ID3D10EffectVariable_ *WINAPI GetMemberByIndex(UINT i) override;
    ID3D10EffectVariable_ *WINAPI GetMemberByName(const char *n) override;
    ID3D10EffectVariable_ *WINAPI GetMemberBySemantic(const char *s) override;
    ID3D10EffectVariable_ *WINAPI GetElement(UINT i) override;
    ID3D10EffectConstantBuffer_ *WINAPI GetParentConstantBuffer() override;
    ID3D10EffectScalarVariable_ *WINAPI AsScalar() override;
    ID3D10EffectVectorVariable_ *WINAPI AsVector() override;
    ID3D10EffectMatrixVariable_ *WINAPI AsMatrix() override;
    ID3D10EffectStringVariable_ *WINAPI AsString() override;
    ID3D10EffectShaderResourceVariable_ *WINAPI AsShaderResource() override;
    ID3D10EffectRenderTargetViewVariable_ *WINAPI AsRenderTargetView() override;
    ID3D10EffectDepthStencilViewVariable_ *WINAPI AsDepthStencilView() override;
    ID3D10EffectConstantBuffer_ *WINAPI AsConstantBuffer() override;
    ID3D10EffectShaderVariable_ *WINAPI AsShader() override;
    ID3D10EffectBlendVariable_ *WINAPI AsBlend() override;
    ID3D10EffectDepthStencilVariable_ *WINAPI AsDepthStencil() override;
    ID3D10EffectRasterizerVariable_ *WINAPI AsRasterizer() override;
    ID3D10EffectSamplerVariable_ *WINAPI AsSampler() override;
    HRESULT WINAPI SetRawValue(void *data, UINT offset, UINT count) override;
    HRESULT WINAPI GetRawValue(void *data, UINT offset, UINT count) override;
};

struct CbView final : VarMixin<ID3D10EffectConstantBuffer_> {
    CbView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI SetConstantBuffer(void *buf) override;
    HRESULT WINAPI GetConstantBuffer(void **buf) override;
    HRESULT WINAPI SetTextureBuffer(void *srv) override;
    HRESULT WINAPI GetTextureBuffer(void **srv) override;
};
struct ScalarView final : VarMixin<ID3D10EffectScalarVariable_> {
    ScalarView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI SetFloat(float value) override;
    HRESULT WINAPI GetFloat(float *value) override;
    HRESULT WINAPI SetFloatArray(float *data, UINT offset, UINT count) override;
    HRESULT WINAPI GetFloatArray(float *data, UINT offset, UINT count) override;
    HRESULT WINAPI SetInt(int value) override;
    HRESULT WINAPI GetInt(int *value) override;
    HRESULT WINAPI SetIntArray(int *data, UINT offset, UINT count) override;
    HRESULT WINAPI GetIntArray(int *data, UINT offset, UINT count) override;
    HRESULT WINAPI SetBool(BOOL value) override;
    HRESULT WINAPI GetBool(BOOL *value) override;
    HRESULT WINAPI SetBoolArray(BOOL *data, UINT offset, UINT count) override;
    HRESULT WINAPI GetBoolArray(BOOL *data, UINT offset, UINT count) override;
};
struct VectorView final : VarMixin<ID3D10EffectVectorVariable_> {
    VectorView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI SetBoolVector(BOOL *data) override;
    HRESULT WINAPI SetIntVector(int *data) override;
    HRESULT WINAPI SetFloatVector(float *data) override;
    HRESULT WINAPI GetBoolVector(BOOL *data) override;
    HRESULT WINAPI GetIntVector(int *data) override;
    HRESULT WINAPI GetFloatVector(float *data) override;
    HRESULT WINAPI SetBoolVectorArray(BOOL *data, UINT offset, UINT count) override;
    HRESULT WINAPI SetIntVectorArray(int *data, UINT offset, UINT count) override;
    HRESULT WINAPI SetFloatVectorArray(float *data, UINT offset, UINT count) override;
    HRESULT WINAPI GetBoolVectorArray(BOOL *data, UINT offset, UINT count) override;
    HRESULT WINAPI GetIntVectorArray(int *data, UINT offset, UINT count) override;
    HRESULT WINAPI GetFloatVectorArray(float *data, UINT offset, UINT count) override;
};
struct MatrixView final : VarMixin<ID3D10EffectMatrixVariable_> {
    MatrixView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI SetMatrix(float *data) override;
    HRESULT WINAPI GetMatrix(float *data) override;
    HRESULT WINAPI SetMatrixArray(float *data, UINT offset, UINT count) override;
    HRESULT WINAPI GetMatrixArray(float *data, UINT offset, UINT count) override;
    HRESULT WINAPI SetMatrixTranspose(float *data) override;
    HRESULT WINAPI GetMatrixTranspose(float *data) override;
    HRESULT WINAPI SetMatrixTransposeArray(float *data, UINT offset, UINT count) override;
    HRESULT WINAPI GetMatrixTransposeArray(float *data, UINT offset, UINT count) override;
};
struct StringView final : VarMixin<ID3D10EffectStringVariable_> {
    StringView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI GetString(const char **str) override;
    HRESULT WINAPI GetStringArray(const char **strs, UINT offset, UINT count) override;
};
struct SrvView final : VarMixin<ID3D10EffectShaderResourceVariable_> {
    SrvView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI SetResource(void *res) override;
    HRESULT WINAPI GetResource(void **res) override;
    HRESULT WINAPI SetResourceArray(void **res, UINT offset, UINT count) override;
    HRESULT WINAPI GetResourceArray(void **res, UINT offset, UINT count) override;
};
struct RtvView final : VarMixin<ID3D10EffectRenderTargetViewVariable_> {
    RtvView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI SetRenderTarget(void *rtv) override;
    HRESULT WINAPI GetRenderTarget(void **rtv) override;
    HRESULT WINAPI SetRenderTargetArray(void **rtv, UINT offset, UINT count) override;
    HRESULT WINAPI GetRenderTargetArray(void **rtv, UINT offset, UINT count) override;
};
struct DsvView final : VarMixin<ID3D10EffectDepthStencilViewVariable_> {
    DsvView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI SetDepthStencil(void *dsv) override;
    HRESULT WINAPI GetDepthStencil(void **dsv) override;
    HRESULT WINAPI SetDepthStencilArray(void **dsv, UINT offset, UINT count) override;
    HRESULT WINAPI GetDepthStencilArray(void **dsv, UINT offset, UINT count) override;
};
struct ShaderView final : VarMixin<ID3D10EffectShaderVariable_> {
    ShaderView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI GetShaderDesc(UINT index, D3D10_EFFECT_SHADER_DESC_ *desc) override;
    HRESULT WINAPI GetVertexShader(UINT index, void **vs) override;
    HRESULT WINAPI GetGeometryShader(UINT index, void **gs) override;
    HRESULT WINAPI GetPixelShader(UINT index, void **ps) override;
    HRESULT WINAPI GetInputSignatureElementDesc(UINT, UINT, void *) override { return ok ? E_NOTIMPL : E_FAIL; }
    HRESULT WINAPI GetOutputSignatureElementDesc(UINT, UINT, void *) override { return ok ? E_NOTIMPL : E_FAIL; }
};
struct BlendView final : VarMixin<ID3D10EffectBlendVariable_> {
    BlendView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI GetBlendState(UINT, void **s) override { if (s && tt_mem_writable(s, sizeof(*s))) *s = nullptr; return ok ? E_NOTIMPL : E_FAIL; }
    HRESULT WINAPI GetBackingStore(UINT, void *) override { return ok ? E_NOTIMPL : E_FAIL; }
};
struct DsView final : VarMixin<ID3D10EffectDepthStencilVariable_> {
    DsView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI GetDepthStencilState(UINT, void **s) override { if (s && tt_mem_writable(s, sizeof(*s))) *s = nullptr; return ok ? E_NOTIMPL : E_FAIL; }
    HRESULT WINAPI GetBackingStore(UINT, void *) override { return ok ? E_NOTIMPL : E_FAIL; }
};
struct RsView final : VarMixin<ID3D10EffectRasterizerVariable_> {
    RsView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI GetRasterizerState(UINT, void **s) override { if (s && tt_mem_writable(s, sizeof(*s))) *s = nullptr; return ok ? E_NOTIMPL : E_FAIL; }
    HRESULT WINAPI GetBackingStore(UINT, void *) override { return ok ? E_NOTIMPL : E_FAIL; }
};
struct SamplerView final : VarMixin<ID3D10EffectSamplerVariable_> {
    SamplerView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI GetSampler(UINT, void **s) override { if (s && tt_mem_writable(s, sizeof(*s))) *s = nullptr; return ok ? E_NOTIMPL : E_FAIL; }
    HRESULT WINAPI GetBackingStore(UINT, void *) override { return ok ? E_NOTIMPL : E_FAIL; }
};

struct EffectVarImpl final : ID3D10EffectVariable_ {
    bool valid = false;
    bool is_cb = false, is_tbuffer = false;
    EffectImpl *owner = nullptr;
    EffectVarImpl *parent_cb = nullptr;
    EffectTypeImpl *type = nullptr;
    std::string name, semantic;
    UINT flags = 0, buf_offset = 0, bind_point = 0xffffffffu;
    std::vector<BYTE> data;        /* backing store for cbuffer or standalone annotation */
    std::vector<std::string> strings;
    std::vector<std::vector<BYTE>> shader_blobs;
    std::vector<void *> resources; /* AddRef'd COM objects (SRV/RTV/DSV) */
    void *d3d_buf = nullptr;       /* AddRef'd ID3D10Buffer for cbuffer */
    void *d3d_tbuf = nullptr;      /* AddRef'd ID3D10ShaderResourceView for tbuffer */
    std::vector<EffectVarImpl *> annotations, members, elements;

    CbView cb_v;
    ScalarView scalar_v;
    VectorView vector_v;
    MatrixView matrix_v;
    StringView string_v;
    SrvView srv_v;
    RtvView rtv_v;
    DsvView dsv_v;
    ShaderView shader_v;
    BlendView blend_v;
    DsView ds_v;
    RsView rs_v;
    SamplerView samp_v;

    explicit EffectVarImpl(bool view_ok = true)
        : cb_v(this, view_ok), scalar_v(this, view_ok), vector_v(this, view_ok), matrix_v(this, view_ok),
          string_v(this, view_ok), srv_v(this, view_ok), rtv_v(this, view_ok), dsv_v(this, view_ok),
          shader_v(this, view_ok), blend_v(this, view_ok), ds_v(this, view_ok), rs_v(this, view_ok),
          samp_v(this, view_ok) {}

    ~EffectVarImpl()
    {
        if (d3d_buf) ((tt::IUnknown *)d3d_buf)->Release();
        if (d3d_tbuf) ((tt::IUnknown *)d3d_tbuf)->Release();
        for (void *r : resources) if (r) ((tt::IUnknown *)r)->Release();
    }
    BYTE *storage(size_t *avail)
    {
        if (parent_cb) {
            if (buf_offset >= parent_cb->data.size()) { *avail = 0; return nullptr; }
            *avail = parent_cb->data.size() - buf_offset;
            return parent_cb->data.data() + buf_offset;
        }
        *avail = data.size();
        return data.empty() ? nullptr : data.data();
    }
    BOOL WINAPI IsValid() override { return valid ? TRUE : FALSE; }
    ID3D10EffectType_ *WINAPI GetType() override { return (valid && type) ? type : invalid_type(); }
    HRESULT WINAPI GetDesc(D3D10_EFFECT_VARIABLE_DESC_ *d) override
    {
        if (!valid) return E_FAIL;
        if (!d || !tt_mem_writable(d, sizeof(*d))) return E_INVALIDARG;
        d->Name = name.c_str();
        d->Semantic = semantic.empty() ? nullptr : semantic.c_str();
        d->Flags = flags;
        d->Annotations = (UINT)annotations.size();
        d->BufferOffset = buf_offset;
        d->ExplicitBindPoint = bind_point;
        return S_OK;
    }
    ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT i) override { return (valid && i < annotations.size()) ? annotations[i] : invalid_var(); }
    ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *n) override
    {
        if (!valid || !n) return invalid_var();
        for (auto *a : annotations) if (a->name == n) return a;
        return invalid_var();
    }
    ID3D10EffectVariable_ *WINAPI GetMemberByIndex(UINT i) override { return (valid && i < members.size()) ? members[i] : invalid_var(); }
    ID3D10EffectVariable_ *WINAPI GetMemberByName(const char *n) override
    {
        if (!valid || !n) return invalid_var();
        for (auto *m : members) if (m->name == n) return m;
        return invalid_var();
    }
    ID3D10EffectVariable_ *WINAPI GetMemberBySemantic(const char *s) override
    {
        if (!valid || !s) return invalid_var();
        for (auto *m : members) if (!m->semantic.empty() && strcasecmp(m->semantic.c_str(), s) == 0) return m;
        return invalid_var();
    }
    ID3D10EffectVariable_ *WINAPI GetElement(UINT i) override { return (valid && i < elements.size()) ? elements[i] : invalid_var(); }
    ID3D10EffectConstantBuffer_ *WINAPI GetParentConstantBuffer() override
    {
        return (valid && parent_cb) ? &parent_cb->cb_v : &invalid_var()->cb_v;
    }
    ID3D10EffectScalarVariable_ *WINAPI AsScalar() override { return (valid && type && type->cls == 0) ? &scalar_v : &invalid_var()->scalar_v; }
    ID3D10EffectVectorVariable_ *WINAPI AsVector() override { return (valid && type && type->cls == 1) ? &vector_v : &invalid_var()->vector_v; }
    ID3D10EffectMatrixVariable_ *WINAPI AsMatrix() override { return (valid && type && (type->cls == 2 || type->cls == 3)) ? &matrix_v : &invalid_var()->matrix_v; }
    ID3D10EffectStringVariable_ *WINAPI AsString() override { return (valid && type && type->ty == 4) ? &string_v : &invalid_var()->string_v; }
    ID3D10EffectShaderResourceVariable_ *WINAPI AsShaderResource() override
    {
        bool ok = valid && type && (type->ty == 5 || type->ty == 6 || type->ty == 7 || type->ty == 8 || type->ty == 9 ||
                                    type->ty == 25 || type->ty == 28 || type->ty == 29 || type->ty == 32 || type->ty == 33 || type->ty == 34);
        return ok ? &srv_v : &invalid_var()->srv_v;
    }
    ID3D10EffectRenderTargetViewVariable_ *WINAPI AsRenderTargetView() override { return (valid && type && type->ty == 30) ? &rtv_v : &invalid_var()->rtv_v; }
    ID3D10EffectDepthStencilViewVariable_ *WINAPI AsDepthStencilView() override { return (valid && type && type->ty == 31) ? &dsv_v : &invalid_var()->dsv_v; }
    ID3D10EffectConstantBuffer_ *WINAPI AsConstantBuffer() override { return (valid && is_cb) ? &cb_v : &invalid_var()->cb_v; }
    ID3D10EffectShaderVariable_ *WINAPI AsShader() override { return (valid && type && (type->ty == 15 || type->ty == 16 || type->ty == 21)) ? &shader_v : &invalid_var()->shader_v; }
    ID3D10EffectBlendVariable_ *WINAPI AsBlend() override { return (valid && type && type->ty == 24) ? &blend_v : &invalid_var()->blend_v; }
    ID3D10EffectDepthStencilVariable_ *WINAPI AsDepthStencil() override { return (valid && type && type->ty == 23) ? &ds_v : &invalid_var()->ds_v; }
    ID3D10EffectRasterizerVariable_ *WINAPI AsRasterizer() override { return (valid && type && type->ty == 22) ? &rs_v : &invalid_var()->rs_v; }
    ID3D10EffectSamplerVariable_ *WINAPI AsSampler() override { return (valid && type && type->ty == 10) ? &samp_v : &invalid_var()->samp_v; }
    HRESULT WINAPI SetRawValue(void *src, UINT offset, UINT count) override
    {
        if (!valid) return E_FAIL;
        if (!src || (count && !tt_mem_readable(src, count))) return E_INVALIDARG;
        size_t avail = 0;
        BYTE *dst = storage(&avail);
        if (!dst || offset > avail || count > avail - offset) return E_INVALIDARG;
        if (count) memcpy(dst + offset, src, count);
        return S_OK;
    }
    HRESULT WINAPI GetRawValue(void *dst, UINT offset, UINT count) override
    {
        if (!valid) return E_FAIL;
        if (!dst || (count && !tt_mem_writable(dst, count))) return E_INVALIDARG;
        size_t avail = 0;
        BYTE *src = storage(&avail);
        if (!src || offset > avail || count > avail - offset) return E_INVALIDARG;
        if (count) memcpy(dst, src + offset, count);
        return S_OK;
    }
};

template <class B> BOOL WINAPI VarMixin<B>::IsValid() { return (ok && v->valid) ? TRUE : FALSE; }
template <class B> ID3D10EffectType_ *WINAPI VarMixin<B>::GetType() { return ok ? v->GetType() : invalid_type(); }
template <class B> HRESULT WINAPI VarMixin<B>::GetDesc(D3D10_EFFECT_VARIABLE_DESC_ *d) { return ok ? v->GetDesc(d) : E_FAIL; }
template <class B> ID3D10EffectVariable_ *WINAPI VarMixin<B>::GetAnnotationByIndex(UINT i) { return ok ? v->GetAnnotationByIndex(i) : invalid_var(); }
template <class B> ID3D10EffectVariable_ *WINAPI VarMixin<B>::GetAnnotationByName(const char *n) { return ok ? v->GetAnnotationByName(n) : invalid_var(); }
template <class B> ID3D10EffectVariable_ *WINAPI VarMixin<B>::GetMemberByIndex(UINT i) { return ok ? v->GetMemberByIndex(i) : invalid_var(); }
template <class B> ID3D10EffectVariable_ *WINAPI VarMixin<B>::GetMemberByName(const char *n) { return ok ? v->GetMemberByName(n) : invalid_var(); }
template <class B> ID3D10EffectVariable_ *WINAPI VarMixin<B>::GetMemberBySemantic(const char *s) { return ok ? v->GetMemberBySemantic(s) : invalid_var(); }
template <class B> ID3D10EffectVariable_ *WINAPI VarMixin<B>::GetElement(UINT i) { return ok ? v->GetElement(i) : invalid_var(); }
template <class B> ID3D10EffectConstantBuffer_ *WINAPI VarMixin<B>::GetParentConstantBuffer() { return ok ? v->GetParentConstantBuffer() : &invalid_var()->cb_v; }
template <class B> ID3D10EffectScalarVariable_ *WINAPI VarMixin<B>::AsScalar() { return ok ? v->AsScalar() : &invalid_var()->scalar_v; }
template <class B> ID3D10EffectVectorVariable_ *WINAPI VarMixin<B>::AsVector() { return ok ? v->AsVector() : &invalid_var()->vector_v; }
template <class B> ID3D10EffectMatrixVariable_ *WINAPI VarMixin<B>::AsMatrix() { return ok ? v->AsMatrix() : &invalid_var()->matrix_v; }
template <class B> ID3D10EffectStringVariable_ *WINAPI VarMixin<B>::AsString() { return ok ? v->AsString() : &invalid_var()->string_v; }
template <class B> ID3D10EffectShaderResourceVariable_ *WINAPI VarMixin<B>::AsShaderResource() { return ok ? v->AsShaderResource() : &invalid_var()->srv_v; }
template <class B> ID3D10EffectRenderTargetViewVariable_ *WINAPI VarMixin<B>::AsRenderTargetView() { return ok ? v->AsRenderTargetView() : &invalid_var()->rtv_v; }
template <class B> ID3D10EffectDepthStencilViewVariable_ *WINAPI VarMixin<B>::AsDepthStencilView() { return ok ? v->AsDepthStencilView() : &invalid_var()->dsv_v; }
template <class B> ID3D10EffectConstantBuffer_ *WINAPI VarMixin<B>::AsConstantBuffer() { return ok ? v->AsConstantBuffer() : &invalid_var()->cb_v; }
template <class B> ID3D10EffectShaderVariable_ *WINAPI VarMixin<B>::AsShader() { return ok ? v->AsShader() : &invalid_var()->shader_v; }
template <class B> ID3D10EffectBlendVariable_ *WINAPI VarMixin<B>::AsBlend() { return ok ? v->AsBlend() : &invalid_var()->blend_v; }
template <class B> ID3D10EffectDepthStencilVariable_ *WINAPI VarMixin<B>::AsDepthStencil() { return ok ? v->AsDepthStencil() : &invalid_var()->ds_v; }
template <class B> ID3D10EffectRasterizerVariable_ *WINAPI VarMixin<B>::AsRasterizer() { return ok ? v->AsRasterizer() : &invalid_var()->rs_v; }
template <class B> ID3D10EffectSamplerVariable_ *WINAPI VarMixin<B>::AsSampler() { return ok ? v->AsSampler() : &invalid_var()->samp_v; }
template <class B> HRESULT WINAPI VarMixin<B>::SetRawValue(void *data, UINT offset, UINT count) { return ok ? v->SetRawValue(data, offset, count) : E_FAIL; }
template <class B> HRESULT WINAPI VarMixin<B>::GetRawValue(void *data, UINT offset, UINT count) { return ok ? v->GetRawValue(data, offset, count) : E_FAIL; }

struct EffectPassImpl final : ID3D10EffectPass_ {
    bool valid = false;
    std::string name;
    std::vector<EffectVarImpl *> annotations;
    BOOL WINAPI IsValid() override { return valid ? TRUE : FALSE; }
    HRESULT WINAPI GetDesc(D3D10_PASS_DESC_ *d) override
    {
        if (!valid) return E_FAIL;
        if (!d || !tt_mem_writable(d, sizeof(*d))) return E_INVALIDARG;
        memset(d, 0, sizeof(*d));
        d->Name = name.c_str();
        d->Annotations = (UINT)annotations.size();
        d->SampleMask = 0xffffffffu;
        return S_OK;
    }
    HRESULT WINAPI GetVertexShaderDesc(D3D10_PASS_SHADER_DESC_ *d) override
    {
        if (!valid) return E_FAIL;
        if (!d || !tt_mem_writable(d, sizeof(*d))) return E_INVALIDARG;
        d->pShaderVariable = &invalid_var()->shader_v;
        d->ShaderIndex = 0;
        return S_OK;
    }
    HRESULT WINAPI GetGeometryShaderDesc(D3D10_PASS_SHADER_DESC_ *d) override { return GetVertexShaderDesc(d); }
    HRESULT WINAPI GetPixelShaderDesc(D3D10_PASS_SHADER_DESC_ *d) override { return GetVertexShaderDesc(d); }
    ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT i) override { return (valid && i < annotations.size()) ? annotations[i] : invalid_var(); }
    ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *n) override
    {
        if (!valid || !n) return invalid_var();
        for (auto *a : annotations) if (a->name == n) return a;
        return invalid_var();
    }
    HRESULT WINAPI Apply(UINT) override { return valid ? S_OK : E_FAIL; }
    HRESULT WINAPI ComputeStateBlockMask(void *m) override { if (!valid) return E_FAIL; if (m && tt_mem_writable(m, sizeof(D3D10_STATE_BLOCK_MASK_))) memset(m, 0, sizeof(D3D10_STATE_BLOCK_MASK_)); return S_OK; }
};

struct EffectTechniqueImpl final : ID3D10EffectTechnique_ {
    bool valid = false;
    std::string name;
    std::vector<EffectVarImpl *> annotations;
    std::vector<EffectPassImpl *> passes;
    BOOL WINAPI IsValid() override { return valid ? TRUE : FALSE; }
    HRESULT WINAPI GetDesc(D3D10_TECHNIQUE_DESC_ *d) override
    {
        if (!valid) return E_FAIL;
        if (!d || !tt_mem_writable(d, sizeof(*d))) return E_INVALIDARG;
        d->Name = name.c_str();
        d->Passes = (UINT)passes.size();
        d->Annotations = (UINT)annotations.size();
        return S_OK;
    }
    ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT i) override { return (valid && i < annotations.size()) ? annotations[i] : invalid_var(); }
    ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *n) override
    {
        if (!valid || !n) return invalid_var();
        for (auto *a : annotations) if (a->name == n) return a;
        return invalid_var();
    }
    ID3D10EffectPass_ *WINAPI GetPassByIndex(UINT i) override { return (valid && i < passes.size()) ? passes[i] : invalid_pass(); }
    ID3D10EffectPass_ *WINAPI GetPassByName(const char *n) override
    {
        if (!valid || !n) return invalid_pass();
        for (auto *p : passes) if (p->name == n) return p;
        return invalid_pass();
    }
    HRESULT WINAPI ComputeStateBlockMask(void *m) override { if (!valid) return E_FAIL; if (m && tt_mem_writable(m, sizeof(D3D10_STATE_BLOCK_MASK_))) memset(m, 0, sizeof(D3D10_STATE_BLOCK_MASK_)); return S_OK; }
};

static EffectTypeImpl *invalid_type() { static EffectTypeImpl s; return &s; }
static EffectVarImpl *invalid_var()
{
    static EffectVarImpl s(false);
    return &s;
}
static EffectPassImpl *invalid_pass() { static EffectPassImpl s; return &s; }
static EffectTechniqueImpl *invalid_technique() { static EffectTechniqueImpl s; return &s; }

struct EffectPoolImpl;
struct EffectImpl final : tt::Com<EffectImpl, ID3D10Effect_> {
    tt::IUnknown *dev = nullptr;
    bool is_pool = false, is_child = false, optimized = false;
    UINT shared_cbs = 0, shared_vars = 0;
    std::vector<EffectTypeImpl *> all_types;
    std::vector<EffectVarImpl *> all_vars;
    std::vector<EffectPassImpl *> all_passes;
    std::vector<EffectTechniqueImpl *> all_techs;
    std::vector<EffectVarImpl *> cbuffers, globals;

    explicit EffectImpl(void *d, bool pool) : dev((tt::IUnknown *)d), is_pool(pool)
    {
        if (dev) dev->AddRef();
    }
    ~EffectImpl()
    {
        for (auto *t : all_techs) delete t;
        for (auto *p : all_passes) delete p;
        for (auto *v : all_vars) delete v;
        for (auto *ty : all_types) delete ty;
        if (dev) dev->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D10Effect_ }); }
    BOOL WINAPI IsValid() override { return TRUE; }
    BOOL WINAPI IsPool() override { return is_pool ? TRUE : FALSE; }
    HRESULT WINAPI GetDevice(void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
        *out = dev;
        if (dev) dev->AddRef();
        return S_OK;
    }
    HRESULT WINAPI GetDesc(D3D10_EFFECT_DESC_ *d) override
    {
        if (!d || !tt_mem_writable(d, sizeof(*d))) return E_INVALIDARG;
        d->IsChildEffect = is_child ? TRUE : FALSE;
        d->ConstantBuffers = (UINT)cbuffers.size();
        d->SharedConstantBuffers = shared_cbs;
        d->GlobalVariables = (UINT)globals.size();
        d->SharedGlobalVariables = shared_vars;
        d->Techniques = (UINT)all_techs.size();
        return S_OK;
    }
    ID3D10EffectConstantBuffer_ *WINAPI GetConstantBufferByIndex(UINT i) override { return i < cbuffers.size() ? &cbuffers[i]->cb_v : &invalid_var()->cb_v; }
    ID3D10EffectConstantBuffer_ *WINAPI GetConstantBufferByName(const char *n) override
    {
        if (!n) return &invalid_var()->cb_v;
        for (auto *c : cbuffers) if (c->name == n) return &c->cb_v;
        return &invalid_var()->cb_v;
    }
    ID3D10EffectVariable_ *WINAPI GetVariableByIndex(UINT i) override { return i < globals.size() ? globals[i] : invalid_var(); }
    ID3D10EffectVariable_ *WINAPI GetVariableByName(const char *n) override
    {
        if (!n) return invalid_var();
        for (auto *g : globals) if (g->name == n) return g;
        return invalid_var();
    }
    ID3D10EffectVariable_ *WINAPI GetVariableBySemantic(const char *s) override
    {
        if (!s) return invalid_var();
        for (auto *g : globals) if (!g->semantic.empty() && strcasecmp(g->semantic.c_str(), s) == 0) return g;
        return invalid_var();
    }
    ID3D10EffectTechnique_ *WINAPI GetTechniqueByIndex(UINT i) override { return i < all_techs.size() ? all_techs[i] : invalid_technique(); }
    ID3D10EffectTechnique_ *WINAPI GetTechniqueByName(const char *n) override
    {
        if (!n) return invalid_technique();
        for (auto *t : all_techs) if (t->name == n) return t;
        return invalid_technique();
    }
    HRESULT WINAPI Optimize() override { optimized = true; return S_OK; }
    BOOL WINAPI IsOptimized() override { return optimized ? TRUE : FALSE; }
};

struct EffectPoolImpl final : tt::Com<EffectPoolImpl, ID3D10EffectPool_> {
    EffectImpl *fx = nullptr;
    explicit EffectPoolImpl(EffectImpl *e) : fx(e) {}
    ~EffectPoolImpl() { if (fx) fx->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D10EffectPool_ }); }
    ID3D10Effect_ *WINAPI AsEffect() override { return fx; }
};

/* ---- View method implementations ---- */
HRESULT WINAPI CbView::SetConstantBuffer(void *buf)
{
    if (!ok || !v->valid || v->is_tbuffer) return D3DERR_INVALIDCALL_;
    if (buf) ((tt::IUnknown *)buf)->AddRef();
    if (v->d3d_buf) ((tt::IUnknown *)v->d3d_buf)->Release();
    v->d3d_buf = buf;
    return S_OK;
}
HRESULT WINAPI CbView::GetConstantBuffer(void **buf)
{
    if (!ok || !v->valid) return E_FAIL;
    if (!buf || !tt_mem_writable(buf, sizeof(*buf))) return E_INVALIDARG;
    *buf = nullptr;
    if (v->is_tbuffer) return D3DERR_INVALIDCALL_;
    if (!v->d3d_buf && v->owner && v->owner->dev && v->type) {
        if (v->type->unpacked_size > 0x4000000u) return E_OUTOFMEMORY;
        D3D10_BUFFER_DESC_ bd{};
        bd.ByteWidth = std::max<UINT>(16u, (v->type->unpacked_size + 15u) & ~15u);
        bd.Usage = 0; /* D3D10_USAGE_DEFAULT */
        bd.BindFlags = 4; /* D3D10_BIND_CONSTANT_BUFFER */
        void **vt = *(void ***)v->owner->dev;
        typedef HRESULT (WINAPI *cbuf_t)(void *, const D3D10_BUFFER_DESC_ *, const void *, void **);
        auto pCreate = (cbuf_t)vt[71];
        void *nb = nullptr;
        HRESULT hr = pCreate(v->owner->dev, &bd, nullptr, &nb);
        if (hr < 0 || !nb) return hr < 0 ? hr : E_FAIL;
        v->d3d_buf = nb;
    }
    if (!v->d3d_buf) return E_FAIL;
    ((tt::IUnknown *)v->d3d_buf)->AddRef();
    *buf = v->d3d_buf;
    return S_OK;
}
HRESULT WINAPI CbView::SetTextureBuffer(void *srv)
{
    if (!ok || !v->valid || !v->is_tbuffer) return D3DERR_INVALIDCALL_;
    if (srv) ((tt::IUnknown *)srv)->AddRef();
    if (v->d3d_tbuf) ((tt::IUnknown *)v->d3d_tbuf)->Release();
    v->d3d_tbuf = srv;
    return S_OK;
}
HRESULT WINAPI CbView::GetTextureBuffer(void **srv)
{
    if (!ok || !v->valid) return E_FAIL;
    if (!srv || !tt_mem_writable(srv, sizeof(*srv))) return E_INVALIDARG;
    *srv = nullptr;
    if (!v->is_tbuffer) return D3DERR_INVALIDCALL_;
    if (!v->d3d_tbuf) return E_FAIL;
    ((tt::IUnknown *)v->d3d_tbuf)->AddRef();
    *srv = v->d3d_tbuf;
    return S_OK;
}
HRESULT WINAPI ScalarView::SetFloat(float val) { return ok ? v->SetRawValue(&val, 0, 4) : E_FAIL; }
HRESULT WINAPI ScalarView::GetFloat(float *val) { return ok ? v->GetRawValue(val, 0, 4) : E_FAIL; }
HRESULT WINAPI ScalarView::SetFloatArray(float *d, UINT off, UINT n) { return (ok && off <= 0x10000000u && n <= 0x10000000u) ? v->SetRawValue(d, off * 4, n * 4) : E_FAIL; }
HRESULT WINAPI ScalarView::GetFloatArray(float *d, UINT off, UINT n) { return (ok && off <= 0x10000000u && n <= 0x10000000u) ? v->GetRawValue(d, off * 4, n * 4) : E_FAIL; }
HRESULT WINAPI ScalarView::SetInt(int val) { return ok ? v->SetRawValue(&val, 0, 4) : E_FAIL; }
HRESULT WINAPI ScalarView::GetInt(int *val) { return ok ? v->GetRawValue(val, 0, 4) : E_FAIL; }
HRESULT WINAPI ScalarView::SetIntArray(int *d, UINT off, UINT n) { return (ok && off <= 0x10000000u && n <= 0x10000000u) ? v->SetRawValue(d, off * 4, n * 4) : E_FAIL; }
HRESULT WINAPI ScalarView::GetIntArray(int *d, UINT off, UINT n) { return (ok && off <= 0x10000000u && n <= 0x10000000u) ? v->GetRawValue(d, off * 4, n * 4) : E_FAIL; }
HRESULT WINAPI ScalarView::SetBool(BOOL val) { BOOL b = val ? 1 : 0; return ok ? v->SetRawValue(&b, 0, 4) : E_FAIL; }
HRESULT WINAPI ScalarView::GetBool(BOOL *val) { return ok ? v->GetRawValue(val, 0, 4) : E_FAIL; }
HRESULT WINAPI ScalarView::SetBoolArray(BOOL *d, UINT off, UINT n) { return (ok && off <= 0x10000000u && n <= 0x10000000u) ? v->SetRawValue(d, off * 4, n * 4) : E_FAIL; }
HRESULT WINAPI ScalarView::GetBoolArray(BOOL *d, UINT off, UINT n) { return (ok && off <= 0x10000000u && n <= 0x10000000u) ? v->GetRawValue(d, off * 4, n * 4) : E_FAIL; }

HRESULT WINAPI VectorView::SetBoolVector(BOOL *d) { return (ok && v->type) ? v->SetRawValue(d, 0, v->type->cols * 4) : E_FAIL; }
HRESULT WINAPI VectorView::SetIntVector(int *d) { return (ok && v->type) ? v->SetRawValue(d, 0, v->type->cols * 4) : E_FAIL; }
HRESULT WINAPI VectorView::SetFloatVector(float *d) { return (ok && v->type) ? v->SetRawValue(d, 0, v->type->cols * 4) : E_FAIL; }
HRESULT WINAPI VectorView::GetBoolVector(BOOL *d) { return (ok && v->type) ? v->GetRawValue(d, 0, v->type->cols * 4) : E_FAIL; }
HRESULT WINAPI VectorView::GetIntVector(int *d) { return (ok && v->type) ? v->GetRawValue(d, 0, v->type->cols * 4) : E_FAIL; }
HRESULT WINAPI VectorView::GetFloatVector(float *d) { return (ok && v->type) ? v->GetRawValue(d, 0, v->type->cols * 4) : E_FAIL; }
HRESULT WINAPI VectorView::SetBoolVectorArray(BOOL *d, UINT off, UINT n) { return (ok && off <= 0x04000000u && n <= 0x04000000u) ? v->SetRawValue(d, off * 16, n * 16) : E_FAIL; }
HRESULT WINAPI VectorView::SetIntVectorArray(int *d, UINT off, UINT n) { return (ok && off <= 0x04000000u && n <= 0x04000000u) ? v->SetRawValue(d, off * 16, n * 16) : E_FAIL; }
HRESULT WINAPI VectorView::SetFloatVectorArray(float *d, UINT off, UINT n) { return (ok && off <= 0x04000000u && n <= 0x04000000u) ? v->SetRawValue(d, off * 16, n * 16) : E_FAIL; }
HRESULT WINAPI VectorView::GetBoolVectorArray(BOOL *d, UINT off, UINT n) { return (ok && off <= 0x04000000u && n <= 0x04000000u) ? v->GetRawValue(d, off * 16, n * 16) : E_FAIL; }
HRESULT WINAPI VectorView::GetIntVectorArray(int *d, UINT off, UINT n) { return (ok && off <= 0x04000000u && n <= 0x04000000u) ? v->GetRawValue(d, off * 16, n * 16) : E_FAIL; }
HRESULT WINAPI VectorView::GetFloatVectorArray(float *d, UINT off, UINT n) { return (ok && off <= 0x04000000u && n <= 0x04000000u) ? v->GetRawValue(d, off * 16, n * 16) : E_FAIL; }

HRESULT WINAPI MatrixView::SetMatrix(float *d) { return (ok && v->type) ? v->SetRawValue(d, 0, v->type->rows * v->type->cols * 4) : E_FAIL; }
HRESULT WINAPI MatrixView::GetMatrix(float *d) { return (ok && v->type) ? v->GetRawValue(d, 0, v->type->rows * v->type->cols * 4) : E_FAIL; }
HRESULT WINAPI MatrixView::SetMatrixArray(float *d, UINT off, UINT n) { return (ok && off <= 0x01000000u && n <= 0x01000000u) ? v->SetRawValue(d, off * 64, n * 64) : E_FAIL; }
HRESULT WINAPI MatrixView::GetMatrixArray(float *d, UINT off, UINT n) { return (ok && off <= 0x01000000u && n <= 0x01000000u) ? v->GetRawValue(d, off * 64, n * 64) : E_FAIL; }
HRESULT WINAPI MatrixView::SetMatrixTranspose(float *d) { return SetMatrix(d); }
HRESULT WINAPI MatrixView::GetMatrixTranspose(float *d) { return GetMatrix(d); }
HRESULT WINAPI MatrixView::SetMatrixTransposeArray(float *d, UINT off, UINT n) { return SetMatrixArray(d, off, n); }
HRESULT WINAPI MatrixView::GetMatrixTransposeArray(float *d, UINT off, UINT n) { return GetMatrixArray(d, off, n); }

HRESULT WINAPI StringView::GetString(const char **str)
{
    if (!ok || !v->valid) return E_FAIL;
    if (!str || !tt_mem_writable(str, sizeof(*str))) return E_INVALIDARG;
    *str = v->strings.empty() ? "" : v->strings[0].c_str();
    return S_OK;
}
HRESULT WINAPI StringView::GetStringArray(const char **strs, UINT off, UINT n)
{
    if (!ok || !v->valid) return E_FAIL;
    if (!strs || (n && (n > SIZE_MAX / sizeof(*strs) || !tt_mem_writable(strs, (size_t)n * sizeof(*strs))))) return E_INVALIDARG;
    if (off > v->strings.size() || n > v->strings.size() - off) return E_INVALIDARG;
    for (UINT i = 0; i < n; i++) strs[i] = v->strings[off + i].c_str();
    return S_OK;
}
static HRESULT set_res_arr(EffectVarImpl *v, void **in, UINT off, UINT n)
{
    if (n && (!in || n > SIZE_MAX / sizeof(*in) || !tt_mem_readable(in, (size_t)n * sizeof(*in)))) return E_INVALIDARG;
    if (v->resources.empty()) v->resources.resize(std::min<UINT>(std::max<UINT>(1u, v->type ? v->type->elements : 1u), 4096u), nullptr);
    if (off > v->resources.size() || n > v->resources.size() - off) return E_INVALIDARG;
    for (UINT i = 0; i < n; i++) {
        if (in[i]) ((tt::IUnknown *)in[i])->AddRef();
        if (v->resources[off + i]) ((tt::IUnknown *)v->resources[off + i])->Release();
        v->resources[off + i] = in[i];
    }
    return S_OK;
}
static HRESULT get_res_arr(EffectVarImpl *v, void **out, UINT off, UINT n)
{
    if (n && (!out || n > SIZE_MAX / sizeof(*out) || !tt_mem_writable(out, (size_t)n * sizeof(*out)))) return E_INVALIDARG;
    if (v->resources.empty()) v->resources.resize(std::min<UINT>(std::max<UINT>(1u, v->type ? v->type->elements : 1u), 4096u), nullptr);
    if (off > v->resources.size() || n > v->resources.size() - off) return E_INVALIDARG;
    for (UINT i = 0; i < n; i++) {
        out[i] = v->resources[off + i];
        if (out[i]) ((tt::IUnknown *)out[i])->AddRef();
    }
    return S_OK;
}
HRESULT WINAPI SrvView::SetResource(void *r) { return ok ? set_res_arr(v, &r, 0, 1) : E_FAIL; }
HRESULT WINAPI SrvView::GetResource(void **r) { return ok ? get_res_arr(v, r, 0, 1) : E_FAIL; }
HRESULT WINAPI SrvView::SetResourceArray(void **r, UINT o, UINT n) { return ok ? set_res_arr(v, r, o, n) : E_FAIL; }
HRESULT WINAPI SrvView::GetResourceArray(void **r, UINT o, UINT n) { return ok ? get_res_arr(v, r, o, n) : E_FAIL; }
HRESULT WINAPI RtvView::SetRenderTarget(void *r) { return ok ? set_res_arr(v, &r, 0, 1) : E_FAIL; }
HRESULT WINAPI RtvView::GetRenderTarget(void **r) { return ok ? get_res_arr(v, r, 0, 1) : E_FAIL; }
HRESULT WINAPI RtvView::SetRenderTargetArray(void **r, UINT o, UINT n) { return ok ? set_res_arr(v, r, o, n) : E_FAIL; }
HRESULT WINAPI RtvView::GetRenderTargetArray(void **r, UINT o, UINT n) { return ok ? get_res_arr(v, r, o, n) : E_FAIL; }
HRESULT WINAPI DsvView::SetDepthStencil(void *r) { return ok ? set_res_arr(v, &r, 0, 1) : E_FAIL; }
HRESULT WINAPI DsvView::GetDepthStencil(void **r) { return ok ? get_res_arr(v, r, 0, 1) : E_FAIL; }
HRESULT WINAPI DsvView::SetDepthStencilArray(void **r, UINT o, UINT n) { return ok ? set_res_arr(v, r, o, n) : E_FAIL; }
HRESULT WINAPI DsvView::GetDepthStencilArray(void **r, UINT o, UINT n) { return ok ? get_res_arr(v, r, o, n) : E_FAIL; }

HRESULT WINAPI ShaderView::GetShaderDesc(UINT idx, D3D10_EFFECT_SHADER_DESC_ *d)
{
    if (!ok || !v->valid) return E_FAIL;
    if (!d || !tt_mem_writable(d, sizeof(*d))) return E_INVALIDARG;
    memset(d, 0, sizeof(*d));
    if (idx >= v->shader_blobs.size()) return E_INVALIDARG;
    if (!v->shader_blobs[idx].empty()) {
        d->pBytecode = v->shader_blobs[idx].data();
        d->BytecodeLength = (UINT)v->shader_blobs[idx].size();
    }
    return S_OK;
}
HRESULT WINAPI ShaderView::GetVertexShader(UINT, void **s) { if (s && tt_mem_writable(s, sizeof(*s))) *s = nullptr; return ok ? E_NOTIMPL : E_FAIL; }
HRESULT WINAPI ShaderView::GetGeometryShader(UINT, void **s) { if (s && tt_mem_writable(s, sizeof(*s))) *s = nullptr; return ok ? E_NOTIMPL : E_FAIL; }
HRESULT WINAPI ShaderView::GetPixelShader(UINT, void **s) { if (s && tt_mem_writable(s, sizeof(*s))) *s = nullptr; return ok ? E_NOTIMPL : E_FAIL; }

/* ---- FX10 binary parser ---- */
struct FxReader {
    const BYTE *base, *unstruct, *cur, *end;
    size_t unstruct_len;
    bool rd32(UINT &v)
    {
        if ((size_t)(end - cur) < 4) return false;
        memcpy(&v, cur, 4);
        cur += 4;
        return true;
    }
    bool rd32_u(UINT off, UINT &v) const
    {
        if (off > unstruct_len || unstruct_len - off < 4) return false;
        memcpy(&v, unstruct + off, 4);
        return true;
    }
    std::string str_u(UINT off) const
    {
        if (!off || off >= unstruct_len) return {};
        const char *p = (const char *)(unstruct + off);
        size_t max_l = unstruct_len - off;
        size_t l = 0;
        while (l < max_l && p[l]) l++;
        return std::string(p, l);
    }
};

static UINT map_fx10_obj_type(UINT ot)
{
    switch (ot) {
    case 1: return 4;   /* STRING */
    case 2: return 24;  /* BLEND */
    case 3: return 23;  /* DEPTHSTENCIL */
    case 4: return 22;  /* RASTERIZER */
    case 5: return 15;  /* PIXELSHADER */
    case 6: return 16;  /* VERTEXSHADER */
    case 7: case 8: return 21; /* GEOMETRYSHADER */
    case 9: return 5;   /* TEXTURE */
    case 10: return 6;  /* TEXTURE1D */
    case 11: return 28; /* TEXTURE1DARRAY */
    case 12: return 7;  /* TEXTURE2D */
    case 13: return 29; /* TEXTURE2DARRAY */
    case 14: return 32; /* TEXTURE2DMS */
    case 15: return 33; /* TEXTURE2DMSARRAY */
    case 16: return 8;  /* TEXTURE3D */
    case 17: return 9;  /* TEXTURECUBE */
    case 18: return 26; /* CBUFFER */
    case 19: return 27; /* TBUFFER */
    case 20: return 10; /* SAMPLER */
    case 21: return 30; /* RTV */
    case 22: return 31; /* DSV */
    case 23: return 34; /* TEXTURECUBEARRAY */
    case 24: return 25; /* BUFFER */
    default: return 0;
    }
}

static EffectTypeImpl *parse_type(const FxReader &r, EffectImpl *fx, UINT off, int depth = 0)
{
    if (depth > 16 || fx->all_types.size() >= 16384u || off > r.unstruct_len || r.unstruct_len - off < 28) return nullptr;
    UINT name_off = 0, base_ty = 0, elems = 0, total_sz = 0, stride = 0, packed_sz = 0;
    if (!r.rd32_u(off + 0, name_off) || !r.rd32_u(off + 4, base_ty) || !r.rd32_u(off + 8, elems) ||
        !r.rd32_u(off + 12, total_sz) || !r.rd32_u(off + 16, stride) || !r.rd32_u(off + 20, packed_sz))
        return nullptr;
    auto *ty = new (std::nothrow) EffectTypeImpl();
    if (!ty) return nullptr;
    fx->all_types.push_back(ty);
    ty->valid = true;
    ty->type_name = r.str_u(name_off);
    ty->elements = elems;
    ty->unpacked_size = total_sz;
    ty->stride = stride;
    ty->packed_size = packed_sz;
    if (base_ty == 1) { /* numeric */
        UINT np = 0;
        if (!r.rd32_u(off + 24, np)) return nullptr;
        UINT nt = np & 7u, nc = (np >> 3) & 7u;
        ty->rows = (np >> 8) & 7u;
        ty->cols = (np >> 11) & 7u;
        ty->cls = nc == 1 ? 0u : nc == 2 ? 1u : nc == 3 ? 2u : nc == 4 ? 3u : 0u;
        ty->ty = nt == 1 ? 3u : nt == 2 ? 2u : nt == 3 ? 19u : nt == 4 ? 1u : 0u;
    } else if (base_ty == 2) { /* object */
        UINT ot = 0;
        if (!r.rd32_u(off + 24, ot)) return nullptr;
        ty->cls = 4; /* D3D10_SVC_OBJECT */
        ty->ty = map_fx10_obj_type(ot);
    } else if (base_ty == 3) { /* struct */
        UINT nmem = 0;
        if (!r.rd32_u(off + 24, nmem) || nmem > 4096u || r.unstruct_len - off < 28u + (size_t)nmem * 16u) return nullptr;
        ty->cls = 5; /* D3D10_SVC_STRUCT */
        ty->ty = 0;
        UINT moff = off + 28;
        for (UINT i = 0; i < nmem; i++, moff += 16) {
            UINT mno = 0, mso = 0, mbo = 0, mto = 0;
            if (!r.rd32_u(moff, mno) || !r.rd32_u(moff + 4, mso) || !r.rd32_u(moff + 8, mbo) || !r.rd32_u(moff + 12, mto))
                return nullptr;
            TypeMember tm;
            tm.name = r.str_u(mno);
            tm.semantic = r.str_u(mso);
            tm.offset = mbo;
            tm.type = parse_type(r, fx, mto, depth + 1);
            if (!tm.type) return nullptr;
            ty->members.push_back(std::move(tm));
        }
    }
    return ty;
}

static bool parse_annotations(FxReader &r, EffectImpl *fx, UINT count, std::vector<EffectVarImpl *> &out)
{
    if (count > 4096u) return false;
    for (UINT i = 0; i < count; i++) {
        UINT no = 0, to = 0;
        if (!r.rd32(no) || !r.rd32(to)) return false;
        EffectTypeImpl *ty = parse_type(r, fx, to);
        if (!ty) return false;
        auto *av = new (std::nothrow) EffectVarImpl();
        if (!av) return false;
        fx->all_vars.push_back(av);
        av->valid = true; av->owner = fx; av->type = ty; av->flags = 2 /* D3D10_EFFECT_VARIABLE_ANNOTATION */;
        av->name = r.str_u(no);
        if (ty->cls == 4 && ty->ty == 4) { /* string */
            UINT cnt = std::max<UINT>(1u, ty->elements);
            if (cnt > 4096u) return false;
            for (UINT k = 0; k < cnt; k++) {
                UINT so = 0;
                if (!r.rd32(so)) return false;
                av->strings.push_back(r.str_u(so));
            }
        } else {
            UINT vo = 0;
            if (!r.rd32(vo)) return false;
            if (ty->unpacked_size && ty->unpacked_size <= 0x100000u && vo <= r.unstruct_len && ty->unpacked_size <= r.unstruct_len - vo) {
                av->data.assign(r.unstruct + vo, r.unstruct + vo + ty->unpacked_size);
            }
        }
        out.push_back(av);
    }
    return true;
}

static void populate_var_children(EffectImpl *fx, EffectVarImpl *v, int depth = 0)
{
    if (depth > 8 || !v || !v->type || fx->all_vars.size() >= 65536u) return;
    if (v->type->elements > 0 && v->type->elements <= 256u) {
        if (fx->all_types.size() >= 16384u) return;
        auto *elem_ty = new (std::nothrow) EffectTypeImpl(*v->type);
        if (elem_ty) {
            fx->all_types.push_back(elem_ty);
            elem_ty->elements = 0;
            if (v->type->stride) elem_ty->unpacked_size = v->type->stride;
            for (UINT i = 0; i < v->type->elements && fx->all_vars.size() < 65536u; i++) {
                auto *ev = new (std::nothrow) EffectVarImpl();
                if (!ev) break;
                fx->all_vars.push_back(ev);
                ev->valid = true; ev->owner = fx; ev->parent_cb = v->parent_cb; ev->type = elem_ty;
                ev->name = v->name; ev->semantic = v->semantic;
                uint64_t eo = (uint64_t)v->buf_offset + (uint64_t)i * v->type->stride;
                ev->buf_offset = eo <= 0xffffffffu ? (UINT)eo : 0xffffffffu;
                v->elements.push_back(ev);
                populate_var_children(fx, ev, depth + 1);
            }
        }
    } else if (v->type->cls == 5) { /* struct */
        for (const auto &tm : v->type->members) {
            if (fx->all_vars.size() >= 65536u) break;
            auto *mv = new (std::nothrow) EffectVarImpl();
            if (!mv) break;
            fx->all_vars.push_back(mv);
            mv->valid = true; mv->owner = fx; mv->parent_cb = v->parent_cb; mv->type = tm.type;
            mv->name = tm.name; mv->semantic = tm.semantic;
            uint64_t mo = (uint64_t)v->buf_offset + (uint64_t)tm.offset;
            mv->buf_offset = mo <= 0xffffffffu ? (UINT)mo : 0xffffffffu;
            v->members.push_back(mv);
            populate_var_children(fx, mv, depth + 1);
        }
    }
}

static HRESULT parse_fx10(const BYTE *data, SIZE_T len, void *dev, bool is_pool, EffectImpl **out_fx)
{
    *out_fx = nullptr;
    if (len < 36 || memcmp(data, "DXBC", 4) != 0) return E_FAIL;
    UINT nchunks = 0;
    memcpy(&nchunks, data + 28, 4);
    if (nchunks > 64u || 32u + (SIZE_T)nchunks * 4u > len) return E_FAIL;
    const BYTE *fx_chunk = nullptr;
    UINT fx_size = 0;
    for (UINT i = 0; i < nchunks; i++) {
        UINT off = 0;
        memcpy(&off, data + 32 + i * 4, 4);
        if (off > len || len - off < 8) continue;
        UINT csz = 0;
        memcpy(&csz, data + off + 4, 4);
        if (csz > len - off - 8) continue;
        if (memcmp(data + off, "FX10", 4) == 0) {
            fx_chunk = data + off + 8;
            fx_size = csz;
            break;
        }
    }
    if (!fx_chunk || fx_size < 76) return E_FAIL;
    UINT hdr[19];
    memcpy(hdr, fx_chunk, sizeof hdr);
    UINT hdr_size = (hdr[0] == 0xfeff1011u) ? 96u : (hdr[0] == 0xfeff1001u ? 76u : 0u);
    if (!hdr_size || fx_size < hdr_size) return E_FAIL;
    UINT buf_count = hdr[1], obj_count = hdr[3], tech_count = hdr[7], unstruct_sz = hdr[8];
    if (unstruct_sz > fx_size - hdr_size || buf_count > 4096u || obj_count > 4096u || tech_count > 4096u) return E_FAIL;

    FxReader r{ fx_chunk, fx_chunk + hdr_size, fx_chunk + hdr_size + unstruct_sz, fx_chunk + fx_size, unstruct_sz };
    auto *fx = new (std::nothrow) EffectImpl(dev, is_pool);
    if (!fx) return E_OUTOFMEMORY;

    /* 1. Constant buffers */
    uint64_t total_cb_bytes = 0;
    for (UINT i = 0; i < buf_count; i++) {
        UINT name_off = 0, cb_sz = 0, cb_flags = 0, var_cnt = 0, bind_pt = 0, ann_cnt = 0;
        if (!r.rd32(name_off) || !r.rd32(cb_sz) || !r.rd32(cb_flags) || !r.rd32(var_cnt) || !r.rd32(bind_pt) || !r.rd32(ann_cnt)) {
            fx->Release(); return E_FAIL;
        }
        if (var_cnt > 4096u || cb_sz > 0x4000000u) { fx->Release(); return E_FAIL; }
        UINT alloc_sz = std::max<UINT>(16u, (cb_sz + 15u) & ~15u);
        if (total_cb_bytes + alloc_sz > 0x4000000u) { fx->Release(); return E_OUTOFMEMORY; }
        total_cb_bytes += alloc_sz;
        auto *cb = new (std::nothrow) EffectVarImpl();
        auto *cb_ty = new (std::nothrow) EffectTypeImpl();
        if (!cb || !cb_ty) { delete cb; delete cb_ty; fx->Release(); return E_OUTOFMEMORY; }
        fx->all_vars.push_back(cb);
        fx->all_types.push_back(cb_ty);
        cb->valid = true; cb->is_cb = true; cb->is_tbuffer = (cb_flags & 1u) != 0;
        cb->owner = fx; cb->type = cb_ty;
        cb->name = r.str_u(name_off);
        cb->bind_point = bind_pt;
        cb->flags = (bind_pt != 0xffffffffu ? 4u /* EXPLICIT_BIND_POINT */ : 0u);
        cb->data.assign(alloc_sz, 0);
        cb_ty->valid = true;
        cb_ty->type_name = cb->is_tbuffer ? "tbuffer" : "cbuffer";
        cb_ty->cls = 4; /* D3D10_SVC_OBJECT */
        cb_ty->ty = cb->is_tbuffer ? 27u : 26u;
        cb_ty->unpacked_size = cb_sz;
        cb_ty->stride = cb_sz;
        if (!parse_annotations(r, fx, ann_cnt, cb->annotations)) { fx->Release(); return E_FAIL; }
        UINT packed_sum = 0;
        for (UINT v = 0; v < var_cnt; v++) {
            UINT vno = 0, vto = 0, vso = 0, vbo = 0, vdo = 0, vfl = 0, vac = 0;
            if (!r.rd32(vno) || !r.rd32(vto) || !r.rd32(vso) || !r.rd32(vbo) || !r.rd32(vdo) || !r.rd32(vfl) || !r.rd32(vac)) {
                fx->Release(); return E_FAIL;
            }
            EffectTypeImpl *vty = parse_type(r, fx, vto);
            if (!vty) { fx->Release(); return E_FAIL; }
            auto *var = new (std::nothrow) EffectVarImpl();
            if (!var) { fx->Release(); return E_OUTOFMEMORY; }
            fx->all_vars.push_back(var);
            var->valid = true; var->owner = fx; var->parent_cb = cb; var->type = vty;
            var->name = r.str_u(vno);
            var->semantic = r.str_u(vso);
            var->buf_offset = vbo;
            var->flags = (vfl & 1u) ? 4u : 0u;
            if (vdo && vty->unpacked_size && vbo <= cb->data.size() && vty->unpacked_size <= cb->data.size() - vbo &&
                vdo <= r.unstruct_len && vty->unpacked_size <= r.unstruct_len - vdo) {
                memcpy(cb->data.data() + vbo, r.unstruct + vdo, vty->unpacked_size);
            }
            if (!parse_annotations(r, fx, vac, var->annotations)) { fx->Release(); return E_FAIL; }
            populate_var_children(fx, var);
            packed_sum += vty->packed_size;
            cb->members.push_back(var);
            TypeMember tm{ var->name, var->semantic, vbo, vty };
            cb_ty->members.push_back(std::move(tm));
            fx->globals.push_back(var);
        }
        cb_ty->packed_size = packed_sum;
        fx->cbuffers.push_back(cb);
    }

    /* 2. Global object variables */
    for (UINT i = 0; i < obj_count; i++) {
        UINT ono = 0, oto = 0, oso = 0, obp = 0;
        if (!r.rd32(ono) || !r.rd32(oto) || !r.rd32(oso) || !r.rd32(obp)) break;
        EffectTypeImpl *oty = parse_type(r, fx, oto);
        if (!oty) break;
        auto *ov = new (std::nothrow) EffectVarImpl();
        if (!ov) { fx->Release(); return E_OUTOFMEMORY; }
        fx->all_vars.push_back(ov);
        ov->valid = true; ov->owner = fx; ov->type = oty;
        ov->name = r.str_u(ono); ov->semantic = r.str_u(oso); ov->bind_point = obp;
        ov->flags = (obp != 0xffffffffu ? 4u : 0u);
        UINT cnt = std::max<UINT>(1u, oty->elements);
        if (cnt > 4096u) break;
        if (oty->ty == 4) { /* string */
            for (UINT k = 0; k < cnt; k++) { UINT so = 0; if (!r.rd32(so)) break; ov->strings.push_back(r.str_u(so)); }
        } else if (oty->ty == 15 || oty->ty == 16 || oty->ty == 21) { /* shader */
            for (UINT k = 0; k < cnt; k++) {
                UINT bo = 0; if (!r.rd32(bo)) break;
                UINT blen = 0;
                std::vector<BYTE> blob;
                if (bo && r.rd32_u(bo, blen) && blen <= r.unstruct_len - bo - 4)
                    blob.assign(r.unstruct + bo + 4, r.unstruct + bo + 4 + blen);
                ov->shader_blobs.push_back(std::move(blob));
            }
        } else if (oty->ty == 10 || oty->ty == 22 || oty->ty == 23 || oty->ty == 24) { /* state / sampler */
            for (UINT k = 0; k < cnt; k++) {
                UINT nac = 0; if (!r.rd32(nac) || nac > 4096u) break;
                for (UINT a = 0; a < nac; a++) { UINT tmp; if (!r.rd32(tmp) || !r.rd32(tmp) || !r.rd32(tmp) || !r.rd32(tmp)) break; }
            }
        }
        UINT oac = 0;
        if (r.rd32(oac)) parse_annotations(r, fx, oac, ov->annotations);
        fx->globals.push_back(ov);
    }

    /* 3. Techniques & passes */
    for (UINT t = 0; t < tech_count; t++) {
        UINT tno = 0, npass = 0, tac = 0;
        if (!r.rd32(tno) || !r.rd32(npass) || !r.rd32(tac) || npass > 4096u) break;
        auto *tech = new (std::nothrow) EffectTechniqueImpl();
        if (!tech) { fx->Release(); return E_OUTOFMEMORY; }
        fx->all_techs.push_back(tech);
        tech->valid = true; tech->name = r.str_u(tno);
        if (!parse_annotations(r, fx, tac, tech->annotations)) break;
        for (UINT p = 0; p < npass; p++) {
            UINT pno = 0, nassign = 0, pac = 0;
            if (!r.rd32(pno) || !r.rd32(nassign) || !r.rd32(pac) || nassign > 4096u) break;
            auto *pass = new (std::nothrow) EffectPassImpl();
            if (!pass) { fx->Release(); return E_OUTOFMEMORY; }
            fx->all_passes.push_back(pass);
            pass->valid = true; pass->name = r.str_u(pno);
            if (!parse_annotations(r, fx, pac, pass->annotations)) break;
            for (UINT a = 0; a < nassign; a++) { UINT tmp; if (!r.rd32(tmp) || !r.rd32(tmp) || !r.rd32(tmp) || !r.rd32(tmp)) break; }
            tech->passes.push_back(pass);
        }
    }

    *out_fx = fx;
    return S_OK;
}

} /* namespace d3d10_fx */

static WINAPI HRESULT tt_D3D10CreateEffectFromMemory(void *data, SIZE_T len, UINT fx_flags, void *dev, void *pool, void **out)
{
    (void)fx_flags; (void)pool;
    if (out) {
        if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
    }
    if (!data || !len || !dev || !out) return D3DERR_INVALIDCALL_;
    if (!tt_mem_readable(dev, sizeof(void *))) return E_NOTIMPL;
    if (!tt_mem_readable(data, len)) return E_FAIL;
    d3d10_fx::EffectImpl *fx = nullptr;
    HRESULT hr = d3d10_fx::parse_fx10((const BYTE *)data, len, dev, false, &fx);
    if (hr < 0) return hr;
    *out = static_cast<d3d10_fx::ID3D10Effect_ *>(fx);
    return S_OK;
}
static WINAPI HRESULT tt_D3D10CreateEffectPoolFromMemory(void *data, SIZE_T len, UINT fx_flags, void *dev, void **out)
{
    (void)fx_flags;
    if (out) {
        if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
    }
    if (!data || !len || !dev || !out) return D3DERR_INVALIDCALL_;
    if (!tt_mem_readable(dev, sizeof(void *))) return E_NOTIMPL;
    if (!tt_mem_readable(data, len)) return E_FAIL;
    d3d10_fx::EffectImpl *fx = nullptr;
    HRESULT hr = d3d10_fx::parse_fx10((const BYTE *)data, len, dev, true, &fx);
    if (hr < 0) return hr;
    auto *pool = new (std::nothrow) d3d10_fx::EffectPoolImpl(fx);
    if (!pool) { fx->Release(); return E_OUTOFMEMORY; }
    *out = static_cast<d3d10_fx::ID3D10EffectPool_ *>(pool);
    return S_OK;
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

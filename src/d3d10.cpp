/*
 * d3d10.dll / d3d10_1.dll: device creation on top of a native d3d10core.dll (DXVK).
 *
 * DXVK 2+ ships only d3d10core.dll (D3D10CoreCreateDevice); the d3d10.dll entry points games
 * import are a thin layer that Windows (and Wine) provide: find the DXGI factory and adapter,
 * create the device through d3d10core, and for the *AndSwapChain variants create the swap
 * chain through the factory. The ID3D10Device1 variants query the device for the newer
 * interface (DXVK's device implements both).
 *
 * Also here: D3D10CreateBlob, the shader-profile queries and the state-block mask helpers. The effects framework
 * (D3D10CreateEffectFromMemory) and the shader compiler entry points are not implemented and
 * fail honestly.
 */
#include "titania.h"
#include "com.h"

#ifndef SUCCEEDED
#define SUCCEEDED(hr) ((HRESULT)(hr) >= 0)
#define FAILED(hr) ((HRESULT)(hr) < 0)
#endif

TT_GUID(IID_IDXGIFactory_, 0x7b7166ec, 0x21c7, 0x44ae, 0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69);
TT_GUID(IID_ID3D10Device1_, 0x9b7e4c8f, 0x342c, 0x4106, 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0);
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
    if (m) { extern void tt_process_attach_all(void); tt_process_attach_all(); }   /* DllMain: DXVK's globals */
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
    if (!out) return E_INVALIDARG;
    *out = new Blob(n);
    return S_OK;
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

/* the effects framework and the compiler: not implemented, and they say so */
#define NOTIMPL(name, ...) static WINAPI HRESULT tt_##name(__VA_ARGS__) { TT_FIXME(#name " is not implemented\n"); return E_NOTIMPL; }
NOTIMPL(D3D10CreateEffectFromMemory, void *, SIZE_T, UINT, void *, void *, void **)
NOTIMPL(D3D10CreateEffectPoolFromMemory, void *, SIZE_T, UINT, void *, void **)
NOTIMPL(D3D10CompileEffectFromMemory, void *, SIZE_T, const char *, void *, void *, UINT, UINT, void **, void **)
NOTIMPL(D3D10CompileShader, const char *, SIZE_T, const char *, void *, void *, const char *, const char *, UINT, void **, void **)
NOTIMPL(D3D10ReflectShader, const void *, SIZE_T, void **)
NOTIMPL(D3D10DisassembleShader, const void *, SIZE_T, BOOL, const char *, void **)
NOTIMPL(D3D10CreateStateBlock, void *, void *, void **)
NOTIMPL(D3D10PreprocessShader, const char *, SIZE_T, const char *, void *, void *, void **, void **)
NOTIMPL(D3D10GetInputSignatureBlob, const void *, SIZE_T, void **)
NOTIMPL(D3D10GetOutputSignatureBlob, const void *, SIZE_T, void **)
NOTIMPL(D3D10GetInputAndOutputSignatureBlob, const void *, SIZE_T, void **)
NOTIMPL(D3D10GetShaderDebugInfo, const void *, SIZE_T, void **)

TT_EXPORTS("d3d10", d3d10,
    TT_X(D3D10CreateDevice), TT_X(D3D10CreateDeviceAndSwapChain), TT_X(D3D10CreateBlob), TT_X(D3D10GetVertexShaderProfile),
    TT_X(D3D10GetPixelShaderProfile), TT_X(D3D10GetGeometryShaderProfile), TT_X(D3D10CreateEffectFromMemory),
    TT_X(D3D10CreateEffectPoolFromMemory), TT_X(D3D10CompileEffectFromMemory), TT_X(D3D10CompileShader), TT_X(D3D10ReflectShader),
    TT_X(D3D10DisassembleShader), TT_X(D3D10CreateStateBlock), TT_X(D3D10PreprocessShader), TT_X(D3D10GetInputSignatureBlob),
    TT_X(D3D10GetOutputSignatureBlob), TT_X(D3D10GetInputAndOutputSignatureBlob), TT_X(D3D10GetShaderDebugInfo),
    TT_X(D3D10StateBlockMaskDifference), TT_X(D3D10StateBlockMaskDisableAll), TT_X(D3D10StateBlockMaskDisableCapture),
    TT_X(D3D10StateBlockMaskEnableAll), TT_X(D3D10StateBlockMaskEnableCapture), TT_X(D3D10StateBlockMaskGetSetting),
    TT_X(D3D10StateBlockMaskIntersect), TT_X(D3D10StateBlockMaskUnion))
TT_EXPORTS("d3d10_1", d3d10_1,
    TT_X(D3D10CreateDevice1), TT_X(D3D10CreateDeviceAndSwapChain1), TT_X(D3D10CreateBlob), TT_X(D3D10GetVertexShaderProfile),
    TT_X(D3D10GetPixelShaderProfile), TT_X(D3D10GetGeometryShaderProfile), TT_X(D3D10CreateEffectFromMemory),
    TT_X(D3D10CreateEffectPoolFromMemory), TT_X(D3D10CompileEffectFromMemory), TT_X(D3D10CompileShader), TT_X(D3D10ReflectShader),
    TT_X(D3D10DisassembleShader), TT_X(D3D10CreateStateBlock), TT_X(D3D10StateBlockMaskDifference),
    TT_X(D3D10StateBlockMaskDisableAll), TT_X(D3D10StateBlockMaskDisableCapture), TT_X(D3D10StateBlockMaskEnableAll),
    TT_X(D3D10StateBlockMaskEnableCapture), TT_X(D3D10StateBlockMaskGetSetting), TT_X(D3D10StateBlockMaskIntersect),
    TT_X(D3D10StateBlockMaskUnion))

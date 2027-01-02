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
 * The effects runtime (D3D10CreateEffectFromMemory) parses fx_4_0/fx_4_1 and drives the device. D3D10ReflectShader wraps
 * d3dcompiler's ID3D11ShaderReflection: the D3D10 interfaces are its prefixes, only some descriptions are shorter.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "com.h"
#include "d3dcompiler_int.h"
#include "d3d10_effect_ifaces.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <new>
#include <atomic>
#include <vector>
#include <string>
#include <string_view>
#include <cstring>
#include <cfloat>
#include <cmath>
#include <algorithm>
#include <unordered_map>
#include <unordered_set>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

#ifndef SUCCEEDED
#define SUCCEEDED(hr) ((HRESULT)(hr) >= 0)
#define FAILED(hr) ((HRESULT)(hr) < 0)
#endif

TT_GUID(IID_IDXGIFactory_, 0x7b7166ec, 0x21c7, 0x44ae, 0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69);
TT_GUID(IID_ID3D10Device1_, 0x9b7e4c8f, 0x342c, 0x4106, 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0);
TT_GUID(IID_ID3D10ShaderReflection_, 0xd40e20b6, 0xf8f7, 0x42ad, 0xab, 0x20, 0x4b, 0xaf, 0x8f, 0x15, 0xdf, 0xaa);
TT_GUID(IID_ID3D11ShaderReflection_, 0x8d536ca1, 0x0cca, 0x4956, 0xa8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84);
TT_GUID(IID_ID3D10Blob_, 0x8ba5fb08, 0x5195, 0x40e2, 0xac, 0x58, 0x0d, 0x98, 0x9c, 0x3a, 0x01, 0x02);

/* unclamped zero-syscall page-walk probes (safe for host-stack and host-heap pointers on non-LAA i386) */
static inline bool user_readable(const void *p, size_t n) { return tt_mem_readable(p, n); }
static inline bool user_writable(void *p, size_t n) { return tt_mem_writable(p, n); }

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
    explicit Blob(SIZE_T n) : data(tt_heap_alloc(n ? n : 1, true)), size(n) {}
    ~Blob() { if (data) tt_heap_free(data); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D10Blob_ }); }
    void *WINAPI GetBufferPointer() override { return data; }
    SIZE_T WINAPI GetBufferSize() override { return size; }
};
}
using namespace d3d10_ifaces;

static void d3d10_heap_free(void *p) { if (p) tt_heap_free(p); }
static bool zero_out(void *out) { void *z = nullptr; return out && tt_probe_poke_copy(out, &z, sizeof(z)); }

template <class T>
struct LowScratch {
    T *p;
    tt::UnwindUndo undo;
    [[gnu::always_inline]] LowScratch()
        : p((T *)tt_heap_alloc(sizeof(T), true)), undo(p, d3d10_heap_free) {}
    [[gnu::always_inline]] ~LowScratch() {
        undo.end();
        if (p) tt_heap_free(p);
    }
    LowScratch(const LowScratch &) = delete;
    LowScratch &operator=(const LowScratch &) = delete;
    explicit operator bool() const { return p != nullptr; }
    T *operator->() const { return p; }
};

struct QiScratch { GUID iid; void *out; };

static std::atomic<char *> g_d3d10_empty_str{nullptr};
static const char *d3d10_empty_str() noexcept
{
    char *p = g_d3d10_empty_str.load(std::memory_order_acquire);
    if (p) return p;
    p = (char *)tt_heap_alloc(1, true);
    if (!p) return nullptr;
    char *expected = nullptr;
    if (!g_d3d10_empty_str.compare_exchange_strong(expected, p, std::memory_order_acq_rel, std::memory_order_acquire)) {
        tt_heap_free(p);
        return expected;
    }
    return p;
}

struct D3D10ProfileTable { char s[2][3][8]; };
static std::atomic<D3D10ProfileTable *> g_d3d10_prof_tbl{nullptr};
static const char *d3d10_profile_str(bool v41, int idx) noexcept
{
    D3D10ProfileTable *t = g_d3d10_prof_tbl.load(std::memory_order_acquire);
    if (!t) {
        t = (D3D10ProfileTable *)tt_heap_alloc(sizeof(D3D10ProfileTable), true);
        if (t) {
            static const char src[2][3][8] = {
                { "vs_4_0", "ps_4_0", "gs_4_0" },
                { "vs_4_1", "ps_4_1", "gs_4_1" }
            };
            memcpy(t->s, src, sizeof(src));
            D3D10ProfileTable *expected = nullptr;
            if (!g_d3d10_prof_tbl.compare_exchange_strong(expected, t, std::memory_order_acq_rel, std::memory_order_acquire)) {
                tt_heap_free(t);
                t = expected;
            }
        }
    }
    return t ? t->s[v41 ? 1 : 0][idx] : nullptr;
}

typedef HRESULT (WINAPI *core_create_t)(IDXGIFactory *, IDXGIObject *, UINT, UINT, tt::IUnknown **);
typedef HRESULT (WINAPI *create_factory_t)(const GUID &, void **);
static const HRESULT DXGI_ERROR_UNSUPPORTED = (HRESULT)0x887A0004;
enum { D3D10_DRIVER_TYPE_HARDWARE = 0, D3D10_DRIVER_TYPE_NULL = 2, D3D10_DRIVER_TYPE_WARP = 5 };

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
static WINAPI HRESULT create(IDXGIObject *adapter, UINT type, UINT flags, UINT level, UINT sdk, void *sc_desc, tt::IUnknown **sc, bool v1, void **out)
{
    if (out && !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    if (sc && !tt_mem_writable(sc, sizeof(*sc))) return E_INVALIDARG;
    void *nullp = nullptr;
    if (out && !tt_poke_copy(out, &nullp, sizeof(nullp))) return E_INVALIDARG;
    if (sc && !tt_poke_copy(sc, &nullp, sizeof(nullp))) return E_INVALIDARG;
    if (sdk != (v1 ? 0x20u /* D3D10_1_SDK_VERSION */ : 29u /* D3D10_SDK_VERSION */)) return E_INVALIDARG;
    if (v1 && !out) return E_INVALIDARG;
    if (type > 5u) return E_INVALIDARG;
    if (type != D3D10_DRIVER_TYPE_HARDWARE && type != D3D10_DRIVER_TYPE_NULL && type != D3D10_DRIVER_TYPE_WARP)
        return DXGI_ERROR_UNSUPPORTED;   /* reference, software rasterizers */
    if (adapter && !tt_probe_com_slots(adapter, { 6 }, true)) return E_INVALIDARG;
    auto core = (core_create_t)native("d3d10core.dll", "D3D10CoreCreateDevice");
    if (!core) return E_FAIL;
    tt::CallRefs refs;
    LowScratch<QiScratch> qs;
    if (!qs) return E_OUTOFMEMORY;
    auto rel = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
    IDXGIFactory *factory = nullptr;
    HRESULT hr;
    if (adapter) {
        qs->iid = IID_IDXGIFactory_;
        qs->out = nullptr;
        { tt::AppCall app; hr = adapter->GetParent(qs->iid, &qs->out); }
        factory = static_cast<IDXGIFactory *>(qs->out);
        if (SUCCEEDED(hr)) {
            if (factory) refs.hold(factory, rel);
            tt::com_addref_safe(adapter);
            refs.hold(adapter, rel);
        }
    } else {
        auto cf = (create_factory_t)native("dxgi.dll", "CreateDXGIFactory");
        if (!cf) return E_FAIL;
        qs->iid = IID_IDXGIFactory_;
        qs->out = nullptr;
        { tt::AppCall app; hr = cf(qs->iid, &qs->out); }
        factory = static_cast<IDXGIFactory *>(qs->out);
        if (SUCCEEDED(hr)) {
            if (factory) refs.hold(factory, rel);
            if (!tt_probe_com_slots(factory, { 7 }, true)) hr = E_FAIL;
            else {
                qs->out = nullptr;
                { tt::AppCall app; hr = factory->EnumAdapters(0, reinterpret_cast<IDXGIObject **>(&qs->out)); }
                adapter = static_cast<IDXGIObject *>(qs->out);
                if (SUCCEEDED(hr) && adapter) refs.hold(adapter, rel);
            }
        }
    }
    if (FAILED(hr)) return hr;
    tt::IUnknown *dev = nullptr;
    /* D3D10_DRIVER_TYPE_NULL accepts unknown high-word creation flags on Win11 26100 (e.g. 0xFFFF0000). */
    UINT core_flags = (type == D3D10_DRIVER_TYPE_NULL) ? (flags & 0xFFFFu) : flags;
    qs->out = nullptr;
    { tt::AppCall app; hr = core(factory, adapter, core_flags, level, reinterpret_cast<tt::IUnknown **>(&qs->out)); }
    dev = static_cast<tt::IUnknown *>(qs->out);
    if (SUCCEEDED(hr) && dev) refs.hold(dev, rel);
    if (SUCCEEDED(hr) && v1) {
        tt::IUnknown *d1 = nullptr;
        if (!tt_probe_com_slots(dev, { 0 }, false)) hr = E_NOINTERFACE;
        else {
            qs->iid = IID_ID3D10Device1_;
            qs->out = nullptr;
            { tt::AppCall app; hr = dev->QueryInterface(qs->iid, &qs->out); }
            d1 = static_cast<tt::IUnknown *>(qs->out);
        }
        if (SUCCEEDED(hr) && d1) refs.hold(d1, rel);
        refs.undo(dev);
        dev = SUCCEEDED(hr) ? d1 : nullptr;
    }
    tt::IUnknown *sc_obj = nullptr;
    if (SUCCEEDED(hr) && sc_desc && sc) {
        UINT sc_fmt = 0;
        if (!tt_peek_copy(&sc_fmt, (const BYTE *)sc_desc + 16, 4)) sc_fmt = 0;
        if ((sc_fmt >= 70u && sc_fmt <= 84u) || (sc_fmt >= 94u && sc_fmt <= 99u)) {
            hr = E_INVALIDARG;
        } else if (!tt_probe_com_slots(factory, { 10 }, false)) {
            hr = E_FAIL;
        } else {
            qs->out = nullptr;
            { tt::AppCall app; hr = factory->CreateSwapChain(dev, sc_desc, reinterpret_cast<tt::IUnknown **>(&qs->out)); }
            sc_obj = static_cast<tt::IUnknown *>(qs->out);
        }
        if (sc_obj) refs.hold(sc_obj, rel);
        if (FAILED(hr)) return hr;
    }
    refs.undo(adapter);
    refs.undo(factory);
    if (SUCCEEDED(hr)) {
        if ((sc_desc && sc && !user_writable(sc, sizeof(*sc))) || (out && !user_writable(out, sizeof(*out))))
            return E_INVALIDARG;
        if (sc_desc && sc && !tt_poke_copy(sc, &sc_obj, sizeof(sc_obj)))
            return E_INVALIDARG;
        if (out) {
            if (!tt_poke_copy(out, &dev, sizeof(dev))) {
                if (sc_desc && sc) (void)tt_poke_copy(sc, &nullp, sizeof(nullp));
                return E_INVALIDARG;
            }
            if (dev) refs.give(dev);
        }
        if (sc_desc && sc && sc_obj) refs.give(sc_obj);
    }
    return hr;
}

static WINAPI HRESULT tt_D3D10CreateDevice(IDXGIObject *a, UINT type, HMODULE sw, UINT flags, UINT sdk, void **out)
{ (void)sw; return create(a, type, flags, 0xa000, sdk, nullptr, nullptr, false, out); }
static WINAPI HRESULT tt_D3D10CreateDeviceAndSwapChain(IDXGIObject *a, UINT type, HMODULE sw, UINT flags, UINT sdk, void *desc, tt::IUnknown **sc, void **out)
{ (void)sw; return create(a, type, flags, 0xa000, sdk, desc, sc, false, out); }
static WINAPI HRESULT tt_D3D10CreateDevice1(IDXGIObject *a, UINT type, HMODULE sw, UINT flags, UINT level, UINT sdk, void **out)
{ (void)sw; return create(a, type, flags, level, sdk, nullptr, nullptr, true, out); }
static WINAPI HRESULT tt_D3D10CreateDeviceAndSwapChain1(IDXGIObject *a, UINT type, HMODULE sw, UINT flags, UINT level, UINT sdk, void *desc, tt::IUnknown **sc, void **out)
{ (void)sw; return create(a, type, flags, level, sdk, desc, sc, true, out); }

static WINAPI HRESULT tt_D3D10CreateBlob(SIZE_T n, ID3D10Blob **out)
{
    if (!out || !user_writable(out, sizeof(void *))) return (HRESULT)0x8876086cu; /* D3DERR_INVALIDCALL */
    Blob *b = new (std::nothrow) Blob(n);
    if (b && !b->data) { b->Release(); b = nullptr; }
    ID3D10Blob *res = b;
    if (!tt_poke_copy(out, &res, sizeof(res))) {
        if (b) b->Release();
        return (HRESULT)0x8876086cu;
    }
    return b ? S_OK : E_OUTOFMEMORY;
}
static bool d3d10_vtable_ok(const void *obj, size_t slots)
{
    return tt_probe_com_iface(obj, slots, true);
}
static WINAPI const char *profile(const char *kind, void *dev)
{
    /* feature level 10.1 devices get *_4_1 */
    tt::IUnknown *d1 = nullptr;
    bool v41 = false;
    if (d3d10_vtable_ok(dev, 3)) {
        LowScratch<QiScratch> qs;
        if (qs) {
            qs->iid = IID_ID3D10Device1_;
            qs->out = nullptr;
            { tt::AppCall app; v41 = SUCCEEDED(((tt::IUnknown *)dev)->QueryInterface(qs->iid, &qs->out)); }
            d1 = static_cast<tt::IUnknown *>(qs->out);
        }
    }
    if (d1) tt::com_release_safe(d1);
    return d3d10_profile_str(v41, kind[0] == 'v' ? 0 : kind[0] == 'p' ? 1 : 2);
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

/* the byte offset of a D3D10_DEVICE_STATE_TYPES value (1 = D3D10_DST_SO_BUFFERS .. 24 = D3D10_DST_PREDICATION) and its slot count */
static bool mask_field_info(UINT type, size_t *off, UINT *bits)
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
    if (type < 1 || type > sizeof(fields) / sizeof(fields[0])) return false;
    *off = fields[type - 1].off;
    *bits = fields[type - 1].bits;
    return true;
}

static bool mask_capture_local(D3D10_STATE_BLOCK_MASK_ *m, UINT type, UINT start, UINT count, bool on)
{
    size_t foff = 0;
    UINT bits = 0;
    if (!m || !mask_field_info(type, &foff, &bits) || start >= bits || count > bits - start) return false;
    BYTE *f = (BYTE *)m + foff;
    for (UINT i = start; i < start + count; i++) {
        if (on) f[i >> 3] |= (BYTE)(1u << (i & 7));
        else f[i >> 3] &= (BYTE)~(1u << (i & 7));
    }
    return true;
}

static WINAPI TT_NOSP HRESULT mask_capture(D3D10_STATE_BLOCK_MASK_ *m, UINT type, UINT start, UINT count, bool on)
{
    size_t foff = 0;
    UINT bits = 0;
    if (!m || !mask_field_info(type, &foff, &bits) || start >= bits || count > bits - start) return E_INVALIDARG;
    if (!tt_mem_writable(m, sizeof(*m))) return E_INVALIDARG;
    if (!count) return S_OK;
    size_t b0 = start >> 3, b1 = (start + count - 1u) >> 3;
    size_t nbytes = b1 - b0 + 1u; /* max 16 bytes (128 SRVs) */
    BYTE buf[16];
    BYTE *dst = (BYTE *)m + foff + b0;
    if (!tt_peek_copy(buf, dst, nbytes)) return E_INVALIDARG;
    for (UINT i = start; i < start + count; i++) {
        size_t bi = (i >> 3) - b0;
        if (on) buf[bi] |= (BYTE)(1u << (i & 7));
        else buf[bi] &= (BYTE)~(1u << (i & 7));
    }
    if (!tt_poke_copy(dst, buf, nbytes)) return E_INVALIDARG;
    return S_OK;
}

enum mask_op { MASK_XOR, MASK_AND, MASK_OR };
static WINAPI TT_NOSP HRESULT mask_combine(const D3D10_STATE_BLOCK_MASK_ *x, const D3D10_STATE_BLOCK_MASK_ *y, D3D10_STATE_BLOCK_MASK_ *r, mask_op op)
{
    if (!x || !y || !r) return E_INVALIDARG;
    if (!tt_mem_readable(x, sizeof(*x)) || !tt_mem_readable(y, sizeof(*y)) || !tt_mem_writable(r, sizeof(*r)))
        return E_INVALIDARG;
    D3D10_STATE_BLOCK_MASK_ lx, ly, lr;
    if (!tt_peek_copy(&lx, x, sizeof(lx)) || !tt_peek_copy(&ly, y, sizeof(ly))) return E_INVALIDARG;
    const BYTE *a = (const BYTE *)&lx, *b = (const BYTE *)&ly;
    BYTE *o = (BYTE *)&lr;
    for (size_t i = 0; i < sizeof(lr); i++) o[i] = op == MASK_XOR ? a[i] ^ b[i] : op == MASK_AND ? a[i] & b[i] : a[i] | b[i];
    if (!tt_poke_copy(r, &lr, sizeof(lr))) return E_INVALIDARG;
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_D3D10StateBlockMaskDifference(D3D10_STATE_BLOCK_MASK_ *x, D3D10_STATE_BLOCK_MASK_ *y, D3D10_STATE_BLOCK_MASK_ *r)
{ return mask_combine(x, y, r, MASK_XOR); }
static WINAPI TT_NOSP HRESULT tt_D3D10StateBlockMaskIntersect(D3D10_STATE_BLOCK_MASK_ *x, D3D10_STATE_BLOCK_MASK_ *y, D3D10_STATE_BLOCK_MASK_ *r)
{ return mask_combine(x, y, r, MASK_AND); }
static WINAPI TT_NOSP HRESULT tt_D3D10StateBlockMaskUnion(D3D10_STATE_BLOCK_MASK_ *x, D3D10_STATE_BLOCK_MASK_ *y, D3D10_STATE_BLOCK_MASK_ *r)
{ return mask_combine(x, y, r, MASK_OR); }
static WINAPI TT_NOSP HRESULT tt_D3D10StateBlockMaskDisableAll(D3D10_STATE_BLOCK_MASK_ *m)
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) return E_INVALIDARG;
    D3D10_STATE_BLOCK_MASK_ z{};
    return tt_poke_copy(m, &z, sizeof(z)) ? S_OK : E_INVALIDARG;
}
static WINAPI TT_NOSP HRESULT tt_D3D10StateBlockMaskEnableAll(D3D10_STATE_BLOCK_MASK_ *m)
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) return E_INVALIDARG;
    D3D10_STATE_BLOCK_MASK_ ones;
    memset(&ones, 0xff, sizeof(ones));   /* whole bytes, unused bits included, as on Windows */
    return tt_poke_copy(m, &ones, sizeof(ones)) ? S_OK : E_INVALIDARG;
}
static WINAPI TT_NOSP HRESULT tt_D3D10StateBlockMaskDisableCapture(D3D10_STATE_BLOCK_MASK_ *m, UINT type, UINT start, UINT count)
{ return mask_capture(m, type, start, count, false); }
static WINAPI TT_NOSP HRESULT tt_D3D10StateBlockMaskEnableCapture(D3D10_STATE_BLOCK_MASK_ *m, UINT type, UINT start, UINT count)
{ return mask_capture(m, type, start, count, true); }
/* returns the slot's bit itself (slot 3 of a byte gives 8), not a normalised TRUE */
static WINAPI TT_NOSP BOOL tt_D3D10StateBlockMaskGetSetting(D3D10_STATE_BLOCK_MASK_ *m, UINT type, UINT idx)
{
    size_t foff = 0;
    UINT bits = 0;
    if (!m || !mask_field_info(type, &foff, &bits) || idx >= bits) return FALSE;
    if (!tt_mem_readable(m, sizeof(*m))) return FALSE;
    BYTE b = 0;
    if (!tt_peek_copy(&b, (const BYTE *)m + foff + (idx >> 3), 1)) return FALSE;
    return b & (1u << (idx & 7));
}

/* ID3D10StateBlock (as Wine's d3d10): Capture reads the masked device state through the ID3D10Device
 * getters (holding the references they return), Apply writes it back through the setters, slot by slot.
 * The device is DXVK's: its methods are called by d3d10.h vtable slot (IUnknown included). */
TT_GUID(IID_ID3D10StateBlock_, 0x0803425a, 0x57f5, 0x4dd6, 0x94, 0x65, 0xa8, 0x75, 0x70, 0x83, 0x4a, 0x08);
template <class... A> static void dev_call(tt::IUnknown *d, unsigned slot, A... a)
{
    if (!tt_probe_com_slots(d, { slot }, false)) return;
    typedef void (WINAPI *fn)(tt::IUnknown *, A...);
    tt::AppCall app;
    (*(fn **)d)[slot](d, a...);
}
template <class R, class... A> static R dev_call_r(tt::IUnknown *d, unsigned slot, A... a)
{
    if (!tt_probe_com_slots(d, { slot }, false)) {
        if constexpr (std::is_same_v<R, HRESULT>) return E_FAIL;
        else return R{};
    }
    typedef R (WINAPI *fn)(tt::IUnknown *, A...);
    tt::AppCall app;
    return (*(fn **)d)[slot](d, a...);
}
namespace d3d10_ifaces {
struct ID3D10StateBlock : tt::IUnknown {
    virtual HRESULT WINAPI Capture() = 0;
    virtual HRESULT WINAPI Apply() = 0;
    virtual HRESULT WINAPI ReleaseAllDeviceObjects() = 0;
    virtual HRESULT WINAPI GetDevice(tt::IUnknown **out) = 0;
};
struct StateBlock final : ID3D10StateBlock {
    LONG refs_ = 1;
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

    StateBlock(tt::IUnknown *d, const D3D10_STATE_BLOCK_MASK_ &m) : dev(d), mask(m) { tt::com_addref_safe(dev); }
    static void destroy_cb(void *x)
    {
        auto *self = static_cast<StateBlock *>(x);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            self->release();
            if (auto *d = self->dev) { self->dev = nullptr; tt::com_release_safe(d); }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(StateBlock *p) { destroy_cb(p); }
    ~StateBlock() = default;
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_cold(this);
        return (ULONG)r;
    }
    void release()
    {
        tt::IUnknown **p = (tt::IUnknown **)&o;
        for (size_t i = 0; i < sizeof(o) / sizeof(*p); i++) if (p[i]) { tt::IUnknown *u = p[i]; p[i] = nullptr; tt::com_release_safe(u); }
    }
    bool on(UINT type, UINT i)
    {
        size_t foff = 0;
        UINT bits = 0;
        return mask_field_info(type, &foff, &bits) && i < bits && (((const BYTE *)&mask)[foff + (i >> 3)] & (1u << (i & 7)));
    }
    /* VS/GS/PS: shader, samplers, shader resources, constant buffers (D3D10_DST_VS + 4 * stage ..) */
    static constexpr unsigned set_slot[3][4] = { { 7, 20, 19, 3 }, { 17, 23, 22, 16 }, { 5, 6, 4, 10 } };
    static constexpr unsigned get_slot[3][4] = { { 43, 52, 51, 39 }, { 49, 55, 54, 48 }, { 41, 42, 40, 44 } };
    struct TransferScratch {
        tt::IUnknown *objs[8];
        tt::IUnknown *dsv;
        UINT u0, u1;
        BOOL b0;
        float bf[4];
        VP vp[16];
        RC sc[16];
        UINT so_off[4];
    };
    HRESULT transfer(bool get)
    {
        LowScratch<TransferScratch> tb;
        if (!tb) return E_OUTOFMEMORY;
        for (UINT s = 0; s < 3; s++) {
            const unsigned *f = get ? get_slot[s] : set_slot[s];
            UINT t = 5 + 4 * s;
            if (on(t, 0)) {
                if (get) { tb->objs[0] = nullptr; dev_call(dev, f[0], &tb->objs[0]); o.shader[s] = tb->objs[0]; }
                else dev_call(dev, f[0], o.shader[s]);
            }
            for (UINT i = 0; i < 16; i++) if (on(t + 1, i)) {
                tb->objs[0] = get ? nullptr : o.samplers[s][i];
                dev_call(dev, f[1], i, 1u, &tb->objs[0]);
                if (get) o.samplers[s][i] = tb->objs[0];
            }
            for (UINT i = 0; i < 128; i++) if (on(t + 2, i)) {
                tb->objs[0] = get ? nullptr : o.srv[s][i];
                dev_call(dev, f[2], i, 1u, &tb->objs[0]);
                if (get) o.srv[s][i] = tb->objs[0];
            }
            for (UINT i = 0; i < 14; i++) if (on(t + 3, i)) {
                tb->objs[0] = get ? nullptr : o.cb[s][i];
                dev_call(dev, f[3], i, 1u, &tb->objs[0]);
                if (get) o.cb[s][i] = tb->objs[0];
            }
        }
        for (UINT i = 0; i < 16; i++) if (on(17, i)) {
            tb->objs[0] = get ? nullptr : o.vb[i];
            tb->u0 = get ? 0u : vb_stride[i];
            tb->u1 = get ? 0u : vb_off[i];
            dev_call(dev, get ? 46 : 12, i, 1u, &tb->objs[0], &tb->u0, &tb->u1);
            if (get) { o.vb[i] = tb->objs[0]; vb_stride[i] = tb->u0; vb_off[i] = tb->u1; }
        }
        if (on(18, 0)) {
            if (get) {
                tb->objs[0] = nullptr; tb->u0 = 0; tb->u1 = 0;
                dev_call(dev, 47, &tb->objs[0], &tb->u0, &tb->u1);
                o.ib = tb->objs[0]; ib_fmt = tb->u0; ib_off = tb->u1;
            } else dev_call(dev, 13, o.ib, ib_fmt, ib_off);
        }
        if (on(19, 0)) {
            if (get) { tb->objs[0] = nullptr; dev_call(dev, 45, &tb->objs[0]); o.il = tb->objs[0]; }
            else dev_call(dev, 11, o.il);
        }
        if (on(20, 0)) {
            if (get) { tb->u0 = 0; dev_call(dev, 50, &tb->u0); topology = tb->u0; }
            else dev_call(dev, 18, topology);
        }
        if (on(2, 0)) {
            if (get) {
                memset(tb->objs, 0, sizeof(tb->objs));
                tb->dsv = nullptr;
                dev_call(dev, 56, 8u, tb->objs, &tb->dsv);
                memcpy(o.rtv, tb->objs, sizeof(o.rtv));
                o.dsv = tb->dsv;
            } else {
                memcpy(tb->objs, o.rtv, sizeof(o.rtv));
                dev_call(dev, 24, 8u, tb->objs, o.dsv);
            }
        }
        if (on(3, 0)) {
            if (get) {
                tb->objs[0] = nullptr; tb->u0 = 0;
                dev_call(dev, 58, &tb->objs[0], &tb->u0);
                o.dss = tb->objs[0]; stencil_ref = tb->u0;
            } else dev_call(dev, 26, o.dss, stencil_ref);
        }
        if (on(4, 0)) {
            if (get) {
                tb->objs[0] = nullptr; memset(tb->bf, 0, sizeof(tb->bf)); tb->u0 = 0;
                dev_call(dev, 57, &tb->objs[0], tb->bf, &tb->u0);
                o.blend = tb->objs[0]; memcpy(blend_factor, tb->bf, sizeof(blend_factor)); sample_mask = tb->u0;
            } else {
                memcpy(tb->bf, blend_factor, sizeof(blend_factor));
                dev_call(dev, 25, o.blend, tb->bf, sample_mask);
            }
        }
        if (on(21, 0)) {
            if (get) {
                tb->u0 = 0;
                dev_call(dev, 61, &tb->u0, (VP *)nullptr);
                if (tb->u0 > 16) tb->u0 = 16;
                memset(tb->vp, 0, sizeof(tb->vp));
                dev_call(dev, 61, &tb->u0, tb->vp);
                n_vp = tb->u0 > 16 ? 16 : tb->u0;
                memcpy(vp, tb->vp, sizeof(vp));
            } else {
                memcpy(tb->vp, vp, sizeof(vp));
                dev_call(dev, 30, n_vp, tb->vp);
            }
        }
        if (on(22, 0)) {
            if (get) {
                tb->u0 = 0;
                dev_call(dev, 62, &tb->u0, (RC *)nullptr);
                if (tb->u0 > 16) tb->u0 = 16;
                memset(tb->sc, 0, sizeof(tb->sc));
                dev_call(dev, 62, &tb->u0, tb->sc);
                n_sc = tb->u0 > 16 ? 16 : tb->u0;
                memcpy(sc, tb->sc, sizeof(sc));
            } else {
                memcpy(tb->sc, sc, sizeof(sc));
                dev_call(dev, 31, n_sc, tb->sc);
            }
        }
        if (on(23, 0)) {
            if (get) { tb->objs[0] = nullptr; dev_call(dev, 60, &tb->objs[0]); o.rs = tb->objs[0]; }
            else dev_call(dev, 29, o.rs);
        }
        if (on(1, 0)) {
            if (get) {
                memset(tb->objs, 0, 4 * sizeof(tt::IUnknown *));
                memset(tb->so_off, 0, sizeof(tb->so_off));
                dev_call(dev, 59, 4u, tb->objs, tb->so_off);
                memcpy(o.so, tb->objs, sizeof(o.so));
                memcpy(so_off, tb->so_off, sizeof(so_off));
            } else {
                memcpy(tb->objs, o.so, sizeof(o.so));
                memcpy(tb->so_off, so_off, sizeof(so_off));
                dev_call(dev, 27, 4u, tb->objs, tb->so_off);
            }
        }
        if (on(24, 0)) {
            if (get) {
                tb->objs[0] = nullptr; tb->b0 = FALSE;
                dev_call(dev, 53, &tb->objs[0], &tb->b0);
                o.pred = tb->objs[0]; pred_value = tb->b0;
            } else dev_call(dev, 21, o.pred, pred_value);
        }
        return S_OK;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = tt_com_qi_check1(piid, out, &IID_ID3D10StateBlock_, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<ID3D10StateBlock *>(this), static_cast<ID3D10StateBlock *>(this));
    }
    HRESULT WINAPI Capture() override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<ID3D10StateBlock *>(this));
        release();
        return transfer(true);
    }
    HRESULT WINAPI Apply() override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<ID3D10StateBlock *>(this));
        return transfer(false);
    }
    HRESULT WINAPI TT_NOSP ReleaseAllDeviceObjects() override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<ID3D10StateBlock *>(this));
        release();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetDevice(tt::IUnknown **out) override
    {
        if (!out || !zero_out(out)) return E_POINTER;
        tt::IUnknown *d = dev;
        if (!tt::com_addref_safe(d)) return E_FAIL;
        if (!tt_probe_poke_copy(out, &d, sizeof(d))) {
            tt::com_release_safe(d);
            return E_POINTER;
        }
        return S_OK;
    }
};
}
static WINAPI HRESULT tt_D3D10CreateStateBlock(tt::IUnknown *dev, D3D10_STATE_BLOCK_MASK_ *mask, ID3D10StateBlock **out)
{
    void *nullp = nullptr;
    if (!out || !tt_poke_copy(out, &nullp, sizeof(nullp))) return E_POINTER;
    if (!dev || !tt_probe_com_slots(dev, {}, true) || !mask || !user_readable(mask, sizeof(D3D10_STATE_BLOCK_MASK_)))
        return E_INVALIDARG;
    D3D10_STATE_BLOCK_MASK_ local_mask;
    if (!tt_peek_copy(&local_mask, mask, sizeof(local_mask))) return E_INVALIDARG;
    StateBlock *sb = new (std::nothrow) StateBlock(dev, local_mask);
    if (!sb) return E_OUTOFMEMORY;
    ID3D10StateBlock *p = sb;
    if (!user_writable(out, sizeof(void *)) || !tt_poke_copy(out, &p, sizeof(p))) {
        sb->Release();
        return E_POINTER;
    }
    return S_OK;
}

/* ---- Direct3D 10 Effects 10 (FX10) runtime ---- */
static constexpr HRESULT D3DERR_INVALIDCALL_ = (HRESULT)0x8876086C;

namespace d3d10_fx {
using namespace tt_d3d10_fx;

TT_GUID(IID_ID3D10Effect_,     0x51b0ca8b, 0xec0b, 0x4519, 0x87, 0x0d, 0x8e, 0xe1, 0xcb, 0x50, 0x17, 0xc7);
TT_GUID(IID_ID3D10EffectPool_, 0x9537ab04, 0x3250, 0x412e, 0x82, 0x13, 0xfc, 0xd2, 0xf8, 0x67, 0x79, 0x33);

struct D3D10_BUFFER_DESC_ { UINT ByteWidth, Usage, BindFlags, CPUAccessFlags, MiscFlags; };

struct EffectTypeImpl;
struct EffectVarImpl;
struct EffectPassImpl;
struct EffectTechniqueImpl;
struct EffectImpl;

static WINAPI __attribute__((noinline, cold)) EffectTypeImpl *invalid_type();
static WINAPI __attribute__((noinline, cold)) EffectVarImpl *invalid_var();
static WINAPI __attribute__((noinline, cold)) EffectPassImpl *invalid_pass();
static WINAPI __attribute__((noinline, cold)) EffectTechniqueImpl *invalid_technique();

struct FxStr {
    char *p = nullptr;
    size_t n = 0;
    FxStr() = default;
    FxStr(FxStr &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    FxStr &operator=(FxStr &&o) noexcept { if (this != &o) { if (p) tt_heap_free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; } return *this; }
    FxStr(const FxStr &) = delete;
    FxStr &operator=(const FxStr &) = delete;
    ~FxStr() { if (p) tt_heap_free(p); }
    void clear() noexcept { if (p) tt_heap_free(p); p = nullptr; n = 0; }
    bool assign(const char *s, size_t len) noexcept
    {
        clear();
        if (!len) return true;
        if (len == SIZE_MAX) return false;
        char *q = (char *)tt_heap_alloc(len + 1u, false);
        if (!q) return false;
        memcpy(q, s, len);
        q[len] = 0;
        p = q;
        n = len;
        return true;
    }
    bool assign(const char *s) noexcept { return assign(s, s ? strlen(s) : 0u); }
    bool assign(const FxStr &o) noexcept { return assign(o.p, o.n); }
    const char *c_str() const noexcept { return p ? p : d3d10_empty_str(); }
    const char *data() const noexcept { return p ? p : d3d10_empty_str(); }
    size_t size() const noexcept { return n; }
    bool empty() const noexcept { return n == 0; }
    operator std::string_view() const noexcept { return std::string_view(data(), n); }
    bool operator==(std::string_view o) const noexcept { return n == o.size() && (!n || memcmp(p, o.data(), n) == 0); }
    bool operator==(const std::string &o) const noexcept { return n == o.size() && (!n || memcmp(p, o.data(), n) == 0); }
    bool operator!=(const std::string &o) const noexcept { return !(*this == o); }
    bool operator==(const FxStr &o) const noexcept { return n == o.n && (!n || memcmp(p, o.p, n) == 0); }
    bool operator!=(const FxStr &o) const noexcept { return !(*this == o); }
};

struct TypeMember {
    FxStr name, semantic;
    UINT offset = 0;
    EffectTypeImpl *type = nullptr;
};

struct D3D10_BLEND_DESC_ {
    BOOL AlphaToCoverageEnable;
    BOOL BlendEnable[8];
    UINT SrcBlend, DestBlend, BlendOp, SrcBlendAlpha, DestBlendAlpha, BlendOpAlpha;
    BYTE RenderTargetWriteMask[8];
};
struct D3D10_RENDER_TARGET_BLEND_DESC1_ {
    BOOL BlendEnable;
    UINT SrcBlend, DestBlend, BlendOp, SrcBlendAlpha, DestBlendAlpha, BlendOpAlpha;
    BYTE RenderTargetWriteMask;
    BYTE pad[3];
};
struct D3D10_BLEND_DESC1_ {
    BOOL AlphaToCoverageEnable;
    BOOL IndependentBlendEnable;
    D3D10_RENDER_TARGET_BLEND_DESC1_ RenderTarget[8];
};
static D3D10_BLEND_DESC1_ default_blend_desc1(bool is_fx41, bool indep)
{
    D3D10_BLEND_DESC1_ d{};
    d.AlphaToCoverageEnable = FALSE;
    d.IndependentBlendEnable = indep ? TRUE : FALSE;
    UINT def_src = is_fx41 ? 2u /* ONE */ : 5u /* SRC_ALPHA */;
    UINT def_dst = is_fx41 ? 1u /* ZERO */ : 6u /* INV_SRC_ALPHA */;
    for (int i = 0; i < 8; i++) {
        d.RenderTarget[i].BlendEnable = FALSE;
        d.RenderTarget[i].SrcBlend = def_src;
        d.RenderTarget[i].DestBlend = def_dst;
        d.RenderTarget[i].BlendOp = 1;        /* D3D10_BLEND_OP_ADD */
        d.RenderTarget[i].SrcBlendAlpha = def_src;
        d.RenderTarget[i].DestBlendAlpha = def_dst;
        d.RenderTarget[i].BlendOpAlpha = 1;   /* D3D10_BLEND_OP_ADD */
        d.RenderTarget[i].RenderTargetWriteMask = 0xf; /* D3D10_COLOR_WRITE_ENABLE_ALL */
    }
    return d;
}

struct D3D10_DEPTH_STENCILOP_DESC_ { UINT StencilFailOp, StencilDepthFailOp, StencilPassOp, StencilFunc; };
struct D3D10_DEPTH_STENCIL_DESC_ {
    BOOL DepthEnable;
    UINT DepthWriteMask, DepthFunc;
    BOOL StencilEnable;
    BYTE StencilReadMask, StencilWriteMask, pad[2];
    D3D10_DEPTH_STENCILOP_DESC_ FrontFace, BackFace;
};
struct D3D10_RASTERIZER_DESC_ {
    UINT FillMode, CullMode;
    BOOL FrontCounterClockwise;
    INT DepthBias;
    float DepthBiasClamp, SlopeScaledDepthBias;
    BOOL DepthClipEnable, ScissorEnable, MultisampleEnable, AntialiasedLineEnable;
};
struct D3D10_SAMPLER_DESC_ {
    UINT Filter, AddressU, AddressV, AddressW;
    float MipLODBias;
    UINT MaxAnisotropy, ComparisonFunc;
    float BorderColor[4];
    float MinLOD, MaxLOD;
};
static D3D10_DEPTH_STENCIL_DESC_ default_ds_desc()
{
    D3D10_DEPTH_STENCIL_DESC_ d{};
    d.DepthEnable = TRUE; d.DepthWriteMask = 1; d.DepthFunc = 2; /* LESS */
    d.StencilEnable = FALSE; d.StencilReadMask = 0xff; d.StencilWriteMask = 0xff;
    d.FrontFace = { 1, 1, 1, 8 }; /* KEEP, KEEP, KEEP, ALWAYS */
    d.BackFace  = { 1, 1, 1, 8 };
    return d;
}
static D3D10_RASTERIZER_DESC_ default_rs_desc()
{
    D3D10_RASTERIZER_DESC_ d{};
    d.FillMode = 3; d.CullMode = 3; /* SOLID, BACK */
    d.DepthClipEnable = TRUE;
    return d;
}
static D3D10_SAMPLER_DESC_ default_sampler_desc()
{
    D3D10_SAMPLER_DESC_ d{};
    d.Filter = 0; /* MIN_MAG_MIP_POINT */
    d.AddressU = d.AddressV = d.AddressW = 1; /* WRAP */
    d.MaxAnisotropy = 16;
    d.ComparisonFunc = 1; /* NEVER */
    d.MinLOD = 0.0f;
    d.MaxLOD = FLT_MAX;
    return d;
}
static float fx_const_float(UINT ty, UINT v)
{
    if (ty == 1) { float f = 0.0f; memcpy(&f, &v, 4); return f; }
    if (ty == 2) return (float)(int32_t)v;
    if (ty == 3) return (float)v;
    return v ? 1.0f : 0.0f;
}
static INT fx_const_int(UINT ty, UINT v)
{
    if (ty == 1) {
        float f = 0.0f; memcpy(&f, &v, 4);
        if (f >= 2147483648.0f) return INT32_MAX;
        if (f <= -2147483648.0f) return INT32_MIN;
        return (f == f) ? (INT)f : 0;
    }
    return (INT)v;
}

struct FxGuestKey {
    char sbo[128];
    std::string heap;
    std::string_view sv;
    bool read(const char *s)
    {
        if (!s) return false;
        size_t n = 0;
        if (!tt_safe_strnlen(s, 1, sizeof(sbo), &n)) return false;
        if (__builtin_expect(n < sizeof(sbo), 1)) {
            if (!tt_probe_peek_copy(sbo, s, n + 1)) return false;
            sbo[n] = '\0';
            size_t actual = 0;
            while (actual < n && sbo[actual]) actual++;
            sv = std::string_view(sbo, actual);
            return true;
        }
        if (!tt_read_guest_astr(s, heap, SIZE_MAX)) return false;
        sv = heap;
        return true;
    }
};
static inline bool fx_ascii_ieq(std::string_view a, std::string_view b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        unsigned char ca = (unsigned char)a[i], cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb) return false;
    }
    return true;
}

struct EffectTypeImpl final : ID3D10EffectType_ {
    bool valid = false;
    bool has_data = false;
    FxStr type_name;
    UINT cls = 0, ty = 0, raw_obj_type = 0, elements = 0, rows = 0, cols = 0;
    UINT packed_size = 0, unpacked_size = 0, stride = 0;
    std::vector<TypeMember> members;

    BOOL WINAPI IsValid() override { return valid ? TRUE : FALSE; }
    HRESULT WINAPI TT_NOSP GetDesc(D3D10_EFFECT_TYPE_DESC_ *d) override
    {
        if (!valid) return E_FAIL;
        if (!d) return E_INVALIDARG;
        D3D10_EFFECT_TYPE_DESC_ tmp{};
        tmp.TypeName = type_name.c_str();
        tmp.Class = cls;
        tmp.Type = ty;
        tmp.Elements = elements;
        tmp.Members = (UINT)members.size();
        tmp.Rows = rows;
        tmp.Columns = cols;
        tmp.PackedSize = packed_size;
        tmp.UnpackedSize = unpacked_size;
        tmp.Stride = stride;
        return tt_probe_poke_copy(d, &tmp, sizeof(tmp)) ? S_OK : E_INVALIDARG;
    }
    ID3D10EffectType_ *WINAPI GetMemberTypeByIndex(UINT i) override
    {
        if (!valid || i >= members.size() || !members[i].type) return invalid_type();
        return members[i].type;
    }
    ID3D10EffectType_ *WINAPI GetMemberTypeByName(const char *n) override
    {
        FxGuestKey key;
        if (!valid || !key.read(n)) return invalid_type();
        for (auto &m : members) if (m.name == key.sv && m.type) return m.type;
        return invalid_type();
    }
    ID3D10EffectType_ *WINAPI GetMemberTypeBySemantic(const char *s) override
    {
        FxGuestKey key;
        if (!valid || !key.read(s)) return invalid_type();
        for (auto &m : members) if (!m.semantic.empty() && fx_ascii_ieq(m.semantic, key.sv) && m.type) return m.type;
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
    HRESULT WINAPI GetInputSignatureElementDesc(UINT index, UINT elem, void *desc) override;
    HRESULT WINAPI GetOutputSignatureElementDesc(UINT index, UINT elem, void *desc) override;
};
struct BlendView final : VarMixin<ID3D10EffectBlendVariable_> {
    BlendView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI GetBlendState(UINT index, void **s) override;
    HRESULT WINAPI GetBackingStore(UINT index, void *d) override;
};
struct DsView final : VarMixin<ID3D10EffectDepthStencilVariable_> {
    DsView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI GetDepthStencilState(UINT index, void **s) override;
    HRESULT WINAPI GetBackingStore(UINT index, void *d) override;
};
struct RsView final : VarMixin<ID3D10EffectRasterizerVariable_> {
    RsView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI GetRasterizerState(UINT index, void **s) override;
    HRESULT WINAPI TT_NOSP GetBackingStore(UINT index, void *d) override;
};
struct SamplerView final : VarMixin<ID3D10EffectSamplerVariable_> {
    SamplerView(EffectVarImpl *p, bool c) : VarMixin(p, c) {}
    HRESULT WINAPI GetSampler(UINT index, void **s) override;
    HRESULT WINAPI TT_NOSP GetBackingStore(UINT index, void *d) override;
};

struct FxBuf {
    BYTE *p = nullptr;
    size_t n = 0;
    FxBuf() = default;
    FxBuf(FxBuf &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    FxBuf &operator=(FxBuf &&o) noexcept { if (this != &o) { if (p) tt_heap_free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; } return *this; }
    FxBuf(const FxBuf &) = delete;
    FxBuf &operator=(const FxBuf &) = delete;
    ~FxBuf() { if (p) tt_heap_free(p); }
    void clear() { if (p) tt_heap_free(p); p = nullptr; n = 0; }
    bool alloc_zero(size_t sz)
    {
        clear();
        if (!sz) return true;
        p = (BYTE *)tt_heap_alloc(sz, true);
        if (!p) return false;
        n = sz;
        return true;
    }
    bool assign(const BYTE *src, size_t sz)
    {
        clear();
        if (!sz) return true;
        p = (BYTE *)tt_heap_alloc(sz, false);
        if (!p) return false;
        memcpy(p, src, sz);
        n = sz;
        return true;
    }
    BYTE *data() { return p; }
    const BYTE *data() const { return p; }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
};

struct EffectVarImpl final : ID3D10EffectVariable_ {
    bool valid = false;
    bool is_cb = false, is_tbuffer = false, is_inline = false;
    EffectImpl *owner = nullptr;
    EffectVarImpl *parent_cb = nullptr;
    EffectTypeImpl *type = nullptr;
    FxStr name, semantic;
    UINT flags = 0, buf_offset = 0, bind_point = 0;
    FxBuf data;                    /* backing store for cbuffer or standalone annotation */
    std::vector<FxStr> strings;
    UINT shader_base = 0;          /* starting index in EffectImpl::shaders */
    UINT state_base = 0;           /* starting index in EffectImpl's flat state array */
    EffectVarImpl *res_owner = nullptr; /* non-null for array-element views sharing parent's resources[] */
    UINT res_index = 0;
    std::vector<void *> resources; /* AddRef'd COM objects (SRV/RTV/DSV) */
    void *d3d_buf = nullptr;       /* AddRef'd ID3D10Buffer for cbuffer */
    bool dirty = true;             /* cbuffer: data not yet in d3d_buf (Apply uploads it) */
    bool user_managed = false;     /* SetConstantBuffer(non-null): app owns GPU buffer updates */
    void *d3d_tbuf = nullptr;      /* AddRef'd ID3D10ShaderResourceView for tbuffer */
    EffectTypeImpl *elem_type = nullptr;
    std::vector<EffectVarImpl *> annotations, members;
    std::unordered_map<UINT, EffectVarImpl *> elements;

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

    void drain_com()
    {
        if (void *u = d3d_buf) { d3d_buf = nullptr; tt::com_release_safe((tt::IUnknown *)u); }
        if (void *u = d3d_tbuf) { d3d_tbuf = nullptr; tt::com_release_safe((tt::IUnknown *)u); }
        while (!resources.empty()) {
            void *u = resources.back();
            resources.pop_back();
            if (u) tt::com_release_safe((tt::IUnknown *)u);
        }
    }
    ~EffectVarImpl() = default;
    void touch() { (parent_cb ? parent_cb : this)->dirty = true; }   /* a value changed: Apply re-uploads the cbuffer */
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
    HRESULT WINAPI TT_NOSP GetDesc(D3D10_EFFECT_VARIABLE_DESC_ *d) override
    {
        if (!valid) return E_FAIL;
        if (!d) return E_INVALIDARG;
        D3D10_EFFECT_VARIABLE_DESC_ tmp{};
        tmp.Name = name.c_str();
        tmp.Semantic = semantic.empty() ? nullptr : semantic.c_str();
        tmp.Flags = flags;
        tmp.Annotations = (UINT)annotations.size();
        tmp.BufferOffset = buf_offset;
        tmp.ExplicitBindPoint = bind_point;
        return tt_probe_poke_copy(d, &tmp, sizeof(tmp)) ? S_OK : E_INVALIDARG;
    }
    ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT i) override { return (valid && i < annotations.size()) ? annotations[i] : invalid_var(); }
    ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *n) override
    {
        std::string key;
        if (!valid || !n || !tt_read_guest_astr(n, key, SIZE_MAX)) return invalid_var();
        for (auto *a : annotations) if (a->name == key) return a;
        return invalid_var();
    }
    WINAPI EffectVarImpl *get_struct_member(UINT i);
    ID3D10EffectVariable_ *WINAPI GetMemberByIndex(UINT i) override
    {
        if (!valid) return invalid_var();
        if (is_cb) return i < members.size() ? members[i] : invalid_var();
        return get_struct_member(i);
    }
    ID3D10EffectVariable_ *WINAPI GetMemberByName(const char *n) override
    {
        std::string key;
        if (!valid || !n || !tt_read_guest_astr(n, key, SIZE_MAX)) return invalid_var();
        if (is_cb) {
            for (auto *m : members) if (m->name == key) return m;
            return invalid_var();
        }
        if (type && type->cls == 5 && type->elements == 0) {
            for (size_t i = 0; i < type->members.size(); i++)
                if (type->members[i].name == key) return get_struct_member((UINT)i);
        }
        return invalid_var();
    }
    ID3D10EffectVariable_ *WINAPI GetMemberBySemantic(const char *s) override
    {
        std::string key;
        if (!valid || !s || !tt_read_guest_astr(s, key, SIZE_MAX)) return invalid_var();
        if (is_cb) {
            for (auto *m : members) if (!m->semantic.empty() && strcasecmp(m->semantic.c_str(), key.c_str()) == 0) return m;
            return invalid_var();
        }
        if (type && type->cls == 5 && type->elements == 0) {
            for (size_t i = 0; i < type->members.size(); i++)
                if (!type->members[i].semantic.empty() && strcasecmp(type->members[i].semantic.c_str(), key.c_str()) == 0)
                    return get_struct_member((UINT)i);
        }
        return invalid_var();
    }
    ID3D10EffectVariable_ *WINAPI GetElement(UINT i) override;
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
        if (!src || (count && !user_readable(src, count))) return E_INVALIDARG;
        size_t avail = 0;
        BYTE *dst = storage(&avail);
        if (!dst || offset > avail || count > avail - offset) return E_INVALIDARG;
        if (count && !tt_probe_peek_copy(dst + offset, src, count)) return E_INVALIDARG;
        touch();
        return S_OK;
    }
    HRESULT WINAPI GetRawValue(void *dst, UINT offset, UINT count) override
    {
        if (!valid) return E_FAIL;
        if (!dst || (count && !user_writable(dst, count))) return E_INVALIDARG;
        size_t avail = 0;
        BYTE *src = storage(&avail);
        if (!src || offset > avail || count > avail - offset) return E_INVALIDARG;
        if (count && !tt_probe_poke_copy(dst, src + offset, count)) return E_INVALIDARG;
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

struct FxDynAssign {
    UINT prop = 0, aidx = 0, aty = 0; /* 2=var, 3=var_elem, 6=expr */
    EffectVarImpl *var = nullptr;
    UINT dword_off = 0;
    FxBuf expr_blob;
};

static bool eval_dyn_assign(const EffectImpl *fx, const FxDynAssign &da, uint32_t out[4], UINT *out_cnt);
static UINT eval_idx_expr(const EffectImpl *fx, const EffectVarImpl *v, const FxBuf &expr_blob, UINT fallback);

struct ApplyScratch { void *objs[128]; float bf[4]; };

struct EffectPassImpl final : ID3D10EffectPass_ {
    bool valid = false;
    EffectImpl *owner = nullptr;
    FxStr name;
    std::vector<EffectVarImpl *> annotations;
    bool has_shader[3] = {};            /* 0=VS, 1=GS, 2=PS */
    EffectVarImpl *shader_var[3] = {};
    UINT shader_idx[3] = {};
    FxBuf shader_idx_expr[3];
    bool has_blend = false, has_ds = false, has_rs = false;
    bool has_stencil_ref = false, has_blend_factor = false, has_sample_mask = false;
    EffectVarImpl *blend_var = nullptr, *ds_var = nullptr, *rs_var = nullptr;
    UINT blend_idx = 0, ds_idx = 0, rs_idx = 0;
    FxBuf blend_idx_expr, ds_idx_expr, rs_idx_expr;
    UINT stencil_ref = 0, sample_mask = 0;
    float blend_factor[4] = {};
    std::vector<FxDynAssign> dyn_assigns;
#ifndef __x86_64__
    std::atomic<ApplyScratch *> apply_scratch{nullptr};
    ~EffectPassImpl() { if (auto *p = apply_scratch.exchange(nullptr, std::memory_order_relaxed)) tt_heap_free(p); }
    HRESULT apply_heap_scratch(tt::CallRefs &refs);
#endif
    HRESULT apply_body(ApplyScratch *as, tt::CallRefs &refs);
    UINT cur_shader_idx(int stage) const
    {
        return shader_idx_expr[stage].empty() ? shader_idx[stage]
            : eval_idx_expr(owner, shader_var[stage], shader_idx_expr[stage], shader_idx[stage]);
    }
    void eval_numeric(UINT &out_sref, UINT &out_smask, float out_bf[4]) const
    {
        out_sref = stencil_ref;
        out_smask = sample_mask;
        memcpy(out_bf, blend_factor, sizeof(blend_factor));
        for (const auto &da : dyn_assigns) {
            uint32_t vals[4] = {};
            UINT cnt = 0;
            if (!eval_dyn_assign(owner, da, vals, &cnt) || !cnt) continue;
            if (da.prop == 9) out_sref = vals[0];
            else if (da.prop == 11) out_smask = vals[0];
            else if (da.prop == 10) {
                for (UINT j = 0; j < 4; j++) memcpy(&out_bf[j], &vals[j < cnt ? j : 0], 4);
            }
        }
    }
    BOOL WINAPI IsValid() override { return valid ? TRUE : FALSE; }
    HRESULT WINAPI GetDesc(D3D10_PASS_DESC_ *d) override;
    HRESULT get_shader_desc(int stage, D3D10_PASS_SHADER_DESC_ *d)
    {
        if (!valid) return E_FAIL;
        if (!d) return E_INVALIDARG;
        D3D10_PASS_SHADER_DESC_ tmp{};
        tmp.pShaderVariable = shader_var[stage] ? &shader_var[stage]->shader_v : &invalid_var()->shader_v;
        tmp.ShaderIndex = shader_var[stage] ? cur_shader_idx(stage) : 0;
        return tt_probe_poke_copy(d, &tmp, sizeof(tmp)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetVertexShaderDesc(D3D10_PASS_SHADER_DESC_ *d) override { return get_shader_desc(0, d); }
    HRESULT WINAPI TT_NOSP GetGeometryShaderDesc(D3D10_PASS_SHADER_DESC_ *d) override { return get_shader_desc(1, d); }
    HRESULT WINAPI TT_NOSP GetPixelShaderDesc(D3D10_PASS_SHADER_DESC_ *d) override { return get_shader_desc(2, d); }
    ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT i) override { return (valid && i < annotations.size()) ? annotations[i] : invalid_var(); }
    ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *n) override
    {
        std::string key;
        if (!valid || !n || !tt_read_guest_astr(n, key, SIZE_MAX)) return invalid_var();
        for (auto *a : annotations) if (a->name == key) return a;
        return invalid_var();
    }
    HRESULT WINAPI Apply(UINT) override;
    HRESULT WINAPI ComputeStateBlockMask(void *m) override;
};

struct EffectTechniqueImpl final : ID3D10EffectTechnique_ {
    bool valid = false;
    FxStr name;
    std::vector<EffectVarImpl *> annotations;
    std::vector<EffectPassImpl *> passes;
    BOOL WINAPI IsValid() override { return valid ? TRUE : FALSE; }
    HRESULT WINAPI TT_NOSP GetDesc(D3D10_TECHNIQUE_DESC_ *d) override
    {
        if (!valid) return E_FAIL;
        if (!d) return E_INVALIDARG;
        D3D10_TECHNIQUE_DESC_ tmp{};
        tmp.Name = name.empty() ? nullptr : name.c_str();
        tmp.Passes = (UINT)passes.size();
        tmp.Annotations = (UINT)annotations.size();
        return tt_probe_poke_copy(d, &tmp, sizeof(tmp)) ? S_OK : E_INVALIDARG;
    }
    ID3D10EffectVariable_ *WINAPI GetAnnotationByIndex(UINT i) override { return (valid && i < annotations.size()) ? annotations[i] : invalid_var(); }
    ID3D10EffectVariable_ *WINAPI GetAnnotationByName(const char *n) override
    {
        FxGuestKey key;
        if (!valid || !key.read(n)) return invalid_var();
        for (auto *a : annotations) if (a->name == key.sv) return a;
        return invalid_var();
    }
    ID3D10EffectPass_ *WINAPI GetPassByIndex(UINT i) override { return (valid && i < passes.size()) ? passes[i] : invalid_pass(); }
    ID3D10EffectPass_ *WINAPI GetPassByName(const char *n) override
    {
        FxGuestKey key;
        if (!valid || !key.read(n) || key.sv.empty()) return invalid_pass();
        for (auto *p : passes) if (!p->name.empty() && p->name == key.sv) return p;
        return invalid_pass();
    }
    HRESULT WINAPI ComputeStateBlockMask(void *m) override
    {
        if (!valid) return E_FAIL;
        if (!m || !user_writable(m, sizeof(D3D10_STATE_BLOCK_MASK_))) return E_INVALIDARG;
        for (auto *p : passes) {
            HRESULT hr = p->ComputeStateBlockMask(m);
            if (FAILED(hr)) return hr;
        }
        return S_OK;
    }
};

static WINAPI __attribute__((noinline, cold)) EffectTypeImpl *invalid_type() { static EffectTypeImpl s; return &s; }
static WINAPI __attribute__((noinline, cold)) EffectVarImpl *invalid_var()
{
    static EffectVarImpl s(false);
    return &s;
}
static WINAPI __attribute__((noinline, cold)) EffectPassImpl *invalid_pass() { static EffectPassImpl s; return &s; }
static WINAPI __attribute__((noinline, cold)) EffectTechniqueImpl *invalid_technique() { static EffectTechniqueImpl s; return &s; }

struct FxRdefBind {
    std::string name;
    UINT rtype = 0, bpt = 0, bcnt = 0;
    EffectVarImpl *target = nullptr;
};

struct FxShaderEntry {
    FxBuf blob;
    FxBuf input_sig_blob;
    std::vector<FxRdefBind> rdef_binds;
    FxStr so_decl;
    UINT ty_code = 0; /* 15=PS, 16=VS, 21=GS */
    UINT num_isgn = 0, num_osgn = 0;
    bool is_inline = false;
    void *d3d_shader = nullptr;
};

struct EffectPoolView final : ID3D10EffectPool_ {
    EffectImpl *fx = nullptr;
    explicit EffectPoolView(EffectImpl *e) : fx(e) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    ID3D10Effect_ *WINAPI AsEffect() override;
};

struct EffectPoolLiveMap {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<const void *, EffectImpl *> map;
};
static EffectPoolLiveMap *g_live_effect_pools = nullptr;
static WINAPI __attribute__((noinline, cold)) EffectPoolLiveMap *live_effect_pools_init()
{
    alignas(EffectPoolLiveMap) static unsigned char storage[sizeof(EffectPoolLiveMap)];
    static auto *m = new (storage) EffectPoolLiveMap();
    __atomic_store_n(&g_live_effect_pools, m, __ATOMIC_RELEASE);
    return m;
}
static EffectPoolLiveMap &live_effect_pools()
{
    EffectPoolLiveMap *m = __atomic_load_n(&g_live_effect_pools, __ATOMIC_ACQUIRE);
    return __builtin_expect(m != nullptr, 1) ? *m : *live_effect_pools_init();
}

struct EffectImpl final : ID3D10Effect_ {
    LONG refs_ = 1;
    tt::IUnknown *dev = nullptr;
    EffectImpl *pool_fx = nullptr; /* AddRef'd parent pool effect for child effects */
    bool is_pool = false, is_child = false, is_fx41 = false, optimized = false;
    UINT shared_cbs = 0, shared_vars = 0;
    EffectVarImpl *null_anon_shader[3] = {};
    EffectPoolView pool_v;
    pthread_mutex_t lazy_mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<EffectTypeImpl *> all_types;
    std::vector<EffectVarImpl *> all_vars;
    std::vector<EffectPassImpl *> all_passes;
    std::vector<EffectTechniqueImpl *> all_techs;
    std::vector<EffectVarImpl *> cbuffers, globals;
    std::vector<FxShaderEntry> shaders;
    std::vector<std::vector<EffectVarImpl *>> pool_shader_targets;
    std::vector<D3D10_BLEND_DESC1_> blend_descs;
    std::vector<std::vector<FxDynAssign>> blend_dyn;
    std::vector<void *> d3d_blend_states;
    std::vector<D3D10_DEPTH_STENCIL_DESC_> ds_descs;
    std::vector<std::vector<FxDynAssign>> ds_dyn;
    std::vector<void *> d3d_ds_states;
    std::vector<D3D10_RASTERIZER_DESC_> rs_descs;
    std::vector<std::vector<FxDynAssign>> rs_dyn;
    std::vector<void *> d3d_rs_states;
    std::vector<D3D10_SAMPLER_DESC_> sampler_descs;
    std::vector<std::vector<FxDynAssign>> sampler_dyn;
    std::vector<void *> d3d_sampler_states;

    bool reg_pool()
    {
        if (!is_pool) return true;
        tt::SysvScopedLock l(live_effect_pools().lock);
        auto &m = live_effect_pools().map;
        if (!tt::try_hash_insert_probe(m)) return false;
        m[static_cast<const void *>(static_cast<ID3D10EffectPool_ *>(&pool_v))] = this;
        return true;
    }
    void unreg_pool()
    {
        if (!is_pool) return;
        tt::SysvScopedLock l(live_effect_pools().lock);
        auto &m = live_effect_pools().map;
        auto it = m.find(static_cast<const void *>(static_cast<ID3D10EffectPool_ *>(&pool_v)));
        if (it != m.end() && it->second == this) m.erase(it);
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static void destroy_cb(void *x)
    {
        auto *self = static_cast<EffectImpl *>(x);
        if (!self) return;
        self->unreg_pool();
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            while (!self->shaders.empty()) {
                void *u = self->shaders.back().d3d_shader;
                self->shaders.back().d3d_shader = nullptr;
                self->shaders.pop_back();
                if (u) tt::com_release_safe((tt::IUnknown *)u);
            }
            auto drain_vec = [](std::vector<void *> &v) {
                while (!v.empty()) {
                    void *u = v.back();
                    v.pop_back();
                    if (u) tt::com_release_safe((tt::IUnknown *)u);
                }
            };
            drain_vec(self->d3d_blend_states);
            drain_vec(self->d3d_ds_states);
            drain_vec(self->d3d_rs_states);
            drain_vec(self->d3d_sampler_states);
            while (!self->all_vars.empty()) {
                auto *v = self->all_vars.back();
                if (v) v->drain_com();
                self->all_vars.pop_back();
                delete v;
            }
            if (auto *pf = self->pool_fx) { self->pool_fx = nullptr; pf->Release(); }
            if (auto *d = self->dev) { self->dev = nullptr; tt::com_release_safe(d); }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(EffectImpl *p) { destroy_cb(p); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy_cold(this);
        return (ULONG)r;
    }

    explicit EffectImpl(void *d, bool pool) : dev((tt::IUnknown *)d), is_pool(pool), pool_v(this)
    {
        if (dev) tt::com_addref_safe(dev);
    }
    ~EffectImpl()
    {
        unreg_pool();
        for (auto *t : all_techs) delete t;
        for (auto *p : all_passes) delete p;
        for (auto *v : all_vars) delete v;
        for (auto *ty : all_types) delete ty;
        pthread_mutex_destroy(&lazy_mu);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !zero_out(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID giid{};
        if (!piid || !tt_probe_peek_copy(&giid, piid, sizeof(giid))) return E_INVALIDARG;
        /* Real Windows d3d10.dll returns E_NOINTERFACE for IID_IUnknown and IID_ID3D10Effect on both
         * ID3D10Effect and ID3D10EffectPool, and S_OK for IID_ID3D10EffectPool (effect.c:6846-6957). */
        if (giid == IID_ID3D10EffectPool_) {
            void *res = is_pool ? (void *)static_cast<ID3D10EffectPool_ *>(&pool_v)
                                : (void *)static_cast<ID3D10Effect_ *>(this);
            AddRef();
            if (!tt_probe_poke_copy(out, &res, sizeof(res))) {
                Release();
                return E_POINTER;
            }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    BOOL WINAPI IsValid() override { return TRUE; }
    BOOL WINAPI IsPool() override { return is_pool ? TRUE : FALSE; }
    HRESULT WINAPI TT_NOSP GetDevice(void **out) override
    {
        if (!out || !zero_out(out)) return E_INVALIDARG;
        tt::IUnknown *d = dev;
        if (d && !tt::com_addref_safe(d)) return E_FAIL;
        if (!tt_probe_poke_copy(out, &d, sizeof(d))) {
            if (d) tt::com_release_safe(d);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetDesc(D3D10_EFFECT_DESC_ *d) override
    {
        if (!d) return E_INVALIDARG;
        D3D10_EFFECT_DESC_ tmp{};
        tmp.IsChildEffect = is_child ? TRUE : FALSE;
        tmp.ConstantBuffers = (UINT)cbuffers.size() - shared_cbs;
        tmp.SharedConstantBuffers = shared_cbs;
        tmp.GlobalVariables = (UINT)globals.size() - shared_vars;
        tmp.SharedGlobalVariables = shared_vars;
        tmp.Techniques = (UINT)all_techs.size();
        return tt_probe_poke_copy(d, &tmp, sizeof(tmp)) ? S_OK : E_INVALIDARG;
    }
    ID3D10EffectConstantBuffer_ *WINAPI GetConstantBufferByIndex(UINT i) override { return i < cbuffers.size() ? &cbuffers[i]->cb_v : &invalid_var()->cb_v; }
    ID3D10EffectConstantBuffer_ *WINAPI GetConstantBufferByName(const char *n) override
    {
        FxGuestKey key;
        if (!key.read(n)) return &invalid_var()->cb_v;
        for (auto *c : cbuffers) if (c->name == key.sv) return &c->cb_v;
        return &invalid_var()->cb_v;
    }
    ID3D10EffectVariable_ *WINAPI GetVariableByIndex(UINT i) override { return i < globals.size() ? globals[i] : invalid_var(); }
    ID3D10EffectVariable_ *WINAPI GetVariableByName(const char *n) override
    {
        FxGuestKey key;
        if (!key.read(n)) return invalid_var();
        for (auto *g : globals) if (g->name == key.sv) return g;
        return invalid_var();
    }
    ID3D10EffectVariable_ *WINAPI GetVariableBySemantic(const char *s) override
    {
        FxGuestKey key;
        if (!key.read(s)) return invalid_var();
        for (auto *g : globals) if (!g->semantic.empty() && fx_ascii_ieq(g->semantic, key.sv)) return g;
        return invalid_var();
    }
    ID3D10EffectTechnique_ *WINAPI GetTechniqueByIndex(UINT i) override { return i < all_techs.size() ? all_techs[i] : invalid_technique(); }
    ID3D10EffectTechnique_ *WINAPI GetTechniqueByName(const char *n) override
    {
        FxGuestKey key;
        if (!key.read(n) || key.sv.empty()) return invalid_technique();
        for (auto *t : all_techs) if (!t->name.empty() && t->name == key.sv) return t;
        return invalid_technique();
    }
    HRESULT WINAPI Optimize() override;
    BOOL WINAPI IsOptimized() override { return optimized ? TRUE : FALSE; }
};

HRESULT WINAPI TT_NOSP EffectPoolView::QueryInterface(const GUID &iid, void **out) { return fx->QueryInterface(iid, out); }
ULONG WINAPI EffectPoolView::AddRef() { return fx->AddRef(); }
ULONG WINAPI EffectPoolView::Release() { return fx->Release(); }
ID3D10Effect_ *WINAPI EffectPoolView::AsEffect() { return fx; }

/* ---- View method implementations ---- */
static void d3d10_release_guest_unk(void *p) { tt::com_release_safe((tt::IUnknown *)p); }

HRESULT WINAPI TT_NOSP CbView::SetConstantBuffer(void *buf)
{
    if (!ok || !v->valid || v->is_tbuffer) return D3DERR_INVALIDCALL_;
    tt::CallRefs refs;
    if (v->owner) { v->owner->AddRef(); refs.hold(static_cast<ID3D10Effect_ *>(v->owner)); }
    if (buf) {
        if (!tt::com_addref_safe((tt::IUnknown *)buf)) return E_INVALIDARG;
        refs.hold(buf, d3d10_release_guest_unk);
    }
    void *old = v->d3d_buf;
    v->d3d_buf = buf;
    v->user_managed = (buf != nullptr);
    if (!buf) v->dirty = true;
    if (buf) refs.give(buf);
    if (old) tt::com_release_safe((tt::IUnknown *)old);
    return S_OK;
}
HRESULT WINAPI TT_NOSP CbView::GetConstantBuffer(void **buf)
{
    if (!ok || !v->valid) return E_FAIL;
    if (!buf || !tt_poke(buf, (void *)nullptr)) return E_INVALIDARG;
    if (v->is_tbuffer) return D3DERR_INVALIDCALL_;
    tt::CallRefs refs;
    if (v->owner) { v->owner->AddRef(); refs.hold(static_cast<ID3D10Effect_ *>(v->owner)); }
    if (!v->d3d_buf && v->owner && v->owner->dev && v->type) {
        if (v->type->unpacked_size > UINT32_MAX - 15u) return E_OUTOFMEMORY;
        struct CreateBufScratch { D3D10_BUFFER_DESC_ bd; void *nb; };
        LowScratch<CreateBufScratch> cs;
        if (!cs) return E_OUTOFMEMORY;
        cs->bd.ByteWidth = std::max<UINT>(16u, (v->type->unpacked_size + 15u) & ~15u);
        cs->bd.Usage = 0; /* D3D10_USAGE_DEFAULT */
        cs->bd.BindFlags = 4; /* D3D10_BIND_CONSTANT_BUFFER */
        cs->nb = nullptr;
        HRESULT hr = dev_call_r<HRESULT>(v->owner->dev, 71 /* CreateBuffer */, (const D3D10_BUFFER_DESC_ *)&cs->bd, (const void *)nullptr, &cs->nb);
        void *nb = cs->nb;
        if (hr < 0 || !nb) return hr < 0 ? hr : E_FAIL;
        void *prev = v->d3d_buf;
        v->d3d_buf = nb;
        if (prev) tt::com_release_safe((tt::IUnknown *)prev);
    }
    void *p = v->d3d_buf;
    if (!p) return E_FAIL;
    if (!tt::com_addref_safe((tt::IUnknown *)p)) return E_FAIL;
    if (!user_writable(buf, sizeof(*buf)) || !tt_poke_copy(buf, &p, sizeof(p))) {
        tt::com_release_safe((tt::IUnknown *)p);
        return E_INVALIDARG;
    }
    return S_OK;
}
HRESULT WINAPI TT_NOSP CbView::SetTextureBuffer(void *srv)
{
    if (!ok || !v->valid || !v->is_tbuffer) return D3DERR_INVALIDCALL_;
    tt::CallRefs refs;
    if (v->owner) { v->owner->AddRef(); refs.hold(static_cast<ID3D10Effect_ *>(v->owner)); }
    if (srv) {
        if (!tt::com_addref_safe((tt::IUnknown *)srv)) return E_INVALIDARG;
        refs.hold(srv, d3d10_release_guest_unk);
    }
    void *old = v->d3d_tbuf;
    v->d3d_tbuf = srv;
    if (srv) refs.give(srv);
    if (old) tt::com_release_safe((tt::IUnknown *)old);
    return S_OK;
}
HRESULT WINAPI TT_NOSP CbView::GetTextureBuffer(void **srv)
{
    if (!ok || !v->valid) return E_FAIL;
    if (!srv || !tt_poke(srv, (void *)nullptr)) return E_INVALIDARG;
    if (!v->is_tbuffer) return D3DERR_INVALIDCALL_;
    void *p = v->d3d_tbuf;
    if (!p) return E_FAIL;
    if (!tt::com_addref_safe((tt::IUnknown *)p)) return E_FAIL;
    if (!user_writable(srv, sizeof(*srv)) || !tt_poke_copy(srv, &p, sizeof(p))) {
        tt::com_release_safe((tt::IUnknown *)p);
        return E_INVALIDARG;
    }
    return S_OK;
}
static uint32_t fx_convert_elem(UINT dst_ty, const void *src, UINT src_ty)
{
    int32_t iv = 0;
    float fv = 0.0f;
    if (src_ty == 3) memcpy(&fv, src, 4);
    else memcpy(&iv, src, 4);
    uint32_t bits = 0;
    if (dst_ty == 3 /* FLOAT */) {
        float out = (src_ty == 3) ? fv : (src_ty == 1 ? (iv ? -1.0f : 0.0f) : (float)iv);
        memcpy(&bits, &out, 4);
    } else if (dst_ty == 1 /* BOOL */) {
        int32_t out = (src_ty == 1) ? iv : (src_ty == 3 ? (fv != 0.0f ? -1 : 0) : (iv ? -1 : 0));
        memcpy(&bits, &out, 4);
    } else if (dst_ty == 19 /* UINT */) {
        if (src_ty == 3) {
            if (fv >= 4294967296.0f) bits = UINT32_MAX;
            else if (fv > 0.0f) bits = (uint32_t)fv;
        } else if (src_ty == 1) {
            bits = iv ? 0xffffffffu : 0u;
        } else {
            bits = (uint32_t)iv;
        }
    } else { /* INT */
        int32_t out = 0;
        if (src_ty == 3) {
            if (fv >= 2147483648.0f) out = INT32_MAX;
            else if (fv <= -2147483648.0f) out = INT32_MIN;
            else if (fv == fv) out = (int32_t)fv;
        } else if (src_ty == 1) {
            out = iv ? -1 : 0;
        } else {
            out = iv;
        }
        memcpy(&bits, &out, 4);
    }
    return bits;
}
static void fx_write_elem(BYTE *dst, UINT dst_ty, const void *src, UINT src_ty)
{
    uint32_t bits = fx_convert_elem(dst_ty, src, src_ty);
    memcpy(dst, &bits, 4);
}

static WINAPI HRESULT fx_vec_xfer(EffectVarImpl *v, bool ok, void *d, UINT caller_ty, UINT off, UINT n, UINT comps, bool write)
{
    if (!ok || !v->valid || !v->type) return E_FAIL;
    if (n == 0) return S_OK;
    if (!d || comps == 0 || comps > 4) return E_INVALIDARG;
    size_t elem_bytes = (size_t)comps * 4u;
    size_t caller_bytes = 0;
    if (!tt::checked_mul((size_t)n, elem_bytes, &caller_bytes)) return E_INVALIDARG;
    size_t avail = 0;
    BYTE *base = v->storage(&avail);
    if (!base) return E_INVALIDARG;
    size_t stride = v->type->stride ? v->type->stride : 16u;
    size_t last_idx = 0;
    if (!tt::checked_add((size_t)off, (size_t)(n - 1u), &last_idx)) return E_INVALIDARG;
    if (elem_bytes > avail || last_idx > (avail - elem_bytes) / stride) return E_INVALIDARG;
    if (write ? !user_readable(d, caller_bytes) : !user_writable(d, caller_bytes)) return E_INVALIDARG;
    tt::guest_array<BYTE, 256> staged(caller_bytes);
    if (!staged.p) return E_OUTOFMEMORY;
    if (write && !tt_peek_copy(staged.p, d, caller_bytes)) return E_INVALIDARG;
    BYTE *cbuf = staged.p;
    for (UINT i = 0; i < n; i++) {
        size_t eoff = ((size_t)off + (size_t)i) * stride;
        for (UINT c = 0; c < comps; c++) {
            BYTE *elem = base + eoff + (size_t)c * 4u;
            BYTE *celem = cbuf + ((size_t)i * comps + c) * 4u;
            if (write) fx_write_elem(elem, v->type->ty, celem, caller_ty);
            else fx_write_elem(celem, caller_ty, elem, v->type->ty);
        }
    }
    if (!write && !tt_poke_copy(d, staged.p, caller_bytes)) return E_INVALIDARG;
    if (write) v->touch();
    return S_OK;
}

static WINAPI HRESULT fx_matrix_xfer(EffectVarImpl *v, bool ok, float *d, UINT off, UINT n, bool write, bool transpose)
{
    if (!ok || !v->valid || !v->type) return E_FAIL;
    if (n == 0) return S_OK;
    if (!d) return E_INVALIDARG;
    UINT rows = v->type->rows, cols = v->type->cols;
    if (rows == 0 || rows > 4 || cols == 0 || cols > 4) return E_FAIL;
    size_t avail = 0;
    BYTE *base = v->storage(&avail);
    if (!base) return E_INVALIDARG;
    bool row_major = (v->type->cls == 2 /* D3D10_SVC_MATRIX_ROWS */);
    size_t elem_stride = v->type->stride ? v->type->stride : (size_t)(row_major ? rows : cols) * 16u;
    size_t last_cell_rel = row_major ? ((size_t)(rows - 1) * 16u + (size_t)(cols - 1) * 4u) : ((size_t)(cols - 1) * 16u + (size_t)(rows - 1) * 4u);
    size_t last_k = 0;
    if (!tt::checked_add((size_t)off, (size_t)(n - 1u), &last_k)) return E_INVALIDARG;
    if (last_cell_rel + 4u > avail || last_k > (avail - (last_cell_rel + 4u)) / elem_stride) return E_INVALIDARG;
    size_t span_floats = 0, max_fi = 0, caller_floats = 0, caller_bytes = 0;
    size_t tail_fi = transpose ? ((size_t)(cols - 1) * 4u + (rows - 1)) : ((size_t)(rows - 1) * 4u + (cols - 1));
    if (!tt::checked_mul((size_t)(n - 1u), 16u, &span_floats) ||
        !tt::checked_add(span_floats, tail_fi, &max_fi) ||
        !tt::checked_add(max_fi, 1u, &caller_floats) ||
        !tt::checked_mul(caller_floats, 4u, &caller_bytes))
        return E_INVALIDARG;
    if (write ? !user_readable(d, caller_bytes) : !user_writable(d, caller_bytes)) return E_INVALIDARG;
    if (write) {
        tt::guest_array<uint32_t, 64> staged(caller_floats);
        if (!staged.p) return E_OUTOFMEMORY;
        if (!tt_peek_copy(staged.p, d, caller_bytes)) return E_INVALIDARG;
        for (UINT k = 0; k < n; k++) {
            size_t eoff = ((size_t)off + (size_t)k) * elem_stride;
            for (UINT r = 0; r < rows; r++) {
                for (UINT c = 0; c < cols; c++) {
                    size_t cell = eoff + (row_major ? ((size_t)r * 16u + (size_t)c * 4u) : ((size_t)c * 16u + (size_t)r * 4u));
                    size_t fi = (size_t)k * 16u + (transpose ? ((size_t)c * 4u + r) : ((size_t)r * 4u + c));
                    memcpy(base + cell, &staged.p[fi], 4);
                }
            }
        }
        v->touch();
        return S_OK;
    }
    for (UINT k = 0; k < n; k++) {
        size_t eoff = ((size_t)off + (size_t)k) * elem_stride;
        for (UINT r = 0; r < rows; r++) {
            for (UINT c = 0; c < cols; c++) {
                size_t cell = eoff + (row_major ? ((size_t)r * 16u + (size_t)c * 4u) : ((size_t)c * 16u + (size_t)r * 4u));
                size_t fi = (size_t)k * 16u + (transpose ? ((size_t)c * 4u + r) : ((size_t)r * 4u + c));
                uint32_t bits = 0;
                memcpy(&bits, base + cell, 4);
                if (!tt_poke((uint32_t *)&d[fi], bits)) return E_INVALIDARG;
            }
        }
    }
    return S_OK;
}

static HRESULT fx_scalar_set(EffectVarImpl *v, bool ok, uint32_t bits, UINT caller_ty)
{
    if (!ok || !v->valid || !v->type) return E_FAIL;
    size_t avail = 0;
    BYTE *base = v->storage(&avail);
    if (!base || avail < 4u) return E_INVALIDARG;
    fx_write_elem(base, v->type->ty, &bits, caller_ty);
    v->touch();
    return S_OK;
}
static HRESULT fx_scalar_get(EffectVarImpl *v, bool ok, void *dst, UINT caller_ty)
{
    if (!ok || !v->valid || !v->type) return E_FAIL;
    if (!dst) return E_INVALIDARG;
    size_t avail = 0;
    BYTE *base = v->storage(&avail);
    if (!base || avail < 4u) return E_INVALIDARG;
    return tt_poke((uint32_t *)dst, fx_convert_elem(caller_ty, base, v->type->ty)) ? S_OK : E_INVALIDARG;
}

HRESULT WINAPI ScalarView::SetFloat(float val) { uint32_t bits; memcpy(&bits, &val, 4); return fx_scalar_set(v, ok, bits, 3); }
HRESULT WINAPI ScalarView::GetFloat(float *val) { return fx_scalar_get(v, ok, val, 3); }
HRESULT WINAPI ScalarView::SetFloatArray(float *d, UINT off, UINT n) { (void)off; return fx_vec_xfer(v, ok, d, 3, 0, n, 1, true); }
HRESULT WINAPI ScalarView::GetFloatArray(float *d, UINT off, UINT n) { (void)off; return fx_vec_xfer(v, ok, d, 3, 0, n, 1, false); }
HRESULT WINAPI ScalarView::SetInt(int val) { return fx_scalar_set(v, ok, (uint32_t)val, 2); }
HRESULT WINAPI ScalarView::GetInt(int *val) { return fx_scalar_get(v, ok, val, 2); }
HRESULT WINAPI ScalarView::SetIntArray(int *d, UINT off, UINT n) { (void)off; return fx_vec_xfer(v, ok, d, 2, 0, n, 1, true); }
HRESULT WINAPI ScalarView::GetIntArray(int *d, UINT off, UINT n) { (void)off; return fx_vec_xfer(v, ok, d, 2, 0, n, 1, false); }
HRESULT WINAPI ScalarView::SetBool(BOOL val) { return fx_scalar_set(v, ok, (uint32_t)val, 1); }
HRESULT WINAPI ScalarView::GetBool(BOOL *val) { return fx_scalar_get(v, ok, val, 1); }
HRESULT WINAPI ScalarView::SetBoolArray(BOOL *d, UINT off, UINT n) { (void)off; return fx_vec_xfer(v, ok, d, 1, 0, n, 1, true); }
HRESULT WINAPI ScalarView::GetBoolArray(BOOL *d, UINT off, UINT n) { (void)off; return fx_vec_xfer(v, ok, d, 1, 0, n, 1, false); }

HRESULT WINAPI VectorView::SetBoolVector(BOOL *d) { return fx_vec_xfer(v, ok, d, 1, 0, 1, v->type ? v->type->cols : 0, true); }
HRESULT WINAPI VectorView::SetIntVector(int *d) { return fx_vec_xfer(v, ok, d, 2, 0, 1, v->type ? v->type->cols : 0, true); }
HRESULT WINAPI VectorView::SetFloatVector(float *d) { return fx_vec_xfer(v, ok, d, 3, 0, 1, v->type ? v->type->cols : 0, true); }
HRESULT WINAPI VectorView::GetBoolVector(BOOL *d) { return fx_vec_xfer(v, ok, d, 1, 0, 1, v->type ? v->type->cols : 0, false); }
HRESULT WINAPI VectorView::GetIntVector(int *d) { return fx_vec_xfer(v, ok, d, 2, 0, 1, v->type ? v->type->cols : 0, false); }
HRESULT WINAPI VectorView::GetFloatVector(float *d) { return fx_vec_xfer(v, ok, d, 3, 0, 1, v->type ? v->type->cols : 0, false); }
HRESULT WINAPI VectorView::SetBoolVectorArray(BOOL *d, UINT off, UINT n) { return fx_vec_xfer(v, ok, d, 1, off, n, v->type ? v->type->cols : 0, true); }
HRESULT WINAPI VectorView::SetIntVectorArray(int *d, UINT off, UINT n) { return fx_vec_xfer(v, ok, d, 2, off, n, v->type ? v->type->cols : 0, true); }
HRESULT WINAPI VectorView::SetFloatVectorArray(float *d, UINT off, UINT n) { return fx_vec_xfer(v, ok, d, 3, off, n, v->type ? v->type->cols : 0, true); }
HRESULT WINAPI VectorView::GetBoolVectorArray(BOOL *d, UINT off, UINT n) { return fx_vec_xfer(v, ok, d, 1, off, n, v->type ? v->type->cols : 0, false); }
HRESULT WINAPI VectorView::GetIntVectorArray(int *d, UINT off, UINT n) { return fx_vec_xfer(v, ok, d, 2, off, n, v->type ? v->type->cols : 0, false); }
HRESULT WINAPI VectorView::GetFloatVectorArray(float *d, UINT off, UINT n) { return fx_vec_xfer(v, ok, d, 3, off, n, v->type ? v->type->cols : 0, false); }

HRESULT WINAPI MatrixView::SetMatrix(float *d) { return fx_matrix_xfer(v, ok, d, 0, 1, true, false); }
HRESULT WINAPI MatrixView::GetMatrix(float *d) { return fx_matrix_xfer(v, ok, d, 0, 1, false, false); }
HRESULT WINAPI MatrixView::SetMatrixArray(float *d, UINT off, UINT n) { return fx_matrix_xfer(v, ok, d, off, n, true, false); }
HRESULT WINAPI MatrixView::GetMatrixArray(float *d, UINT off, UINT n) { return fx_matrix_xfer(v, ok, d, off, n, false, false); }
HRESULT WINAPI MatrixView::SetMatrixTranspose(float *d) { return fx_matrix_xfer(v, ok, d, 0, 1, true, true); }
HRESULT WINAPI MatrixView::GetMatrixTranspose(float *d) { return fx_matrix_xfer(v, ok, d, 0, 1, false, true); }
HRESULT WINAPI MatrixView::SetMatrixTransposeArray(float *d, UINT off, UINT n) { return fx_matrix_xfer(v, ok, d, off, n, true, true); }
HRESULT WINAPI MatrixView::GetMatrixTransposeArray(float *d, UINT off, UINT n) { return fx_matrix_xfer(v, ok, d, off, n, false, true); }

HRESULT WINAPI TT_NOSP StringView::GetString(const char **str)
{
    if (!ok || !v->valid) return E_FAIL;
    if (!str) return E_INVALIDARG;
    const char *s = v->strings.empty() ? d3d10_empty_str() : v->strings[0].c_str();
    if (!s) return E_OUTOFMEMORY;
    return tt_poke_copy(str, &s, sizeof(s)) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI StringView::GetStringArray(const char **strs, UINT off, UINT n)
{
    if (!ok || !v->valid) return E_FAIL;
    if (!strs || (n && (n > SIZE_MAX / sizeof(*strs) || !user_writable(strs, (size_t)n * sizeof(*strs))))) return E_INVALIDARG;
    if (off > v->strings.size() || n > v->strings.size() - off) return E_INVALIDARG;
    if (!n) return S_OK;
    tt::guest_array<const char *, 32> staged(n);
    if (!staged.p) return E_OUTOFMEMORY;
    for (UINT i = 0; i < n; i++) {
        staged.p[i] = v->strings[off + i].c_str();
        if (!staged.p[i]) return E_OUTOFMEMORY;
    }
    return tt_poke_copy(strs, staged.p, (size_t)n * sizeof(*strs)) ? S_OK : E_INVALIDARG;
}
static HRESULT ensure_res_arr(EffectVarImpl *v)
{
    if (!v->resources.empty()) return S_OK;
    UINT want = std::max<UINT>(1u, v->type ? v->type->elements : 1u);
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)want, sizeof(void *), &bytes) || !tt::try_alloc_probe(bytes))
        return E_OUTOFMEMORY;
    v->resources.assign(want, nullptr);
    return S_OK;
}
struct ResStage {
    void **p = nullptr;
    UINT added = 0;
    static void drain(void *x)
    {
        auto *st = static_cast<ResStage *>(x);
        if (!st) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(st, drain);
            while (st->added) {
                void *u = st->p[--st->added];
                st->p[st->added] = nullptr;
                if (u) tt::com_release_safe((tt::IUnknown *)u);
            }
            cont.end();
        }
        delete[] st->p;
        delete st;
    }
};
static WINAPI HRESULT set_res_arr(EffectVarImpl *v, void **in, UINT off, UINT n)
{
    if (v->res_owner) {
        if (off > 0xffffffffu - v->res_index) return E_INVALIDARG;
        off += v->res_index;
        v = v->res_owner;
    }
    if (n && (!in || n > SIZE_MAX / sizeof(*in) || !user_readable(in, (size_t)n * sizeof(*in)))) return E_INVALIDARG;
    HRESULT er = ensure_res_arr(v);
    if (FAILED(er)) return er;
    if (off > v->resources.size() || n > v->resources.size() - off) return E_INVALIDARG;
    if (!n) return S_OK;
    tt::CallRefs refs;
    if (v->owner) { v->owner->AddRef(); refs.hold(static_cast<ID3D10Effect_ *>(v->owner)); }
    auto *st = new (std::nothrow) ResStage();
    if (!st) return E_OUTOFMEMORY;
    st->p = new (std::nothrow) void *[n]();
    if (!st->p) { delete st; return E_OUTOFMEMORY; }
    refs.hold(st, ResStage::drain);
    if (!tt_peek_copy(st->p, in, (size_t)n * sizeof(*in))) return E_INVALIDARG;
    for (UINT i = 0; i < n; i++) {
        if (st->p[i] && !tt_probe_com_slots(st->p[i], { 1, 2 }, false)) return E_INVALIDARG;
    }
    for (UINT i = 0; i < n; i++) {
        void *nv = st->p[i];
        if (nv && !tt::com_addref_safe((tt::IUnknown *)nv)) return E_INVALIDARG;
        st->added = i + 1;
    }
    for (UINT i = 0; i < n; i++) {
        void *ov = v->resources[off + i];
        v->resources[off + i] = st->p[i];
        st->p[i] = ov;
    }
    while (st->added) {
        void *ov = st->p[--st->added];
        st->p[st->added] = nullptr;
        if (ov) tt::com_release_safe((tt::IUnknown *)ov);
    }
    return S_OK;
}
static HRESULT get_res_arr(EffectVarImpl *v, void **out, UINT off, UINT n)
{
    if (v->res_owner) {
        if (off > 0xffffffffu - v->res_index) return E_INVALIDARG;
        off += v->res_index;
        v = v->res_owner;
    }
    if (n && (!out || n > SIZE_MAX / sizeof(*out) || !user_writable(out, (size_t)n * sizeof(*out)))) return E_INVALIDARG;
    HRESULT er = ensure_res_arr(v);
    if (FAILED(er)) return er;
    if (off > v->resources.size() || n > v->resources.size() - off) return E_INVALIDARG;
    if (!n) return S_OK;
    tt::CallRefs refs;
    if (v->owner) { v->owner->AddRef(); refs.hold(static_cast<ID3D10Effect_ *>(v->owner)); }
    auto *got = new (std::nothrow) ResStage();
    if (!got) return E_OUTOFMEMORY;
    got->p = new (std::nothrow) void *[n]();
    if (!got->p) { delete got; return E_OUTOFMEMORY; }
    refs.hold(got, ResStage::drain);
    for (UINT i = 0; i < n; i++) {
        void *rv = v->resources[off + i];
        if (rv && !tt::com_addref_safe((tt::IUnknown *)rv)) return E_FAIL;
        got->p[i] = rv;
        got->added = i + 1;
    }
    if (!tt_poke_copy(out, got->p, (size_t)n * sizeof(*out))) return E_INVALIDARG;
    got->added = 0;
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

static bool find_dxbc_chunk(const BYTE *data, SIZE_T len, const char tag[4], const BYTE **out_ptr, UINT *out_sz)
{
    if (!data || len < 36 || memcmp(data, "DXBC", 4) != 0) return false;
    UINT nchunks = 0;
    memcpy(&nchunks, data + 28, 4);
    if (nchunks > (len - 32u) / 4u) return false;
    for (UINT i = 0; i < nchunks; i++) {
        UINT off = 0, csz = 0;
        memcpy(&off, data + 32u + (size_t)i * 4u, 4);
        if (off > len || len - off < 8) continue;
        memcpy(&csz, data + off + 4, 4);
        if (csz > len - off - 8) continue;
        if (memcmp(data + off, tag, 4) == 0) {
            if (out_ptr) *out_ptr = data + off + 8;
            if (out_sz) *out_sz = csz;
            return true;
        }
    }
    return false;
}
static HRESULT read_sig_elem(const FxBuf &blob, const char tag[4], UINT elem, void *out)
{
    struct SigDesc10 { const char *SemanticName; UINT SemanticIndex, Register, SystemValueType, ComponentType; BYTE Mask, ReadWriteMask; };
    if (!out || !user_writable(out, sizeof(SigDesc10))) return E_INVALIDARG;
    const BYTE *c = nullptr;
    UINT csz = 0;
    if (!find_dxbc_chunk(blob.data(), blob.size(), tag, &c, &csz) || csz < 8) return E_INVALIDARG;
    UINT count = 0;
    memcpy(&count, c, 4);
    if (elem >= count || elem >= (csz - 8u) / 24u) return E_INVALIDARG;
    const BYTE *e = c + 8u + (size_t)elem * 24u;
    UINT noff = 0, sidx = 0, sysv = 0, cty = 0, reg = 0, mask_rw = 0;
    memcpy(&noff, e + 0, 4);
    memcpy(&sidx, e + 4, 4);
    memcpy(&sysv, e + 8, 4);
    memcpy(&cty,  e + 12, 4);
    memcpy(&reg,  e + 16, 4);
    memcpy(&mask_rw, e + 20, 4);
    if (noff >= csz || !memchr(c + noff, 0, csz - noff)) return E_INVALIDARG;
    SigDesc10 sd{};
    sd.SemanticName = (const char *)(c + noff);
    sd.SemanticIndex = sidx;
    sd.Register = reg;
    sd.SystemValueType = (tag[0] == 'O' && sysv >= 64u) ? 0u : sysv;
    sd.ComponentType = cty;
    sd.Mask = (BYTE)(mask_rw & 0xffu);
    sd.ReadWriteMask = (BYTE)((mask_rw >> 8) & 0xffu);
    if (!tt_poke_copy(out, &sd, sizeof(sd))) return E_INVALIDARG;
    return S_OK;
}
static void build_shader_sig_cache(FxShaderEntry &se)
{
    se.input_sig_blob.clear();
    se.rdef_binds.clear();
    se.num_isgn = 0;
    se.num_osgn = 0;
    if (se.blob.empty()) return;
    const BYTE *ic = nullptr, *oc = nullptr, *rc = nullptr;
    UINT icsz = 0, ocsz = 0, rsz = 0;
    if (find_dxbc_chunk(se.blob.data(), se.blob.size(), "ISGN", &ic, &icsz) && icsz >= 8 && icsz <= UINT32_MAX - 44u) {
        memcpy(&se.num_isgn, ic, 4);
        /* Build minimal 1-chunk DXBC container holding only ISGN (matches Win11 IAInputSignatureSize == 88 for 1 entry). */
        UINT total_sz = 36u + 8u + icsz;
        if (se.input_sig_blob.alloc_zero(total_sz)) {
            BYTE *p = se.input_sig_blob.data();
            memcpy(p + 0, "DXBC", 4);
            UINT ver = 1u, nchunks = 1u, off0 = 36u;
            memcpy(p + 20, &ver, 4);
            memcpy(p + 24, &total_sz, 4);
            memcpy(p + 28, &nchunks, 4);
            memcpy(p + 32, &off0, 4);
            memcpy(p + 36, "ISGN", 4);
            memcpy(p + 40, &icsz, 4);
            memcpy(p + 44, ic, icsz);
        }
    }
    if (find_dxbc_chunk(se.blob.data(), se.blob.size(), "OSGN", &oc, &ocsz) && ocsz >= 8) {
        memcpy(&se.num_osgn, oc, 4);
    }
    if (find_dxbc_chunk(se.blob.data(), se.blob.size(), "RDEF", &rc, &rsz) && rsz >= 28) {
        UINT rb_cnt = 0, rb_off = 0;
        memcpy(&rb_cnt, rc + 8, 4);
        memcpy(&rb_off, rc + 12, 4);
        UINT max_rb = rb_off <= rsz ? (rsz - rb_off) / 32u : 0u;
        if (rb_cnt > max_rb) rb_cnt = max_rb;
        for (UINT i = 0; i < rb_cnt; i++) {
            uint64_t eoff = (uint64_t)rb_off + (uint64_t)i * 32u;
            if (eoff > rsz || rsz - eoff < 32u) break;
            if (!tt::try_vec_grow(se.rdef_binds, se.rdef_binds.size() + 1u)) break;
            UINT noff = 0, rtype = 0, bpt = 0, bcnt = 0;
            memcpy(&noff, rc + eoff + 0, 4);
            memcpy(&rtype, rc + eoff + 4, 4);
            memcpy(&bpt, rc + eoff + 20, 4);
            memcpy(&bcnt, rc + eoff + 24, 4);
            if (noff >= rsz) continue;
            size_t nl = 0;
            while (nl < rsz - noff && rc[noff + nl]) nl++;
            std::string bname;
            if (nl && !tt::try_str_reserve(bname, nl)) break;
            if (nl) bname.assign((const char *)(rc + noff), nl);
            se.rdef_binds.push_back({ std::move(bname), rtype, bpt, bcnt });
        }
    }
}

/* Note: Windows d3d10.dll indexes flat effect-level shader and state tables (v->shader_base + idx /
 * v->state_base + idx across the whole effect, verified by Wine d3d10:effect effect.c:4300-4411, 6450-6585). */
HRESULT WINAPI ShaderView::GetInputSignatureElementDesc(UINT idx, UINT elem, void *desc)
{
    if (!ok || !v->valid || !v->owner) return E_FAIL;
    if (v->shader_base == 0xffffffffu) return idx == 0 ? D3DERR_INVALIDCALL_ : E_INVALIDARG;
    uint64_t pos = (uint64_t)v->shader_base + idx;
    if (pos >= v->owner->shaders.size()) return E_INVALIDARG;
    if (v->owner->shaders[(size_t)pos].blob.empty()) return D3DERR_INVALIDCALL_;
    return read_sig_elem(v->owner->shaders[(size_t)pos].blob, "ISGN", elem, desc);
}
HRESULT WINAPI ShaderView::GetOutputSignatureElementDesc(UINT idx, UINT elem, void *desc)
{
    if (!ok || !v->valid || !v->owner) return E_FAIL;
    if (v->shader_base == 0xffffffffu) return idx == 0 ? D3DERR_INVALIDCALL_ : E_INVALIDARG;
    uint64_t pos = (uint64_t)v->shader_base + idx;
    if (pos >= v->owner->shaders.size()) return E_INVALIDARG;
    if (v->owner->shaders[(size_t)pos].blob.empty()) return D3DERR_INVALIDCALL_;
    return read_sig_elem(v->owner->shaders[(size_t)pos].blob, "OSGN", elem, desc);
}
HRESULT WINAPI TT_NOSP ShaderView::GetShaderDesc(UINT idx, D3D10_EFFECT_SHADER_DESC_ *d)
{
    if (!ok || !v->valid || !v->owner) return E_FAIL;
    D3D10_EFFECT_SHADER_DESC_ tmp{};
    if (!d || !tt_poke_copy(d, &tmp, sizeof(tmp))) return E_INVALIDARG;
    if (v->shader_base == 0xffffffffu) {
        if (idx != 0) return E_INVALIDARG;
        tmp.IsInline = TRUE;
        return tt_poke_copy(d, &tmp, sizeof(tmp)) ? S_OK : E_INVALIDARG;
    }
    uint64_t pos = (uint64_t)v->shader_base + idx;
    if (pos >= v->owner->shaders.size()) return E_INVALIDARG;
    const auto &se = v->owner->shaders[(size_t)pos];
    tmp.IsInline = se.is_inline ? TRUE : FALSE;
    if (!se.so_decl.empty()) tmp.SODecl = se.so_decl.c_str();
    if (!se.blob.empty()) {
        tmp.pBytecode = se.blob.data();
        tmp.BytecodeLength = (UINT)se.blob.size();
    }
    if (!se.input_sig_blob.empty()) tmp.pInputSignature = se.input_sig_blob.data();
    tmp.NumInputSignatureEntries = se.num_isgn;
    tmp.NumOutputSignatureEntries = se.num_osgn;
    return tt_poke_copy(d, &tmp, sizeof(tmp)) ? S_OK : E_INVALIDARG;
}
struct D3D10_SO_DECLARATION_ENTRY_ { const char *SemanticName; UINT SemanticIndex; BYTE StartComponent, ComponentCount, OutputSlot; };
static_assert(sizeof(D3D10_SO_DECLARATION_ENTRY_) == (sizeof(void *) == 8 ? 16u : 12u), "D3D10_SO_DECLARATION_ENTRY layout");
/* ConstructGSWithSO's declaration ("[slot:]SEMANTIC[index][.mask]; ..." with "$SKIP" gaps, as fxc
 * writes it) into entries; 'names' owns the strings. false: malformed (the device would refuse it too). */
static bool parse_so_decl(std::string_view decl, std::vector<std::string> &names, std::vector<bool> &skip, std::vector<D3D10_SO_DECLARATION_ENTRY_> &ents)
{
    size_t i = 0;
    while (i <= decl.size()) {
        size_t e = decl.find(';', i);
        if (e == std::string_view::npos) e = decl.size();
        std::string_view t = decl.substr(i, e - i);
        i = e + 1;
        size_t b = t.find_first_not_of(" \t\r\n"), z = t.find_last_not_of(" \t\r\n");
        if (b == std::string_view::npos) continue;
        t = t.substr(b, z - b + 1);
        if (ents.size() >= 64u /* D3D10_SO_SINGLE_BUFFER_COMPONENT_LIMIT */) return false;
        D3D10_SO_DECLARATION_ENTRY_ en{};
        if (t.size() > 2 && t[0] >= '0' && t[0] <= '3' && t[1] == ':') { en.OutputSlot = (BYTE)(t[0] - '0'); t = t.substr(2); }
        size_t dot = t.find('.');
        std::string_view nm_v = t.substr(0, dot), mask = dot == std::string_view::npos ? std::string_view() : t.substr(dot + 1);
        size_t d = nm_v.size();
        while (d > 0 && nm_v[d - 1] >= '0' && nm_v[d - 1] <= '9') d--;
        if (d == 0 || nm_v.size() - d > 9) return false;
        for (size_t k = d; k < nm_v.size(); k++) en.SemanticIndex = en.SemanticIndex * 10u + (UINT)(nm_v[k] - '0');
        std::string nm;
        if (!tt::try_str_reserve(nm, d)) return false;
        nm.assign(nm_v.data(), d);
        bool is_skip = strcasecmp(nm.c_str(), "$SKIP") == 0;
        en.StartComponent = 0;
        en.ComponentCount = 4;
        if (dot != std::string_view::npos) {
            if (mask.empty() || mask.size() > 4) return false;
            static const char xyzw[] = "xyzw", rgba[] = "rgba";
            for (size_t k = 0; k < mask.size(); k++) {
                const char *p = mask[k] ? strchr(xyzw, mask[k]) : nullptr;
                const char *q = mask[k] && !p ? strchr(rgba, mask[k]) : nullptr;
                if (!p && !q) return false;
                int c = p ? (int)(p - xyzw) : (int)(q - rgba);
                if (k == 0) en.StartComponent = (BYTE)c;
                else if (c != en.StartComponent + (int)k) return false;   /* components must be contiguous */
            }
            en.ComponentCount = (BYTE)mask.size();
        }
        if (!tt::try_vec_grow(names, names.size() + 1u) || !tt::try_vec_grow(skip, skip.size() + 1u) || !tt::try_vec_grow(ents, ents.size() + 1u)) return false;
        names.push_back(is_skip ? std::string() : std::move(nm));
        skip.push_back(is_skip);
        ents.push_back(en);
    }
    return !ents.empty();
}
static HRESULT create_shader_entry(tt::IUnknown *dev, FxShaderEntry &se)
{
    if (se.d3d_shader || se.blob.empty()) return S_OK;
    if (!dev) return E_FAIL;
    unsigned create_slot = (se.ty_code == 16) ? 79u : (se.ty_code == 21) ? 80u : 82u;
    void *sh = nullptr;
    HRESULT hr;
    if (se.ty_code == 21 && !se.so_decl.empty()) {   /* ConstructGSWithSO: the GS (or a pass-through VS) streams out */
        std::vector<std::string> names;
        std::vector<bool> skip;
        std::vector<D3D10_SO_DECLARATION_ENTRY_> ents;
        if (!parse_so_decl(std::string_view(se.so_decl.data(), se.so_decl.size()), names, skip, ents)) return E_INVALIDARG;
        UINT stride = 0;
        size_t str_bytes = 0;
        for (size_t k = 0; k < ents.size(); k++) {
            if (ents[k].OutputSlot == 0) stride += ents[k].ComponentCount * 4u;
            if (!skip[k]) {
                if (!tt::checked_add(str_bytes, names[k].size() + 1u, &str_bytes)) return E_OUTOFMEMORY;
            }
        }
        size_t ents_off = sizeof(void *) < alignof(D3D10_SO_DECLARATION_ENTRY_) ? alignof(D3D10_SO_DECLARATION_ENTRY_) : sizeof(void *);
        size_t ents_bytes = 0, total_bytes = 0;
        if (!tt::checked_mul(ents.size(), sizeof(D3D10_SO_DECLARATION_ENTRY_), &ents_bytes) ||
            !tt::checked_add(ents_off, ents_bytes, &total_bytes) ||
            !tt::checked_add(total_bytes, str_bytes, &total_bytes))
            return E_OUTOFMEMORY;
        BYTE *low = (BYTE *)tt_heap_alloc(total_bytes, true);
        if (!low) return E_OUTOFMEMORY;
        tt::UnwindUndo low_undo(low, d3d10_heap_free);
        void **low_sh = (void **)low;
        auto *low_ents = (D3D10_SO_DECLARATION_ENTRY_ *)(low + ents_off);
        char *low_str = (char *)(low + ents_off + ents_bytes);
        for (size_t k = 0; k < ents.size(); k++) {
            low_ents[k] = ents[k];
            if (skip[k]) {
                low_ents[k].SemanticName = nullptr;
            } else {
                memcpy(low_str, names[k].c_str(), names[k].size() + 1u);
                low_ents[k].SemanticName = low_str;
                low_str += names[k].size() + 1u;
            }
        }
        hr = dev_call_r<HRESULT>(dev, 81 /* CreateGeometryShaderWithStreamOutput */,
            (const void *)se.blob.data(), (SIZE_T)se.blob.size(), (const D3D10_SO_DECLARATION_ENTRY_ *)low_ents,
            (UINT)ents.size(), stride, low_sh);
        sh = *low_sh;
        low_undo.end();
        tt_heap_free(low);
    } else {
        LowScratch<void *> low_sh;
        if (!low_sh) return E_OUTOFMEMORY;
        *low_sh.p = nullptr;
        hr = dev_call_r<HRESULT>(dev, create_slot,
            (const void *)se.blob.data(), (SIZE_T)se.blob.size(), low_sh.p);
        sh = *low_sh.p;
    }
    if (FAILED(hr) || !sh) return FAILED(hr) ? hr : E_FAIL;
    void *prev = se.d3d_shader;
    se.d3d_shader = sh;
    if (prev) tt::com_release_safe((tt::IUnknown *)prev);
    return S_OK;
}

static HRESULT get_or_create_shader(EffectVarImpl *v, UINT idx, UINT expect_ty, void **out)
{
    if (!v || !v->valid || !v->owner) return E_FAIL;
    void *nullp = nullptr;
    if (!out || !tt_poke_copy(out, &nullp, sizeof(nullp))) return E_INVALIDARG;
    if (v->shader_base == 0xffffffffu) {
        if (idx != 0) return E_INVALIDARG;
        if (v->type && v->type->ty != expect_ty) return D3DERR_INVALIDCALL_;
        return S_OK;
    }
    EffectImpl *owner = v->owner;
    uint64_t pos = (uint64_t)v->shader_base + idx;
    if (pos >= owner->shaders.size()) return E_INVALIDARG;
    tt::CallRefs refs;
    owner->AddRef();
    refs.hold(static_cast<ID3D10Effect_ *>(owner));
    auto &se = owner->shaders[(size_t)pos];
    if (se.ty_code != expect_ty) return D3DERR_INVALIDCALL_;
    if (!se.d3d_shader) {
        if (se.blob.empty()) return S_OK;
        HRESULT hr = create_shader_entry(owner->dev, se);
        if (FAILED(hr)) return hr;
    }
    void *p = se.d3d_shader;
    if (!p || !tt::com_addref_safe((tt::IUnknown *)p)) return E_FAIL;
    if (!user_writable(out, sizeof(*out)) || !tt_poke_copy(out, &p, sizeof(p))) {
        tt::com_release_safe((tt::IUnknown *)p);
        return E_INVALIDARG;
    }
    return S_OK;
}
HRESULT WINAPI ShaderView::GetVertexShader(UINT idx, void **s) { return ok ? get_or_create_shader(v, idx, 16, s) : E_FAIL; }
HRESULT WINAPI ShaderView::GetGeometryShader(UINT idx, void **s) { return ok ? get_or_create_shader(v, idx, 21, s) : E_FAIL; }
HRESULT WINAPI ShaderView::GetPixelShader(UINT idx, void **s) { return ok ? get_or_create_shader(v, idx, 15, s) : E_FAIL; }

HRESULT WINAPI EffectImpl::Optimize()
{
    if (optimized) return S_OK;
    tt::CallRefs refs;
    AddRef();
    refs.hold(static_cast<ID3D10Effect_ *>(this));
    for (auto &se : shaders) {
        if (!se.d3d_shader && !se.blob.empty() && dev) create_shader_entry(dev, se);
        se.blob.clear();
        se.so_decl.clear();
        se.num_isgn = 0;
        se.num_osgn = 0;
    }
    for (auto *t : all_techs) {
        t->name.clear();
        t->annotations.clear();
    }
    for (auto *p : all_passes) {
        p->name.clear();
        p->annotations.clear();
    }
    for (auto *c : cbuffers) if (c->owner == this) c->annotations.clear();
    for (auto *g : globals) if (g->owner == this) g->annotations.clear();
    optimized = true;
    return S_OK;
}

/* ---- FXLC preshader VM & dynamic assignment evaluation ---- */
static bool eval_fxlc(const EffectImpl *fx, const FxBuf &blob, uint32_t out_regs[16], UINT *out_max)
{
    if (!fx || blob.size() < 36) return false;
    const BYTE *ctab = nullptr, *cli4 = nullptr, *fxlc = nullptr;
    UINT ctab_sz = 0, cli4_sz = 0, fxlc_sz = 0;
    if (!find_dxbc_chunk(blob.data(), blob.size(), "FXLC", &fxlc, &fxlc_sz) || fxlc_sz < 4) return false;
    find_dxbc_chunk(blob.data(), blob.size(), "CTAB", &ctab, &ctab_sz);
    find_dxbc_chunk(blob.data(), blob.size(), "CLI4", &cli4, &cli4_sz);

    std::vector<uint32_t> c_regs, r_regs, l_regs;
    if (!tt::try_vec_grow(c_regs, 256) || !tt::try_vec_grow(r_regs, 256)) return false;
    c_regs.assign(256, 0);
    r_regs.assign(256, 0);
    std::unordered_map<uint64_t, uint32_t> r_regs_hi;
    uint32_t o_regs[64] = {};
    if (cli4 && cli4_sz >= 4) {
        UINT lcnt = 0;
        memcpy(&lcnt, cli4, 4);
        if ((uint64_t)lcnt * 4u <= cli4_sz - 4u && lcnt) {
            if (!tt::try_vec_grow(l_regs, lcnt)) return false;
            l_regs.resize(lcnt);
            memcpy(l_regs.data(), cli4 + 4, (size_t)lcnt * 4u);
        }
    }
    if (ctab && ctab_sz >= 28) {
        UINT nconst = 0, coff = 0;
        memcpy(&nconst, ctab + 12, 4);
        memcpy(&coff, ctab + 16, 4);
        for (UINT i = 0; i < nconst && coff <= ctab_sz; i++) {
            uint64_t eoff = (uint64_t)coff + (uint64_t)i * 20u;
            if (eoff > ctab_sz || ctab_sz - eoff < 20u) break;
            UINT noff = 0;
            uint16_t ridx = 0, rcnt = 0;
            memcpy(&noff, ctab + eoff + 0, 4);
            memcpy(&ridx, ctab + eoff + 6, 2);
            memcpy(&rcnt, ctab + eoff + 8, 2);
            if (!rcnt || noff >= ctab_sz) continue;
            size_t nl = 0;
            while (nl < ctab_sz - noff && ctab[noff + nl]) nl++;
            size_t need = 0;
            if (!tt::checked_mul((size_t)ridx + (size_t)rcnt, (size_t)4u, &need)) return false;
            if (need > c_regs.size()) {
                if (!tt::try_vec_grow(c_regs, need)) return false;
                c_regs.resize(need, 0);
            }
            for (auto *g : fx->globals) {
                if (g->name.size() != nl || (nl && memcmp(g->name.data(), ctab + noff, nl) != 0)) continue;
                size_t avail = 0;
                const BYTE *src = g->storage(&avail);
                if (src && avail) {
                    size_t copy_bytes = std::min<size_t>((size_t)rcnt * 16u, avail);
                    memcpy(c_regs.data() + (size_t)ridx * 4u, src, copy_bytes);
                }
                break;
            }
        }
    }

    auto rd_u32 = [&](UINT ty, uint64_t idx) -> uint32_t {
        if (ty == 1) return idx < l_regs.size() ? l_regs[(size_t)idx] : 0u;
        if (ty == 2) return idx < c_regs.size() ? c_regs[(size_t)idx] : 0u;
        if (ty == 4) return idx < 64u ? o_regs[(size_t)idx] : 0u;
        if (ty == 7) {
            if (idx < r_regs.size()) return r_regs[(size_t)idx];
            auto it = r_regs_hi.find(idx);
            return it != r_regs_hi.end() ? it->second : 0u;
        }
        return 0u;
    };
    auto wr_u32 = [&](UINT ty, uint64_t idx, uint32_t v) -> bool {
        if (ty == 4) {
            if (idx < 64u) o_regs[(size_t)idx] = v;
        } else if (ty == 7) {
            if (idx < r_regs.size()) {
                r_regs[(size_t)idx] = v;
            } else {
                auto it = r_regs_hi.find(idx);
                if (it != r_regs_hi.end()) {
                    it->second = v;
                } else {
                    if (!tt::try_hash_insert_probe(r_regs_hi))
                        return false;
                    r_regs_hi.emplace(idx, v);
                }
            }
        }
        return true;
    };
    auto u2f = [](uint32_t u) -> float { float f; memcpy(&f, &u, 4); return f; };
    auto f2u = [](float f) -> uint32_t { uint32_t u; memcpy(&u, &f, 4); return u; };

    UINT nins = 0;
    memcpy(&nins, fxlc, 4);
    if (nins > (fxlc_sz - 4u) / 8u) return false;
    size_t pos = 4;
    auto pull32 = [&](UINT &v) -> bool {
        if (pos > fxlc_sz || fxlc_sz - pos < 4) return false;
        memcpy(&v, fxlc + pos, 4);
        pos += 4;
        return true;
    };
    UINT max_o = 0;
    struct Opnd { UINT ty = 0; uint64_t idx = 0; };
    for (UINT ins = 0; ins < nins; ins++) {
        UINT tok = 0, nargs = 0;
        if (!pull32(tok) || !pull32(nargs) || nargs > 16u) return false;
        Opnd args[16];
        for (UINT a = 0; a < nargs; a++) {
            UINT is_arr = 0;
            if (!pull32(is_arr)) return false;
            if (is_arr) {
                UINT at = 0, ai = 0, it = 0, ii = 0;
                if (!pull32(at) || !pull32(ai) || !pull32(it) || !pull32(ii)) return false;
                UINT dyn_i = rd_u32(it, ii);
                args[a] = { at, (uint64_t)ai + dyn_i };
            } else {
                UINT t = 0, i = 0;
                if (!pull32(t) || !pull32(i)) return false;
                args[a] = { t, i };
            }
        }
        UINT dis_arr = 0, dst_t = 0, dst_i_raw = 0;
        if (!pull32(dis_arr) || !pull32(dst_t) || !pull32(dst_i_raw)) return false;
        uint64_t dst_i = dst_i_raw;
        if (dis_arr) {
            UINT dit = 0, dii = 0;
            if (!pull32(dit) || !pull32(dii)) return false;
            dst_i += rd_u32(dit, dii);
        }
        UINT op = (tok >> 20) & 0x7ffu;
        bool s0_scalar = (tok & 0x80000000u) != 0;
        UINT comp = tok & 0xffffu;
        if (comp == 0 || comp > 16u) comp = 1u;

        if (op == 0x500 && nargs >= 2) { /* dot */
            float sum = 0.0f;
            for (UINT k = 0; k < comp; k++)
                sum += u2f(rd_u32(args[0].ty, args[0].idx + k)) * u2f(rd_u32(args[1].ty, args[1].idx + k));
            if (!wr_u32(dst_t, dst_i, f2u(sum))) return false;
            if (dst_t == 4 && dst_i < 64u && (UINT)dst_i + 1u > max_o) max_o = (UINT)dst_i + 1u;
            continue;
        }
        if (op == 0x70e && nargs >= 2) { /* fdot (swizzled dot) */
            UINT half = nargs / 2u;
            float sum = 0.0f;
            for (UINT k = 0; k < half; k++)
                sum += u2f(rd_u32(args[k].ty, args[k].idx)) * u2f(rd_u32(args[half + k].ty, args[half + k].idx));
            if (!wr_u32(dst_t, dst_i, f2u(sum))) return false;
            if (dst_t == 4 && dst_i < 64u && (UINT)dst_i + 1u > max_o) max_o = (UINT)dst_i + 1u;
            continue;
        }

        /* Win11 d3d10.dll quirk: inot/floor/ceil/or read lane 0 for all output lanes (effect.c:9081-9427). */
        bool lane0_only = (op == 0x121 || op == 0x139 || op == 0x13a || op == 0x231);
        for (UINT k = 0; k < comp; k++) {
            UINT k0 = (s0_scalar || lane0_only) ? 0u : k;
            UINT k1 = lane0_only ? 0u : k;
            uint32_t a0 = nargs >= 1 ? rd_u32(args[0].ty, args[0].idx + k0) : 0u;
            uint32_t a1 = nargs >= 2 ? rd_u32(args[1].ty, args[1].idx + k1) : 0u;
            uint32_t a2 = nargs >= 3 ? rd_u32(args[2].ty, args[2].idx + k1) : 0u;
            float f0 = u2f(a0), f1 = u2f(a1);
            uint32_t res = 0;
            switch (op) {
            case 0x100: res = a0; break; /* mov */
            case 0x101: res = f2u(-f0); break; /* neg */
            case 0x103: res = f2u(1.0f / f0); break; /* rcp */
            case 0x104: res = f2u(f0 - floorf(f0)); break; /* frc */
            case 0x105: res = f2u(exp2f(f0)); break; /* exp */
            case 0x106: res = f2u(f0 != 0.0f ? log2f(fabsf(f0)) : 0.0f); break; /* log */
            case 0x107: res = f2u(1.0f / sqrtf(f0)); break; /* rsq */
            case 0x108: res = f2u(sinf(f0)); break;
            case 0x109: res = f2u(cosf(f0)); break;
            case 0x10a: res = f2u(asinf(f0)); break;
            case 0x10b: res = f2u(acosf(f0)); break;
            case 0x10c: res = f2u(atanf(f0)); break;
            case 0x112: res = f2u(sqrtf(f0)); break;
            case 0x120: res = 0u - a0; break; /* ineg */
            case 0x121: res = ~a0; break; /* inot */
            case 0x130: res = f2u((float)(int32_t)a0); break; /* itof */
            case 0x131: res = f2u((float)a0); break; /* utof */
            case 0x133:
                res = (f0 >= 2147483648.0f) ? 0x7fffffffu : (f0 <= -2147483648.0f) ? 0x80000000u : (f0 == f0 ? (uint32_t)(int32_t)f0 : 0u);
                break; /* ftoi */
            case 0x137: res = (f0 != 0.0f) ? 0xffffffffu : 0u; break; /* ftob */
            case 0x139: res = f2u(floorf(f0)); break;
            case 0x13a: res = f2u(ceilf(f0)); break;
            case 0x200: res = f2u(f0 < f1 ? f0 : f1); break; /* min */
            case 0x201: res = f2u(f0 > f1 ? f0 : f1); break; /* max */
            case 0x204: res = f2u(f0 + f1); break; /* add */
            case 0x205: res = f2u(f0 * f1); break; /* mul */
            case 0x206: res = f2u(atan2f(f0, f1)); break; /* atan2 */
            case 0x208: res = f2u(f0 / f1); break; /* div */
            case 0x210: res = ((int32_t)a0 < (int32_t)a1) ? 0xffffffffu : 0u; break; /* ilt */
            case 0x211: res = ((int32_t)a0 >= (int32_t)a1) ? 0xffffffffu : 0u; break; /* ige */
            case 0x212: res = (a0 == a1) ? 0xffffffffu : 0u; break; /* ieq */
            case 0x213: res = (a0 != a1) ? 0xffffffffu : 0u; break; /* ine */
            case 0x214: res = (a0 >= a1) ? 0xffffffffu : 0u; break; /* uge */
            case 0x215: res = (a0 < a1) ? 0xffffffffu : 0u; break; /* ult */
            case 0x216: res = a0 + a1; break; /* iadd */
            case 0x219: res = a0 * a1; break; /* imul */
            case 0x21a: res = a1 ? (a0 / a1) : 0xffffffffu; break; /* udiv */
            case 0x21d: res = (uint32_t)((int32_t)a0 < (int32_t)a1 ? (int32_t)a0 : (int32_t)a1); break; /* imin */
            case 0x21e: res = (uint32_t)((int32_t)a0 > (int32_t)a1 ? (int32_t)a0 : (int32_t)a1); break; /* imax */
            case 0x21f: res = a0 < a1 ? a0 : a1; break; /* umin */
            case 0x220: res = a0 > a1 ? a0 : a1; break; /* umax */
            case 0x230: res = a0 & a1; break; /* and */
            case 0x231: res = a0 | a1; break; /* or */
            case 0x233: res = a0 ^ a1; break; /* xor */
            case 0x234: res = a0 << (a1 & 31u); break; /* ishl */
            case 0x235: res = (uint32_t)((int32_t)a0 >> (a1 & 31u)); break; /* ishr */
            case 0x236: res = a0 >> (a1 & 31u); break; /* ushr */
            case 0x301: res = a0 ? a1 : a2; break; /* movc */
            default: res = a0; break;
            }
            if (!wr_u32(dst_t, dst_i + k, res)) return false;
            if (dst_t == 4 && dst_i + k < 64u && (UINT)(dst_i + k) + 1u > max_o) max_o = (UINT)(dst_i + k) + 1u;
        }
    }
    UINT ret_cnt = std::min<UINT>(max_o ? max_o : 1u, 16u);
    memcpy(out_regs, o_regs, ret_cnt * 4u);
    if (out_max) *out_max = ret_cnt;
    return true;
}

static bool eval_dyn_assign(const EffectImpl *fx, const FxDynAssign &da, uint32_t out[4], UINT *out_cnt)
{
    if (da.aty == 6) {
        uint32_t regs[16] = {};
        UINT cnt = 0;
        if (!eval_fxlc(fx, da.expr_blob, regs, &cnt)) return false;
        UINT n = std::min<UINT>(cnt, 4u);
        memcpy(out, regs, n * 4u);
        if (out_cnt) *out_cnt = n;
        return true;
    }
    if ((da.aty == 2 || da.aty == 3) && da.var && da.var->type) {
        size_t avail = 0;
        const BYTE *base = da.var->storage(&avail);
        if (!base) return false;
        if (da.aty == 3 && da.dword_off >= avail / 4u) return false;
        size_t boff = (da.aty == 3) ? (size_t)da.dword_off * 4u : 0u;
        if (boff >= avail) return false;
        UINT cols = std::max<UINT>(1u, std::min<UINT>(4u, da.var->type->cols));
        if (da.aty == 3 && da.var->type->cls == 0) cols = 1u;
        UINT n = std::min<UINT>(cols, (UINT)((avail - boff) / 4u));
        if (!n) return false;
        memcpy(out, base + boff, n * 4u);
        if (out_cnt) *out_cnt = n;
        return true;
    }
    return false;
}

static UINT eval_idx_expr(const EffectImpl *fx, const EffectVarImpl *v, const FxBuf &expr_blob, UINT fallback)
{
    uint32_t regs[16] = {};
    UINT cnt = 0;
    if (!eval_fxlc(fx, expr_blob, regs, &cnt)) return fallback;
    int32_t idx = (int32_t)regs[0];
    UINT limit = (v && v->type) ? std::max<UINT>(1u, v->type->elements) : 1u;
    if (idx < 0 || (UINT)idx >= limit) return 0u;
    return (UINT)idx;
}

static void apply_blend_dyn(const EffectImpl *fx, size_t pos, D3D10_BLEND_DESC1_ &bd)
{
    if (pos >= fx->blend_dyn.size() || fx->blend_dyn[pos].empty()) return;
    for (const auto &da : fx->blend_dyn[pos]) {
        uint32_t vals[4] = {};
        UINT cnt = 0;
        if (!eval_dyn_assign(fx, da, vals, &cnt) || !cnt) continue;
        UINT cval = vals[0];
        if (da.prop == 0x24) bd.AlphaToCoverageEnable = (BOOL)cval;
        else if (!fx->is_fx41 && da.prop >= 0x26 && da.prop <= 0x2b) {
            for (int j = 0; j < 8; j++) {
                auto &rt = bd.RenderTarget[j];
                switch (da.prop) {
                case 0x26: rt.SrcBlend = cval; break;
                case 0x27: rt.DestBlend = cval; break;
                case 0x28: rt.BlendOp = cval; break;
                case 0x29: rt.SrcBlendAlpha = cval; break;
                case 0x2a: rt.DestBlendAlpha = cval; break;
                case 0x2b: rt.BlendOpAlpha = cval; break;
                }
            }
        } else if (da.aidx < 8) {
            auto &rt = bd.RenderTarget[da.aidx];
            switch (da.prop) {
            case 0x25: rt.BlendEnable = (BOOL)cval; break;
            case 0x26: rt.SrcBlend = cval; break;
            case 0x27: rt.DestBlend = cval; break;
            case 0x28: rt.BlendOp = cval; break;
            case 0x29: rt.SrcBlendAlpha = cval; break;
            case 0x2a: rt.DestBlendAlpha = cval; break;
            case 0x2b: rt.BlendOpAlpha = cval; break;
            case 0x2c: rt.RenderTargetWriteMask = (BYTE)(cval & 0xffu); break;
            default: break;
            }
        }
    }
}
static void apply_ds_dyn(const EffectImpl *fx, size_t pos, D3D10_DEPTH_STENCIL_DESC_ &ds)
{
    if (pos >= fx->ds_dyn.size() || fx->ds_dyn[pos].empty()) return;
    for (const auto &da : fx->ds_dyn[pos]) {
        uint32_t vals[4] = {};
        UINT cnt = 0;
        if (!eval_dyn_assign(fx, da, vals, &cnt) || !cnt) continue;
        UINT cval = vals[0];
        switch (da.prop) {
        case 0x16: ds.DepthEnable = (BOOL)cval; break;
        case 0x17: ds.DepthWriteMask = cval; break;
        case 0x18: ds.DepthFunc = cval; break;
        case 0x19: ds.StencilEnable = (BOOL)cval; break;
        case 0x1a: ds.StencilReadMask = (BYTE)(cval & 0xffu); break;
        case 0x1b: ds.StencilWriteMask = (BYTE)(cval & 0xffu); break;
        case 0x1c: ds.FrontFace.StencilFailOp = cval; break;
        case 0x1d: ds.FrontFace.StencilDepthFailOp = cval; break;
        case 0x1e: ds.FrontFace.StencilPassOp = cval; break;
        case 0x1f: ds.FrontFace.StencilFunc = cval; break;
        case 0x20: ds.BackFace.StencilFailOp = cval; break;
        case 0x21: ds.BackFace.StencilDepthFailOp = cval; break;
        case 0x22: ds.BackFace.StencilPassOp = cval; break;
        case 0x23: ds.BackFace.StencilFunc = cval; break;
        default: break;
        }
    }
}
static void apply_rs_dyn(const EffectImpl *fx, size_t pos, D3D10_RASTERIZER_DESC_ &rs)
{
    if (pos >= fx->rs_dyn.size() || fx->rs_dyn[pos].empty()) return;
    for (const auto &da : fx->rs_dyn[pos]) {
        uint32_t vals[4] = {};
        UINT cnt = 0;
        if (!eval_dyn_assign(fx, da, vals, &cnt) || !cnt) continue;
        UINT cval = vals[0];
        float fval = 0.0f; memcpy(&fval, &cval, 4);
        switch (da.prop) {
        case 0x0c: rs.FillMode = cval; break;
        case 0x0d: rs.CullMode = cval; break;
        case 0x0e: rs.FrontCounterClockwise = (BOOL)cval; break;
        case 0x0f: rs.DepthBias = (INT)cval; break;
        case 0x10: rs.DepthBiasClamp = fval; break;
        case 0x11: rs.SlopeScaledDepthBias = fval; break;
        case 0x12: rs.DepthClipEnable = (BOOL)cval; break;
        case 0x13: rs.ScissorEnable = (BOOL)cval; break;
        case 0x14: rs.MultisampleEnable = (BOOL)cval; break;
        case 0x15: rs.AntialiasedLineEnable = (BOOL)cval; break;
        default: break;
        }
    }
}
static WINAPI __attribute__((noinline)) void apply_rs_dyn_ms(const EffectImpl *fx, size_t pos, D3D10_RASTERIZER_DESC_ &rs)
{
    apply_rs_dyn(fx, pos, rs);
}
static void apply_sampler_dyn(const EffectImpl *fx, size_t pos, D3D10_SAMPLER_DESC_ &ss)
{
    if (pos >= fx->sampler_dyn.size() || fx->sampler_dyn[pos].empty()) return;
    for (const auto &da : fx->sampler_dyn[pos]) {
        uint32_t vals[4] = {};
        UINT cnt = 0;
        if (!eval_dyn_assign(fx, da, vals, &cnt) || !cnt) continue;
        UINT cval = vals[0];
        float fval = 0.0f; memcpy(&fval, &cval, 4);
        switch (da.prop) {
        case 0x2d: ss.Filter = cval; break;
        case 0x2e: ss.AddressU = cval; break;
        case 0x2f: ss.AddressV = cval; break;
        case 0x30: ss.AddressW = cval; break;
        case 0x31: ss.MipLODBias = fval; break;
        case 0x32: ss.MaxAnisotropy = cval; break;
        case 0x33: ss.ComparisonFunc = cval; break;
        case 0x34: for (UINT j = 0; j < 4; j++) memcpy(&ss.BorderColor[j], &vals[j < cnt ? j : 0], 4); break;
        case 0x35: ss.MinLOD = fval; break;
        case 0x36: ss.MaxLOD = fval; break;
        default: break;
        }
    }
}

static WINAPI __attribute__((noinline)) void apply_sampler_dyn_ms(const EffectImpl *fx, size_t pos, D3D10_SAMPLER_DESC_ &ss)
{
    apply_sampler_dyn(fx, pos, ss);
}

HRESULT WINAPI BlendView::GetBackingStore(UINT idx, void *out)
{
    if (!ok || !v->valid || !v->owner) return E_FAIL;
    if (!out) return E_INVALIDARG;
    uint64_t pos64 = (uint64_t)v->state_base + idx;
    if (pos64 >= v->owner->blend_descs.size()) return E_INVALIDARG;
    size_t pos = (size_t)pos64;
    D3D10_BLEND_DESC1_ src = v->owner->blend_descs[pos];
    apply_blend_dyn(v->owner, pos, src);
    D3D10_BLEND_DESC_ dst{};
    dst.AlphaToCoverageEnable = src.AlphaToCoverageEnable;
    for (int i = 0; i < 8; i++) {
        dst.BlendEnable[i] = src.RenderTarget[i].BlendEnable;
        dst.RenderTargetWriteMask[i] = src.RenderTarget[i].RenderTargetWriteMask;
    }
    dst.SrcBlend = src.RenderTarget[0].SrcBlend;
    dst.DestBlend = src.RenderTarget[0].DestBlend;
    dst.BlendOp = src.RenderTarget[0].BlendOp;
    dst.SrcBlendAlpha = src.RenderTarget[0].SrcBlendAlpha;
    dst.DestBlendAlpha = src.RenderTarget[0].DestBlendAlpha;
    dst.BlendOpAlpha = src.RenderTarget[0].BlendOpAlpha;
    return tt_probe_poke_copy(out, &dst, sizeof(dst)) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI BlendView::GetBlendState(UINT idx, void **out)
{
    if (!ok || !v->valid || !v->owner) return E_FAIL;
    if (!out || !tt_poke(out, (void *)nullptr)) return E_INVALIDARG;
    EffectImpl *owner = v->owner;
    uint64_t pos64 = (uint64_t)v->state_base + idx;
    if (pos64 >= owner->blend_descs.size()) return E_INVALIDARG;
    size_t pos = (size_t)pos64;
    if (owner->d3d_blend_states.size() <= pos) {
        if (!tt::try_vec_grow(owner->d3d_blend_states, owner->blend_descs.size())) return E_OUTOFMEMORY;
        owner->d3d_blend_states.resize(owner->blend_descs.size(), nullptr);
    }
    tt::CallRefs refs;
    owner->AddRef();
    refs.hold(static_cast<ID3D10Effect_ *>(owner));
    D3D10_BLEND_DESC1_ cur = owner->blend_descs[pos];
    bool has_dyn = pos < owner->blend_dyn.size() && !owner->blend_dyn[pos].empty();
    if (has_dyn) {
        apply_blend_dyn(owner, pos, cur);
        bool changed = memcmp(&cur, &owner->blend_descs[pos], sizeof(cur)) != 0;
        owner->blend_descs[pos] = cur;
        if (changed && owner->d3d_blend_states[pos]) {
            void *old = owner->d3d_blend_states[pos];
            owner->d3d_blend_states[pos] = nullptr;
            tt::com_release_safe((tt::IUnknown *)old);
        }
    }
    if (!owner->d3d_blend_states[pos]) {
        if (!owner->dev) return E_FAIL;
        struct BlendScratch { D3D10_BLEND_DESC1_ d1; D3D10_BLEND_DESC_ d0; void *bs; };
        LowScratch<BlendScratch> ls;
        if (!ls) return E_OUTOFMEMORY;
        tt::IUnknown *dev1 = nullptr;
        HRESULT hr = E_FAIL;
        HRESULT qhr = E_NOINTERFACE;
        if (owner->is_fx41 && tt_probe_com_slots(owner->dev, { 0 }, false)) {
            LowScratch<QiScratch> qs;
            if (qs) {
                qs->iid = IID_ID3D10Device1_;
                qs->out = nullptr;
                { tt::AppCall app; qhr = owner->dev->QueryInterface(qs->iid, &qs->out); }
                dev1 = static_cast<tt::IUnknown *>(qs->out);
            }
        }
        if (SUCCEEDED(qhr) && dev1) {
            refs.hold(dev1, d3d10_release_guest_unk);
            ls->d1 = cur;
            ls->bs = nullptr;
            hr = dev_call_r<HRESULT>(dev1, 99 /* CreateBlendState1 */, (const void *)&ls->d1, &ls->bs);
            refs.undo(dev1);
        } else {
            GetBackingStore(idx, &ls->d0);
            ls->bs = nullptr;
            hr = dev_call_r<HRESULT>(owner->dev, 83 /* CreateBlendState */, (const void *)&ls->d0, &ls->bs);
        }
        void *bs = ls->bs;
        if (FAILED(hr) || !bs) return FAILED(hr) ? hr : E_FAIL;
        void *prev = owner->d3d_blend_states[pos];
        owner->d3d_blend_states[pos] = bs;
        if (prev) tt::com_release_safe((tt::IUnknown *)prev);
    }
    void *p = owner->d3d_blend_states[pos];
    if (!p || !tt::com_addref_safe((tt::IUnknown *)p)) return E_FAIL;
    if (!user_writable(out, sizeof(*out)) || !tt_poke_copy(out, &p, sizeof(p))) {
        tt::com_release_safe((tt::IUnknown *)p);
        return E_INVALIDARG;
    }
    return S_OK;
}
template <class Desc, class ApplyFn>
static HRESULT get_simple_state(EffectVarImpl *v, UINT idx, std::vector<Desc> &descs,
                                const std::vector<std::vector<FxDynAssign>> &dyns, ApplyFn apply_fn,
                                std::vector<void *> &cache, unsigned slot, void **out)
{
    if (!v || !v->valid || !v->owner) return E_FAIL;
    void *nullp = nullptr;
    if (!out || !tt_probe_poke_copy(out, &nullp, sizeof(nullp))) return E_INVALIDARG;
    EffectImpl *owner = v->owner;
    uint64_t pos64 = (uint64_t)v->state_base + idx;
    if (pos64 >= descs.size()) return E_INVALIDARG;
    size_t pos = (size_t)pos64;
    if (cache.size() <= pos) {
        if (!tt::try_vec_grow(cache, descs.size())) return E_OUTOFMEMORY;
        cache.resize(descs.size(), nullptr);
    }
    tt::CallRefs refs;
    owner->AddRef();
    refs.hold(static_cast<ID3D10Effect_ *>(owner));
    if (pos < dyns.size() && !dyns[pos].empty()) {
        Desc cur = descs[pos];
        apply_fn(owner, pos, cur);
        bool changed = memcmp(&cur, &descs[pos], sizeof(cur)) != 0;
        descs[pos] = cur;
        if (changed && cache[pos]) {
            void *old = cache[pos];
            cache[pos] = nullptr;
            tt::com_release_safe((tt::IUnknown *)old);
        }
    }
    if (!cache[pos]) {
        if (!owner->dev) return E_FAIL;
        struct StateScratch { Desc d; void *obj; };
        LowScratch<StateScratch> ls;
        if (!ls) return E_OUTOFMEMORY;
        ls->d = descs[pos];
        ls->obj = nullptr;
        HRESULT hr = dev_call_r<HRESULT>(owner->dev, slot, (const void *)&ls->d, &ls->obj);
        void *obj = ls->obj;
        if (FAILED(hr) || !obj) return FAILED(hr) ? hr : E_FAIL;
        void *prev = cache[pos];
        cache[pos] = obj;
        if (prev) tt::com_release_safe((tt::IUnknown *)prev);
    }
    void *p = cache[pos];
    if (!p || !tt::com_addref_safe((tt::IUnknown *)p)) return E_FAIL;
    if (!tt_probe_poke_copy(out, &p, sizeof(p))) {
        tt::com_release_safe((tt::IUnknown *)p);
        return E_INVALIDARG;
    }
    return S_OK;
}
HRESULT WINAPI DsView::GetBackingStore(UINT idx, void *out)
{
    if (!ok || !v->valid || !v->owner) return E_FAIL;
    if (!out) return E_INVALIDARG;
    uint64_t pos64 = (uint64_t)v->state_base + idx;
    if (pos64 >= v->owner->ds_descs.size()) return E_INVALIDARG;
    size_t pos = (size_t)pos64;
    D3D10_DEPTH_STENCIL_DESC_ ds = v->owner->ds_descs[pos];
    apply_ds_dyn(v->owner, pos, ds);
    return tt_probe_poke_copy(out, &ds, sizeof(ds)) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI DsView::GetDepthStencilState(UINT idx, void **out)
{
    return ok ? get_simple_state(v, idx, v->owner->ds_descs, v->owner->ds_dyn, apply_ds_dyn, v->owner->d3d_ds_states, 84, out) : E_FAIL;
}
HRESULT WINAPI TT_NOSP RsView::GetBackingStore(UINT idx, void *out)
{
    if (!ok || !v->valid || !v->owner) return E_FAIL;
    if (!out) return E_INVALIDARG;
    uint64_t pos64 = (uint64_t)v->state_base + idx;
    if (pos64 >= v->owner->rs_descs.size()) return E_INVALIDARG;
    size_t pos = (size_t)pos64;
    D3D10_RASTERIZER_DESC_ rs = v->owner->rs_descs[pos];
    if (__builtin_expect(pos < v->owner->rs_dyn.size() && !v->owner->rs_dyn[pos].empty(), 0))
        apply_rs_dyn_ms(v->owner, pos, rs);
    return tt_probe_poke_copy(out, &rs, sizeof(rs)) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI RsView::GetRasterizerState(UINT idx, void **out)
{
    return ok ? get_simple_state(v, idx, v->owner->rs_descs, v->owner->rs_dyn, apply_rs_dyn, v->owner->d3d_rs_states, 85, out) : E_FAIL;
}
HRESULT WINAPI TT_NOSP SamplerView::GetBackingStore(UINT idx, void *out)
{
    if (!ok || !v->valid || !v->owner) return E_FAIL;
    if (!out) return E_INVALIDARG;
    uint64_t pos64 = (uint64_t)v->state_base + idx;
    if (pos64 >= v->owner->sampler_descs.size()) return E_INVALIDARG;
    size_t pos = (size_t)pos64;
    D3D10_SAMPLER_DESC_ ss = v->owner->sampler_descs[pos];
    if (__builtin_expect(pos < v->owner->sampler_dyn.size() && !v->owner->sampler_dyn[pos].empty(), 0))
        apply_sampler_dyn_ms(v->owner, pos, ss);
    return tt_probe_poke_copy(out, &ss, sizeof(ss)) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI SamplerView::GetSampler(UINT idx, void **out)
{
    return ok ? get_simple_state(v, idx, v->owner->sampler_descs, v->owner->sampler_dyn, apply_sampler_dyn, v->owner->d3d_sampler_states, 86, out) : E_FAIL;
}
HRESULT WINAPI EffectPassImpl::GetDesc(D3D10_PASS_DESC_ *d)
{
    if (!valid) return E_FAIL;
    if (!d) return E_INVALIDARG;
    D3D10_PASS_DESC_ tmp{};
    tmp.Name = name.empty() ? nullptr : name.c_str();
    tmp.Annotations = (UINT)annotations.size();
    eval_numeric(tmp.StencilRef, tmp.SampleMask, tmp.BlendFactor);
    if (shader_var[0] && shader_var[0]->owner && shader_var[0]->shader_base != 0xffffffffu) {
        auto *so = shader_var[0]->owner;
        uint64_t pos = (uint64_t)shader_var[0]->shader_base + cur_shader_idx(0);
        if (pos < so->shaders.size() && !so->shaders[(size_t)pos].input_sig_blob.empty()) {
            const auto &sb = so->shaders[(size_t)pos].input_sig_blob;
            tmp.pIAInputSignature = (BYTE *)sb.data();
            tmp.IAInputSignatureSize = sb.size();
        }
    }
    return tt_poke_copy(d, &tmp, sizeof(tmp)) ? S_OK : E_INVALIDARG;
}
/* Set*() only writes the cbuffer's backing store; Apply copies it to the GPU buffer once per change.
 * A constant buffer updates only whole (no box), so an app buffer (SetConstantBuffer) larger than the
 * backing store or not USAGE_DEFAULT is left alone instead of over-reading. */
static void upload_cb(tt::IUnknown *dev, EffectVarImpl *cb, void *buf)
{
    if (cb->user_managed || !cb->dirty) return;
    LowScratch<D3D10_BUFFER_DESC_> bd;
    if (!bd) return;
    dev_call((tt::IUnknown *)buf, 12 /* ID3D10Buffer::GetDesc */, bd.p);
    if (bd->Usage != 0 /* DEFAULT */ || bd->ByteWidth > cb->data.size()) return;
    dev_call(dev, 34 /* UpdateSubresource */, buf, 0u, (const void *)nullptr, (const void *)cb->data.data(), 0u, 0u);
    cb->dirty = false;
}
HRESULT WINAPI EffectPassImpl::ComputeStateBlockMask(void *m)
{
    if (!valid) return E_FAIL;
    if (!m || !user_writable(m, sizeof(D3D10_STATE_BLOCK_MASK_))) return E_INVALIDARG;
    D3D10_STATE_BLOCK_MASK_ local_mask;
    if (!tt_peek_copy(&local_mask, m, sizeof(local_mask))) return E_INVALIDARG;
    D3D10_STATE_BLOCK_MASK_ *mask = &local_mask;
    static constexpr UINT cb_dst[3]  = { 8, 12, 16 };
    static constexpr UINT srv_dst[3] = { 7, 11, 15 };
    static constexpr UINT smp_dst[3] = { 6, 10, 14 };
    if (has_shader[0]) mask->VS = 1;
    if (has_shader[1]) mask->GS = 1;
    if (has_shader[2]) mask->PS = 1;
    for (int st = 0; st < 3; st++) {
        if (!has_shader[st] || !owner || !shader_var[st] || !shader_var[st]->owner || shader_var[st]->shader_base == 0xffffffffu) continue;
        auto *so = shader_var[st]->owner;
        uint64_t spos = (uint64_t)shader_var[st]->shader_base + cur_shader_idx(st);
        if (spos >= so->shaders.size()) continue;
        const auto &binds = so->shaders[(size_t)spos].rdef_binds;
        const std::vector<EffectVarImpl *> *ptargets =
            (so != owner && so == owner->pool_fx && spos < owner->pool_shader_targets.size())
            ? &owner->pool_shader_targets[(size_t)spos] : nullptr;
        for (size_t bi = 0; bi < binds.size(); bi++) {
            const auto &rb = binds[bi];
            EffectVarImpl *tgt = (so == owner) ? rb.target
                               : (ptargets && bi < ptargets->size()) ? (*ptargets)[bi] : nullptr;
            if (!tgt) continue;
            if (rb.rtype == 0 && rb.bpt < 14u)
                mask_capture_local(mask, cb_dst[st], rb.bpt, 1u, true);
            else if (rb.rtype == 1 && rb.bpt < 128u)
                mask_capture_local(mask, srv_dst[st], rb.bpt, 1u, true);
            else if (rb.rtype == 2 && rb.bpt < 128u)
                mask_capture_local(mask, srv_dst[st], rb.bpt, std::min<UINT>(rb.bcnt ? rb.bcnt : 1u, 128u - rb.bpt), true);
            else if (rb.rtype == 3 && rb.bpt < 16u)
                mask_capture_local(mask, smp_dst[st], rb.bpt, std::min<UINT>(rb.bcnt ? rb.bcnt : 1u, 16u - rb.bpt), true);
        }
    }
    if (has_blend || has_blend_factor || has_sample_mask) mask->OMBlendState = 1;
    if (has_ds || has_stencil_ref) mask->OMDepthStencilState = 1;
    if (has_rs) mask->RSRasterizerState = 1;
    if (!tt_poke_copy(m, &local_mask, sizeof(local_mask))) return E_INVALIDARG;
    return S_OK;
}
#ifndef __x86_64__
HRESULT __attribute__((noinline)) EffectPassImpl::apply_heap_scratch(tt::CallRefs &refs)
{
    ApplyScratch *p = apply_scratch.exchange(nullptr, std::memory_order_acq_rel);
    if (!p) p = (ApplyScratch *)tt_heap_alloc(sizeof(ApplyScratch), false);
    if (!p) return E_OUTOFMEMORY;
    tt::UnwindUndo undo(p, d3d10_heap_free);
    HRESULT hr = apply_body(p, refs);
    undo.end();
    ApplyScratch *expected = nullptr;
    if (!apply_scratch.compare_exchange_strong(expected, p, std::memory_order_acq_rel, std::memory_order_relaxed))
        tt_heap_free(p);
    return hr;
}
#endif
HRESULT WINAPI EffectPassImpl::Apply(UINT)
{
    if (!valid) return E_FAIL;
    if (!owner || !owner->dev) return S_OK;
    tt::CallRefs refs;
    owner->AddRef();
    refs.hold(static_cast<ID3D10Effect_ *>(owner));
    ApplyScratch as_local;
#ifndef __x86_64__
    uintptr_t a = (uintptr_t)&as_local, end = 0;
    if (__builtin_add_overflow(a, (uintptr_t)(sizeof(as_local) - 1u), &end) || end > tt_probe_user_max())
        return apply_heap_scratch(refs);
#endif
    return apply_body(&as_local, refs);
}
HRESULT EffectPassImpl::apply_body(ApplyScratch *as, tt::CallRefs &refs)
{
    static constexpr unsigned set_slots[3] = { 7 /* VSSetShader */, 17 /* GSSetShader */, 5 /* PSSetShader */ };
    static constexpr unsigned set_smp[3] = { 20, 23, 6 };
    static constexpr unsigned set_srv[3] = { 19, 22, 4 };
    static constexpr unsigned set_cb[3]  = { 3, 16, 10 };
    static constexpr UINT expect_tys[3] = { 16, 21, 15 };
    for (int st = 0; st < 3; st++) {
        if (!has_shader[st]) continue;
        UINT sidx = cur_shader_idx(st);
        void *sh = nullptr;
        if (shader_var[st])
            get_or_create_shader(shader_var[st], sidx, expect_tys[st], &sh);
        if (sh) refs.hold(sh, d3d10_release_guest_unk);
        dev_call(owner->dev, set_slots[st], sh);
        if (sh) refs.undo(sh);
        if (!shader_var[st] || !shader_var[st]->owner || shader_var[st]->shader_base == 0xffffffffu) continue;
        auto *so = shader_var[st]->owner;
        uint64_t spos = (uint64_t)shader_var[st]->shader_base + sidx;
        if (spos >= so->shaders.size()) continue;
        const auto &binds = so->shaders[(size_t)spos].rdef_binds;
        const std::vector<EffectVarImpl *> *ptargets =
            (so != owner && so == owner->pool_fx && spos < owner->pool_shader_targets.size())
            ? &owner->pool_shader_targets[(size_t)spos] : nullptr;
        for (size_t bi = 0; bi < binds.size(); bi++) {
            const auto &rb = binds[bi];
            EffectVarImpl *tgt = (so == owner) ? rb.target
                               : (ptargets && bi < ptargets->size()) ? (*ptargets)[bi] : nullptr;
            if (!tgt) continue;
            if (rb.rtype == 0 && rb.bpt < 14u) { /* CBUFFER */
                void *buf = nullptr;
                if (SUCCEEDED(tgt->cb_v.GetConstantBuffer(&buf)) && buf) {
                    refs.hold(buf, d3d10_release_guest_unk);
                    upload_cb(owner->dev, tgt, buf);
                    as->objs[0] = buf;
                    dev_call(owner->dev, set_cb[st], rb.bpt, 1u, &as->objs[0]);
                    refs.undo(buf);
                }
            } else if (rb.rtype == 1 && rb.bpt < 128u) { /* TBUFFER */
                void *srv = nullptr;
                if (SUCCEEDED(tgt->cb_v.GetTextureBuffer(&srv)) && srv) {
                    refs.hold(srv, d3d10_release_guest_unk);
                    as->objs[0] = srv;
                    dev_call(owner->dev, set_srv[st], rb.bpt, 1u, &as->objs[0]);
                    refs.undo(srv);
                }
            } else if (rb.rtype == 2 && rb.bpt < 128u) { /* TEXTURE */
                UINT cnt = std::min<UINT>(rb.bcnt ? rb.bcnt : 1u, 128u - rb.bpt);
                memset(as->objs, 0, (size_t)cnt * sizeof(void *));
                for (UINT k = 0; k < cnt && k < tgt->resources.size(); k++) as->objs[k] = tgt->resources[k];
                dev_call(owner->dev, set_srv[st], rb.bpt, cnt, as->objs);
            } else if (rb.rtype == 3 && rb.bpt < 16u) { /* SAMPLER */
                UINT cnt = std::min<UINT>(rb.bcnt ? rb.bcnt : 1u, 16u - rb.bpt);
                memset(as->objs, 0, (size_t)cnt * sizeof(void *));
                for (UINT k = 0; k < cnt; k++) {
                    tgt->samp_v.GetSampler(k, &as->objs[k]);
                    if (as->objs[k]) refs.hold(as->objs[k], d3d10_release_guest_unk);
                }
                dev_call(owner->dev, set_smp[st], rb.bpt, cnt, as->objs);
                for (UINT k = cnt; k--;) if (as->objs[k]) refs.undo(as->objs[k]);
            }
        }
    }
    UINT cur_sref = 0, cur_smask = 0;
    float cur_bf[4] = {};
    eval_numeric(cur_sref, cur_smask, cur_bf);
    if (has_blend || has_blend_factor || has_sample_mask) {
        void *bs = nullptr;
        UINT bidx = blend_idx_expr.empty() ? blend_idx : eval_idx_expr(owner, blend_var, blend_idx_expr, blend_idx);
        if (blend_var) blend_var->blend_v.GetBlendState(bidx, &bs);
        if (bs) refs.hold(bs, d3d10_release_guest_unk);
        memcpy(as->bf, cur_bf, sizeof(cur_bf));
        dev_call(owner->dev, 25 /* OMSetBlendState */, bs, (const float *)as->bf, has_sample_mask ? cur_smask : 0xffffffffu);
        if (bs) refs.undo(bs);
    }
    if (has_ds || has_stencil_ref) {
        void *ds = nullptr;
        UINT didx = ds_idx_expr.empty() ? ds_idx : eval_idx_expr(owner, ds_var, ds_idx_expr, ds_idx);
        if (ds_var) ds_var->ds_v.GetDepthStencilState(didx, &ds);
        if (ds) refs.hold(ds, d3d10_release_guest_unk);
        dev_call(owner->dev, 26 /* OMSetDepthStencilState */, ds, cur_sref);
        if (ds) refs.undo(ds);
    }
    if (has_rs) {
        void *rs = nullptr;
        UINT ridx = rs_idx_expr.empty() ? rs_idx : eval_idx_expr(owner, rs_var, rs_idx_expr, rs_idx);
        if (rs_var) rs_var->rs_v.GetRasterizerState(ridx, &rs);
        if (rs) refs.hold(rs, d3d10_release_guest_unk);
        dev_call(owner->dev, 29 /* RSSetState */, rs);
        if (rs) refs.undo(rs);
    }
    return S_OK;
}

/* ---- FX10 binary parser ---- */
static inline bool try_copy_str(FxStr &dst, const FxStr &src) noexcept
{
    return dst.assign(src);
}

template <class V, class T>
static inline bool fx_push(V &v, T &&val) noexcept
{
    if (!tt::try_vec_grow(v, v.size() + 1u)) return false;
    v.push_back(std::forward<T>(val));
    return true;
}

static EffectTypeImpl *try_clone_type(const EffectTypeImpl &src) noexcept
{
    auto *et = new (std::nothrow) EffectTypeImpl();
    if (!et) return nullptr;
    et->valid = src.valid;
    et->has_data = src.has_data;
    et->cls = src.cls;
    et->ty = src.ty;
    et->raw_obj_type = src.raw_obj_type;
    et->elements = src.elements;
    et->rows = src.rows;
    et->cols = src.cols;
    et->packed_size = src.packed_size;
    et->unpacked_size = src.unpacked_size;
    et->stride = src.stride;
    if (!try_copy_str(et->type_name, src.type_name)) { delete et; return nullptr; }
    if (!src.members.empty()) {
        if (!tt::try_vec_grow(et->members, src.members.size())) { delete et; return nullptr; }
        for (const auto &m : src.members) {
            TypeMember tm;
            tm.offset = m.offset;
            tm.type = m.type;
            if (!try_copy_str(tm.name, m.name) || !try_copy_str(tm.semantic, m.semantic)) {
                delete et;
                return nullptr;
            }
            et->members.push_back(std::move(tm));
        }
    }
    return et;
}

struct FxParseState {
    std::unordered_map<UINT, EffectTypeImpl *> types; /* off -> nullptr (active on DFS stack) or parsed type */
    bool oom = false;
    bool cyclic = false;
};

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
    bool rd32_u(uint64_t off, UINT &v) const
    {
        if (off > unstruct_len || unstruct_len - off < 4) return false;
        memcpy(&v, unstruct + (size_t)off, 4);
        return true;
    }
    bool read_str_u(UINT off, std::string &out, bool &oom) const
    {
        out.clear();
        if (!off || off >= unstruct_len) return true;
        const char *p = (const char *)(unstruct + off);
        size_t max_l = unstruct_len - off;
        size_t l = 0;
        while (l < max_l && p[l]) l++;
        if (!l) return true;
        if (!tt::try_str_reserve(out, l)) { oom = true; return false; }
        out.assign(p, l);
        return true;
    }
    bool read_str_u(UINT off, FxStr &out, bool &oom) const
    {
        out.clear();
        if (!off || off >= unstruct_len) return true;
        const char *p = (const char *)(unstruct + off);
        size_t max_l = unstruct_len - off;
        size_t l = 0;
        while (l < max_l && p[l]) l++;
        if (!l) return true;
        if (!out.assign(p, l)) { oom = true; return false; }
        return true;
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
    case 18: return 25; /* BUFFER */
    case 19: return 30; /* RTV */
    case 20: return 31; /* DSV */
    case 21: return 10; /* SAMPLER */
    case 22: return 34; /* TEXTURECUBEARRAY */
    case 23: return 26; /* CBUFFER */
    case 24: return 27; /* TBUFFER */
    default: return 0;
    }
}

/* Iterative memoized FX10 type parser: visits each unstructured offset at most once,
 * rejects cyclic struct graphs immediately, and imposes no artificial depth limit. */
static EffectTypeImpl *parse_type(const FxReader &r, EffectImpl *fx, FxParseState &st, UINT root_off)
{
    struct Frame {
        UINT off;
        EffectTypeImpl *ty;
        UINT next_mem;
        UINT nmem;
        uint64_t moff;
        TypeMember pending_tm;
        bool waiting_child;
    };
    enum class PushRes { Done, Pushed, Fail };
    std::vector<Frame> stack;
    EffectTypeImpl *completed = nullptr;

    auto start_type = [&](UINT off) -> PushRes {
        auto it = st.types.find(off);
        if (it != st.types.end()) {
            if (!it->second) { st.cyclic = true; return PushRes::Fail; }
            completed = it->second;
            return PushRes::Done;
        }
        if (off > r.unstruct_len || r.unstruct_len - off < 28) return PushRes::Fail;
        UINT name_off = 0, base_ty = 0, elems = 0, total_sz = 0, stride = 0, packed_sz = 0;
        if (!r.rd32_u((uint64_t)off + 0u, name_off) || !r.rd32_u((uint64_t)off + 4u, base_ty) ||
            !r.rd32_u((uint64_t)off + 8u, elems) || !r.rd32_u((uint64_t)off + 12u, total_sz) ||
            !r.rd32_u((uint64_t)off + 16u, stride) || !r.rd32_u((uint64_t)off + 20u, packed_sz))
            return PushRes::Fail;
        UINT extra = 0;
        if ((base_ty == 1 || base_ty == 2 || base_ty == 3) && !r.rd32_u((uint64_t)off + 24u, extra))
            return PushRes::Fail;
        if (base_ty == 3 && (uint64_t)extra > (r.unstruct_len - off - 28u) / 16u)
            return PushRes::Fail;
        auto *ty = new (std::nothrow) EffectTypeImpl();
        if (!ty) { st.oom = true; return PushRes::Fail; }
        if (!r.read_str_u(name_off, ty->type_name, st.oom)) { delete ty; return PushRes::Fail; }
        ty->valid = true;
        ty->elements = elems;
        ty->unpacked_size = total_sz;
        ty->stride = stride;
        ty->packed_size = packed_sz;
        if (base_ty == 1) { /* numeric */
            UINT nc = extra & 7u, nt = (extra >> 3) & 0x1fu;
            ty->rows = (extra >> 8) & 7u;
            ty->cols = (extra >> 11) & 7u;
            bool col_major = (extra & (1u << 14)) != 0;
            ty->cls = nc == 1 ? 0u : nc == 2 ? 1u : nc == 3 ? (col_major ? 3u : 2u) : 0u;
            ty->ty = nt == 1 ? 3u : nt == 2 ? 2u : nt == 3 ? 19u : nt == 4 ? 1u : 0u;
            ty->has_data = true;
        } else if (base_ty == 2) { /* object */
            ty->cls = 4; /* D3D10_SVC_OBJECT */
            ty->raw_obj_type = extra;
            ty->ty = map_fx10_obj_type(extra);
            ty->has_data = true;
        } else if (base_ty == 3) { /* struct */
            ty->cls = 5; /* D3D10_SVC_STRUCT */
            ty->ty = 0;
            if (extra > 0) {
                if (!tt::try_vec_grow(ty->members, extra) ||
                    !tt::try_vec_grow(stack, stack.size() + 1u) ||
                    !tt::try_vec_grow(fx->all_types, fx->all_types.size() + 1u) ||
                    !tt::try_hash_insert_probe(st.types)) {
                    delete ty;
                    st.oom = true;
                    return PushRes::Fail;
                }
                fx->all_types.push_back(ty);
                st.types.emplace(off, nullptr); /* active on DFS stack */
                stack.push_back({ off, ty, 0u, extra, (uint64_t)off + 28u, {}, false });
                return PushRes::Pushed;
            }
        } else {
            ty->has_data = true;
        }
        if (!tt::try_vec_grow(fx->all_types, fx->all_types.size() + 1u) ||
            !tt::try_hash_insert_probe(st.types)) {
            delete ty;
            st.oom = true;
            return PushRes::Fail;
        }
        fx->all_types.push_back(ty);
        st.types.emplace(off, ty);
        completed = ty;
        return PushRes::Done;
    };

    auto fail_cleanup = [&]() -> EffectTypeImpl * {
        for (const auto &fr : stack) st.types.erase(fr.off);
        return nullptr;
    };

    PushRes r0 = start_type(root_off);
    if (r0 == PushRes::Fail) return fail_cleanup();
    if (r0 == PushRes::Done) return completed;

    while (!stack.empty()) {
        Frame &fr = stack.back();
        if (fr.waiting_child) {
            fr.pending_tm.type = completed;
            if (completed->has_data) fr.ty->has_data = true;
            fr.ty->members.push_back(std::move(fr.pending_tm));
            fr.pending_tm = {};
            fr.waiting_child = false;
            fr.next_mem++;
            fr.moff += 16u;
        }
        if (fr.next_mem >= fr.nmem) {
            EffectTypeImpl *done_ty = fr.ty;
            st.types[fr.off] = done_ty;
            stack.pop_back();
            completed = done_ty;
            continue;
        }
        UINT mno = 0, mso = 0, mbo = 0, mto = 0;
        if (!r.rd32_u(fr.moff, mno) || !r.rd32_u(fr.moff + 4u, mso) ||
            !r.rd32_u(fr.moff + 8u, mbo) || !r.rd32_u(fr.moff + 12u, mto))
            return fail_cleanup();
        if (!r.read_str_u(mno, fr.pending_tm.name, st.oom) ||
            !r.read_str_u(mso, fr.pending_tm.semantic, st.oom))
            return fail_cleanup();
        fr.pending_tm.offset = mbo;
        fr.waiting_child = true;
        if (start_type(mto) == PushRes::Fail) return fail_cleanup();
    }
    return completed;
}

static bool parse_annotations(FxReader &r, EffectImpl *fx, FxParseState &st, UINT count, std::vector<EffectVarImpl *> &out)
{
    for (UINT i = 0; i < count; i++) {
        UINT no = 0, to = 0;
        if (!r.rd32(no) || !r.rd32(to)) return false;
        EffectTypeImpl *ty = parse_type(r, fx, st, to);
        if (!ty) return false;
        auto *av = new (std::nothrow) EffectVarImpl();
        if (!av) { st.oom = true; return false; }
        if (!r.read_str_u(no, av->name, st.oom) ||
            !tt::try_vec_grow(fx->all_vars, fx->all_vars.size() + 1u) ||
            !tt::try_vec_grow(out, out.size() + 1u)) {
            delete av;
            st.oom = true;
            return false;
        }
        fx->all_vars.push_back(av);
        av->valid = true; av->owner = fx; av->type = ty; av->flags = 2 /* D3D10_EFFECT_VARIABLE_ANNOTATION */;
        if (ty->cls == 4 && ty->ty == 4) { /* string */
            UINT cnt = std::max<UINT>(1u, ty->elements);
            for (UINT k = 0; k < cnt; k++) {
                UINT so = 0;
                if (!r.rd32(so)) return false;
                FxStr s;
                if (!r.read_str_u(so, s, st.oom)) return false;
                if (!fx_push(av->strings, std::move(s))) { st.oom = true; return false; }
            }
        } else {
            UINT vo = 0;
            if (!r.rd32(vo)) return false;
            if (ty->unpacked_size && vo <= r.unstruct_len && ty->unpacked_size <= r.unstruct_len - vo) {
                if (!av->data.assign(r.unstruct + vo, ty->unpacked_size)) { st.oom = true; return false; }
            }
        }
        out.push_back(av);
    }
    return true;
}

static void unpack_default_value(const EffectTypeImpl *ty, const BYTE *&src, const BYTE *src_end, BYTE *dst, size_t dst_avail, bool allow_array = true, std::unordered_set<const EffectTypeImpl *> *active = nullptr)
{
    if (!ty || !ty->has_data || src >= src_end || tt_stack_ends(65536)) return;
    if (allow_array && ty->elements > 0) {
        UINT stride = ty->stride ? ty->stride : (ty->unpacked_size / ty->elements);
        for (UINT i = 0; i < ty->elements && src < src_end; i++) {
            uint64_t off = (uint64_t)i * stride;
            if (off >= dst_avail) break;
            const BYTE *prev = src;
            unpack_default_value(ty, src, src_end, dst + (size_t)off, dst_avail - (size_t)off, false, active);
            if (src == prev) break;
        }
        return;
    }
    if (ty->cls == 5) { /* struct */
        std::unordered_set<const EffectTypeImpl *> local_active;
        if (!active) active = &local_active;
        if (active->count(ty) || !tt::try_hash_insert_probe(*active)) return;
        active->insert(ty);
        for (const auto &tm : ty->members) {
            if (src >= src_end) break;
            if (!tm.type || !tm.type->has_data) continue;
            if (tm.offset >= dst_avail) break;
            const BYTE *prev = src;
            unpack_default_value(tm.type, src, src_end, dst + tm.offset, dst_avail - tm.offset, true, active);
            if (src == prev) break;
        }
        active->erase(ty);
        return;
    }
    if (ty->cls == 2 && ty->rows > 0 && ty->cols > 0) { /* row-major matrix */
        for (UINT r = 0; r < ty->rows && src < src_end; r++) {
            size_t nb = (size_t)ty->cols * 4u;
            size_t doff = (size_t)r * 16u;
            if ((size_t)(src_end - src) < nb) { src = src_end; return; }
            if (doff <= dst_avail && nb <= dst_avail - doff) memcpy(dst + doff, src, nb);
            src += nb;
        }
        return;
    }
    if (ty->cls == 3 && ty->rows > 0 && ty->cols > 0) { /* col-major matrix: packed initializer is row-major */
        for (UINT r = 0; r < ty->rows && src < src_end; r++) {
            for (UINT c = 0; c < ty->cols && src < src_end; c++) {
                if ((size_t)(src_end - src) < 4u) { src = src_end; return; }
                size_t doff = (size_t)c * 16u + (size_t)r * 4u;
                if (doff + 4u <= dst_avail) memcpy(dst + doff, src, 4u);
                src += 4u;
            }
        }
        return;
    }
    size_t nb = (size_t)std::max<UINT>(1u, ty->cols) * 4u;
    if ((size_t)(src_end - src) < nb) nb = (size_t)(src_end - src);
    if (nb <= dst_avail) memcpy(dst, src, nb);
    src += nb;
}

WINAPI EffectVarImpl *EffectVarImpl::get_struct_member(UINT i)
{
    if (!valid || !owner || !type || type->cls != 5 || type->elements != 0 || i >= type->members.size())
        return invalid_var();
    tt::SysvScopedLock l(owner->lazy_mu);
    if (members.size() < type->members.size()) {
        if (!tt::try_vec_grow(members, type->members.size())) return invalid_var();
        members.resize(type->members.size(), nullptr);
    }
    if (members[i]) return members[i];
    const TypeMember &tm = type->members[i];
    auto *mv = new (std::nothrow) EffectVarImpl();
    if (!mv) return invalid_var();
    if (!try_copy_str(mv->name, tm.name) || !try_copy_str(mv->semantic, tm.semantic) ||
        !tt::try_vec_grow(owner->all_vars, owner->all_vars.size() + 1u)) {
        delete mv;
        return invalid_var();
    }
    owner->all_vars.push_back(mv);
    mv->valid = true; mv->owner = owner; mv->parent_cb = parent_cb; mv->type = tm.type;
    mv->flags = flags & 1u; /* preserve D3D10_EFFECT_VARIABLE_POOLED on lazy struct members */
    uint64_t mo = (uint64_t)buf_offset + (uint64_t)tm.offset;
    mv->buf_offset = mo <= 0xffffffffu ? (UINT)mo : 0xffffffffu;
    members[i] = mv;
    return mv;
}

ID3D10EffectVariable_ *WINAPI EffectVarImpl::GetElement(UINT i)
{
    if (!valid || !owner || !type || type->elements == 0 || i >= type->elements)
        return invalid_var();
    tt::SysvScopedLock l(owner->lazy_mu);
    auto it = elements.find(i);
    if (it != elements.end()) return it->second;
    if (!elem_type) {
        EffectTypeImpl *et = try_clone_type(*type);
        if (!et) return invalid_var();
        if (!tt::try_vec_grow(owner->all_types, owner->all_types.size() + 1u)) {
            delete et;
            return invalid_var();
        }
        et->elements = 0;
        et->packed_size = type->packed_size / type->elements;
        if (type->stride) {
            uint64_t prefix = (uint64_t)(type->elements - 1u) * type->stride;
            et->unpacked_size = (type->unpacked_size > prefix)
                ? (UINT)(type->unpacked_size - prefix) : et->packed_size;
        } else {
            et->unpacked_size = et->packed_size;
        }
        owner->all_types.push_back(et);
        elem_type = et;
    }
    auto *ev = new (std::nothrow) EffectVarImpl();
    if (!ev) return invalid_var();
    if (!try_copy_str(ev->name, name) || !try_copy_str(ev->semantic, semantic) ||
        !tt::try_vec_grow(owner->all_vars, owner->all_vars.size() + 1u) || !tt::try_hash_insert_probe(elements)) {
        delete ev;
        return invalid_var();
    }
    owner->all_vars.push_back(ev);
    ev->valid = true; ev->owner = owner; ev->parent_cb = parent_cb; ev->type = elem_type;
    ev->flags = flags & 1u; /* preserve D3D10_EFFECT_VARIABLE_POOLED on lazy elements */
    ev->res_owner = res_owner ? res_owner : this;
    uint64_t ri = (uint64_t)res_index + i;
    uint64_t sb = (uint64_t)state_base + i;
    uint64_t shb = (uint64_t)shader_base + i;
    ev->res_index = ri <= 0xffffffffu ? (UINT)ri : 0xffffffffu;
    ev->state_base = sb <= 0xffffffffu ? (UINT)sb : 0xffffffffu;
    ev->shader_base = shb <= 0xffffffffu ? (UINT)shb : 0xffffffffu;
    uint64_t eo = (uint64_t)buf_offset + (uint64_t)i * type->stride;
    ev->buf_offset = eo <= 0xffffffffu ? (UINT)eo : 0xffffffffu;
    elements.emplace(i, ev);
    return ev;
}

static HRESULT parse_fx10(const BYTE *data, SIZE_T len, void *dev, bool is_pool, bool allow_fx41_blend, EffectImpl *pool_fx, EffectImpl **out_fx)
{
    *out_fx = nullptr;
    if (len < 36 || memcmp(data, "DXBC", 4) != 0) return E_FAIL;
    UINT nchunks = 0;
    memcpy(&nchunks, data + 28, 4);
    if (nchunks > (len - 32u) / 4u) return E_FAIL;
    const BYTE *fx_chunk = nullptr;
    UINT fx_size = 0;
    for (UINT i = 0; i < nchunks; i++) {
        UINT off = 0;
        memcpy(&off, data + 32u + (size_t)i * 4u, 4);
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
    bool is_fx41 = (hdr[0] == 0xfeff1011u);
    UINT hdr_size = (is_fx41 || hdr[0] == 0xfeff1001u) ? 76u : 0u;
    if (!hdr_size || fx_size < hdr_size) return E_FAIL;
    UINT buf_count = hdr[1], obj_count = hdr[3], tech_count = hdr[7], unstruct_sz = hdr[8];
    if (unstruct_sz > fx_size - hdr_size) return E_FAIL;

    UINT dev_fl = 0xa000u; /* D3D10_FEATURE_LEVEL_10_0 */
    if (dev) {
        if (!tt_probe_com_slots(dev, {}, true)) return E_INVALIDARG;
        tt::IUnknown *dev1 = nullptr;
        HRESULT qhr = E_NOINTERFACE;
        {
            LowScratch<QiScratch> qs;
            if (!qs) return E_OUTOFMEMORY;
            qs->iid = IID_ID3D10Device1_;
            qs->out = nullptr;
            { tt::AppCall app; qhr = ((tt::IUnknown *)dev)->QueryInterface(qs->iid, &qs->out); }
            dev1 = static_cast<tt::IUnknown *>(qs->out);
        }
        if (SUCCEEDED(qhr) && dev1) {
            tt::UnwindUndo dev1_undo(dev1, d3d10_release_guest_unk);
            dev_fl = dev_call_r<UINT>(dev1, 100 /* GetFeatureLevel */);
            dev1_undo.end();
            tt::com_release_safe(dev1);
        }
    }

    FxReader r{ fx_chunk, fx_chunk + hdr_size, fx_chunk + hdr_size + unstruct_sz, fx_chunk + fx_size, unstruct_sz };
    auto *fx = new (std::nothrow) EffectImpl(dev, is_pool);
    if (!fx) return E_OUTOFMEMORY;
    fx->is_fx41 = is_fx41;
    FxParseState pst;

    auto find_global_var = [&](const std::string &vn) -> EffectVarImpl * {
        for (auto *g : fx->globals) if (g->name == vn) return g;
        if (pool_fx) for (auto *g : pool_fx->globals) if (g->name == vn) return g;
        return nullptr;
    };
    auto parse_dyn_assign = [&](UINT prop, UINT aidx, UINT aty, UINT rhs, std::vector<FxDynAssign> &dst) -> bool {
        FxDynAssign da{};
        da.prop = prop; da.aidx = aidx; da.aty = aty;
        if (aty == 2) {
            std::string vn;
            if (!r.read_str_u(rhs, vn, pst.oom)) return false;
            da.var = find_global_var(vn);
            if (da.var && !fx_push(dst, std::move(da))) { pst.oom = true; return false; }
        } else if (aty == 3) {
            UINT vno = 0, doff = 0;
            if (r.rd32_u(rhs, vno) && r.rd32_u((uint64_t)rhs + 4u, doff)) {
                std::string vn;
                if (!r.read_str_u(vno, vn, pst.oom)) return false;
                da.var = find_global_var(vn);
                da.dword_off = doff;
                if (da.var && !fx_push(dst, std::move(da))) { pst.oom = true; return false; }
            }
        } else if (aty == 6) {
            UINT elen = 0;
            if (rhs <= r.unstruct_len && r.unstruct_len - rhs >= 4 && r.rd32_u(rhs, elen) &&
                elen <= r.unstruct_len - rhs - 4) {
                if (!da.expr_blob.assign(r.unstruct + rhs + 4, elen)) { pst.oom = true; return false; }
                if (!fx_push(dst, std::move(da))) { pst.oom = true; return false; }
            }
        }
        return true;
    };

    /* 1. Constant buffers */
    for (UINT i = 0; i < buf_count; i++) {
        UINT name_off = 0, cb_sz = 0, cb_flags = 0, var_cnt = 0, bind_pt = 0, ann_cnt = 0;
        if (!r.rd32(name_off) || !r.rd32(cb_sz) || !r.rd32(cb_flags) || !r.rd32(var_cnt) || !r.rd32(bind_pt) || !r.rd32(ann_cnt)) {
            fx->Release(); return E_FAIL;
        }
        if (cb_sz > UINT32_MAX - 15u) { fx->Release(); return E_FAIL; }
        UINT alloc_sz = std::max<UINT>(16u, (cb_sz + 15u) & ~15u);
        auto *cb = new (std::nothrow) EffectVarImpl();
        auto *cb_ty = new (std::nothrow) EffectTypeImpl();
        if (!cb || !cb_ty || !cb->data.alloc_zero(alloc_sz) || !r.read_str_u(name_off, cb->name, pst.oom) ||
            !tt::try_vec_grow(fx->all_vars, fx->all_vars.size() + 1u) ||
            !tt::try_vec_grow(fx->all_types, fx->all_types.size() + 1u) ||
            !tt::try_vec_grow(fx->cbuffers, fx->cbuffers.size() + 1u)) {
            delete cb; delete cb_ty; fx->Release(); return E_OUTOFMEMORY;
        }
        fx->all_vars.push_back(cb);
        fx->all_types.push_back(cb_ty);
        cb->valid = true; cb->is_cb = true; cb->is_tbuffer = (cb_flags & 1u) != 0;
        cb->owner = fx; cb->type = cb_ty;
        cb->bind_point = (bind_pt != 0xffffffffu) ? bind_pt : 0u;
        cb->flags = (bind_pt != 0xffffffffu ? 4u /* EXPLICIT_BIND_POINT */ : 0u);
        cb_ty->valid = true;
        if (!cb_ty->type_name.assign(cb->is_tbuffer ? "tbuffer" : "cbuffer")) { fx->Release(); return E_OUTOFMEMORY; }
        cb_ty->cls = 4; /* D3D10_SVC_OBJECT */
        cb_ty->ty = cb->is_tbuffer ? 27u : 26u;
        cb_ty->unpacked_size = cb_sz;
        cb_ty->stride = cb_sz;
        if (!parse_annotations(r, fx, pst, ann_cnt, cb->annotations)) { fx->Release(); return pst.oom ? E_OUTOFMEMORY : E_FAIL; }
        UINT packed_sum = 0;
        for (UINT v = 0; v < var_cnt; v++) {
            UINT vno = 0, vto = 0, vso = 0, vbo = 0, vdo = 0, vfl = 0, vac = 0;
            if (!r.rd32(vno) || !r.rd32(vto) || !r.rd32(vso) || !r.rd32(vbo) || !r.rd32(vdo) || !r.rd32(vfl) || !r.rd32(vac)) {
                fx->Release(); return E_FAIL;
            }
            EffectTypeImpl *vty = parse_type(r, fx, pst, vto);
            if (!vty) { fx->Release(); return pst.oom ? E_OUTOFMEMORY : E_FAIL; }
            auto *var = new (std::nothrow) EffectVarImpl();
            if (!var) { fx->Release(); return E_OUTOFMEMORY; }
            TypeMember tm;
            tm.offset = vbo;
            tm.type = vty;
            if (!r.read_str_u(vno, var->name, pst.oom) || !r.read_str_u(vso, var->semantic, pst.oom) ||
                !try_copy_str(tm.name, var->name) || !try_copy_str(tm.semantic, var->semantic) ||
                !tt::try_vec_grow(fx->all_vars, fx->all_vars.size() + 1u) ||
                !tt::try_vec_grow(cb->members, cb->members.size() + 1u) ||
                !tt::try_vec_grow(cb_ty->members, cb_ty->members.size() + 1u) ||
                !tt::try_vec_grow(fx->globals, fx->globals.size() + 1u)) {
                delete var; fx->Release(); return E_OUTOFMEMORY;
            }
            fx->all_vars.push_back(var);
            var->valid = true; var->owner = fx; var->parent_cb = cb; var->type = vty;
            var->buf_offset = vbo;
            var->flags = (vfl & 4u) ? 4u : 0u;
            var->bind_point = (vfl & 4u) ? vbo : 0u;
            if (vdo && vty->packed_size && vbo <= cb->data.size() && vdo <= r.unstruct_len && vty->packed_size <= r.unstruct_len - vdo) {
                const BYTE *psrc = r.unstruct + vdo;
                const BYTE *pend = psrc + vty->packed_size;
                unpack_default_value(vty, psrc, pend, cb->data.data() + vbo, cb->data.size() - vbo);
            }
            if (!parse_annotations(r, fx, pst, vac, var->annotations)) { fx->Release(); return pst.oom ? E_OUTOFMEMORY : E_FAIL; }
            packed_sum += vty->packed_size;
            cb->members.push_back(var);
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
        EffectTypeImpl *oty = parse_type(r, fx, pst, oto);
        if (!oty) {
            if (pst.oom) { fx->Release(); return E_OUTOFMEMORY; }
            if (pst.cyclic) { fx->Release(); return E_FAIL; }
            break;
        }
        auto *ov = new (std::nothrow) EffectVarImpl();
        if (!ov) { fx->Release(); return E_OUTOFMEMORY; }
        if (!r.read_str_u(ono, ov->name, pst.oom) || !r.read_str_u(oso, ov->semantic, pst.oom) ||
            !tt::try_vec_grow(fx->all_vars, fx->all_vars.size() + 1u)) {
            delete ov; fx->Release(); return E_OUTOFMEMORY;
        }
        fx->all_vars.push_back(ov);
        ov->valid = true; ov->owner = fx; ov->type = oty;
        ov->bind_point = (obp != 0xffffffffu) ? obp : 0u;
        ov->flags = (obp != 0xffffffffu ? 4u : 0u);
        UINT cnt = std::max<UINT>(1u, oty->elements);
        bool skip_global = false;
        if (oty->ty == 4) { /* string */
            for (UINT k = 0; k < cnt; k++) {
                UINT so = 0; if (!r.rd32(so)) break;
                FxStr s;
                if (!r.read_str_u(so, s, pst.oom) || !fx_push(ov->strings, std::move(s))) { fx->Release(); return E_OUTOFMEMORY; }
            }
        } else if (oty->ty == 15 || oty->ty == 16 || oty->ty == 21) { /* shader */
            ov->shader_base = (UINT)fx->shaders.size();
            for (UINT k = 0; k < cnt; k++) {
                UINT bo = 0; if (!r.rd32(bo)) break;
                FxShaderEntry se;
                se.ty_code = oty->ty;
                if (oty->raw_obj_type == 8) {
                    UINT so_off = 0;
                    if (!r.rd32(so_off)) break;
                    if (!r.read_str_u(so_off, se.so_decl, pst.oom)) { fx->Release(); return E_OUTOFMEMORY; }
                }
                UINT blen = 0;
                if (bo && bo <= r.unstruct_len && r.unstruct_len - bo >= 4 && r.rd32_u(bo, blen) && blen <= r.unstruct_len - bo - 4) {
                    if (!se.blob.assign(r.unstruct + bo + 4, blen)) { fx->Release(); return E_OUTOFMEMORY; }
                    build_shader_sig_cache(se);
                }
                if (!fx_push(fx->shaders, std::move(se))) { fx->Release(); return E_OUTOFMEMORY; }
            }
        } else if (oty->ty == 24) { /* BlendState */
            if (is_fx41 && !allow_fx41_blend) { fx->Release(); return E_FAIL; }
            bool indep_ok = is_fx41 && dev_fl >= 0xa100u;
            ov->state_base = (UINT)fx->blend_descs.size();
            for (UINT k = 0; k < cnt; k++) {
                D3D10_BLEND_DESC1_ bd = default_blend_desc1(is_fx41, indep_ok);
                std::vector<FxDynAssign> dyns;
                UINT nac = 0; if (!r.rd32(nac)) break;
                for (UINT a = 0; a < nac; a++) {
                    UINT prop = 0, aidx = 0, aty = 0, rhs = 0;
                    if (!r.rd32(prop) || !r.rd32(aidx) || !r.rd32(aty) || !r.rd32(rhs)) break;
                    UINT ccnt = 0, cval = 0;
                    if (aty == 1 && r.rd32_u(rhs, ccnt) && ccnt >= 1 && r.rd32_u((uint64_t)rhs + 8u, cval)) {
                        if (prop == 0x24) bd.AlphaToCoverageEnable = cval ? TRUE : FALSE;
                        else if (!is_fx41 && prop >= 0x26 && prop <= 0x2b) {
                            for (int j = 0; j < 8; j++) {
                                auto &rt = bd.RenderTarget[j];
                                switch (prop) {
                                case 0x26: rt.SrcBlend = cval; break;
                                case 0x27: rt.DestBlend = cval; break;
                                case 0x28: rt.BlendOp = cval; break;
                                case 0x29: rt.SrcBlendAlpha = cval; break;
                                case 0x2a: rt.DestBlendAlpha = cval; break;
                                case 0x2b: rt.BlendOpAlpha = cval; break;
                                }
                            }
                        } else if (aidx < 8) {
                            auto &rt = bd.RenderTarget[aidx];
                            switch (prop) {
                            case 0x25: rt.BlendEnable = cval ? TRUE : FALSE; break;
                            case 0x26: rt.SrcBlend = cval; break;
                            case 0x27: rt.DestBlend = cval; break;
                            case 0x28: rt.BlendOp = cval; break;
                            case 0x29: rt.SrcBlendAlpha = cval; break;
                            case 0x2a: rt.DestBlendAlpha = cval; break;
                            case 0x2b: rt.BlendOpAlpha = cval; break;
                            case 0x2c: rt.RenderTargetWriteMask = (BYTE)(cval & 0xffu); break;
                            default: break;
                            }
                        }
                    } else if (aty == 2 || aty == 3 || aty == 6) {
                        if (!parse_dyn_assign(prop, aidx, aty, rhs, dyns)) { fx->Release(); return E_OUTOFMEMORY; }
                    }
                }
                if (is_fx41 && !indep_ok) {
                    const auto &r0 = bd.RenderTarget[0];
                    for (int j = 1; j < 8; j++) {
                        const auto &rj = bd.RenderTarget[j];
                        if (rj.SrcBlend != r0.SrcBlend || rj.DestBlend != r0.DestBlend ||
                            rj.BlendOp != r0.BlendOp || rj.SrcBlendAlpha != r0.SrcBlendAlpha ||
                            rj.DestBlendAlpha != r0.DestBlendAlpha || rj.BlendOpAlpha != r0.BlendOpAlpha) {
                            skip_global = true;
                            break;
                        }
                    }
                }
                if (!skip_global) {
                    if (!tt::try_vec_grow(fx->blend_descs, fx->blend_descs.size() + 1u) ||
                        !tt::try_vec_grow(fx->blend_dyn, fx->blend_dyn.size() + 1u)) {
                        fx->Release(); return E_OUTOFMEMORY;
                    }
                    fx->blend_descs.push_back(bd);
                    fx->blend_dyn.push_back(std::move(dyns));
                }
            }
        } else if (oty->ty == 23) { /* DepthStencilState */
            ov->state_base = (UINT)fx->ds_descs.size();
            for (UINT k = 0; k < cnt; k++) {
                D3D10_DEPTH_STENCIL_DESC_ ds = default_ds_desc();
                std::vector<FxDynAssign> dyns;
                UINT nac = 0; if (!r.rd32(nac)) break;
                for (UINT a = 0; a < nac; a++) {
                    UINT prop = 0, aidx = 0, aty = 0, rhs = 0;
                    if (!r.rd32(prop) || !r.rd32(aidx) || !r.rd32(aty) || !r.rd32(rhs)) break;
                    UINT ccnt = 0, cval = 0;
                    if (aty == 1 && r.rd32_u(rhs, ccnt) && ccnt >= 1 && r.rd32_u((uint64_t)rhs + 8u, cval)) {
                        switch (prop) {
                        case 0x16: ds.DepthEnable = cval ? TRUE : FALSE; break;
                        case 0x17: ds.DepthWriteMask = cval; break;
                        case 0x18: ds.DepthFunc = cval; break;
                        case 0x19: ds.StencilEnable = cval ? TRUE : FALSE; break;
                        case 0x1a: ds.StencilReadMask = (BYTE)(cval & 0xffu); break;
                        case 0x1b: ds.StencilWriteMask = (BYTE)(cval & 0xffu); break;
                        case 0x1c: ds.FrontFace.StencilFailOp = cval; break;
                        case 0x1d: ds.FrontFace.StencilDepthFailOp = cval; break;
                        case 0x1e: ds.FrontFace.StencilPassOp = cval; break;
                        case 0x1f: ds.FrontFace.StencilFunc = cval; break;
                        case 0x20: ds.BackFace.StencilFailOp = cval; break;
                        case 0x21: ds.BackFace.StencilDepthFailOp = cval; break;
                        case 0x22: ds.BackFace.StencilPassOp = cval; break;
                        case 0x23: ds.BackFace.StencilFunc = cval; break;
                        default: break;
                        }
                    } else if (aty == 2 || aty == 3 || aty == 6) {
                        if (!parse_dyn_assign(prop, aidx, aty, rhs, dyns)) { fx->Release(); return E_OUTOFMEMORY; }
                    }
                }
                if (!tt::try_vec_grow(fx->ds_descs, fx->ds_descs.size() + 1u) ||
                    !tt::try_vec_grow(fx->ds_dyn, fx->ds_dyn.size() + 1u)) {
                    fx->Release(); return E_OUTOFMEMORY;
                }
                fx->ds_descs.push_back(ds);
                fx->ds_dyn.push_back(std::move(dyns));
            }
        } else if (oty->ty == 22) { /* RasterizerState */
            ov->state_base = (UINT)fx->rs_descs.size();
            for (UINT k = 0; k < cnt; k++) {
                D3D10_RASTERIZER_DESC_ rs = default_rs_desc();
                std::vector<FxDynAssign> dyns;
                UINT nac = 0; if (!r.rd32(nac)) break;
                for (UINT a = 0; a < nac; a++) {
                    UINT prop = 0, aidx = 0, aty = 0, rhs = 0;
                    if (!r.rd32(prop) || !r.rd32(aidx) || !r.rd32(aty) || !r.rd32(rhs)) break;
                    UINT ccnt = 0, cty = 0, cval = 0;
                    if (aty == 1 && r.rd32_u(rhs, ccnt) && ccnt >= 1 && r.rd32_u((uint64_t)rhs + 4u, cty) && r.rd32_u((uint64_t)rhs + 8u, cval)) {
                        switch (prop) {
                        case 0x0c: rs.FillMode = cval; break;
                        case 0x0d: rs.CullMode = cval; break;
                        case 0x0e: rs.FrontCounterClockwise = cval ? TRUE : FALSE; break;
                        case 0x0f: rs.DepthBias = fx_const_int(cty, cval); break;
                        case 0x10: rs.DepthBiasClamp = fx_const_float(cty, cval); break;
                        case 0x11: rs.SlopeScaledDepthBias = fx_const_float(cty, cval); break;
                        case 0x12: rs.DepthClipEnable = cval ? TRUE : FALSE; break;
                        case 0x13: rs.ScissorEnable = cval ? TRUE : FALSE; break;
                        case 0x14: rs.MultisampleEnable = cval ? TRUE : FALSE; break;
                        case 0x15: rs.AntialiasedLineEnable = cval ? TRUE : FALSE; break;
                        default: break;
                        }
                    } else if (aty == 2 || aty == 3 || aty == 6) {
                        if (!parse_dyn_assign(prop, aidx, aty, rhs, dyns)) { fx->Release(); return E_OUTOFMEMORY; }
                    }
                }
                if (!tt::try_vec_grow(fx->rs_descs, fx->rs_descs.size() + 1u) ||
                    !tt::try_vec_grow(fx->rs_dyn, fx->rs_dyn.size() + 1u)) {
                    fx->Release(); return E_OUTOFMEMORY;
                }
                fx->rs_descs.push_back(rs);
                fx->rs_dyn.push_back(std::move(dyns));
            }
        } else if (oty->ty == 10) { /* SamplerState */
            ov->state_base = (UINT)fx->sampler_descs.size();
            for (UINT k = 0; k < cnt; k++) {
                D3D10_SAMPLER_DESC_ ss = default_sampler_desc();
                std::vector<FxDynAssign> dyns;
                UINT nac = 0; if (!r.rd32(nac)) break;
                for (UINT a = 0; a < nac; a++) {
                    UINT prop = 0, aidx = 0, aty = 0, rhs = 0;
                    if (!r.rd32(prop) || !r.rd32(aidx) || !r.rd32(aty) || !r.rd32(rhs)) break;
                    UINT ccnt = 0, cty = 0, cval = 0;
                    if (aty == 1 && r.rd32_u(rhs, ccnt) && ccnt >= 1 && r.rd32_u((uint64_t)rhs + 4u, cty) && r.rd32_u((uint64_t)rhs + 8u, cval)) {
                        switch (prop) {
                        case 0x2d: ss.Filter = cval; break;
                        case 0x2e: ss.AddressU = cval; break;
                        case 0x2f: ss.AddressV = cval; break;
                        case 0x30: ss.AddressW = cval; break;
                        case 0x31: ss.MipLODBias = fx_const_float(cty, cval); break;
                        case 0x32: ss.MaxAnisotropy = cval; break;
                        case 0x33: ss.ComparisonFunc = cval; break;
                        case 0x34:
                            for (UINT j = 0; j < 4 && j < ccnt; j++) {
                                UINT jt = 0, jv = 0;
                                if (r.rd32_u((uint64_t)rhs + 4u + 8ull * j, jt) && r.rd32_u((uint64_t)rhs + 8u + 8ull * j, jv))
                                    ss.BorderColor[j] = fx_const_float(jt, jv);
                            }
                            break;
                        case 0x35: ss.MinLOD = fx_const_float(cty, cval); break;
                        case 0x36: ss.MaxLOD = fx_const_float(cty, cval); break;
                        default: break;
                        }
                    } else if (aty == 2 || aty == 3 || aty == 6) {
                        if (!parse_dyn_assign(prop, aidx, aty, rhs, dyns)) { fx->Release(); return E_OUTOFMEMORY; }
                    }
                }
                if (!tt::try_vec_grow(fx->sampler_descs, fx->sampler_descs.size() + 1u) ||
                    !tt::try_vec_grow(fx->sampler_dyn, fx->sampler_dyn.size() + 1u)) {
                    fx->Release(); return E_OUTOFMEMORY;
                }
                fx->sampler_descs.push_back(ss);
                fx->sampler_dyn.push_back(std::move(dyns));
            }
        }
        UINT oac = 0;
        if (r.rd32(oac) && !parse_annotations(r, fx, pst, oac, ov->annotations)) {
            if (pst.oom) { fx->Release(); return E_OUTOFMEMORY; }
            if (pst.cyclic) { fx->Release(); return E_FAIL; }
        }
        if (!skip_global && !fx_push(fx->globals, ov)) { fx->Release(); return E_OUTOFMEMORY; }
    }

    if (pool_fx) {
        size_t need_cbs = 0, need_globs = 0;
        if (!tt::checked_add(fx->cbuffers.size(), pool_fx->cbuffers.size(), &need_cbs) ||
            !tt::checked_add(fx->globals.size(), pool_fx->globals.size(), &need_globs) ||
            !tt::try_vec_grow(fx->cbuffers, need_cbs) ||
            !tt::try_vec_grow(fx->globals, need_globs)) {
            fx->Release();
            return E_OUTOFMEMORY;
        }
        pool_fx->AddRef();
        fx->pool_fx = pool_fx;
        fx->is_child = true;
        fx->shared_cbs = (UINT)pool_fx->cbuffers.size();
        fx->shared_vars = (UINT)pool_fx->globals.size();
        for (auto *cb : pool_fx->cbuffers) fx->cbuffers.push_back(cb);
        for (auto *g : pool_fx->globals) fx->globals.push_back(g);
    }

    /* 3. Techniques & passes */
    auto get_null_anon_shader = [&](int st, UINT ty_code) -> EffectVarImpl * {
        if (fx->null_anon_shader[st]) return fx->null_anon_shader[st];
        auto *av = new (std::nothrow) EffectVarImpl();
        auto *aty = new (std::nothrow) EffectTypeImpl();
        if (!av || !aty ||
            !tt::try_vec_grow(fx->all_vars, fx->all_vars.size() + 1u) ||
            !tt::try_vec_grow(fx->all_types, fx->all_types.size() + 1u)) {
            delete av; delete aty; pst.oom = true; return nullptr;
        }
        fx->all_vars.push_back(av);
        fx->all_types.push_back(aty);
        aty->valid = true; aty->cls = 4; aty->ty = ty_code;
        if (!aty->type_name.assign(ty_code == 16 ? "vertexshader" : ty_code == 15 ? "pixelshader" : "geometryshader") ||
            !av->name.assign("$Anonymous")) {
            pst.oom = true;
            return nullptr;
        }
        av->valid = true; av->is_inline = true; av->owner = fx; av->type = aty;
        av->bind_point = 0;
        av->shader_base = 0xffffffffu;
        fx->null_anon_shader[st] = av;
        return av;
    };
    auto make_anon_shader = [&](UINT ty_code, FxBuf blob, FxStr so_decl) -> EffectVarImpl * {
        auto *av = new (std::nothrow) EffectVarImpl();
        auto *aty = new (std::nothrow) EffectTypeImpl();
        if (!av || !aty ||
            !tt::try_vec_grow(fx->all_vars, fx->all_vars.size() + 1u) ||
            !tt::try_vec_grow(fx->all_types, fx->all_types.size() + 1u) ||
            !tt::try_vec_grow(fx->shaders, fx->shaders.size() + 1u)) {
            delete av; delete aty; pst.oom = true; return nullptr;
        }
        fx->all_vars.push_back(av);
        fx->all_types.push_back(aty);
        aty->valid = true; aty->cls = 4; aty->ty = ty_code;
        if (!aty->type_name.assign(ty_code == 16 ? "vertexshader" : ty_code == 15 ? "pixelshader" : "geometryshader") ||
            !av->name.assign("$Anonymous")) {
            pst.oom = true;
            return nullptr;
        }
        av->valid = true; av->is_inline = true; av->owner = fx; av->type = aty;
        av->bind_point = 0;
        av->shader_base = (UINT)fx->shaders.size();
        FxShaderEntry se;
        se.blob = std::move(blob);
        se.so_decl = std::move(so_decl);
        se.ty_code = ty_code;
        se.is_inline = true;
        build_shader_sig_cache(se);
        fx->shaders.push_back(std::move(se));
        return av;
    };
    for (UINT t = 0; t < tech_count; t++) {
        UINT tno = 0, npass = 0, tac = 0;
        if (!r.rd32(tno) || !r.rd32(npass) || !r.rd32(tac)) break;
        auto *tech = new (std::nothrow) EffectTechniqueImpl();
        if (!tech) { fx->Release(); return E_OUTOFMEMORY; }
        if (!r.read_str_u(tno, tech->name, pst.oom) ||
            !tt::try_vec_grow(fx->all_techs, fx->all_techs.size() + 1u)) {
            delete tech; fx->Release(); return E_OUTOFMEMORY;
        }
        fx->all_techs.push_back(tech);
        tech->valid = true;
        if (!parse_annotations(r, fx, pst, tac, tech->annotations)) {
            if (pst.oom) { fx->Release(); return E_OUTOFMEMORY; }
            if (pst.cyclic) { fx->Release(); return E_FAIL; }
            break;
        }
        for (UINT p = 0; p < npass; p++) {
            UINT pno = 0, nassign = 0, pac = 0;
            if (!r.rd32(pno) || !r.rd32(nassign) || !r.rd32(pac)) break;
            auto *pass = new (std::nothrow) EffectPassImpl();
            if (!pass) { fx->Release(); return E_OUTOFMEMORY; }
            if (!r.read_str_u(pno, pass->name, pst.oom) ||
                !tt::try_vec_grow(fx->all_passes, fx->all_passes.size() + 1u) ||
                !tt::try_vec_grow(tech->passes, tech->passes.size() + 1u)) {
                delete pass; fx->Release(); return E_OUTOFMEMORY;
            }
            fx->all_passes.push_back(pass);
            pass->valid = true; pass->owner = fx;
            if (!parse_annotations(r, fx, pst, pac, pass->annotations)) {
                if (pst.oom) { fx->Release(); return E_OUTOFMEMORY; }
                if (pst.cyclic) { fx->Release(); return E_FAIL; }
                break;
            }
            for (UINT a = 0; a < nassign; a++) {
                UINT prop = 0, aidx = 0, aty = 0, rhs = 0;
                if (!r.rd32(prop) || !r.rd32(aidx) || !r.rd32(aty) || !r.rd32(rhs)) break;
                auto resolve_var = [&](EffectVarImpl *&out_v, UINT &out_i, FxBuf &out_expr) -> bool {
                    out_expr.clear();
                    if (aty == 1) { out_v = nullptr; out_i = 0; }
                    else if (aty == 2) {
                        std::string vn;
                        if (!r.read_str_u(rhs, vn, pst.oom)) return false;
                        for (auto *g : fx->globals) if (g->name == vn) { out_v = g; out_i = 0; break; }
                    } else if (aty == 3 || aty == 5) {
                        UINT vno = 0, u1 = 0;
                        if (r.rd32_u(rhs, vno) && r.rd32_u((uint64_t)rhs + 4u, u1)) {
                            std::string vn;
                            if (!r.read_str_u(vno, vn, pst.oom)) return false;
                            for (auto *g : fx->globals) if (g->name == vn) { out_v = g; out_i = (aty == 3) ? u1 : 0u; break; }
                            if (aty == 5) {
                                UINT elen = 0;
                                if (u1 <= r.unstruct_len && r.unstruct_len - u1 >= 4 && r.rd32_u(u1, elen) &&
                                    elen <= r.unstruct_len - u1 - 4) {
                                    if (!out_expr.assign(r.unstruct + u1 + 4, elen)) { pst.oom = true; return false; }
                                }
                            }
                        }
                    }
                    return true;
                };
                if (prop == 0) { pass->has_rs = true; if (!resolve_var(pass->rs_var, pass->rs_idx, pass->rs_idx_expr)) { fx->Release(); return E_OUTOFMEMORY; } continue; }
                if (prop == 1) { pass->has_ds = true; if (!resolve_var(pass->ds_var, pass->ds_idx, pass->ds_idx_expr)) { fx->Release(); return E_OUTOFMEMORY; } continue; }
                if (prop == 2) { pass->has_blend = true; if (!resolve_var(pass->blend_var, pass->blend_idx, pass->blend_idx_expr)) { fx->Release(); return E_OUTOFMEMORY; } continue; }
                if (prop == 9 || prop == 10 || prop == 11) {
                    if (prop == 9) pass->has_stencil_ref = true;
                    else if (prop == 10) pass->has_blend_factor = true;
                    else pass->has_sample_mask = true;
                    UINT ccnt = 0;
                    if (aty == 1 && r.rd32_u(rhs, ccnt) && ccnt >= 1) {
                        UINT cty = 0, cval = 0;
                        if (prop == 9 && r.rd32_u((uint64_t)rhs + 4u, cty) && r.rd32_u((uint64_t)rhs + 8u, cval))
                            pass->stencil_ref = (UINT)fx_const_int(cty, cval);
                        else if (prop == 11 && r.rd32_u((uint64_t)rhs + 4u, cty) && r.rd32_u((uint64_t)rhs + 8u, cval))
                            pass->sample_mask = (UINT)fx_const_int(cty, cval);
                        else if (prop == 10) {
                            for (UINT j = 0; j < 4 && j < ccnt; j++)
                                if (r.rd32_u((uint64_t)rhs + 4u + 8ull * j, cty) && r.rd32_u((uint64_t)rhs + 8u + 8ull * j, cval))
                                    pass->blend_factor[j] = fx_const_float(cty, cval);
                        }
                    } else if (aty == 2 || aty == 3 || aty == 6) {
                        if (!parse_dyn_assign(prop, aidx, aty, rhs, pass->dyn_assigns)) { fx->Release(); return E_OUTOFMEMORY; }
                    }
                    continue;
                }
                int st = (prop == 6) ? 0 : (prop == 8) ? 1 : (prop == 7) ? 2 : -1;
                if (st < 0) continue;
                UINT ty_code = (st == 0) ? 16u : (st == 1) ? 21u : 15u;
                pass->has_shader[st] = true;
                if (aty == 1) { /* constant NULL shader: shared canonical $Anonymous */
                    pass->shader_var[st] = get_null_anon_shader(st, ty_code);
                    if (!pass->shader_var[st]) { fx->Release(); return E_OUTOFMEMORY; }
                    pass->shader_idx[st] = 0;
                    pass->shader_idx_expr[st].clear();
                } else if (aty == 2 || aty == 3 || aty == 5) {
                    if (!resolve_var(pass->shader_var[st], pass->shader_idx[st], pass->shader_idx_expr[st])) { fx->Release(); return E_OUTOFMEMORY; }
                } else if (aty == 7) { /* inline shader */
                    UINT bo = 0, so_off = 0, blen = 0;
                    FxBuf blob;
                    FxStr so_decl;
                    if (r.rd32_u(rhs, bo)) {
                        if (r.rd32_u((uint64_t)rhs + 4u, so_off) && so_off && !r.read_str_u(so_off, so_decl, pst.oom)) {
                            fx->Release(); return E_OUTOFMEMORY;
                        }
                        if (bo && bo <= r.unstruct_len && r.unstruct_len - bo >= 4 && r.rd32_u(bo, blen) && blen <= r.unstruct_len - bo - 4) {
                            if (!blob.assign(r.unstruct + bo + 4, blen)) { fx->Release(); return E_OUTOFMEMORY; }
                        }
                    }
                    pass->shader_var[st] = make_anon_shader(ty_code, std::move(blob), std::move(so_decl));
                    if (!pass->shader_var[st]) { fx->Release(); return E_OUTOFMEMORY; }
                    pass->shader_idx[st] = 0;
                    pass->shader_idx_expr[st].clear();
                }
            }
            tech->passes.push_back(pass);
        }
    }

    auto resolve_rdef = [&](const FxRdefBind &rb) -> EffectVarImpl * {
        if (rb.rtype == 0 || rb.rtype == 1) {
            for (auto *cb : fx->cbuffers) if (cb->name == rb.name) return cb;
        } else if (rb.rtype == 2 || rb.rtype == 3) {
            for (auto *g : fx->globals) if (g->name == rb.name) return g;
        }
        return nullptr;
    };
    for (auto &se : fx->shaders) {
        for (auto &rb : se.rdef_binds) rb.target = resolve_rdef(rb);
    }
    if (pool_fx && !pool_fx->shaders.empty()) {
        if (!tt::try_vec_grow(fx->pool_shader_targets, pool_fx->shaders.size())) {
            fx->Release();
            return E_OUTOFMEMORY;
        }
        fx->pool_shader_targets.resize(pool_fx->shaders.size());
        for (size_t si = 0; si < pool_fx->shaders.size(); si++) {
            const auto &binds = pool_fx->shaders[si].rdef_binds;
            if (binds.empty()) continue;
            if (!tt::try_vec_grow(fx->pool_shader_targets[si], binds.size())) {
                fx->Release();
                return E_OUTOFMEMORY;
            }
            for (const auto &rb : binds) fx->pool_shader_targets[si].push_back(resolve_rdef(rb));
        }
    }

    if (is_pool) {
        for (auto *v : fx->all_vars) if (!v->is_inline) v->flags |= 1u /* D3D10_EFFECT_VARIABLE_POOLED */;
        if (!fx->reg_pool()) { fx->Release(); return E_OUTOFMEMORY; }
    }
    *out_fx = fx;
    return S_OK;
}

static tt::ComPtr<EffectImpl> acquire_pool(const void *pool)
{
    if (!pool) return {};
    tt::SysvScopedLock l(live_effect_pools().lock);
    auto &m = live_effect_pools().map;
    auto it = m.find(pool);
    if (it == m.end() || !it->second->try_addref()) return {};
    return tt::ComPtr<EffectImpl>(it->second);
}

} /* namespace d3d10_fx */

static WINAPI HRESULT create_effect_common(void *data, SIZE_T len, UINT fx_flags, void *dev, void *pool, bool allow_fx41_blend, void **out)
{
    void *nullp = nullptr;
    if (out && !tt_poke_copy(out, &nullp, sizeof(nullp))) return E_POINTER;
    if (!data || !len || !dev || !out) return D3DERR_INVALIDCALL_;
    bool want_child = (fx_flags & 1u /* D3D10_EFFECT_COMPILE_CHILD_EFFECT */) != 0;
    if (want_child != (pool != nullptr)) return E_INVALIDARG;
    if (!user_readable(dev, sizeof(void *))) return E_NOTIMPL;
    if (pool && !user_readable(pool, sizeof(void *))) return E_INVALIDARG;
    if (!user_readable(data, len)) return E_FAIL;
    tt::ComPtr<d3d10_fx::EffectImpl> pfx;
    if (pool) {
        pfx = d3d10_fx::acquire_pool(pool);
        if (!pfx) return E_INVALIDARG;
    }
    BYTE *snap = (BYTE *)malloc(len);
    if (!snap) return E_OUTOFMEMORY;
    if (!tt_peek_copy(snap, data, len)) { free(snap); return E_FAIL; }
    d3d10_fx::EffectImpl *fx = nullptr;
    HRESULT hr = d3d10_fx::parse_fx10(snap, len, dev, false, allow_fx41_blend, pfx.get(), &fx);
    free(snap);
    if (hr < 0) return hr;
    void *res = static_cast<d3d10_fx::ID3D10Effect_ *>(fx);
    if (!user_writable(out, sizeof(void *)) || !tt_poke_copy(out, &res, sizeof(res))) {
        fx->Release();
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI HRESULT tt_D3D10CreateEffectFromMemory(void *data, SIZE_T len, UINT fx_flags, void *dev, void *pool, void **out)
{ return create_effect_common(data, len, fx_flags, dev, pool, false, out); }
static WINAPI HRESULT tt_D3D10CreateEffectFromMemory1(void *data, SIZE_T len, UINT fx_flags, void *dev, void *pool, void **out)
{ return create_effect_common(data, len, fx_flags, dev, pool, true, out); }
static WINAPI HRESULT create_effect_pool_common(void *data, SIZE_T len, UINT fx_flags, void *dev, bool allow_fx41_blend, void **out)
{
    (void)fx_flags;
    void *nullp = nullptr;
    if (out && !tt_poke_copy(out, &nullp, sizeof(nullp))) return E_POINTER;
    if (!data || !len) return E_INVALIDARG;
    if (!dev || !out) return D3DERR_INVALIDCALL_;
    if (!user_readable(dev, sizeof(void *))) return E_NOTIMPL;
    if (!user_readable(data, len)) return E_FAIL;
    BYTE *snap = (BYTE *)malloc(len);
    if (!snap) return E_OUTOFMEMORY;
    if (!tt_peek_copy(snap, data, len)) { free(snap); return E_FAIL; }
    d3d10_fx::EffectImpl *fx = nullptr;
    HRESULT hr = d3d10_fx::parse_fx10(snap, len, dev, true, allow_fx41_blend, nullptr, &fx);
    free(snap);
    if (hr < 0) return hr;
    void *res = static_cast<d3d10_fx::ID3D10EffectPool_ *>(&fx->pool_v);
    if (!user_writable(out, sizeof(void *)) || !tt_poke_copy(out, &res, sizeof(res))) {
        fx->Release();
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI HRESULT tt_D3D10CreateEffectPoolFromMemory(void *data, SIZE_T len, UINT fx_flags, void *dev, void **out)
{ return create_effect_pool_common(data, len, fx_flags, dev, false, out); }
static WINAPI HRESULT tt_D3D10CreateEffectPoolFromMemory1(void *data, SIZE_T len, UINT fx_flags, void *dev, void **out)
{ return create_effect_pool_common(data, len, fx_flags, dev, true, out); }

/* The shader helpers are d3dcompiler's functions under D3D10 names (D3D10_SHADER_* flags are D3DCOMPILE_*,
 * ID3D10Blob is ID3DBlob): Titania's builtin d3dcompiler (src/d3dcompiler.cpp) serves them, whatever
 * d3dcompiler_47.dll the program ships, as Windows' d3d10.dll carries its own compiler. */
#define D3DC_API(name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "d3dcompiler_47", "" name); })
static bool d3d10_compile_inputs_ok(const void *src, SIZE_T n, const char *file, const void *defs, void *inc,
                                    const char *entry, const char *prof)
{
    /* a NULL source is D3DCompile's to answer (E_FAIL for size 0, D3DERR_INVALIDCALL otherwise: 26100 golden
     * p4.gfx.d3dcompiler.Compile.null_src) */
    if (src && (!n || !user_readable(src, n))) return false;
    size_t slen = 0;
    if (file && !tt_peek_len(file, &slen)) return false;
    if (entry && !tt_peek_len(entry, &slen)) return false;
    if (prof && !tt_peek_len(prof, &slen)) return false;
    if (defs) {
        struct Macro_ { const char *name; const char *def; };
        const auto *m = (const Macro_ *)defs;
        for (size_t i = 0;; i++) {
            Macro_ cur{};
            if (!tt_peek_copy(&cur, &m[i], sizeof(Macro_))) return false;
            if (!cur.name) break;
            if (!tt_peek_len(cur.name, &slen)) return false;
            if (cur.def && !tt_peek_len(cur.def, &slen)) return false;
        }
    }
    if (inc && inc != (void *)(uintptr_t)1 && !d3d10_vtable_ok(inc, 2)) return false;
    return true;
}
static WINAPI HRESULT tt_D3D10CompileShader(const char *src, SIZE_T n, const char *file, const void *defs, void *inc, const char *entry,
                                            const char *profile, UINT flags, void **shader, void **errors)
{
    void *nullp = nullptr;
    if (shader && !tt_poke_copy(shader, &nullp, sizeof(nullp))) return E_INVALIDARG;
    if (errors && !tt_poke_copy(errors, &nullp, sizeof(nullp))) return E_INVALIDARG;
    if (!profile || !d3d10_compile_inputs_ok(src, n, file, defs, inc, entry, profile)) return (HRESULT)0x8876086cu;
    return D3DC_API("D3DCompile", HRESULT (WINAPI *)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, void **, void **))(
        src, n, file, defs, inc, entry, profile, flags, 0, shader, errors);
}
/* vkd3d-shader omits empty $Globals and empty user cbuffers/tbuffers when compiling fx_4_0, whereas
 * fxc / Windows d3d10.dll emits $Globals at index 0 (for non-child effects) and preserves empty buffers. */
static void restore_empty_fx10_cbuffers(const char *src, SIZE_T src_len, UINT fx_flags, void **effect)
{
    if (!effect || !*effect || !src || !src_len) return;
    auto *orig = static_cast<ID3D10Blob *>(*effect);
    const BYTE *data = (const BYTE *)orig->GetBufferPointer();
    SIZE_T len = orig->GetBufferSize();
    std::vector<tt_d3dc::dxbc_chunk> chunks;
    if (!data || len < 44 || !tt_d3dc::parse_dxbc(data, len, chunks)) return;
    size_t fx_idx = chunks.size();
    for (size_t i = 0; i < chunks.size(); i++) {
        if (chunks[i].tag == 0x30315846u /* FX10 */) { fx_idx = i; break; }
    }
    if (fx_idx == chunks.size() || chunks[fx_idx].size < 76) return;
    const BYTE *fx = chunks[fx_idx].data;
    UINT fx_sz = chunks[fx_idx].size;
    UINT hdr[19];
    memcpy(hdr, fx, sizeof hdr);
    if (hdr[0] != 0xfeff1001u && hdr[0] != 0xfeff1011u) return;
    UINT buf_count = hdr[1], unstruct_sz = hdr[8];
    if (unstruct_sz > fx_sz - 76u) return;
    const BYTE *unstruct = fx + 76u;
    const BYTE *struct_base = unstruct + unstruct_sz;
    size_t struct_len = fx_sz - 76u - unstruct_sz;
    if (buf_count > struct_len / 24u) return;

    /* Scan HLSL source (top-level brace depth 0, skipping comments/strings) for declared cbuffers/tbuffers. */
    struct DeclCb { std::string name; bool is_tb; UINT bind_pt; };
    std::vector<DeclCb> decls;
    if (!(fx_flags & 1u /* CHILD_EFFECT */)) {
        if (!tt::try_vec_grow(decls, 1u)) return;
        decls.push_back({ "$Globals", false, 0xffffffffu });
    }
    auto is_id0 = [](unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; };
    auto is_id = [&](unsigned char c) { return is_id0(c) || (c >= '0' && c <= '9'); };
    int depth = 0;
    for (SIZE_T i = 0; i < src_len; ) {
        char c = src[i];
        if (!c) break;
        if (c == '/' && i + 1 < src_len && src[i + 1] == '/') {
            i += 2; while (i < src_len && src[i] != '\n') i++; continue;
        }
        if (c == '/' && i + 1 < src_len && src[i + 1] == '*') {
            i += 2; while (i + 1 < src_len && !(src[i] == '*' && src[i + 1] == '/')) i++; i += 2; continue;
        }
        if (c == '"') {
            i++; while (i < src_len && src[i] != '"') { if (src[i] == '\\' && i + 1 < src_len) i++; i++; } if (i < src_len) i++; continue;
        }
        if (c == '{') { depth++; i++; continue; }
        if (c == '}') { if (depth > 0) depth--; i++; continue; }
        if (depth == 0 && is_id0((unsigned char)c)) {
            SIZE_T s = i;
            while (i < src_len && is_id((unsigned char)src[i])) i++;
            std::string kw(src + s, i - s);
            if (kw == "cbuffer" || kw == "tbuffer") {
                SIZE_T j = i;
                while (j < src_len && (src[j] == ' ' || src[j] == '\t' || src[j] == '\r' || src[j] == '\n')) j++;
                if (j < src_len && is_id0((unsigned char)src[j])) {
                    SIZE_T ns = j;
                    while (j < src_len && is_id((unsigned char)src[j])) j++;
                    std::string nm(src + ns, j - ns);
                    UINT bpt = 0xffffffffu;
                    while (j < src_len && (src[j] == ' ' || src[j] == '\t' || src[j] == '\r' || src[j] == '\n')) j++;
                    if (j < src_len && src[j] == ':') {
                        SIZE_T bpos = j;
                        while (bpos < src_len && src[bpos] != '{' && src[bpos] != ';') bpos++;
                        std::string clause(src + j, bpos - j);
                        size_t rpos = clause.find("register");
                        if (rpos != std::string::npos) {
                            size_t lp = clause.find('(', rpos);
                            if (lp != std::string::npos && lp + 2 < clause.size() && (clause[lp + 1] == 'b' || clause[lp + 1] == 't')) {
                                UINT v = 0; bool ok_d = false;
                                for (size_t k = lp + 2; k < clause.size() && clause[k] >= '0' && clause[k] <= '9'; k++) {
                                    v = v * 10u + (UINT)(clause[k] - '0'); ok_d = true;
                                }
                                if (ok_d) bpt = v;
                            }
                        }
                        j = bpos;
                    }
                    if (j < src_len && src[j] == '{') {
                        bool dup = false;
                        for (const auto &d : decls) if (d.name == nm) { dup = true; break; }
                        if (!dup) {
                            if (!tt::try_vec_grow(decls, decls.size() + 1u)) return;
                            decls.push_back({ std::move(nm), kw == "tbuffer", bpt });
                        }
                    }
                }
            }
            continue;
        }
        i++;
    }

    /* Parse existing cbuffer byte ranges in the structured section. */
    struct ExistCb { std::string name; size_t start, end; };
    std::vector<ExistCb> exist;
    size_t sp = 0;
    auto rd_s = [&](UINT &v) -> bool { if (sp > struct_len || struct_len - sp < 4) return false; memcpy(&v, struct_base + sp, 4); sp += 4; return true; };
    auto skip_anns = [&](UINT cnt) -> bool {
        if (cnt > (struct_len - sp) / 8u) return false;
        for (UINT k = 0; k < cnt; k++) {
            UINT no = 0, to = 0;
            if (!rd_s(no) || !rd_s(to)) return false;
            if (to > unstruct_sz || unstruct_sz - to < 28) return false;
            UINT bty = 0, elems = 0, ot = 0;
            memcpy(&bty, unstruct + to + 4, 4);
            memcpy(&elems, unstruct + to + 8, 4);
            memcpy(&ot, unstruct + to + 24, 4);
            UINT words = (bty == 2 && ot == 1) ? std::max<UINT>(1u, elems) : 1u;
            if (words > (struct_len - sp) / 4u) return false;
            sp += (size_t)words * 4u;
        }
        return true;
    };
    for (UINT i = 0; i < buf_count; i++) {
        size_t cstart = sp;
        UINT no = 0, csz = 0, cfl = 0, vc = 0, bp = 0, ac = 0;
        if (!rd_s(no) || !rd_s(csz) || !rd_s(cfl) || !rd_s(vc) || !rd_s(bp) || !rd_s(ac)) return;
        if (!skip_anns(ac)) return;
        for (UINT v = 0; v < vc; v++) {
            UINT f[7];
            for (int k = 0; k < 7; k++) if (!rd_s(f[k])) return;
            if (!skip_anns(f[6])) return;
        }
        std::string nm;
        if (no && no < unstruct_sz) {
            size_t nl = 0; while (nl < unstruct_sz - no && unstruct[no + nl]) nl++;
            nm.assign((const char *)(unstruct + no), nl);
        }
        if (!tt::try_vec_grow(exist, exist.size() + 1u)) return;
        exist.push_back({ std::move(nm), cstart, sp });
    }
    size_t cbs_end = sp;

    /* Check if anything is missing. */
    bool need_patch = false;
    for (const auto &d : decls) {
        bool found = false;
        for (const auto &e : exist) if (e.name == d.name) { found = true; break; }
        if (!found) { need_patch = true; break; }
    }
    if (!need_patch) return;

    /* Build new unstructured tail (appended at end so all existing offsets stay valid) + merged cbuffer table. */
    std::vector<BYTE> new_unstruct;
    size_t init_unstruct = unstruct_sz ? (size_t)unstruct_sz : 4u;
    if (!tt::try_vec_grow(new_unstruct, init_unstruct)) return;
    if (unstruct_sz) new_unstruct.assign(unstruct, unstruct + unstruct_sz);
    else new_unstruct.resize(4, 0); /* reserve offset 0 (str_u treats 0 as empty) */
    std::vector<BYTE> new_cbs;
    std::vector<uint8_t> emitted;
    if (!tt::try_vec_grow(emitted, exist.size())) return;
    emitted.assign(exist.size(), 0);
    UINT new_buf_count = 0;
    auto push_empty_cb = [&](const DeclCb &d) -> bool {
        size_t pad_name = 0, next_u = 0, next_c = 0;
        if (!tt::checked_add(d.name.size(), (size_t)4u, &pad_name) ||
            !tt::checked_add(new_unstruct.size(), pad_name, &next_u) ||
            !tt::try_vec_grow(new_unstruct, next_u))
            return false;
        UINT rec[6] = { (UINT)new_unstruct.size(), 0u, d.is_tb ? 1u : 0u, 0u, d.bind_pt, 0u };
        if (!tt::checked_add(new_cbs.size(), sizeof(rec), &next_c) ||
            !tt::try_vec_grow(new_cbs, next_c))
            return false;
        new_unstruct.insert(new_unstruct.end(), d.name.begin(), d.name.end());
        new_unstruct.push_back(0);
        while (new_unstruct.size() & 3u) new_unstruct.push_back(0);
        size_t old = new_cbs.size();
        new_cbs.resize(old + sizeof(rec));
        memcpy(new_cbs.data() + old, rec, sizeof(rec));
        new_buf_count++;
        return true;
    };
    for (const auto &d : decls) {
        bool found = false;
        for (size_t idx = 0; idx < exist.size(); idx++) {
            if (!emitted[idx] && exist[idx].name == d.name) {
                size_t cbytes = exist[idx].end - exist[idx].start, next_c = 0;
                if (!tt::checked_add(new_cbs.size(), cbytes, &next_c) || !tt::try_vec_grow(new_cbs, next_c)) return;
                new_cbs.insert(new_cbs.end(), struct_base + exist[idx].start, struct_base + exist[idx].end);
                emitted[idx] = 1;
                new_buf_count++;
                found = true;
                break;
            }
        }
        if (!found && !push_empty_cb(d)) return;
    }
    for (size_t idx = 0; idx < exist.size(); idx++) {
        if (!emitted[idx]) {
            size_t cbytes = exist[idx].end - exist[idx].start, next_c = 0;
            if (!tt::checked_add(new_cbs.size(), cbytes, &next_c) || !tt::try_vec_grow(new_cbs, next_c)) return;
            new_cbs.insert(new_cbs.end(), struct_base + exist[idx].start, struct_base + exist[idx].end);
            new_buf_count++;
        }
    }

    size_t tail_len = struct_len - cbs_end;
    uint64_t new_fx_sz64 = 76ull + (uint64_t)new_unstruct.size() + (uint64_t)new_cbs.size() + (uint64_t)tail_len;
    if (new_fx_sz64 > UINT32_MAX || new_fx_sz64 > SIZE_MAX) return;
    UINT new_fx_sz = (UINT)new_fx_sz64;
    BYTE *new_fx = (BYTE *)malloc(new_fx_sz);
    if (!new_fx) return;
    hdr[1] = new_buf_count;
    hdr[8] = (UINT)new_unstruct.size();
    BYTE *dst = new_fx;
    memcpy(dst, hdr, 76); dst += 76;
    memcpy(dst, new_unstruct.data(), new_unstruct.size()); dst += new_unstruct.size();
    memcpy(dst, new_cbs.data(), new_cbs.size()); dst += new_cbs.size();
    if (tail_len) memcpy(dst, struct_base + cbs_end, tail_len);
    chunks[fx_idx].data = new_fx;
    chunks[fx_idx].size = new_fx_sz;
    tt_d3dc::ID3DBlob_ *nb = nullptr;
    HRESULT bhr = tt_d3dc::build_dxbc(chunks, &nb);
    free(new_fx);
    if (bhr != S_OK || !nb) return;
    orig->Release();
    *effect = static_cast<void *>(nb);
}

/* fx_4_0 effect compilation is d3dcompiler's too (vkd3d-shader), as on Wine */
static WINAPI HRESULT tt_D3D10CompileEffectFromMemory(void *src, SIZE_T n, const char *file, const void *defs, void *inc, UINT hlsl_flags,
                                                      UINT fx_flags, void **effect, void **errors)
{
    void *nullp = nullptr;
    if (effect && !tt_poke_copy(effect, &nullp, sizeof(nullp))) return E_INVALIDARG;
    if (errors && !tt_poke_copy(errors, &nullp, sizeof(nullp))) return E_INVALIDARG;
    if (!d3d10_compile_inputs_ok(src, n, file, defs, inc, nullptr, nullptr)) return (HRESULT)0x8876086cu;
    auto fn = D3DC_API("D3DCompile", HRESULT (WINAPI *)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, void **, void **));
    if (!fn) return E_FAIL;
    tt_d3dc::DxbcBuf src_snap;
    const void *compile_src = src;
    if (src && n) {
        src_snap.p = (unsigned char *)malloc(n);
        if (!src_snap.p) return E_OUTOFMEMORY;
        src_snap.n = n;
        if (!tt_peek_copy(src_snap.p, src, n)) return (HRESULT)0x8876086cu;
        compile_src = src_snap.data();
    }
    HRESULT hr = fn(compile_src, n, file, defs, inc, nullptr, "fx_4_0", hlsl_flags, fx_flags, effect, errors);
    if (SUCCEEDED(hr) && effect && src_snap.size()) {
        void *eff_ptr = nullptr;
        if (tt_peek_copy(&eff_ptr, effect, sizeof(eff_ptr)) && eff_ptr) {
            void *orig_eff = eff_ptr;
            restore_empty_fx10_cbuffers((const char *)src_snap.data(), src_snap.size(), fx_flags, &eff_ptr);
            if (eff_ptr != orig_eff && !tt_poke_copy(effect, &eff_ptr, sizeof(eff_ptr))) {
                static_cast<ID3D10Blob *>(eff_ptr)->Release();
                return E_INVALIDARG;
            }
        }
    }
    return hr;
}
static WINAPI HRESULT tt_D3D10PreprocessShader(const char *src, SIZE_T n, const char *file, const void *defs, void *inc, void **text, void **errors)
{
    return D3DC_API("D3DPreprocess", HRESULT (WINAPI *)(const void *, SIZE_T, const char *, const void *, void *, void **, void **))(
        src, n, file, defs, inc, text, errors);
}
static WINAPI HRESULT tt_D3D10DisassembleShader(const void *code, SIZE_T n, BOOL colour, const char *comments, void **out)
{
    return D3DC_API("D3DDisassemble", HRESULT (WINAPI *)(const void *, SIZE_T, UINT, const char *, void **))(
        code, n, colour ? 1 /* D3D_DISASM_ENABLE_COLOR_CODE */ : 0, comments, out);
}
static WINAPI HRESULT tt_D3D10DisassembleEffect(void *effect, BOOL colour, void **out)
{
    return D3DC_API("D3DDisassemble10Effect", HRESULT (WINAPI *)(void *, UINT, void **))(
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
struct signature_desc11 { const char *SemanticName; UINT SemanticIndex, Register, SystemValueType, ComponentType; BYTE Mask, ReadWriteMask; UINT Stream, MinPrecision; };
struct variable_desc11 { const char *Name; UINT StartOffset, Size, uFlags; void *DefaultValue; UINT StartTexture; };
const size_t SHADER_DESC10 = offsetof(shader_desc11, InputPrimitive), SIGNATURE_DESC10 = offsetof(signature_desc11, Stream),
             VARIABLE_DESC10 = offsetof(variable_desc11, StartTexture), TYPE_DESC10 = 7 * sizeof(UINT);
inline HRESULT cut_desc(HRESULT hr, const void *full, void *out, size_t n, HRESULT fail_hr = E_FAIL)
{
    if (hr >= 0 && !tt_probe_poke_copy(out, full, n)) return fail_hr;
    return hr;
}

struct Refl10;
struct Type10 { virtual HRESULT WINAPI GetDesc(void *); virtual Type10 *WINAPI GetMemberTypeByIndex(UINT); virtual Type10 *WINAPI GetMemberTypeByName(const char *);
                virtual const char *WINAPI GetMemberTypeName(UINT); Refl10 *owner; Refl11Type *in; };
struct Var10 { virtual HRESULT WINAPI GetDesc(void *); virtual Type10 *WINAPI GetType(); Refl10 *owner; Refl11Var *in; };
struct CB10 { virtual HRESULT WINAPI GetDesc(void *); virtual Var10 *WINAPI GetVariableByIndex(UINT); virtual Var10 *WINAPI GetVariableByName(const char *);
              Refl10 *owner; Refl11CB *in; };
struct Refl10 final : tt::Com<Refl10, tt::IUnknown> {
    Refl11 *in;
    std::unordered_map<void *, void *> wrappers;   /* inner D3D11 object -> CB10 / Var10 / Type10 wrapper */
    std::unordered_map<const void *, std::pair<void *, size_t>> low_ptrs;
    std::vector<void *> low_allocs;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    explicit Refl10(Refl11 *r) : in(r) {}
    ~Refl10() {
        for (auto &kv : wrappers) ::operator delete(kv.second);
        wrappers.clear();
        for (void *p : low_allocs) tt_heap_free(p);
        low_allocs.clear();
        low_ptrs.clear();
        pthread_mutex_destroy(&lock);
        in->Release();
    }
    WINAPI const char *mirror_str(const char *s)
    {
        if (!s) return nullptr;
        size_t len = strlen(s);
        if (!len) return d3d10_empty_str();
        {
            tt::SysvScopedLock lk(lock);
            auto it = low_ptrs.find((const void *)s);
            if (it != low_ptrs.end() && it->second.second >= len + 1u) return (const char *)it->second.first;
        }
        char *copy = (char *)tt_heap_alloc(len + 1u, false);
        if (!copy) return nullptr;
        memcpy(copy, s, len + 1u);
        tt::SysvScopedLock lk(lock);
        auto it = low_ptrs.find((const void *)s);
        if (it != low_ptrs.end() && it->second.second >= len + 1u) {
            tt_heap_free(copy);
            return (const char *)it->second.first;
        }
        if (!tt::try_vec_grow(low_allocs, low_allocs.size() + 1u) ||
            (it == low_ptrs.end() && !tt::try_hash_insert_probe(low_ptrs))) {
            tt_heap_free(copy);
            return nullptr;
        }
        low_allocs.push_back(copy);
        low_ptrs[(const void *)s] = { copy, len + 1u };
        return copy;
    }
    void *mirror_buf(const void *p, size_t sz)
    {
        if (!p || !sz) return nullptr;
        {
            tt::SysvScopedLock lk(lock);
            auto it = low_ptrs.find(p);
            if (it != low_ptrs.end() && it->second.second >= sz) return it->second.first;
        }
        void *copy = tt_heap_alloc(sz, false);
        if (!copy) return nullptr;
        memcpy(copy, p, sz);
        tt::SysvScopedLock lk(lock);
        auto it = low_ptrs.find(p);
        if (it != low_ptrs.end() && it->second.second >= sz) {
            tt_heap_free(copy);
            return it->second.first;
        }
        if (!tt::try_vec_grow(low_allocs, low_allocs.size() + 1u) ||
            (it == low_ptrs.end() && !tt::try_hash_insert_probe(low_ptrs))) {
            tt_heap_free(copy);
            return nullptr;
        }
        low_allocs.push_back(copy);
        low_ptrs[p] = { copy, sz };
        return copy;
    }
    template <class W, class I> W *wrap(I *i)
    {
        if (!i) return nullptr;
        tt::SysvScopedLock lk(lock);
        auto it = wrappers.find((void *)i);
        W *w = (it != wrappers.end()) ? (W *)it->second : nullptr;
        if (!w) {
            w = new (std::nothrow) W();
            if (!w) return nullptr;
            if (!tt::try_hash_insert_probe(wrappers)) {
                ::operator delete(w);
                return nullptr;
            }
            w->owner = this;
            w->in = i;
            wrappers.emplace((void *)i, (void *)w);
        }
        return w;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID3D10ShaderReflection_ }); }
    virtual HRESULT WINAPI GetDesc(void *d)
    {
        if (!d || !user_writable(d, SHADER_DESC10)) return E_FAIL;
        struct Buf { UINT64 full[32]; };
        LowScratch<Buf> sc;
        if (!sc) return E_OUTOFMEMORY;
        HRESULT hr = in->GetDesc(sc->full);
        if (hr >= 0) {
            auto *sd = reinterpret_cast<shader_desc11 *>(sc->full);
            if (sd->Creator && !(sd->Creator = mirror_str(sd->Creator))) return E_OUTOFMEMORY;
        }
        return cut_desc(hr, sc->full, d, SHADER_DESC10, E_FAIL);
    }
    virtual CB10 *WINAPI GetConstantBufferByIndex(UINT i) { return wrap<CB10>(in->GetConstantBufferByIndex(i)); }
    virtual CB10 *WINAPI GetConstantBufferByName(const char *n)
    {
        std::string nc;
        char *low_n = nullptr;
        if (n) {
            if (!tt_read_guest_astr(n, nc, SIZE_MAX)) return wrap<CB10>(in->GetConstantBufferByName(d3d10_empty_str()));
            if (nc.empty()) {
                n = d3d10_empty_str();
            } else {
                low_n = (char *)tt_heap_alloc(nc.size() + 1u, false);
                if (!low_n) return wrap<CB10>(in->GetConstantBufferByName(d3d10_empty_str()));
                memcpy(low_n, nc.c_str(), nc.size() + 1u);
                n = low_n;
            }
        }
        tt::UnwindUndo undo(low_n, d3d10_heap_free);
        Refl11CB *cb = in->GetConstantBufferByName(n);
        undo.end();
        if (low_n) tt_heap_free(low_n);
        return wrap<CB10>(cb);
    }
    virtual HRESULT WINAPI GetResourceBindingDesc(UINT i, void *d)
    {
        struct bind_desc10 { const char *Name; UINT Type, BindPoint, BindCount, uFlags, ReturnType, Dimension, NumSamples; };
        if (!d || !user_writable(d, sizeof(bind_desc10))) return E_INVALIDARG;
        struct Buf { UINT64 full[8]; };
        LowScratch<Buf> sc;
        if (!sc) return E_OUTOFMEMORY;
        HRESULT hr = in->GetResourceBindingDesc(i, sc->full);
        if (hr >= 0) {
            bind_desc10 bd{};
            memcpy(&bd, sc->full, sizeof bd);
            bd.uFlags = 0;
            if (bd.Name && !(bd.Name = mirror_str(bd.Name))) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(d, &bd, sizeof bd)) return E_INVALIDARG;
        }
        return hr;
    }
    virtual HRESULT WINAPI GetInputParameterDesc(UINT i, void *d)
    {
        if (!d || !user_writable(d, SIGNATURE_DESC10)) return E_INVALIDARG;
        struct Buf { union { signature_desc11 s; UINT64 raw[8]; }; };
        LowScratch<Buf> sc;
        if (!sc) return E_OUTOFMEMORY;
        HRESULT hr = in->GetInputParameterDesc(i, sc->raw);
        if (hr >= 0 && sc->s.SemanticName && !(sc->s.SemanticName = mirror_str(sc->s.SemanticName)))
            return E_OUTOFMEMORY;
        return cut_desc(hr, &sc->s, d, SIGNATURE_DESC10, E_INVALIDARG);
    }
    virtual HRESULT WINAPI GetOutputParameterDesc(UINT i, void *d)
    {
        if (!d || !user_writable(d, SIGNATURE_DESC10)) return E_INVALIDARG;
        struct Buf { union { signature_desc11 s; UINT64 raw[8]; }; };
        LowScratch<Buf> sc;
        if (!sc) return E_OUTOFMEMORY;
        HRESULT hr = in->GetOutputParameterDesc(i, sc->raw);
        if (hr >= 0) {
            if (sc->s.SystemValueType >= 64u) sc->s.SystemValueType = 0;
            if (sc->s.SemanticName && !(sc->s.SemanticName = mirror_str(sc->s.SemanticName))) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(d, &sc->s, SIGNATURE_DESC10)) return E_INVALIDARG;
        }
        return hr;
    }
};
HRESULT WINAPI TT_NOSP CB10::GetDesc(void *d)
{
    struct buffer_desc10 { const char *Name; UINT Type, Variables, Size, uFlags; };
    if (!d || !user_writable(d, sizeof(buffer_desc10))) return E_FAIL;
    LowScratch<buffer_desc10> sc;
    if (!sc) return E_OUTOFMEMORY;
    HRESULT hr = in->GetDesc(sc.p);
    if (hr >= 0) {
        if (sc->Name && !(sc->Name = owner->mirror_str(sc->Name))) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(d, sc.p, sizeof(buffer_desc10))) return E_FAIL;
    }
    return hr;
}
Var10 *WINAPI CB10::GetVariableByIndex(UINT i) { return owner->wrap<Var10>(in->GetVariableByIndex(i)); }
Var10 *WINAPI CB10::GetVariableByName(const char *n)
{
    std::string nc;
    char *low_n = nullptr;
    if (n) {
        if (!tt_read_guest_astr(n, nc, SIZE_MAX)) return owner->wrap<Var10>(in->GetVariableByName(d3d10_empty_str()));
        if (nc.empty()) {
            n = d3d10_empty_str();
        } else {
            low_n = (char *)tt_heap_alloc(nc.size() + 1u, false);
            if (!low_n) return owner->wrap<Var10>(in->GetVariableByName(d3d10_empty_str()));
            memcpy(low_n, nc.c_str(), nc.size() + 1u);
            n = low_n;
        }
    }
    tt::UnwindUndo undo(low_n, d3d10_heap_free);
    Refl11Var *rv = in->GetVariableByName(n);
    undo.end();
    if (low_n) tt_heap_free(low_n);
    return owner->wrap<Var10>(rv);
}
HRESULT WINAPI Var10::GetDesc(void *d)
{
    if (!d || !user_writable(d, VARIABLE_DESC10)) return E_FAIL;
    struct Buf { union { variable_desc11 v; UINT64 raw[16]; }; };
    LowScratch<Buf> sc;
    if (!sc) return E_OUTOFMEMORY;
    HRESULT hr = in->GetDesc(sc->raw);
    if (hr >= 0) {
        if (sc->v.Name && !(sc->v.Name = owner->mirror_str(sc->v.Name))) return E_OUTOFMEMORY;
        if (sc->v.DefaultValue && sc->v.Size && !(sc->v.DefaultValue = owner->mirror_buf(sc->v.DefaultValue, sc->v.Size)))
            return E_OUTOFMEMORY;
    }
    return cut_desc(hr, &sc->v, d, VARIABLE_DESC10, E_FAIL);
}
Type10 *WINAPI Var10::GetType() { return owner->wrap<Type10>(in->GetType()); }
HRESULT WINAPI TT_NOSP Type10::GetDesc(void *d)
{
    if (!d || !user_writable(d, TYPE_DESC10)) return E_FAIL;
    struct Buf { UINT64 full[8]; };
    LowScratch<Buf> sc;
    if (!sc) return E_OUTOFMEMORY;
    return cut_desc(in->GetDesc(sc->full), sc->full, d, TYPE_DESC10, E_FAIL);
}
Type10 *WINAPI Type10::GetMemberTypeByIndex(UINT i) { return owner->wrap<Type10>(in->GetMemberTypeByIndex(i)); }
Type10 *WINAPI Type10::GetMemberTypeByName(const char *n)
{
    std::string nc;
    char *low_n = nullptr;
    if (n) {
        if (!tt_read_guest_astr(n, nc, SIZE_MAX)) return owner->wrap<Type10>(in->GetMemberTypeByName(d3d10_empty_str()));
        if (nc.empty()) {
            n = d3d10_empty_str();
        } else {
            low_n = (char *)tt_heap_alloc(nc.size() + 1u, false);
            if (!low_n) return owner->wrap<Type10>(in->GetMemberTypeByName(d3d10_empty_str()));
            memcpy(low_n, nc.c_str(), nc.size() + 1u);
            n = low_n;
        }
    }
    tt::UnwindUndo undo(low_n, d3d10_heap_free);
    Refl11Type *rt = in->GetMemberTypeByName(n);
    undo.end();
    if (low_n) tt_heap_free(low_n);
    return owner->wrap<Type10>(rt);
}
const char *WINAPI Type10::GetMemberTypeName(UINT i) { return owner->mirror_str(in->GetMemberTypeName(i)); }
}
static WINAPI HRESULT tt_D3D10ReflectShader(const void *code, SIZE_T n, void **out)
{
    void *nullp = nullptr;
    if (!out || !tt_poke_copy(out, &nullp, sizeof(nullp))) return E_INVALIDARG;
    tt_d3dc::DxbcBuf snap;
    if (tt_d3dc::snapshot_dxbc(code, n, snap, nullptr, E_INVALIDARG) < 0) return E_INVALIDARG;
    if (!d3d10_fx::find_dxbc_chunk(snap.data(), snap.size(), "RDEF", nullptr, nullptr))
        return E_INVALIDARG;
    d3d10_fx::FxBuf low_snap;
    if (!low_snap.assign(snap.data(), snap.size())) return E_OUTOFMEMORY;
    struct ReflectScratch { GUID iid; void *out; UINT64 full[32]; };
    LowScratch<ReflectScratch> rs;
    if (!rs) return E_OUTOFMEMORY;
    rs->iid = IID_ID3D11ShaderReflection_;
    rs->out = nullptr;
    HRESULT hr = D3DC_API("D3DReflect", HRESULT (WINAPI *)(const void *, SIZE_T, const GUID &, void **))(low_snap.data(), low_snap.size(), rs->iid, &rs->out);
    Refl11 *r = static_cast<Refl11 *>(rs->out);
    if (FAILED(hr) || !r) return FAILED(hr) ? hr : E_FAIL;
    memset(rs->full, 0, sizeof(rs->full));
    if (SUCCEEDED(r->GetDesc(rs->full))) {
        UINT ver = ((const UINT *)rs->full)[0];
        UINT stype = (ver >> 16) & 0xffffu;
        UINT maj = (ver >> 4) & 0xfu;
        if (stype > 2u || maj != 4u) { r->Release(); return E_INVALIDARG; }
    }
    Refl10 *w = new (std::nothrow) Refl10(r);
    if (!w) { r->Release(); return E_OUTOFMEMORY; }
    void *res = static_cast<tt::IUnknown *>(w);
    if (!user_writable(out, sizeof(*out)) || !tt_poke_copy(out, &res, sizeof(res))) {
        w->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}
typedef HRESULT (WINAPI *blob_part_t)(const void *, SIZE_T, void **);
static WINAPI TT_NOSP HRESULT d3d10_sig_blob(void **slot, const char *fn, const void *d, SIZE_T n, void **out)
{
    if (!out) return E_INVALIDARG;
    void *nullp = nullptr;
    if (!tt_poke_copy(out, &nullp, sizeof(nullp))) return E_FAIL;
    if (!d || !n || !user_readable(d, n)) return E_FAIL;
    return ((blob_part_t)tt_cached_builtin(slot, "d3dcompiler_47", fn))(d, n, out);
}
#define D3DC_SIG_BLOB(name, d, n, out) ({ static void *tt_slot_ = nullptr; d3d10_sig_blob(&tt_slot_, "" name, d, n, out); })
static WINAPI TT_NOSP HRESULT tt_D3D10GetInputSignatureBlob(const void *d, SIZE_T n, void **out) { return D3DC_SIG_BLOB("D3DGetInputSignatureBlob", d, n, out); }
static WINAPI TT_NOSP HRESULT tt_D3D10GetOutputSignatureBlob(const void *d, SIZE_T n, void **out) { return D3DC_SIG_BLOB("D3DGetOutputSignatureBlob", d, n, out); }
static WINAPI TT_NOSP HRESULT tt_D3D10GetInputAndOutputSignatureBlob(const void *d, SIZE_T n, void **out)
{ return D3DC_SIG_BLOB("D3DGetInputAndOutputSignatureBlob", d, n, out); }
static WINAPI TT_NOSP HRESULT tt_D3D10GetShaderDebugInfo(const void *d, SIZE_T n, void **out) { return D3DC_SIG_BLOB("D3DGetDebugInfo", d, n, out); }
#undef D3DC_SIG_BLOB

static WINAPI DWORD tt_D3D10GetVersion(void)
{
    typedef DWORD (WINAPI *core_ver_t)(void);
    auto fn = (core_ver_t)native("d3d10core.dll", "D3D10CoreGetVersion");
    if (fn) return fn();
    return 0x00070001u; /* D3D10 runtime version fallback when d3d10core.dll omits D3D10CoreGetVersion */
}

static WINAPI HRESULT tt_D3D10RegisterLayers(void)
{
    typedef HRESULT (WINAPI *core_reg_t)(void);
    auto fn = (core_reg_t)native("d3d10core.dll", "D3D10CoreRegisterLayers");
    if (fn) return fn();
    /* Win11 26100 d3d10/d3d10_1 return E_NOTIMPL. */
    return E_NOTIMPL;
}

TT_EXPORTS("d3d10", d3d10,
    TT_X(D3D10CreateDevice), TT_X(D3D10CreateDeviceAndSwapChain), TT_X(D3D10CreateBlob), TT_X(D3D10GetVertexShaderProfile),
    TT_X(D3D10GetPixelShaderProfile), TT_X(D3D10GetGeometryShaderProfile), TT_X(D3D10CreateEffectFromMemory),
    TT_X(D3D10CreateEffectPoolFromMemory), TT_X(D3D10CompileEffectFromMemory), TT_X(D3D10CompileShader), TT_X(D3D10ReflectShader),
    TT_X(D3D10DisassembleShader), TT_X(D3D10DisassembleEffect), TT_X(D3D10CreateStateBlock), TT_X(D3D10PreprocessShader), TT_X(D3D10GetInputSignatureBlob),
    TT_X(D3D10GetOutputSignatureBlob), TT_X(D3D10GetInputAndOutputSignatureBlob), TT_X(D3D10GetShaderDebugInfo),
    TT_X(D3D10GetVersion), TT_X(D3D10RegisterLayers),
    TT_X(D3D10StateBlockMaskDifference), TT_X(D3D10StateBlockMaskDisableAll), TT_X(D3D10StateBlockMaskDisableCapture),
    TT_X(D3D10StateBlockMaskEnableAll), TT_X(D3D10StateBlockMaskEnableCapture), TT_X(D3D10StateBlockMaskGetSetting),
    TT_X(D3D10StateBlockMaskIntersect), TT_X(D3D10StateBlockMaskUnion))
TT_EXPORTS("d3d10_1", d3d10_1,
    TT_X(D3D10CreateDevice1), TT_X(D3D10CreateDeviceAndSwapChain1), TT_X(D3D10CreateBlob), TT_X(D3D10GetVertexShaderProfile),
    TT_X(D3D10GetPixelShaderProfile), TT_X(D3D10GetGeometryShaderProfile),
    { "D3D10CreateEffectFromMemory", (void *)tt_D3D10CreateEffectFromMemory1 },
    { "D3D10CreateEffectPoolFromMemory", (void *)tt_D3D10CreateEffectPoolFromMemory1 },
    TT_X(D3D10CompileEffectFromMemory), TT_X(D3D10CompileShader), TT_X(D3D10ReflectShader),
    TT_X(D3D10DisassembleShader), TT_X(D3D10DisassembleEffect), TT_X(D3D10CreateStateBlock),
    TT_X(D3D10GetVersion), TT_X(D3D10RegisterLayers),
    TT_X(D3D10StateBlockMaskDifference),
    TT_X(D3D10StateBlockMaskDisableAll), TT_X(D3D10StateBlockMaskDisableCapture), TT_X(D3D10StateBlockMaskEnableAll),
    TT_X(D3D10StateBlockMaskEnableCapture), TT_X(D3D10StateBlockMaskGetSetting), TT_X(D3D10StateBlockMaskIntersect),
    TT_X(D3D10StateBlockMaskUnion))

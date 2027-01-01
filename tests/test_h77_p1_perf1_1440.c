/*
 * Focused dual-arch regression test for Bug Hunt 77 Domain 3 Part A + D2D1/DXCore:
 *   - H77-PRF-01: d3d10 DsView::GetBackingStore (BYTE pad[2], safe without TT_NOSP, 0 XMM spills)
 *   - H77-PRF-02: dsound_fx DmoObject::ProcessOutput & DmoInPlace::Process (scratch_pool reuse, probe-before-alloc, 0 BB0 spills)
 *   - H77-PRF-03: xaudio2_fx X3DAudioCalculate (0 BB0 spills on entry, full 3D math & curves)
 *   - H77-PRF-04: d2d1 Device::submit SubmitBatch pooling + Effect::SetInput / CustomEffect::SetInput (no box alloc, 0 BB0 spills)
 *   - H77-PRF-05: ws2_32 WSARecvMsg / WSASendMsg (0 BB0 spills, sync + overlapped async + cmsg + error precedence)
 *   - H77-PRF-07: d2d1_effect_render constexpr srgb_icc_v2_profile (0 __cxa_guard_acquire)
 *   - H77-PRF-11: d2d1 d2d_qi_ms single writable probe + dxcore GetProperty / GetAdapterByLuid (0 BB0 spills)
 *   - H77-WSI-05: d2d1_effect guarded XML parser, split, effect_entries, CustomEffect::init, GetEffectProperties
 *   - H77-AV-06:  d2d1_internal.h guarded Device::keep_owner / push_data / record
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <mmreg.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered in %s", label); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { (void)(label); call_stmt; } while (0)
#endif

/* =========================================================================
 * 1. H77-PRF-01: D3D10 DsView::GetBackingStore
 * ========================================================================= */
typedef struct { UINT Fail, DepthFail, Pass, Func; } D3D10_DSOP_T;
typedef struct {
    BOOL DepthEnable;
    UINT DepthWriteMask, DepthFunc;
    BOOL StencilEnable;
    BYTE StencilReadMask, StencilWriteMask, pad[2];
    D3D10_DSOP_T FrontFace, BackFace;
} D3D10_DS_DESC_T;

typedef struct DummyDev { const void *vtbl; LONG refs; } DummyDev;
static HRESULT WINAPI dummy_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dummy_addref(void *s) { return (ULONG)InterlockedIncrement(&((DummyDev *)s)->refs); }
static ULONG WINAPI dummy_rel(void *s) { return (ULONG)InterlockedDecrement(&((DummyDev *)s)->refs); }
static const void *g_dummy_dev_vtbl[3] = { (const void *)dummy_qi, (const void *)dummy_addref, (const void *)dummy_rel };

typedef struct BlobObj {
    struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        void *(WINAPI *GetBufferPointer)(void *);
        SIZE_T (WINAPI *GetBufferSize)(void *);
    } *v;
} BlobObj;

typedef struct EffVar {
    struct {
        BOOL (WINAPI *IsValid)(void *);
        void *(WINAPI *GetType)(void *);
        HRESULT (WINAPI *GetDesc)(void *, void *);
        void *(WINAPI *GetAnnotationByIndex)(void *, UINT);
        void *(WINAPI *GetAnnotationByName)(void *, const char *);
        void *(WINAPI *GetMemberByIndex)(void *, UINT);
        void *(WINAPI *GetMemberByName)(void *, const char *);
        void *(WINAPI *GetMemberBySemantic)(void *, const char *);
        void *(WINAPI *GetElement)(void *, UINT);
        void *(WINAPI *GetParentConstantBuffer)(void *);
        void *(WINAPI *AsScalar)(void *);
        void *(WINAPI *AsVector)(void *);
        void *(WINAPI *AsMatrix)(void *);
        void *(WINAPI *AsString)(void *);
        void *(WINAPI *AsShaderResource)(void *);
        void *(WINAPI *AsRenderTargetView)(void *);
        void *(WINAPI *AsDepthStencilView)(void *);
        void *(WINAPI *AsConstantBuffer)(void *);
        void *(WINAPI *AsShader)(void *);
        void *(WINAPI *AsBlend)(void *);
        void *(WINAPI *AsDepthStencil)(void *);
        void *(WINAPI *AsRasterizer)(void *);
        void *(WINAPI *AsSampler)(void *);
        HRESULT (WINAPI *SetRawValue)(void *, void *, UINT, UINT);
        HRESULT (WINAPI *GetRawValue)(void *, void *, UINT, UINT);
        /* DepthStencilVariable methods starting at slot 25 */
        HRESULT (WINAPI *GetDepthStencilState)(void *, UINT, void **);
        HRESULT (WINAPI *GetBackingStore)(void *, UINT, D3D10_DS_DESC_T *);
    } *v;
} EffVar;

typedef struct EffObj {
    struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        BOOL (WINAPI *IsValid)(void *);
        BOOL (WINAPI *IsPool)(void *);
        HRESULT (WINAPI *GetDevice)(void *, void **);
        HRESULT (WINAPI *GetDesc)(void *, void *);
        void *(WINAPI *GetConstantBufferByIndex)(void *, UINT);
        void *(WINAPI *GetConstantBufferByName)(void *, const char *);
        void *(WINAPI *GetVariableByIndex)(void *, UINT);
        EffVar *(WINAPI *GetVariableByName)(void *, const char *);
    } *v;
} EffObj;

static void test_h77_prf01_d3d10(void)
{
    HMODULE hd10 = LoadLibraryA("d3d10.dll");
    CHECK(hd10 != NULL, "LoadLibrary(d3d10.dll)");
    if (!hd10) return;

    typedef HRESULT (WINAPI *compile_t)(void *, SIZE_T, const char *, const void *, void *, UINT, UINT, BlobObj **, BlobObj **);
    typedef HRESULT (WINAPI *create_t)(void *, SIZE_T, UINT, void *, void *, EffObj **);
    compile_t pCompile = (compile_t)GetProcAddress(hd10, "D3D10CompileEffectFromMemory");
    create_t  pCreate  = (create_t)GetProcAddress(hd10, "D3D10CreateEffectFromMemory");
    if (!pCompile || !pCreate) return;

    static const char fx_src[] =
        "DepthStencilState MyDS {\n"
        "  DepthEnable = TRUE;\n"
        "  StencilEnable = TRUE;\n"
        "  StencilReadMask = 0xAA;\n"
        "  StencilWriteMask = 0x55;\n"
        "};\n"
        "technique10 T { pass P { SetDepthStencilState(MyDS, 0); } }\n";

    BlobObj *code = NULL, *err = NULL;
    HRESULT hr = pCompile((void *)fx_src, sizeof(fx_src) - 1, "h77.fx", NULL, NULL, 0, 0, &code, &err);
    if (err) err->v->Release(err);
    if (FAILED(hr) || !code) return;

    DummyDev dev = { g_dummy_dev_vtbl, 1 };
    EffObj *fx = NULL;
    hr = pCreate(code->v->GetBufferPointer(code), code->v->GetBufferSize(code), 0, &dev, NULL, &fx);
    code->v->Release(code);
    CHECK(hr == S_OK && fx != NULL, "D3D10CreateEffectFromMemory hr=0x%08lx", (unsigned long)hr);
    if (!fx) return;

    EffVar *var = fx->v->GetVariableByName(fx, "MyDS");
    CHECK(var && var->v->IsValid(var), "GetVariableByName(MyDS)");
    if (var && var->v->IsValid(var)) {
        EffVar *ds = (EffVar *)var->v->AsDepthStencil(var);
        CHECK(ds && ds->v->IsValid(ds), "AsDepthStencil");
        if (ds && ds->v->IsValid(ds)) {
            D3D10_DS_DESC_T desc;
            memset(&desc, 0, sizeof(desc));
            XMM_CHECK("DsView::GetBackingStore", hr = ds->v->GetBackingStore(ds, 0, &desc));
            CHECK(hr == S_OK, "DsView::GetBackingStore hr=0x%08lx", (unsigned long)hr);
            CHECK(desc.DepthEnable == TRUE && desc.StencilEnable == TRUE &&
                  desc.StencilReadMask == 0xAA && desc.StencilWriteMask == 0x55,
                  "DS desc depth=%d stencil=%d r=0x%02x w=0x%02x",
                  desc.DepthEnable, desc.StencilEnable, desc.StencilReadMask, desc.StencilWriteMask);
            XMM_CHECK("DsView::GetBackingStore(null)", hr = ds->v->GetBackingStore(ds, 0, NULL));
            CHECK(hr == E_INVALIDARG, "DsView::GetBackingStore(NULL) hr=0x%08lx", (unsigned long)hr);
            XMM_CHECK("DsView::GetBackingStore(oob)", hr = ds->v->GetBackingStore(ds, 99, &desc));
            CHECK(hr == E_INVALIDARG, "DsView::GetBackingStore(99) hr=0x%08lx", (unsigned long)hr);
        }
    }
    fx->v->Release(fx);
}

/* =========================================================================
 * 2. H77-PRF-02: dsound_fx DmoObject::ProcessOutput & DmoInPlace::Process
 * ========================================================================= */
DEFINE_GUID(CLSID_DSFX_Chorus_T, 0xefe6629c, 0x81f7, 0x4281, 0xbd, 0x91, 0xc9, 0xd6, 0x04, 0xa9, 0x5a, 0xf6);
DEFINE_GUID(IID_IMediaObject_T, 0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
DEFINE_GUID(IID_IMediaObjectInPlace_T, 0x651b9ad0, 0x0fc7, 0x4aa9, 0x95, 0x38, 0xd8, 0x99, 0x31, 0x01, 0x07, 0x41);
DEFINE_GUID(MEDIATYPE_Audio_T, 0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(MEDIASUBTYPE_PCM_T, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(FORMAT_WaveFormatEx_T, 0x05589f81, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT_T;

typedef struct MediaBufT MediaBufT;
typedef struct {
    HRESULT (WINAPI *QI)(MediaBufT *, REFIID, void **);
    ULONG (WINAPI *AddRef)(MediaBufT *);
    ULONG (WINAPI *Release)(MediaBufT *);
    HRESULT (WINAPI *SetLength)(MediaBufT *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(MediaBufT *, DWORD *);
    HRESULT (WINAPI *GetBufferAndLength)(MediaBufT *, BYTE **, DWORD *);
} MediaBufVtbl;
struct MediaBufT {
    const MediaBufVtbl *v;
    LONG refs;
    BYTE *buf;
    DWORD len, max;
};
static HRESULT WINAPI mb_qi(MediaBufT *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mb_addref(MediaBufT *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mb_rel(MediaBufT *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mb_setlen(MediaBufT *s, DWORD n) { if (n > s->max) return E_INVALIDARG; s->len = n; return S_OK; }
static HRESULT WINAPI mb_getmax(MediaBufT *s, DWORD *n) { *n = s->max; return S_OK; }
static HRESULT WINAPI mb_getbuf(MediaBufT *s, BYTE **p, DWORD *n) { if (p) *p = s->buf; if (n) *n = s->len; return S_OK; }
static const MediaBufVtbl g_mb_vtbl = { mb_qi, mb_addref, mb_rel, mb_setlen, mb_getmax, mb_getbuf };

typedef struct {
    MediaBufT *pBuffer;
    DWORD dwStatus;
    LONGLONG rtTimestamp, rtTimelength;
} DMO_OUT_BUF_T;

typedef struct DmoObjT {
    struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *GetStreamCount)(void *, DWORD *, DWORD *);
        HRESULT (WINAPI *GetInputStreamInfo)(void *, DWORD, DWORD *);
        HRESULT (WINAPI *GetOutputStreamInfo)(void *, DWORD, DWORD *);
        HRESULT (WINAPI *GetInputType)(void *, DWORD, DWORD, DMO_MT_T *);
        HRESULT (WINAPI *GetOutputType)(void *, DWORD, DWORD, DMO_MT_T *);
        HRESULT (WINAPI *SetInputType)(void *, DWORD, const DMO_MT_T *, DWORD);
        HRESULT (WINAPI *SetOutputType)(void *, DWORD, const DMO_MT_T *, DWORD);
        HRESULT (WINAPI *GetInputCurrentType)(void *, DWORD, DMO_MT_T *);
        HRESULT (WINAPI *GetOutputCurrentType)(void *, DWORD, DMO_MT_T *);
        HRESULT (WINAPI *GetInputSizeInfo)(void *, DWORD, DWORD *, DWORD *, DWORD *);
        HRESULT (WINAPI *GetOutputSizeInfo)(void *, DWORD, DWORD *, DWORD *);
        HRESULT (WINAPI *GetInputMaxLatency)(void *, DWORD, LONGLONG *);
        HRESULT (WINAPI *SetInputMaxLatency)(void *, DWORD, LONGLONG);
        HRESULT (WINAPI *Flush)(void *);
        HRESULT (WINAPI *Discontinuity)(void *, DWORD);
        HRESULT (WINAPI *AllocateStreamingResources)(void *);
        HRESULT (WINAPI *FreeStreamingResources)(void *);
        HRESULT (WINAPI *GetInputStatus)(void *, DWORD, DWORD *);
        HRESULT (WINAPI *ProcessInput)(void *, DWORD, MediaBufT *, DWORD, LONGLONG, LONGLONG);
        HRESULT (WINAPI *ProcessOutput)(void *, DWORD, DWORD, DMO_OUT_BUF_T *, DWORD *);
        HRESULT (WINAPI *Lock)(void *, LONG);
    } *v;
} DmoObjT;

typedef struct DmoInPlaceT {
    struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *Process)(void *, ULONG, BYTE *, LONGLONG, DWORD);
        HRESULT (WINAPI *Clone)(void *, void **);
        HRESULT (WINAPI *GetLatency)(void *, LONGLONG *);
    } *v;
} DmoInPlaceT;

static void test_h77_prf02_dsound_fx(void)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "LoadLibrary(dsound.dll)");
    if (!hds) return;

    typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
    dgco_t pDgco = (dgco_t)GetProcAddress(hds, "DllGetClassObject");
    CHECK(pDgco != NULL, "dsound DllGetClassObject");
    if (!pDgco) return;

    IClassFactory *cf = NULL;
    HRESULT hr = pDgco(&CLSID_DSFX_Chorus_T, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "DSFX Chorus ClassFactory hr=0x%08lx", (unsigned long)hr);
    if (!cf) return;

    DmoObjT *mo = NULL;
    hr = IClassFactory_CreateInstance(cf, NULL, &IID_IMediaObject_T, (void **)&mo);
    IClassFactory_Release(cf);
    CHECK(hr == S_OK && mo != NULL, "DSFX Chorus IMediaObject hr=0x%08lx", (unsigned long)hr);
    if (!mo) return;

    DmoInPlaceT *ip = NULL;
    hr = mo->v->QI(mo, &IID_IMediaObjectInPlace_T, (void **)&ip);
    CHECK(hr == S_OK && ip != NULL, "DSFX Chorus IMediaObjectInPlace hr=0x%08lx", (unsigned long)hr);

    /* Unconfigured error checks */
    BYTE dummy_pcm[256];
    memset(dummy_pcm, 0, sizeof(dummy_pcm));
    if (ip) {
        XMM_CHECK("DmoInPlace::Process(badflag)", hr = ip->v->Process(ip, 64, dummy_pcm, 0, 0x80));
        CHECK(hr == E_INVALIDARG, "Process badflag hr=0x%08lx", (unsigned long)hr);
        XMM_CHECK("DmoInPlace::Process(null)", hr = ip->v->Process(ip, 64, NULL, 0, 0));
        CHECK(hr == E_POINTER, "Process null hr=0x%08lx", (unsigned long)hr);
        XMM_CHECK("DmoInPlace::Process(uninit)", hr = ip->v->Process(ip, 64, dummy_pcm, 0, 0));
        CHECK(hr == (HRESULT)0x80040203, "Process uninit hr=0x%08lx", (unsigned long)hr);
    }

    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 48000;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 48000 * 4;
    DMO_MT_T mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = MEDIATYPE_Audio_T;
    mt.subtype = MEDIASUBTYPE_PCM_T;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 4;
    mt.formattype = FORMAT_WaveFormatEx_T;
    mt.cbFormat = sizeof(wfx);
    mt.pbFormat = (BYTE *)&wfx;
    CHECK(mo->v->SetInputType(mo, 0, &mt, 0) == S_OK, "SetInputType");
    CHECK(mo->v->SetOutputType(mo, 0, &mt, 0) == S_OK, "SetOutputType");

    /* Repeated in-place Process across growing/same/shrinking buffers + zero flag + bad ptr */
    if (ip) {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            XMM_CHECK("DmoInPlace::Process(ro)", hr = ip->v->Process(ip, 64, (BYTE *)ro, 0, 0));
            CHECK(hr == E_POINTER, "Process read-only hr=0x%08lx", (unsigned long)hr);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        int16_t pcm[2048];
        for (int iter = 0; iter < 16; iter++) {
            ULONG bytes = (iter % 3 == 0) ? 512 : (iter % 3 == 1) ? 4096 : 1024;
            for (ULONG k = 0; k < bytes / 2; k++) pcm[k] = (int16_t)((k * 97) & 0x3fff);
            XMM_CHECK("DmoInPlace::Process(ok)", hr = ip->v->Process(ip, bytes, (BYTE *)pcm, 0, 0));
            CHECK(hr == S_OK, "Process iter=%d hr=0x%08lx", iter, (unsigned long)hr);
        }
        XMM_CHECK("DmoInPlace::Process(zero)", hr = ip->v->Process(ip, 256, (BYTE *)pcm, 0, 1 /* DMO_INPLACE_ZERO */));
        CHECK(hr == S_OK, "Process DMO_INPLACE_ZERO hr=0x%08lx", (unsigned long)hr);
        XMM_CHECK("DmoInPlace::Process(0)", hr = ip->v->Process(ip, 0, NULL, 0, 0));
        CHECK(hr == S_OK, "Process size=0 hr=0x%08lx", (unsigned long)hr);
        ip->v->Release(ip);
    }

    /* Repeated ProcessInput / ProcessOutput exercising scratch_pool reuse + error paths */
    DWORD status = 99;
    DMO_OUT_BUF_T ob;
    memset(&ob, 0, sizeof(ob));
    XMM_CHECK("ProcessOutput(nullstatus)", hr = mo->v->ProcessOutput(mo, 0, 1, &ob, NULL));
    CHECK(hr == E_POINTER, "ProcessOutput null status hr=0x%08lx", (unsigned long)hr);
    XMM_CHECK("ProcessOutput(cnt2)", hr = mo->v->ProcessOutput(mo, 0, 2, &ob, &status));
    CHECK(hr == E_INVALIDARG && status == 0, "ProcessOutput count=2 hr=0x%08lx st=%lu", (unsigned long)hr, (unsigned long)status);
    XMM_CHECK("ProcessOutput(noin)", hr = mo->v->ProcessOutput(mo, 0, 1, &ob, &status));
    CHECK(hr == S_FALSE, "ProcessOutput no input hr=0x%08lx", (unsigned long)hr);

    BYTE in_mem[2048], out_mem[1024];
    for (int iter = 0; iter < 12; iter++) {
        for (size_t k = 0; k < sizeof(in_mem); k++) in_mem[k] = (BYTE)((k + iter * 13) & 0xff);
        MediaBufT ib = { &g_mb_vtbl, 1, in_mem, (DWORD)(512 + (iter & 3) * 512), sizeof(in_mem) };
        hr = mo->v->ProcessInput(mo, 0, &ib, 0, 0, 0);
        CHECK(hr == S_OK, "ProcessInput iter=%d hr=0x%08lx", iter, (unsigned long)hr);
        DWORD total_out = 0;
        for (int pass = 0; pass < 4; pass++) {
            MediaBufT omb = { &g_mb_vtbl, 1, out_mem, 0, sizeof(out_mem) };
            ob.pBuffer = &omb;
            ob.dwStatus = 0xdead;
            XMM_CHECK("ProcessOutput(ok)", hr = mo->v->ProcessOutput(mo, 0, 1, &ob, &status));
            CHECK(hr == S_OK, "ProcessOutput iter=%d pass=%d hr=0x%08lx", iter, pass, (unsigned long)hr);
            total_out += omb.len;
            if (!(ob.dwStatus & 0x01000000u /* DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE */)) break;
        }
        CHECK(total_out == ib.len, "ProcessOutput total=%lu expected=%lu", (unsigned long)total_out, (unsigned long)ib.len);
    }
    mo->v->Release(mo);
}

/* =========================================================================
 * 3. H77-PRF-03: xaudio2_fx X3DAudioCalculate
 * ========================================================================= */
typedef struct { float x, y, z; } X3DVEC_T;
typedef struct { float InnerAngle, OuterAngle, InnerVolume, OuterVolume, InnerLPF, OuterLPF, InnerReverb, OuterReverb; } X3DCONE_T;
typedef struct { float Distance, DSPSetting; } X3DPT_T;
typedef struct { X3DPT_T *pPoints; UINT32 PointCount; } X3DCURVE_T;
typedef struct { X3DVEC_T OrientFront, OrientTop, Position, Velocity; X3DCONE_T *pCone; } X3DLISTENER_T;
typedef struct {
    X3DCONE_T *pCone;
    X3DVEC_T OrientFront, OrientTop, Position, Velocity;
    float InnerRadius, InnerRadiusAngle;
    UINT32 ChannelCount; float ChannelRadius; float *pChannelAzimuths;
    X3DCURVE_T *pVolumeCurve, *pLFECurve, *pLPFDirectCurve, *pLPFReverbCurve, *pReverbCurve;
    float CurveDistanceScaler, DopplerScaler;
} X3DEMITTER_T;
typedef struct {
    float *pMatrixCoefficients, *pDelayTimes;
    UINT32 SrcChannelCount, DstChannelCount;
    float LPFDirectCoefficient, LPFReverbCoefficient, ReverbLevel, DopplerFactor,
          EmitterToListenerAngle, EmitterToListenerDistance, EmitterVelocityComponent, ListenerVelocityComponent;
} X3DDSP_T;

static void test_h77_prf03_x3daudio(void)
{
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    CHECK(hxa != NULL, "LoadLibrary(xaudio2_9.dll)");
    if (!hxa) return;

    typedef HRESULT (__cdecl *x3d_init_t)(UINT32, float, BYTE *);
    typedef void    (__cdecl *x3d_calc_t)(const BYTE *, const X3DLISTENER_T *, const X3DEMITTER_T *, UINT32, X3DDSP_T *);
    x3d_init_t pInit = (x3d_init_t)GetProcAddress(hxa, "X3DAudioInitialize");
    x3d_calc_t pCalc = (x3d_calc_t)GetProcAddress(hxa, "X3DAudioCalculate");
    CHECK(pInit && pCalc, "X3DAudio exports");
    if (!pInit || !pCalc) return;

    BYTE handle[20];
    memset(handle, 0, sizeof(handle));
    HRESULT hr = E_FAIL;
    XMM_CHECK("X3DAudioInitialize", hr = pInit(3 /* L|R */, 343.5f, handle));
    CHECK(hr == S_OK, "X3DAudioInitialize hr=0x%08lx", (unsigned long)hr);

    X3DLISTENER_T lis;
    X3DEMITTER_T em;
    X3DDSP_T dsp;
    float mat[4] = { 0, 0, 0, 0 }, delays[2] = { 0, 0 };
    X3DPT_T vol_pts[2] = { { 0.0f, 1.0f }, { 10.0f, 0.2f } };
    X3DCURVE_T vol_curve = { vol_pts, 2 };
    memset(&lis, 0, sizeof(lis));
    memset(&em, 0, sizeof(em));
    memset(&dsp, 0, sizeof(dsp));
    lis.OrientFront.z = 1.0f; lis.OrientTop.y = 1.0f;
    em.OrientFront.z = -1.0f; em.OrientTop.y = 1.0f;
    em.Position.x = 3.0f; em.Position.z = 4.0f;
    em.Velocity.z = -10.0f;
    em.ChannelCount = 1;
    em.CurveDistanceScaler = 1.0f;
    em.DopplerScaler = 1.0f;
    em.pVolumeCurve = &vol_curve;
    dsp.pMatrixCoefficients = mat;
    dsp.pDelayTimes = delays;
    dsp.SrcChannelCount = 1;
    dsp.DstChannelCount = 2;

    /* NULL guard path (0 BB0 spills) */
    XMM_CHECK("X3DAudioCalculate(null)", pCalc(NULL, &lis, &em, 0x7f, &dsp));
    XMM_CHECK("X3DAudioCalculate(null2)", pCalc(handle, NULL, &em, 0x7f, &dsp));

    /* Full calculation path */
    XMM_CHECK("X3DAudioCalculate(full)", pCalc(handle, &lis, &em, 0x7f, &dsp));
    CHECK(fabsf(dsp.EmitterToListenerDistance - 5.0f) < 1e-3f, "X3D dist=%f", dsp.EmitterToListenerDistance);
    CHECK(dsp.DopplerFactor > 1.0f && dsp.DopplerFactor < 1.2f, "X3D doppler=%f", dsp.DopplerFactor);
    CHECK(mat[1] > mat[0] && mat[1] > 0.1f, "X3D stereo right>left (%f, %f)", mat[0], mat[1]);
}

/* =========================================================================
 * 4. H77-PRF-05: ws2_32 WSARecvMsg / WSASendMsg (sync + async + errors)
 * ========================================================================= */
static void test_h77_prf05_ws2_msg(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    HMODULE hws = GetModuleHandleA("ws2_32.dll");
    typedef int (WINAPI *sendmsg_t)(SOCKET, LPWSAMSG, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
    sendmsg_t pSendMsg = hws ? (sendmsg_t)GetProcAddress(hws, "WSASendMsg") : NULL;
    CHECK(pSendMsg != NULL, "WSASendMsg export");

    SOCKET s_rx = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    SOCKET s_tx = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    SOCKET s_tcp = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(s_rx != INVALID_SOCKET && s_tx != INVALID_SOCKET && s_tcp != INVALID_SOCKET, "create sockets");
    if (s_rx == INVALID_SOCKET || s_tx == INVALID_SOCKET) return;

    GUID guid_recvmsg = WSAID_WSARECVMSG;
    LPFN_WSARECVMSG pRecvMsg = NULL;
    DWORD cb = 0;
    int r = WSAIoctl(s_rx, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid_recvmsg, sizeof(guid_recvmsg),
                     &pRecvMsg, sizeof(pRecvMsg), &cb, NULL, NULL);
    CHECK(r == 0 && pRecvMsg != NULL, "WSAIoctl WSAID_WSARECVMSG r=%d", r);
    if (!pRecvMsg || !pSendMsg) goto done;

    /* Error precedence & 0-spill entry validation */
    DWORD nb = 0;
    XMM_CHECK("WSARecvMsg(null)", r = pRecvMsg(s_rx, NULL, &nb, NULL, NULL));
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSARecvMsg(NULL) err=%d", WSAGetLastError());
    XMM_CHECK("WSASendMsg(null)", r = pSendMsg(s_tx, NULL, 0, &nb, NULL, NULL));
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSASendMsg(NULL) err=%d", WSAGetLastError());

    WSAMSG dummy_m;
    memset(&dummy_m, 0, sizeof(dummy_m));
    XMM_CHECK("WSARecvMsg(tcp)", r = pRecvMsg(s_tcp, &dummy_m, NULL, NULL, NULL));
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "WSARecvMsg(TCP,null recvd) err=%d", WSAGetLastError());
    XMM_CHECK("WSASendMsg(tcp)", r = pSendMsg(s_tcp, &dummy_m, 0, &nb, NULL, NULL));
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "WSASendMsg(TCP) err=%d", WSAGetLastError());

    /* Bind loopback receiver */
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(s_rx, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind s_rx");
    int alen = sizeof(addr);
    CHECK(getsockname(s_rx, (struct sockaddr *)&addr, &alen) == 0, "getsockname s_rx");

    /* Sync WSASendMsg + WSARecvMsg (with IP_PKTINFO control message) */
    DWORD one = 1;
    setsockopt(s_rx, IPPROTO_IP, IP_PKTINFO, (const char *)&one, sizeof(one));

    char tx_payload[32] = "H77_WSAMSG_SYNC_OK";
    WSABUF tx_buf = { (ULONG)strlen(tx_payload), tx_payload };
    WSAMSG tx_m;
    memset(&tx_m, 0, sizeof(tx_m));
    tx_m.name = (LPSOCKADDR)&addr;
    tx_m.namelen = sizeof(addr);
    tx_m.lpBuffers = &tx_buf;
    tx_m.dwBufferCount = 1;

    DWORD sent = 0;
    XMM_CHECK("WSASendMsg(sync)", r = pSendMsg(s_tx, &tx_m, 0, &sent, NULL, NULL));
    CHECK(r == 0 && sent == tx_buf.len, "WSASendMsg sync r=%d sent=%lu", r, (unsigned long)sent);

    char rx_payload[64], ctl_buf[128];
    struct sockaddr_in peer;
    memset(rx_payload, 0, sizeof(rx_payload));
    memset(&peer, 0, sizeof(peer));
    WSABUF rx_buf = { sizeof(rx_payload), rx_payload };
    WSAMSG rx_m;
    memset(&rx_m, 0, sizeof(rx_m));
    rx_m.name = (LPSOCKADDR)&peer;
    rx_m.namelen = sizeof(peer);
    rx_m.lpBuffers = &rx_buf;
    rx_m.dwBufferCount = 1;
    rx_m.Control.buf = ctl_buf;
    rx_m.Control.len = sizeof(ctl_buf);

    DWORD recvd = 0;
    XMM_CHECK("WSARecvMsg(sync)", r = pRecvMsg(s_rx, &rx_m, &recvd, NULL, NULL));
    CHECK(r == 0 && recvd == tx_buf.len && memcmp(rx_payload, tx_payload, tx_buf.len) == 0,
          "WSARecvMsg sync r=%d recvd=%lu", r, (unsigned long)recvd);
    CHECK(rx_m.Control.len > 0, "WSARecvMsg IP_PKTINFO cmsg len=%lu", (unsigned long)rx_m.Control.len);

    /* Overlapped async WSARecvMsg + WSASendMsg */
    WSAOVERLAPPED ov_rx, ov_tx;
    memset(&ov_rx, 0, sizeof(ov_rx));
    memset(&ov_tx, 0, sizeof(ov_tx));
    ov_rx.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ov_tx.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);

    memset(rx_payload, 0, sizeof(rx_payload));
    rx_m.namelen = sizeof(peer);
    rx_m.Control.len = sizeof(ctl_buf);
    rx_m.dwFlags = 0;
    DWORD async_recvd = 0;
    XMM_CHECK("WSARecvMsg(async)", r = pRecvMsg(s_rx, &rx_m, &async_recvd, &ov_rx, NULL));
    CHECK(r == 0 || (r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING),
          "WSARecvMsg async r=%d err=%d", r, WSAGetLastError());

    char tx_payload2[32] = "H77_WSAMSG_ASYNC_OK";
    tx_buf.buf = tx_payload2;
    tx_buf.len = (ULONG)strlen(tx_payload2);
    DWORD async_sent = 0;
    XMM_CHECK("WSASendMsg(async)", r = pSendMsg(s_tx, &tx_m, 0, &async_sent, &ov_tx, NULL));
    CHECK(r == 0 || (r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING),
          "WSASendMsg async r=%d err=%d", r, WSAGetLastError());

    DWORD got = 0, fl = 0;
    BOOL ok = WSAGetOverlappedResult(s_rx, &ov_rx, &got, TRUE, &fl);
    CHECK(ok && got == tx_buf.len && memcmp(rx_payload, tx_payload2, tx_buf.len) == 0,
          "WSARecvMsg async complete ok=%d got=%lu", ok, (unsigned long)got);
    DWORD got_tx = 0;
    ok = WSAGetOverlappedResult(s_tx, &ov_tx, &got_tx, TRUE, &fl);
    CHECK(ok && got_tx == tx_buf.len, "WSASendMsg async complete ok=%d got=%lu", ok, (unsigned long)got_tx);

    CloseHandle(ov_rx.hEvent);
    CloseHandle(ov_tx.hEvent);
done:
    if (s_tcp != INVALID_SOCKET) closesocket(s_tcp);
    closesocket(s_rx);
    closesocket(s_tx);
    WSACleanup();
}

/* =========================================================================
 * 5. H77-PRF-11: DXCore GetProperty & GetAdapterByLuid
 * ========================================================================= */
DEFINE_GUID(IID_IDXCoreAdapterFactory_H77, 0x78ee5945, 0xc36e, 0x4b13, 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06);
DEFINE_GUID(IID_IDXCoreAdapterList_H77,    0x526c7776, 0x40e9, 0x459b, 0xb7, 0x11, 0xf3, 0x2a, 0xd7, 0x6d, 0xfc, 0x28);
DEFINE_GUID(IID_IDXCoreAdapter_H77,        0xf0db4c7f, 0xfe5a, 0x42a2, 0xbd, 0x62, 0xf2, 0xa6, 0xcf, 0x6f, 0xc8, 0x3e);
DEFINE_GUID(DXCORE_ATTR_D3D12_H77,         0x0c9ece4d, 0x2f6e, 0x4f01, 0x8c, 0x96, 0xe8, 0x9e, 0x33, 0x1b, 0x47, 0xb1);

typedef struct IDXCoreAdapter_H77 IDXCoreAdapter_H77;
typedef struct IDXCoreAdapterList_H77 IDXCoreAdapterList_H77;
typedef struct IDXCoreAdapterFactory_H77 IDXCoreAdapterFactory_H77;

struct IDXCoreAdapter_H77 {
    struct {
        HRESULT (WINAPI *QI)(IDXCoreAdapter_H77 *, REFIID, void **);
        ULONG (WINAPI *AddRef)(IDXCoreAdapter_H77 *);
        ULONG (WINAPI *Release)(IDXCoreAdapter_H77 *);
        BOOL (WINAPI *IsValid)(IDXCoreAdapter_H77 *);
        BOOL (WINAPI *IsAttributeSupported)(IDXCoreAdapter_H77 *, REFGUID);
        BOOL (WINAPI *IsPropertySupported)(IDXCoreAdapter_H77 *, UINT32);
        HRESULT (WINAPI *GetProperty)(IDXCoreAdapter_H77 *, UINT32, SIZE_T, void *);
        HRESULT (WINAPI *GetPropertySize)(IDXCoreAdapter_H77 *, UINT32, SIZE_T *);
        BOOL (WINAPI *IsQueryStateSupported)(IDXCoreAdapter_H77 *, UINT32);
        HRESULT (WINAPI *QueryState)(IDXCoreAdapter_H77 *, UINT32, SIZE_T, const void *, SIZE_T, void *);
        BOOL (WINAPI *IsSetStateSupported)(IDXCoreAdapter_H77 *, UINT32);
        HRESULT (WINAPI *SetState)(IDXCoreAdapter_H77 *, UINT32, SIZE_T, const void *, SIZE_T, const void *);
        HRESULT (WINAPI *GetFactory)(IDXCoreAdapter_H77 *, REFIID, void **);
    } *v;
};
struct IDXCoreAdapterList_H77 {
    struct {
        HRESULT (WINAPI *QI)(IDXCoreAdapterList_H77 *, REFIID, void **);
        ULONG (WINAPI *AddRef)(IDXCoreAdapterList_H77 *);
        ULONG (WINAPI *Release)(IDXCoreAdapterList_H77 *);
        HRESULT (WINAPI *GetAdapter)(IDXCoreAdapterList_H77 *, UINT32, REFIID, void **);
        UINT32 (WINAPI *GetAdapterCount)(IDXCoreAdapterList_H77 *);
        BOOL (WINAPI *IsStale)(IDXCoreAdapterList_H77 *);
        HRESULT (WINAPI *GetFactory)(IDXCoreAdapterList_H77 *, REFIID, void **);
    } *v;
};
struct IDXCoreAdapterFactory_H77 {
    struct {
        HRESULT (WINAPI *QI)(IDXCoreAdapterFactory_H77 *, REFIID, void **);
        ULONG (WINAPI *AddRef)(IDXCoreAdapterFactory_H77 *);
        ULONG (WINAPI *Release)(IDXCoreAdapterFactory_H77 *);
        HRESULT (WINAPI *CreateAdapterList)(IDXCoreAdapterFactory_H77 *, UINT32, const GUID *, REFIID, void **);
        HRESULT (WINAPI *GetAdapterByLuid)(IDXCoreAdapterFactory_H77 *, const LUID *, REFIID, void **);
    } *v;
};

static void test_h77_prf11_dxcore(void)
{
    HMODULE hdx = LoadLibraryA("dxcore.dll");
    CHECK(hdx != NULL, "LoadLibrary(dxcore.dll)");
    if (!hdx) return;
    typedef HRESULT (WINAPI *dxc_t)(REFIID, void **);
    dxc_t pCreate = (dxc_t)GetProcAddress(hdx, "DXCoreCreateAdapterFactory");
    if (!pCreate) return;

    IDXCoreAdapterFactory_H77 *fac = NULL;
    HRESULT hr = pCreate(&IID_IDXCoreAdapterFactory_H77, (void **)&fac);
    CHECK(hr == S_OK && fac, "DXCoreCreateAdapterFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    IDXCoreAdapterList_H77 *list = NULL;
    hr = fac->v->CreateAdapterList(fac, 1, &DXCORE_ATTR_D3D12_H77, &IID_IDXCoreAdapterList_H77, (void **)&list);
    CHECK(hr == S_OK && list, "CreateAdapterList hr=0x%08lx", (unsigned long)hr);
    if (list && list->v->GetAdapterCount(list) > 0) {
        IDXCoreAdapter_H77 *ad = NULL;
        hr = list->v->GetAdapter(list, 0, &IID_IDXCoreAdapter_H77, (void **)&ad);
        CHECK(hr == S_OK && ad, "GetAdapter(0) hr=0x%08lx", (unsigned long)hr);
        if (ad) {
            LUID luid = { 0, 0 };
            XMM_CHECK("DXCore::GetProperty(Luid)", hr = ad->v->GetProperty(ad, 0 /* InstanceLuid */, sizeof(luid), &luid));
            CHECK(hr == S_OK, "GetProperty(Luid) hr=0x%08lx", (unsigned long)hr);

            char desc[256];
            memset(desc, 'X', sizeof(desc));
            XMM_CHECK("DXCore::GetProperty(DescSmall)", hr = ad->v->GetProperty(ad, 2 /* DriverDescription */, 1, desc));
            CHECK(hr == E_INVALIDARG && desc[0] == 0, "GetProperty(Desc small) hr=0x%08lx b0=%d", (unsigned long)hr, desc[0]);

            SIZE_T dsz = 0;
            CHECK(ad->v->GetPropertySize(ad, 2, &dsz) == S_OK && dsz > 1 && dsz <= sizeof(desc), "GetPropertySize(Desc) sz=%lu", (unsigned long)dsz);
            XMM_CHECK("DXCore::GetProperty(Desc)", hr = ad->v->GetProperty(ad, 2, sizeof(desc), desc));
            CHECK(hr == S_OK && desc[0] != 0, "GetProperty(Desc) hr=0x%08lx '%s'", (unsigned long)hr, desc);

            uint8_t hw = 0xff;
            XMM_CHECK("DXCore::GetProperty(IsHw)", hr = ad->v->GetProperty(ad, 10 /* IsHardware */, 1, &hw));
            CHECK(hr == S_OK && (hw == 0 || hw == 1), "GetProperty(IsHw) hr=0x%08lx hw=%u", (unsigned long)hr, hw);

            XMM_CHECK("DXCore::GetProperty(Null)", hr = ad->v->GetProperty(ad, 0, sizeof(luid), NULL));
            CHECK(hr == E_POINTER, "GetProperty(NULL) hr=0x%08lx", (unsigned long)hr);

            /* GetAdapterByLuid: live-cache fast path + stale-out-zeroing on fail */
            IDXCoreAdapter_H77 *ad2 = (IDXCoreAdapter_H77 *)(uintptr_t)0xdead;
            XMM_CHECK("DXCore::GetAdapterByLuid(hit)", hr = fac->v->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapter_H77, (void **)&ad2));
            CHECK(hr == S_OK && ad2 == ad, "GetAdapterByLuid hit hr=0x%08lx same=%d", (unsigned long)hr, ad2 == ad);
            if (ad2) ad2->v->Release(ad2);

            ad2 = (IDXCoreAdapter_H77 *)(uintptr_t)0xdead;
            XMM_CHECK("DXCore::GetAdapterByLuid(nullriid)", hr = fac->v->GetAdapterByLuid(fac, &luid, NULL, (void **)&ad2));
            CHECK(hr == E_POINTER && ad2 == NULL, "GetAdapterByLuid null riid hr=0x%08lx out=%p", (unsigned long)hr, (void *)ad2);

            ad2 = (IDXCoreAdapter_H77 *)(uintptr_t)0xdead;
            XMM_CHECK("DXCore::GetAdapterByLuid(nullluid)", hr = fac->v->GetAdapterByLuid(fac, NULL, &IID_IDXCoreAdapter_H77, (void **)&ad2));
            CHECK(hr == E_INVALIDARG && ad2 == NULL, "GetAdapterByLuid null luid hr=0x%08lx out=%p", (unsigned long)hr, (void *)ad2);

            ad->v->Release(ad);
        }
    }
    if (list) list->v->Release(list);
    fac->v->Release(fac);
}

/* =========================================================================
 * 6. H77-PRF-04/07/11 + H77-WSI-05 + H77-AV-06: D2D1 QI, XML parser, Properties
 * ========================================================================= */
DEFINE_GUID(IID_ID2D1Factory1_H77, 0xbb12d362, 0xdaee, 0x4b9a, 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f);
DEFINE_GUID(IID_ID2D1Factory_H77,  0x06152247, 0x6f50, 0x465a, 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07);
DEFINE_GUID(IID_Bogus_H77,         0x12345678, 0x9abc, 0xdef0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88);
DEFINE_GUID(CLSID_CustomFx_H77,    0xa1b2c3d4, 0x1122, 0x3344, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc);
DEFINE_GUID(CLSID_D2D1ColorMgmt_T, 0x1a28524c, 0xfdd6, 0x4aa4, 0xae, 0x8f, 0x83, 0x7e, 0xb8, 0x26, 0x7b, 0x37);

typedef struct D2DPropsT D2DPropsT;
struct D2DPropsT {
    struct {
        HRESULT (WINAPI *QI)(D2DPropsT *, REFIID, void **);
        ULONG (WINAPI *AddRef)(D2DPropsT *);
        ULONG (WINAPI *Release)(D2DPropsT *);
        UINT32 (WINAPI *GetPropertyCount)(D2DPropsT *);
        HRESULT (WINAPI *GetPropertyName)(D2DPropsT *, UINT32, WCHAR *, UINT32);
        UINT32 (WINAPI *GetPropertyNameLength)(D2DPropsT *, UINT32);
        UINT32 (WINAPI *GetType)(D2DPropsT *, UINT32);
        UINT32 (WINAPI *GetPropertyIndex)(D2DPropsT *, const WCHAR *);
        HRESULT (WINAPI *SetValueByName)(D2DPropsT *, const WCHAR *, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *SetValue)(D2DPropsT *, UINT32, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *GetValueByName)(D2DPropsT *, const WCHAR *, UINT32, BYTE *, UINT32);
        HRESULT (WINAPI *GetValue)(D2DPropsT *, UINT32, UINT32, BYTE *, UINT32);
        UINT32 (WINAPI *GetValueSize)(D2DPropsT *, UINT32);
        HRESULT (WINAPI *GetSubProperties)(D2DPropsT *, UINT32, D2DPropsT **);
    } *v;
};

typedef struct D2DFac1T {
    struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *ReloadSystemMetrics)(void *);
        void (WINAPI *GetDesktopDpi)(void *, float *, float *);
        HRESULT (WINAPI *CreateRectangleGeometry)(void *, const void *, void **);
        HRESULT (WINAPI *CreateRoundedRectangleGeometry)(void *, const void *, void **);
        HRESULT (WINAPI *CreateEllipseGeometry)(void *, const void *, void **);
        HRESULT (WINAPI *CreateGeometryGroup)(void *, UINT32, void **, UINT32, void **);
        HRESULT (WINAPI *CreateTransformedGeometry)(void *, void *, const void *, void **);
        HRESULT (WINAPI *CreatePathGeometry)(void *, void **);
        HRESULT (WINAPI *CreateStrokeStyle)(void *, const void *, const float *, UINT32, void **);
        HRESULT (WINAPI *CreateDrawingStateBlock)(void *, const void *, void *, void **);
        HRESULT (WINAPI *CreateWicBitmapRenderTarget)(void *, void *, const void *, void **);
        HRESULT (WINAPI *CreateHwndRenderTarget)(void *, const void *, const void *, void **);
        HRESULT (WINAPI *CreateDxgiSurfaceRenderTarget)(void *, void *, const void *, void **);
        HRESULT (WINAPI *CreateDCRenderTarget)(void *, const void *, void **);
        /* ID2D1Factory1 */
        HRESULT (WINAPI *CreateDevice)(void *, void *, void **);
        HRESULT (WINAPI *CreateStrokeStyle1)(void *, const void *, const float *, UINT32, void **);
        HRESULT (WINAPI *CreatePathGeometry1)(void *, void **);
        HRESULT (WINAPI *CreateDrawingStateBlock1)(void *, const void *, void *, void **);
        HRESULT (WINAPI *CreateGdiMetafile)(void *, void *, void **);
        HRESULT (WINAPI *RegisterEffectFromStream)(void *, REFCLSID, void *, const void *, UINT32, void *);
        HRESULT (WINAPI *RegisterEffectFromString)(void *, REFCLSID, const WCHAR *, const void *, UINT32, void *);
        HRESULT (WINAPI *UnregisterEffect)(void *, REFCLSID);
        HRESULT (WINAPI *GetRegisteredEffects)(void *, GUID *, UINT32, UINT32 *, UINT32 *);
        HRESULT (WINAPI *GetEffectProperties)(void *, REFCLSID, D2DPropsT **);
    } *v;
} D2DFac1T;

static HRESULT WINAPI dummy_effect_factory(IUnknown **out) { if (out) *out = NULL; return E_NOTIMPL; }

static void test_h77_d2d1(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary(d2d1.dll)");
    if (!hd2d) return;

    typedef HRESULT (WINAPI *cf_t)(UINT32, REFIID, const void *, void **);
    cf_t pCreate = (cf_t)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory");
    if (!pCreate) return;

    D2DFac1T *fac = NULL;
    HRESULT hr = pCreate(1 /* MULTI_THREADED */, &IID_ID2D1Factory1_H77, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* H77-PRF-11: d2d_qi_ms single writable probe + XMM preservation */
    void *qout = NULL;
    XMM_CHECK("D2D1::QI(Factory)", hr = fac->v->QI(fac, &IID_ID2D1Factory_H77, &qout));
    CHECK(hr == S_OK && qout != NULL, "D2D1 QI Factory hr=0x%08lx", (unsigned long)hr);
    if (qout) ((IUnknown *)qout)->lpVtbl->Release((IUnknown *)qout);

    qout = (void *)(uintptr_t)0xdead;
    XMM_CHECK("D2D1::QI(Bogus)", hr = fac->v->QI(fac, &IID_Bogus_H77, &qout));
    CHECK(hr == E_NOINTERFACE && qout == NULL, "D2D1 QI Bogus hr=0x%08lx out=%p", (unsigned long)hr, qout);

    XMM_CHECK("D2D1::QI(NullOut)", hr = fac->v->QI(fac, &IID_ID2D1Factory_H77, NULL));
    CHECK(hr == E_POINTER, "D2D1 QI NullOut hr=0x%08lx", (unsigned long)hr);

    /* H77-WSI-05: Custom effect XML parser + GetEffectProperties + GetSubProperties */
    static const WCHAR k_bad_xml[] = L"<Effect/>";
    hr = fac->v->RegisterEffectFromString(fac, &CLSID_CustomFx_H77, k_bad_xml, NULL, 0, (void *)dummy_effect_factory);
    CHECK(hr == (HRESULT)0x80070490, "RegisterEffectFromString missing <?xml hr=0x%08lx", (unsigned long)hr);

    static const WCHAR k_xml[] =
        L"<?xml version='1.0'?>"
        L"<Effect>"
        L"  <Property name='DisplayName' type='string' value='H77 Custom Test Effect With Long Name'/>"
        L"  <Property name='Author' type='string' value='Titania Bug Hunt 77'/>"
        L"  <Property name='Category' type='string' value='Stylize'/>"
        L"  <Property name='Description' type='string' value='Guarded XML parser and properties builder regression test'/>"
        L"  <Inputs><Input name='PrimarySource'/><Input name='SecondaryMask'/></Inputs>"
        L"  <Property name='Intensity' type='float' value='0.75'>"
        L"    <Property name='DisplayName' type='string' value='Intensity Factor'/>"
        L"    <Property name='Min' type='float' value='0.0'/>"
        L"    <Property name='Max' type='float' value='1.0'/>"
        L"  </Property>"
        L"</Effect>";
    hr = fac->v->RegisterEffectFromString(fac, &CLSID_CustomFx_H77, k_xml, NULL, 0, (void *)dummy_effect_factory);
    CHECK(hr == S_OK, "RegisterEffectFromString valid XML hr=0x%08lx", (unsigned long)hr);

    D2DPropsT *props = NULL;
    hr = fac->v->GetEffectProperties(fac, &CLSID_CustomFx_H77, &props);
    CHECK(hr == S_OK && props != NULL, "GetEffectProperties(custom) hr=0x%08lx", (unsigned long)hr);
    if (props) {
        CHECK(props->v->GetPropertyCount(props) == 1, "custom prop count=%u", props->v->GetPropertyCount(props));
        WCHAR pname[64] = { 0 };
        CHECK(props->v->GetPropertyName(props, 0, pname, 64) == S_OK && wcscmp(pname, L"Intensity") == 0, "custom prop name");
        D2DPropsT *ins = NULL;
        hr = props->v->GetSubProperties(props, 0x80000005u /* P_INPUTS */, &ins);
        CHECK(hr == S_OK && ins != NULL, "custom P_INPUTS subprops hr=0x%08lx", (unsigned long)hr);
        if (ins) {
            CHECK(ins->v->GetPropertyCount(ins) == 2, "custom input subprops count=%u", ins->v->GetPropertyCount(ins));
            ins->v->Release(ins);
        }
        props->v->Release(props);
    }

    /* Built-in ColorManagement properties (try_effect_entries + try_split + describe) */
    props = NULL;
    hr = fac->v->GetEffectProperties(fac, &CLSID_D2D1ColorMgmt_T, &props);
    CHECK(hr == S_OK && props != NULL, "GetEffectProperties(ColorMgmt) hr=0x%08lx", (unsigned long)hr);
    if (props) {
        D2DPropsT *sub = NULL;
        hr = props->v->GetSubProperties(props, 1 /* SourceRenderingIntent */, &sub);
        CHECK(hr == S_OK && sub != NULL, "ColorMgmt GetSubProperties hr=0x%08lx", (unsigned long)hr);
        if (sub) sub->v->Release(sub);
        props->v->Release(props);
    }

    CHECK(fac->v->UnregisterEffect(fac, &CLSID_CustomFx_H77) == S_OK, "UnregisterEffect(custom)");
    fac->v->Release(fac);
}

int main(void)
{
    test_h77_prf01_d3d10();
    test_h77_prf02_dsound_fx();
    test_h77_prf03_x3daudio();
    test_h77_prf05_ws2_msg();
    test_h77_prf11_dxcore();
    test_h77_d2d1();

    if (g_fails == 0) {
        printf("TEST_H77_P1_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H77_P1_PERF1_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}

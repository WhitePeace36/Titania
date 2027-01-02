/* Regression test for Bug Hunt 88 P3 COM39 (H84-AV-12 Wave 39 + H87-PRF-06):
 * Fault-safe COM/pointer/scalar/struct out-parameter clears & publishes,
 * multi-out non-clobber, zero refcount/lock leaks, guest input/output copy
 * fault-safety, happy-path round-trips, and x64 XMM6-15 preservation across:
 *   1. src/mfbuffer.cpp
 *   2. src/mfdxgi.cpp
 *   3. src/mf_video_classes.cpp
 *   4. src/mfsource.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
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
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_BEGIN() xmm128_t _xmm_sv[10]; load_xmm_canary(_xmm_sv)
#define XMM_END(tag) CHECK(check_xmm_canary(_xmm_sv), "XMM6-15 clobbered in %s", (tag))
#else
#define XMM_BEGIN() do {} while (0)
#define XMM_END(tag) do { (void)(tag); } while (0)
#endif

static void *g_bad; /* PAGE_NOACCESS */
static void *g_ro;  /* PAGE_READONLY */

#define T_GUID(name, a,b,c, d0,d1,d2,d3,d4,d5,d6,d7) \
    static const GUID name = { a, b, c, { d0,d1,d2,d3,d4,d5,d6,d7 } }

T_GUID(T_IID_IUnknown,                  0x00000000,0x0000,0x0000, 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
T_GUID(T_IID_IClassFactory,             0x00000001,0x0000,0x0000, 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
T_GUID(T_IID_IStream,                   0x0000000c,0x0000,0x0000, 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
T_GUID(T_IID_BOGUS,                     0xdeadbeef,0x1234,0x5678, 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x11,0x22);
T_GUID(T_IID_IMFAttributes,             0x2cd2d921,0xc447,0x44a7, 0xa1,0x3c,0x4a,0xda,0xbf,0xc2,0x47,0xe3);
T_GUID(T_IID_IMFMediaBuffer,            0x045fa593,0x8799,0x42b8, 0xbc,0x8d,0x89,0x68,0xc6,0x45,0x35,0x07);
T_GUID(T_IID_IMF2DBuffer,               0x7dc9d5f9,0x9ed9,0x44ec, 0x9b,0xbf,0x06,0x00,0xbb,0x58,0x9f,0xbb);
T_GUID(T_IID_IMF2DBuffer2,              0x33ae5ea6,0x4316,0x436f, 0x8d,0xdd,0xd7,0x3d,0x22,0xf8,0x29,0xec);
T_GUID(T_IID_IMFDXGIBuffer,             0xe7174cfa,0x1c9e,0x48b1, 0x88,0x66,0x62,0x62,0x26,0xbf,0xc2,0x58);
T_GUID(T_IID_IMFGetService,             0xfa993888,0x4383,0x415a, 0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7);
T_GUID(T_IID_IMFDXGIDeviceManager,      0xeb533d5d,0x2db6,0x40f8, 0x97,0xa9,0x49,0x46,0x92,0x01,0x4f,0x07);
T_GUID(T_IID_IMFVideoSampleAllocator,   0x86cbc910,0xe533,0x4751, 0x8e,0x3b,0xf1,0x9b,0x5b,0x80,0x6a,0x03);
T_GUID(T_IID_IMFVideoSampleAllocatorEx, 0x545b3a48,0x3283,0x4f62, 0x86,0x6f,0xa6,0x2d,0x8f,0x59,0x8f,0x9f);
T_GUID(T_IID_IMFVideoSampleAllocatorCb, 0x992388b4,0x3372,0x4f67, 0x8b,0x6f,0xc8,0x4c,0x07,0x1f,0x47,0x51);
T_GUID(T_IID_IMFSchemeHandler,          0x6d4c7b74,0x52a0,0x4bb7, 0xb0,0xcb,0x55,0x77,0x35,0x77,0x27,0x29);
T_GUID(T_IID_IMFByteStreamHandler,      0xbb420aa4,0x765b,0x4a1f, 0x91,0xfe,0xd6,0xa8,0xa1,0x43,0x92,0x4c);
T_GUID(T_IID_IMFTransform,              0xbf94c121,0x5b05,0x4e6f, 0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d);
T_GUID(T_IID_IMFMediaSource,            0x279a808d,0xaec7,0x40c8, 0x9c,0x6b,0xa6,0xb4,0x92,0xc7,0x8a,0x66);
T_GUID(T_IID_IMFMediaStream,            0xd182108f,0x4ec6,0x443f, 0xaa,0x42,0xa7,0x11,0x06,0xec,0x82,0x5f);
T_GUID(T_IID_IMFByteStream,             0xad4c1b00,0x4bf7,0x422f, 0x91,0x75,0x75,0x66,0x93,0xd9,0x13,0x0d);
T_GUID(T_IID_IMFSourceResolver,         0xfbe5a32d,0xa497,0x4b61, 0xbb,0x85,0x97,0xb1,0xa8,0x48,0xa6,0xe3);
T_GUID(T_IID_IMFRateControl,            0x88ddcd21,0x03c3,0x4275, 0x91,0xed,0x55,0xee,0x39,0x29,0x32,0x8f);
T_GUID(T_IID_IMFRateSupport,            0x0a9ccdbc,0xd797,0x4563, 0x96,0x67,0x94,0xec,0x5d,0x79,0x29,0x2d);
T_GUID(T_MF_RATE_CONTROL_SERVICE,       0x866fa297,0xb802,0x4bf8, 0x9d,0xc9,0x5e,0x3b,0x6a,0x9f,0x53,0xc9);
T_GUID(T_MR_BUFFER_SERVICE,             0xa562248c,0x9ac6,0x4ffc, 0x9f,0xba,0x3a,0xf8,0xf8,0xad,0x1a,0x4d);
T_GUID(T_IID_IDirect3DSurface9,         0x0cfbaf3a,0x9ff6,0x429a, 0x99,0xb3,0xa2,0x79,0x6a,0xf8,0xb8,0x9b);
T_GUID(T_IID_ID3D11Texture2D,           0x6f15aaf2,0xd208,0x4e89, 0x9a,0xb4,0x48,0x95,0x35,0xd3,0x4f,0x9c);
T_GUID(T_CLSID_CMSH264EncoderMFT,       0x6ca50344,0x051a,0x4ded, 0x97,0x79,0xa4,0x33,0x05,0x16,0x5e,0x35);
T_GUID(T_MFMediaType_Audio,             0x73647561,0x0000,0x0010, 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71);
T_GUID(T_MFAudioFormat_PCM,             0x00000001,0x0000,0x0010, 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71);
T_GUID(T_MF_MT_MAJOR_TYPE,              0x48eba18e,0xf8c9,0x4687, 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f);
T_GUID(T_MF_MT_SUBTYPE,                 0xf7e34c9a,0x42e8,0x4714, 0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5);
T_GUID(T_ASF_Header_Object_GUID,        0x75b22630,0x668e,0x11cf, 0xa6,0xd9,0x00,0xaa,0x00,0x62,0xce,0x6c);
T_GUID(T_ASF_Stream_Props_GUID,         0xb7dc0791,0xa9b7,0x11cf, 0x8e,0xe6,0x00,0xc0,0x0c,0x20,0x53,0x65);

static inline void **vtbl_of(void *o) { return *(void ***)o; }
typedef HRESULT (WINAPI *qi_fn)(void *, const GUID *, void **);
typedef ULONG   (WINAPI *ar_fn)(void *);
typedef ULONG   (WINAPI *rl_fn)(void *);
static HRESULT com_qi(void *o, const GUID *iid, void **out) { return ((qi_fn)vtbl_of(o)[0])(o, iid, out); }
static ULONG com_rel(void *o) { return ((rl_fn)vtbl_of(o)[2])(o); }

/* ---- Mock IDirect3DSurface9 for MFCreateDXSurfaceBuffer ---- */
typedef struct {
    DWORD Format, Type, Usage, Pool, MultiSampleType, MultiSampleQuality;
    UINT Width, Height;
} M_D3DSURFACE_DESC;
typedef struct {
    INT Pitch;
    void *pBits;
} M_D3DLOCKED_RECT;

typedef struct {
    void **vtbl;
    LONG refs;
    int locked;
    BYTE pixels[64 * 4];
} MockSurf9;

static HRESULT WINAPI ms9_qi(MockSurf9 *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &T_IID_IUnknown) || IsEqualGUID(iid, &T_IID_IDirect3DSurface9)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms9_addref(MockSurf9 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ms9_release(MockSurf9 *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ms9_stub(MockSurf9 *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ms9_getdesc(MockSurf9 *s, M_D3DSURFACE_DESC *d)
{
    (void)s;
    memset(d, 0, sizeof(*d));
    d->Format = 21; /* D3DFMT_A8R8G8B8 */
    d->Width = 8;
    d->Height = 4;
    return S_OK;
}
static HRESULT WINAPI ms9_lockrect(MockSurf9 *s, M_D3DLOCKED_RECT *r, const RECT *rc, DWORD fl)
{
    (void)rc; (void)fl;
    s->locked++;
    r->Pitch = 64;
    r->pBits = s->pixels;
    return S_OK;
}
static HRESULT WINAPI ms9_unlockrect(MockSurf9 *s)
{
    if (s->locked > 0) s->locked--;
    return S_OK;
}
static void *g_ms9_vtbl[17] = {
    (void *)ms9_qi, (void *)ms9_addref, (void *)ms9_release,
    (void *)ms9_stub, (void *)ms9_stub, (void *)ms9_stub, (void *)ms9_stub,
    (void *)ms9_stub, (void *)ms9_stub, (void *)ms9_stub, (void *)ms9_stub,
    (void *)ms9_stub, (void *)ms9_getdesc, (void *)ms9_lockrect, (void *)ms9_unlockrect,
    (void *)ms9_stub, (void *)ms9_stub
};

/* ---- Mock ID3D11Device / Context / Texture2D (STAGING) for MFCreateDXGISurfaceBuffer ---- */
typedef struct {
    UINT Width, Height, MipLevels, ArraySize, Format, SampleCount, SampleQuality, Usage, BindFlags, CPUAccessFlags, MiscFlags;
} M_D3D11_TEX2D_DESC;
typedef struct { void *pData; UINT RowPitch, DepthPitch; } M_D3D11_MAPPED;

typedef struct MockD3D11Ctx MockD3D11Ctx;
typedef struct MockD3D11Dev MockD3D11Dev;
typedef struct MockD3D11Tex MockD3D11Tex;

struct MockD3D11Ctx { void **vtbl; LONG refs; MockD3D11Tex *tex; };
struct MockD3D11Dev { void **vtbl; LONG refs; MockD3D11Ctx *ctx; };
struct MockD3D11Tex { void **vtbl; LONG refs; MockD3D11Dev *dev; int mapped; BYTE pixels[64 * 4]; };

static const GUID T_IID_ID3D11Device = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };

static HRESULT WINAPI md_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &T_IID_IUnknown) || IsEqualGUID(iid, &T_IID_ID3D11Device)) { InterlockedIncrement(&((MockD3D11Dev *)s)->refs); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockD3D11Dev *)s)->refs); }
static ULONG WINAPI md_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockD3D11Dev *)s)->refs); }
static HRESULT WINAPI md_stub(void *s) { (void)s; return E_NOTIMPL; }
static void WINAPI mdev_getctx(MockD3D11Dev *d, void **out)
{
    InterlockedIncrement(&d->ctx->refs);
    *out = d->ctx;
}
static HRESULT WINAPI mctx_map(MockD3D11Ctx *c, void *res, UINT sub, UINT mode, UINT fl, M_D3D11_MAPPED *m)
{
    (void)res; (void)sub; (void)mode; (void)fl;
    c->tex->mapped++;
    m->pData = c->tex->pixels;
    m->RowPitch = 64;
    m->DepthPitch = 64 * 4;
    return S_OK;
}
static void WINAPI mctx_unmap(MockD3D11Ctx *c, void *res, UINT sub)
{
    (void)res; (void)sub;
    if (c->tex->mapped > 0) c->tex->mapped--;
}
static HRESULT WINAPI mtex_qi(MockD3D11Tex *t, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &T_IID_IUnknown) || IsEqualGUID(iid, &T_IID_ID3D11Texture2D)) {
        InterlockedIncrement(&t->refs);
        *out = t;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static void WINAPI mtex_getdev(MockD3D11Tex *t, void **out)
{
    InterlockedIncrement(&t->dev->refs);
    *out = t->dev;
}
static void WINAPI mtex_getdesc(MockD3D11Tex *t, M_D3D11_TEX2D_DESC *d)
{
    (void)t;
    memset(d, 0, sizeof(*d));
    d->Width = 8; d->Height = 4; d->MipLevels = 1; d->ArraySize = 1;
    d->Format = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
    d->SampleCount = 1;
    d->Usage = 3; /* D3D11_USAGE_STAGING */
    d->CPUAccessFlags = 0x30000; /* READ | WRITE */
}

static void *g_mctx_vtbl[115];
static void *g_mdev_vtbl[45];
static void *g_mtex_vtbl[12];

/* ---- Minimal valid 16-bit mono 8000Hz PCM WAV in memory ---- */
static void make_tiny_wav(BYTE *buf, size_t *out_len)
{
    DWORD data_sz = 160;
    DWORD riff_sz = 36 + data_sz;
    memcpy(buf + 0, "RIFF", 4);
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4);
    DWORD fmt_sz = 16; memcpy(buf + 16, &fmt_sz, 4);
    WORD tag = 1, ch = 1, ba = 2, bps = 16;
    DWORD sr = 8000, abps = 16000;
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &sr, 4);
    memcpy(buf + 28, &abps, 4);
    memcpy(buf + 32, &ba, 2);
    memcpy(buf + 34, &bps, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
    memset(buf + 44, 0x11, data_sz);
    *out_len = 44 + data_sz;
}

static void test_mfbuffer(HMODULE h_mfplat, HMODULE h_evr)
{
    typedef HRESULT (WINAPI *p_c2d)(DWORD, DWORD, DWORD, BOOL, void **);
    typedef HRESULT (WINAPI *p_alloc_ex)(const GUID *, void **);
    typedef HRESULT (WINAPI *p_alloc)(const GUID *, void **);
    typedef HRESULT (WINAPI *p_dxs)(const GUID *, void *, BOOL, void **);

    p_c2d fn_c2d = (p_c2d)(void *)GetProcAddress(h_mfplat, "MFCreate2DMediaBuffer");
    p_alloc_ex fn_aex = (p_alloc_ex)(void *)GetProcAddress(h_mfplat, "MFCreateVideoSampleAllocatorEx");
    p_alloc fn_a = (p_alloc)(void *)GetProcAddress(h_evr, "MFCreateVideoSampleAllocator");
    p_dxs fn_dxs = (p_dxs)(void *)GetProcAddress(h_mfplat, "MFCreateDXSurfaceBuffer");
    CHECK(fn_c2d && fn_aex && fn_a && fn_dxs, "mfbuffer exports present");
    if (!fn_c2d || !fn_aex || !fn_a || !fn_dxs) return;

    /* 1. MFCreate2DMediaBuffer bad out + valid */
    CHECK(fn_c2d(8, 4, 21, FALSE, NULL) == E_POINTER, "Create2D NULL out");
    CHECK(fn_c2d(8, 4, 21, FALSE, (void **)g_bad) == E_POINTER, "Create2D bad out");
    CHECK(fn_c2d(8, 4, 21, FALSE, (void **)g_ro) == E_POINTER, "Create2D ro out");

    void *mb = NULL;
    CHECK(fn_c2d(8, 4, 21, FALSE, &mb) == S_OK && mb, "Create2D valid");
    if (mb) {
        XMM_BEGIN();
        void *sentinel = (void *)(uintptr_t)0x12345678u;
        CHECK(com_qi(mb, &T_IID_IMFMediaBuffer, NULL) == E_POINTER, "Buffer2D QI NULL out");
        CHECK(com_qi(mb, &T_IID_IMFMediaBuffer, (void **)g_bad) == E_POINTER, "Buffer2D QI bad out");
        CHECK(com_qi(mb, (const GUID *)g_bad, &sentinel) == E_INVALIDARG && sentinel == NULL, "Buffer2D QI bad iid clears out");
        sentinel = (void *)(uintptr_t)0x12345678u;
        CHECK(com_qi(mb, &T_IID_BOGUS, &sentinel) == E_NOINTERFACE && sentinel == NULL, "Buffer2D QI bogus clears out");

        /* GetCurrentLength / GetMaxLength bad & valid */
        typedef HRESULT (WINAPI *p_u32)(void *, DWORD *);
        CHECK(((p_u32)vtbl_of(mb)[5])(mb, (DWORD *)g_bad) == E_POINTER, "Buffer2D GetCurrentLength bad");
        CHECK(((p_u32)vtbl_of(mb)[7])(mb, (DWORD *)g_bad) == E_POINTER, "Buffer2D GetMaxLength bad");
        DWORD cur = 99, mx = 0;
        CHECK(((p_u32)vtbl_of(mb)[5])(mb, &cur) == S_OK && cur == 0, "Buffer2D GetCurrentLength valid");
        CHECK(((p_u32)vtbl_of(mb)[7])(mb, &mx) == S_OK && mx >= 128, "Buffer2D GetMaxLength valid");

        /* Lock bad second out -> no lock leak */
        typedef HRESULT (WINAPI *p_lock)(void *, BYTE **, DWORD *, DWORD *);
        typedef HRESULT (WINAPI *p_unlock)(void *);
        BYTE *ptr = (BYTE *)(uintptr_t)0xdead;
        CHECK(((p_lock)vtbl_of(mb)[3])(mb, &ptr, (DWORD *)g_bad, NULL) == E_POINTER, "Buffer2D Lock bad max");
        CHECK(((p_lock)vtbl_of(mb)[3])(mb, &ptr, &mx, &cur) == S_OK && ptr, "Buffer2D Lock valid after fault");
        CHECK(((p_unlock)vtbl_of(mb)[4])(mb) == S_OK, "Buffer2D Unlock valid");

        void *b2d = NULL;
        CHECK(com_qi(mb, &T_IID_IMF2DBuffer2, &b2d) == S_OK && b2d, "Buffer2D QI IMF2DBuffer2");
        if (b2d) {
            typedef HRESULT (WINAPI *p_lock2d)(void *, BYTE **, LONG *);
            typedef HRESULT (WINAPI *p_unlock2d)(void *);
            typedef HRESULT (WINAPI *p_getsp)(void *, BYTE **, LONG *);
            typedef HRESULT (WINAPI *p_isctg)(void *, BOOL *);
            typedef HRESULT (WINAPI *p_ctglen)(void *, DWORD *);
            typedef HRESULT (WINAPI *p_ctgcp)(void *, BYTE *, DWORD);
            BYTE *s0 = NULL; LONG pitch = 0;
            CHECK(((p_getsp)vtbl_of(b2d)[5])(b2d, (BYTE **)g_bad, &pitch) == E_POINTER, "TwoD GetScanline0 bad");
            CHECK(((p_getsp)vtbl_of(b2d)[5])(b2d, &s0, &pitch) == (HRESULT)0x8007029Bu /* ERROR_WAS_UNLOCKED */ || FAILED(((p_getsp)vtbl_of(b2d)[5])(b2d, &s0, &pitch)), "TwoD GetScanline0 unlocked");
            CHECK(((p_isctg)vtbl_of(b2d)[6])(b2d, (BOOL *)g_bad) == E_POINTER, "TwoD IsContiguous bad");
            CHECK(((p_ctglen)vtbl_of(b2d)[7])(b2d, (DWORD *)g_bad) == E_POINTER, "TwoD GetContiguousLength bad");
            CHECK(((p_lock2d)vtbl_of(b2d)[3])(b2d, &s0, (LONG *)g_bad) == E_POINTER, "TwoD Lock2D bad pitch");
            CHECK(((p_ctgcp)vtbl_of(b2d)[8])(b2d, (BYTE *)g_bad, 128) == E_POINTER, "TwoD ContiguousCopyTo bad");
            CHECK(((p_ctgcp)vtbl_of(b2d)[9])(b2d, (BYTE *)g_bad, 128) == E_POINTER, "TwoD ContiguousCopyFrom bad");
            CHECK(((p_lock2d)vtbl_of(b2d)[3])(b2d, &s0, &pitch) == S_OK && s0 && pitch >= 32, "TwoD Lock2D valid");
            CHECK(((p_getsp)vtbl_of(b2d)[5])(b2d, &s0, &pitch) == S_OK && s0 && pitch >= 32, "TwoD GetScanline0 locked");
            CHECK(((p_unlock2d)vtbl_of(b2d)[4])(b2d) == S_OK, "TwoD Unlock2D valid");
            BYTE img[128];
            memset(img, 0x5A, sizeof(img));
            CHECK(((p_ctgcp)vtbl_of(b2d)[9])(b2d, img, sizeof(img)) == S_OK, "TwoD ContiguousCopyFrom valid");
            memset(img, 0, sizeof(img));
            CHECK(((p_ctgcp)vtbl_of(b2d)[8])(b2d, img, sizeof(img)) == S_OK && img[0] == 0x5A && img[127] == 0x5A, "TwoD ContiguousCopyTo round-trip");
            com_rel(b2d);
        }
        void *gs = NULL;
        CHECK(com_qi(mb, &T_IID_IMFGetService, &gs) == S_OK && gs, "Buffer2D QI IMFGetService");
        if (gs) {
            typedef HRESULT (WINAPI *p_gs)(void *, const GUID *, const GUID *, void **);
            CHECK(((p_gs)vtbl_of(gs)[3])(gs, &T_MR_BUFFER_SERVICE, &T_IID_IUnknown, (void **)g_bad) == E_POINTER, "GetService2D bad out");
            void *o = (void *)(uintptr_t)0x55;
            CHECK(((p_gs)vtbl_of(gs)[3])(gs, &T_MR_BUFFER_SERVICE, &T_IID_IUnknown, &o) == E_NOTIMPL && o == NULL, "GetService2D clears out");
            com_rel(gs);
        }
        XMM_END("mfbuffer Buffer2D");
        com_rel(mb);
    }

    /* 2. VideoSampleAllocatorEx */
    CHECK(fn_aex(&T_IID_IMFVideoSampleAllocatorEx, (void **)g_bad) == E_POINTER, "AllocEx bad out");
    CHECK(fn_aex((const GUID *)g_bad, &mb) == E_INVALIDARG && mb == NULL, "AllocEx bad iid");
    void *alloc = NULL;
    CHECK(fn_aex(&T_IID_IMFVideoSampleAllocatorEx, &alloc) == S_OK && alloc, "AllocEx create");
    if (alloc) {
        void *cb = NULL;
        CHECK(com_qi(alloc, &T_IID_IMFVideoSampleAllocatorCb, (void **)g_bad) == E_POINTER, "Alloc QI bad out");
        CHECK(com_qi(alloc, &T_IID_IMFVideoSampleAllocatorCb, &cb) == S_OK && cb, "Alloc QI Callback");
        if (cb) {
            typedef HRESULT (WINAPI *p_gfc)(void *, LONG *);
            CHECK(((p_gfc)vtbl_of(cb)[4])(cb, (LONG *)g_bad) == E_POINTER, "GetFreeSampleCount bad");
            LONG cnt = -1;
            CHECK(((p_gfc)vtbl_of(cb)[4])(cb, &cnt) == S_OK && cnt == 0, "GetFreeSampleCount valid");
            com_rel(cb);
        }
        typedef HRESULT (WINAPI *p_as)(void *, void **);
        CHECK(((p_as)vtbl_of(alloc)[6])(alloc, (void **)g_bad) == E_POINTER, "AllocateSample bad out");
        com_rel(alloc);
    }

    /* 3. D3D9SurfaceBuffer */
    MockSurf9 surf;
    memset(&surf, 0, sizeof(surf));
    surf.vtbl = g_ms9_vtbl;
    surf.refs = 1;
    CHECK(fn_dxs(&T_IID_IDirect3DSurface9, &surf, FALSE, (void **)g_bad) == E_POINTER, "DXSurfaceBuffer bad out");
    CHECK(surf.refs == 1, "DXSurfaceBuffer bad out no surf ref leak (refs=%ld)", (long)surf.refs);
    void *sb = NULL;
    CHECK(fn_dxs(&T_IID_IDirect3DSurface9, &surf, FALSE, &sb) == S_OK && sb, "DXSurfaceBuffer valid");
    if (sb) {
        void *gs = NULL;
        CHECK(com_qi(sb, &T_IID_IMFGetService, &gs) == S_OK && gs, "D3D9SurfaceBuffer QI IMFGetService");
        if (gs) {
            typedef HRESULT (WINAPI *p_gs)(void *, const GUID *, const GUID *, void **);
            CHECK(((p_gs)vtbl_of(gs)[3])(gs, &T_MR_BUFFER_SERVICE, &T_IID_IDirect3DSurface9, (void **)g_bad) == E_POINTER, "D3D9Service GetService bad out");
            void *got_s = NULL;
            CHECK(((p_gs)vtbl_of(gs)[3])(gs, &T_MR_BUFFER_SERVICE, &T_IID_IDirect3DSurface9, &got_s) == S_OK && got_s == &surf, "D3D9Service GetService valid");
            if (got_s) com_rel(got_s);
            com_rel(gs);
        }
        void *b2 = NULL;
        CHECK(com_qi(sb, &T_IID_IMF2DBuffer2, &b2) == S_OK && b2, "D3D9SurfaceBuffer QI 2D");
        if (b2) {
            typedef HRESULT (WINAPI *p_getsp)(void *, BYTE **, LONG *);
            typedef HRESULT (WINAPI *p_lock2d)(void *, BYTE **, LONG *);
            typedef HRESULT (WINAPI *p_unlock2d)(void *);
            BYTE *s0 = NULL; LONG pitch = 0;
            CHECK(((p_getsp)vtbl_of(b2)[5])(b2, (BYTE **)g_bad, &pitch) == E_POINTER, "D3D9TwoD GetScanline0 bad");
            CHECK(((p_lock2d)vtbl_of(b2)[3])(b2, &s0, (LONG *)g_bad) == E_POINTER, "D3D9TwoD Lock2D bad pitch");
            CHECK(surf.locked == 0, "D3D9TwoD Lock2D bad pitch unlocked surf");
            CHECK(((p_lock2d)vtbl_of(b2)[3])(b2, &s0, &pitch) == S_OK && s0 == surf.pixels && pitch == 64, "D3D9TwoD Lock2D valid");
            CHECK(((p_unlock2d)vtbl_of(b2)[4])(b2) == S_OK && surf.locked == 0, "D3D9TwoD Unlock2D valid");
            com_rel(b2);
        }
        com_rel(sb);
    }
    CHECK(surf.refs == 1, "D3D9SurfaceBuffer release balanced surf refs (refs=%ld)", (long)surf.refs);
}

static void test_mfdxgi(HMODULE h_mfplat)
{
    typedef HRESULT (WINAPI *p_cdm)(UINT *, void **);
    typedef HRESULT (WINAPI *p_ldm)(UINT *, void **);
    typedef HRESULT (WINAPI *p_udm)(void);
    typedef HRESULT (WINAPI *p_cdsb)(const GUID *, void *, UINT, BOOL, void **);

    p_cdm fn_cdm = (p_cdm)(void *)GetProcAddress(h_mfplat, "MFCreateDXGIDeviceManager");
    p_ldm fn_ldm = (p_ldm)(void *)GetProcAddress(h_mfplat, "MFLockDXGIDeviceManager");
    p_udm fn_udm = (p_udm)(void *)GetProcAddress(h_mfplat, "MFUnlockDXGIDeviceManager");
    p_cdsb fn_cdsb = (p_cdsb)(void *)GetProcAddress(h_mfplat, "MFCreateDXGISurfaceBuffer");
    CHECK(fn_cdm && fn_ldm && fn_udm && fn_cdsb, "mfdxgi exports present");
    if (!fn_cdm || !fn_ldm || !fn_udm || !fn_cdsb) return;

    /* Prepare mock D3D11 device/context/texture for both DeviceManager and DXGISurfaceBuffer */
    for (int i = 0; i < 115; i++) g_mctx_vtbl[i] = (void *)md_stub;
    g_mctx_vtbl[0] = (void *)md_qi; g_mctx_vtbl[1] = (void *)md_ar; g_mctx_vtbl[2] = (void *)md_rl;
    g_mctx_vtbl[14] = (void *)mctx_map; g_mctx_vtbl[15] = (void *)mctx_unmap;
    for (int i = 0; i < 45; i++) g_mdev_vtbl[i] = (void *)md_stub;
    g_mdev_vtbl[0] = (void *)md_qi; g_mdev_vtbl[1] = (void *)md_ar; g_mdev_vtbl[2] = (void *)md_rl;
    g_mdev_vtbl[40] = (void *)mdev_getctx;
    for (int i = 0; i < 12; i++) g_mtex_vtbl[i] = (void *)md_stub;
    g_mtex_vtbl[0] = (void *)mtex_qi; g_mtex_vtbl[1] = (void *)md_ar; g_mtex_vtbl[2] = (void *)md_rl;
    g_mtex_vtbl[3] = (void *)mtex_getdev; g_mtex_vtbl[10] = (void *)mtex_getdesc;

    MockD3D11Ctx ctx = { g_mctx_vtbl, 1, NULL };
    MockD3D11Dev dev = { g_mdev_vtbl, 1, &ctx };
    MockD3D11Tex tex;
    memset(&tex, 0, sizeof(tex));
    tex.vtbl = g_mtex_vtbl; tex.refs = 1; tex.dev = &dev;
    ctx.tex = &tex;

    /* 1. DeviceManager create + multi-out non-clobber + ResetDevice + OpenDeviceHandle/LockDevice rollback */
    UINT tok = 0xCAFEBABEu;
    CHECK(fn_cdm(&tok, (void **)g_bad) == E_POINTER && tok == 0xCAFEBABEu, "MFCreateDXGIDeviceManager bad out preserves token");
    void *dm = (void *)(uintptr_t)0x5555u;
    CHECK(fn_cdm((UINT *)g_bad, &dm) == E_POINTER, "MFCreateDXGIDeviceManager bad token");
    dm = NULL;
    CHECK(fn_cdm(&tok, &dm) == S_OK && dm && tok != 0, "MFCreateDXGIDeviceManager valid");
    if (dm) {
        typedef HRESULT (WINAPI *p_open)(void *, HANDLE *);
        typedef HRESULT (WINAPI *p_close)(void *, HANDLE);
        typedef HRESULT (WINAPI *p_gvs)(void *, HANDLE, const GUID *, void **);
        typedef HRESULT (WINAPI *p_ld)(void *, HANDLE, const GUID *, void **, BOOL);
        typedef HRESULT (WINAPI *p_rd)(void *, void *, UINT);
        typedef HRESULT (WINAPI *p_ud)(void *, HANDLE, BOOL);
        CHECK(((p_rd)vtbl_of(dm)[7])(dm, &dev, tok) == S_OK, "ResetDevice valid");
        CHECK(((p_open)vtbl_of(dm)[6])(dm, (HANDLE *)g_bad) == E_POINTER, "OpenDeviceHandle bad");
        HANDLE h = NULL;
        CHECK(((p_open)vtbl_of(dm)[6])(dm, &h) == S_OK && h != NULL, "OpenDeviceHandle valid");
        CHECK(((p_gvs)vtbl_of(dm)[4])(dm, h, &T_IID_IUnknown, (void **)g_bad) == E_POINTER, "GetVideoService bad out");
        CHECK(((p_ld)vtbl_of(dm)[5])(dm, h, &T_IID_IUnknown, (void **)g_bad, FALSE) == E_POINTER, "LockDevice bad out");
        void *ldev = NULL;
        CHECK(((p_ld)vtbl_of(dm)[5])(dm, h, &T_IID_IUnknown, &ldev, FALSE) == S_OK && ldev == &dev,
              "LockDevice valid after bad-out rollback");
        if (ldev) {
            com_rel(ldev);
            CHECK(((p_ud)vtbl_of(dm)[9])(dm, h, FALSE) == S_OK, "UnlockDevice valid");
        }
        if (h) ((p_close)vtbl_of(dm)[3])(dm, h);
        com_rel(dm);
        CHECK(dev.refs == 1, "DeviceManager release balanced dev refs (%ld)", (long)dev.refs);
    }

    /* 2. MFLockDXGIDeviceManager bad out/token -> no shared_locks leak */
    CHECK(fn_ldm(&tok, (void **)g_bad) == E_POINTER, "MFLockDXGIDeviceManager bad out");
    dm = (void *)(uintptr_t)0x1234u;
    CHECK(fn_ldm((UINT *)g_bad, &dm) == E_POINTER && dm == (void *)(uintptr_t)0x1234u, "MFLockDXGIDeviceManager bad token preserves out");
    CHECK(fn_ldm(&tok, &dm) == S_OK && dm, "MFLockDXGIDeviceManager valid");
    if (dm) {
        com_rel(dm);
        CHECK(fn_udm() == S_OK, "MFUnlockDXGIDeviceManager valid");
    }

    /* 3. DXGISurfaceBuffer with mock staging ID3D11Texture2D */

    CHECK(fn_cdsb(&T_IID_ID3D11Texture2D, &tex, 0, FALSE, (void **)g_bad) == E_POINTER, "MFCreateDXGISurfaceBuffer bad out");
    CHECK(tex.refs == 1, "MFCreateDXGISurfaceBuffer bad out no tex leak");
    void *gb = NULL;
    CHECK(fn_cdsb(&T_IID_ID3D11Texture2D, &tex, 0, FALSE, &gb) == S_OK && gb, "MFCreateDXGISurfaceBuffer valid");
    if (gb) {
        XMM_BEGIN();
        void *out = (void *)(uintptr_t)0x99u;
        CHECK(com_qi(gb, &T_IID_IMFMediaBuffer, (void **)g_bad) == E_POINTER, "DxgiBuffer QI bad out");
        CHECK(com_qi(gb, (const GUID *)g_bad, &out) == E_POINTER && out == NULL, "DxgiBuffer QI bad iid");
        typedef HRESULT (WINAPI *p_u32)(void *, DWORD *);
        CHECK(((p_u32)vtbl_of(gb)[5])(gb, (DWORD *)g_bad) == E_POINTER, "DxgiBuffer GetCurrentLength bad");
        CHECK(((p_u32)vtbl_of(gb)[7])(gb, (DWORD *)g_bad) == E_POINTER, "DxgiBuffer GetMaxLength bad");

        void *b2 = NULL, *dx = NULL;
        CHECK(com_qi(gb, &T_IID_IMF2DBuffer2, &b2) == S_OK && b2, "DxgiBuffer QI 2D");
        CHECK(com_qi(gb, &T_IID_IMFDXGIBuffer, &dx) == S_OK && dx, "DxgiBuffer QI IMFDXGIBuffer");
        if (b2) {
            typedef HRESULT (WINAPI *p_lock2d)(void *, BYTE **, LONG *);
            typedef HRESULT (WINAPI *p_unlock2d)(void *);
            typedef HRESULT (WINAPI *p_getsp)(void *, BYTE **, LONG *);
            typedef HRESULT (WINAPI *p_ctgcp)(void *, BYTE *, DWORD);
            BYTE *s0 = NULL; LONG pitch = 0;
            CHECK(((p_lock2d)vtbl_of(b2)[3])(b2, &s0, (LONG *)g_bad) == E_POINTER && tex.mapped == 0, "DxgiTwoD Lock2D bad pitch");
            CHECK(((p_lock2d)vtbl_of(b2)[3])(b2, &s0, &pitch) == S_OK && s0 == tex.pixels && pitch == 64, "DxgiTwoD Lock2D valid");
            CHECK(((p_getsp)vtbl_of(b2)[5])(b2, (BYTE **)g_bad, &pitch) == E_POINTER, "DxgiTwoD GetScanline0 bad");
            BYTE *s1 = NULL; LONG p1 = 0;
            CHECK(((p_getsp)vtbl_of(b2)[5])(b2, &s1, &p1) == S_OK && s1 == tex.pixels && p1 == 64, "DxgiTwoD GetScanline0 valid");
            CHECK(((p_unlock2d)vtbl_of(b2)[4])(b2) == S_OK && tex.mapped == 0, "DxgiTwoD Unlock2D valid");
            CHECK(((p_ctgcp)vtbl_of(b2)[8])(b2, (BYTE *)g_bad, 128) == E_POINTER && tex.mapped == 0, "DxgiTwoD ContiguousCopyTo bad");
            CHECK(((p_ctgcp)vtbl_of(b2)[9])(b2, (BYTE *)g_bad, 128) == E_POINTER && tex.mapped == 0, "DxgiTwoD ContiguousCopyFrom bad");
            com_rel(b2);
        }
        if (dx) {
            typedef HRESULT (WINAPI *p_gr)(void *, const GUID *, void **);
            typedef HRESULT (WINAPI *p_gs)(void *, UINT *);
            typedef HRESULT (WINAPI *p_gu)(void *, const GUID *, const GUID *, void **);
            typedef HRESULT (WINAPI *p_su)(void *, const GUID *, void *);
            CHECK(((p_gr)vtbl_of(dx)[3])(dx, &T_IID_ID3D11Texture2D, (void **)g_bad) == E_POINTER, "DxgiIface GetResource bad out");
            void *rt = NULL;
            CHECK(((p_gr)vtbl_of(dx)[3])(dx, &T_IID_ID3D11Texture2D, &rt) == S_OK && rt == &tex, "DxgiIface GetResource valid");
            if (rt) com_rel(rt);
            CHECK(((p_gs)vtbl_of(dx)[4])(dx, (UINT *)g_bad) == E_POINTER, "DxgiIface GetSubresourceIndex bad");
            UINT sub = 99;
            CHECK(((p_gs)vtbl_of(dx)[4])(dx, &sub) == S_OK && sub == 0, "DxgiIface GetSubresourceIndex valid");
            CHECK(((p_su)vtbl_of(dx)[6])(dx, &T_IID_BOGUS, &tex) == S_OK, "DxgiIface SetUnknown valid");
            CHECK(((p_gu)vtbl_of(dx)[5])(dx, &T_IID_BOGUS, &T_IID_ID3D11Texture2D, (void **)g_bad) == E_POINTER, "DxgiIface GetUnknown bad out");
            rt = NULL;
            CHECK(((p_gu)vtbl_of(dx)[5])(dx, &T_IID_BOGUS, &T_IID_ID3D11Texture2D, &rt) == S_OK && rt == &tex, "DxgiIface GetUnknown valid");
            if (rt) com_rel(rt);
            com_rel(dx);
        }
        XMM_END("mfdxgi DxgiBuffer");
        com_rel(gb);
    }
    CHECK(tex.refs == 1 && dev.refs == 1 && ctx.refs == 1, "DxgiBuffer release balanced refs (t=%ld d=%ld c=%ld)",
          (long)tex.refs, (long)dev.refs, (long)ctx.refs);
}

static void test_mf_video_classes(HMODULE h_mf, HMODULE h_mfh264enc, HMODULE h_wmasf)
{
    typedef HRESULT (WINAPI *p_one_out)(void **);
    typedef HRESULT (WINAPI *p_qi_create)(const GUID *, void **);
    typedef HRESULT (WINAPI *p_gco)(const GUID *, const GUID *, void **);

    /* 1. mf.dll factories */
    p_one_out fn_rdp = (p_one_out)(void *)GetProcAddress(h_mf, "MFCreateRemoteDesktopPlugin");
    p_one_out fn_mp  = (p_one_out)(void *)GetProcAddress(h_mf, "MFCreateMediaProcessor");
    p_qi_create fn_fsp = (p_qi_create)(void *)GetProcAddress(h_mf, "MFCreateFileSchemePlugin");
    p_qi_create fn_bsh = (p_qi_create)(void *)GetProcAddress(h_mf, "MFCreateASFByteStreamPlugin");
    CHECK(fn_rdp && fn_mp && fn_fsp && fn_bsh, "mf.dll plugin exports present");
    if (fn_rdp && fn_mp && fn_fsp && fn_bsh) {
        CHECK(fn_rdp((void **)g_bad) == E_POINTER, "MFCreateRemoteDesktopPlugin bad out");
        CHECK(fn_mp((void **)g_bad) == E_POINTER, "MFCreateMediaProcessor bad out");
        void *o = NULL;
        CHECK(fn_rdp(&o) == S_OK && o, "MFCreateRemoteDesktopPlugin valid");
        if (o) {
            CHECK(com_qi(o, &T_IID_IUnknown, (void **)g_bad) == E_POINTER, "RemoteDesktop QI bad out");
            com_rel(o);
        }
        void *bsh = NULL;
        CHECK(fn_bsh(&T_IID_IMFByteStreamHandler, &bsh) == S_OK && bsh, "MFCreateASFByteStreamPlugin valid");
        if (bsh) {
            typedef HRESULT (WINAPI *p_maxb)(void *, ULONGLONG *);
            CHECK(((p_maxb)vtbl_of(bsh)[6])(bsh, (ULONGLONG *)g_bad) == E_POINTER, "BSH GetMaxBytes bad");
            ULONGLONG nb = 0;
            CHECK(((p_maxb)vtbl_of(bsh)[6])(bsh, &nb) == S_OK && nb == 65536, "BSH GetMaxBytes valid");
            com_rel(bsh);
        }
    }

    /* 2. CMSH264EncoderMFT */
    p_gco fn_gco = (p_gco)(void *)GetProcAddress(h_mfh264enc, "DllGetClassObject");
    CHECK(fn_gco != NULL, "mfh264enc!DllGetClassObject present");
    if (fn_gco) {
        void *cf = NULL;
        CHECK(fn_gco(&T_CLSID_CMSH264EncoderMFT, &T_IID_IClassFactory, &cf) == S_OK && cf, "CMSH264EncoderMFT CF");
        if (cf) {
            typedef HRESULT (WINAPI *p_ci)(void *, void *, const GUID *, void **);
            void *mft = NULL;
            CHECK(((p_ci)vtbl_of(cf)[3])(cf, NULL, &T_IID_IMFTransform, &mft) == S_OK && mft, "CMSH264EncoderMFT create");
            com_rel(cf);
            if (mft) {
                XMM_BEGIN();
                typedef HRESULT (WINAPI *p_lim)(void *, DWORD *, DWORD *, DWORD *, DWORD *);
                typedef HRESULT (WINAPI *p_cnt)(void *, DWORD *, DWORD *);
                typedef HRESULT (WINAPI *p_attr)(void *, void **);
                typedef HRESULT (WINAPI *p_sattr)(void *, DWORD, void **);
                typedef HRESULT (WINAPI *p_avt)(void *, DWORD, DWORD, void **);
                typedef HRESULT (WINAPI *p_ct)(void *, DWORD, void **);
                typedef HRESULT (WINAPI *p_is)(void *, DWORD, DWORD *);
                typedef HRESULT (WINAPI *p_os)(void *, DWORD *);
                DWORD a = 0, b = 0, c = 0, d = 0;
                CHECK(((p_lim)vtbl_of(mft)[3])(mft, &a, &b, &c, (DWORD *)g_bad) == E_POINTER, "H264 GetStreamLimits bad");
                CHECK(((p_lim)vtbl_of(mft)[3])(mft, &a, &b, &c, &d) == S_OK && a == 1 && d == 1, "H264 GetStreamLimits valid");
                CHECK(((p_cnt)vtbl_of(mft)[4])(mft, &a, (DWORD *)g_bad) == E_POINTER, "H264 GetStreamCount bad");
                CHECK(((p_cnt)vtbl_of(mft)[4])(mft, &a, &b) == S_OK && a == 1 && b == 1, "H264 GetStreamCount valid");
                CHECK(((p_attr)vtbl_of(mft)[8])(mft, (void **)g_bad) == E_POINTER, "H264 GetAttributes bad");
                void *at = NULL;
                CHECK(((p_attr)vtbl_of(mft)[8])(mft, &at) == S_OK && at, "H264 GetAttributes valid");
                if (at) com_rel(at);
                CHECK(((p_sattr)vtbl_of(mft)[9])(mft, 0, (void **)g_bad) == E_POINTER, "H264 GetInStreamAttrs bad");
                CHECK(((p_sattr)vtbl_of(mft)[10])(mft, 0, (void **)g_bad) == E_POINTER, "H264 GetOutStreamAttrs bad");
                CHECK(((p_avt)vtbl_of(mft)[13])(mft, 0, 0, (void **)g_bad) == E_POINTER, "H264 GetInAvailType bad");
                void *mt = NULL;
                CHECK(((p_avt)vtbl_of(mft)[13])(mft, 0, 0, &mt) == S_OK && mt, "H264 GetInAvailType valid");
                if (mt) com_rel(mt);
                CHECK(((p_ct)vtbl_of(mft)[17])(mft, 0, (void **)g_bad) == E_POINTER, "H264 GetInCurType bad");
                CHECK(((p_is)vtbl_of(mft)[19])(mft, 0, (DWORD *)g_bad) == E_POINTER, "H264 GetInputStatus bad");
                CHECK(((p_os)vtbl_of(mft)[20])(mft, (DWORD *)g_bad) == E_POINTER, "H264 GetOutputStatus bad");
                XMM_END("mf_video_classes H264EncoderMFT");
                com_rel(mft);
            }
        }
    }

    /* 3. wmasf exports */
    typedef HRESULT (WINAPI *p_from_cid)(DWORD, GUID *);
    typedef HRESULT (WINAPI *p_to_cid)(const GUID *, DWORD *);
    typedef HRESULT (WINAPI *p_asf_find)(const BYTE *, DWORD, const GUID *, const BYTE **, DWORD *);
    p_one_out fn_alib = (p_one_out)(void *)GetProcAddress(h_wmasf, "ASFCreateLibrary");
    p_from_cid fn_fcid = (p_from_cid)(void *)GetProcAddress(h_wmasf, "ASFGUIDFromCodecID");
    p_to_cid fn_tcid = (p_to_cid)(void *)GetProcAddress(h_wmasf, "ASFGUIDToCodecID");
    p_asf_find fn_root = (p_asf_find)(void *)GetProcAddress(h_wmasf, "ASFGetRootObject");
    CHECK(fn_alib && fn_fcid && fn_tcid && fn_root, "wmasf exports present");
    if (fn_alib && fn_fcid && fn_tcid && fn_root) {
        CHECK(fn_alib((void **)g_bad) == E_POINTER, "ASFCreateLibrary bad out");
        void *lib = NULL;
        CHECK(fn_alib(&lib) == S_OK && lib, "ASFCreateLibrary valid");
        if (lib) com_rel(lib);
        GUID cg;
        CHECK(fn_fcid(0x0055, (GUID *)g_bad) == E_POINTER, "ASFGUIDFromCodecID bad");
        CHECK(fn_fcid(0x0055, &cg) == S_OK, "ASFGUIDFromCodecID valid");
        DWORD cid = 0;
        CHECK(fn_tcid(&cg, (DWORD *)g_bad) == E_POINTER, "ASFGUIDToCodecID bad out");
        CHECK(fn_tcid(&cg, &cid) == S_OK && cid == 0x0055, "ASFGUIDToCodecID round-trip");
        BYTE hdr[30];
        memset(hdr, 0, sizeof(hdr));
        memcpy(hdr, &T_ASF_Header_Object_GUID, 16);
        uint64_t hsz = 30;
        memcpy(hdr + 16, &hsz, 8);
        const BYTE *found = (const BYTE *)(uintptr_t)0x99u;
        CHECK(fn_root(hdr, sizeof(hdr), &T_ASF_Header_Object_GUID, &found, (DWORD *)g_bad) == E_POINTER && found == (const BYTE *)(uintptr_t)0x99u,
              "ASFGetRootObject bad size_out preserves obj_out");
        DWORD fsz = 0;
        CHECK(fn_root(hdr, sizeof(hdr), &T_ASF_Header_Object_GUID, &found, &fsz) == S_OK && found == hdr && fsz == 30,
              "ASFGetRootObject valid");
    }
}

static void test_mfsource(HMODULE h_mfplat)
{
    typedef HRESULT (WINAPI *p_cmt)(void **);
    typedef HRESULT (WINAPI *p_csd)(DWORD, DWORD, void **, void **);
    typedef HRESULT (WINAPI *p_cpd)(DWORD, void **, void **);
    typedef HRESULT (WINAPI *p_ctf)(DWORD, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *p_bs_on_s)(void *, void **);
    typedef HRESULT (WINAPI *p_s_on_bs)(void *, void **);
    typedef HRESULT (WINAPI *p_wrap)(void *, void **);
    typedef HRESULT (WINAPI *p_sr)(void **);
    typedef HRESULT (WINAPI *p_has)(BOOL *);
    typedef HRESULT (WINAPI *p_isloc)(const WCHAR *, BOOL *);

    p_cmt fn_cmt = (p_cmt)(void *)GetProcAddress(h_mfplat, "MFCreateMediaType");
    p_csd fn_csd = (p_csd)(void *)GetProcAddress(h_mfplat, "MFCreateStreamDescriptor");
    p_cpd fn_cpd = (p_cpd)(void *)GetProcAddress(h_mfplat, "MFCreatePresentationDescriptor");
    p_ctf fn_ctf = (p_ctf)(void *)GetProcAddress(h_mfplat, "MFCreateTempFile");
    p_bs_on_s fn_bs_on_s = (p_bs_on_s)(void *)GetProcAddress(h_mfplat, "MFCreateMFByteStreamOnStream");
    p_s_on_bs fn_s_on_bs = (p_s_on_bs)(void *)GetProcAddress(h_mfplat, "MFCreateStreamOnMFByteStream");
    p_wrap fn_wrap = (p_wrap)(void *)GetProcAddress(h_mfplat, "MFCreateMFByteStreamWrapper");
    p_sr fn_sr = (p_sr)(void *)GetProcAddress(h_mfplat, "MFCreateSourceResolver");
    p_has fn_has_bsh = (p_has)(void *)GetProcAddress(h_mfplat, "MFHasLocallyRegisteredByteStreamHandlers");
    p_has fn_has_sh = (p_has)(void *)GetProcAddress(h_mfplat, "MFHasLocallyRegisteredSchemeHandlers");
    p_isloc fn_ismime = (p_isloc)(void *)GetProcAddress(h_mfplat, "MFIsLocallyRegisteredMimeType");
    p_isloc fn_issh = (p_isloc)(void *)GetProcAddress(h_mfplat, "MFIsLocallyRegisteredSchemeHandler");
    CHECK(fn_cmt && fn_csd && fn_cpd && fn_ctf && fn_bs_on_s && fn_s_on_bs && fn_wrap && fn_sr &&
          fn_has_bsh && fn_has_sh && fn_ismime && fn_issh, "mfsource exports present");
    if (!fn_cmt || !fn_csd || !fn_cpd || !fn_ctf || !fn_bs_on_s || !fn_s_on_bs || !fn_wrap || !fn_sr) return;

    /* 1. StreamDescriptor + TypeHandler + PresentationDescriptor */
    void *mt = NULL;
    CHECK(fn_cmt(&mt) == S_OK && mt, "MFCreateMediaType");
    if (mt) {
        typedef HRESULT (WINAPI *p_setg)(void *, const GUID *, const GUID *);
        ((p_setg)vtbl_of(mt)[24])(mt, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Audio);
        ((p_setg)vtbl_of(mt)[24])(mt, &T_MF_MT_SUBTYPE, &T_MFAudioFormat_PCM);

        CHECK(fn_csd(7, 1, &mt, (void **)g_bad) == E_POINTER, "CreateSD bad out");
        void *sd = NULL;
        CHECK(fn_csd(7, 1, &mt, &sd) == S_OK && sd, "CreateSD valid");
        if (sd) {
            typedef HRESULT (WINAPI *p_gid)(void *, DWORD *);
            typedef HRESULT (WINAPI *p_gmth)(void *, void **);
            CHECK(((p_gid)vtbl_of(sd)[33])(sd, (DWORD *)g_bad) == E_POINTER, "SD GetStreamIdentifier bad");
            DWORD sid = 0;
            CHECK(((p_gid)vtbl_of(sd)[33])(sd, &sid) == S_OK && sid == 7, "SD GetStreamIdentifier valid");
            CHECK(((p_gmth)vtbl_of(sd)[34])(sd, (void **)g_bad) == E_POINTER, "SD GetMediaTypeHandler bad");
            void *mth = NULL;
            CHECK(((p_gmth)vtbl_of(sd)[34])(sd, &mth) == S_OK && mth, "SD GetMediaTypeHandler valid");
            if (mth) {
                typedef HRESULT (WINAPI *p_cnt)(void *, DWORD *);
                typedef HRESULT (WINAPI *p_byi)(void *, DWORD, void **);
                typedef HRESULT (WINAPI *p_set)(void *, void *);
                typedef HRESULT (WINAPI *p_get)(void *, void **);
                typedef HRESULT (WINAPI *p_maj)(void *, GUID *);
                CHECK(((p_cnt)vtbl_of(mth)[4])(mth, (DWORD *)g_bad) == E_POINTER, "MTH GetMediaTypeCount bad");
                CHECK(((p_byi)vtbl_of(mth)[5])(mth, 0, (void **)g_bad) == E_POINTER, "MTH GetMediaTypeByIndex bad");
                CHECK(((p_get)vtbl_of(mth)[7])(mth, (void **)g_bad) == E_POINTER, "MTH GetCurrentMediaType bad");
                CHECK(((p_maj)vtbl_of(mth)[8])(mth, (GUID *)g_bad) == E_POINTER, "MTH GetMajorType bad");
                CHECK(((p_set)vtbl_of(mth)[6])(mth, mt) == S_OK, "MTH SetCurrentMediaType");
                GUID mj;
                CHECK(((p_maj)vtbl_of(mth)[8])(mth, &mj) == S_OK && IsEqualGUID(&mj, &T_MFMediaType_Audio), "MTH GetMajorType valid");
                com_rel(mth);
            }

            void *pd = NULL;
            CHECK(fn_cpd(1, &sd, (void **)g_bad) == E_POINTER, "CreatePD bad out");
            CHECK(fn_cpd(1, &sd, &pd) == S_OK && pd, "CreatePD valid");
            if (pd) {
                typedef HRESULT (WINAPI *p_sdc)(void *, DWORD *);
                typedef HRESULT (WINAPI *p_sdbi)(void *, DWORD, BOOL *, void **);
                typedef HRESULT (WINAPI *p_clone)(void *, void **);
                CHECK(((p_sdc)vtbl_of(pd)[33])(pd, (DWORD *)g_bad) == E_POINTER, "PD GetStreamDescriptorCount bad");
                BOOL sel = 0x5555;
                CHECK(((p_sdbi)vtbl_of(pd)[34])(pd, 0, &sel, (void **)g_bad) == E_POINTER && sel == 0x5555,
                      "PD GetStreamDescriptorByIndex bad out preserves selected");
                CHECK(((p_clone)vtbl_of(pd)[37])(pd, (void **)g_bad) == E_POINTER, "PD Clone bad out");
                void *pd2 = NULL;
                CHECK(((p_clone)vtbl_of(pd)[37])(pd, &pd2) == S_OK && pd2, "PD Clone valid");
                if (pd2) com_rel(pd2);
                com_rel(pd);
            }
            com_rel(sd);
        }
        com_rel(mt);
    }

    /* 2. FileStream (MFCreateTempFile) + ByteStreamIStream + StreamByteStream + ByteStreamWrapper */
    CHECK(fn_ctf(3, 4, 0, (void **)g_bad) == E_POINTER, "MFCreateTempFile bad out");
    void *fs = NULL;
    CHECK(fn_ctf(3, 4, 0, &fs) == S_OK && fs, "MFCreateTempFile valid");
    if (fs) {
        XMM_BEGIN();
        typedef HRESULT (WINAPI *p_caps)(void *, DWORD *);
        typedef HRESULT (WINAPI *p_u64)(void *, ULONGLONG *);
        typedef HRESULT (WINAPI *p_eos)(void *, BOOL *);
        typedef HRESULT (WINAPI *p_rw)(void *, void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *p_seek)(void *, int, LONGLONG, DWORD, ULONGLONG *);
        CHECK(com_qi(fs, &T_IID_IMFAttributes, (void **)g_bad) == E_POINTER, "FileStream QI bad out");
        CHECK(((p_caps)vtbl_of(fs)[3])(fs, (DWORD *)g_bad) == E_POINTER, "FileStream GetCapabilities bad");
        CHECK(((p_u64)vtbl_of(fs)[4])(fs, (ULONGLONG *)g_bad) == E_POINTER, "FileStream GetLength bad");
        CHECK(((p_u64)vtbl_of(fs)[6])(fs, (ULONGLONG *)g_bad) == E_POINTER, "FileStream GetCurrentPosition bad");
        CHECK(((p_eos)vtbl_of(fs)[8])(fs, (BOOL *)g_bad) == E_POINTER, "FileStream IsEndOfStream bad");

        BYTE wav[256];
        size_t wav_len = 0;
        make_tiny_wav(wav, &wav_len);
        ULONG wr = 0;
        CHECK(((p_rw)vtbl_of(fs)[12])(fs, wav, (ULONG)wav_len, (ULONG *)g_bad) == E_POINTER, "FileStream Write bad written");
        CHECK(((p_rw)vtbl_of(fs)[12])(fs, wav, (ULONG)wav_len, &wr) == S_OK && wr == wav_len, "FileStream Write wav");
        ULONGLONG pos = 0;
        CHECK(((p_u64)vtbl_of(fs)[6])(fs, &pos) == S_OK && pos == wav_len, "FileStream GetCurrentPosition after Write");
        CHECK(((p_seek)vtbl_of(fs)[15])(fs, 0, 0, 0, &pos) == S_OK && pos == 0, "FileStream Seek 0 valid");

        /* Wrap as IStream, then back as StreamByteStream, then ByteStreamWrapper */
        CHECK(fn_s_on_bs(fs, (void **)g_bad) == E_POINTER, "MFCreateStreamOnMFByteStream bad out");
        void *istm = NULL;
        CHECK(fn_s_on_bs(fs, &istm) == S_OK && istm, "MFCreateStreamOnMFByteStream valid");
        if (istm) {
            typedef HRESULT (WINAPI *p_clone)(void *, void **);
            CHECK(((p_clone)vtbl_of(istm)[13])(istm, (void **)g_bad) == (HRESULT)0x80030009 /* STG_E_INVALIDPOINTER */, "ByteStreamIStream Clone bad");
            void *sbs = NULL;
            CHECK(fn_bs_on_s(istm, (void **)g_bad) == E_POINTER, "MFCreateMFByteStreamOnStream bad out");
            CHECK(fn_bs_on_s(istm, &sbs) == S_OK && sbs, "MFCreateMFByteStreamOnStream valid");
            if (sbs) {
                CHECK(((p_caps)vtbl_of(sbs)[3])(sbs, (DWORD *)g_bad) == E_POINTER, "StreamByteStream GetCapabilities bad");
                CHECK(((p_u64)vtbl_of(sbs)[6])(sbs, (ULONGLONG *)g_bad) == E_POINTER, "StreamByteStream GetCurrentPosition bad");
                CHECK(((p_eos)vtbl_of(sbs)[8])(sbs, (BOOL *)g_bad) == E_POINTER, "StreamByteStream IsEndOfStream bad");
                CHECK(((p_seek)vtbl_of(sbs)[15])(sbs, 0, 0, 0, NULL) == S_OK, "StreamByteStream Seek NULL pos valid");
                com_rel(sbs);
            }
            com_rel(istm);
        }
        void *wrp = NULL;
        CHECK(fn_wrap(fs, (void **)g_bad) == E_POINTER, "MFCreateMFByteStreamWrapper bad out");
        CHECK(fn_wrap(fs, &wrp) == S_OK && wrp, "MFCreateMFByteStreamWrapper valid");
        if (wrp) {
            CHECK(com_qi(wrp, &T_IID_IMFAttributes, (void **)g_bad) == E_POINTER, "ByteStreamWrapper QI bad out");
            com_rel(wrp);
        }

        /* 3. SourceResolver -> MediaSource (from WAV byte stream) + RateControl/RateSupport + SourceStream */
        CHECK(fn_sr((void **)g_bad) == E_POINTER, "MFCreateSourceResolver bad out");
        void *sr = NULL;
        CHECK(fn_sr(&sr) == S_OK && sr, "MFCreateSourceResolver valid");
        if (sr) {
            typedef HRESULT (WINAPI *p_cobs)(void *, void *, const WCHAR *, DWORD, void *, DWORD *, void **);
            DWORD ot = 99;
            void *src_unk = (void *)(uintptr_t)0x77u;
            CHECK(((p_cobs)vtbl_of(sr)[4])(sr, fs, L"test.wav", 1, NULL, &ot, (void **)g_bad) == E_POINTER, "SR CreateFromBS bad out");
            CHECK(((p_cobs)vtbl_of(sr)[4])(sr, fs, L"test.wav", 1, NULL, (DWORD *)g_bad, &src_unk) == E_POINTER, "SR CreateFromBS bad type");
            src_unk = NULL; ot = 2;
            HRESULT hr_src = ((p_cobs)vtbl_of(sr)[4])(sr, fs, L"test.wav", 1 /* MF_RESOLUTION_MEDIASOURCE */, NULL, &ot, &src_unk);
            CHECK(hr_src == S_OK && ot == 0 && src_unk != NULL, "SR CreateFromBS WAV MediaSource (hr=0x%08lx)", (unsigned long)hr_src);
            if (src_unk) {
                void *ms = NULL;
                CHECK(com_qi(src_unk, &T_IID_IMFMediaSource, &ms) == S_OK && ms, "MediaSource QI");
                if (ms) {
                    typedef HRESULT (WINAPI *p_gch)(void *, DWORD *);
                    typedef HRESULT (WINAPI *p_cpd_m)(void *, void **);
                    typedef HRESULT (WINAPI *p_sh)(void *);
                    CHECK(((p_gch)vtbl_of(ms)[7])(ms, (DWORD *)g_bad) == E_POINTER, "MediaSource GetCharacteristics bad");
                    CHECK(((p_cpd_m)vtbl_of(ms)[8])(ms, (void **)g_bad) == E_POINTER, "MediaSource CreatePD bad");
                    void *gs = NULL;
                    CHECK(com_qi(ms, &T_IID_IMFGetService, &gs) == S_OK && gs, "MediaSource QI IMFGetService");
                    if (gs) {
                        typedef HRESULT (WINAPI *p_gs)(void *, const GUID *, const GUID *, void **);
                        CHECK(((p_gs)vtbl_of(gs)[3])(gs, &T_MF_RATE_CONTROL_SERVICE, &T_IID_IMFRateControl, (void **)g_bad) == E_POINTER, "Services GetService bad out");
                        void *rc = NULL, *rs = NULL;
                        CHECK(((p_gs)vtbl_of(gs)[3])(gs, &T_MF_RATE_CONTROL_SERVICE, &T_IID_IMFRateControl, &rc) == S_OK && rc, "GetService RateControl");
                        CHECK(((p_gs)vtbl_of(gs)[3])(gs, &T_MF_RATE_CONTROL_SERVICE, &T_IID_IMFRateSupport, &rs) == S_OK && rs, "GetService RateSupport");
                        if (rc) {
                            typedef HRESULT (WINAPI *p_gr)(void *, BOOL *, float *);
                            BOOL th = 0x55; float r = -1.0f;
                            CHECK(((p_gr)vtbl_of(rc)[4])(rc, (BOOL *)g_bad, &r) == E_POINTER, "RateControl GetRate bad thin");
                            CHECK(((p_gr)vtbl_of(rc)[4])(rc, &th, (float *)g_bad) == E_POINTER && th == 0x55, "RateControl GetRate bad rate preserves thin");
                            CHECK(((p_gr)vtbl_of(rc)[4])(rc, &th, &r) == S_OK && r == 1.0f, "RateControl GetRate valid");
                            com_rel(rc);
                        }
                        if (rs) {
                            typedef HRESULT (WINAPI *p_rsf)(void *, int, BOOL, float *);
                            typedef HRESULT (WINAPI *p_irs)(void *, BOOL, float, float *);
                            CHECK(((p_rsf)vtbl_of(rs)[3])(rs, 0, FALSE, (float *)g_bad) == E_POINTER, "RateSupport GetSlowestRate bad");
                            CHECK(((p_rsf)vtbl_of(rs)[4])(rs, 0, FALSE, (float *)g_bad) == E_POINTER, "RateSupport GetFastestRate bad");
                            CHECK(((p_irs)vtbl_of(rs)[5])(rs, FALSE, 1.0f, (float *)g_bad) == E_POINTER, "RateSupport IsRateSupported bad");
                            float fr = 0.0f;
                            CHECK(((p_rsf)vtbl_of(rs)[4])(rs, 0, FALSE, &fr) == S_OK && fr == 16.0f, "RateSupport GetFastestRate valid");
                            com_rel(rs);
                        }
                        com_rel(gs);
                    }
                    ((p_sh)vtbl_of(ms)[12])(ms);
                    com_rel(ms);
                }
                com_rel(src_unk);
            }
            com_rel(sr);
        }
        XMM_END("mfsource FileStream/Resolver/MediaSource");
        com_rel(fs);
    }

    /* 4. Local handler query exports */
    CHECK(fn_has_bsh((BOOL *)g_bad) == E_POINTER, "MFHasLocallyRegisteredByteStreamHandlers bad");
    CHECK(fn_has_sh((BOOL *)g_bad) == E_POINTER, "MFHasLocallyRegisteredSchemeHandlers bad");
    CHECK(fn_ismime(L"video/mp4", (BOOL *)g_bad) == E_POINTER, "MFIsLocallyRegisteredMimeType bad");
    CHECK(fn_issh(L"http", (BOOL *)g_bad) == E_POINTER, "MFIsLocallyRegisteredSchemeHandler bad");
    BOOL hb = TRUE;
    CHECK(fn_has_bsh(&hb) == S_OK, "MFHasLocallyRegisteredByteStreamHandlers valid");
    CHECK(fn_has_sh(&hb) == S_OK, "MFHasLocallyRegisteredSchemeHandlers valid");
}

/* H89-DLK-06 regression: SEH unwind from guest IMFByteStream during MediaSource::open
 * (both during tt_av_open Read with hdr_buf live in BoxVec and during final GetLength). */
#define H89_EXC_CODE 0xE0000089u
static jmp_buf g_h89_jb;
static volatile LONG g_h89_armed = 0;
static volatile LONG g_h89_throws = 0;
static DWORD g_h89_tid = 0;
static LONG CALLBACK h89_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != H89_EXC_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_h89_tid || !InterlockedCompareExchange(&g_h89_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    if (InterlockedIncrement(&g_h89_throws) > 16) {
        InterlockedExchange(&g_h89_armed, 0);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    longjmp(g_h89_jb, 1);
}

typedef struct ThrowBS {
    void **vtbl;
    LONG refs;
    BYTE data[256];
    size_t len;
    size_t pos;
    int read_calls;
    int getlen_calls;
    int throw_on_read;    /* 1-based read call to throw on (0 = never) */
    int throw_on_getlen;  /* 1-based GetLength call to throw on (0 = never) */
} ThrowBS;

static HRESULT WINAPI tbs_qi(void *self, const GUID *iid, void **out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &T_IID_IUnknown)) {
        InterlockedIncrement(&((ThrowBS *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI tbs_addref(void *self) { return (ULONG)InterlockedIncrement(&((ThrowBS *)self)->refs); }
static ULONG WINAPI tbs_rel(void *self) { return (ULONG)InterlockedDecrement(&((ThrowBS *)self)->refs); }
static HRESULT WINAPI tbs_caps(void *self, DWORD *caps) { (void)self; *caps = 1 | 4; return S_OK; }
static HRESULT WINAPI tbs_getlen(void *self, ULONGLONG *len) {
    ThrowBS *t = (ThrowBS *)self;
    t->getlen_calls++;
    if (t->throw_on_getlen && t->getlen_calls == t->throw_on_getlen)
        RaiseException(H89_EXC_CODE, 0, 0, NULL);
    *len = (ULONGLONG)t->len;
    return S_OK;
}
static HRESULT WINAPI tbs_setlen(void *self, ULONGLONG len) { (void)self; (void)len; return E_NOTIMPL; }
static HRESULT WINAPI tbs_getpos(void *self, ULONGLONG *pos) { *pos = (ULONGLONG)((ThrowBS *)self)->pos; return S_OK; }
static HRESULT WINAPI tbs_setpos(void *self, ULONGLONG pos) {
    ThrowBS *t = (ThrowBS *)self;
    t->pos = pos <= t->len ? (size_t)pos : t->len;
    return S_OK;
}
static HRESULT WINAPI tbs_eos(void *self, BOOL *eos) {
    ThrowBS *t = (ThrowBS *)self;
    *eos = t->pos >= t->len ? TRUE : FALSE;
    return S_OK;
}
static HRESULT WINAPI tbs_read(void *self, BYTE *buf, ULONG n, ULONG *got) {
    ThrowBS *t = (ThrowBS *)self;
    t->read_calls++;
    if (t->throw_on_read && t->read_calls == t->throw_on_read)
        RaiseException(H89_EXC_CODE, 0, 0, NULL);
    size_t avail = t->pos < t->len ? t->len - t->pos : 0;
    size_t take = n < avail ? (size_t)n : avail;
    if (take) memcpy(buf, t->data + t->pos, take);
    t->pos += take;
    if (got) *got = (ULONG)take;
    return S_OK;
}
static HRESULT WINAPI tbs_notimpl_4(void *self, void *a, ULONG b, void *c, void *d) { (void)self; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI tbs_notimpl_2(void *self, void *a, void *b) { (void)self; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI tbs_write(void *self, const BYTE *a, ULONG b, ULONG *c) { (void)self; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI tbs_seek(void *self, int orig, LONGLONG off, DWORD flags, ULONGLONG *pos) {
    ThrowBS *t = (ThrowBS *)self;
    (void)flags;
    LONGLONG base = orig == 0 ? 0 : (orig == 1 ? (LONGLONG)t->pos : (LONGLONG)t->len);
    LONGLONG np = base + off;
    if (np < 0) np = 0;
    if ((size_t)np > t->len) np = (LONGLONG)t->len;
    t->pos = (size_t)np;
    if (pos) *pos = (ULONGLONG)t->pos;
    return S_OK;
}
static HRESULT WINAPI tbs_ok(void *self) { (void)self; return S_OK; }

static void *g_tbs_vtbl[18] = {
    (void *)tbs_qi, (void *)tbs_addref, (void *)tbs_rel,
    (void *)tbs_caps, (void *)tbs_getlen, (void *)tbs_setlen,
    (void *)tbs_getpos, (void *)tbs_setpos, (void *)tbs_eos,
    (void *)tbs_read, (void *)tbs_notimpl_4, (void *)tbs_notimpl_2,
    (void *)tbs_write, (void *)tbs_notimpl_4, (void *)tbs_notimpl_2,
    (void *)tbs_seek, (void *)tbs_ok, (void *)tbs_ok,
};

static void test_h89_dlk06_seh(HMODULE h_mfplat)
{
    typedef HRESULT (WINAPI *p_sr)(void **);
    typedef HRESULT (WINAPI *p_cobs)(void *, void *, const WCHAR *, DWORD, void *, DWORD *, void **);
    p_sr fn_sr = (p_sr)(void *)GetProcAddress(h_mfplat, "MFCreateSourceResolver");
    if (!fn_sr) return;
    void *sr = NULL;
    if (fn_sr(&sr) != S_OK || !sr) return;

    /* First probe how many GetLength calls a normal WAV open makes so Case B hits the final GetLength. */
    ThrowBS probe;
    memset(&probe, 0, sizeof(probe));
    probe.vtbl = g_tbs_vtbl;
    probe.refs = 1;
    make_tiny_wav(probe.data, &probe.len);
    DWORD ot = 0;
    void *obj = NULL;
    HRESULT hr = ((p_cobs)vtbl_of(sr)[4])(sr, &probe, L"t.wav", 1, NULL, &ot, &obj);
    int total_getlen = probe.getlen_calls;
    if (obj) {
        typedef HRESULT (WINAPI *p_sh)(void *);
        void *ms = NULL;
        if (com_qi(obj, &T_IID_IMFMediaSource, &ms) == S_OK && ms) {
            ((p_sh)vtbl_of(ms)[12])(ms);
            com_rel(ms);
        }
        com_rel(obj);
    }
    CHECK(hr == S_OK && probe.refs == 1, "H89-DLK-06 probe open balanced (hr=0x%08lx refs=%ld getlen=%d)",
          (unsigned long)hr, (long)probe.refs, total_getlen);

    /* Case A: throw during 2nd Read (inside tt_av_open while hdr_buf is live in BoxVec) */
    for (int mode = 0; mode < 2; mode++) {
        ThrowBS tbs;
        memset(&tbs, 0, sizeof(tbs));
        tbs.vtbl = g_tbs_vtbl;
        tbs.refs = 1;
        make_tiny_wav(tbs.data, &tbs.len);
        if (mode == 0) tbs.throw_on_read = 2;
        else if (total_getlen >= 2) tbs.throw_on_getlen = total_getlen;
        else continue;

        PVOID vh = AddVectoredExceptionHandler(1, h89_veh);
        g_h89_tid = GetCurrentThreadId();
        InterlockedExchange(&g_h89_throws, 0);
        volatile int caught = 0;
        ot = 0; obj = NULL;
        if (setjmp(g_h89_jb) == 0) {
            InterlockedExchange(&g_h89_armed, 1);
            ((p_cobs)vtbl_of(sr)[4])(sr, &tbs, L"t.wav", 1, NULL, &ot, &obj);
            InterlockedExchange(&g_h89_armed, 0);
        } else {
            InterlockedExchange(&g_h89_armed, 0);
            caught = 1;
        }
        RemoveVectoredExceptionHandler(vh);
        if (mode == 0 && tbs.read_calls < 2) {
            /* Without FFmpeg, wav fallback uses hdr_buf directly without a 2nd Read; clean up if succeeded. */
            if (obj) { com_rel(obj); obj = NULL; }
            CHECK(tbs.refs == 1, "H89-DLK-06 mode 0 non-FFmpeg balanced (refs=%ld)", (long)tbs.refs);
        } else {
            CHECK(caught == 1 && tbs.refs == 1, "H89-DLK-06 mode %d SEH unwind clean & refcount balanced (caught=%d refs=%ld)",
                  mode, caught, (long)tbs.refs);
        }
    }
    com_rel(sr);
}

int main(void)
{
    g_bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_bad && g_ro, "VirtualAlloc guard pages");
    if (!g_bad || !g_ro) return 1;

    HMODULE h_mfplat = LoadLibraryA("mfplat.dll");
    HMODULE h_evr    = LoadLibraryA("evr.dll");
    HMODULE h_mf     = LoadLibraryA("mf.dll");
    HMODULE h_h264   = LoadLibraryA("mfh264enc.dll");
    HMODULE h_wmasf  = LoadLibraryA("wmasf.dll");
    CHECK(h_mfplat && h_evr && h_mf && h_h264 && h_wmasf, "load MF DLLs");
    if (!h_mfplat || !h_evr || !h_mf || !h_h264 || !h_wmasf) return 1;

    typedef HRESULT (WINAPI *p_start)(ULONG, DWORD);
    typedef HRESULT (WINAPI *p_shut)(void);
    p_start fn_start = (p_start)(void *)GetProcAddress(h_mfplat, "MFStartup");
    p_shut  fn_shut  = (p_shut)(void *)GetProcAddress(h_mfplat, "MFShutdown");
    CHECK(fn_start && fn_shut && fn_start(0x00020070u, 0) == S_OK, "MFStartup");

    test_mfbuffer(h_mfplat, h_evr);
    test_mfdxgi(h_mfplat);
    test_mf_video_classes(h_mf, h_h264, h_wmasf);
    test_mfsource(h_mfplat);
    test_h89_dlk06_seh(h_mfplat);

    if (fn_shut) fn_shut();

    if (g_fail) {
        fprintf(stderr, "TEST_H88_P3_COM39_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H88_P3_COM39_1440 OK\n");
    return 0;
}

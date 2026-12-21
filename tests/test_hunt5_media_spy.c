/*
 * Wave 1426 regression test: MF/Audio/WinRT/P1-P4 IMallocSpy & PropVariant Unification,
 * DestroyWindow atomic empty fast-paths, and Pathname deque FIFO.
 *
 * Uses a shifting, header-tagging, 0xAA-poisoning IMallocSpy so that:
 *  - Any CoTaskMem allocator bypassing tt_CoTaskMemAlloc is caught as an unspied/imbalanced alloc;
 *  - Any CoTaskMem freer bypassing tt_CoTaskMemFree (or gating on tt_heap_size) corrupts/leaks;
 *  - Any tt_heap_alloc(sz, true) -> tt_CoTaskMemAlloc(sz) conversion that forgot memset(0)
 *    reads 0xAA poison bytes and fails immediately.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <propsys.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

/* ================================================================ Shifting / Tagging IMallocSpy */
#define SPY_HDR    16u
#define SPY_MAGIC  0x5350594844523136ULL
#define SPY_FREED  0xDEADDEAD53505931ULL

static volatile LONG g_spy_allocs = 0;
static volatile LONG g_spy_frees = 0;
static volatile LONG g_spy_bad_hdr = 0;
static volatile LONG g_spy_unspied_free = 0;
static volatile LONG g_spy_pre_getsize = 0;
static volatile LONG g_spy_post_getsize = 0;
static volatile LONG g_spy_pre_didalloc = 0;
static volatile LONG g_spy_post_didalloc = 0;
static volatile LONG g_spy_didalloc_ptr_mismatch = 0;
static volatile LONG g_spy_pre_heapmin = 0;
static volatile LONG g_spy_post_heapmin = 0;
static volatile LONG g_spy_null_pre_getsize = 0;
static volatile LONG g_spy_null_pre_didalloc = 0;
static SIZE_T g_spy_last_post_getsize_in = 0;
static int g_spy_last_post_didalloc_in = 0;
static IPersistFile *g_reenter_pf = NULL;
static volatile LONG g_reenter_pf_calls = 0;
static HRESULT g_reenter_pf_hr = E_FAIL;
static DWORD g_tls_req = TLS_OUT_OF_INDEXES;
static DWORD g_tls_didalloc_req = TLS_OUT_OF_INDEXES;

typedef struct {
    IMallocSpy iface;
    LONG refs;
} ShiftMallocSpy;

static HRESULT WINAPI spy_qi(IMallocSpy *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMallocSpy)) {
        InterlockedIncrement(&((ShiftMallocSpy *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IMallocSpy *This) { return InterlockedIncrement(&((ShiftMallocSpy *)This)->refs); }
static ULONG WINAPI spy_release(IMallocSpy *This) { return InterlockedDecrement(&((ShiftMallocSpy *)This)->refs); }

static SIZE_T WINAPI spy_pre_alloc(IMallocSpy *This, SIZE_T cb)
{
    (void)This;
    if (g_reenter_pf) {
        IPersistFile *pf = g_reenter_pf;
        g_reenter_pf = NULL;
        g_reenter_pf_hr = IPersistFile_IsDirty(pf);
        InterlockedIncrement(&g_reenter_pf_calls);
    }
    SIZE_T eff = cb ? cb : 1;
    if (g_tls_req != TLS_OUT_OF_INDEXES) TlsSetValue(g_tls_req, (LPVOID)(uintptr_t)eff);
    InterlockedIncrement(&g_spy_allocs);
    return eff + SPY_HDR;
}
static void *WINAPI spy_post_alloc(IMallocSpy *This, void *p)
{
    (void)This;
    if (!p) return NULL;
    SIZE_T req = (g_tls_req != TLS_OUT_OF_INDEXES) ? (SIZE_T)(uintptr_t)TlsGetValue(g_tls_req) : 0;
    uint64_t *hdr = (uint64_t *)p;
    hdr[0] = SPY_MAGIC;
    hdr[1] = (uint64_t)req;
    BYTE *user = (BYTE *)p + SPY_HDR;
    if (req > 0 && req <= (1u << 20)) memset(user, 0xAA, req);
    return user;
}
static void *WINAPI spy_pre_free(IMallocSpy *This, void *p, BOOL fSpyed)
{
    (void)This;
    if (!p) return NULL;
    if (!fSpyed) {
        InterlockedIncrement(&g_spy_unspied_free);
        return p;
    }
    uint64_t *hdr = (uint64_t *)((BYTE *)p - SPY_HDR);
    if (hdr[0] != SPY_MAGIC) {
        InterlockedIncrement(&g_spy_bad_hdr);
        return p;
    }
    hdr[0] = SPY_FREED;
    InterlockedIncrement(&g_spy_frees);
    return hdr;
}
static void WINAPI spy_post_free(IMallocSpy *This, BOOL fSpyed) { (void)This; (void)fSpyed; }
static SIZE_T WINAPI spy_pre_realloc(IMallocSpy *This, void *p, SIZE_T cb, void **ppNew, BOOL fSpyed)
{
    (void)This;
    if (!p) {
        *ppNew = NULL;
        return spy_pre_alloc(This, cb);
    }
    if (!fSpyed) {
        *ppNew = p;
        return cb;
    }
    uint64_t *hdr = (uint64_t *)((BYTE *)p - SPY_HDR);
    if (hdr[0] != SPY_MAGIC) {
        InterlockedIncrement(&g_spy_bad_hdr);
        *ppNew = p;
        return cb;
    }
    *ppNew = hdr;
    if (cb == 0) {
        hdr[0] = SPY_FREED;
        InterlockedIncrement(&g_spy_frees);
        return 0;
    }
    if (g_tls_req != TLS_OUT_OF_INDEXES) TlsSetValue(g_tls_req, (LPVOID)(uintptr_t)cb);
    return cb + SPY_HDR;
}
static void *WINAPI spy_post_realloc(IMallocSpy *This, void *p, BOOL fSpyed)
{
    (void)This;
    if (!p) return NULL;
    if (!fSpyed) return p;
    SIZE_T req = (g_tls_req != TLS_OUT_OF_INDEXES) ? (SIZE_T)(uintptr_t)TlsGetValue(g_tls_req) : 0;
    uint64_t *hdr = (uint64_t *)p;
    hdr[0] = SPY_MAGIC;
    hdr[1] = (uint64_t)req;
    return (BYTE *)p + SPY_HDR;
}
static void *WINAPI spy_pre_getsize(IMallocSpy *This, void *p, BOOL f)
{
    (void)This;
    InterlockedIncrement(&g_spy_pre_getsize);
    if (g_spy_null_pre_getsize) return NULL;
    if (!p || !f) return p;
    uint64_t *hdr = (uint64_t *)((BYTE *)p - SPY_HDR);
    if (hdr[0] != SPY_MAGIC) {
        InterlockedIncrement(&g_spy_bad_hdr);
        return p;
    }
    return hdr;
}
static SIZE_T WINAPI spy_post_getsize(IMallocSpy *This, SIZE_T cb, BOOL f)
{
    (void)This;
    InterlockedIncrement(&g_spy_post_getsize);
    g_spy_last_post_getsize_in = cb;
    return (f && cb != (SIZE_T)-1 && cb >= SPY_HDR) ? (cb - SPY_HDR) : cb;
}
static void *WINAPI spy_pre_didalloc(IMallocSpy *This, void *p, BOOL f)
{
    (void)This;
    InterlockedIncrement(&g_spy_pre_didalloc);
    if (g_tls_didalloc_req != TLS_OUT_OF_INDEXES) TlsSetValue(g_tls_didalloc_req, p);
    if (g_spy_null_pre_didalloc) return NULL;
    if (!p || !f) return p;
    uint64_t *hdr = (uint64_t *)((BYTE *)p - SPY_HDR);
    if (hdr[0] != SPY_MAGIC) {
        InterlockedIncrement(&g_spy_bad_hdr);
        return p;
    }
    return hdr;
}
static int WINAPI spy_post_didalloc(IMallocSpy *This, void *p, BOOL f, int r)
{
    (void)This;
    (void)f;
    InterlockedIncrement(&g_spy_post_didalloc);
    g_spy_last_post_didalloc_in = r;
    if (g_tls_didalloc_req != TLS_OUT_OF_INDEXES && p != TlsGetValue(g_tls_didalloc_req))
        InterlockedIncrement(&g_spy_didalloc_ptr_mismatch);
    return r;
}
static void WINAPI spy_pre_heapmin(IMallocSpy *This)
{
    (void)This;
    InterlockedIncrement(&g_spy_pre_heapmin);
}
static void WINAPI spy_post_heapmin(IMallocSpy *This)
{
    (void)This;
    InterlockedIncrement(&g_spy_post_heapmin);
}

static IMallocSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release,
    spy_pre_alloc, spy_post_alloc,
    spy_pre_free, spy_post_free,
    spy_pre_realloc, spy_post_realloc,
    spy_pre_getsize, spy_post_getsize,
    spy_pre_didalloc, spy_post_didalloc,
    spy_pre_heapmin, spy_post_heapmin
};

static void check_spy_balanced(const char *tag, LONG a0, LONG f0, LONG bad0, LONG uns0)
{
    LONG da = g_spy_allocs - a0;
    LONG df = g_spy_frees - f0;
    LONG dbad = g_spy_bad_hdr - bad0;
    LONG duns = g_spy_unspied_free - uns0;
    CHECK(da > 0, "%s: expected >0 spied allocs, got %ld", tag, (long)da);
    CHECK(da == df, "%s: spied alloc/free mismatch (allocs=%ld frees=%ld)", tag, (long)da, (long)df);
    CHECK(dbad == 0, "%s: spy header corruption (%ld)", tag, (long)dbad);
    CHECK(duns == 0, "%s: unspied CoTaskMemFree (%ld)", tag, (long)duns);
}

/* ================================================================ 1. msdmo */
typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} TEST_DMO_MEDIA_TYPE;

static void test_msdmo_spy(void)
{
    HMODULE m = LoadLibraryW(L"msdmo.dll");
    CHECK(m != NULL, "LoadLibrary msdmo.dll");
    if (!m) return;
    typedef HRESULT (WINAPI *pCreate)(TEST_DMO_MEDIA_TYPE **, DWORD);
    typedef HRESULT (WINAPI *pInit)(TEST_DMO_MEDIA_TYPE *, DWORD);
    typedef HRESULT (WINAPI *pCopy)(TEST_DMO_MEDIA_TYPE *, const TEST_DMO_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *pDup)(TEST_DMO_MEDIA_TYPE **, const TEST_DMO_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *pFree)(TEST_DMO_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *pDel)(TEST_DMO_MEDIA_TYPE *);
    pCreate fnCreate = (pCreate)(void *)GetProcAddress(m, "MoCreateMediaType");
    pInit fnInit = (pInit)(void *)GetProcAddress(m, "MoInitMediaType");
    pCopy fnCopy = (pCopy)(void *)GetProcAddress(m, "MoCopyMediaType");
    pDup fnDup = (pDup)(void *)GetProcAddress(m, "MoDuplicateMediaType");
    pFree fnFree = (pFree)(void *)GetProcAddress(m, "MoFreeMediaType");
    pDel fnDel = (pDel)(void *)GetProcAddress(m, "MoDeleteMediaType");
    CHECK(fnCreate && fnInit && fnCopy && fnDup && fnFree && fnDel, "msdmo exports");
    if (!fnCreate || !fnInit || !fnCopy || !fnDup || !fnFree || !fnDel) return;

    LONG a0 = g_spy_allocs, f0 = g_spy_frees, bad0 = g_spy_bad_hdr, uns0 = g_spy_unspied_free;

    TEST_DMO_MEDIA_TYPE *mt = NULL, *mt2 = NULL;
    CHECK(fnCreate(&mt, 64) == S_OK && mt && mt->pbFormat && mt->cbFormat == 64, "MoCreateMediaType");
    if (mt) {
        CHECK(mt->lSampleSize == 0 && mt->pUnk == NULL, "MoCreateMediaType struct zeroed");
        for (int i = 0; i < 64; i++) mt->pbFormat[i] = (BYTE)(i + 1);
        CHECK(fnDup(&mt2, mt) == S_OK && mt2 && mt2->pbFormat && memcmp(mt2->pbFormat, mt->pbFormat, 64) == 0,
              "MoDuplicateMediaType");
        if (mt2) CHECK(fnDel(mt2) == S_OK, "MoDeleteMediaType(mt2)");
        CHECK(fnDel(mt) == S_OK, "MoDeleteMediaType(mt)");
    }

    TEST_DMO_MEDIA_TYPE s1, s2;
    CHECK(fnInit(&s1, 32) == S_OK && s1.pbFormat && s1.cbFormat == 32, "MoInitMediaType");
    for (int i = 0; i < 32; i++) s1.pbFormat[i] = (BYTE)(0xF0 - i);
    CHECK(fnCopy(&s2, &s1) == S_OK && s2.pbFormat && memcmp(s2.pbFormat, s1.pbFormat, 32) == 0, "MoCopyMediaType");
    CHECK(fnFree(&s2) == S_OK && s2.pbFormat == NULL, "MoFreeMediaType(s2)");
    CHECK(fnFree(&s1) == S_OK && s1.pbFormat == NULL, "MoFreeMediaType(s1)");

    check_spy_balanced("msdmo", a0, f0, bad0, uns0);
}

/* ================================================================ 2. mfplat */
static const GUID MF_MT_MAJOR_TYPE_t              = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID MF_MT_SUBTYPE_t                 = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID MF_MT_FRAME_SIZE_t              = { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d } };
static const GUID MF_MT_AUDIO_NUM_CHANNELS_t      = { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89, 0xde, 0xad, 0xa9, 0xe2, 0x9b, 0x69, 0x6a } };
static const GUID MF_MT_AUDIO_SAMPLES_PER_SEC_t   = { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e, 0x8a, 0xc5, 0x34, 0xf6, 0x8d, 0x9d, 0xba } };
static const GUID MF_MT_AUDIO_BITS_PER_SAMPLE_t   = { 0xf2deb57f, 0x40fa, 0x4764, { 0xaa, 0x33, 0xed, 0x4f, 0x2d, 0x1f, 0xf6, 0x69 } };
static const GUID MF_MT_AUDIO_BLOCK_ALIGNMENT_t   = { 0x322de230, 0x9eeb, 0x43bd, { 0xab, 0x7a, 0xff, 0x41, 0x22, 0x51, 0x54, 0x1d } };
static const GUID MF_MT_AUDIO_AVG_BYTES_PER_SEC_t = { 0x1aab75c8, 0xcfef, 0x451c, { 0xab, 0x95, 0xac, 0x03, 0x4b, 0x8e, 0x17, 0x31 } };
static const GUID MF_MT_USER_DATA_t               = { 0xb6bc765f, 0x4c3b, 0x40a4, { 0xbd, 0x51, 0x25, 0x35, 0xb6, 0x6f, 0xe0, 0x9d } };
static const GUID MFMediaType_Video_t             = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MFMediaType_Audio_t             = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MFVideoFormat_NV12_t            = { 0x3231564e, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MFAudioFormat_PCM_t             = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MFT_CAT_AUDIO_DEC_t             = { 0x9ea73fb4, 0xef7a, 0x4559, { 0x8d, 0x5d, 0x71, 0x9d, 0x8f, 0x04, 0x26, 0xc7 } };
static const GUID KEY_TEST_STR_t                  = { 0x14261426, 0x0001, 0x4000, { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } };

typedef struct IMFAttributes_t IMFAttributes_t;
typedef struct {
    HRESULT (WINAPI *QI)(IMFAttributes_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFAttributes_t *);
    ULONG   (WINAPI *Release)(IMFAttributes_t *);
    HRESULT (WINAPI *GetItem)(IMFAttributes_t *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetItemType)(IMFAttributes_t *, const GUID *, DWORD *);
    HRESULT (WINAPI *CompareItem)(IMFAttributes_t *, const GUID *, const PROPVARIANT *, BOOL *);
    HRESULT (WINAPI *Compare)(IMFAttributes_t *, IMFAttributes_t *, int, BOOL *);
    HRESULT (WINAPI *GetUINT32)(IMFAttributes_t *, const GUID *, UINT32 *);
    HRESULT (WINAPI *GetUINT64)(IMFAttributes_t *, const GUID *, UINT64 *);
    HRESULT (WINAPI *GetDouble)(IMFAttributes_t *, const GUID *, double *);
    HRESULT (WINAPI *GetGUID)(IMFAttributes_t *, const GUID *, GUID *);
    HRESULT (WINAPI *GetStringLength)(IMFAttributes_t *, const GUID *, UINT32 *);
    HRESULT (WINAPI *GetString)(IMFAttributes_t *, const GUID *, LPWSTR, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedString)(IMFAttributes_t *, const GUID *, LPWSTR *, UINT32 *);
    HRESULT (WINAPI *GetBlobSize)(IMFAttributes_t *, const GUID *, UINT32 *);
    HRESULT (WINAPI *GetBlob)(IMFAttributes_t *, const GUID *, UINT8 *, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedBlob)(IMFAttributes_t *, const GUID *, UINT8 **, UINT32 *);
    HRESULT (WINAPI *GetUnknown)(IMFAttributes_t *, const GUID *, REFIID, void **);
    HRESULT (WINAPI *SetItem)(IMFAttributes_t *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *DeleteItem)(IMFAttributes_t *, const GUID *);
    HRESULT (WINAPI *DeleteAllItems)(IMFAttributes_t *);
    HRESULT (WINAPI *SetUINT32)(IMFAttributes_t *, const GUID *, UINT32);
    HRESULT (WINAPI *SetUINT64)(IMFAttributes_t *, const GUID *, UINT64);
    HRESULT (WINAPI *SetDouble)(IMFAttributes_t *, const GUID *, double);
    HRESULT (WINAPI *SetGUID)(IMFAttributes_t *, const GUID *, const GUID *);
    HRESULT (WINAPI *SetString)(IMFAttributes_t *, const GUID *, LPCWSTR);
    HRESULT (WINAPI *SetBlob)(IMFAttributes_t *, const GUID *, const UINT8 *, UINT32);
} IMFAttributesVtbl_t;
struct IMFAttributes_t { const IMFAttributesVtbl_t *lpVtbl; };

static void test_mfplat_spy(void)
{
    HMODULE mf = LoadLibraryW(L"mfplat.dll");
    CHECK(mf != NULL, "LoadLibrary mfplat.dll");
    if (!mf) return;

    typedef HRESULT (WINAPI *pStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pShutdown)(void);
    typedef HRESULT (WINAPI *pCreateMT)(IMFAttributes_t **);
    typedef HRESULT (WINAPI *pVideoFmt)(IMFAttributes_t *, void **, UINT32 *);
    typedef HRESULT (WINAPI *pWfxFmt)(IMFAttributes_t *, WAVEFORMATEX **, UINT32 *, UINT32);
    typedef HRESULT (WINAPI *pEnumEx)(GUID, UINT32, const void *, const void *, IUnknown ***, UINT32 *);
    typedef HRESULT (WINAPI *pEnum)(GUID, UINT32, const void *, const void *, void *, GUID **, UINT32 *);
    typedef HRESULT (WINAPI *pGetInfo)(GUID, LPWSTR *, void **, UINT32 *, void **, UINT32 *, IUnknown **);
    typedef HRESULT (WINAPI *pCreatePV)(USHORT, DWORD, const BYTE *, PROPVARIANT *);
    typedef HRESULT (WINAPI *pDestroyPV)(PROPVARIANT *);

    pStartup fnStart = (pStartup)(void *)GetProcAddress(mf, "MFStartup");
    pShutdown fnStop = (pShutdown)(void *)GetProcAddress(mf, "MFShutdown");
    pCreateMT fnCreateMT = (pCreateMT)(void *)GetProcAddress(mf, "MFCreateMediaType");
    pVideoFmt fnVideoFmt = (pVideoFmt)(void *)GetProcAddress(mf, "MFCreateMFVideoFormatFromMFMediaType");
    pWfxFmt fnWfxFmt = (pWfxFmt)(void *)GetProcAddress(mf, "MFCreateWaveFormatExFromMFMediaType");
    pEnumEx fnEnumEx = (pEnumEx)(void *)GetProcAddress(mf, "MFTEnumEx");
    pEnum fnEnum = (pEnum)(void *)GetProcAddress(mf, "MFTEnum");
    pGetInfo fnGetInfo = (pGetInfo)(void *)GetProcAddress(mf, "MFTGetInfo");
    pCreatePV fnCreatePV = (pCreatePV)(void *)GetProcAddress(mf, "CreatePropVariant");
    pDestroyPV fnDestroyPV = (pDestroyPV)(void *)GetProcAddress(mf, "DestroyPropVariant");
    CHECK(fnStart && fnStop && fnCreateMT && fnVideoFmt && fnWfxFmt && fnEnumEx && fnEnum && fnGetInfo && fnCreatePV && fnDestroyPV,
          "mfplat exports");
    if (!fnStart || !fnStop || !fnCreateMT || !fnVideoFmt || !fnWfxFmt || !fnEnumEx || !fnEnum || !fnGetInfo || !fnCreatePV || !fnDestroyPV)
        return;

    CHECK(fnStart(0x00020070, 0) == S_OK, "MFStartup");

    LONG a0 = g_spy_allocs, f0 = g_spy_frees, bad0 = g_spy_bad_hdr, uns0 = g_spy_unspied_free;

    /* Video media type -> GetAllocatedString, GetAllocatedBlob, MFCreateMFVideoFormatFromMFMediaType */
    IMFAttributes_t *vmt = NULL;
    CHECK(fnCreateMT(&vmt) == S_OK && vmt, "MFCreateMediaType video");
    if (vmt) {
        const BYTE udata[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        vmt->lpVtbl->SetGUID(vmt, &MF_MT_MAJOR_TYPE_t, &MFMediaType_Video_t);
        vmt->lpVtbl->SetGUID(vmt, &MF_MT_SUBTYPE_t, &MFVideoFormat_NV12_t);
        vmt->lpVtbl->SetUINT64(vmt, &MF_MT_FRAME_SIZE_t, ((UINT64)640 << 32) | 480);
        vmt->lpVtbl->SetString(vmt, &KEY_TEST_STR_t, L"wave1426");
        vmt->lpVtbl->SetBlob(vmt, &MF_MT_USER_DATA_t, udata, sizeof(udata));

        LPWSTR astr = NULL; UINT32 alen = 0;
        CHECK(vmt->lpVtbl->GetAllocatedString(vmt, &KEY_TEST_STR_t, &astr, &alen) == S_OK && astr && wcscmp(astr, L"wave1426") == 0,
              "IMFAttributes::GetAllocatedString");
        CoTaskMemFree(astr);

        UINT8 *ablob = NULL; UINT32 bsz = 0;
        CHECK(vmt->lpVtbl->GetAllocatedBlob(vmt, &MF_MT_USER_DATA_t, &ablob, &bsz) == S_OK && ablob && bsz == 8 && memcmp(ablob, udata, 8) == 0,
              "IMFAttributes::GetAllocatedBlob");
        CoTaskMemFree(ablob);

        void *vf = NULL; UINT32 vfsz = 0;
        CHECK(fnVideoFmt(vmt, &vf, &vfsz) == S_OK && vf && vfsz >= 160, "MFCreateMFVideoFormatFromMFMediaType");
        if (vf) {
            /* dwSize at offset 0 (4B), 4B pad (MFVideoInfo_ is 8B-aligned due to ULONGLONG flags),
             * then dwWidth at dw[2], dwHeight at dw[3]; unset fields must be zeroed (not 0xAA poison) */
            DWORD *dw = (DWORD *)vf;
            CHECK(dw[0] == vfsz, "MFVIDEOFORMAT.dwSize=%lu vs %u", (unsigned long)dw[0], (unsigned)vfsz);
            CHECK(dw[1] == 0, "MFVIDEOFORMAT padding zeroed (not 0xAA)");
            CHECK(dw[2] == 640 && dw[3] == 480, "MFVIDEOFORMAT dimensions %lu x %lu", (unsigned long)dw[2], (unsigned long)dw[3]);
            CHECK(dw[4] == 0 && dw[5] == 0 && dw[6] == 0, "MFVIDEOFORMAT unset fields zeroed (not 0xAA)");
            CoTaskMemFree(vf);
        }
        vmt->lpVtbl->Release(vmt);
    }

    /* Audio media type -> MFCreateWaveFormatExFromMFMediaType */
    IMFAttributes_t *amt = NULL;
    CHECK(fnCreateMT(&amt) == S_OK && amt, "MFCreateMediaType audio");
    if (amt) {
        amt->lpVtbl->SetGUID(amt, &MF_MT_MAJOR_TYPE_t, &MFMediaType_Audio_t);
        amt->lpVtbl->SetGUID(amt, &MF_MT_SUBTYPE_t, &MFAudioFormat_PCM_t);
        amt->lpVtbl->SetUINT32(amt, &MF_MT_AUDIO_NUM_CHANNELS_t, 2);
        amt->lpVtbl->SetUINT32(amt, &MF_MT_AUDIO_SAMPLES_PER_SEC_t, 48000);
        amt->lpVtbl->SetUINT32(amt, &MF_MT_AUDIO_BITS_PER_SAMPLE_t, 16);
        amt->lpVtbl->SetUINT32(amt, &MF_MT_AUDIO_BLOCK_ALIGNMENT_t, 4);
        amt->lpVtbl->SetUINT32(amt, &MF_MT_AUDIO_AVG_BYTES_PER_SEC_t, 192000);
        WAVEFORMATEX *wfx = NULL; UINT32 wfxsz = 0;
        CHECK(fnWfxFmt(amt, &wfx, &wfxsz, 0) == S_OK && wfx && wfx->nSamplesPerSec == 48000 && wfx->nChannels == 2 && wfx->cbSize == 0,
              "MFCreateWaveFormatExFromMFMediaType");
        CoTaskMemFree(wfx);
        amt->lpVtbl->Release(amt);
    }

    /* MFTEnumEx / MFTEnum / MFTGetInfo */
    IUnknown **acts = NULL; UINT32 nacts = 0;
    HRESULT hr = fnEnumEx(MFT_CAT_AUDIO_DEC_t, 0x3F, NULL, NULL, &acts, &nacts);
    CHECK(hr == S_OK, "MFTEnumEx hr=%#lx", (unsigned long)hr);
    if (acts) {
        for (UINT32 i = 0; i < nacts; i++) if (acts[i]) IUnknown_Release(acts[i]);
        CoTaskMemFree(acts);
    }

    GUID *clsids = NULL; UINT32 ncls = 0;
    hr = fnEnum(MFT_CAT_AUDIO_DEC_t, 0, NULL, NULL, NULL, &clsids, &ncls);
    CHECK(hr == S_OK, "MFTEnum hr=%#lx", (unsigned long)hr);
    if (clsids) {
        if (ncls > 0) {
            LPWSTR mname = NULL; void *in_t = NULL, *out_t = NULL; UINT32 nin = 0, nout = 0; IUnknown *mattrs = NULL;
            hr = fnGetInfo(clsids[0], &mname, &in_t, &nin, &out_t, &nout, &mattrs);
            CHECK(hr == S_OK, "MFTGetInfo hr=%#lx", (unsigned long)hr);
            if (mname) CoTaskMemFree(mname);
            if (in_t) CoTaskMemFree(in_t);
            if (out_t) CoTaskMemFree(out_t);
            if (mattrs) IUnknown_Release(mattrs);
        }
        CoTaskMemFree(clsids);
    }

    /* CreatePropVariant (VT_LPWSTR zero-termination under 0xAA spy!) + CoTaskMemFree */
    PROPVARIANT pv;
    PropVariantInit(&pv);
    const WCHAR raw_w[5] = { 'h', 'e', 'l', 'l', 'o' };
    CHECK(fnCreatePV(VT_LPWSTR, sizeof(raw_w), (const BYTE *)raw_w, &pv) == S_OK && pv.vt == VT_LPWSTR && pv.pwszVal != NULL,
          "CreatePropVariant(VT_LPWSTR)");
    if (pv.vt == VT_LPWSTR && pv.pwszVal) {
        CHECK(pv.pwszVal[5] == 0 && wcscmp(pv.pwszVal, L"hello") == 0, "CreatePropVariant(VT_LPWSTR) NUL-terminated");
        CoTaskMemFree(pv.pwszVal);
        pv.pwszVal = NULL;
        pv.vt = VT_EMPTY;
    }

    const BYTE blob_data[4] = { 0x11, 0x22, 0x33, 0x44 };
    CHECK(fnCreatePV(VT_BLOB, sizeof(blob_data), blob_data, &pv) == S_OK && pv.vt == VT_BLOB && pv.blob.pBlobData != NULL,
          "CreatePropVariant(VT_BLOB)");
    if (pv.vt == VT_BLOB && pv.blob.pBlobData) {
        CHECK(pv.blob.cbSize == 4 && memcmp(pv.blob.pBlobData, blob_data, 4) == 0, "CreatePropVariant(VT_BLOB) payload");
        CoTaskMemFree(pv.blob.pBlobData);
        pv.blob.pBlobData = NULL;
        pv.vt = VT_EMPTY;
    }
    /* Also smoke-test DestroyPropVariant on scalar VT_UI4 */
    DWORD scalar = 0x1426u;
    CHECK(fnCreatePV(VT_UI4, sizeof(scalar), (const BYTE *)&scalar, &pv) == S_OK && pv.vt == VT_UI4 && pv.ulVal == 0x1426u,
          "CreatePropVariant(VT_UI4)");
    CHECK(fnDestroyPV(&pv) == S_OK && pv.vt == VT_EMPTY, "DestroyPropVariant(VT_UI4)");

    check_spy_balanced("mfplat", a0, f0, bad0, uns0);
    fnStop();
}

/* ================================================================ 3. audio / mmdevapi / dsound / winmm */
static const GUID CLSID_MMDevEnum_t  = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e } };
static const GUID IID_IMMDevEnum_t   = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6 } };
static const GUID IID_IAudioClient_t = { 0x1cb9ad4c, 0xdbfa, 0x4c32, { 0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2 } };
static const PROPERTYKEY PKEY_FriendlyName_t  = { { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 14 };
static const PROPERTYKEY PKEY_ContainerId_t   = { { 0x8c7ed206, 0x3f8a, 0x4827, { 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c } }, 2 };
static const PROPERTYKEY PKEY_DeviceFormat_t  = { { 0xf19f064d, 0x082c, 0x4e27, { 0xbc, 0x73, 0x68, 0x82, 0xa1, 0xbb, 0x8e, 0x4c } }, 0 };

typedef struct IMMDevice_t IMMDevice_t;
typedef struct {
    HRESULT (WINAPI *QI)(IMMDevice_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMMDevice_t *);
    ULONG   (WINAPI *Release)(IMMDevice_t *);
    HRESULT (WINAPI *Activate)(IMMDevice_t *, REFIID, DWORD, PROPVARIANT *, void **);
    HRESULT (WINAPI *OpenPropertyStore)(IMMDevice_t *, DWORD, IPropertyStore **);
    HRESULT (WINAPI *GetId)(IMMDevice_t *, LPWSTR *);
    HRESULT (WINAPI *GetState)(IMMDevice_t *, DWORD *);
} IMMDeviceVtbl_t;
struct IMMDevice_t { const IMMDeviceVtbl_t *lpVtbl; };

typedef struct IMMDevEnum_t IMMDevEnum_t;
typedef struct {
    HRESULT (WINAPI *QI)(IMMDevEnum_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMMDevEnum_t *);
    ULONG   (WINAPI *Release)(IMMDevEnum_t *);
    HRESULT (WINAPI *EnumAudioEndpoints)(IMMDevEnum_t *, int, DWORD, IUnknown **);
    HRESULT (WINAPI *GetDefaultAudioEndpoint)(IMMDevEnum_t *, int, int, IMMDevice_t **);
} IMMDevEnumVtbl_t;
struct IMMDevEnum_t { const IMMDevEnumVtbl_t *lpVtbl; };

typedef struct IAudioClient_t IAudioClient_t;
typedef struct {
    HRESULT (WINAPI *QI)(IAudioClient_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAudioClient_t *);
    ULONG   (WINAPI *Release)(IAudioClient_t *);
    HRESULT (WINAPI *Initialize)(IAudioClient_t *, int, DWORD, LONGLONG, LONGLONG, const WAVEFORMATEX *, const GUID *);
    HRESULT (WINAPI *GetBufferSize)(IAudioClient_t *, UINT32 *);
    HRESULT (WINAPI *GetStreamLatency)(IAudioClient_t *, LONGLONG *);
    HRESULT (WINAPI *GetCurrentPadding)(IAudioClient_t *, UINT32 *);
    HRESULT (WINAPI *IsFormatSupported)(IAudioClient_t *, int, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *GetMixFormat)(IAudioClient_t *, WAVEFORMATEX **);
} IAudioClientVtbl_t;
struct IAudioClient_t { const IAudioClientVtbl_t *lpVtbl; };

static BOOL CALLBACK ds_enum_cb(LPGUID g, LPCWSTR desc, LPCWSTR mod, LPVOID ctx)
{
    (void)g; (void)desc; (void)mod;
    (*(int *)ctx)++;
    return TRUE;
}

static void test_audio_spy(void)
{
    LONG a0 = g_spy_allocs, f0 = g_spy_frees, bad0 = g_spy_bad_hdr, uns0 = g_spy_unspied_free;

    IMMDevEnum_t *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDevEnum_t, NULL, CLSCTX_ALL, &IID_IMMDevEnum_t, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=%#lx", (unsigned long)hr);
    if (en) {
        IMMDevice_t *dev = NULL;
        hr = en->lpVtbl->GetDefaultAudioEndpoint(en, 0 /* eRender */, 1 /* eMultimedia */, &dev);
        CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=%#lx", (unsigned long)hr);
        if (dev) {
            LPWSTR id = NULL;
            CHECK(dev->lpVtbl->GetId(dev, &id) == S_OK && id && id[0] != 0, "IMMDevice::GetId");
            CoTaskMemFree(id);

            IPropertyStore *ps = NULL;
            CHECK(dev->lpVtbl->OpenPropertyStore(dev, STGM_READ, &ps) == S_OK && ps, "OpenPropertyStore");
            if (ps) {
                PROPVARIANT pv;
                PropVariantInit(&pv);
                if (IPropertyStore_GetValue(ps, &PKEY_FriendlyName_t, &pv) == S_OK) {
                    CHECK(pv.vt == VT_LPWSTR && pv.pwszVal != NULL, "PKEY_Device_FriendlyName");
                    CoTaskMemFree(pv.pwszVal);
                }
                PropVariantInit(&pv);
                if (IPropertyStore_GetValue(ps, &PKEY_ContainerId_t, &pv) == S_OK) {
                    CHECK(pv.vt == VT_CLSID && pv.puuid != NULL, "PKEY_Device_ContainerId");
                    CoTaskMemFree(pv.puuid);
                }
                PropVariantInit(&pv);
                if (IPropertyStore_GetValue(ps, &PKEY_DeviceFormat_t, &pv) == S_OK) {
                    CHECK(pv.vt == VT_BLOB && pv.blob.cbSize == sizeof(WAVEFORMATEXTENSIBLE) && pv.blob.pBlobData != NULL,
                          "PKEY_AudioEngine_DeviceFormat");
                    if (pv.blob.pBlobData) {
                        WAVEFORMATEXTENSIBLE *wf = (WAVEFORMATEXTENSIBLE *)pv.blob.pBlobData;
                        CHECK(wf->Format.wFormatTag == 0xFFFE && wf->Format.wBitsPerSample == 16 && wf->Format.cbSize == 22,
                              "PKEY_AudioEngine_DeviceFormat fields clean");
                        CoTaskMemFree(pv.blob.pBlobData);
                    }
                }
                IPropertyStore_Release(ps);
            }

            IAudioClient_t *ac = NULL;
            CHECK(dev->lpVtbl->Activate(dev, &IID_IAudioClient_t, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac,
                  "IMMDevice::Activate(IAudioClient)");
            if (ac) {
                WAVEFORMATEX *mf = NULL;
                CHECK(ac->lpVtbl->GetMixFormat(ac, &mf) == S_OK && mf && mf->wFormatTag == 0xFFFE && mf->nSamplesPerSec > 0,
                      "IAudioClient::GetMixFormat");
                CoTaskMemFree(mf);
                ac->lpVtbl->Release(ac);
            }
            dev->lpVtbl->Release(dev);
        }
        en->lpVtbl->Release(en);
    }

    /* winmm waveOutGetDevCapsW + dsound DirectSoundEnumerateW both internally call GetId/GetValue + tt_CoTaskMemFree */
    WAVEOUTCAPSW caps;
    memset(&caps, 0, sizeof(caps));
    if (waveOutGetNumDevs() > 0) {
        CHECK(waveOutGetDevCapsW(0, &caps, sizeof(caps)) == MMSYSERR_NOERROR, "waveOutGetDevCapsW");
    }

    HMODULE hds = LoadLibraryW(L"dsound.dll");
    if (hds) {
        typedef HRESULT (WINAPI *pDSEnumW)(LPBOOL (CALLBACK *)(LPGUID, LPCWSTR, LPCWSTR, LPVOID), LPVOID);
        pDSEnumW fnEnum = (pDSEnumW)(void *)GetProcAddress(hds, "DirectSoundEnumerateW");
        if (fnEnum) {
            int cnt = 0;
            CHECK(fnEnum((void *)ds_enum_cb, &cnt) == S_OK && cnt >= 1, "DirectSoundEnumerateW cnt=%d", cnt);
        }
    }

    /* Every allocation in audio.cpp (including include/com.h tt_co_wcsdup strings) must be spied & balanced with 0 unspied frees. */
    CHECK(g_spy_allocs - a0 >= 5, "audio: expected >=5 spied allocs, got %ld", (long)(g_spy_allocs - a0));
    check_spy_balanced("audio", a0, f0, bad0, uns0);
}

/* ================================================================ 4. winrt */
typedef void *HSTRING_t;
static const GUID IID_IInspectable_t         = { 0xaf86e2e0, 0xb12d, 0x4c6a, { 0x9c, 0x5a, 0xd7, 0xaa, 0x65, 0x10, 0x1e, 0x90 } };
static const GUID IID_IPropertyValueStatics_t = { 0x629bdbc8, 0xd932, 0x4ff4, { 0x96, 0xb9, 0x8d, 0x96, 0xc5, 0xc1, 0xe8, 0x58 } };
static const GUID IID_IPropertyValue_t        = { 0x4bd682dd, 0x7554, 0x40e9, { 0x9a, 0x9b, 0x82, 0x65, 0x4e, 0xde, 0x7e, 0x62 } };

typedef struct IInspectable_t IInspectable_t;
typedef struct {
    HRESULT (WINAPI *QI)(IInspectable_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IInspectable_t *);
    ULONG   (WINAPI *Release)(IInspectable_t *);
    HRESULT (WINAPI *GetIids)(IInspectable_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IInspectable_t *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(IInspectable_t *, int *);
} IInspectableVtbl_t;
struct IInspectable_t { const IInspectableVtbl_t *lpVtbl; };

typedef struct {
    IInspectableVtbl_t base;
    void *pad[24]; /* CreateEmpty..CreateInt32Array (24 slots: 6..29) */
    HRESULT (WINAPI *CreateUInt32Array)(void *, UINT32, const UINT32 *, IInspectable_t **); /* slot 30 */
    void *pad2[6]; /* CreateInt64Array..CreateBooleanArray (6 slots: 31..36) */
    HRESULT (WINAPI *CreateStringArray)(void *, UINT32, const HSTRING_t *, IInspectable_t **); /* slot 37 */
} IPropValStaticsVtbl_t;
typedef struct { const IPropValStaticsVtbl_t *lpVtbl; } IPropValStatics_t;

typedef struct {
    IInspectableVtbl_t base;
    void *pad[24]; /* get_Type..GetInt32Array (24 slots: 6..29) */
    HRESULT (WINAPI *GetUInt32Array)(void *, UINT32 *, UINT32 **); /* slot 30 */
    void *pad2[6]; /* GetInt64Array..GetBooleanArray (6 slots: 31..36) */
    HRESULT (WINAPI *GetStringArray)(void *, UINT32 *, HSTRING_t **); /* slot 37 */
} IPropValVtbl_t;
typedef struct { const IPropValVtbl_t *lpVtbl; } IPropVal_t;

static void test_winrt_spy(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase.dll");
    if (!cb) return;
    typedef HRESULT (WINAPI *pCreateStr)(LPCWSTR, UINT32, HSTRING_t *);
    typedef HRESULT (WINAPI *pDelStr)(HSTRING_t);
    typedef LPCWSTR (WINAPI *pRawBuf)(HSTRING_t, UINT32 *);
    typedef HRESULT (WINAPI *pGetFactory)(HSTRING_t, REFIID, void **);
    pCreateStr fnCreateStr = (pCreateStr)(void *)GetProcAddress(cb, "WindowsCreateString");
    pDelStr fnDelStr = (pDelStr)(void *)GetProcAddress(cb, "WindowsDeleteString");
    pRawBuf fnRawBuf = (pRawBuf)(void *)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    pGetFactory fnGetFact = (pGetFactory)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    CHECK(fnCreateStr && fnDelStr && fnRawBuf && fnGetFact, "combase WinRT exports");
    if (!fnCreateStr || !fnDelStr || !fnRawBuf || !fnGetFact) return;

    LONG a0 = g_spy_allocs, f0 = g_spy_frees, bad0 = g_spy_bad_hdr, uns0 = g_spy_unspied_free;

    static const WCHAR kCls[] = L"Windows.Foundation.PropertyValue";
    HSTRING_t hcls = NULL;
    CHECK(fnCreateStr(kCls, (UINT32)(sizeof(kCls) / sizeof(WCHAR) - 1), &hcls) == S_OK, "WindowsCreateString");
    IInspectable_t *fact = NULL;
    HRESULT hr = fnGetFact(hcls, &IID_IInspectable_t, (void **)&fact);
    fnDelStr(hcls);
    CHECK(hr == S_OK && fact != NULL, "RoGetActivationFactory(PropertyValue) hr=%#lx", (unsigned long)hr);
    if (fact) {
        ULONG niids = 0; GUID *iids = NULL;
        CHECK(fact->lpVtbl->GetIids(fact, &niids, &iids) == S_OK && niids >= 2 && iids != NULL, "GetIids");
        CoTaskMemFree(iids);

        IPropValStatics_t *stat = NULL;
        CHECK(fact->lpVtbl->QI(fact, &IID_IPropertyValueStatics_t, (void **)&stat) == S_OK && stat, "QI IPropertyValueStatics");
        if (stat) {
            const UINT32 in_u32[3] = { 10, 20, 30 };
            IInspectable_t *obj = NULL;
            CHECK(stat->lpVtbl->CreateUInt32Array(stat, 3, in_u32, &obj) == S_OK && obj, "CreateUInt32Array");
            if (obj) {
                IPropVal_t *pv = NULL;
                CHECK(obj->lpVtbl->QI(obj, &IID_IPropertyValue_t, (void **)&pv) == S_OK && pv, "QI IPropertyValue");
                if (pv) {
                    UINT32 n = 0; UINT32 *out = NULL;
                    CHECK(pv->lpVtbl->GetUInt32Array(pv, &n, &out) == S_OK && n == 3 && out && out[0] == 10 && out[1] == 20 && out[2] == 30,
                          "GetUInt32Array");
                    CoTaskMemFree(out);
                    pv->lpVtbl->base.Release((IInspectable_t *)pv);
                }
                obj->lpVtbl->Release(obj);
            }

            HSTRING_t hs[2] = { NULL, NULL };
            fnCreateStr(L"alpha", 5, &hs[0]);
            fnCreateStr(L"beta", 4, &hs[1]);
            IInspectable_t *sobj = NULL;
            CHECK(stat->lpVtbl->CreateStringArray(stat, 2, hs, &sobj) == S_OK && sobj, "CreateStringArray");
            fnDelStr(hs[0]); fnDelStr(hs[1]);
            if (sobj) {
                IPropVal_t *pv = NULL;
                CHECK(sobj->lpVtbl->QI(sobj, &IID_IPropertyValue_t, (void **)&pv) == S_OK && pv, "QI IPropertyValue string");
                if (pv) {
                    UINT32 n = 0; HSTRING_t *out = NULL;
                    CHECK(pv->lpVtbl->GetStringArray(pv, &n, &out) == S_OK && n == 2 && out, "GetStringArray");
                    if (out) {
                        UINT32 l0 = 0, l1 = 0;
                        CHECK(wcscmp(fnRawBuf(out[0], &l0), L"alpha") == 0 && wcscmp(fnRawBuf(out[1], &l1), L"beta") == 0,
                              "GetStringArray values");
                        fnDelStr(out[0]); fnDelStr(out[1]);
                        CoTaskMemFree(out);
                    }
                    pv->lpVtbl->base.Release((IInspectable_t *)pv);
                }
                sobj->lpVtbl->Release(sobj);
            }
            stat->lpVtbl->base.Release((IInspectable_t *)stat);
        }
        fact->lpVtbl->Release(fact);
    }

    check_spy_balanced("winrt", a0, f0, bad0, uns0);
}

/* ================================================================ 5. P1-P4 Satellites */
static const GUID CLSID_IMimeAllocator_t     = { 0xfd853cdd, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID IID_IMimeAllocator_t       = { 0xc5588351, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID CLSID_SpSharedRecognizer_t = { 0x3BEE4890, 0x4FE9, 0x4A37, { 0x8C, 0x1E, 0x5E, 0x7E, 0x12, 0x79, 0x1C, 0x1F } };
static const GUID IID_ISpRecognizer_t        = { 0xC2B5F241, 0xDAA0, 0x4507, { 0x9E, 0x16, 0x5A, 0x1E, 0xAA, 0x2B, 0x7A, 0x5C } };
static const GUID CLSID_OLEDB_CONV_t         = { 0xC8B522D1, 0x5CF3, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const GUID IID_IDataConvert_t         = { 0x0C733A8D, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const GUID CLSID_CWMAudioAEC_t        = { 0x745057C7, 0xF353, 0x4F2D, { 0xA7, 0xEE, 0x58, 0x43, 0x44, 0x77, 0x73, 0x0E } };
static const GUID IID_IPropertyStore_t       = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99 } };
static const GUID CLSID_CAccPropServices_t   = { 0xb5f8350b, 0x0548, 0x48b1, { 0xa6, 0xee, 0x88, 0xbd, 0x00, 0xb4, 0xa5, 0xe7 } };
static const GUID IID_IAccPropServices_t     = { 0x6e26e776, 0x04f0, 0x495d, { 0x80, 0xe4, 0x33, 0x30, 0x35, 0x2e, 0x31, 0x69 } };
static const GUID CLSID_Pathname_t           = { 0x080D0D78, 0xF421, 0x11D0, { 0xA3, 0x6E, 0x00, 0xC0, 0x4F, 0xB9, 0x50, 0xDC } };
static const GUID IID_IADsPathname_t         = { 0xD592AED4, 0xF420, 0x11D0, { 0xA3, 0x6E, 0x00, 0xC0, 0x4F, 0xB9, 0x50, 0xDC } };

typedef struct { char *pszName; char *pszData; } TEST_MIMEPARAMINFO;
typedef struct IMimeAlloc_t IMimeAlloc_t;
typedef struct {
    HRESULT (WINAPI *QI)(IMimeAlloc_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMimeAlloc_t *);
    ULONG   (WINAPI *Release)(IMimeAlloc_t *);
    LPVOID  (WINAPI *Alloc)(IMimeAlloc_t *, SIZE_T);
    LPVOID  (WINAPI *Realloc)(IMimeAlloc_t *, LPVOID, SIZE_T);
    void    (WINAPI *Free)(IMimeAlloc_t *, LPVOID);
    SIZE_T  (WINAPI *GetSize)(IMimeAlloc_t *, LPVOID);
    int     (WINAPI *DidAlloc)(IMimeAlloc_t *, LPVOID);
    void    (WINAPI *HeapMinimize)(IMimeAlloc_t *);
    HRESULT (WINAPI *FreeParamInfoArray)(IMimeAlloc_t *, ULONG, TEST_MIMEPARAMINFO *, BYTE);
    HRESULT (WINAPI *FreeAddressList)(IMimeAlloc_t *, void *);
    HRESULT (WINAPI *FreeAddressProps)(IMimeAlloc_t *, void *);
    HRESULT (WINAPI *ReleaseObjects)(IMimeAlloc_t *, ULONG, IUnknown **, BYTE);
    HRESULT (WINAPI *FreeEnumHeaderRowArray)(IMimeAlloc_t *, ULONG, void *, BYTE);
    HRESULT (WINAPI *FreeEnumPropertyArray)(IMimeAlloc_t *, ULONG, void *, BYTE);
    HRESULT (WINAPI *FreeThumbprint)(IMimeAlloc_t *, void *);
    HRESULT (WINAPI *PropVariantClear)(IMimeAlloc_t *, PROPVARIANT *);
} IMimeAllocVtbl_t;
struct IMimeAlloc_t { const IMimeAllocVtbl_t *lpVtbl; };

typedef struct {
    IUnknown iface;
    LONG refs;
} DummyRefUnk;
static HRESULT WINAPI dref_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&((DummyRefUnk *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dref_addref(IUnknown *This) { return InterlockedIncrement(&((DummyRefUnk *)This)->refs); }
static ULONG WINAPI dref_release(IUnknown *This) { return InterlockedDecrement(&((DummyRefUnk *)This)->refs); }
static IUnknownVtbl g_dref_vtbl = { dref_qi, dref_addref, dref_release };

typedef struct ISpReco_t ISpReco_t;
typedef struct {
    HRESULT (WINAPI *QI)(ISpReco_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISpReco_t *);
    ULONG   (WINAPI *Release)(ISpReco_t *);
    HRESULT (WINAPI *SetPropertyNum)(ISpReco_t *, LPCWSTR, LONG);
    HRESULT (WINAPI *GetPropertyNum)(ISpReco_t *, LPCWSTR, LONG *);
    HRESULT (WINAPI *SetPropertyString)(ISpReco_t *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *GetPropertyString)(ISpReco_t *, LPCWSTR, LPWSTR *);
    void *pad[12]; /* SetRecognizer..GetStatus (slots 7..18) */
    HRESULT (WINAPI *GetFormat)(ISpReco_t *, DWORD, GUID *, WAVEFORMATEX **); /* slot 19 */
} ISpRecoVtbl_t;
struct ISpReco_t { const ISpRecoVtbl_t *lpVtbl; };

typedef struct IDataConv_t IDataConv_t;
typedef struct {
    HRESULT (WINAPI *QI)(IDataConv_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDataConv_t *);
    ULONG   (WINAPI *Release)(IDataConv_t *);
    HRESULT (WINAPI *DataConvert)(IDataConv_t *, WORD, WORD, SIZE_T, SIZE_T *, void *, void *, SIZE_T, DWORD, DWORD *, BYTE, BYTE, DWORD);
} IDataConvVtbl_t;
struct IDataConv_t { const IDataConvVtbl_t *lpVtbl; };

typedef struct IAccProp_t IAccProp_t;
typedef struct {
    HRESULT (WINAPI *QI)(IAccProp_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAccProp_t *);
    ULONG   (WINAPI *Release)(IAccProp_t *);
    HRESULT (WINAPI *SetPropValue)(IAccProp_t *, const BYTE *, DWORD, GUID, VARIANT);
    void *pad1[5]; /* SetPropServer, ClearProps, SetHwndProp, SetHwndPropStr, SetHwndPropServer */
    HRESULT (WINAPI *ClearHwndProps)(IAccProp_t *, HWND, DWORD, DWORD, const GUID *, int);
    HRESULT (WINAPI *ComposeHwndIdentityString)(IAccProp_t *, HWND, DWORD, DWORD, BYTE **, DWORD *);
    HRESULT (WINAPI *DecomposeHwndIdentityString)(IAccProp_t *, const BYTE *, DWORD, HWND *, DWORD *, DWORD *);
    void *pad2[3]; /* SetHmenuProp, SetHmenuPropStr, SetHmenuPropServer */
    HRESULT (WINAPI *ClearHmenuProps)(IAccProp_t *, HANDLE, DWORD, const GUID *, int);
    HRESULT (WINAPI *ComposeHmenuIdentityString)(IAccProp_t *, HANDLE, DWORD, BYTE **, DWORD *);
    HRESULT (WINAPI *DecomposeHmenuIdentityString)(IAccProp_t *, const BYTE *, DWORD, HANDLE *, DWORD *);
} IAccPropVtbl_t;
struct IAccProp_t { const IAccPropVtbl_t *lpVtbl; };

typedef struct IADsPath_t IADsPath_t;
typedef struct {
    HRESULT (WINAPI *QI)(IADsPath_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsPath_t *);
    ULONG   (WINAPI *Release)(IADsPath_t *);
    void *disp[4]; /* IDispatch slots 3..6 */
    HRESULT (WINAPI *Set)(IADsPath_t *, BSTR, LONG);
    HRESULT (WINAPI *SetDisplayType)(IADsPath_t *, LONG);
    HRESULT (WINAPI *Retrieve)(IADsPath_t *, LONG, BSTR *);
    HRESULT (WINAPI *GetNumElements)(IADsPath_t *, LONG *);
    HRESULT (WINAPI *GetElement)(IADsPath_t *, LONG, BSTR *);
    HRESULT (WINAPI *AddLeafElement)(IADsPath_t *, BSTR);
    HRESULT (WINAPI *RemoveLeafElement)(IADsPath_t *);
} IADsPathVtbl_t;
struct IADsPath_t { const IADsPathVtbl_t *lpVtbl; };

static void test_p1234_satellites_spy(void)
{
    LONG a0 = g_spy_allocs, f0 = g_spy_frees, bad0 = g_spy_bad_hdr, uns0 = g_spy_unspied_free;

    /* 5a. p4_satellites IMimeAllocator */
    IMimeAlloc_t *ma = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_IMimeAllocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMimeAllocator_t, (void **)&ma);
    CHECK(hr == S_OK && ma != NULL, "CoCreateInstance(IMimeAllocator) hr=%#lx", (unsigned long)hr);
    if (ma) {
        BYTE *p = (BYTE *)ma->lpVtbl->Alloc(ma, 32);
        CHECK(p != NULL, "IMimeAllocator::Alloc");
        if (p) {
            int all_zero = 1;
            for (int i = 0; i < 32; i++) if (p[i] != 0) all_zero = 0;
            CHECK(all_zero, "IMimeAllocator::Alloc zero-initialized under 0xAA spy");
            p[0] = 0x42; p[31] = 0x99;
            BYTE *q = (BYTE *)ma->lpVtbl->Realloc(ma, p, 64);
            CHECK(q != NULL && q[0] == 0x42 && q[31] == 0x99, "IMimeAllocator::Realloc");
            ma->lpVtbl->Free(ma, q ? q : p);
        }
        TEST_MIMEPARAMINFO *arr = (TEST_MIMEPARAMINFO *)ma->lpVtbl->Alloc(ma, sizeof(TEST_MIMEPARAMINFO));
        if (arr) {
            arr[0].pszName = (char *)ma->lpVtbl->Alloc(ma, 8);
            arr[0].pszData = (char *)ma->lpVtbl->Alloc(ma, 8);
            CHECK(ma->lpVtbl->FreeParamInfoArray(ma, 1, arr, 1) == S_OK, "IMimeAllocator::FreeParamInfoArray");
        }
        /* GetSize / DidAlloc / HeapMinimize delegated through IMallocSpy */
        {
            LONG pgs0 = g_spy_pre_getsize, pogs0 = g_spy_post_getsize;
            LONG pda0 = g_spy_pre_didalloc, poda0 = g_spy_post_didalloc;
            LONG phm0 = g_spy_pre_heapmin, pohm0 = g_spy_post_heapmin;
            CHECK(ma->lpVtbl->GetSize(ma, NULL) == (SIZE_T)-1, "IMimeAllocator::GetSize(NULL) == -1");
            CHECK(ma->lpVtbl->DidAlloc(ma, NULL) == -1, "IMimeAllocator::DidAlloc(NULL) == -1");
            CHECK(g_spy_pre_getsize == pgs0 && g_spy_pre_didalloc == pda0,
                  "IMimeAllocator::GetSize/DidAlloc(NULL) skips IMallocSpy");
            void *mp = ma->lpVtbl->Alloc(ma, 64);
            CHECK(mp != NULL, "IMimeAllocator::Alloc(64)");
            if (mp) {
                SIZE_T msz = ma->lpVtbl->GetSize(ma, mp);
                CHECK(msz >= 64 && msz != (SIZE_T)-1, "IMimeAllocator::GetSize(64) >= 64 (got %lu)", (unsigned long)msz);
                CHECK(ma->lpVtbl->DidAlloc(ma, mp) == 1, "IMimeAllocator::DidAlloc(64) == 1");
                ma->lpVtbl->HeapMinimize(ma);
                ma->lpVtbl->Free(ma, mp);
                CHECK(g_spy_pre_getsize == pgs0 + 1 && g_spy_post_getsize == pogs0 + 1,
                      "IMimeAllocator::GetSize invoked Pre/PostGetSize");
                CHECK(g_spy_pre_didalloc == pda0 + 1 && g_spy_post_didalloc == poda0 + 1,
                      "IMimeAllocator::DidAlloc invoked Pre/PostDidAlloc");
                CHECK(g_spy_pre_heapmin == phm0 + 1 && g_spy_post_heapmin == pohm0 + 1,
                      "IMimeAllocator::HeapMinimize invoked Pre/PostHeapMinimize");
                CHECK(g_spy_didalloc_ptr_mismatch == 0, "IMimeAllocator::PostDidAlloc pRequest matched");
            }
        }
        /* PropVariantClear delegates to tt_PropVariantClear (VT_LPWSTR + VT_UNKNOWN refcount drop) */
        CHECK(ma->lpVtbl->PropVariantClear(ma, NULL) == S_OK, "IMimeAllocator::PropVariantClear(NULL)");
        {
            PROPVARIANT src, dst;
            PropVariantInit(&src); PropVariantInit(&dst);
            src.vt = VT_LPWSTR;
            src.pwszVal = (LPWSTR)L"mime_pv_clear";
            CHECK(PropVariantCopy(&dst, &src) == S_OK && dst.vt == VT_LPWSTR && dst.pwszVal != NULL,
                  "PropVariantCopy for IMimeAllocator::PropVariantClear");
            CHECK(ma->lpVtbl->PropVariantClear(ma, &dst) == S_OK && dst.vt == VT_EMPTY && dst.pwszVal == NULL,
                  "IMimeAllocator::PropVariantClear(VT_LPWSTR) clears vt and frees buffer");

            DummyRefUnk du = { { &g_dref_vtbl }, 2 };
            PROPVARIANT upv;
            PropVariantInit(&upv);
            upv.vt = VT_UNKNOWN;
            upv.punkVal = &du.iface;
            CHECK(ma->lpVtbl->PropVariantClear(ma, &upv) == S_OK && upv.vt == VT_EMPTY && du.refs == 1,
                  "IMimeAllocator::PropVariantClear(VT_UNKNOWN) releases payload (refs=%ld)", (long)du.refs);
        }
        ma->lpVtbl->Release(ma);
    }

    /* 5b. p4_com_classes SAPI SpSharedRecognizer (GetFormat + GetPropertyString) */
    ISpReco_t *reco = NULL;
    hr = CoCreateInstance(&CLSID_SpSharedRecognizer_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpRecognizer_t, (void **)&reco);
    CHECK(hr == S_OK && reco != NULL, "CoCreateInstance(SpSharedRecognizer) hr=%#lx", (unsigned long)hr);
    if (reco) {
        GUID fmt; WAVEFORMATEX *wfx = NULL;
        CHECK(reco->lpVtbl->GetFormat(reco, 0, &fmt, &wfx) == S_OK && wfx && wfx->wFormatTag == 1 && wfx->nSamplesPerSec == 22050,
              "ISpRecognizer::GetFormat");
        CoTaskMemFree(wfx);
        CHECK(reco->lpVtbl->SetPropertyString(reco, L"TestProp", L"Wave1426Val") == S_OK, "ISpProperties::SetPropertyString");
        LPWSTR val = NULL;
        CHECK(reco->lpVtbl->GetPropertyString(reco, L"TestProp", &val) == S_OK && val && wcscmp(val, L"Wave1426Val") == 0,
              "ISpProperties::GetPropertyString");
        CoTaskMemFree(val);
        reco->lpVtbl->Release(reco);
    }

    /* 5c. p4_com_classes OLE DB DataConvert (DBTYPE_WSTR -> DBTYPE_BYREF|DBTYPE_WSTR) */
    IDataConv_t *dc = NULL;
    hr = CoCreateInstance(&CLSID_OLEDB_CONV_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDataConvert_t, (void **)&dc);
    CHECK(hr == S_OK && dc != NULL, "CoCreateInstance(OLEDB_CONVERSIONLIBRARY) hr=%#lx", (unsigned long)hr);
    if (dc) {
        WCHAR src[] = L"oledb_spy";
        WCHAR *dst_ptr = NULL;
        SIZE_T dst_len = 0;
        DWORD dst_st = 99;
        hr = dc->lpVtbl->DataConvert(dc, 130 /* DBTYPE_WSTR */, 130 | 0x4000 /* DBTYPE_BYREF */,
                                     sizeof(src) - sizeof(WCHAR), &dst_len, src, &dst_ptr, sizeof(dst_ptr),
                                     0, &dst_st, 0, 0, 0);
        CHECK(hr == S_OK && dst_ptr && wcscmp(dst_ptr, L"oledb_spy") == 0, "IDataConvert BYREF|WSTR hr=%#lx", (unsigned long)hr);
        CoTaskMemFree(dst_ptr);
        dc->lpVtbl->Release(dc);
    }

    /* 5d. p4_com_classes CWMAudioAEC IPropertyStore (direct tt_PropVariantCopy/Clear) */
    IPropertyStore *aec_ps = NULL;
    hr = CoCreateInstance(&CLSID_CWMAudioAEC_t, NULL, CLSCTX_INPROC_SERVER, &IID_IPropertyStore_t, (void **)&aec_ps);
    CHECK(hr == S_OK && aec_ps != NULL, "CoCreateInstance(CWMAudioAEC IPropertyStore) hr=%#lx", (unsigned long)hr);
    if (aec_ps) {
        /* MFPKEY_WMAAECMA_FEATR_ECHO_LENGTH: {6f52c567-0360-4bd2-9617-ccbf1421c939}, pid 7 (VT_I4) */
        PROPERTYKEY k = { { 0x6f52c567, 0x0360, 0x4bd2, { 0x96, 0x17, 0xcc, 0xbf, 0x14, 0x21, 0xc9, 0x39 } }, 7 };
        PROPVARIANT in_pv, out_pv;
        PropVariantInit(&in_pv); PropVariantInit(&out_pv);
        in_pv.vt = VT_I4;
        in_pv.lVal = 512;
        CHECK(IPropertyStore_SetValue(aec_ps, &k, &in_pv) == S_OK, "CWMAudioAEC SetValue(VT_I4)");
        CHECK(IPropertyStore_GetValue(aec_ps, &k, &out_pv) == S_OK && out_pv.vt == VT_I4 && out_pv.lVal == 512,
              "CWMAudioAEC GetValue(VT_I4)");
        CHECK(PropVariantClear(&out_pv) == S_OK, "CWMAudioAEC PropVariantClear");
        IPropertyStore_Release(aec_ps);
    }

    /* 5e. p3_com_sat iprop.dll direct PropVariantCopy/Clear */
    HMODULE hiprop = LoadLibraryW(L"iprop.dll");
    CHECK(hiprop != NULL, "LoadLibrary iprop.dll");
    if (hiprop) {
        typedef HRESULT (WINAPI *pPVC)(PROPVARIANT *, const PROPVARIANT *);
        typedef HRESULT (WINAPI *pPVClr)(PROPVARIANT *);
        pPVC fnCopy = (pPVC)(void *)GetProcAddress(hiprop, "PropVariantCopy");
        pPVClr fnClear = (pPVClr)(void *)GetProcAddress(hiprop, "PropVariantClear");
        CHECK(fnCopy && fnClear, "iprop PropVariantCopy/Clear");
        if (fnCopy && fnClear) {
            PROPVARIANT s, d;
            PropVariantInit(&s); PropVariantInit(&d);
            s.vt = VT_LPWSTR; s.pwszVal = (LPWSTR)L"iprop_direct";
            CHECK(fnCopy(&d, &s) == S_OK && d.vt == VT_LPWSTR && d.pwszVal && wcscmp(d.pwszVal, L"iprop_direct") == 0,
                  "iprop!PropVariantCopy");
            CHECK(fnClear(&d) == S_OK && d.vt == VT_EMPTY, "iprop!PropVariantClear");
        }
    }

    /* 5f. p2_launcher_ui_classes CAccPropServices::Compose{Hwnd,Hmenu}IdentityString (zeroed padding + SetPropValue -> Clear*Props key match under 0xAA spy!) */
    IAccProp_t *aps = NULL;
    hr = CoCreateInstance(&CLSID_CAccPropServices_t, NULL, CLSCTX_INPROC_SERVER, &IID_IAccPropServices_t, (void **)&aps);
    CHECK(hr == S_OK && aps != NULL, "CoCreateInstance(CAccPropServices) hr=%#lx", (unsigned long)hr);
    if (aps) {
        static const GUID kAccProp = { 0x608d3df8, 0x8128, 0x4aa7, { 0xa4, 0x28, 0xf5, 0x5e, 0x49, 0x26, 0x72, 0x91 } };
        BYTE *idbuf = NULL; DWORD idlen = 0;
        CHECK(aps->lpVtbl->ComposeHwndIdentityString(aps, (HWND)(uintptr_t)0x1234, 1, 2, &idbuf, &idlen) == S_OK && idbuf && idlen > 0,
              "ComposeHwndIdentityString");
        HWND out_h = NULL; DWORD o1 = 0, o2 = 0;
        if (idbuf) {
            /* Padding bytes [4..7] must be zero (not 0xAA spy poison) on 8B-aligned uint64_t structs */
            if (idlen >= 24) {
                CHECK(idbuf[4] == 0 && idbuf[5] == 0 && idbuf[6] == 0 && idbuf[7] == 0,
                      "ComposeHwndIdentityString padding bytes zeroed (%02x %02x %02x %02x)",
                      idbuf[4], idbuf[5], idbuf[6], idbuf[7]);
            }
            CHECK(aps->lpVtbl->DecomposeHwndIdentityString(aps, idbuf, idlen, &out_h, &o1, &o2) == S_OK &&
                  out_h == (HWND)(uintptr_t)0x1234 && o1 == 1 && o2 == 2,
                  "DecomposeHwndIdentityString");
            DummyRefUnk du = { { &g_dref_vtbl }, 1 };
            VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = &du.iface;
            CHECK(aps->lpVtbl->SetPropValue(aps, idbuf, idlen, kAccProp, v) == S_OK && du.refs == 2,
                  "AccPropServices::SetPropValue(composed hwnd id) refs=%ld", (long)du.refs);
            CHECK(aps->lpVtbl->ClearHwndProps(aps, (HWND)(uintptr_t)0x1234, 1, 2, &kAccProp, 1) == S_OK && du.refs == 1,
                  "AccPropServices::ClearHwndProps matches composed key (refs=%ld)", (long)du.refs);
            CoTaskMemFree(idbuf);
        }

        BYTE *midbuf = NULL; DWORD midlen = 0;
        CHECK(aps->lpVtbl->ComposeHmenuIdentityString(aps, (HANDLE)(uintptr_t)0x5678, 3, &midbuf, &midlen) == S_OK && midbuf && midlen > 0,
              "ComposeHmenuIdentityString");
        if (midbuf) {
            if (midlen >= 24) {
                CHECK(midbuf[4] == 0 && midbuf[5] == 0 && midbuf[6] == 0 && midbuf[7] == 0,
                      "ComposeHmenuIdentityString padding bytes zeroed");
            }
            HANDLE out_m = NULL; DWORD mc = 0;
            CHECK(aps->lpVtbl->DecomposeHmenuIdentityString(aps, midbuf, midlen, &out_m, &mc) == S_OK &&
                  out_m == (HANDLE)(uintptr_t)0x5678 && mc == 3,
                  "DecomposeHmenuIdentityString");
            DummyRefUnk du = { { &g_dref_vtbl }, 1 };
            VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = &du.iface;
            CHECK(aps->lpVtbl->SetPropValue(aps, midbuf, midlen, kAccProp, v) == S_OK && du.refs == 2,
                  "AccPropServices::SetPropValue(composed hmenu id) refs=%ld", (long)du.refs);
            CHECK(aps->lpVtbl->ClearHmenuProps(aps, (HANDLE)(uintptr_t)0x5678, 3, &kAccProp, 1) == S_OK && du.refs == 1,
                  "AccPropServices::ClearHmenuProps matches composed key (refs=%ld)", (long)du.refs);
            CoTaskMemFree(midbuf);
        }
        aps->lpVtbl->Release(aps);
    }

    /* 5g. p123_com_classes Pathname (std::deque push_front/pop_front) */
    IADsPath_t *pn = NULL;
    hr = CoCreateInstance(&CLSID_Pathname_t, NULL, CLSCTX_INPROC_SERVER, &IID_IADsPathname_t, (void **)&pn);
    CHECK(hr == S_OK && pn != NULL, "CoCreateInstance(Pathname) hr=%#lx", (unsigned long)hr);
    if (pn) {
        BSTR dn = SysAllocString(L"CN=A,CN=B,DC=com");
        BSTR lf = SysAllocString(L"CN=Leaf");
        CHECK(pn->lpVtbl->Set(pn, dn, 4 /* ADS_SETTYPE_DN */) == S_OK, "Pathname::Set");
        CHECK(pn->lpVtbl->AddLeafElement(pn, lf) == S_OK, "Pathname::AddLeafElement");
        LONG cnt = 0;
        CHECK(pn->lpVtbl->GetNumElements(pn, &cnt) == S_OK && cnt == 4, "Pathname::GetNumElements=%ld", (long)cnt);
        BSTR e0 = NULL;
        CHECK(pn->lpVtbl->GetElement(pn, 0, &e0) == S_OK && e0 && wcscmp(e0, L"CN=Leaf") == 0, "Pathname::GetElement(0)==CN=Leaf");
        SysFreeString(e0);
        CHECK(pn->lpVtbl->RemoveLeafElement(pn) == S_OK, "Pathname::RemoveLeafElement");
        CHECK(pn->lpVtbl->GetNumElements(pn, &cnt) == S_OK && cnt == 3, "Pathname::GetNumElements after pop=%ld", (long)cnt);
        e0 = NULL;
        CHECK(pn->lpVtbl->GetElement(pn, 0, &e0) == S_OK && e0 && wcscmp(e0, L"CN=A") == 0, "Pathname::GetElement(0)==CN=A");
        SysFreeString(e0);
        SysFreeString(dn); SysFreeString(lf);
        pn->lpVtbl->Release(pn);
    }

    /* 5h. DestroyWindow fast-path (empty) + stateful cleanup (winnls32/tiptsf) */
    {
        HWND w1 = CreateWindowExW(0, L"STATIC", L"w1", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(w1 != NULL, "CreateWindowExW w1");
        if (w1) CHECK(DestroyWindow(w1), "DestroyWindow w1 (empty fast-path)");

        HWND w2 = CreateWindowExW(0, L"STATIC", L"w2", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(w2 != NULL, "CreateWindowExW w2");
        if (w2) {
            HMODULE hwinnls = LoadLibraryW(L"winnls32.dll");
            if (hwinnls) {
                typedef BOOL (WINAPI *pEn)(HWND, BOOL);
                typedef BOOL (WINAPI *pGet)(HWND);
                pEn fnEn = (pEn)(void *)GetProcAddress(hwinnls, "WINNLS32EnableIME");
                pGet fnGet = (pGet)(void *)GetProcAddress(hwinnls, "WINNLS32GetEnableStatus");
                if (fnEn && fnGet) {
                    fnEn(w2, TRUE);
                    CHECK(fnGet(w2) == TRUE, "WINNLS32EnableIME active");
                }
            }
            HMODULE htip = LoadLibraryW(L"tiptsf.dll");
            if (htip) {
                typedef HRESULT (WINAPI *pAdv)(HWND, DWORD);
                pAdv fnAdv = (pAdv)(void *)GetProcAddress(htip, "AdviseHook");
                if (fnAdv) CHECK(fnAdv(w2, 0) == S_OK, "tiptsf!AdviseHook");
            }
            CHECK(DestroyWindow(w2), "DestroyWindow w2 (stateful cleanup)");
            if (hwinnls) {
                typedef BOOL (WINAPI *pGet)(HWND);
                pGet fnGet = (pGet)(void *)GetProcAddress(hwinnls, "WINNLS32GetEnableStatus");
                if (fnGet) CHECK(fnGet(w2) == FALSE, "WINNLS32 state erased on DestroyWindow");
            }
        }
    }

    check_spy_balanced("p1234_satellites", a0, f0, bad0, uns0);
}

/* ================================================================ 6. CoGetMalloc + CoCreateGuid */
static void test_task_malloc_and_guid(void)
{
    LONG a0 = g_spy_allocs, f0 = g_spy_frees, bad0 = g_spy_bad_hdr, uns0 = g_spy_unspied_free;
    LONG pgs0 = g_spy_pre_getsize, pogs0 = g_spy_post_getsize;
    LONG pda0 = g_spy_pre_didalloc, poda0 = g_spy_post_didalloc;
    LONG phm0 = g_spy_pre_heapmin, pohm0 = g_spy_post_heapmin;

    IMalloc *m = NULL;
    HRESULT hr = CoGetMalloc(MEMCTX_TASK, &m);
    CHECK(hr == S_OK && m != NULL, "CoGetMalloc(MEMCTX_TASK) hr=%#lx", (unsigned long)hr);
    if (m) {
        CHECK(IMalloc_GetSize(m, NULL) == (SIZE_T)-1, "IMalloc::GetSize(NULL) == -1");
        CHECK(IMalloc_DidAlloc(m, NULL) == -1, "IMalloc::DidAlloc(NULL) == -1");
        CHECK(g_spy_pre_getsize == pgs0 && g_spy_pre_didalloc == pda0,
              "IMalloc::GetSize/DidAlloc(NULL) skips IMallocSpy");

        void *p = IMalloc_Alloc(m, 64);
        CHECK(p != NULL, "IMalloc::Alloc(64)");
        if (p) {
            SIZE_T sz = IMalloc_GetSize(m, p);
            CHECK(sz >= 64 && sz != (SIZE_T)-1, "IMalloc::GetSize(64) >= 64 (got %lu)", (unsigned long)sz);
            CHECK(IMalloc_DidAlloc(m, p) == 1, "IMalloc::DidAlloc(64) == 1");
            int stack_dummy = 0;
            CHECK(IMalloc_DidAlloc(m, &stack_dummy) == 0, "IMalloc::DidAlloc(stack) == 0");

            /* PreGetSize / PreDidAlloc returning NULL -> PostGetSize gets (SIZE_T)-1, PostDidAlloc gets -1 */
            g_spy_last_post_getsize_in = 0;
            g_spy_null_pre_getsize = 1;
            SIZE_T nsz = IMalloc_GetSize(m, p);
            g_spy_null_pre_getsize = 0;
            CHECK(g_spy_last_post_getsize_in == (SIZE_T)-1 && nsz == (SIZE_T)-1,
                  "PreGetSize(NULL) -> PostGetSize(-1) (in=%lu ret=%lu)",
                  (unsigned long)g_spy_last_post_getsize_in, (unsigned long)nsz);

            g_spy_last_post_didalloc_in = 0;
            g_spy_null_pre_didalloc = 1;
            int nda = IMalloc_DidAlloc(m, p);
            g_spy_null_pre_didalloc = 0;
            CHECK(g_spy_last_post_didalloc_in == -1 && nda == -1,
                  "PreDidAlloc(NULL) -> PostDidAlloc(-1) (in=%d ret=%d)",
                  g_spy_last_post_didalloc_in, nda);

            IMalloc_HeapMinimize(m);
            IMalloc_Free(m, p);
            CHECK(g_spy_pre_getsize == pgs0 + 2 && g_spy_post_getsize == pogs0 + 2,
                  "IMalloc::GetSize invoked Pre/PostGetSize");
            CHECK(g_spy_pre_didalloc == pda0 + 3 && g_spy_post_didalloc == poda0 + 3,
                  "IMalloc::DidAlloc invoked Pre/PostDidAlloc");
            CHECK(g_spy_pre_heapmin == phm0 + 1 && g_spy_post_heapmin == pohm0 + 1,
                  "IMalloc::HeapMinimize invoked Pre/PostHeapMinimize");
            CHECK(g_spy_didalloc_ptr_mismatch == 0, "IMalloc::PostDidAlloc pRequest matched");
        }
        IMalloc_Release(m);
    }
    check_spy_balanced("task_malloc", a0, f0, bad0, uns0);

    /* avifil32 IPersistFile::GetCurFile must drop parent_->mutex_ before tt_co_wcsdup (IMallocSpy re-entrancy) */
    {
        static const GUID CLSID_AVIFile_t = { 0x00020000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        LONG aa0 = g_spy_allocs, af0 = g_spy_frees, abad0 = g_spy_bad_hdr, auns0 = g_spy_unspied_free;
        IPersistFile *pf = NULL;
        HRESULT ahr = CoCreateInstance(&CLSID_AVIFile_t, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistFile, (void **)&pf);
        CHECK(ahr == S_OK && pf != NULL, "CoCreateInstance(CLSID_AVIFile, IPersistFile) hr=%#lx", (unsigned long)ahr);
        if (pf) {
            WCHAR tmpdir[MAX_PATH], avipath[MAX_PATH];
            DWORD tlen = GetTempPathW(MAX_PATH, tmpdir);
            CHECK(tlen > 0 && tlen < MAX_PATH - 32, "GetTempPathW");
            if (tlen > 0 && tlen < MAX_PATH - 32) {
                wcscpy(avipath, tmpdir);
                wcscat(avipath, L"wave1432_getcurfile_reentry.avi");
                ahr = IPersistFile_Load(pf, avipath, OF_CREATE | OF_WRITE);
                CHECK(ahr == S_OK, "avifil32 IPersistFile::Load(OF_CREATE) hr=%#lx", (unsigned long)ahr);
                if (ahr == S_OK) {
                    g_reenter_pf_calls = 0;
                    g_reenter_pf_hr = E_FAIL;
                    g_reenter_pf = pf;
                    LPOLESTR cur = NULL;
                    ahr = IPersistFile_GetCurFile(pf, &cur);
                    g_reenter_pf = NULL;
                    CHECK(ahr == S_OK && cur != NULL && wcscmp(cur, avipath) == 0,
                          "avifil32 IPersistFile::GetCurFile hr=%#lx", (unsigned long)ahr);
                    CHECK(g_reenter_pf_calls == 1 && g_reenter_pf_hr == S_OK,
                          "avifil32 GetCurFile dropped mutex before IMallocSpy::PreAlloc (calls=%ld hr=%#lx)",
                          (long)g_reenter_pf_calls, (unsigned long)g_reenter_pf_hr);
                    CoTaskMemFree(cur);
                }
                IPersistFile_Release(pf);
                DeleteFileW(avipath);
            } else {
                IPersistFile_Release(pf);
            }
        }
        check_spy_balanced("avifil32_reentry", aa0, af0, abad0, auns0);
    }

    /* CoCreateGuid: NULL guard + non-zero RFC 4122 v4 GUIDs */
    CHECK(CoCreateGuid(NULL) == E_INVALIDARG, "CoCreateGuid(NULL) == E_INVALIDARG");
    GUID zero, g1, g2;
    memset(&zero, 0, sizeof(zero));
    memset(&g1, 0, sizeof(g1));
    memset(&g2, 0, sizeof(g2));
    CHECK(CoCreateGuid(&g1) == S_OK, "CoCreateGuid(&g1)");
    CHECK(CoCreateGuid(&g2) == S_OK, "CoCreateGuid(&g2)");
    CHECK(memcmp(&g1, &zero, sizeof(GUID)) != 0, "CoCreateGuid g1 non-zero");
    CHECK(memcmp(&g2, &zero, sizeof(GUID)) != 0, "CoCreateGuid g2 non-zero");
    CHECK((g1.Data3 & 0xF000u) == 0x4000u && (g1.Data4[0] & 0xC0u) == 0x80u,
          "CoCreateGuid g1 RFC 4122 v4 (Data3=%04x Data4[0]=%02x)", g1.Data3, g1.Data4[0]);
    CHECK((g2.Data3 & 0xF000u) == 0x4000u && (g2.Data4[0] & 0xC0u) == 0x80u,
          "CoCreateGuid g2 RFC 4122 v4 (Data3=%04x Data4[0]=%02x)", g2.Data3, g2.Data4[0]);
    CHECK(memcmp(&g1, &g2, sizeof(GUID)) != 0, "CoCreateGuid produces distinct GUIDs");
}

int main(void)
{
    g_tls_req = TlsAlloc();
    g_tls_didalloc_req = TlsAlloc();
    CHECK(g_tls_req != TLS_OUT_OF_INDEXES && g_tls_didalloc_req != TLS_OUT_OF_INDEXES, "TlsAlloc");
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");

    ShiftMallocSpy spy = { { &g_spy_vtbl }, 1 };
    HRESULT hr = CoRegisterMallocSpy(&spy.iface);
    CHECK(hr == S_OK, "CoRegisterMallocSpy hr=%#lx", (unsigned long)hr);

    test_msdmo_spy();
    test_mfplat_spy();
    test_audio_spy();
    test_winrt_spy();
    test_p1234_satellites_spy();
    test_task_malloc_and_guid();

    hr = CoRevokeMallocSpy();
    CHECK(hr == S_OK, "CoRevokeMallocSpy hr=%#lx (allocs=%ld frees=%ld bad=%ld unspied=%ld)",
          (unsigned long)hr, (long)g_spy_allocs, (long)g_spy_frees, (long)g_spy_bad_hdr, (long)g_spy_unspied_free);

    CoUninitialize();
    TlsFree(g_tls_req);
    TlsFree(g_tls_didalloc_req);

    if (g_fail) {
        fprintf(stderr, "TEST_HUNT5_MEDIA_SPY FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_HUNT5_MEDIA_SPY OK (allocs=%ld frees=%ld)\n", (long)g_spy_allocs, (long)g_spy_frees);
    return 0;
}

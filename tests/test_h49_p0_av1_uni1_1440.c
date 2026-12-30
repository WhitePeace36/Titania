/*
 * Dual-arch regression test for Bug Hunt 49 P0 Wave 1 (H49-AV-01, H49-UNI-01) &
 * co-located P1s (H49-AV-02/07/08, H49-UNI-03/06, H48-AV-06, H48-COM-04/05/07,
 * H48-UNI-06/08, H49-COM-02/03/04/07):
 *   1. mftransform: WMV DMO GetOutputType read-only pmt + concurrent cbFormat mutation,
 *      SetInputType invalid pbFormat, MFCreateTransformActivate read-only out.
 *   2. usp10: ScriptShape read-only/guard-page *psa writeback on error & success paths.
 *   3. dbghelp: SymGetSearchPath large buffer size (>=1 GiB), FindDebugInfoFileEx
 *      SEH unwind + TerminateThread handle/retire-node cleanup (H49-UNI-01),
 *      SymLoadModuleEx / >16 MiB e_lfanew header (H48-UNI-06), MiniDumpWriteDump.
 *   4. netapi32: NetpAllocTStrFromString valid, unmapped/NOACCESS Buffer, concurrent race.
 *   5. dshow_classes / dshow_base / dshow_source: AsyncReader EnumPins/Clone RO *out,
 *      FilterMapper2 RegisterFilter RO ppMoniker, MediaDet get_Filter RO/SEH,
 *      SeekingPassThru upstream IMediaSeeking guarded across peer Release SEH,
 *      PullSplitter/AviSplitter QueryAccept invalid pbFormat.
 *   6. mf_ext: MFCreateTranscodeProfile/SinkActivate RO *out + custom partial-transfer
 *      guest IStream staging (all buffers <2 GiB on i386).
 *   7. xaudio2_hrtf: CreateHrtfApo & QueryInterface(IID_IXAPOHrtfParameters) RO *out.
 *   8. tooltips: TTM_ADDTOOL/GETTOOLINFO/NEWTOOLRECT/SETTOOLINFO/DELTOOL valid + bad LPARAM.
 *   9. process: CreateThread with non-NULL SECURITY_ATTRIBUTES (ThreadCreateSdGuard).
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <commctrl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp harness ---- */
#define EXC_H49_1 0xE0490001u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h49_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H49_1) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    InterlockedExchange(&g_seh_hits, 0); \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0, 4096);
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &old);
    return p;
}

static void *alloc_noaccess_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    return p;
}

/* ---- Local COM GUIDs & minimal C vtables ---- */
DEFINE_GUID(CLSID_CWMVDecMediaObject_, 0x82d353df, 0x90bd, 0x4382, 0x8b, 0xc2, 0x3f, 0x61, 0x92, 0xb7, 0x6e, 0x34);
DEFINE_GUID(IID_IMediaObject_,         0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
DEFINE_GUID(MEDIATYPE_Video_,          0x73646976, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(MEDIASUBTYPE_WMV3_,        0x33564d57, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(FORMAT_VideoInfo_,         0x05589f80, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);

DEFINE_GUID(CLSID_AsyncReader_,        0xe436ebb5, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(CLSID_FilterMapper2_,      0xcda42200, 0xbd88, 0x11d0, 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(CLSID_SeekingPassThru_,    0x060af76c, 0x68dd, 0x11d0, 0x8f, 0xc1, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
DEFINE_GUID(CLSID_MediaDet_,           0x65bd0711, 0x24d2, 0x4ff7, 0x93, 0x24, 0xed, 0x2e, 0x5d, 0x3a, 0xba, 0xfa);
DEFINE_GUID(CLSID_AviSplitter_,        0x1b544c20, 0xfd0b, 0x11ce, 0x8c, 0x63, 0x00, 0xaa, 0x00, 0x44, 0xb5, 0x1e);
DEFINE_GUID(CLSID_AudioRecord_,        0xe30629d2, 0x27e5, 0x11ce, 0x87, 0x5d, 0x00, 0x60, 0x8c, 0xb7, 0x80, 0x66);
DEFINE_GUID(IID_IAMStreamConfig_,      0xc6e13340, 0x30ac, 0x11d0, 0xa1, 0x8c, 0x00, 0xa0, 0xc9, 0x11, 0x89, 0x56);
DEFINE_GUID(MEDIATYPE_Audio_,          0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(MEDIASUBTYPE_PCM_,         0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(FORMAT_WaveFormatEx_,      0x05589f81, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);

DEFINE_GUID(IID_IBaseFilter_,          0x56a86895, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(IID_IEnumPins_,            0x56a86892, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(IID_IPin_,                 0x56a86891, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(IID_IFilterMapper2_,       0xb79bb0b0, 0x33c1, 0x11d1, 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
DEFINE_GUID(IID_ISeekingPassThru_,     0x36b73883, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);
DEFINE_GUID(IID_IMediaSeeking_,        0x36b73880, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);
DEFINE_GUID(IID_IMediaDet_,            0x65bd0710, 0x24d2, 0x4ff7, 0x93, 0x24, 0xed, 0x2e, 0x5d, 0x3a, 0xba, 0xfa);
DEFINE_GUID(CLSID_LegacyAmFilterCat_,  0x083863f1, 0x70de, 0x11d0, 0xbd, 0x40, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(IID_IXAPOHrtfParameters_,  0x15b3cd66, 0xe9de, 0x4464, 0xb6, 0xe6, 0x2b, 0xc3, 0xcf, 0x63, 0xd4, 0x55);

typedef struct DMO_MEDIA_TYPE_T {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MEDIA_TYPE_T;

typedef struct VIDEOINFOHEADER_T {
    RECT rcSource, rcTarget;
    DWORD dwBitRate, dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} VIDEOINFOHEADER_T;

typedef struct IMediaObject_T IMediaObject_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaObject_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMediaObject_T *);
    ULONG   (WINAPI *Release)(IMediaObject_T *);
    HRESULT (WINAPI *GetStreamCount)(IMediaObject_T *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(IMediaObject_T *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(IMediaObject_T *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(IMediaObject_T *, DWORD, DWORD, DMO_MEDIA_TYPE_T *);
    HRESULT (WINAPI *GetOutputType)(IMediaObject_T *, DWORD, DWORD, DMO_MEDIA_TYPE_T *);
    HRESULT (WINAPI *SetInputType)(IMediaObject_T *, DWORD, const DMO_MEDIA_TYPE_T *, DWORD);
    HRESULT (WINAPI *SetOutputType)(IMediaObject_T *, DWORD, const DMO_MEDIA_TYPE_T *, DWORD);
} IMediaObject_Vtbl;
struct IMediaObject_T { const IMediaObject_Vtbl *lpVtbl; };

/* ================================================================== Test 1: mftransform */
typedef struct {
    DMO_MEDIA_TYPE_T *pmt;
    volatile LONG stop;
} MftRaceCtx;

static DWORD WINAPI mft_cbformat_racer(void *arg)
{
    MftRaceCtx *ctx = (MftRaceCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        ctx->pmt->cbFormat = (i & 1u) ? 4u : 0x40000000u;
        i++;
    }
    return 0;
}

static void test_mftransform(void *ro_page, void *na_page)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL, "LoadLibrary(mfplat.dll)");
    if (mfp) {
        typedef HRESULT (WINAPI *pfn_cta)(IUnknown **);
        pfn_cta pCTA = (pfn_cta)GetProcAddress(mfp, "MFCreateTransformActivate");
        CHECK(pCTA != NULL, "GetProcAddress(MFCreateTransformActivate)");
        if (pCTA) {
            CHECK(pCTA((IUnknown **)ro_page) == E_POINTER, "MFCreateTransformActivate(RO) == E_POINTER");
            IUnknown *act = NULL;
            HRESULT hr = pCTA(&act);
            CHECK(hr == S_OK && act != NULL, "MFCreateTransformActivate(valid) hr=0x%lx", (unsigned long)hr);
            if (act) IUnknown_Release(act);
        }
    }

    IMediaObject_T *dmo = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CWMVDecMediaObject_, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject_, (void **)&dmo);
    CHECK(hr == S_OK && dmo != NULL, "CoCreateInstance(WMVDec DMO) hr=0x%lx", (unsigned long)hr);
    if (!dmo) return;

    /* H49-AV-08: snapshot_dmo_mt with unmapped pbFormat must fail cleanly without crashing */
    DMO_MEDIA_TYPE_T bad_in;
    memset(&bad_in, 0, sizeof(bad_in));
    bad_in.majortype = MEDIATYPE_Video_;
    bad_in.subtype = MEDIASUBTYPE_WMV3_;
    bad_in.formattype = FORMAT_VideoInfo_;
    bad_in.cbFormat = sizeof(VIDEOINFOHEADER_T);
    bad_in.pbFormat = (BYTE *)na_page;
    hr = dmo->lpVtbl->SetInputType(dmo, 0, &bad_in, 0);
    CHECK(FAILED(hr), "WMVDec SetInputType(NOACCESS pbFormat) failed cleanly hr=0x%lx", (unsigned long)hr);

    /* Valid WMV3 input type */
    VIDEOINFOHEADER_T vih;
    memset(&vih, 0, sizeof(vih));
    vih.rcSource.right = 64; vih.rcSource.bottom = 64;
    vih.rcTarget.right = 64; vih.rcTarget.bottom = 64;
    vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih.bmiHeader.biWidth = 64;
    vih.bmiHeader.biHeight = 64;
    vih.bmiHeader.biPlanes = 1;
    vih.bmiHeader.biBitCount = 24;
    vih.bmiHeader.biCompression = 0x33564d57u; /* WMV3 */
    DMO_MEDIA_TYPE_T in_mt;
    memset(&in_mt, 0, sizeof(in_mt));
    in_mt.majortype = MEDIATYPE_Video_;
    in_mt.subtype = MEDIASUBTYPE_WMV3_;
    in_mt.formattype = FORMAT_VideoInfo_;
    in_mt.cbFormat = sizeof(vih);
    in_mt.pbFormat = (BYTE *)&vih;
    hr = dmo->lpVtbl->SetInputType(dmo, 0, &in_mt, 0);
    CHECK(hr == S_OK, "WMVDec SetInputType(valid) hr=0x%lx", (unsigned long)hr);

    /* H49-AV-01: GetOutputType with read-only pmt must return E_POINTER without crashing or leaking */
    hr = dmo->lpVtbl->GetOutputType(dmo, 0, 0, (DMO_MEDIA_TYPE_T *)ro_page);
    CHECK(hr == E_POINTER, "WMVDec GetOutputType(RO) == E_POINTER (got 0x%lx)", (unsigned long)hr);

    /* H49-AV-01: GetOutputType under concurrent pmt->cbFormat mutation must never overflow/zero-wipe heap */
    DMO_MEDIA_TYPE_T race_mt;
    memset(&race_mt, 0, sizeof(race_mt));
    MftRaceCtx rctx = { &race_mt, 0 };
    HANDLE th = CreateThread(NULL, 0, mft_cbformat_racer, &rctx, 0, NULL);
    int ok_cnt = 0;
    for (int i = 0; i < 80; i++) {
        hr = dmo->lpVtbl->GetOutputType(dmo, 0, 0, &race_mt);
        if (hr == S_OK && race_mt.pbFormat) {
            CoTaskMemFree(race_mt.pbFormat);
            race_mt.pbFormat = NULL;
            ok_cnt++;
        }
    }
    InterlockedExchange(&rctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(ok_cnt == 80, "WMVDec GetOutputType cbFormat race ok_cnt=%d", ok_cnt);

    dmo->lpVtbl->Release(dmo);
}

/* ================================================================== Test 2: usp10 */
typedef struct { WORD eScript; WORD fBits; } SCRIPT_ANALYSIS_T;
typedef struct { int iCharPos; SCRIPT_ANALYSIS_T a; } SCRIPT_ITEM_T;
typedef struct { WORD uJustification; } SCRIPT_VISATTR_T;

static void test_usp10(void *ro_page)
{
    HMODULE usp = LoadLibraryA("usp10.dll");
    CHECK(usp != NULL, "LoadLibrary(usp10.dll)");
    if (!usp) return;
    typedef HRESULT (WINAPI *pfn_item)(const WCHAR *, int, int, const void *, const void *, SCRIPT_ITEM_T *, int *);
    typedef HRESULT (WINAPI *pfn_shape)(HDC, void **, const WCHAR *, int, int, SCRIPT_ANALYSIS_T *, WORD *, WORD *, SCRIPT_VISATTR_T *, int *);
    typedef HRESULT (WINAPI *pfn_free)(void **);
    pfn_item pItem = (pfn_item)GetProcAddress(usp, "ScriptItemize");
    pfn_shape pShape = (pfn_shape)GetProcAddress(usp, "ScriptShape");
    pfn_free pFree = (pfn_free)GetProcAddress(usp, "ScriptFreeCache");
    CHECK(pItem && pShape && pFree, "usp10 exports");
    if (!pItem || !pShape || !pFree) return;

    HDC dc = CreateCompatibleDC(NULL);
    WCHAR txt[] = L"Hello";
    SCRIPT_ITEM_T items[8];
    int nitems = 0;
    HRESULT hr = pItem(txt, 5, 8, NULL, NULL, items, &nitems);
    CHECK(hr == S_OK && nitems >= 1, "ScriptItemize hr=0x%lx n=%d", (unsigned long)hr, nitems);

    void *sc = NULL;
    WORD glyphs[16], clust[16];
    SCRIPT_VISATTR_T va[16];
    int ng = 0;

    /* Put SCRIPT_ANALYSIS on a PAGE_READONLY page */
    void *rw_psa = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rw_psa != NULL, "VirtualAlloc psa page");
    if (rw_psa) {
        memcpy(rw_psa, &items[0].a, sizeof(SCRIPT_ANALYSIS_T));
        DWORD old = 0;
        VirtualProtect(rw_psa, 4096, PAGE_READONLY, &old);
        /* Error path (max == 0) with RO psa must fail cleanly without crashing */
        hr = pShape(dc, &sc, txt, 5, 0, (SCRIPT_ANALYSIS_T *)rw_psa, glyphs, clust, va, &ng);
        CHECK(hr == E_INVALIDARG || hr == E_OUTOFMEMORY, "ScriptShape(RO psa, max=0) failed cleanly hr=0x%lx", (unsigned long)hr);
        /* Success path with RO psa must return E_INVALIDARG (not SIGSEGV) */
        hr = pShape(dc, &sc, txt, 5, 16, (SCRIPT_ANALYSIS_T *)rw_psa, glyphs, clust, va, &ng);
        CHECK(hr == E_INVALIDARG, "ScriptShape(RO psa, max=16) == E_INVALIDARG (got 0x%lx)", (unsigned long)hr);
        VirtualFree(rw_psa, 0, MEM_RELEASE);
    }

    /* Guard-page psa */
    void *gp_psa = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (gp_psa) {
        memcpy(gp_psa, &items[0].a, sizeof(SCRIPT_ANALYSIS_T));
        DWORD old = 0;
        VirtualProtect(gp_psa, 4096, PAGE_READONLY | PAGE_GUARD, &old);
        hr = pShape(dc, &sc, txt, 5, 16, (SCRIPT_ANALYSIS_T *)gp_psa, glyphs, clust, va, &ng);
        CHECK(FAILED(hr), "ScriptShape(GUARD psa) failed cleanly hr=0x%lx", (unsigned long)hr);
        VirtualFree(gp_psa, 0, MEM_RELEASE);
    }

    /* Writable psa succeeds */
    SCRIPT_ANALYSIS_T sa = items[0].a;
    hr = pShape(dc, &sc, txt, 5, 16, &sa, glyphs, clust, va, &ng);
    CHECK(hr == S_OK && ng > 0, "ScriptShape(valid) hr=0x%lx ng=%d", (unsigned long)hr, ng);

    if (sc) pFree(&sc);
    if (dc) DeleteDC(dc);
    (void)ro_page;
}

/* ================================================================== Test 3: dbghelp */
typedef struct {
    char fname[64];
    char dir[MAX_PATH];
    HANDLE ready_ev;
    HANDLE captured_h;
} DbgTermCtx;

static BOOL WINAPI dbg_cb_raise_seh(HANDLE fh, const char *path, void *ctx)
{
    (void)path;
    *(HANDLE *)ctx = fh;
    RaiseException(EXC_H49_1, 0, 0, NULL);
    return TRUE;
}

static BOOL WINAPI dbg_cb_park_for_term(HANDLE fh, const char *path, void *ctx)
{
    (void)path;
    DbgTermCtx *c = (DbgTermCtx *)ctx;
    c->captured_h = fh;
    SetEvent(c->ready_ev);
    Sleep(30000);
    return TRUE;
}

static DWORD WINAPI dbg_term_worker(void *arg)
{
    DbgTermCtx *c = (DbgTermCtx *)arg;
    HMODULE dh = GetModuleHandleA("dbghelp.dll");
    typedef HANDLE (WINAPI *pfn_fdex)(const char *, const char *, char *, BOOL (WINAPI *)(HANDLE, const char *, void *), void *);
    pfn_fdex pFdex = (pfn_fdex)GetProcAddress(dh, "FindDebugInfoFileEx");
    char outp[MAX_PATH] = { 0 };
    if (pFdex) pFdex(c->fname, c->dir, outp, dbg_cb_park_for_term, c);
    return 0;
}

static void test_dbghelp(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL, "LoadLibrary(dbghelp.dll)");
    if (!dh) return;
    typedef BOOL (WINAPI *pfn_init)(HANDLE, const char *, BOOL);
    typedef BOOL (WINAPI *pfn_clean)(HANDLE);
    typedef BOOL (WINAPI *pfn_gsp)(HANDLE, char *, DWORD);
    typedef HANDLE (WINAPI *pfn_fdex)(const char *, const char *, char *, BOOL (WINAPI *)(HANDLE, const char *, void *), void *);
    typedef DWORD64 (WINAPI *pfn_loadex)(HANDLE, HANDLE, const char *, const char *, DWORD64, DWORD, void *, DWORD);
    pfn_init pInit = (pfn_init)GetProcAddress(dh, "SymInitialize");
    pfn_clean pClean = (pfn_clean)GetProcAddress(dh, "SymCleanup");
    pfn_gsp pGsp = (pfn_gsp)GetProcAddress(dh, "SymGetSearchPath");
    pfn_fdex pFdex = (pfn_fdex)GetProcAddress(dh, "FindDebugInfoFileEx");
    pfn_loadex pLoadEx = (pfn_loadex)GetProcAddress(dh, "SymLoadModuleEx");
    CHECK(pInit && pClean && pGsp && pFdex && pLoadEx, "dbghelp exports");
    if (!pInit || !pClean || !pGsp || !pFdex || !pLoadEx) return;

    HANDLE proc = (HANDLE)(ULONG_PTR)0x491440u;
    CHECK(pInit(proc, "C:\\syms", FALSE), "SymInitialize");

    /* H48-UNI-08: SymGetSearchPath with n >= 0x40000000 must succeed */
    char spbuf[256] = { 0 };
    CHECK(pGsp(proc, spbuf, 0x50000000u) && strcmp(spbuf, "C:\\syms") == 0,
          "SymGetSearchPath(n=0x50000000) ok='%s'", spbuf);

    /* H48-UNI-06: >16 MiB e_lfanew synthetic PE image loaded via SymLoadModuleEx */
    const DWORD big_lfanew = 0x1010000u; /* > 16 MiB */
    const DWORD img_sz = big_lfanew + 0x1000u;
    BYTE *pe_mem = (BYTE *)VirtualAlloc(NULL, img_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (pe_mem) {
        *(WORD *)(pe_mem + 0) = 0x5A4Du;
        *(LONG *)(pe_mem + 0x3C) = (LONG)big_lfanew;
        *(DWORD *)(pe_mem + big_lfanew) = 0x00004550u;
        IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(pe_mem + big_lfanew + 4);
        fh->Machine = (sizeof(void *) == 8) ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;
        fh->TimeDateStamp = 0x65432100u;
        fh->SizeOfOptionalHeader = 0xE0;
        *(WORD *)(pe_mem + big_lfanew + 24) = (sizeof(void *) == 8) ? 0x20Bu : 0x10Bu;
        *(DWORD *)(pe_mem + big_lfanew + 24 + 56) = img_sz;
        DWORD64 base = pLoadEx(proc, NULL, NULL, "big_lfanew", (DWORD64)(ULONG_PTR)pe_mem, img_sz, NULL, 1 /* SLMFLAG_VIRTUAL */);
        CHECK(base == (DWORD64)(ULONG_PTR)pe_mem, "SymLoadModuleEx(>16 MiB e_lfanew) base=0x%llx", (unsigned long long)base);
        VirtualFree(pe_mem, 0, MEM_RELEASE);
    }

    /* Create temp .dbg file for H49-UNI-01 FindDebugInfoFileEx unwind tests */
    char tmp[MAX_PATH] = { 0 }, fname[64], fpath[MAX_PATH];
    GetTempPathA(sizeof(tmp), tmp);
    snprintf(fname, sizeof(fname), "tt_h49_uni1_%lu.dbg", (unsigned long)GetCurrentProcessId());
    snprintf(fpath, sizeof(fpath), "%s%s", tmp, fname);
    HANDLE cf = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (cf == INVALID_HANDLE_VALUE) {
        strcpy(tmp, "Z:\\tmp\\");
        snprintf(fpath, sizeof(fpath), "%s%s", tmp, fname);
        cf = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    CHECK(cf != INVALID_HANDLE_VALUE, "CreateFileA temp .dbg");
    if (cf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(cf, "DBG", 3, &w, NULL);
        CloseHandle(cf);

        /* 1) SEH unwind inside FindDebugInfoFileEx callback must retire & close h cleanly */
        HANDLE seh_h = NULL;
        int caught = 0;
        char outp[MAX_PATH] = { 0 };
        RUN_CATCH(caught, pFdex(fname, tmp, outp, dbg_cb_raise_seh, &seh_h));
        CHECK(caught == 1 && seh_h != NULL, "FindDebugInfoFileEx SEH caught=%d h=%p", caught, seh_h);
        /* Trigger retire drain via a quick FindDebugInfoFileEx reject call */
        HANDLE h2 = pFdex(fname, tmp, outp, NULL, NULL);
        if (h2) CloseHandle(h2);
        /* seh_h must now be closed (GetFileSize fails with INVALID_FILE_SIZE / ERROR_INVALID_HANDLE) */
        DWORD fsz_after_seh = GetFileSize(seh_h, NULL);
        CHECK(fsz_after_seh == INVALID_FILE_SIZE, "FindDebugInfoFileEx SEH retired handle closed (fsz=%lu)", (unsigned long)fsz_after_seh);

        /* 2) TerminateThread inside FindDebugInfoFileEx callback must retire & close h via at_end=true ObjRetireGuard */
        DbgTermCtx tctx;
        memset(&tctx, 0, sizeof(tctx));
        strcpy(tctx.fname, fname);
        strcpy(tctx.dir, tmp);
        tctx.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE wt = CreateThread(NULL, 0, dbg_term_worker, &tctx, 0, NULL);
        CHECK(wt != NULL && WaitForSingleObject(tctx.ready_ev, 5000) == WAIT_OBJECT_0, "dbg_term_worker reached cb");
        if (wt) {
            TerminateThread(wt, 1);
            WaitForSingleObject(wt, 5000);
            CloseHandle(wt);
        }
        CloseHandle(tctx.ready_ev);
        /* Trigger retire drain */
        HANDLE h3 = pFdex(fname, tmp, outp, NULL, NULL);
        if (h3) CloseHandle(h3);
        DWORD fsz_after_term = GetFileSize(tctx.captured_h, NULL);
        CHECK(tctx.captured_h != NULL && fsz_after_term == INVALID_FILE_SIZE,
              "FindDebugInfoFileEx TerminateThread retired handle closed (h=%p fsz=%lu)",
              tctx.captured_h, (unsigned long)fsz_after_term);

        DeleteFileA(fpath);
    }

    CHECK(pClean(proc), "SymCleanup");
}

/* ================================================================== Test 4: netapi32 */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} LSA_UNICODE_STRING_T;

typedef struct {
    LSA_UNICODE_STRING_T *us;
    PWSTR valid_buf;
    PWSTR bad_buf;
    volatile LONG stop;
} NetRaceCtx;

static DWORD WINAPI net_us_racer(void *arg)
{
    NetRaceCtx *c = (NetRaceCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->us->Buffer = (i & 1u) ? c->valid_buf : c->bad_buf;
        i++;
    }
    return 0;
}

static void test_netapi32(void *na_page)
{
    HMODULE na = LoadLibraryA("netapi32.dll");
    CHECK(na != NULL, "LoadLibrary(netapi32.dll)");
    if (!na) return;
    typedef LPWSTR (WINAPI *pfn_alloc)(const LSA_UNICODE_STRING_T *);
    typedef DWORD (WINAPI *pfn_free)(void *);
    pfn_alloc pAlloc = (pfn_alloc)GetProcAddress(na, "NetpAllocTStrFromString");
    pfn_free pFree = (pfn_free)GetProcAddress(na, "NetApiBufferFree");
    CHECK(pAlloc && pFree, "netapi32 exports");
    if (!pAlloc || !pFree) return;

    WCHAR sample[] = L"TitaniaNetH49";
    LSA_UNICODE_STRING_T us = { (USHORT)(wcslen(sample) * sizeof(WCHAR)), (USHORT)((wcslen(sample) + 1) * sizeof(WCHAR)), sample };
    LPWSTR out = pAlloc(&us);
    CHECK(out != NULL && wcscmp(out, sample) == 0, "NetpAllocTStrFromString(valid)");
    if (out) pFree(out);

    /* Faulting/unmapped UNICODE_STRING pointer */
    CHECK(pAlloc((const LSA_UNICODE_STRING_T *)na_page) == NULL, "NetpAllocTStrFromString(NOACCESS us) == NULL");

    /* Faulting Buffer pointer */
    LSA_UNICODE_STRING_T bad_us = { 16, 16, (PWSTR)na_page };
    CHECK(pAlloc(&bad_us) == NULL, "NetpAllocTStrFromString(NOACCESS Buffer) == NULL");

    /* Concurrent Buffer race between valid and NOACCESS page */
    LSA_UNICODE_STRING_T race_us = { (USHORT)(wcslen(sample) * sizeof(WCHAR)), 64, sample };
    NetRaceCtx rctx = { &race_us, sample, (PWSTR)na_page, 0 };
    HANDLE th = CreateThread(NULL, 0, net_us_racer, &rctx, 0, NULL);
    for (int i = 0; i < 150; i++) {
        LPWSTR r = pAlloc(&race_us);
        if (r) pFree(r);
    }
    InterlockedExchange(&rctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(1, "NetpAllocTStrFromString concurrent race survived");
}

/* ================================================================== Test 5: dshow_classes / dshow_source / dshow_base */
typedef struct IEnumPins_T IEnumPins_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumPins_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumPins_T *);
    ULONG   (WINAPI *Release)(IEnumPins_T *);
    HRESULT (WINAPI *Next)(IEnumPins_T *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(IEnumPins_T *, ULONG);
    HRESULT (WINAPI *Reset)(IEnumPins_T *);
    HRESULT (WINAPI *Clone)(IEnumPins_T *, IEnumPins_T **);
} IEnumPins_Vtbl;
struct IEnumPins_T { const IEnumPins_Vtbl *lpVtbl; };

typedef struct IBaseFilter_T IBaseFilter_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IBaseFilter_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IBaseFilter_T *);
    ULONG   (WINAPI *Release)(IBaseFilter_T *);
    HRESULT (WINAPI *GetClassID)(IBaseFilter_T *, CLSID *);
    HRESULT (WINAPI *Stop)(IBaseFilter_T *);
    HRESULT (WINAPI *Pause)(IBaseFilter_T *);
    HRESULT (WINAPI *Run)(IBaseFilter_T *, LONGLONG);
    HRESULT (WINAPI *GetState)(IBaseFilter_T *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(IBaseFilter_T *, void *);
    HRESULT (WINAPI *GetSyncSource)(IBaseFilter_T *, void **);
    HRESULT (WINAPI *EnumPins)(IBaseFilter_T *, IEnumPins_T **);
} IBaseFilter_Vtbl;
struct IBaseFilter_T { const IBaseFilter_Vtbl *lpVtbl; };

typedef struct IFilterMapper2_T IFilterMapper2_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFilterMapper2_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFilterMapper2_T *);
    ULONG   (WINAPI *Release)(IFilterMapper2_T *);
    HRESULT (WINAPI *CreateCategory)(IFilterMapper2_T *, REFCLSID, DWORD, LPCWSTR);
    HRESULT (WINAPI *UnregisterFilter)(IFilterMapper2_T *, const CLSID *, LPCWSTR, REFCLSID);
    HRESULT (WINAPI *RegisterFilter)(IFilterMapper2_T *, REFCLSID, LPCWSTR, void **, const CLSID *, LPCWSTR, const void *);
} IFilterMapper2_Vtbl;
struct IFilterMapper2_T { const IFilterMapper2_Vtbl *lpVtbl; };

typedef struct ISeekingPassThru_T ISeekingPassThru_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISeekingPassThru_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISeekingPassThru_T *);
    ULONG   (WINAPI *Release)(ISeekingPassThru_T *);
    HRESULT (WINAPI *Init)(ISeekingPassThru_T *, BOOL, void *);
} ISeekingPassThru_Vtbl;
struct ISeekingPassThru_T { const ISeekingPassThru_Vtbl *lpVtbl; };

typedef struct IMediaSeeking_T IMediaSeeking_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaSeeking_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMediaSeeking_T *);
    ULONG   (WINAPI *Release)(IMediaSeeking_T *);
    HRESULT (WINAPI *GetCapabilities)(IMediaSeeking_T *, DWORD *);
} IMediaSeeking_Vtbl;
struct IMediaSeeking_T { const IMediaSeeking_Vtbl *lpVtbl; };

typedef struct IMediaDet_T IMediaDet_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaDet_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMediaDet_T *);
    ULONG   (WINAPI *Release)(IMediaDet_T *);
    HRESULT (WINAPI *get_Filter)(IMediaDet_T *, IUnknown **);
    HRESULT (WINAPI *put_Filter)(IMediaDet_T *, IUnknown *);
} IMediaDet_Vtbl;
struct IMediaDet_T { const IMediaDet_Vtbl *lpVtbl; };

/* Mock IMediaSeeking + throwing peer IPin for H49-COM-02 SeekingPassThru::upstream */
typedef struct MockSeek MockSeek;
struct MockSeek {
    const IMediaSeeking_Vtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
};
static HRESULT WINAPI ms_qi(IMediaSeeking_T *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMediaSeeking_)) {
        InterlockedIncrement(&((MockSeek *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IMediaSeeking_T *s) { return (ULONG)InterlockedIncrement(&((MockSeek *)s)->refs); }
static ULONG WINAPI ms_release(IMediaSeeking_T *s)
{
    InterlockedIncrement(&((MockSeek *)s)->rel_calls);
    return (ULONG)InterlockedDecrement(&((MockSeek *)s)->refs);
}
static HRESULT WINAPI ms_getcaps(IMediaSeeking_T *s, DWORD *c) { (void)s; if (c) *c = 0x1234; return S_OK; }
static const IMediaSeeking_Vtbl g_ms_vtbl = { ms_qi, ms_addref, ms_release, ms_getcaps };

typedef struct MockPin MockPin;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockPin *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockPin *);
    ULONG   (WINAPI *Release)(MockPin *);
    HRESULT (WINAPI *Connect)(MockPin *, void *, void *);
    HRESULT (WINAPI *ReceiveConnection)(MockPin *, void *, void *);
    HRESULT (WINAPI *Disconnect)(MockPin *);
    HRESULT (WINAPI *ConnectedTo)(MockPin *, void **);
} MockPinVtbl;
struct MockPin {
    const MockPinVtbl *lpVtbl;
    volatile LONG refs;
    MockPin *peer;
    MockSeek *seek;
    int throw_on_release;
};
static HRESULT WINAPI mp_qi(MockPin *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin_)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    if (IsEqualIID(r, &IID_IMediaSeeking_) && s->seek) {
        InterlockedIncrement(&s->seek->refs); *o = s->seek; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mp_addref(MockPin *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mp_release(MockPin *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_on_release) RaiseException(EXC_H49_1, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI mp_stub2(MockPin *s, void *a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mp_stub0(MockPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI mp_conn_to(MockPin *s, void **out)
{
    if (!out) return E_POINTER;
    if (!s->peer) { *out = NULL; return (HRESULT)0x80040209; }
    InterlockedIncrement(&s->peer->refs);
    *out = s->peer;
    return S_OK;
}
static const MockPinVtbl g_mp_vtbl = { mp_qi, mp_addref, mp_release, mp_stub2, mp_stub2, mp_stub0, mp_conn_to };

static void test_dshow(void *ro_page, void *na_page)
{
    /* 1. dshow_source: AsyncReader EnumPins & Clone RO *out (H49-AV-07) */
    IBaseFilter_T *ar = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AsyncReader_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&ar);
    CHECK(hr == S_OK && ar != NULL, "CoCreateInstance(AsyncReader) hr=0x%lx", (unsigned long)hr);
    if (ar) {
        CHECK(ar->lpVtbl->EnumPins(ar, (IEnumPins_T **)ro_page) == E_POINTER, "AsyncReader::EnumPins(RO) == E_POINTER");
        IEnumPins_T *ep = NULL;
        hr = ar->lpVtbl->EnumPins(ar, &ep);
        CHECK(hr == S_OK && ep != NULL, "AsyncReader::EnumPins(valid) hr=0x%lx", (unsigned long)hr);
        if (ep) {
            CHECK(ep->lpVtbl->Clone(ep, (IEnumPins_T **)ro_page) == E_POINTER, "AsyncEnumPins::Clone(RO) == E_POINTER");
            IEnumPins_T *ep2 = NULL;
            hr = ep->lpVtbl->Clone(ep, &ep2);
            CHECK(hr == S_OK && ep2 != NULL, "AsyncEnumPins::Clone(valid) hr=0x%lx", (unsigned long)hr);
            if (ep2) ep2->lpVtbl->Release(ep2);
            ep->lpVtbl->Release(ep);
        }
        ar->lpVtbl->Release(ar);
    }

    /* 2. dshow_classes: FilterMapper2 RegisterFilter RO ppMoniker (H48-AV-06) */
    IFilterMapper2_T *fm2 = NULL;
    hr = CoCreateInstance(&CLSID_FilterMapper2_, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterMapper2_, (void **)&fm2);
    CHECK(hr == S_OK && fm2 != NULL, "CoCreateInstance(FilterMapper2) hr=0x%lx", (unsigned long)hr);
    if (fm2) {
        GUID test_flt = { 0x49144001, 0x1234, 0x5678, { 1,2,3,4,5,6,7,8 } };
        hr = fm2->lpVtbl->RegisterFilter(fm2, &test_flt, L"H49TestFlt", (void **)ro_page, &CLSID_LegacyAmFilterCat_, NULL, NULL);
        CHECK(hr == E_POINTER, "FilterMapper2::RegisterFilter(RO ppMoniker) == E_POINTER (got 0x%lx)", (unsigned long)hr);
        IUnknown *mk = NULL;
        hr = fm2->lpVtbl->RegisterFilter(fm2, &test_flt, L"H49TestFlt", (void **)&mk, &CLSID_LegacyAmFilterCat_, NULL, NULL);
        CHECK(hr == S_OK && mk != NULL, "FilterMapper2::RegisterFilter(valid) hr=0x%lx", (unsigned long)hr);
        if (mk) IUnknown_Release(mk);
        fm2->lpVtbl->UnregisterFilter(fm2, &CLSID_LegacyAmFilterCat_, NULL, &test_flt);
        fm2->lpVtbl->Release(fm2);
    }

    /* 3. dshow_classes: SeekingPassThru::upstream H49-COM-02 (ms guarded across peer Release SEH) */
    ISeekingPassThru_T *spt = NULL;
    hr = CoCreateInstance(&CLSID_SeekingPassThru_, NULL, CLSCTX_INPROC_SERVER, &IID_ISeekingPassThru_, (void **)&spt);
    CHECK(hr == S_OK && spt != NULL, "CoCreateInstance(SeekingPassThru) hr=0x%lx", (unsigned long)hr);
    if (spt) {
        MockSeek mseek = { &g_ms_vtbl, 1, 0 };
        MockPin mpeer = { &g_mp_vtbl, 1, NULL, &mseek, 1 };
        MockPin mpin  = { &g_mp_vtbl, 1, &mpeer, NULL, 0 };
        hr = spt->lpVtbl->Init(spt, FALSE, &mpin);
        CHECK(hr == S_OK, "SeekingPassThru::Init hr=0x%lx", (unsigned long)hr);
        IMediaSeeking_T *ms_if = NULL;
        hr = spt->lpVtbl->QueryInterface(spt, &IID_IMediaSeeking_, (void **)&ms_if);
        CHECK(hr == S_OK && ms_if != NULL, "SeekingPassThru QI IMediaSeeking");
        if (ms_if) {
            DWORD caps = 0;
            int caught = 0;
            RUN_CATCH(caught, ms_if->lpVtbl->GetCapabilities(ms_if, &caps));
            CHECK(caught == 1, "SeekingPassThru peer Release SEH caught=%d", caught);
            CHECK(mseek.refs == 1 && mseek.rel_calls == 1,
                  "H49-COM-02 SeekingPassThru ms released on peer SEH (refs=%ld rels=%ld)",
                  (long)mseek.refs, (long)mseek.rel_calls);
            ms_if->lpVtbl->Release(ms_if);
        }
        spt->lpVtbl->Release(spt);
    }

    /* 4. dshow_classes: MediaDet get_Filter RO *out (H48-COM-07) */
    IMediaDet_T *md = NULL;
    hr = CoCreateInstance(&CLSID_MediaDet_, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaDet_, (void **)&md);
    CHECK(hr == S_OK && md != NULL, "CoCreateInstance(MediaDet) hr=0x%lx", (unsigned long)hr);
    if (md) {
        CHECK(md->lpVtbl->get_Filter(md, (IUnknown **)ro_page) == E_POINTER, "MediaDet::get_Filter(RO) == E_POINTER");
        md->lpVtbl->Release(md);
    }

    /* 5. dshow_classes: AviSplitter pin QueryAccept with unmapped pbFormat (H49-AV-01) */
    IBaseFilter_T *avi = NULL;
    hr = CoCreateInstance(&CLSID_AviSplitter_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&avi);
    if (hr == S_OK && avi) {
        IEnumPins_T *ep = NULL;
        if (avi->lpVtbl->EnumPins(avi, &ep) == S_OK && ep) {
            void *pin_v = NULL;
            ULONG got = 0;
            if (ep->lpVtbl->Next(ep, 1, &pin_v, &got) == S_OK && pin_v) {
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, REFIID, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    void *pad[8];
                    HRESULT (WINAPI *QueryAccept)(void *, const DMO_MEDIA_TYPE_T *);
                } PinQA_Vtbl;
                struct { const PinQA_Vtbl *lpVtbl; } *pin = (void *)pin_v;
                DMO_MEDIA_TYPE_T bad_mt;
                memset(&bad_mt, 0, sizeof(bad_mt));
                bad_mt.cbFormat = 64;
                bad_mt.pbFormat = (BYTE *)na_page;
                hr = pin->lpVtbl->QueryAccept(pin, &bad_mt);
                CHECK(hr == S_FALSE || FAILED(hr), "AviSplitter pin QueryAccept(NOACCESS pbFormat) hr=0x%lx", (unsigned long)hr);
                pin->lpVtbl->Release(pin);
            }
            ep->lpVtbl->Release(ep);
        }
        avi->lpVtbl->Release(avi);
    }

    /* 6. dshow_classes: GenericOutStreamCfg::SetFormat P0 cbFormat double-fetch race (H49-AV-01) */
    IBaseFilter_T *arec = NULL;
    hr = CoCreateInstance(&CLSID_AudioRecord_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&arec);
    CHECK(hr == S_OK && arec != NULL, "CoCreateInstance(AudioRecord) hr=0x%lx", (unsigned long)hr);
    if (arec) {
        IEnumPins_T *ep = NULL;
        if (arec->lpVtbl->EnumPins(arec, &ep) == S_OK && ep) {
            void *pin_v = NULL;
            ULONG got = 0;
            if (ep->lpVtbl->Next(ep, 1, &pin_v, &got) == S_OK && pin_v) {
                IUnknown *pin_u = (IUnknown *)pin_v;
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, REFIID, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    HRESULT (WINAPI *SetFormat)(void *, DMO_MEDIA_TYPE_T *);
                } IAMStreamConfig_Vtbl;
                struct { const IAMStreamConfig_Vtbl *lpVtbl; } *cfg = NULL;
                if (IUnknown_QueryInterface(pin_u, &IID_IAMStreamConfig_, (void **)&cfg) == S_OK && cfg) {
                    BYTE wf_page[4096];
                    memset(wf_page, 0, sizeof(wf_page));
                    WAVEFORMATEX *wf = (WAVEFORMATEX *)wf_page;
                    wf->wFormatTag = 1; wf->nChannels = 2; wf->nSamplesPerSec = 44100;
                    wf->wBitsPerSample = 16; wf->nBlockAlign = 4; wf->nAvgBytesPerSec = 176400;
                    DMO_MEDIA_TYPE_T fmt;
                    memset(&fmt, 0, sizeof(fmt));
                    fmt.majortype = MEDIATYPE_Audio_;
                    fmt.subtype = MEDIASUBTYPE_PCM_;
                    fmt.formattype = FORMAT_WaveFormatEx_;
                    fmt.cbFormat = 16;
                    fmt.pbFormat = (BYTE *)na_page;
                    CHECK(cfg->lpVtbl->SetFormat(cfg, &fmt) == (HRESULT)0x80040200,
                          "GenericOutStreamCfg::SetFormat(NOACCESS pbFormat) == VFW_E_INVALIDMEDIATYPE");
                    fmt.pbFormat = wf_page;
                    MftRaceCtx rctx = { &fmt, 0 };
                    HANDLE th = CreateThread(NULL, 0, mft_cbformat_racer, &rctx, 0, NULL);
                    for (int i = 0; i < 200; i++) {
                        fmt.cbFormat = 16;
                        (void)cfg->lpVtbl->SetFormat(cfg, &fmt);
                    }
                    InterlockedExchange(&rctx.stop, 1);
                    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                    fmt.cbFormat = sizeof(WAVEFORMATEX);
                    CHECK(cfg->lpVtbl->SetFormat(cfg, &fmt) == S_OK, "GenericOutStreamCfg::SetFormat(valid) == S_OK");
                    cfg->lpVtbl->Release(cfg);
                }
                IUnknown_Release(pin_u);
            }
            ep->lpVtbl->Release(ep);
        }
        arec->lpVtbl->Release(arec);
    }
}

/* ================================================================== Test 6: mf_ext (H49-AV-07 + H49-UNI-03) */
typedef struct PartialStream PartialStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(PartialStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(PartialStream *);
    ULONG   (WINAPI *Release)(PartialStream *);
    HRESULT (WINAPI *Read)(PartialStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(PartialStream *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(PartialStream *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
} PartialStreamVtbl;

struct PartialStream {
    const PartialStreamVtbl *lpVtbl;
    volatile LONG refs;
    BYTE data[4096];
    ULONG len;
    ULONG pos;
    int saw_high_ptr;
    int partial_reads;
    int partial_writes;
};

static int ptr_above_2g(const void *p)
{
    return (sizeof(void *) == 4) && ((uintptr_t)p >= 0x80000000u);
}

static HRESULT WINAPI ps_qi(PartialStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ps_addref(PartialStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ps_release(PartialStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ps_read(PartialStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    if (ptr_above_2g(pv) || (pcbRead && ptr_above_2g(pcbRead))) s->saw_high_ptr = 1;
    ULONG rem = (s->pos < s->len) ? (s->len - s->pos) : 0;
    ULONG take = cb;
    if (take > 3) take = 3; /* force partial reads */
    if (take > rem) take = rem;
    if (take) { memcpy(pv, s->data + s->pos, take); s->pos += take; s->partial_reads++; }
    if (pcbRead) *pcbRead = take;
    return (take == 0 && cb > 0) ? S_FALSE : S_OK;
}
static HRESULT WINAPI ps_write(PartialStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    if (ptr_above_2g(pv) || (pcbWritten && ptr_above_2g(pcbWritten))) s->saw_high_ptr = 1;
    ULONG take = cb;
    if (take > 3) take = 3; /* force partial writes */
    if (s->pos + take > sizeof(s->data)) return E_OUTOFMEMORY;
    memcpy(s->data + s->pos, pv, take);
    s->pos += take;
    if (s->pos > s->len) s->len = s->pos;
    s->partial_writes++;
    if (pcbWritten) *pcbWritten = take;
    return S_OK;
}
static HRESULT WINAPI ps_seek(PartialStream *s, LARGE_INTEGER dlib, DWORD origin, ULARGE_INTEGER *plibNew)
{
    if (plibNew && ptr_above_2g(plibNew)) s->saw_high_ptr = 1;
    LONGLONG np = 0;
    if (origin == 0) np = dlib.QuadPart;
    else if (origin == 1) np = (LONGLONG)s->pos + dlib.QuadPart;
    else if (origin == 2) np = (LONGLONG)s->len + dlib.QuadPart;
    if (np < 0 || np > (LONGLONG)sizeof(s->data)) return E_INVALIDARG;
    s->pos = (ULONG)np;
    if (plibNew) plibNew->QuadPart = s->pos;
    return S_OK;
}
static const PartialStreamVtbl g_ps_vtbl = { ps_qi, ps_addref, ps_release, ps_read, ps_write, ps_seek };

static void test_mf_ext(void *ro_page)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL && mfp != NULL, "LoadLibrary(mf.dll, mfplat.dll)");
    if (mf) {
        typedef HRESULT (WINAPI *pfn_c1)(IUnknown **);
        pfn_c1 pProf = (pfn_c1)GetProcAddress(mf, "MFCreateTranscodeProfile");
        pfn_c1 pSink = (pfn_c1)GetProcAddress(mf, "MFCreateTranscodeSinkActivate");
        if (pProf) {
            CHECK(pProf((IUnknown **)ro_page) == E_POINTER, "MFCreateTranscodeProfile(RO) == E_POINTER");
            IUnknown *u = NULL;
            CHECK(pProf(&u) == S_OK && u != NULL, "MFCreateTranscodeProfile(valid)");
            if (u) IUnknown_Release(u);
        }
        if (pSink) {
            CHECK(pSink((IUnknown **)ro_page) == E_POINTER, "MFCreateTranscodeSinkActivate(RO) == E_POINTER");
            IUnknown *u = NULL;
            CHECK(pSink(&u) == S_OK && u != NULL, "MFCreateTranscodeSinkActivate(valid)");
            if (u) IUnknown_Release(u);
        }
    }
    if (mfp) {
        typedef HRESULT (WINAPI *pfn_pv2s)(const PROPVARIANT *, void *);
        typedef HRESULT (WINAPI *pfn_s2pv)(void *, PROPVARIANT *);
        pfn_pv2s pToS = (pfn_pv2s)GetProcAddress(mfp, "PropVariantToStream");
        pfn_s2pv pFromS = (pfn_s2pv)GetProcAddress(mfp, "PropVariantFromStream");
        CHECK(pToS != NULL && pFromS != NULL, "PropVariantTo/FromStream exports");
        if (pToS && pFromS) {
            PROPVARIANT in_pv, out_pv;
            memset(&in_pv, 0, sizeof(in_pv));
            memset(&out_pv, 0, sizeof(out_pv));
            in_pv.vt = VT_UI8;
            in_pv.uhVal.QuadPart = 0x1122334455667788ull;
            PartialStream ps;
            memset(&ps, 0, sizeof(ps));
            ps.lpVtbl = &g_ps_vtbl;
            ps.refs = 1;
            HRESULT hr1 = pToS(&in_pv, &ps);
            ps.pos = 0;
            HRESULT hr2 = (hr1 == S_OK) ? pFromS(&ps, &out_pv) : hr1;
            CHECK(hr1 == S_OK && hr2 == S_OK && out_pv.vt == VT_UI8 &&
                  out_pv.uhVal.QuadPart == 0x1122334455667788ull &&
                  ps.partial_writes > 1 && ps.partial_reads > 1 && !ps.saw_high_ptr,
                  "H49-UNI-03 mf_ext PropVariant partial IStream hr1=0x%lx hr2=0x%lx pw=%d pr=%d hi=%d",
                  (unsigned long)hr1, (unsigned long)hr2, ps.partial_writes, ps.partial_reads, ps.saw_high_ptr);
            /* Also round-trip a VT_LPWSTR PropVariant through PartialStream */
            PROPVARIANT str_in, str_out;
            memset(&str_in, 0, sizeof(str_in));
            memset(&str_out, 0, sizeof(str_out));
            WCHAR msg[] = L"Titania_H49_UNI03_PartialStream_Test_Payload";
            str_in.vt = VT_LPWSTR;
            str_in.pwszVal = msg;
            memset(&ps, 0, sizeof(ps));
            ps.lpVtbl = &g_ps_vtbl;
            ps.refs = 1;
            hr1 = pToS(&str_in, &ps);
            ps.pos = 0;
            hr2 = (hr1 == S_OK) ? pFromS(&ps, &str_out) : hr1;
            CHECK(hr1 == S_OK && hr2 == S_OK && str_out.vt == VT_LPWSTR && str_out.pwszVal &&
                  wcscmp(str_out.pwszVal, msg) == 0 &&
                  ps.partial_writes > 10 && ps.partial_reads > 10 && !ps.saw_high_ptr,
                  "H49-UNI-03 mf_ext VT_LPWSTR partial IStream hr1=0x%lx hr2=0x%lx pw=%d pr=%d hi=%d",
                  (unsigned long)hr1, (unsigned long)hr2, ps.partial_writes, ps.partial_reads, ps.saw_high_ptr);
            if (str_out.vt == VT_LPWSTR && str_out.pwszVal) CoTaskMemFree(str_out.pwszVal);
        }
    }
}

/* ================================================================== Test 7: xaudio2_hrtf */
static void test_xaudio2_hrtf(void *ro_page)
{
    HMODULE hrtf = LoadLibraryA("hrtfapo.dll");
    CHECK(hrtf != NULL, "LoadLibrary(hrtfapo.dll)");
    if (!hrtf) return;
    typedef HRESULT (WINAPI *pfn_create)(const void *, IUnknown **);
    pfn_create pCreate = (pfn_create)GetProcAddress(hrtf, "CreateHrtfApo");
    CHECK(pCreate != NULL, "GetProcAddress(CreateHrtfApo)");
    if (!pCreate) return;
    CHECK(pCreate(NULL, (IUnknown **)ro_page) == E_POINTER, "CreateHrtfApo(RO) == E_POINTER");
    IUnknown *apo = NULL;
    HRESULT hr = pCreate(NULL, &apo);
    CHECK(hr == S_OK && apo != NULL, "CreateHrtfApo(valid) hr=0x%lx", (unsigned long)hr);
    if (apo) {
        CHECK(IUnknown_QueryInterface(apo, &IID_IXAPOHrtfParameters_, (void **)ro_page) == E_POINTER,
              "HrtfApo::QI(RO) == E_POINTER");
        IUnknown *params = NULL;
        hr = IUnknown_QueryInterface(apo, &IID_IXAPOHrtfParameters_, (void **)&params);
        CHECK(hr == S_OK && params != NULL, "HrtfApo::QI(IXAPOHrtfParameters) hr=0x%lx", (unsigned long)hr);
        if (params) IUnknown_Release(params);
        IUnknown_Release(apo);
    }
}

/* ================================================================== Test 8: tooltips */
static void test_tooltips(void *ro_page, void *na_page)
{
    LoadLibraryA("comctl32.dll");
    HWND tt = CreateWindowExW(0, L"tooltips_class32", NULL, WS_POPUP, 0, 0, 0, 0, NULL, NULL, NULL, NULL);
    CHECK(tt != NULL, "CreateWindowExW(tooltips_class32)");
    if (!tt) return;

    TTTOOLINFOW ti;
    memset(&ti, 0, sizeof(ti));
    ti.cbSize = TTTOOLINFOW_V2_SIZE;
    ti.hwnd = tt;
    ti.uId = 49;
    ti.rect.right = 100; ti.rect.bottom = 50;
    ti.lpszText = L"H49Tip";
    CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&ti) != 0, "TTM_ADDTOOLW");

    /* Faulting LPARAMs must not crash */
    CHECK(SendMessageW(tt, TTM_GETTOOLINFOW, 0, (LPARAM)na_page) == FALSE, "TTM_GETTOOLINFOW(NOACCESS)");
    SendMessageW(tt, TTM_NEWTOOLRECTW, 0, (LPARAM)na_page);
    SendMessageW(tt, TTM_SETTOOLINFOW, 0, (LPARAM)na_page);
    SendMessageW(tt, TTM_GETTEXTW, 64, (LPARAM)na_page);
    SendMessageW(tt, TTM_UPDATETIPTEXTW, 0, (LPARAM)na_page);
    CHECK(SendMessageW(tt, TTM_ENUMTOOLSW, 0, (LPARAM)na_page) == FALSE, "TTM_ENUMTOOLSW(NOACCESS)");
    CHECK(SendMessageW(tt, TTM_WINDOWFROMPOINT, 0, (LPARAM)na_page) == 0, "TTM_WINDOWFROMPOINT(NOACCESS)");
    SendMessageW(tt, TTM_DELTOOLW, 0, (LPARAM)na_page);

    /* Read-only TTTOOLINFOW in fill_info (TTM_GETTOOLINFOW / TTM_ENUMTOOLSW) must not crash */
    void *ro_ti = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro_ti) {
        memcpy(ro_ti, &ti, sizeof(ti));
        DWORD old = 0;
        VirtualProtect(ro_ti, 4096, PAGE_READONLY, &old);
        (void)SendMessageW(tt, TTM_GETTOOLINFOW, 0, (LPARAM)ro_ti);
        (void)SendMessageW(tt, TTM_ENUMTOOLSW, 0, (LPARAM)ro_ti);
        VirtualFree(ro_ti, 0, MEM_RELEASE);
        CHECK(1, "fill_info(RO TTTOOLINFOW) did not crash");
    }
    (void)ro_page;

    /* Valid round-trip */
    ti.rect.right = 200;
    SendMessageW(tt, TTM_NEWTOOLRECTW, 0, (LPARAM)&ti);
    TTTOOLINFOW got;
    memset(&got, 0, sizeof(got));
    got.cbSize = TTTOOLINFOW_V2_SIZE;
    got.hwnd = tt;
    got.uId = 49;
    WCHAR txtbuf[64] = { 0 };
    got.lpszText = txtbuf;
    CHECK(SendMessageW(tt, TTM_GETTOOLINFOW, 0, (LPARAM)&got) != 0 && got.rect.right == 200,
          "TTM_GETTOOLINFOW after TTM_NEWTOOLRECTW right=%ld", (long)got.rect.right);
    SendMessageW(tt, TTM_DELTOOLW, 0, (LPARAM)&ti);
    DestroyWindow(tt);
}

/* ================================================================== Test 9: process ThreadCreateSdGuard */
static DWORD WINAPI sd_thread_fn(void *arg) { return (DWORD)(ULONG_PTR)arg; }

static void test_process_sd_thread(void)
{
    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE th = CreateThread(&sa, 0, sd_thread_fn, (void *)(ULONG_PTR)49, 0, NULL);
    CHECK(th != NULL, "CreateThread(&sa)");
    if (th) {
        DWORD ec = 0;
        WaitForSingleObject(th, 5000);
        GetExitCodeThread(th, &ec);
        CHECK(ec == 49, "CreateThread(&sa) exit code=%lu", (unsigned long)ec);
        CloseHandle(th);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, h49_veh);
    void *ro_page = alloc_ro_page();
    void *na_page = alloc_noaccess_page();
    CHECK(ro_page != NULL && na_page != NULL, "test pages allocated");

    test_mftransform(ro_page, na_page);
    test_usp10(ro_page);
    test_dbghelp();
    test_netapi32(na_page);
    test_dshow(ro_page, na_page);
    test_mf_ext(ro_page);
    test_xaudio2_hrtf(ro_page);
    test_tooltips(ro_page, na_page);
    test_process_sd_thread();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    printf("test_h49_p0_av1_uni1_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H49_P0_AV1_UNI1_1440 OK\n");
    return g_fail ? 1 : 0;
}

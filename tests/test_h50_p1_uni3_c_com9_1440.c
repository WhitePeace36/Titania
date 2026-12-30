/*
 * Dual-arch regression test for Hunt 50 P1 H50-UNI-03 (batch C SelfPin<T>) + P2 H50-COM-09/10:
 *   1. H50-COM-10 (src/misc.cpp): CoRegisterInitializeSpy + tt_com_thread_exit / LdrShutdownThread
 *      with consecutive SEH-throwing IInitializeSpy::Release() callbacks and re-entrant spy
 *      registration, verifying chained-SEH re-arming releases every remaining spy with zero skips/leaks.
 *   2. H50-UNI-03 (batch C tt::SelfPin<T>): smoke tests exercising migrated SelfPin paths in
 *      dwrite / dwrite_fallback / dwrite_fontset, wmi, d2d1_effect, mf_ext_asf, mfdxgi, ieframe.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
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

/* ---- VEH + setjmp harness for guest SEH unwind tests ---- */
#define EXC_H50_SPY 0xE050C010u
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h50_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H50_SPY) return EXCEPTION_CONTINUE_SEARCH;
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

/* ---- 1. H50-COM-10: CoRegisterInitializeSpy + chained-SEH tt_com_thread_exit ---- */
static const GUID kIID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IInitializeSpy =
    { 0x00000034, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef HRESULT (WINAPI *pfn_CoRegisterInitializeSpy)(IUnknown *, ULARGE_INTEGER *);
typedef void (WINAPI *pfn_LdrShutdownThread)(void);
static pfn_CoRegisterInitializeSpy g_pRegSpy = NULL;
static pfn_LdrShutdownThread g_pLdrShutThr = NULL;

typedef struct TestSpy TestSpy;
typedef struct TestSpyVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(TestSpy *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(TestSpy *);
    ULONG   (STDMETHODCALLTYPE *Release)(TestSpy *);
    HRESULT (STDMETHODCALLTYPE *PreInitialize)(TestSpy *, DWORD, DWORD);
    HRESULT (STDMETHODCALLTYPE *PostInitialize)(TestSpy *, HRESULT, DWORD, DWORD);
    HRESULT (STDMETHODCALLTYPE *PreUninitialize)(TestSpy *, DWORD);
    HRESULT (STDMETHODCALLTYPE *PostUninitialize)(TestSpy *, DWORD);
} TestSpyVtbl;

struct TestSpy {
    const TestSpyVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    volatile LONG pre_init;
    volatile LONG post_uninit;
    int throw_on_release;
    TestSpy *reentrant_spy;
};

static HRESULT STDMETHODCALLTYPE spy_qi(TestSpy *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_IInitializeSpy)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE spy_addref(TestSpy *s)
{
    return (ULONG)InterlockedIncrement(&s->refs);
}

static ULONG STDMETHODCALLTYPE spy_release(TestSpy *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    InterlockedIncrement(&s->release_calls);
    if (s->reentrant_spy && g_pRegSpy) {
        TestSpy *extra = s->reentrant_spy;
        s->reentrant_spy = NULL;
        ULARGE_INTEGER c = { { 0, 0 } };
        g_pRegSpy((IUnknown *)extra, &c);
    }
    if (s->throw_on_release) {
        RaiseException(EXC_H50_SPY, 0, 0, NULL);
    }
    return (ULONG)r;
}

static HRESULT STDMETHODCALLTYPE spy_pre_init(TestSpy *s, DWORD m, DWORD cur)
{
    (void)m; (void)cur;
    InterlockedIncrement(&s->pre_init);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE spy_post_init(TestSpy *s, HRESULT hr, DWORD m, DWORD cur)
{
    (void)s; (void)m; (void)cur;
    return hr;
}

static HRESULT STDMETHODCALLTYPE spy_pre_uninit(TestSpy *s, DWORD cur)
{
    (void)s; (void)cur;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE spy_post_uninit(TestSpy *s, DWORD cur)
{
    (void)cur;
    InterlockedIncrement(&s->post_uninit);
    return S_OK;
}

static const TestSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release,
    spy_pre_init, spy_post_init, spy_pre_uninit, spy_post_uninit
};

static void spy_init(TestSpy *s, int throw_rel, TestSpy *reent)
{
    memset(s, 0, sizeof(*s));
    s->lpVtbl = &g_spy_vtbl;
    s->refs = 1;
    s->throw_on_release = throw_rel;
    s->reentrant_spy = reent;
}

typedef struct {
    TestSpy s1, s2, s3, s4;
    int caught;
} SpyThreadArgs;

static DWORD WINAPI spy_seh_worker(void *param)
{
    SpyThreadArgs *a = (SpyThreadArgs *)param;
    /* S1 (normal), S2 (throws on exit), S3 (registers S4 + throws on exit): LIFO is S3 -> S4 -> S2 -> S1 */
    spy_init(&a->s1, 0, NULL);
    spy_init(&a->s2, 0, NULL);
    spy_init(&a->s4, 0, NULL);
    spy_init(&a->s3, 0, NULL);

    ULARGE_INTEGER c1 = { { 0, 0 } }, c2 = { { 0, 0 } }, c3 = { { 0, 0 } };
    HRESULT hr1 = g_pRegSpy((IUnknown *)&a->s1, &c1);
    HRESULT hr2 = g_pRegSpy((IUnknown *)&a->s2, &c2);
    HRESULT hr3 = g_pRegSpy((IUnknown *)&a->s3, &c3);
    CHECK(hr1 == S_OK && hr2 == S_OK && hr3 == S_OK,
          "CoRegisterInitializeSpy failed: 0x%08lx 0x%08lx 0x%08lx",
          (unsigned long)hr1, (unsigned long)hr2, (unsigned long)hr3);

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", (unsigned long)hr);
    CoUninitialize();
    CHECK(a->s1.pre_init >= 1 && a->s2.pre_init >= 1 && a->s3.pre_init >= 1,
          "spy PreInitialize missing: %ld %ld %ld",
          (long)a->s1.pre_init, (long)a->s2.pre_init, (long)a->s3.pre_init);
    CHECK(a->s1.post_uninit >= 1 && a->s2.post_uninit >= 1 && a->s3.post_uninit >= 1,
          "spy PostUninitialize missing: %ld %ld %ld",
          (long)a->s1.post_uninit, (long)a->s2.post_uninit, (long)a->s3.post_uninit);

    /* Reset counters & arm throw/re-entry for tt_com_thread_exit drain */
    a->s1.release_calls = a->s2.release_calls = a->s3.release_calls = a->s4.release_calls = 0;
    a->s2.throw_on_release = 1;
    a->s3.throw_on_release = 1;
    a->s3.reentrant_spy = &a->s4;

    /* Drop caller's own refs so init_spies holds the sole remaining ref on each spy */
    InterlockedDecrement(&a->s1.refs);
    InterlockedDecrement(&a->s2.refs);
    InterlockedDecrement(&a->s3.refs);
    InterlockedDecrement(&a->s4.refs);

    RUN_CATCH(a->caught, {
        g_pLdrShutThr();
    });
    return 0;
}

static DWORD WINAPI spy_normal_exit_worker(void *param)
{
    TestSpy *s = (TestSpy *)param;
    spy_init(s, 0, NULL);
    ULARGE_INTEGER c = { { 0, 0 } };
    if (g_pRegSpy((IUnknown *)s, &c) == S_OK) {
        InterlockedDecrement(&s->refs); /* sole ref owned by init_spies */
    }
    return 0;
}

static void test_init_spy_thread_exit(void)
{
    HMODULE ole = LoadLibraryW(L"ole32.dll");
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    g_pRegSpy = ole ? (pfn_CoRegisterInitializeSpy)(void *)GetProcAddress(ole, "CoRegisterInitializeSpy") : NULL;
    g_pLdrShutThr = nt ? (pfn_LdrShutdownThread)(void *)GetProcAddress(nt, "LdrShutdownThread") : NULL;
    CHECK(g_pRegSpy != NULL && g_pLdrShutThr != NULL, "CoRegisterInitializeSpy/LdrShutdownThread lookup failed");
    if (!g_pRegSpy || !g_pLdrShutThr) return;

    SpyThreadArgs *a = (SpyThreadArgs *)calloc(1, sizeof(*a));
    CHECK(a != NULL, "calloc SpyThreadArgs");
    if (!a) return;

    HANDLE h = CreateThread(NULL, 0, spy_seh_worker, a, 0, NULL);
    CHECK(h != NULL, "CreateThread spy_seh_worker");
    if (h) {
        CHECK(WaitForSingleObject(h, 10000) == WAIT_OBJECT_0, "spy_seh_worker timed out");
        CloseHandle(h);
    }

    CHECK(a->caught == 1, "expected SEH catch from throwing IInitializeSpy::Release, got %d", a->caught);
    CHECK(a->s3.release_calls == 1 && a->s3.refs == 0,
          "s3 release_calls=%ld refs=%ld", (long)a->s3.release_calls, (long)a->s3.refs);
    CHECK(a->s4.release_calls == 1 && a->s4.refs == 0,
          "s4 (re-entrantly registered before throw) release_calls=%ld refs=%ld",
          (long)a->s4.release_calls, (long)a->s4.refs);
    CHECK(a->s2.release_calls == 1 && a->s2.refs == 0,
          "s2 (chained-SEH after s3 throw) release_calls=%ld refs=%ld",
          (long)a->s2.release_calls, (long)a->s2.refs);
    CHECK(a->s1.release_calls == 1 && a->s1.refs == 0,
          "s1 (chained-SEH after s2 throw) release_calls=%ld refs=%ld",
          (long)a->s1.release_calls, (long)a->s1.refs);
    free(a);

    /* Also verify normal thread exit drains unrevoked spies cleanly */
    TestSpy norm;
    HANDLE h2 = CreateThread(NULL, 0, spy_normal_exit_worker, &norm, 0, NULL);
    CHECK(h2 != NULL, "CreateThread spy_normal_exit_worker");
    if (h2) {
        CHECK(WaitForSingleObject(h2, 10000) == WAIT_OBJECT_0, "spy_normal_exit_worker timed out");
        CloseHandle(h2);
    }
    CHECK(norm.release_calls == 1 && norm.refs == 0,
          "normal exit spy release_calls=%ld refs=%ld", (long)norm.release_calls, (long)norm.refs);
}

/* ---- 2. H50-UNI-03 smoke: dwrite / dwrite_fallback / dwrite_fontset ---- */
static const GUID kIID_IDWriteFactory3 =
    { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
static const GUID kIID_IDWriteTextAnalysisSource =
    { 0x688e1a58, 0x5094, 0x47c8, { 0xad, 0xc8, 0xfb, 0xce, 0xa6, 0x0a, 0xe9, 0x2b } };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetTextAtPosition)(void *, UINT32, const WCHAR **, UINT32 *);
    HRESULT (STDMETHODCALLTYPE *GetTextBeforePosition)(void *, UINT32, const WCHAR **, UINT32 *);
    UINT32  (STDMETHODCALLTYPE *GetParagraphReadingDirection)(void *);
    HRESULT (STDMETHODCALLTYPE *GetLocaleName)(void *, UINT32, UINT32 *, const WCHAR **);
    HRESULT (STDMETHODCALLTYPE *GetNumberSubstitution)(void *, UINT32, UINT32 *, IUnknown **);
} DwTextSrcVtbl;

typedef struct {
    const DwTextSrcVtbl *lpVtbl;
    const WCHAR *text;
    UINT32 len;
} DwTextSrc;

static HRESULT STDMETHODCALLTYPE dw_src_qi(void *p, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &kIID_IUnknown) || IsEqualGUID(r, &kIID_IDWriteTextAnalysisSource)) { *o = p; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dw_src_ar(void *p) { (void)p; return 1; }
static HRESULT STDMETHODCALLTYPE dw_src_at(void *p, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    DwTextSrc *s = (DwTextSrc *)p;
    if (pos >= s->len) { *t = NULL; *n = 0; }
    else { *t = s->text + pos; *n = s->len - pos; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE dw_src_bef(void *p, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    DwTextSrc *s = (DwTextSrc *)p;
    if (pos == 0 || pos > s->len) { *t = NULL; *n = 0; }
    else { *t = s->text; *n = pos; }
    return S_OK;
}
static UINT32 STDMETHODCALLTYPE dw_src_dir(void *p) { (void)p; return 0; }
static HRESULT STDMETHODCALLTYPE dw_src_loc(void *p, UINT32 pos, UINT32 *n, const WCHAR **loc)
{
    DwTextSrc *s = (DwTextSrc *)p;
    *n = pos < s->len ? s->len - pos : 0;
    *loc = L"en-US";
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE dw_src_num(void *p, UINT32 pos, UINT32 *n, IUnknown **sub)
{
    DwTextSrc *s = (DwTextSrc *)p;
    *n = pos < s->len ? s->len - pos : 0;
    *sub = NULL;
    return S_OK;
}
static const DwTextSrcVtbl g_dw_src_vtbl = {
    dw_src_qi, dw_src_ar, dw_src_ar, dw_src_at, dw_src_bef, dw_src_dir, dw_src_loc, dw_src_num
};

static void test_dwrite_selfpin_smoke(void)
{
    HMODULE dw = LoadLibraryW(L"dwrite.dll");
    typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(UINT32, REFIID, IUnknown **);
    pfn_DWriteCreateFactory pCreate = dw ? (pfn_DWriteCreateFactory)(void *)GetProcAddress(dw, "DWriteCreateFactory") : NULL;
    CHECK(pCreate != NULL, "DWriteCreateFactory lookup failed");
    if (!pCreate) return;

    IUnknown *fac = NULL;
    HRESULT hr = pCreate(0 /* DWRITE_FACTORY_TYPE_SHARED */, &kIID_IDWriteFactory3, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory(IDWriteFactory3) hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    void **vt = *(void ***)fac;
    /* IDWriteFactory2::GetSystemFontFallback is slot 26; IDWriteFactory3::GetSystemFontSet is slot 35. */
    typedef HRESULT (WINAPI *pfn_GetSysFallback)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *pfn_GetSysFontSet)(IUnknown *, IUnknown **);
    IUnknown *fb = NULL;
    hr = ((pfn_GetSysFallback)vt[26])(fac, &fb);
    CHECK(SUCCEEDED(hr) && fb != NULL, "GetSystemFontFallback hr=0x%08lx", (unsigned long)hr);
    if (fb) {
        /* IDWriteFontFallback::MapCharacters is slot 3 (exercises SelfPin<FontFallback>) */
        typedef HRESULT (WINAPI *pfn_MapChars)(IUnknown *, void *, UINT32, UINT32, IUnknown *, const WCHAR *,
                                               UINT32, UINT32, UINT32, UINT32 *, IUnknown **, float *);
        void **fbvt = *(void ***)fb;
        DwTextSrc src = { &g_dw_src_vtbl, L"Hello", 5 };
        UINT32 mapped = 0;
        IUnknown *font = NULL;
        float scale = 0.0f;
        hr = ((pfn_MapChars)fbvt[3])(fb, &src, 0, 5, NULL, L"Segoe UI", 400, 0, 5, &mapped, &font, &scale);
        CHECK(SUCCEEDED(hr) && mapped > 0, "MapCharacters hr=0x%08lx mapped=%u", (unsigned long)hr, (unsigned)mapped);
        if (font) font->lpVtbl->Release(font);
        fb->lpVtbl->Release(fb);
    }

    IUnknown *fset = NULL;
    hr = ((pfn_GetSysFontSet)vt[35])(fac, &fset);
    CHECK(SUCCEEDED(hr) && fset != NULL, "GetSystemFontSet hr=0x%08lx", (unsigned long)hr);
    if (fset) {
        /* IDWriteFontSet::GetFontCount is slot 3, GetFontFaceReference is slot 4 (exercises dwrite_fontset SelfPin) */
        typedef UINT32 (WINAPI *pfn_GetCnt)(IUnknown *);
        typedef HRESULT (WINAPI *pfn_GetRef)(IUnknown *, UINT32, IUnknown **);
        void **fsvt = *(void ***)fset;
        UINT32 cnt = ((pfn_GetCnt)fsvt[3])(fset);
        CHECK(cnt > 0, "GetFontCount got %u", (unsigned)cnt);
        if (cnt > 0) {
            IUnknown *ref = NULL;
            hr = ((pfn_GetRef)fsvt[4])(fset, 0, &ref);
            CHECK(SUCCEEDED(hr) && ref != NULL, "GetFontFaceReference(0) hr=0x%08lx", (unsigned long)hr);
            if (ref) {
                /* IDWriteFontFaceReference::CreateFontFace is slot 3 (exercises SelfPin<FontFaceReference>) */
                typedef HRESULT (WINAPI *pfn_CreateFF)(IUnknown *, IUnknown **);
                void **rvt = *(void ***)ref;
                IUnknown *ff = NULL;
                hr = ((pfn_CreateFF)rvt[3])(ref, &ff);
                CHECK(SUCCEEDED(hr) && ff != NULL, "CreateFontFace hr=0x%08lx", (unsigned long)hr);
                if (ff) ff->lpVtbl->Release(ff);
                ref->lpVtbl->Release(ref);
            }
        }
        fset->lpVtbl->Release(fset);
    }

    fac->lpVtbl->Release(fac);
}

/* ---- 3. H50-UNI-03 smoke: WMI, D2D1 effect, MF ASF / DXGI, IEFrame ---- */
static const GUID kCLSID_WbemContext =
    { 0x674b6698, 0xee92, 0x11d0, { 0xad, 0x71, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
static const GUID kIID_IWbemContext =
    { 0x44aca674, 0xe8fc, 0x11d0, { 0xa0, 0x7c, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };
static const GUID kIID_ID2D1Factory1 =
    { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kCLSID_D2D1ColorMatrix =
    { 0x921f03d6, 0x641c, 0x47df, { 0x85, 0x2d, 0xb4, 0xbb, 0x61, 0x53, 0xae, 0x11 } };
static const GUID kCLSID_WebBrowser =
    { 0x8856f961, 0x340a, 0x11d0, { 0xa9, 0x6b, 0x00, 0xc0, 0x4f, 0xd7, 0x05, 0xa2 } };
static const GUID kIID_IWebBrowser2 =
    { 0xd30c1661, 0xcdaf, 0x11d0, { 0x8a, 0x3e, 0x00, 0xc0, 0x4f, 0xc9, 0xe2, 0x6e } };

static void test_com_selfpin_smoke(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx(MTA) hr=0x%08lx", (unsigned long)hr);

    /* WMI Context (SelfPin<Context>) */
    IUnknown *ctx = NULL;
    hr = CoCreateInstance(&kCLSID_WbemContext, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemContext, (void **)&ctx);
    CHECK(SUCCEEDED(hr) && ctx != NULL, "CoCreateInstance(WbemContext) hr=0x%08lx", (unsigned long)hr);
    if (ctx) {
        /* IWbemContext::SetValue is slot 8, GetValue is slot 9 */
        typedef HRESULT (WINAPI *pfn_SetVal)(IUnknown *, LPCWSTR, LONG, VARIANT *);
        typedef HRESULT (WINAPI *pfn_GetVal)(IUnknown *, LPCWSTR, LONG, VARIANT *);
        void **vt = *(void ***)ctx;
        VARIANT vin, vout;
        VariantInit(&vin);
        VariantInit(&vout);
        vin.vt = VT_I4;
        vin.lVal = 42;
        hr = ((pfn_SetVal)vt[8])(ctx, L"Key", 0, &vin);
        CHECK(SUCCEEDED(hr), "IWbemContext::SetValue hr=0x%08lx", (unsigned long)hr);
        hr = ((pfn_GetVal)vt[9])(ctx, L"Key", 0, &vout);
        CHECK(SUCCEEDED(hr) && vout.vt == VT_I4 && vout.lVal == 42,
              "IWbemContext::GetValue hr=0x%08lx vt=%u val=%ld",
              (unsigned long)hr, (unsigned)vout.vt, (long)vout.lVal);
        VariantClear(&vout);
        ctx->lpVtbl->Release(ctx);
    }

    /* D2D1 effect factory (d2d1_effect.cpp SelfPin<tt::IUnknown>) */
    HMODULE d2d = LoadLibraryW(L"d2d1.dll");
    typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(UINT32, REFIID, const void *, void **);
    pfn_D2D1CreateFactory pD2D = d2d ? (pfn_D2D1CreateFactory)(void *)GetProcAddress(d2d, "D2D1CreateFactory") : NULL;
    CHECK(pD2D != NULL, "D2D1CreateFactory lookup");
    if (pD2D) {
        IUnknown *d2df = NULL;
        hr = pD2D(0 /* SINGLE_THREADED */, &kIID_ID2D1Factory1, NULL, (void **)&d2df);
        CHECK(SUCCEEDED(hr) && d2df != NULL, "D2D1CreateFactory(ID2D1Factory1) hr=0x%08lx", (unsigned long)hr);
        if (d2df) {
            /* ID2D1Factory1::GetEffectProperties is slot 26 */
            typedef HRESULT (WINAPI *pfn_GetEffProps)(IUnknown *, REFIID, IUnknown **);
            void **vt = *(void ***)d2df;
            IUnknown *props = NULL;
            hr = ((pfn_GetEffProps)vt[26])(d2df, &kCLSID_D2D1ColorMatrix, &props);
            CHECK(SUCCEEDED(hr) && props != NULL, "GetEffectProperties hr=0x%08lx", (unsigned long)hr);
            if (props) props->lpVtbl->Release(props);
            d2df->lpVtbl->Release(d2df);
        }
    }

    /* MF ASF profile & DXGI device manager (mf_ext_asf.cpp & mfdxgi.cpp SelfPin) */
    HMODULE mfp = LoadLibraryW(L"mfplat.dll");
    HMODULE mf = LoadLibraryW(L"mf.dll");
    typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
    typedef HRESULT (WINAPI *pfn_MFCreateDXGIDevMgr)(UINT *, IUnknown **);
    typedef HRESULT (WINAPI *pfn_MFCreateASFProfile)(IUnknown **);
    pfn_MFStartup pStart = mfp ? (pfn_MFStartup)(void *)GetProcAddress(mfp, "MFStartup") : NULL;
    pfn_MFShutdown pShut = mfp ? (pfn_MFShutdown)(void *)GetProcAddress(mfp, "MFShutdown") : NULL;
    pfn_MFCreateDXGIDevMgr pDevMgr = mfp ? (pfn_MFCreateDXGIDevMgr)(void *)GetProcAddress(mfp, "MFCreateDXGIDeviceManager") : NULL;
    pfn_MFCreateASFProfile pAsfProf = mf ? (pfn_MFCreateASFProfile)(void *)GetProcAddress(mf, "MFCreateASFProfile") : NULL;
    if (pStart) {
        hr = pStart(0x00020070u /* MF_VERSION */, 0);
        CHECK(SUCCEEDED(hr), "MFStartup hr=0x%08lx", (unsigned long)hr);
        if (pDevMgr) {
            UINT tok = 0;
            IUnknown *mgr = NULL;
            hr = pDevMgr(&tok, &mgr);
            CHECK(SUCCEEDED(hr) && mgr != NULL, "MFCreateDXGIDeviceManager hr=0x%08lx", (unsigned long)hr);
            if (mgr) mgr->lpVtbl->Release(mgr);
        }
        if (pAsfProf) {
            IUnknown *prof = NULL;
            hr = pAsfProf(&prof);
            CHECK(SUCCEEDED(hr) && prof != NULL, "MFCreateASFProfile hr=0x%08lx", (unsigned long)hr);
            if (prof) prof->lpVtbl->Release(prof);
        }
        if (pShut) pShut();
    }

    /* IEFrame WebBrowser (ieframe_webbrowser.cpp tt::SelfPin<InnerUnk>) */
    IUnknown *wb = NULL;
    hr = CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &kIID_IWebBrowser2, (void **)&wb);
    CHECK(SUCCEEDED(hr) && wb != NULL, "CoCreateInstance(WebBrowser) hr=0x%08lx", (unsigned long)hr);
    if (wb) {
        /* IWebBrowser2::Navigate is slot 11 (uses SelfPin<InnerUnk>), Stop is slot 14 */
        typedef HRESULT (WINAPI *pfn_Navigate)(IUnknown *, BSTR, VARIANT *, VARIANT *, VARIANT *, VARIANT *);
        typedef HRESULT (WINAPI *pfn_Stop)(IUnknown *);
        void **vt = *(void ***)wb;
        BSTR url = SysAllocString(L"about:blank");
        hr = ((pfn_Navigate)vt[11])(wb, url, NULL, NULL, NULL, NULL);
        SysFreeString(url);
        CHECK(SUCCEEDED(hr), "IWebBrowser2::Navigate(about:blank) hr=0x%08lx", (unsigned long)hr);
        hr = ((pfn_Stop)vt[14])(wb);
        CHECK(SUCCEEDED(hr), "IWebBrowser2::Stop hr=0x%08lx", (unsigned long)hr);
        wb->lpVtbl->Release(wb);
    }

    CoUninitialize();
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h50_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    test_init_spy_thread_exit();
    test_dwrite_selfpin_smoke();
    test_com_selfpin_smoke();

    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "FAILED: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H50_P1_UNI3_C_COM9_1440 OK (%d checks)\n", g_pass);
    return 0;
}

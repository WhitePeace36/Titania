/*
 * Focused regression test for Bug Hunt 33 P1 H33-UNIFY-01:
 *   - Fault-safe out-of-line QueryInterface probing (tt_com_qi_begin/publish/check) across:
 *       1. tt::Com::qi        (include/com.h) — including WIC classes migrated off PinCom
 *       2. tt::AggCom         (include/com.h) — non-aggregated QueryInterface/qi,
 *                             aggregated InnerUnk::QueryInterface, and tt::finish_agg
 *       3. tt::LiveCom::qi    (src/util/live_com.h) — ole32_storage Stream & DWrite NumberSubst
 *   - Verifies NULL, RO, NOACCESS, and page-straddling ppvObject & riid pointers:
 *       * Zero host SIGSEGV / crash
 *       * Exact E_POINTER / E_NOINTERFACE / S_OK parity and *out == NULL on bad/bogus riid
 *       * RO memory and RW half of straddling RW->RO pointer left unmodified
 *       * Zero refcount leaks across failed RO/NOACCESS QI attempts
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
static int g_checks;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const GUID kIID_Bogus =
    { 0x33144001, 0xaaaa, 0x4bbb, { 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 } };
static const CLSID kCLSID_WICImagingFactory =
    { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const IID kIID_IWICImagingFactory =
    { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const IID kIID_IWICStream =
    { 0x135ff860, 0x22b7, 0x4ddf, { 0xb0, 0xf6, 0x21, 0x8f, 0x4f, 0x29, 0x9a, 0x43 } };
static const IID kIID_IWICPalette =
    { 0x00000040, 0xa8f2, 0x4877, { 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94 } };
static const IID kIID_IWICBitmap =
    { 0x00000121, 0xa8f2, 0x4877, { 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94 } };
static const CLSID kCLSID_MemoryAllocator =
    { 0x1e651cc0, 0xb199, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const IID kIID_IMemAllocator =
    { 0x56a8689c, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const IID kIID_IDWriteFactory =
    { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const IID kIID_IDWriteNumberSubstitution =
    { 0x14885cc9, 0xbab0, 0x4f90, { 0xb6, 0xed, 0x5c, 0x36, 0x6a, 0x2c, 0xd0, 0x3d } };

static BYTE *g_rw_ro;      /* 2 pages: [0..4095] RW, [4096..8191] RO */
static BYTE *g_ro_na;      /* 2 pages: [0..4095] RO, [4096..8191] NOACCESS */
static void *g_ro;
static void *g_na;
static void **g_straddle_out;   /* pointer straddling RW -> RO */
static const GUID *g_straddle_iid; /* GUID straddling RO -> NOACCESS */

static void init_pages(void)
{
    DWORD old = 0;
    g_rw_ro = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_ro_na = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_rw_ro != NULL && g_ro_na != NULL, "VirtualAlloc guard page pairs");
    if (!g_rw_ro || !g_ro_na) exit(1);

    memset(g_rw_ro, 0xA5, 8192);
    CHECK(VirtualProtect(g_rw_ro + 4096, 4096, PAGE_READONLY, &old), "VirtualProtect RO half");
    memset(g_ro_na, 0x5A, 4096);
    CHECK(VirtualProtect(g_ro_na, 4096, PAGE_READONLY, &old), "VirtualProtect RO first page");
    CHECK(VirtualProtect(g_ro_na + 4096, 4096, PAGE_NOACCESS, &old), "VirtualProtect NOACCESS second page");

    g_ro = g_rw_ro + 4096;
    g_na = g_ro_na + 4096;
    g_straddle_out = (void **)(g_rw_ro + 4096 - (sizeof(void *) / 2));
    g_straddle_iid = (const GUID *)(g_ro_na + 4096 - 8);
}

/* Probe the full bad/NULL/RO/NOACCESS/straddle QI matrix and assert refcount is unchanged. */
static void exercise_qi_matrix(const char *tag, IUnknown *unk, const GUID *valid_iid, int check_refcount, HRESULT bad_iid_hr)
{
    ULONG base_ref = 0;
    if (check_refcount) {
        IUnknown_AddRef(unk);
        base_ref = IUnknown_Release(unk);
        CHECK(base_ref >= 1, "%s: initial refcount=%lu", tag, (unsigned long)base_ref);
    }

    /* 1. Bad ppvObject with valid IID (both IID_IUnknown and specific IID) */
    const GUID *iids[2] = { &IID_IUnknown, valid_iid };
    for (int k = 0; k < 2; k++) {
        const GUID *id = iids[k];
        if (!id) continue;
        CHECK(IUnknown_QueryInterface(unk, id, NULL) == E_POINTER, "%s[%d]: QI(NULL out)", tag, k);
        CHECK(IUnknown_QueryInterface(unk, id, (void **)g_ro) == E_POINTER, "%s[%d]: QI(RO out)", tag, k);
        CHECK(IUnknown_QueryInterface(unk, id, (void **)g_na) == E_POINTER, "%s[%d]: QI(NOACCESS out)", tag, k);
        CHECK(IUnknown_QueryInterface(unk, id, (void **)(uintptr_t)0x10) == E_POINTER, "%s[%d]: QI(unmapped out)", tag, k);
        CHECK(IUnknown_QueryInterface(unk, id, (void **)(uintptr_t)(~(uintptr_t)0 - 1)) == E_POINTER, "%s[%d]: QI(wrap out)", tag, k);

        memset(g_rw_ro + 4096 - sizeof(void *), 0xA5, sizeof(void *));
        CHECK(IUnknown_QueryInterface(unk, id, g_straddle_out) == E_POINTER, "%s[%d]: QI(straddle RW->RO out)", tag, k);
        CHECK(g_rw_ro[4096 - (sizeof(void *) / 2)] == 0xA5, "%s[%d]: RW half untouched on straddle fault", tag, k);
        CHECK(((const BYTE *)g_ro)[0] == 0xA5, "%s[%d]: RO page untouched", tag, k);
    }

    /* 2. Bad riid with valid ppvObject: must return bad_iid_hr and zero *out */
    void *out = (void *)(uintptr_t)0xdeadbeef;
    CHECK(IUnknown_QueryInterface(unk, NULL, &out) == bad_iid_hr && out == NULL, "%s: QI(NULL iid)", tag);

    out = (void *)(uintptr_t)0xdeadbeef;
    CHECK(IUnknown_QueryInterface(unk, (REFIID)g_na, &out) == bad_iid_hr && out == NULL, "%s: QI(NOACCESS iid)", tag);

    out = (void *)(uintptr_t)0xdeadbeef;
    CHECK(IUnknown_QueryInterface(unk, (REFIID)(uintptr_t)0x10, &out) == bad_iid_hr && out == NULL, "%s: QI(unmapped iid)", tag);

    out = (void *)(uintptr_t)0xdeadbeef;
    CHECK(IUnknown_QueryInterface(unk, (REFIID)(uintptr_t)(~(uintptr_t)0 - 4), &out) == bad_iid_hr && out == NULL, "%s: QI(wrap iid)", tag);

    out = (void *)(uintptr_t)0xdeadbeef;
    CHECK(IUnknown_QueryInterface(unk, g_straddle_iid, &out) == bad_iid_hr && out == NULL, "%s: QI(straddle RO->NOACCESS iid)", tag);

    /* 3. Valid riid that is not supported: E_NOINTERFACE and *out == NULL */
    out = (void *)(uintptr_t)0xdeadbeef;
    CHECK(IUnknown_QueryInterface(unk, &kIID_Bogus, &out) == E_NOINTERFACE && out == NULL, "%s: QI(bogus iid)", tag);

    /* 4. Valid QI succeeds and refcount matches base_ref (zero leaks from failed calls) */
    out = NULL;
    HRESULT hr = IUnknown_QueryInterface(unk, valid_iid ? valid_iid : &IID_IUnknown, &out);
    CHECK(hr == S_OK && out != NULL, "%s: valid QI hr=%#lx", tag, (unsigned long)hr);
    if (out) {
        ULONG after = IUnknown_Release((IUnknown *)out);
        if (check_refcount) {
            CHECK(after == base_ref, "%s: refcount leak check got=%lu expected=%lu",
                  tag, (unsigned long)after, (unsigned long)base_ref);
        }
    }
}

/* ---- 1. tt::Com::qi + WIC PinCom -> tt::Com deduplication ---- */
static void test_com_and_wic(void)
{
    /* BindCtx (tt::Com in com_runtime.cpp) */
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=%#lx", (unsigned long)hr);
    if (bc) {
        exercise_qi_matrix("BindCtx(tt::Com)", (IUnknown *)bc, &IID_IBindCtx, 1, E_POINTER);
        IBindCtx_Release(bc);
    }

    /* WIC Factory, Stream, Palette, Bitmap (src/wic.cpp migrated from PinCom to tt::Com) */
    IWICImagingFactory *fac = NULL;
    hr = CoCreateInstance(&kCLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                          &kIID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance WICImagingFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    exercise_qi_matrix("WICFactory(tt::Com)", (IUnknown *)fac, &kIID_IWICImagingFactory, 1, E_INVALIDARG);

    IWICStream *ws = NULL;
    hr = IWICImagingFactory_CreateStream(fac, &ws);
    CHECK(hr == S_OK && ws != NULL, "WIC CreateStream hr=%#lx", (unsigned long)hr);
    if (ws) {
        exercise_qi_matrix("WICStream(tt::Com)", (IUnknown *)ws, &kIID_IWICStream, 1, E_POINTER);
        IWICStream_Release(ws);
    }

    IWICPalette *pal = NULL;
    hr = IWICImagingFactory_CreatePalette(fac, &pal);
    CHECK(hr == S_OK && pal != NULL, "WIC CreatePalette hr=%#lx", (unsigned long)hr);
    if (pal) {
        exercise_qi_matrix("WICPalette(tt::Com)", (IUnknown *)pal, &kIID_IWICPalette, 1, E_POINTER);
        IWICPalette_Release(pal);
    }

    IWICBitmap *bmp = NULL;
    hr = IWICImagingFactory_CreateBitmap(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp);
    CHECK(hr == S_OK && bmp != NULL, "WIC CreateBitmap hr=%#lx", (unsigned long)hr);
    if (bmp) {
        exercise_qi_matrix("WICBitmap(tt::Com)", (IUnknown *)bmp, &kIID_IWICBitmap, 1, E_INVALIDARG);
        IWICBitmap_Release(bmp);
    }

    IWICImagingFactory_Release(fac);
}

/* ---- 2. tt::AggCom (non-aggregated QI/qi, InnerUnk::QueryInterface, finish_agg) ---- */
typedef struct TestOuter {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG addrefs;
    LONG releases;
} TestOuter;

static HRESULT STDMETHODCALLTYPE outer_qi(IUnknown *s, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    *p = NULL;
    if (r && IsEqualIID(r, &IID_IUnknown)) {
        InterlockedIncrement(&((TestOuter *)s)->refs);
        *p = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE outer_addref(IUnknown *s)
{
    TestOuter *o = (TestOuter *)s;
    InterlockedIncrement(&o->addrefs);
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG STDMETHODCALLTYPE outer_release(IUnknown *s)
{
    TestOuter *o = (TestOuter *)s;
    InterlockedIncrement(&o->releases);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static const IUnknownVtbl g_outer_vtbl = { outer_qi, outer_addref, outer_release };

static void test_aggcom(void)
{
    /* 2a. Non-aggregated AggCom (CLSID_MemoryAllocator -> Allocator : tt::AggCom) */
    IUnknown *alloc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IUnknown, (void **)&alloc);
    CHECK(hr == S_OK && alloc != NULL, "CoCreateInstance MemoryAllocator non-agg hr=%#lx", (unsigned long)hr);
    if (alloc) {
        exercise_qi_matrix("AggCom-nonagg(MemoryAllocator)", alloc, &kIID_IMemAllocator, 1, E_POINTER);
        IUnknown_Release(alloc);
    }

    /* 2b. Aggregated AggCom -> InnerUnk::QueryInterface (IUnknown & inner_qi -> AggCom::qi) */
    TestOuter outer = { &g_outer_vtbl, 1, 0, 0 };
    IUnknown *inner = NULL;
    hr = CoCreateInstance(&kCLSID_MemoryAllocator, (IUnknown *)&outer, CLSCTX_INPROC_SERVER,
                          &IID_IUnknown, (void **)&inner);
    CHECK(hr == S_OK && inner != NULL, "CoCreateInstance MemoryAllocator agg hr=%#lx", (unsigned long)hr);
    if (inner) {
        /* Test InnerUnk::QueryInterface for IID_IUnknown (checks inner refcount) */
        exercise_qi_matrix("AggCom-InnerUnk(IUnknown)", inner, &IID_IUnknown, 1, E_POINTER);

        /* Test InnerUnk::QueryInterface -> inner_qi -> AggCom::qi for IMemAllocator (outer refcount) */
        LONG ar_before = outer.addrefs;
        CHECK(IUnknown_QueryInterface(inner, &kIID_IMemAllocator, NULL) == E_POINTER, "InnerUnk->inner_qi(NULL out)");
        CHECK(IUnknown_QueryInterface(inner, &kIID_IMemAllocator, (void **)g_ro) == E_POINTER, "InnerUnk->inner_qi(RO out)");
        CHECK(IUnknown_QueryInterface(inner, &kIID_IMemAllocator, (void **)g_na) == E_POINTER, "InnerUnk->inner_qi(NOACCESS out)");
        CHECK(IUnknown_QueryInterface(inner, &kIID_IMemAllocator, g_straddle_out) == E_POINTER, "InnerUnk->inner_qi(straddle out)");
        CHECK(outer.addrefs == ar_before, "AggCom::qi failed bad-out must not AddRef outer (%ld vs %ld)",
              outer.addrefs, ar_before);

        void *mem_alloc = NULL;
        hr = IUnknown_QueryInterface(inner, &kIID_IMemAllocator, &mem_alloc);
        CHECK(hr == S_OK && mem_alloc != NULL && outer.addrefs == ar_before + 1,
              "InnerUnk->inner_qi(IMemAllocator) valid hr=%#lx addrefs=%ld", (unsigned long)hr, outer.addrefs);
        if (mem_alloc) IUnknown_Release((IUnknown *)mem_alloc);
        CHECK(outer.refs == 1, "Outer refcount balanced (%ld)", outer.refs);

        IUnknown_Release(inner);
    }

    /* 2c. tt::finish_agg direct fault tests via IClassFactory::CreateInstance */
    IClassFactory *cf = NULL;
    hr = CoGetClassObject(&kCLSID_MemoryAllocator, CLSCTX_INPROC_SERVER, NULL,
                          &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "CoGetClassObject MemoryAllocator hr=%#lx", (unsigned long)hr);
    if (cf) {
        void *out = (void *)(uintptr_t)0xdeadbeef;
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)g_ro) == E_POINTER,
              "finish_agg non-agg RO out");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)g_na) == E_POINTER,
              "finish_agg non-agg NOACCESS out");
        CHECK(IClassFactory_CreateInstance(cf, NULL, (REFIID)g_na, &out) == E_POINTER && out == NULL,
              "finish_agg non-agg NOACCESS iid");

        out = (void *)(uintptr_t)0xdeadbeef;
        CHECK(IClassFactory_CreateInstance(cf, (IUnknown *)&outer, &IID_IUnknown, (void **)g_ro) == E_POINTER,
              "finish_agg agg RO out");
        CHECK(IClassFactory_CreateInstance(cf, (IUnknown *)&outer, &IID_IUnknown, g_straddle_out) == E_POINTER,
              "finish_agg agg straddle out");
        CHECK(IClassFactory_CreateInstance(cf, (IUnknown *)&outer, (REFIID)g_na, &out) == E_POINTER && out == NULL,
              "finish_agg agg NOACCESS iid");
        out = (void *)(uintptr_t)0xdeadbeef;
        CHECK(IClassFactory_CreateInstance(cf, (IUnknown *)&outer, g_straddle_iid, &out) == E_POINTER && out == NULL,
              "finish_agg agg straddle iid");

        IClassFactory_Release(cf);
    }
}

/* ---- 3. tt::LiveCom::qi (ole32_storage Stream & DWrite NumberSubst) ---- */
typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(UINT, REFIID, IUnknown **);

typedef struct DWriteFactoryVtblMin {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *pad[19]; /* slots 3..21 */
    HRESULT (WINAPI *CreateNumberSubstitution)(void *, UINT, const WCHAR *, BOOL, IUnknown **); /* slot 22 */
} DWriteFactoryVtblMin;

static void test_livecom(void)
{
    /* 3a. ole32_storage.cpp Stream : tt::LiveCom<Stream, IStream> */
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(NULL,
                                  STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE,
                                  0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=%#lx", (unsigned long)hr);
    if (stg) {
        IStream *stm = NULL;
        static const WCHAR kName[] = { 'S', '1', 0 };
        hr = IStorage_CreateStream(stg, kName, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(hr == S_OK && stm != NULL, "IStorage::CreateStream hr=%#lx", (unsigned long)hr);
        if (stm) {
            exercise_qi_matrix("StorageStream(tt::LiveCom)", (IUnknown *)stm, &IID_IStream, 1, E_POINTER);
            IStream_Release(stm);
        }
        IStorage_Release(stg);
    }

    /* 3b. dwrite_text.cpp NumberSubst : tt::LiveCom<NumberSubst, IDWriteNumberSubstitution> */
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibraryA(dwrite.dll)");
    if (hdw) {
        pfn_DWriteCreateFactory pCreate = (pfn_DWriteCreateFactory)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
        CHECK(pCreate != NULL, "GetProcAddress(DWriteCreateFactory)");
        if (pCreate) {
            IUnknown *dwf = NULL;
            hr = pCreate(0 /* DWRITE_FACTORY_TYPE_SHARED */, &kIID_IDWriteFactory, &dwf);
            CHECK(hr == S_OK && dwf != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
            if (dwf) {
                const DWriteFactoryVtblMin *vt = *(const DWriteFactoryVtblMin **)dwf;
                IUnknown *ns = NULL;
                static const WCHAR kLoc[] = { 'e', 'n', '-', 'U', 'S', 0 };
                hr = vt->CreateNumberSubstitution(dwf, 0, kLoc, FALSE, &ns);
                CHECK(hr == S_OK && ns != NULL, "CreateNumberSubstitution hr=%#lx", (unsigned long)hr);
                if (ns) {
                    exercise_qi_matrix("DWriteNumberSubst(tt::LiveCom)", ns, &kIID_IDWriteNumberSubstitution, 1, E_POINTER);
                    IUnknown_Release(ns);
                }
                IUnknown_Release(dwf);
            }
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    init_pages();
    test_com_and_wic();
    test_aggcom();
    test_livecom();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H33_P1_COM_UNIFY_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H33_P1_COM_UNIFY_1440 OK (%d checks)\n", g_checks);
    return 0;
}

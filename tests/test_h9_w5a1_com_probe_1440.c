/*
 * test_h9_w5a1_com_probe_1440.c — Regression test for H9C-12 Part 1:
 * Verifies tt_probe_com_iface + tt::AppCall on guest COM interface parameters
 * across COM runtime, OLE storage, OLE Automation typelib, OLE drag-drop,
 * DirectShow AsyncReader, and Media Foundation (ASF, Sinks, Reader, Writer,
 * MFT, DXGI, Engine, Play, Source).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct { void **vtbl; LONG refs; LONG calls; } FakeCom;

static HRESULT STDMETHODCALLTYPE fake_qi(void *self, const GUID *iid, void **out)
{
    (void)self; (void)iid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fake_addref(void *self)
{
    FakeCom *f = (FakeCom *)self;
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG STDMETHODCALLTYPE fake_release(void *self)
{
    FakeCom *f = (FakeCom *)self;
    return (ULONG)InterlockedDecrement(&f->refs);
}
static HRESULT STDMETHODCALLTYPE fake_method(void *self)
{
    FakeCom *f = (FakeCom *)self;
    InterlockedIncrement(&f->calls);
    return E_FAIL;
}

typedef struct {
    BYTE *base;
    FakeCom obj;
} GuardedIface;

static void init_guarded(GuardedIface *g, size_t nslots, int null_slot)
{
    g->base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g->base) { fprintf(stderr, "VirtualAlloc failed\n"); exit(2); }
    DWORD old = 0;
    if (!VirtualProtect(g->base + 4096, 4096, PAGE_NOACCESS, &old)) {
        fprintf(stderr, "VirtualProtect failed\n"); exit(2);
    }
    void **vtbl = (void **)(g->base + 4096) - nslots;
    for (size_t i = 0; i < nslots; i++) {
        if (i == 0) vtbl[i] = (void *)fake_qi;
        else if (i == 1) vtbl[i] = (void *)fake_addref;
        else if (i == 2) vtbl[i] = (void *)fake_release;
        else vtbl[i] = (void *)fake_method;
    }
    if (null_slot >= 0 && (size_t)null_slot < nslots) vtbl[null_slot] = NULL;
    g->obj.vtbl = vtbl;
    g->obj.refs = 1;
    g->obj.calls = 0;
}

static void free_guarded(GuardedIface *g)
{
    if (g->base) { VirtualFree(g->base, 0, MEM_RELEASE); g->base = NULL; }
}

static void *g_noaccess;

typedef HRESULT (STDMETHODCALLTYPE *FnQI)(void *, const GUID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *FnAddRef)(void *);
typedef ULONG   (STDMETHODCALLTYPE *FnRelease)(void *);

#define VT(o, idx, ty) ((ty)(((void ***) (o))[0][(idx)]))

static void rel(void *o) { if (o) VT(o, 2, FnRelease)(o); }

/* ---- GUIDs ---- */
static const GUID IID_IUnknown_      = { 0x00000000,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID CLSID_Dummy_       = { 0x1440A001,0x5555,0x4444,{0x88,0x01,0x02,0x03,0x04,0x05,0x06,0x07} };
static const GUID CLSID_AsyncReader_ = { 0xE436EBB5,0x524F,0x11CE,{0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70} };
static const GUID IID_IBaseFilter_   = { 0x56A86895,0x0AD4,0x11CE,{0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70} };
static const GUID IID_IFileSource_   = { 0x56A868A6,0x0AD4,0x11CE,{0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70} };
static const GUID IID_IAsyncReader_  = { 0x56A868AA,0x0AD4,0x11CE,{0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70} };
static const GUID CLSID_VPMFT_       = { 0x88753B26,0x5B24,0x49BD,{0xB2,0xE7,0x0C,0x44,0x5C,0x78,0xC9,0x82} };
static const GUID IID_IMFTransform_  = { 0xBF94C121,0x5B05,0x4E6F,{0x80,0x00,0xBA,0x59,0x89,0x61,0x41,0x4D} };
static const GUID CLSID_MFEngFac_    = { 0xB44392DA,0x499B,0x446B,{0xA4,0xCB,0x00,0x5F,0xEA,0xD0,0xE6,0xD5} };
static const GUID IID_IMFEngFac_     = { 0x4D645ACE,0x26AA,0x4688,{0x9B,0xE1,0xDF,0x35,0x16,0x99,0x0B,0x93} };
static const GUID IID_ID3D11Tex2D_   = { 0x6F15AAF2,0xD208,0x4E89,{0x9A,0xB4,0x48,0x95,0x35,0xD3,0x4F,0x9C} };
static const GUID CLSID_DragHelper_  = { 0x4657278A,0x411B,0x11D2,{0x83,0x9A,0x00,0xC0,0x4F,0xD9,0x18,0xD0} };
static const GUID IID_IDragSrcHlp_   = { 0xDE5BF786,0x477A,0x11D2,{0x83,0x9D,0x00,0xC0,0x4F,0xD9,0x18,0xD0} };
static const GUID MEDIATYPE_Stream_  = { 0xE436EB83,0x524F,0x11CE,{0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70} };
static const GUID FORMAT_Wave_       = { 0x05589F81,0xC356,0x11CE,{0xBF,0x01,0x00,0xAA,0x00,0x55,0x59,0x5A} };
static const GUID MF_CAT_VDEC_       = { 0xD6C02D4B,0x6833,0x45B4,{0x97,0x1A,0x05,0xA4,0xB0,0x4B,0xAB,0x91} };
static const GUID IID_IMF2DBuf2_     = { 0x33AE5EA6,0x4316,0x436F,{0x8D,0xDD,0xD7,0x3D,0x22,0xF8,0x29,0xEC} };

static void test_com_runtime(HMODULE ole32, HMODULE oleaut32)
{
    typedef HRESULT (WINAPI *pCreateBindCtx)(DWORD, void **);
    typedef HRESULT (WINAPI *pCoRegCls)(const GUID *, void *, DWORD, DWORD, DWORD *);
    typedef HRESULT (WINAPI *pRegActive)(void *, const GUID *, DWORD, DWORD *);
    pCreateBindCtx fn_cbc = (pCreateBindCtx)GetProcAddress(ole32, "CreateBindCtx");
    pCoRegCls fn_regcls = (pCoRegCls)GetProcAddress(ole32, "CoRegisterClassObject");
    pRegActive fn_regact = (pRegActive)GetProcAddress(oleaut32, "RegisterActiveObject");

    GuardedIface trunc2, null_ar;
    init_guarded(&trunc2, 2, -1);
    init_guarded(&null_ar, 3, 1);

    DWORD cookie = 0;
    HRESULT hr = fn_regcls(&CLSID_Dummy_, g_noaccess, 1 /* CLSCTX_INPROC_SERVER */, 1, &cookie);
    CHECK(hr == E_INVALIDARG, "CoRegisterClassObject(noaccess) hr=0x%08lx", (unsigned long)hr);
    hr = fn_regcls(&CLSID_Dummy_, &trunc2.obj, 1, 1, &cookie);
    CHECK(hr == E_INVALIDARG, "CoRegisterClassObject(trunc2) hr=0x%08lx", (unsigned long)hr);
    hr = fn_regcls(&CLSID_Dummy_, &null_ar.obj, 1, 1, &cookie);
    CHECK(hr == E_INVALIDARG, "CoRegisterClassObject(null_ar) hr=0x%08lx", (unsigned long)hr);

    hr = fn_regact(g_noaccess, &CLSID_Dummy_, 0, &cookie);
    CHECK(hr == E_INVALIDARG, "RegisterActiveObject(noaccess) hr=0x%08lx", (unsigned long)hr);
    hr = fn_regact(&trunc2.obj, &CLSID_Dummy_, 0, &cookie);
    CHECK(hr == E_INVALIDARG, "RegisterActiveObject(trunc2) hr=0x%08lx", (unsigned long)hr);

    void *bc = NULL;
    hr = fn_cbc(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=0x%08lx", (unsigned long)hr);
    if (bc) {
        typedef HRESULT (STDMETHODCALLTYPE *FnRegBound)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *FnRegParam)(void *, WCHAR *, void *);
        hr = VT(bc, 3, FnRegBound)(bc, NULL);
        CHECK(hr == S_OK, "RegisterObjectBound(NULL) hr=0x%08lx", (unsigned long)hr);
        hr = VT(bc, 3, FnRegBound)(bc, g_noaccess);
        CHECK(hr == E_INVALIDARG, "RegisterObjectBound(noaccess) hr=0x%08lx", (unsigned long)hr);
        hr = VT(bc, 3, FnRegBound)(bc, &trunc2.obj);
        CHECK(hr == E_INVALIDARG, "RegisterObjectBound(trunc2) hr=0x%08lx", (unsigned long)hr);
        hr = VT(bc, 3, FnRegBound)(bc, &null_ar.obj);
        CHECK(hr == E_INVALIDARG, "RegisterObjectBound(null_ar) hr=0x%08lx", (unsigned long)hr);

        WCHAR k[] = L"k";
        hr = VT(bc, 9, FnRegParam)(bc, k, g_noaccess);
        CHECK(hr == E_INVALIDARG, "RegisterObjectParam(noaccess) hr=0x%08lx", (unsigned long)hr);
        hr = VT(bc, 9, FnRegParam)(bc, k, &trunc2.obj);
        CHECK(hr == E_INVALIDARG, "RegisterObjectParam(trunc2) hr=0x%08lx", (unsigned long)hr);
        rel(bc);
    }

    free_guarded(&trunc2);
    free_guarded(&null_ar);
}

static void test_ole_storage(HMODULE ole32)
{
    typedef HRESULT (WINAPI *pStgIsILB)(void *);
    typedef HRESULT (WINAPI *pStgOpen)(const WCHAR *, void *, DWORD, void *, DWORD, void **);
    typedef HRESULT (WINAPI *pStgCreateILB)(void *, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *pStgOpenILB)(void *, void *, DWORD, void *, DWORD, void **);
    typedef HRESULT (WINAPI *pStgCreateDoc)(const WCHAR *, DWORD, DWORD, void **);
    pStgIsILB fn_is_ilb = (pStgIsILB)GetProcAddress(ole32, "StgIsStorageILockBytes");
    pStgOpen fn_open = (pStgOpen)GetProcAddress(ole32, "StgOpenStorage");
    pStgCreateILB fn_create_ilb = (pStgCreateILB)GetProcAddress(ole32, "StgCreateDocfileOnILockBytes");
    pStgOpenILB fn_open_ilb = (pStgOpenILB)GetProcAddress(ole32, "StgOpenStorageOnILockBytes");
    pStgCreateDoc fn_create_doc = (pStgCreateDoc)GetProcAddress(ole32, "StgCreateDocfile");

    const HRESULT STG_E_INVALIDPOINTER_ = (HRESULT)0x80030009;
    GuardedIface trunc3, trunc5;
    init_guarded(&trunc3, 3, -1);
    init_guarded(&trunc5, 5, -1);

    HRESULT hr = fn_is_ilb(&trunc3.obj);
    CHECK(hr == STG_E_INVALIDPOINTER_, "StgIsStorageILockBytes(trunc3) hr=0x%08lx", (unsigned long)hr);

    void *stg = NULL;
    hr = fn_open(NULL, &trunc3.obj, 0x10 /* STGM_SHARE_EXCLUSIVE */, NULL, 0, &stg);
    CHECK(hr == STG_E_INVALIDPOINTER_, "StgOpenStorage(priority=trunc3) hr=0x%08lx", (unsigned long)hr);

    hr = fn_create_ilb(&trunc3.obj, 0x1012 /* CREATE|RW|EXCL */, 0, &stg);
    CHECK(hr == STG_E_INVALIDPOINTER_, "StgCreateDocfileOnILockBytes(trunc3) hr=0x%08lx", (unsigned long)hr);

    hr = fn_open_ilb(&trunc3.obj, NULL, 0x10, NULL, 0, &stg);
    CHECK(hr == STG_E_INVALIDPOINTER_, "StgOpenStorageOnILockBytes(trunc3) hr=0x%08lx", (unsigned long)hr);

    /* IStream::CopyTo with truncated 5-slot dst (missing Seek slot 5) */
    hr = fn_create_doc(NULL, 0x1012 | 0x04000000 /* DELETEONRELEASE */, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile(temp) hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        typedef HRESULT (STDMETHODCALLTYPE *FnCreateStm)(void *, const WCHAR *, DWORD, DWORD, DWORD, void **);
        typedef HRESULT (STDMETHODCALLTYPE *FnCopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
        void *stm = NULL;
        hr = VT(stg, 3, FnCreateStm)(stg, L"S", 0x1012, 0, 0, &stm);
        CHECK(hr == S_OK && stm != NULL, "CreateStream hr=0x%08lx", (unsigned long)hr);
        if (stm) {
            ULARGE_INTEGER n; n.QuadPart = 16;
            ULARGE_INTEGER rd = {0}, wr = {0};
            hr = VT(stm, 7, FnCopyTo)(stm, &trunc5.obj, n, &rd, &wr);
            CHECK(hr == STG_E_INVALIDPOINTER_, "Stream::CopyTo(trunc5) hr=0x%08lx", (unsigned long)hr);
            rel(stm);
        }
        rel(stg);
    }

    free_guarded(&trunc3);
    free_guarded(&trunc5);
}

static void test_oleaut_typelib(HMODULE oleaut32)
{
    typedef HRESULT (WINAPI *pDispGetIDs)(void *, WCHAR **, UINT, LONG *);
    typedef HRESULT (WINAPI *pDispInvoke)(void *, void *, LONG, WORD, void *, void *, void *, UINT *);
    typedef HRESULT (WINAPI *pCreateStdDisp)(void *, void *, void *, void **);
    typedef HRESULT (WINAPI *pRegTL)(void *, const WCHAR *, const WCHAR *);
    pDispGetIDs fn_ids = (pDispGetIDs)GetProcAddress(oleaut32, "DispGetIDsOfNames");
    pDispInvoke fn_inv = (pDispInvoke)GetProcAddress(oleaut32, "DispInvoke");
    pCreateStdDisp fn_csd = (pCreateStdDisp)GetProcAddress(oleaut32, "CreateStdDispatch");
    pRegTL fn_rtl = (pRegTL)GetProcAddress(oleaut32, "RegisterTypeLib");

    GuardedIface trunc3;
    init_guarded(&trunc3, 3, -1);

    WCHAR *nm = L"Foo";
    LONG dispid = 0;
    HRESULT hr = fn_ids(&trunc3.obj, &nm, 1, &dispid);
    CHECK(hr == E_INVALIDARG, "DispGetIDsOfNames(trunc3) hr=0x%08lx", (unsigned long)hr);

    int dummy_self = 0;
    hr = fn_inv(&dummy_self, &trunc3.obj, 1, 1, NULL, NULL, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "DispInvoke(trunc3) hr=0x%08lx", (unsigned long)hr);

    void *out = NULL;
    hr = fn_csd(NULL, &dummy_self, &trunc3.obj, &out);
    CHECK(hr == E_INVALIDARG, "CreateStdDispatch(trunc3) hr=0x%08lx", (unsigned long)hr);

    hr = fn_rtl(&trunc3.obj, L"C:\\nonexistent_1440.tlb", NULL);
    CHECK(hr == E_INVALIDARG, "RegisterTypeLib(trunc3) hr=0x%08lx", (unsigned long)hr);

    free_guarded(&trunc3);
}

static void test_oledrag(HMODULE ole32)
{
    typedef HRESULT (WINAPI *pRegDD)(HWND, void *);
    typedef HRESULT (WINAPI *pDoDD)(void *, void *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *pCoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    pRegDD fn_reg = (pRegDD)GetProcAddress(ole32, "RegisterDragDrop");
    pDoDD fn_do = (pDoDD)GetProcAddress(ole32, "DoDragDrop");
    pCoCreate fn_cci = (pCoCreate)GetProcAddress(ole32, "CoCreateInstance");

    GuardedIface trunc2, trunc3, trunc4;
    init_guarded(&trunc2, 2, -1);
    init_guarded(&trunc3, 3, -1);
    init_guarded(&trunc4, 4, -1);

    HWND w = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    if (w) {
        HRESULT hr = fn_reg(w, &trunc2.obj);
        CHECK(hr == E_INVALIDARG, "RegisterDragDrop(trunc2) hr=0x%08lx", (unsigned long)hr);
        hr = fn_reg(w, g_noaccess);
        CHECK(hr == E_INVALIDARG, "RegisterDragDrop(noaccess) hr=0x%08lx", (unsigned long)hr);
        DestroyWindow(w);
    }

    DWORD eff = 0;
    HRESULT hr = fn_do(&trunc3.obj, &trunc4.obj, 1, &eff);
    CHECK(hr == E_INVALIDARG, "DoDragDrop(trunc3/trunc4) hr=0x%08lx", (unsigned long)hr);

    void *dh = NULL;
    hr = fn_cci(&CLSID_DragHelper_, NULL, 1, &IID_IDragSrcHlp_, &dh);
    if (SUCCEEDED(hr) && dh) {
        typedef struct { SIZE sz; POINT off; HBITMAP bmp; COLORREF key; } SHDRAGIMAGE_t;
        typedef HRESULT (STDMETHODCALLTYPE *FnInitBmp)(void *, SHDRAGIMAGE_t *, void *);
        HBITMAP bmp = CreateBitmap(4, 4, 1, 32, NULL);
        if (bmp) {
            SHDRAGIMAGE_t img = { { 4, 4 }, { 0, 0 }, bmp, 0 };
            hr = VT(dh, 3, FnInitBmp)(dh, &img, g_noaccess);
            CHECK(hr == E_INVALIDARG, "DragHelper::InitializeFromBitmap(noaccess) hr=0x%08lx", (unsigned long)hr);
            DeleteObject(bmp);
        }
        rel(dh);
    }

    free_guarded(&trunc2);
    free_guarded(&trunc3);
    free_guarded(&trunc4);
}

static void test_dshow_source(HMODULE ole32)
{
    typedef HRESULT (WINAPI *pCoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    pCoCreate fn_cci = (pCoCreate)GetProcAddress(ole32, "CoCreateInstance");

    void *flt = NULL;
    HRESULT hr = fn_cci(&CLSID_AsyncReader_, NULL, 1, &IID_IBaseFilter_, &flt);
    CHECK(hr == S_OK && flt != NULL, "CoCreateInstance(AsyncReader) hr=0x%08lx", (unsigned long)hr);
    if (!flt) return;

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h9a", 0, tmp_file);
    HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0; BYTE buf[64] = {0};
        WriteFile(hf, buf, sizeof buf, &w, NULL);
        CloseHandle(hf);
    }

    void *fs = NULL;
    hr = VT(flt, 0, FnQI)(flt, &IID_IFileSource_, &fs);
    CHECK(hr == S_OK && fs != NULL, "QI(IFileSourceFilter) hr=0x%08lx", (unsigned long)hr);
    if (fs) {
        typedef HRESULT (STDMETHODCALLTYPE *FnLoad)(void *, const WCHAR *, const void *);
        hr = VT(fs, 3, FnLoad)(fs, tmp_file, NULL);
        CHECK(hr == S_OK, "FileSource::Load hr=0x%08lx", (unsigned long)hr);
        rel(fs);
    }

    typedef HRESULT (STDMETHODCALLTYPE *FnEnumPins)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *FnNextPin)(void *, ULONG, void **, ULONG *);
    void *ep = NULL;
    if (SUCCEEDED(VT(flt, 10, FnEnumPins)(flt, &ep)) && ep) {
        void *pin = NULL; ULONG got = 0;
        if (VT(ep, 3, FnNextPin)(ep, 1, &pin, &got) == S_OK && pin) {
            GuardedIface trunc3;
            init_guarded(&trunc3, 3, -1);

            struct { GUID major, sub; BOOL fixed, comp; ULONG sz; GUID fmt; void *unk; ULONG cbfmt; BYTE *pbfmt; } mt;
            memset(&mt, 0, sizeof mt);
            mt.major = MEDIATYPE_Stream_;
            mt.fmt = FORMAT_Wave_;
            typedef HRESULT (STDMETHODCALLTYPE *FnConnect)(void *, void *, const void *);
            hr = VT(pin, 3, FnConnect)(pin, &trunc3.obj, &mt);
            CHECK(hr == E_POINTER || hr == E_INVALIDARG, "AsyncPin::Connect(trunc3) hr=0x%08lx", (unsigned long)hr);

            void *ar = NULL;
            if (SUCCEEDED(VT(pin, 0, FnQI)(pin, &IID_IAsyncReader_, &ar)) && ar) {
                typedef HRESULT (STDMETHODCALLTYPE *FnSyncReadAligned)(void *, void *);
                hr = VT(ar, 6, FnSyncReadAligned)(ar, &trunc3.obj);
                CHECK(hr == E_INVALIDARG || hr == E_POINTER, "AsyncReader::SyncReadAligned(trunc3) hr=0x%08lx", (unsigned long)hr);
                rel(ar);
            }
            free_guarded(&trunc3);
            rel(pin);
        }
        rel(ep);
    }
    rel(flt);
    DeleteFileW(tmp_file);
}

static void test_mf(HMODULE ole32)
{
    HMODULE mfplat = LoadLibraryW(L"mfplat.dll");
    HMODULE mf = LoadLibraryW(L"mf.dll");
    HMODULE mfrw = LoadLibraryW(L"mfreadwrite.dll");
    HMODULE mfplay = LoadLibraryW(L"mfplay.dll");
    CHECK(mfplat && mf && mfrw && mfplay, "load MF DLLs");
    if (!mfplat || !mf || !mfrw || !mfplay) return;

    typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown)(void);
    ((pMFStartup)GetProcAddress(mfplat, "MFStartup"))(0x00020070u, 0);

    GuardedIface trunc3, trunc2, trunc9, trunc10, trunc12, trunc16, trunc42;
    init_guarded(&trunc3, 3, -1);
    init_guarded(&trunc2, 2, -1);
    init_guarded(&trunc9, 9, -1);
    init_guarded(&trunc10, 10, -1);
    init_guarded(&trunc12, 12, -1);
    init_guarded(&trunc16, 16, -1);
    init_guarded(&trunc42, 42, -1);

    /* 1. mf_ext_asf.cpp */
    typedef HRESULT (WINAPI *pCreateCI)(void **);
    typedef HRESULT (WINAPI *pCreateIdx)(void **);
    typedef HRESULT (WINAPI *pProfFromPD)(void *, void **);
    pCreateCI fn_ci = (pCreateCI)GetProcAddress(mf, "MFCreateASFContentInfo");
    pCreateIdx fn_idx = (pCreateIdx)GetProcAddress(mf, "MFCreateASFIndexer");
    pProfFromPD fn_pfpd = (pProfFromPD)GetProcAddress(mf, "MFCreateASFProfileFromPresentationDescriptor");

    void *ci = NULL;
    if (fn_ci && SUCCEEDED(fn_ci(&ci)) && ci) {
        typedef HRESULT (STDMETHODCALLTYPE *FnGetHdrSz)(void *, void *, ULONGLONG *);
        typedef HRESULT (STDMETHODCALLTYPE *FnParseHdr)(void *, void *, ULONGLONG);
        typedef HRESULT (STDMETHODCALLTYPE *FnGenHdr)(void *, void *, DWORD *);
        ULONGLONG qsz = 0; DWORD dsz = 0;
        HRESULT hr = VT(ci, 3, FnGetHdrSz)(ci, &trunc3.obj, &qsz);
        CHECK(hr == E_INVALIDARG, "ASFContentInfo::GetHeaderSize(trunc3) hr=0x%08lx", (unsigned long)hr);
        hr = VT(ci, 4, FnParseHdr)(ci, &trunc3.obj, 0);
        CHECK(hr == E_INVALIDARG, "ASFContentInfo::ParseHeader(trunc3) hr=0x%08lx", (unsigned long)hr);
        hr = VT(ci, 5, FnGenHdr)(ci, &trunc3.obj, &dsz);
        CHECK(hr == E_INVALIDARG || hr == (HRESULT)0xC00D36B6 /* MF_E_NOT_INITIALIZED */,
              "ASFContentInfo::GenerateHeader(trunc3) hr=0x%08lx", (unsigned long)hr);
        rel(ci);
    }
    void *ix = NULL;
    if (fn_idx && SUCCEEDED(fn_idx(&ix)) && ix) {
        typedef HRESULT (STDMETHODCALLTYPE *FnGetCompIdx)(void *, void *, ULONGLONG);
        HRESULT hr = VT(ix, 15, FnGetCompIdx)(ix, &trunc3.obj, 0);
        CHECK(hr == E_INVALIDARG, "ASFIndexer::GetCompletedIndex(trunc3) hr=0x%08lx", (unsigned long)hr);
        rel(ix);
    }
    if (fn_pfpd) {
        void *prof = NULL;
        HRESULT hr = fn_pfpd(&trunc3.obj, &prof);
        CHECK(hr == E_INVALIDARG, "MFCreateASFProfileFromPD(trunc3) hr=0x%08lx", (unsigned long)hr);
    }

    /* 2. mfsinks.cpp */
    typedef HRESULT (WINAPI *pCreateAR)(void *, void **);
    pCreateAR fn_ar = (pCreateAR)GetProcAddress(mf, "MFCreateAudioRenderer");
    void *sink = NULL;
    if (fn_ar && SUCCEEDED(fn_ar(NULL, &sink)) && sink) {
        typedef HRESULT (STDMETHODCALLTYPE *FnSetClk)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *FnGetSS)(void *, DWORD, void **);
        typedef HRESULT (STDMETHODCALLTYPE *FnProcSmp)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *FnShut)(void *);
        HRESULT hr = VT(sink, 9, FnSetClk)(sink, &trunc3.obj);
        CHECK(hr == E_INVALIDARG, "AudioRenderer::SetPresentationClock(trunc3) hr=0x%08lx", (unsigned long)hr);
        void *ss = NULL;
        if (SUCCEEDED(VT(sink, 7, FnGetSS)(sink, 0, &ss)) && ss) {
            hr = VT(ss, 10, FnProcSmp)(ss, &trunc3.obj);
            CHECK(hr == E_INVALIDARG, "StreamSink::ProcessSample(trunc3) hr=0x%08lx", (unsigned long)hr);
            /* Pin H9C-12 review #2: 42-slot IMFSample lacks slot 45 GetTotalLength */
            hr = VT(ss, 10, FnProcSmp)(ss, &trunc42.obj);
            CHECK(hr == E_INVALIDARG, "StreamSink::ProcessSample(trunc42) hr=0x%08lx", (unsigned long)hr);
            rel(ss);
        }
        VT(sink, 11, FnShut)(sink);
        rel(sink);
    }
    typedef HRESULT (WINAPI *pCreateMP4)(void *, void *, void *, void **);
    pCreateMP4 fn_mp4 = (pCreateMP4)GetProcAddress(mf, "MFCreateMPEG4MediaSink");
    if (fn_mp4) {
        void *ms = NULL;
        HRESULT hr = fn_mp4(&trunc16.obj, NULL, NULL, &ms);
        CHECK(hr == E_INVALIDARG && ms == NULL, "MFCreateMPEG4MediaSink(bs=trunc16) hr=0x%08lx", (unsigned long)hr);
        hr = fn_mp4(&trunc16.obj, &trunc10.obj, NULL, &ms);
        CHECK(hr == E_INVALIDARG && ms == NULL, "MFCreateMPEG4MediaSink(video=trunc10) hr=0x%08lx", (unsigned long)hr);
    }

    /* 2b. mfreader.cpp: 12-slot IMFMediaSource lacks slot 12 Shutdown (review #1) */
    typedef HRESULT (WINAPI *pCreateSRFromMS)(void *, void *, void **);
    pCreateSRFromMS fn_srms = (pCreateSRFromMS)GetProcAddress(mfrw, "MFCreateSourceReaderFromMediaSource");
    if (fn_srms) {
        void *sr = NULL;
        HRESULT hr = fn_srms(&trunc12.obj, NULL, &sr);
        CHECK(hr == E_INVALIDARG && sr == NULL, "MFCreateSourceReaderFromMediaSource(trunc12) hr=0x%08lx", (unsigned long)hr);
    }

    /* 2c. mfsource.cpp: MFCreateStreamDescriptor with 10-slot IMFMediaType (review #4b) */
    typedef HRESULT (WINAPI *pCreateSD)(DWORD, DWORD, void **, void **);
    pCreateSD fn_sd = (pCreateSD)GetProcAddress(mfplat, "MFCreateStreamDescriptor");
    if (fn_sd) {
        void *mt_arr[1] = { &trunc10.obj };
        void *sd = NULL;
        HRESULT hr = fn_sd(0, 1, mt_arr, &sd);
        CHECK(hr == E_INVALIDARG && sd == NULL, "MFCreateStreamDescriptor(trunc10) hr=0x%08lx", (unsigned long)hr);
    }

    /* 3. mfwriter.cpp */
    typedef HRESULT (WINAPI *pCreateSW)(const WCHAR *, void *, void *, void **);
    pCreateSW fn_sw = (pCreateSW)GetProcAddress(mfrw, "MFCreateSinkWriterFromURL");
    if (fn_sw) {
        void *w = NULL;
        HRESULT hr = fn_sw(L"C:\\test_1440.mp4", NULL, &trunc3.obj, &w);
        CHECK(hr == E_INVALIDARG, "MFCreateSinkWriterFromURL(attrs=trunc3) hr=0x%08lx", (unsigned long)hr);
        hr = fn_sw(NULL, &trunc16.obj, NULL, &w);
        CHECK(hr == E_INVALIDARG, "MFCreateSinkWriterFromURL(bs=trunc16) hr=0x%08lx", (unsigned long)hr);
    }
    typedef HRESULT (WINAPI *pCreateSWMS)(void *, void *, void **);
    pCreateSWMS fn_swms = (pCreateSWMS)GetProcAddress(mfrw, "MFCreateSinkWriterFromMediaSink");
    if (fn_swms) {
        void *w = NULL;
        HRESULT hr = fn_swms(&trunc9.obj, NULL, &w);
        CHECK(hr == E_INVALIDARG && w == NULL, "MFCreateSinkWriterFromMediaSink(trunc9) hr=0x%08lx", (unsigned long)hr);
    }

    /* 4. mftransform.cpp */
    typedef HRESULT (WINAPI *pCoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    pCoCreate fn_cci = (pCoCreate)GetProcAddress(ole32, "CoCreateInstance");
    void *mft = NULL;
    if (fn_cci && SUCCEEDED(fn_cci(&CLSID_VPMFT_, NULL, 1, &IID_IMFTransform_, &mft)) && mft) {
        typedef HRESULT (STDMETHODCALLTYPE *FnSetIn)(void *, DWORD, void *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *FnProcIn)(void *, DWORD, void *, DWORD);
        HRESULT hr = VT(mft, 15, FnSetIn)(mft, 0, &trunc3.obj, 0);
        CHECK(hr == E_INVALIDARG, "MFT::SetInputType(trunc3) hr=0x%08lx", (unsigned long)hr);
        hr = VT(mft, 24, FnProcIn)(mft, 0, &trunc3.obj, 0);
        CHECK(hr == E_INVALIDARG, "MFT::ProcessInput(trunc3) hr=0x%08lx", (unsigned long)hr);
        rel(mft);
    }
    typedef HRESULT (WINAPI *pMFTRegLoc)(void *, const GUID *, const WCHAR *, UINT32, UINT32, const void *, UINT32, const void *);
    pMFTRegLoc fn_mftreg = (pMFTRegLoc)GetProcAddress(mfplat, "MFTRegisterLocal");
    if (fn_mftreg) {
        HRESULT hr = fn_mftreg(&trunc2.obj, &MF_CAT_VDEC_, L"x", 0, 0, NULL, 0, NULL);
        CHECK(hr == E_INVALIDARG || hr == E_POINTER, "MFTRegisterLocal(trunc2) hr=0x%08lx", (unsigned long)hr);
    }

    /* 5. mfdxgi.cpp */
    typedef HRESULT (WINAPI *pCreateDXGI)(const GUID *, void *, UINT, BOOL, void **);
    pCreateDXGI fn_dxgi = (pCreateDXGI)GetProcAddress(mfplat, "MFCreateDXGISurfaceBuffer");
    if (fn_dxgi) {
        void *buf = NULL;
        HRESULT hr = fn_dxgi(&IID_ID3D11Tex2D_, &trunc2.obj, 0, FALSE, &buf);
        CHECK(hr == E_INVALIDARG, "MFCreateDXGISurfaceBuffer(trunc2) hr=0x%08lx", (unsigned long)hr);
    }

    /* 6. mfengine.cpp */
    void *ef = NULL;
    if (fn_cci && SUCCEEDED(fn_cci(&CLSID_MFEngFac_, NULL, 1, &IID_IMFEngFac_, &ef)) && ef) {
        typedef HRESULT (STDMETHODCALLTYPE *FnCreateEng)(void *, DWORD, void *, void **);
        void *eng = NULL;
        HRESULT hr = VT(ef, 3, FnCreateEng)(ef, 0, &trunc3.obj, &eng);
        CHECK(hr == E_INVALIDARG, "MediaEngineFactory::CreateInstance(trunc3) hr=0x%08lx", (unsigned long)hr);
        rel(ef);
    }

    /* 7. mfplay.cpp */
    typedef HRESULT (WINAPI *pCreateMP)(const WCHAR *, BOOL, DWORD, void *, HWND, void **);
    pCreateMP fn_mp = (pCreateMP)GetProcAddress(mfplay, "MFPCreateMediaPlayer");
    if (fn_mp) {
        void *mp = NULL;
        HRESULT hr = fn_mp(NULL, FALSE, 0, &trunc3.obj, NULL, &mp);
        CHECK(hr == E_INVALIDARG, "MFPCreateMediaPlayer(cb=trunc3) hr=0x%08lx", (unsigned long)hr);

        hr = fn_mp(NULL, FALSE, 0, NULL, NULL, &mp);
        CHECK(hr == S_OK && mp != NULL, "MFPCreateMediaPlayer(NULL cb) hr=0x%08lx", (unsigned long)hr);
        if (mp) {
            typedef HRESULT (STDMETHODCALLTYPE *FnInsEff)(void *, void *, BOOL);
            typedef HRESULT (STDMETHODCALLTYPE *FnMPShut)(void *);
            hr = VT(mp, 35, FnInsEff)(mp, &trunc2.obj, TRUE);
            CHECK(hr == E_INVALIDARG, "MFPlay::InsertEffect(trunc2) hr=0x%08lx", (unsigned long)hr);
            VT(mp, 38, FnMPShut)(mp);
            rel(mp);
        }
    }

    ((pMFShutdown)GetProcAddress(mfplat, "MFShutdown"))();
    free_guarded(&trunc42);
    free_guarded(&trunc16);
    free_guarded(&trunc12);
    free_guarded(&trunc10);
    free_guarded(&trunc9);
    free_guarded(&trunc3);
    free_guarded(&trunc2);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (!g_noaccess) { fprintf(stderr, "VirtualAlloc noaccess failed\n"); return 2; }

    HMODULE ole32 = LoadLibraryW(L"ole32.dll");
    HMODULE oleaut32 = LoadLibraryW(L"oleaut32.dll");
    typedef HRESULT (WINAPI *pOleInit)(void *);
    typedef void (WINAPI *pOleUninit)(void);
    ((pOleInit)GetProcAddress(ole32, "OleInitialize"))(NULL);

    test_com_runtime(ole32, oleaut32);
    test_ole_storage(ole32);
    test_oleaut_typelib(oleaut32);
    test_oledrag(ole32);
    test_dshow_source(ole32);
    test_mf(ole32);

    ((pOleUninit)GetProcAddress(ole32, "OleUninitialize"))();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TOTAL FAILURES: %d\n", g_fails);
        return 1;
    }
    printf("TEST_H9_W5A1_COM_PROBE_1440 OK\n");
    return 0;
}

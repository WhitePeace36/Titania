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
static const GUID CLSID_Resampler_   = { 0xF447B69E,0x1884,0x4A7E,{0x80,0x55,0x34,0x6F,0x74,0xD6,0xED,0xB3} };
static const GUID IID_IMFTransform_  = { 0xBF94C121,0x5B05,0x4E6F,{0x80,0x00,0xBA,0x59,0x89,0x61,0x41,0x4D} };
static const GUID MF_MT_MAJOR_TYPE_  = { 0x48EBA18E,0xF8C9,0x4687,{0xBF,0x11,0x0A,0x74,0xC9,0xF9,0x6A,0x8F} };
static const GUID MF_MT_SUBTYPE_     = { 0xF7E34C9A,0x42E8,0x4714,{0xB7,0x4B,0xCB,0x29,0xD7,0x2C,0x35,0xE5} };
static const GUID MF_MT_FRAME_SIZE_  = { 0x1652C33D,0xD6B2,0x4012,{0xB8,0x34,0x72,0x03,0x08,0x49,0xA3,0x7D} };
static const GUID MF_MT_AUD_CH_      = { 0x37E48BF5,0x645E,0x4C5B,{0x89,0xDE,0xAD,0xA9,0xE2,0x9B,0x69,0x6A} };
static const GUID MF_MT_AUD_SR_      = { 0x5FAEEAE7,0x0290,0x4C31,{0x9E,0x8A,0xC5,0x34,0xF6,0x8D,0x9D,0xBA} };
static const GUID MF_MT_AUD_BPS_     = { 0xF2DEB57F,0x40FA,0x4764,{0xAA,0x33,0xED,0x4F,0x2D,0x1F,0xF6,0x69} };
static const GUID MF_MT_AUD_BA_      = { 0x322DE230,0x9EEB,0x43BD,{0xAB,0x7A,0xFF,0x41,0x22,0x51,0x54,0x1D} };
static const GUID MF_MT_AUD_ABPS_    = { 0x1AAB75C8,0xCFEF,0x451C,{0xAB,0x95,0xAC,0x03,0x4B,0x8E,0x17,0x31} };
static const GUID MFMediaType_Video_ = { 0x73646976,0x0000,0x0010,{0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71} };
static const GUID MFMediaType_Audio_ = { 0x73647561,0x0000,0x0010,{0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71} };
static const GUID MFVideoFmt_RGB32_  = { 0x00000016,0x0000,0x0010,{0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71} };
static const GUID MFAudioFmt_PCM_    = { 0x00000001,0x0000,0x0010,{0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71} };
static const GUID CLSID_MFEngFac_    = { 0xB44392DA,0x499B,0x446B,{0xA4,0xCB,0x00,0x5F,0xEA,0xD0,0xE6,0xD5} };
static const GUID IID_IMFEngFac_     = { 0x4D645ACE,0x26AA,0x4688,{0x9B,0xE1,0xDF,0x35,0x16,0x99,0x0B,0x93} };
static const GUID IID_ID3D11Tex2D_   = { 0x6F15AAF2,0xD208,0x4E89,{0x9A,0xB4,0x48,0x95,0x35,0xD3,0x4F,0x9C} };
static const GUID CLSID_DragHelper_  = { 0x4657278A,0x411B,0x11D2,{0x83,0x9A,0x00,0xC0,0x4F,0xD9,0x18,0xD0} };
static const GUID IID_IDragSrcHlp_   = { 0xDE5BF786,0x477A,0x11D2,{0x83,0x9D,0x00,0xC0,0x4F,0xD9,0x18,0xD0} };
static const GUID MEDIATYPE_Stream_  = { 0xE436EB83,0x524F,0x11CE,{0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70} };
static const GUID FORMAT_Wave_       = { 0x05589F81,0xC356,0x11CE,{0xBF,0x01,0x00,0xAA,0x00,0x55,0x59,0x5A} };
static const GUID MF_CAT_VDEC_       = { 0xD6C02D4B,0x6833,0x45B4,{0x97,0x1A,0x05,0xA4,0xB0,0x4B,0xAB,0x91} };
static const GUID IID_IMF2DBuf2_     = { 0x33AE5EA6,0x4316,0x436F,{0x8D,0xDD,0xD7,0x3D,0x22,0xF8,0x29,0xEC} };
static const GUID IID_IMFFinSink_    = { 0xEAECB74A,0x9A50,0x42CE,{0x95,0x41,0x6A,0x7F,0x57,0xAA,0x4A,0xD7} };
static const GUID IID_IMFMediaSrc_   = { 0x279A808D,0xAEC7,0x40C8,{0x9C,0x6B,0xA6,0xB4,0x92,0xC7,0x8A,0x66} };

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
        typedef HRESULT (WINAPI *pRevDD)(HWND);
        pRevDD fn_rev = (pRevDD)GetProcAddress(ole32, "RevokeDragDrop");
        HRESULT hr = fn_reg(w, &trunc2.obj);
        CHECK(hr == E_INVALIDARG, "RegisterDragDrop(trunc2) hr=0x%08lx", (unsigned long)hr);
        hr = fn_reg(w, g_noaccess);
        CHECK(hr == E_INVALIDARG, "RegisterDragDrop(noaccess) hr=0x%08lx", (unsigned long)hr);
        /* State-before-probe: already-registered HWND must return DRAGDROP_E_ALREADYREGISTERED even for bad target */
        if (fn_reg(w, &trunc3.obj) == S_OK) {
            hr = fn_reg(w, g_noaccess);
            CHECK(hr == (HRESULT)0x80040101u, "RegisterDragDrop(already-reg, noaccess) hr=0x%08lx", (unsigned long)hr);
            if (fn_rev) fn_rev(w);
        }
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
    typedef HRESULT (WINAPI *pCreateSRFromURL)(const WCHAR *, void *, void **);
    typedef HRESULT (WINAPI *pCreateSRFromBS)(void *, void *, void **);
    pCreateSRFromURL fn_srurl = (pCreateSRFromURL)GetProcAddress(mfrw, "MFCreateSourceReaderFromURL");
    pCreateSRFromBS fn_srbs = (pCreateSRFromBS)GetProcAddress(mfrw, "MFCreateSourceReaderFromByteStream");

    GuardedIface trunc3, trunc2, trunc9, trunc10, trunc12, trunc16, trunc42;
    init_guarded(&trunc3, 3, -1);
    init_guarded(&trunc2, 2, -1);
    init_guarded(&trunc9, 9, -1);
    init_guarded(&trunc10, 10, -1);
    init_guarded(&trunc12, 12, -1);
    init_guarded(&trunc16, 16, -1);
    init_guarded(&trunc42, 42, -1);

    /* mfreader.cpp: MF_E_PLATFORM_NOT_INITIALIZED takes precedence over attrs/bs probe before MFStartup */
    if (fn_srurl) {
        void *sr = NULL;
        HRESULT hr = fn_srurl(L"C:\\x.wav", &trunc3.obj, &sr);
        CHECK(hr == (HRESULT)0xC00D36B0u && sr == NULL, "MFCreateSourceReaderFromURL(uninit, trunc3) hr=0x%08lx", (unsigned long)hr);
    }
    if (fn_srbs) {
        void *sr = NULL;
        HRESULT hr = fn_srbs(&trunc3.obj, NULL, &sr);
        CHECK(hr == (HRESULT)0xC00D36B0u && sr == NULL, "MFCreateSourceReaderFromByteStream(uninit, trunc3) hr=0x%08lx", (unsigned long)hr);
    }

    ((pMFStartup)GetProcAddress(mfplat, "MFStartup"))(0x00020070u, 0);

    /* 1. mf_ext_asf.cpp */
    typedef HRESULT (WINAPI *pCreateCI)(void **);
    typedef HRESULT (WINAPI *pCreateProf)(void **);
    typedef HRESULT (WINAPI *pCreateIdx)(void **);
    typedef HRESULT (WINAPI *pProfFromPD)(void *, void **);
    pCreateCI fn_ci = (pCreateCI)GetProcAddress(mf, "MFCreateASFContentInfo");
    pCreateProf fn_prof = (pCreateProf)GetProcAddress(mf, "MFCreateASFProfile");
    pCreateIdx fn_idx = (pCreateIdx)GetProcAddress(mf, "MFCreateASFIndexer");
    pProfFromPD fn_pfpd = (pProfFromPD)GetProcAddress(mf, "MFCreateASFProfileFromPresentationDescriptor");

    void *ci = NULL;
    if (fn_ci && SUCCEEDED(fn_ci(&ci)) && ci) {
        typedef HRESULT (STDMETHODCALLTYPE *FnGetHdrSz)(void *, void *, ULONGLONG *);
        typedef HRESULT (STDMETHODCALLTYPE *FnParseHdr)(void *, void *, ULONGLONG);
        typedef HRESULT (STDMETHODCALLTYPE *FnGenHdr)(void *, void *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *FnSetProf)(void *, void *);
        ULONGLONG qsz = 0; DWORD dsz = 0;
        HRESULT hr = VT(ci, 3, FnGetHdrSz)(ci, &trunc3.obj, &qsz);
        CHECK(hr == E_INVALIDARG, "ASFContentInfo::GetHeaderSize(trunc3) hr=0x%08lx", (unsigned long)hr);
        hr = VT(ci, 4, FnParseHdr)(ci, &trunc3.obj, 0);
        CHECK(hr == E_INVALIDARG, "ASFContentInfo::ParseHeader(trunc3) hr=0x%08lx", (unsigned long)hr);
        hr = VT(ci, 5, FnGenHdr)(ci, &trunc3.obj, &dsz);
        CHECK(hr == (HRESULT)0xC00D36B6u /* MF_E_NOT_INITIALIZED */,
              "ASFContentInfo::GenerateHeader(uninit, trunc3) hr=0x%08lx", (unsigned long)hr);
        void *prof = NULL;
        HRESULT phr = fn_prof ? fn_prof(&prof) : E_FAIL;
        CHECK(SUCCEEDED(phr) && prof != NULL, "MFCreateASFProfile hr=0x%08lx", (unsigned long)phr);
        if (prof) {
            HRESULT shr = VT(ci, 7, FnSetProf)(ci, prof);
            CHECK(SUCCEEDED(shr), "ASFContentInfo::SetProfile hr=0x%08lx", (unsigned long)shr);
            if (SUCCEEDED(shr)) {
                hr = VT(ci, 5, FnGenHdr)(ci, &trunc3.obj, &dsz);
                CHECK(hr == E_INVALIDARG, "ASFContentInfo::GenerateHeader(init, trunc3) hr=0x%08lx", (unsigned long)hr);
            }
            rel(prof);
        }
        rel(ci);
    }
    void *ix = NULL;
    if (fn_idx && SUCCEEDED(fn_idx(&ix)) && ix) {
        typedef HRESULT (STDMETHODCALLTYPE *FnSetIdxBS)(void *, void **, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *FnGetCompIdx)(void *, void *, ULONGLONG);
        void *bad_bs[1] = { g_noaccess };
        HRESULT hr = VT(ix, 7, FnSetIdxBS)(ix, bad_bs, 1);
        CHECK(hr == (HRESULT)0xC00D36B6u, "ASFIndexer::SetIndexByteStreams(uninit, bad bs) hr=0x%08lx", (unsigned long)hr);
        hr = VT(ix, 15, FnGetCompIdx)(ix, &trunc3.obj, 0);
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
    typedef HRESULT (WINAPI *pCreateTmp)(DWORD, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *pCreateMP3)(void *, void **);
    pCreateTmp fn_tmp = (pCreateTmp)GetProcAddress(mfplat, "MFCreateTempFile");
    pCreateMP3 fn_mp3 = (pCreateMP3)GetProcAddress(mf, "MFCreateMP3MediaSink");
    if (fn_tmp && fn_mp3) {
        void *bs = NULL, *ams = NULL;
        HRESULT thr0 = fn_tmp(3 /* READWRITE */, 4 /* DELETE_IF_EXIST */, 0, &bs);
        CHECK(SUCCEEDED(thr0) && bs != NULL, "MFCreateTempFile(ams) hr=0x%08lx", (unsigned long)thr0);
        if (bs) {
            HRESULT mhr0 = fn_mp3(bs, &ams);
            CHECK(SUCCEEDED(mhr0) && ams != NULL, "MFCreateMP3MediaSink(ams) hr=0x%08lx", (unsigned long)mhr0);
            if (ams) {
                typedef HRESULT (STDMETHODCALLTYPE *FnGetSS)(void *, DWORD, void **);
                typedef HRESULT (STDMETHODCALLTYPE *FnGetMTH)(void *, void **);
                typedef HRESULT (STDMETHODCALLTYPE *FnIsSupp)(void *, void *, void **);
                typedef HRESULT (STDMETHODCALLTYPE *FnProcSmp)(void *, void *);
                typedef HRESULT (STDMETHODCALLTYPE *FnEndFin)(void *, void *);
                typedef HRESULT (STDMETHODCALLTYPE *FnShut)(void *);
                void *ass = NULL, *amth = NULL, *fin = NULL;
                VT(ams, 7, FnGetSS)(ams, 0, &ass);
                if (ass) VT(ass, 9, FnGetMTH)(ass, &amth);
                VT(ams, 0, FnQI)(ams, &IID_IMFFinSink_, &fin);
                VT(ams, 11, FnShut)(ams);
                if (fin) {
                    HRESULT hr = VT(fin, 13, FnEndFin)(fin, g_noaccess);
                    CHECK(hr == (HRESULT)0xC00D3E85u, "ArchiveMediaSink::EndFinalize(shutdown, noaccess) hr=0x%08lx", (unsigned long)hr);
                    rel(fin);
                }
                if (amth) {
                    HRESULT hr = VT(amth, 3, FnIsSupp)(amth, g_noaccess, NULL);
                    CHECK(hr == (HRESULT)0xC00D3E85u, "ArchiveTypeHandler::IsMediaTypeSupported(shutdown, noaccess) hr=0x%08lx", (unsigned long)hr);
                    rel(amth);
                }
                if (ass) {
                    HRESULT hr = VT(ass, 10, FnProcSmp)(ass, g_noaccess);
                    CHECK(hr == (HRESULT)0xC00D4A38u, "ArchiveStreamSink::ProcessSample(shutdown, noaccess) hr=0x%08lx", (unsigned long)hr);
                    rel(ass);
                }
                rel(ams);
            }
            rel(bs);
        }
    }

    /* 2b. mfreader.cpp: 12-slot IMFMediaSource + SetCurrentMediaType stream-before-probe + mfsource Start precedence */
    typedef HRESULT (WINAPI *pCreateSRFromMS)(void *, void *, void **);
    typedef HRESULT (WINAPI *pCreateRes)(void **);
    pCreateSRFromMS fn_srms = (pCreateSRFromMS)GetProcAddress(mfrw, "MFCreateSourceReaderFromMediaSource");
    pCreateRes fn_res = (pCreateRes)GetProcAddress(mfplat, "MFCreateSourceResolver");
    if (fn_srms) {
        void *sr = NULL;
        HRESULT hr = fn_srms(&trunc12.obj, NULL, &sr);
        CHECK(hr == E_INVALIDARG && sr == NULL, "MFCreateSourceReaderFromMediaSource(trunc12) hr=0x%08lx", (unsigned long)hr);
    }
    if (fn_tmp && fn_srbs) {
        static const BYTE wav48[48] = {
            'R','I','F','F', 40,0,0,0, 'W','A','V','E',
            'f','m','t',' ', 16,0,0,0, 1,0, 2,0, 0x80,0xBB,0,0, 0x00,0xEE,0x02,0, 4,0, 16,0,
            'd','a','t','a', 4,0,0,0, 0,0,0,0
        };
        void *wbs = NULL;
        HRESULT thr = fn_tmp(3 /* READWRITE */, 4 /* DELETE_IF_EXIST */, 0, &wbs);
        CHECK(SUCCEEDED(thr) && wbs != NULL, "MFCreateTempFile(wav) hr=0x%08lx", (unsigned long)thr);
        if (wbs) {
            typedef HRESULT (STDMETHODCALLTYPE *FnBSWrite)(void *, const BYTE *, ULONG, ULONG *);
            typedef HRESULT (STDMETHODCALLTYPE *FnBSSetPos)(void *, ULONGLONG);
            typedef HRESULT (STDMETHODCALLTYPE *FnSRSetMT)(void *, DWORD, DWORD *, void *);
            ULONG wr = 0;
            HRESULT whr = VT(wbs, 12, FnBSWrite)(wbs, wav48, sizeof(wav48), &wr);
            HRESULT phr = VT(wbs, 7, FnBSSetPos)(wbs, 0);
            CHECK(SUCCEEDED(whr) && SUCCEEDED(phr), "write wav48 whr=0x%08lx phr=0x%08lx", (unsigned long)whr, (unsigned long)phr);
            if (SUCCEEDED(whr) && SUCCEEDED(phr)) {
                void *sr = NULL;
                HRESULT srhr = fn_srbs(wbs, NULL, &sr);
                CHECK(SUCCEEDED(srhr) && sr != NULL, "MFCreateSourceReaderFromByteStream(wav) hr=0x%08lx", (unsigned long)srhr);
                if (sr) {
                    HRESULT hr = VT(sr, 7, FnSRSetMT)(sr, 99, NULL, &trunc3.obj);
                    CHECK(hr == (HRESULT)0xC00D36B3u, "SourceReader::SetCurrentMediaType(bad stream, trunc3) hr=0x%08lx", (unsigned long)hr);
                    hr = VT(sr, 7, FnSRSetMT)(sr, 0, NULL, &trunc3.obj);
                    CHECK(hr == E_INVALIDARG, "SourceReader::SetCurrentMediaType(stream 0, trunc3) hr=0x%08lx", (unsigned long)hr);
                    rel(sr);
                }
                if (fn_res && fn_srms && SUCCEEDED(VT(wbs, 7, FnBSSetPos)(wbs, 0))) {
                    void *res = NULL;
                    HRESULT rhr = fn_res(&res);
                    CHECK(SUCCEEDED(rhr) && res != NULL, "MFCreateSourceResolver hr=0x%08lx", (unsigned long)rhr);
                    if (res) {
                        typedef HRESULT (STDMETHODCALLTYPE *FnResBS)(void *, void *, const WCHAR *, DWORD, void *, DWORD *, void **);
                        DWORD otype = 0; void *unk = NULL;
                        HRESULT ohr = VT(res, 4, FnResBS)(res, wbs, L"t.wav", 1u, NULL, &otype, &unk);
                        CHECK(SUCCEEDED(ohr) && unk != NULL, "SourceResolver::CreateObjectFromByteStream hr=0x%08lx", (unsigned long)ohr);
                        if (unk) {
                            void *ms = NULL;
                            HRESULT qhr = VT(unk, 0, FnQI)(unk, &IID_IMFMediaSrc_, &ms);
                            CHECK(SUCCEEDED(qhr) && ms != NULL, "QI IMFMediaSource hr=0x%08lx", (unsigned long)qhr);
                            if (ms) {
                                void *gsr = NULL;
                                HRESULT ghr = fn_srms(ms, NULL, &gsr);
                                CHECK(SUCCEEDED(ghr) && gsr != NULL, "MFCreateSourceReaderFromMediaSource hr=0x%08lx", (unsigned long)ghr);
                                if (gsr) {
                                    HRESULT hr = VT(gsr, 7, FnSRSetMT)(gsr, 99, NULL, &trunc3.obj);
                                    CHECK(hr == (HRESULT)0xC00D36B3u, "GenericSourceReader::SetCurrentMediaType(bad stream, trunc3) hr=0x%08lx", (unsigned long)hr);
                                    hr = VT(gsr, 7, FnSRSetMT)(gsr, 0, NULL, &trunc3.obj);
                                    CHECK(hr == E_INVALIDARG, "GenericSourceReader::SetCurrentMediaType(stream 0, trunc3) hr=0x%08lx", (unsigned long)hr);
                                    rel(gsr);
                                }
                                typedef HRESULT (STDMETHODCALLTYPE *FnMSStart)(void *, void *, const GUID *, const void *);
                                typedef HRESULT (STDMETHODCALLTYPE *FnMSShut)(void *);
                                HRESULT hr = VT(ms, 9, FnMSStart)(ms, &trunc3.obj, (const GUID *)g_noaccess, NULL);
                                CHECK(hr == E_POINTER, "MediaSource::Start(trunc3, bad format) hr=0x%08lx", (unsigned long)hr);
                                hr = VT(ms, 9, FnMSStart)(ms, &trunc3.obj, NULL, NULL);
                                CHECK(hr == E_INVALIDARG, "MediaSource::Start(trunc3, NULL, NULL) hr=0x%08lx", (unsigned long)hr);
                                VT(ms, 12, FnMSShut)(ms);
                                hr = VT(ms, 9, FnMSStart)(ms, &trunc3.obj, NULL, NULL);
                                CHECK(hr == (HRESULT)0xC00D3E85u, "MediaSource::Start(shutdown, trunc3) hr=0x%08lx", (unsigned long)hr);
                                rel(ms);
                            }
                            rel(unk);
                        }
                        rel(res);
                    }
                }
            }
            rel(wbs);
        }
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
        /* Writer::AddStream: E_POINTER on NULL index & MF_E_INVALIDREQUEST after BeginWriting precede type probe */
        void *bs2 = NULL, *ams2 = NULL;
        if (fn_tmp && fn_mp3) {
            HRESULT thr2 = fn_tmp(3 /* READWRITE */, 4 /* DELETE_IF_EXIST */, 0, &bs2);
            CHECK(SUCCEEDED(thr2) && bs2 != NULL, "MFCreateTempFile(sw) hr=0x%08lx", (unsigned long)thr2);
            if (bs2) {
                HRESULT mhr2 = fn_mp3(bs2, &ams2);
                CHECK(SUCCEEDED(mhr2) && ams2 != NULL, "MFCreateMP3MediaSink(sw) hr=0x%08lx", (unsigned long)mhr2);
                if (ams2) {
                    HRESULT swhr = fn_swms(ams2, NULL, &w);
                    CHECK(SUCCEEDED(swhr) && w != NULL, "MFCreateSinkWriterFromMediaSink(ams2) hr=0x%08lx", (unsigned long)swhr);
                    if (w) {
                        typedef HRESULT (STDMETHODCALLTYPE *FnAddStm)(void *, void *, DWORD *);
                        typedef HRESULT (STDMETHODCALLTYPE *FnBegWr)(void *);
                        DWORD idx = 0;
                        hr = VT(w, 3, FnAddStm)(w, &trunc3.obj, NULL);
                        CHECK(hr == E_POINTER, "SinkWriter::AddStream(trunc3, NULL idx) hr=0x%08lx", (unsigned long)hr);
                        hr = VT(w, 3, FnAddStm)(w, &trunc3.obj, &idx);
                        CHECK(hr == E_INVALIDARG, "SinkWriter::AddStream(initial, trunc3) hr=0x%08lx", (unsigned long)hr);
                        HRESULT bhr = VT(w, 5, FnBegWr)(w);
                        CHECK(SUCCEEDED(bhr), "SinkWriter::BeginWriting hr=0x%08lx", (unsigned long)bhr);
                        if (SUCCEEDED(bhr)) {
                            hr = VT(w, 3, FnAddStm)(w, &trunc3.obj, &idx);
                            CHECK(hr == (HRESULT)0xC00D36B2u, "SinkWriter::AddStream(writing, trunc3) hr=0x%08lx", (unsigned long)hr);
                        }
                        rel(w);
                    }
                    rel(ams2);
                }
                rel(bs2);
            }
        }
    }

    /* 4. mftransform.cpp */
    typedef HRESULT (WINAPI *pCoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *pCreateMT)(void **);
    pCoCreate fn_cci = (pCoCreate)GetProcAddress(ole32, "CoCreateInstance");
    pCreateMT fn_cmt = (pCreateMT)GetProcAddress(mfplat, "MFCreateMediaType");
    typedef HRESULT (STDMETHODCALLTYPE *FnSetU32)(void *, const GUID *, UINT32);
    typedef HRESULT (STDMETHODCALLTYPE *FnSetU64)(void *, const GUID *, UINT64);
    typedef HRESULT (STDMETHODCALLTYPE *FnSetGUID)(void *, const GUID *, const GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *FnSetType)(void *, DWORD, void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *FnProcIn)(void *, DWORD, void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *FnProcOut)(void *, DWORD, DWORD, void *, DWORD *);
    struct { DWORD id; void *smp; DWORD st; void *ev; } odb;
    DWORD po_st = 0;
    const HRESULT MF_E_TYPE_NOT_SET_ = (HRESULT)0xC00D6D60u;

    void *mft = NULL;
    if (fn_cci && SUCCEEDED(fn_cci(&CLSID_VPMFT_, NULL, 1, &IID_IMFTransform_, &mft)) && mft) {
        HRESULT hr = VT(mft, 15, FnSetType)(mft, 0, &trunc3.obj, 0);
        CHECK(hr == E_INVALIDARG, "MFT::SetInputType(trunc3) hr=0x%08lx", (unsigned long)hr);
        hr = VT(mft, 24, FnProcIn)(mft, 0, &trunc3.obj, 0);
        CHECK(hr == E_INVALIDARG, "MFT::ProcessInput(trunc3) hr=0x%08lx", (unsigned long)hr);

        /* Video ProcessOutput: state-not-set takes precedence over bad pSample; valid state probes pSample */
        odb.id = 0; odb.smp = g_noaccess; odb.st = 0; odb.ev = NULL; po_st = 0;
        hr = VT(mft, 25, FnProcOut)(mft, 0, 1, &odb, &po_st);
        CHECK(hr == MF_E_TYPE_NOT_SET_, "Video MFT::ProcessOutput(unset, noaccess) hr=0x%08lx", (unsigned long)hr);
        odb.smp = &trunc3.obj; odb.st = 0; po_st = 0;
        hr = VT(mft, 25, FnProcOut)(mft, 0, 1, &odb, &po_st);
        CHECK(hr == MF_E_TYPE_NOT_SET_, "Video MFT::ProcessOutput(unset, trunc3) hr=0x%08lx", (unsigned long)hr);

        void *vmt = NULL;
        if (fn_cmt && SUCCEEDED(fn_cmt(&vmt)) && vmt) {
            VT(vmt, 24, FnSetGUID)(vmt, &MF_MT_MAJOR_TYPE_, &MFMediaType_Video_);
            VT(vmt, 24, FnSetGUID)(vmt, &MF_MT_SUBTYPE_, &MFVideoFmt_RGB32_);
            VT(vmt, 22, FnSetU64)(vmt, &MF_MT_FRAME_SIZE_, ((UINT64)16 << 32) | 16);
            CHECK(SUCCEEDED(VT(mft, 15, FnSetType)(mft, 0, vmt, 0)), "Video MFT::SetInputType(RGB32)");
            CHECK(SUCCEEDED(VT(mft, 16, FnSetType)(mft, 0, vmt, 0)), "Video MFT::SetOutputType(RGB32)");
            odb.smp = g_noaccess; odb.st = 0; po_st = 0;
            hr = VT(mft, 25, FnProcOut)(mft, 0, 1, &odb, &po_st);
            CHECK(hr == E_INVALIDARG, "Video MFT::ProcessOutput(ready, noaccess) hr=0x%08lx", (unsigned long)hr);
            odb.smp = &trunc3.obj; odb.st = 0; po_st = 0;
            hr = VT(mft, 25, FnProcOut)(mft, 0, 1, &odb, &po_st);
            CHECK(hr == E_INVALIDARG, "Video MFT::ProcessOutput(ready, trunc3) hr=0x%08lx", (unsigned long)hr);
            rel(vmt);
        }
        rel(mft);
    }

    void *amft = NULL;
    if (fn_cci && SUCCEEDED(fn_cci(&CLSID_Resampler_, NULL, 1, &IID_IMFTransform_, &amft)) && amft) {
        /* Audio ProcessOutput: state-not-set takes precedence over bad pSample; valid state probes pSample */
        odb.id = 0; odb.smp = g_noaccess; odb.st = 0; odb.ev = NULL; po_st = 0;
        HRESULT hr = VT(amft, 25, FnProcOut)(amft, 0, 1, &odb, &po_st);
        CHECK(hr == MF_E_TYPE_NOT_SET_, "Audio MFT::ProcessOutput(unset, noaccess) hr=0x%08lx", (unsigned long)hr);
        odb.smp = &trunc3.obj; odb.st = 0; po_st = 0;
        hr = VT(amft, 25, FnProcOut)(amft, 0, 1, &odb, &po_st);
        CHECK(hr == MF_E_TYPE_NOT_SET_, "Audio MFT::ProcessOutput(unset, trunc3) hr=0x%08lx", (unsigned long)hr);

        void *amt = NULL;
        if (fn_cmt && SUCCEEDED(fn_cmt(&amt)) && amt) {
            VT(amt, 24, FnSetGUID)(amt, &MF_MT_MAJOR_TYPE_, &MFMediaType_Audio_);
            VT(amt, 24, FnSetGUID)(amt, &MF_MT_SUBTYPE_, &MFAudioFmt_PCM_);
            VT(amt, 21, FnSetU32)(amt, &MF_MT_AUD_CH_, 2);
            VT(amt, 21, FnSetU32)(amt, &MF_MT_AUD_SR_, 48000);
            VT(amt, 21, FnSetU32)(amt, &MF_MT_AUD_BPS_, 16);
            VT(amt, 21, FnSetU32)(amt, &MF_MT_AUD_BA_, 4);
            VT(amt, 21, FnSetU32)(amt, &MF_MT_AUD_ABPS_, 192000);
            CHECK(SUCCEEDED(VT(amft, 15, FnSetType)(amft, 0, amt, 0)), "Audio MFT::SetInputType(PCM)");
            CHECK(SUCCEEDED(VT(amft, 16, FnSetType)(amft, 0, amt, 0)), "Audio MFT::SetOutputType(PCM)");
            odb.smp = g_noaccess; odb.st = 0; po_st = 0;
            hr = VT(amft, 25, FnProcOut)(amft, 0, 1, &odb, &po_st);
            CHECK(hr == E_INVALIDARG, "Audio MFT::ProcessOutput(ready, noaccess) hr=0x%08lx", (unsigned long)hr);
            odb.smp = &trunc3.obj; odb.st = 0; po_st = 0;
            hr = VT(amft, 25, FnProcOut)(amft, 0, 1, &odb, &po_st);
            CHECK(hr == E_INVALIDARG, "Audio MFT::ProcessOutput(ready, trunc3) hr=0x%08lx", (unsigned long)hr);
            rel(amt);
        }
        rel(amft);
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
            typedef HRESULT (STDMETHODCALLTYPE *FnCreateObj)(void *, void *, BOOL, DWORD_PTR, void **);
            typedef HRESULT (STDMETHODCALLTYPE *FnInsEff)(void *, void *, BOOL);
            typedef HRESULT (STDMETHODCALLTYPE *FnMPShut)(void *);
            void *mi = NULL;
            hr = VT(mp, 15, FnCreateObj)(mp, &trunc2.obj, TRUE, 0, NULL);
            CHECK(hr == E_POINTER, "MFPlay::CreateMediaItemFromObject(sync, NULL out, trunc2) hr=0x%08lx", (unsigned long)hr);
            hr = VT(mp, 15, FnCreateObj)(mp, &trunc2.obj, TRUE, 0, &mi);
            CHECK(hr == E_INVALIDARG, "MFPlay::CreateMediaItemFromObject(sync, trunc2) hr=0x%08lx", (unsigned long)hr);
            hr = VT(mp, 35, FnInsEff)(mp, &trunc2.obj, TRUE);
            CHECK(hr == E_INVALIDARG, "MFPlay::InsertEffect(trunc2) hr=0x%08lx", (unsigned long)hr);
            VT(mp, 38, FnMPShut)(mp);
            hr = VT(mp, 15, FnCreateObj)(mp, g_noaccess, TRUE, 0, &mi);
            CHECK(hr == (HRESULT)0xC00D3E85u, "MFPlay::CreateMediaItemFromObject(shutdown, noaccess) hr=0x%08lx", (unsigned long)hr);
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

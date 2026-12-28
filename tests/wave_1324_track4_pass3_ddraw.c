/* Wave 1324 regression test:
 * - P3-S1: Vulkan vkCreateInstance NULL/overflow/cap checks
 * - P3-S3: ole32 storage & moniker guest pointer probing (STG_E_INVALIDPOINTER / E_POINTER)
 * - P3-U2: DirectPlay8 UTF-16 <-> UTF-8 surrogate pair round-trip (U+1F600)
 * - P3-P8: oleaut32 SafeArray/Variant/Var* banker's rounding & MFGetSystemTime/IMFAttributes LockStore
 * - P3-L7: winmm waveOutPause/Restart/Reset basic non-deadlocking path
 * - W1313-DD1: ddraw2 SetCooperativeLevel(w2, DDSCL_NORMAL) does not fire WM_SIZE on old exclusive w1
 * - W1313-DD2: ddraw GetDC uses D3DKMTCreateDCFromMemory (biSizeImage == 0, SetSurfaceDesc bmBits == client ptr)
 * - DD5: ddraw COM vtables reside in PAGE_READWRITE memory
 * - WM_ACTIVATE: re-activating exclusive ddraw window restores fullscreen rect
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <ddraw.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL (%s:%d): " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- P3-S1: Vulkan vkCreateInstance safety ---- */
typedef struct VkInstanceCreateInfo_ {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    const void *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo_;

static void test_p3_s1_vulkan(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    CHECK(vk != NULL, "LoadLibraryA(vulkan-1.dll) gle=%lu", (unsigned long)GetLastError());
    if (!vk) return;
    typedef int32_t (WINAPI *PFN_vkCreateInstance)(const VkInstanceCreateInfo_ *, const void *, void **);
    PFN_vkCreateInstance pCreate = (PFN_vkCreateInstance)GetProcAddress(vk, "vkCreateInstance");
    CHECK(pCreate != NULL, "vkCreateInstance missing");
    if (!pCreate) { FreeLibrary(vk); return; }

    void *inst = (void *)(uintptr_t)0xdeadbeef;
    int32_t r = pCreate(NULL, NULL, &inst);
    CHECK(r == -3 /* VK_ERROR_INITIALIZATION_FAILED */, "vkCreateInstance(NULL) = %d", r);

    VkInstanceCreateInfo_ ci;
    memset(&ci, 0, sizeof(ci));
    ci.sType = 1;
    r = pCreate(&ci, NULL, NULL);
    CHECK(r == -3, "vkCreateInstance(out=NULL) = %d", r);

    ci.enabledExtensionCount = 0xFFFFFFFFu;
    r = pCreate(&ci, NULL, &inst);
    CHECK(r == -3 /* VK_ERROR_INITIALIZATION_FAILED */, "vkCreateInstance(0xFFFFFFFF exts, NULL array) = %d", r);

    ci.enabledExtensionCount = (1u << 20) + 1u;
    r = pCreate(&ci, NULL, &inst);
    CHECK(r == -3 /* VK_ERROR_INITIALIZATION_FAILED */, "vkCreateInstance((1<<20)+1 exts, NULL array) = %d", r);

    FreeLibrary(vk);
}

/* ---- P3-S3: ole32 storage & moniker pointer probing ---- */
static void test_p3_s3_ole32(void)
{
    IStorage *stg = NULL;
    IMoniker *mk = NULL;
    IBindCtx *bc = NULL;
    CLSID clsid;
    ULONG eaten = 0;
    void *pv = NULL;
    void *bad = (void *)(uintptr_t)0x10;

    HRESULT hr = StgCreateDocfile(L"C:\\w1324_nonexistent.stg",
                                  STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                                  0, (IStorage **)bad);
    CHECK(hr == STG_E_INVALIDPOINTER, "StgCreateDocfile bad out = 0x%08lx", (unsigned long)hr);

    hr = StgOpenStorage((const WCHAR *)bad, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg);
    CHECK(hr == STG_E_INVALIDPOINTER, "StgOpenStorage bad name = 0x%08lx", (unsigned long)hr);

    hr = StgCreateStorageEx((const WCHAR *)bad, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                            STGFMT_STORAGE, 0, NULL, NULL, &IID_IStorage, (void **)&stg);
    CHECK(hr == STG_E_INVALIDPOINTER, "StgCreateStorageEx bad name = 0x%08lx", (unsigned long)hr);

    hr = StgOpenStorageEx(L"C:\\w1324_nonexistent.stg", STGM_READ | STGM_SHARE_DENY_WRITE,
                          STGFMT_STORAGE, 0, NULL, NULL, &IID_IStorage, (void **)bad);
    CHECK(hr == STG_E_INVALIDPOINTER, "StgOpenStorageEx bad out = 0x%08lx", (unsigned long)hr);

    hr = StgIsStorageFile((const WCHAR *)bad);
    CHECK(hr == STG_E_INVALIDPOINTER, "StgIsStorageFile bad name = 0x%08lx", (unsigned long)hr);

    hr = CreateFileMoniker((const WCHAR *)bad, &mk);
    CHECK(hr == E_POINTER, "CreateFileMoniker bad path = 0x%08lx", (unsigned long)hr);
    hr = CreateFileMoniker(L"C:\\test.txt", (IMoniker **)bad);
    CHECK(hr == E_POINTER, "CreateFileMoniker bad out = 0x%08lx", (unsigned long)hr);

    hr = CreateItemMoniker((const WCHAR *)bad, L"item", &mk);
    CHECK(hr == E_POINTER, "CreateItemMoniker bad delim = 0x%08lx", (unsigned long)hr);
    hr = CreateItemMoniker(L"!", L"item", (IMoniker **)bad);
    CHECK(hr == E_POINTER, "CreateItemMoniker bad out = 0x%08lx", (unsigned long)hr);

    hr = CreateAntiMoniker((IMoniker **)bad);
    CHECK(hr == E_POINTER, "CreateAntiMoniker bad out = 0x%08lx", (unsigned long)hr);

    hr = CreatePointerMoniker(NULL, (IMoniker **)bad);
    CHECK(hr == E_POINTER, "CreatePointerMoniker bad out = 0x%08lx", (unsigned long)hr);

    hr = CreateGenericComposite(NULL, NULL, (IMoniker **)bad);
    CHECK(hr == E_POINTER, "CreateGenericComposite bad out = 0x%08lx", (unsigned long)hr);

    hr = BindMoniker((IMoniker *)bad, 0, &IID_IUnknown, &pv);
    CHECK(hr == E_POINTER, "BindMoniker bad mk = 0x%08lx", (unsigned long)hr);

    hr = GetClassFile((const WCHAR *)bad, &clsid);
    CHECK(hr == E_POINTER, "GetClassFile bad file = 0x%08lx", (unsigned long)hr);
    hr = GetClassFile(L"a.txt", (CLSID *)bad);
    CHECK(hr == E_POINTER, "GetClassFile bad clsid = 0x%08lx", (unsigned long)hr);

    if (SUCCEEDED(CreateBindCtx(0, &bc)) && bc) {
        hr = MkParseDisplayName(bc, (const WCHAR *)bad, &eaten, &mk);
        CHECK(hr == E_POINTER, "MkParseDisplayName bad name = 0x%08lx", (unsigned long)hr);
        IBindCtx_Release(bc);
    }
}

/* ---- P3-U2: DirectPlay8 UTF-16 <-> UTF-8 surrogate pair round-trip ---- */
static const GUID CLSID_DP8Addr_ = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad, 0xa0, 0xd6, 0xd9, 0x5d, 0x97, 0x94, 0x21 } };
static const GUID IID_IDP8Addr_   = { 0x83783300, 0x4063, 0x4c8a, { 0x9d, 0xb3, 0x82, 0x83, 0x0a, 0x7f, 0xeb, 0x31 } };

typedef struct IDP8AddrVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BuildFromURLW)(void *, WCHAR *);
    HRESULT (WINAPI *BuildFromURLA)(void *, CHAR *);
    HRESULT (WINAPI *Duplicate)(void *, void **);
    HRESULT (WINAPI *SetEqual)(void *, void *);
    HRESULT (WINAPI *IsEqual)(void *, void *);
    HRESULT (WINAPI *Clear)(void *);
    HRESULT (WINAPI *GetURLW)(void *, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetURLA)(void *, CHAR *, DWORD *);
    HRESULT (WINAPI *GetSP)(void *, GUID *);
    HRESULT (WINAPI *GetUserData)(void *, void *, DWORD *);
    HRESULT (WINAPI *SetSP)(void *, const GUID *);
    HRESULT (WINAPI *SetUserData)(void *, const void *, DWORD);
    HRESULT (WINAPI *GetNumComponents)(void *, DWORD *);
    HRESULT (WINAPI *GetComponentByName)(void *, const WCHAR *, void *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetComponentByIndex)(void *, DWORD, WCHAR *, DWORD *, void *, DWORD *, DWORD *);
    HRESULT (WINAPI *AddComponent)(void *, const WCHAR *, const void *, DWORD, DWORD);
} IDP8AddrVtbl_;
typedef struct IDP8Addr_ { IDP8AddrVtbl_ *lpVtbl; } IDP8Addr_;

static void test_p3_u2_dplay_utf16(void)
{
    IDP8Addr_ *addr = NULL, *addr2 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DP8Addr_, NULL, CLSCTX_INPROC_SERVER, &IID_IDP8Addr_, (void **)&addr);
    CHECK(SUCCEEDED(hr) && addr != NULL, "CoCreateInstance(DP8Address) = 0x%08lx", (unsigned long)hr);
    if (!addr) return;

    /* "Hi" + U+1F600 (0xD83D 0xDE00) + "!" */
    static const WCHAR val[] = { 'H', 'i', 0xD83D, 0xDE00, '!', 0 };
    hr = addr->lpVtbl->AddComponent(addr, L"hostname", val, (DWORD)sizeof(val), 1 /* DPNA_DATATYPE_STRING */);
    CHECK(SUCCEEDED(hr), "DP8 AddComponent = 0x%08lx", (unsigned long)hr);

    WCHAR url[256];
    DWORD nurl = 256;
    hr = addr->lpVtbl->GetURLW(addr, url, &nurl);
    CHECK(SUCCEEDED(hr), "DP8 GetURLW = 0x%08lx", (unsigned long)hr);

    hr = CoCreateInstance(&CLSID_DP8Addr_, NULL, CLSCTX_INPROC_SERVER, &IID_IDP8Addr_, (void **)&addr2);
    CHECK(SUCCEEDED(hr) && addr2 != NULL, "CoCreateInstance(DP8Address #2) = 0x%08lx", (unsigned long)hr);
    if (addr2) {
        hr = addr2->lpVtbl->BuildFromURLW(addr2, url);
        CHECK(SUCCEEDED(hr), "DP8 BuildFromURLW = 0x%08lx", (unsigned long)hr);

        WCHAR got[64];
        DWORD gsz = sizeof(got), gtype = 0;
        memset(got, 0, sizeof(got));
        hr = addr2->lpVtbl->GetComponentByName(addr2, L"hostname", got, &gsz, &gtype);
        CHECK(SUCCEEDED(hr), "DP8 GetComponentByName = 0x%08lx", (unsigned long)hr);
        CHECK(gtype == 1 && gsz == sizeof(val) && memcmp(got, val, sizeof(val)) == 0,
              "DP8 surrogate round-trip mismatch: type=%lu sz=%lu got=[%04x %04x %04x %04x %04x]",
              (unsigned long)gtype, (unsigned long)gsz, got[0], got[1], got[2], got[3], got[4]);
        addr2->lpVtbl->Release(addr2);
    }
    addr->lpVtbl->Release(addr);
}

/* ---- P3-P8: oleaut32 & mfplat 0-XMM hotpaths ---- */
static void test_p3_p8_oleaut_mf(void)
{
    CHECK(SafeArrayGetDim((SAFEARRAY *)(uintptr_t)0x10) == 0, "SafeArrayGetDim(bad) != 0");
    CHECK(SafeArrayGetElemsize((SAFEARRAY *)(uintptr_t)0x10) == 0, "SafeArrayGetElemsize(bad) != 0");

    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 4);
    CHECK(sa != NULL, "SafeArrayCreateVector failed");
    if (sa) {
        CHECK(SafeArrayGetDim(sa) == 1, "SafeArrayGetDim = %u", SafeArrayGetDim(sa));
        CHECK(SafeArrayGetElemsize(sa) == 4, "SafeArrayGetElemsize = %u", SafeArrayGetElemsize(sa));
        SafeArrayDestroy(sa);
    }

    LONG iv = 12345;
    VARIANT src, dst;
    VariantInit(&src); VariantInit(&dst);
    V_VT(&src) = VT_BYREF | VT_I4;
    V_I4REF(&src) = &iv;
    HRESULT hr = VariantCopyInd(&dst, &src);
    CHECK(hr == S_OK && V_VT(&dst) == VT_I4 && V_I4(&dst) == 12345, "VariantCopyInd failed");

    /* Banker's rounding in bank_round(), including -0.0 sign preservation */
    SHORT s = 0;
    CHECK(VarI2FromR8(2.5, &s) == S_OK && s == 2, "VarI2FromR8(2.5) = %d", (int)s);
    CHECK(VarI2FromR8(3.5, &s) == S_OK && s == 4, "VarI2FromR8(3.5) = %d", (int)s);
    CHECK(VarI2FromR8(-2.5, &s) == S_OK && s == -2, "VarI2FromR8(-2.5) = %d", (int)s);
    CHECK(VarI2FromR8(-3.5, &s) == S_OK && s == -4, "VarI2FromR8(-3.5) = %d", (int)s);
    {
        DOUBLE r1 = 1.0, r2 = 1.0;
        uint64_t b1 = 0, b2 = 0;
#ifdef _WIN64
        const uint64_t want_z = 0x0000000000000000ULL; /* x64 Win11 VarR8Round canonicalizes -0.0 -> +0.0 */
#else
        const uint64_t want_z = 0x8000000000000000ULL; /* x86 Win11 VarR8Round preserves -0.0 sign bit */
#endif
        CHECK(VarR8Round(-0.25, 0, &r1) == S_OK, "VarR8Round(-0.25, 0) failed");
        CHECK(VarR8Round(-0.5, 0, &r2) == S_OK, "VarR8Round(-0.5, 0) failed");
        memcpy(&b1, &r1, sizeof(b1));
        memcpy(&b2, &r2, sizeof(b2));
        CHECK(b1 == want_z, "VarR8Round(-0.25, 0) bits=0x%016llx (expected 0x%016llx)",
              (unsigned long long)b1, (unsigned long long)want_z);
        CHECK(b2 == want_z, "VarR8Round(-0.5, 0) bits=0x%016llx (expected 0x%016llx)",
              (unsigned long long)b2, (unsigned long long)want_z);
    }
    ULONG u4 = 0;
    CHECK(VarUI4FromR8(42.5, &u4) == S_OK && u4 == 42, "VarUI4FromR8(42.5) = %lu", (unsigned long)u4);

    DECIMAL d1, d2, dres;
    CHECK(VarDecFromDate(1.5, &d1) == S_OK, "VarDecFromDate(1.5) failed");
    CHECK(VarDecFromDate(2.25, &d2) == S_OK, "VarDecFromDate(2.25) failed");
    CHECK(VarDecAdd(&d1, &d2, &dres) == S_OK, "VarDecAdd failed");
    DOUBLE dv = 0.0;
    CHECK(VarR8FromDec(&dres, &dv) == S_OK && dv == 3.75, "VarDecAdd result = %f", dv);

    CY cy;
    CHECK(VarCyFromR4(12.5f, &cy) == S_OK && cy.int64 == 125000, "VarCyFromR4(12.5) = %lld", (long long)cy.int64);

    VARIANT a, b, r;
    VariantInit(&a); VariantInit(&b); VariantInit(&r);
    V_VT(&a) = VT_I4; V_I4(&a) = 0xF0;
    V_VT(&b) = VT_I4; V_I4(&b) = 0x3C;
    CHECK(VarAnd(&a, &b, &r) == S_OK && V_I4(&r) == 0x30, "VarAnd failed");
    CHECK(VarOr(&a, &b, &r) == S_OK && V_I4(&r) == 0xFC, "VarOr failed");

    HMODULE mf = LoadLibraryA("mfplat.dll");
    if (mf) {
        typedef LONGLONG (WINAPI *PFN_MFGetSystemTime)(void);
        typedef HRESULT (WINAPI *PFN_MFCreateAttributes)(void **, UINT32);
        PFN_MFGetSystemTime pTime = (PFN_MFGetSystemTime)GetProcAddress(mf, "MFGetSystemTime");
        PFN_MFCreateAttributes pAttr = (PFN_MFCreateAttributes)GetProcAddress(mf, "MFCreateAttributes");
        if (pTime) {
            LONGLONG t1 = pTime();
            LONGLONG t2 = pTime();
            CHECK(t1 > 0 && t2 >= t1, "MFGetSystemTime t1=%lld t2=%lld", (long long)t1, (long long)t2);
        }
        if (pAttr) {
            void *attr = NULL;
            if (SUCCEEDED(pAttr(&attr, 4)) && attr) {
                /* IMFAttributes: LockStore = slot 28, UnlockStore = slot 29 */
                void **vt = *(void ***)attr;
                HRESULT (WINAPI *LockStore)(void *) = (HRESULT (WINAPI *)(void *))vt[28];
                HRESULT (WINAPI *UnlockStore)(void *) = (HRESULT (WINAPI *)(void *))vt[29];
                ULONG (WINAPI *Rel)(void *) = (ULONG (WINAPI *)(void *))vt[2];
                CHECK(LockStore(attr) == S_OK, "IMFAttributes::LockStore failed");
                CHECK(UnlockStore(attr) == S_OK, "IMFAttributes::UnlockStore failed");
                Rel(attr);
            }
        }
        FreeLibrary(mf);
    }
}

/* ---- P3-L7: winmm waveOutPause/Restart/Reset ---- */
static void test_p3_l7_winmm(void)
{
    CHECK(waveOutPause((HWAVEOUT)(uintptr_t)0x1234) == MMSYSERR_INVALHANDLE, "waveOutPause bad handle");
    CHECK(waveOutRestart((HWAVEOUT)(uintptr_t)0x1234) == MMSYSERR_INVALHANDLE, "waveOutRestart bad handle");
    CHECK(waveOutReset((HWAVEOUT)(uintptr_t)0x1234) == MMSYSERR_INVALHANDLE, "waveOutReset bad handle");
    if (waveOutGetNumDevs() > 0) {
        WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
        HWAVEOUT hwo = NULL;
        if (waveOutOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && hwo) {
            CHECK(waveOutPause(hwo) == MMSYSERR_NOERROR, "waveOutPause failed");
            CHECK(waveOutRestart(hwo) == MMSYSERR_NOERROR, "waveOutRestart failed");
            CHECK(waveOutReset(hwo) == MMSYSERR_NOERROR, "waveOutReset failed");
            waveOutClose(hwo);
        }
    }
}

/* ---- W1313-DD1, W1313-DD2, DD5, WM_ACTIVATE: ddraw ---- */
static int g_w1_got_size = 0;
static int g_w2_got_size = 0;
static LRESULT CALLBACK dd_w1_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_SIZE) g_w1_got_size++;
    return DefWindowProcA(h, m, w, l);
}
static LRESULT CALLBACK dd_w2_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_SIZE) g_w2_got_size++;
    return DefWindowProcA(h, m, w, l);
}

static void check_rw_vtbl(const char *name, const void *vtbl)
{
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T r = VirtualQuery(vtbl, &mbi, sizeof(mbi));
    CHECK(r == sizeof(mbi) && (mbi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY)),
          "DD5 %s vtbl not writable: ret=%lu prot=0x%lx", name, (unsigned long)r, (unsigned long)mbi.Protect);
}

static const GUID IID_IDD2_  = { 0xB3A6F3E0, 0x2B43, 0x11CF, { 0xA2, 0xDE, 0x00, 0xAA, 0x00, 0xB9, 0x33, 0x56 } };
static const GUID IID_IDDS3_ = { 0xDA044E00, 0x69B2, 0x11D0, { 0xA1, 0xD5, 0x00, 0xAA, 0x00, 0xB8, 0xDF, 0xBB } };

static void test_ddraw_closure(void)
{
    WNDCLASSA wc1 = {0}, wc2 = {0};
    wc1.lpfnWndProc = dd_w1_proc; wc1.lpszClassName = "w1324_dd_w1";
    wc2.lpfnWndProc = dd_w2_proc; wc2.lpszClassName = "w1324_dd_w2";
    RegisterClassA(&wc1);
    RegisterClassA(&wc2);

    HWND w1 = CreateWindowA("w1324_dd_w1", "w1", WS_POPUP | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    HWND w2 = CreateWindowA("w1324_dd_w2", "w2", WS_POPUP | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    HWND fg = CreateWindowA("static", "fg", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(w1 && w2 && fg, "ddraw test windows failed");
    if (!w1 || !w2 || !fg) return;

    IDirectDraw *dd1 = NULL;
    IDirectDraw2 *dd2 = NULL;
    HRESULT hr = DirectDrawCreate(NULL, &dd1, NULL);
    CHECK(SUCCEEDED(hr) && dd1, "DirectDrawCreate = 0x%08lx", (unsigned long)hr);
    if (!dd1) return;
    hr = IDirectDraw_QueryInterface(dd1, &IID_IDD2_, (void **)&dd2);
    CHECK(SUCCEEDED(hr) && dd2, "QI(IDirectDraw2) = 0x%08lx", (unsigned long)hr);

    /* DD5: writable vtables */
    check_rw_vtbl("IDirectDraw", dd1->lpVtbl);
    if (dd2) check_rw_vtbl("IDirectDraw2", dd2->lpVtbl);

    hr = IDirectDraw_SetCooperativeLevel(dd1, w1, DDSCL_NORMAL);
    CHECK(hr == DD_OK, "SetCooperativeLevel(NORMAL) = 0x%08lx", (unsigned long)hr);

    PALETTEENTRY pe[256];
    memset(pe, 0, sizeof(pe));
    IDirectDrawPalette *pal = NULL;
    hr = IDirectDraw_CreatePalette(dd1, DDPCAPS_8BIT | DDPCAPS_ALLOW256, pe, &pal, NULL);
    CHECK(hr == DD_OK && pal, "CreatePalette = 0x%08lx", (unsigned long)hr);
    if (pal) { check_rw_vtbl("IDirectDrawPalette", pal->lpVtbl); IDirectDrawPalette_Release(pal); }

    /* W1313-DD2: GetDC biSizeImage == 0 and SetSurfaceDesc bmBits == client_buf */
    DDSURFACEDESC ddsd;
    memset(&ddsd, 0, sizeof(ddsd));
    ddsd.dwSize = sizeof(ddsd);
    ddsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    ddsd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    ddsd.dwWidth = 16; ddsd.dwHeight = 16;
    ddsd.ddpfPixelFormat.dwSize = sizeof(ddsd.ddpfPixelFormat);
    ddsd.ddpfPixelFormat.dwFlags = DDPF_RGB;
    ddsd.ddpfPixelFormat.dwRGBBitCount = 32;
    ddsd.ddpfPixelFormat.dwRBitMask = 0x00FF0000;
    ddsd.ddpfPixelFormat.dwGBitMask = 0x0000FF00;
    ddsd.ddpfPixelFormat.dwBBitMask = 0x000000FF;
    IDirectDrawSurface *s1 = NULL;
    hr = IDirectDraw_CreateSurface(dd1, &ddsd, &s1, NULL);
    CHECK(hr == DD_OK && s1, "CreateSurface(32bpp) = 0x%08lx", (unsigned long)hr);
    if (s1) {
        check_rw_vtbl("IDirectDrawSurface", s1->lpVtbl);
        IDirectDrawSurface3 *s3 = NULL;
        if (SUCCEEDED(IDirectDrawSurface_QueryInterface(s1, &IID_IDDS3_, (void **)&s3)) && s3) {
            check_rw_vtbl("IDirectDrawSurface3", s3->lpVtbl);
            static DWORD client_buf[16][16];
            memset(client_buf, 0x55, sizeof(client_buf));
            DDSURFACEDESC sd_set;
            memset(&sd_set, 0, sizeof(sd_set));
            sd_set.dwSize = sizeof(sd_set);
            sd_set.dwFlags = DDSD_LPSURFACE;
            sd_set.lpSurface = client_buf;
            hr = IDirectDrawSurface3_SetSurfaceDesc(s3, &sd_set, 0);
            CHECK(hr == DD_OK, "SetSurfaceDesc = 0x%08lx", (unsigned long)hr);

            HDC dc = NULL;
            hr = IDirectDrawSurface3_GetDC(s3, &dc);
            CHECK(hr == DD_OK && dc, "GetDC = 0x%08lx", (unsigned long)hr);
            if (dc) {
                HBITMAP bm = (HBITMAP)GetCurrentObject(dc, OBJ_BITMAP);
                DIBSECTION dib;
                memset(&dib, 0, sizeof(dib));
                int sz = GetObjectA(bm, sizeof(dib), &dib);
                CHECK(sz == sizeof(dib), "GetObjectA(DIBSECTION) = %d", sz);
                CHECK(dib.dsBmih.biSizeImage == 0, "W1313-DD2 biSizeImage = %lu (expected 0)",
                      (unsigned long)dib.dsBmih.biSizeImage);
                CHECK(dib.dsBm.bmBits == client_buf, "W1313-DD2 bmBits=%p expected=%p",
                      dib.dsBm.bmBits, (void *)client_buf);
                IDirectDrawSurface3_ReleaseDC(s3, dc);
            }
            IDirectDrawSurface3_Release(s3);
        }
        IDirectDrawSurface_Release(s1);
    }

    /* W1313-DD1: SetCooperativeLevel(w2, DDSCL_NORMAL) must NOT fire WM_SIZE on old exclusive w1 */
    if (dd2) {
        IDirectDraw_Release(dd1);
        dd1 = NULL;
        /* Fresh IDirectDraw2 so ddraw1_coop is false */
        IDirectDraw2_Release(dd2);
        dd2 = NULL;
        DirectDrawCreate(NULL, &dd1, NULL);
        IDirectDraw_QueryInterface(dd1, &IID_IDD2_, (void **)&dd2);
        IDirectDraw_Release(dd1);
        dd1 = NULL;

        hr = IDirectDraw2_SetCooperativeLevel(dd2, w1, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
        CHECK(hr == DD_OK, "DD2 SetCoop(w1, EXCL) = 0x%08lx", (unsigned long)hr);
        hr = IDirectDraw2_SetDisplayMode(dd2, 320, 200, 32, 0, 0);
        CHECK(hr == DD_OK, "DD2 SetDisplayMode(320x200) = 0x%08lx", (unsigned long)hr);

        g_w1_got_size = 0;
        g_w2_got_size = 0;
        hr = IDirectDraw2_SetCooperativeLevel(dd2, w2, DDSCL_NORMAL);
        CHECK(hr == DD_OK, "DD2 SetCoop(w2, NORMAL) = 0x%08lx", (unsigned long)hr);
        CHECK(g_w1_got_size == 0, "W1313-DD1 w1 unexpectedly received %d WM_SIZE", g_w1_got_size);
        CHECK(g_w2_got_size > 0, "W1313-DD1 w2 did not receive WM_SIZE");

        /* WM_ACTIVATE: resizing exclusive window smaller then reactivating restores full screen */
        RECT full_r;
        SetRect(&full_r, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
        hr = IDirectDraw2_SetCooperativeLevel(dd2, w1, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
        CHECK(hr == DD_OK, "DD2 SetCoop(w1, EXCL #2) = 0x%08lx", (unsigned long)hr);
        MoveWindow(w1, 0, 0, full_r.right - 1, full_r.bottom - 1, TRUE);
        SetForegroundWindow(fg);
        ShowWindow(w1, SW_RESTORE);
        SetForegroundWindow(w1);
        RECT cur_r;
        GetWindowRect(w1, &cur_r);
        CHECK(EqualRect(&cur_r, &full_r), "WM_ACTIVATE rect (%ld,%ld)-(%ld,%ld) != (%ld,%ld)-(%ld,%ld)",
              cur_r.left, cur_r.top, cur_r.right, cur_r.bottom,
              full_r.left, full_r.top, full_r.right, full_r.bottom);
        IDirectDraw2_SetCooperativeLevel(dd2, w1, DDSCL_NORMAL);
        IDirectDraw2_Release(dd2);
    } else if (dd1) {
        IDirectDraw_Release(dd1);
    }

    DestroyWindow(fg);
    DestroyWindow(w2);
    DestroyWindow(w1);
    UnregisterClassA("w1324_dd_w1", GetModuleHandleA(NULL));
    UnregisterClassA("w1324_dd_w2", GetModuleHandleA(NULL));
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_p3_s1_vulkan();
    test_p3_s3_ole32();
    test_p3_u2_dplay_utf16();
    test_p3_p8_oleaut_mf();
    test_p3_l7_winmm();
    test_ddraw_closure();
    CoUninitialize();
    if (g_fail) {
        printf("WAVE_1324_TRACK4_PASS3_DDRAW FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1324_TRACK4_PASS3_DDRAW OK\n");
    return 0;
}

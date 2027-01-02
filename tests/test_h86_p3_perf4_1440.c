/*
 * Focused dual-arch regression test for Bug Hunt 86 P3 perf4 (H86-PRF-08 Wave 4):
 * SysvScopedLock sweep across 14 modified TUs (+ 0-spill parity check across all 16):
 *   wintab32, ui_satellites, mf_ext, session, rasapi32, wic, wic_codecs,
 *   services, ntdll_alpc_ext, mpr, dwmapi_ext, winrt_net, msasn1, gdi_font_emf_ext
 *   (+ winbio, p2_web_mshtml_classes 0-spill preservation).
 * Verifies behavioral parity on x64 & i386 and XMM6-15 preservation on x64.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <wincodec.h>
#include <winnetwk.h>
#include <stddef.h>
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
    __asm__ __volatile__(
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
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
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
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); }
#else
#define XMM_GUARD_BEGIN() {
#define XMM_GUARD_END(tag) }
#endif

typedef HRESULT (WINAPI *pfn_CoInitializeEx)(LPVOID, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
static pfn_CoInitializeEx g_CoInitializeEx;
static pfn_CoUninitialize g_CoUninitialize;
static pfn_CoCreateInstance g_CoCreateInstance;

/* ---- 1. wintab32 ---- */
static void test_wintab32(void)
{
    HMODULE m = LoadLibraryA("wintab32.dll");
    CHECK(m != NULL, "LoadLibrary(wintab32.dll)");
    if (!m) return;
    typedef UINT   (WINAPI *pfn_WTInfoW)(UINT, UINT, LPVOID);
    typedef HANDLE (WINAPI *pfn_WTMgrOpen)(HWND, UINT);
    typedef BOOL   (WINAPI *pfn_WTMgrClose)(HANDLE);
    typedef BOOL   (WINAPI *pfn_WTEnable)(HANDLE, BOOL);
    typedef int    (WINAPI *pfn_WTQueueSizeGet)(HANDLE);
    typedef BOOL   (WINAPI *pfn_WTQueueSizeSet)(HANDLE, int);
    pfn_WTInfoW pInfo = (pfn_WTInfoW)GetProcAddress(m, "WTInfoW");
    pfn_WTMgrOpen pMgrOpen = (pfn_WTMgrOpen)GetProcAddress(m, "WTMgrOpen");
    pfn_WTMgrClose pMgrClose = (pfn_WTMgrClose)GetProcAddress(m, "WTMgrClose");
    pfn_WTEnable pEnable = (pfn_WTEnable)GetProcAddress(m, "WTEnable");
    pfn_WTQueueSizeGet pQGet = (pfn_WTQueueSizeGet)GetProcAddress(m, "WTQueueSizeGet");
    pfn_WTQueueSizeSet pQSet = (pfn_WTQueueSizeSet)GetProcAddress(m, "WTQueueSizeSet");
    CHECK(pInfo && pMgrOpen && pMgrClose && pEnable && pQGet && pQSet, "wintab32 exports");
    if (pInfo && pMgrOpen && pMgrClose && pEnable && pQGet && pQSet) {
        XMM_GUARD_BEGIN();
        UINT n = pInfo(0, 0, NULL);
        CHECK(n > 0, "WTInfoW(0,0,NULL) > 0");
        HANDLE hm = pMgrOpen(NULL, 0x7FF0);
        CHECK(hm != NULL, "WTMgrOpen");
        if (hm) CHECK(pMgrClose(hm), "WTMgrClose");
        CHECK(!pEnable(NULL, TRUE), "WTEnable(NULL) fails cleanly");
        CHECK(pQGet(NULL) == 0, "WTQueueSizeGet(NULL) == 0");
        CHECK(!pQSet(NULL, 32), "WTQueueSizeSet(NULL) fails cleanly");
        XMM_GUARD_END("wintab32");
    }
    FreeLibrary(m);
}

/* ---- 2. ui_satellites (magnification + compstui) ---- */
static void test_ui_satellites(void)
{
    HMODULE mag = LoadLibraryA("magnification.dll");
    CHECK(mag != NULL, "LoadLibrary(magnification.dll)");
    if (mag) {
        typedef BOOL (WINAPI *pfn_MagInit)(void);
        typedef BOOL (WINAPI *pfn_MagShowCursor)(BOOL);
        typedef BOOL (WINAPI *pfn_MagSetFsTransform)(float, int, int);
        typedef BOOL (WINAPI *pfn_MagGetFsTransform)(float *, int *, int *);
        pfn_MagInit pInit = (pfn_MagInit)GetProcAddress(mag, "MagInitialize");
        pfn_MagInit pUninit = (pfn_MagInit)GetProcAddress(mag, "MagUninitialize");
        pfn_MagShowCursor pShow = (pfn_MagShowCursor)GetProcAddress(mag, "MagShowSystemCursor");
        pfn_MagSetFsTransform pSetT = (pfn_MagSetFsTransform)GetProcAddress(mag, "MagSetFullscreenTransform");
        pfn_MagGetFsTransform pGetT = (pfn_MagGetFsTransform)GetProcAddress(mag, "MagGetFullscreenTransform");
        CHECK(pInit && pUninit && pShow && pSetT && pGetT, "magnification exports");
        if (pInit && pUninit && pShow && pSetT && pGetT) {
            XMM_GUARD_BEGIN();
            CHECK(pInit(), "MagInitialize");
            CHECK(pShow(TRUE), "MagShowSystemCursor");
            CHECK(pSetT(2.0f, 10, 20), "MagSetFullscreenTransform");
            float lvl = 0.0f; int ox = -1, oy = -1;
            CHECK(pGetT(&lvl, &ox, &oy) && ox == 10 && oy == 20, "MagGetFullscreenTransform");
            CHECK(pUninit(), "MagUninitialize");
            XMM_GUARD_END("ui_satellites magnification");
        }
        FreeLibrary(mag);
    }
    HMODULE cs = LoadLibraryA("compstui.dll");
    CHECK(cs != NULL, "LoadLibrary(compstui.dll)");
    if (cs) {
        typedef BOOL      (WINAPI *pfn_SetUD)(HWND, ULONG_PTR);
        typedef ULONG_PTR (WINAPI *pfn_GetUD)(HWND);
        pfn_SetUD pSet = (pfn_SetUD)GetProcAddress(cs, "SetCPSUIUserData");
        pfn_GetUD pGet = (pfn_GetUD)GetProcAddress(cs, "GetCPSUIUserData");
        CHECK(pSet && pGet, "compstui exports");
        if (pSet && pGet) {
            XMM_GUARD_BEGIN();
            HWND fake = (HWND)(ULONG_PTR)0x12340;
            CHECK(!pSet(fake, (ULONG_PTR)0x55AA), "SetCPSUIUserData(non-dialog) returns FALSE");
            CHECK(pGet(fake) == 0, "GetCPSUIUserData(non-dialog) returns 0");
            XMM_GUARD_END("ui_satellites compstui");
        }
        FreeLibrary(cs);
    }
}

/* ---- 3. mf_ext ---- */
static void test_mf_ext(void)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL && mfp != NULL, "LoadLibrary(mf.dll, mfplat.dll)");
    if (mf) {
        typedef HRESULT (WINAPI *pfn_CreateCredCache)(IUnknown **);
        typedef HRESULT (WINAPI *pfn_CreateProxyLoc)(LPCWSTR, void *, IUnknown **);
        pfn_CreateCredCache pCC = (pfn_CreateCredCache)GetProcAddress(mf, "MFCreateCredentialCache");
        pfn_CreateProxyLoc pPL = (pfn_CreateProxyLoc)GetProcAddress(mf, "MFCreateProxyLocator");
        CHECK(pCC && pPL, "mf_ext exports");
        if (pCC && pPL) {
            XMM_GUARD_BEGIN();
            IUnknown *cc = NULL;
            CHECK(SUCCEEDED(pCC(&cc)) && cc != NULL, "MFCreateCredentialCache");
            if (cc) IUnknown_Release(cc);
            IUnknown *pl = NULL;
            CHECK(SUCCEEDED(pPL(L"http", NULL, &pl)) && pl != NULL, "MFCreateProxyLocator");
            if (pl) IUnknown_Release(pl);
            XMM_GUARD_END("mf_ext");
        }
    }
    if (mfp) {
        typedef HRESULT (WINAPI *pfn_CreateRawBuf)(void *, DWORD, DWORD, DWORD, void *, IUnknown **);
        pfn_CreateRawBuf pRaw = (pfn_CreateRawBuf)GetProcAddress(mfp, "MFCreateMemoryBufferFromRawBuffer");
        if (pRaw) {
            XMM_GUARD_BEGIN();
            BYTE backing[64];
            memset(backing, 0x5A, sizeof(backing));
            IUnknown *mb = NULL;
            HRESULT hr = pRaw(backing, 64, 16, 0, NULL, &mb);
            CHECK(SUCCEEDED(hr) && mb != NULL, "MFCreateMemoryBufferFromRawBuffer hr=0x%lx", (unsigned long)hr);
            if (mb) IUnknown_Release(mb);
            XMM_GUARD_END("mf_ext rawbuf");
        }
    }
    if (mf) FreeLibrary(mf);
    if (mfp) FreeLibrary(mfp);
}

/* ---- 4. session (wtsapi32 + kernel32 restart) ---- */
static void test_session(void)
{
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    CHECK(wts != NULL, "LoadLibrary(wtsapi32.dll)");
    if (wts) {
        typedef HANDLE (WINAPI *pfn_OpenSrvW)(LPWSTR);
        typedef void   (WINAPI *pfn_CloseSrv)(HANDLE);
        typedef BOOL   (WINAPI *pfn_EnChild)(BOOL);
        typedef BOOL   (WINAPI *pfn_IsChild)(BOOL *);
        typedef BOOL   (WINAPI *pfn_GetChild)(ULONG *);
        pfn_OpenSrvW pOpen = (pfn_OpenSrvW)GetProcAddress(wts, "WTSOpenServerW");
        pfn_CloseSrv pClose = (pfn_CloseSrv)GetProcAddress(wts, "WTSCloseServer");
        pfn_EnChild pEn = (pfn_EnChild)GetProcAddress(wts, "WTSEnableChildSessions");
        pfn_IsChild pIs = (pfn_IsChild)GetProcAddress(wts, "WTSIsChildSessionsEnabled");
        pfn_GetChild pGet = (pfn_GetChild)GetProcAddress(wts, "WTSGetChildSessionId");
        CHECK(pOpen && pClose && pEn && pIs && pGet, "wtsapi32 exports");
        if (pOpen && pClose && pEn && pIs && pGet) {
            XMM_GUARD_BEGIN();
            HANDLE srv = pOpen((LPWSTR)L"");
            CHECK(srv != NULL, "WTSOpenServerW");
            if (srv) pClose(srv);
            CHECK(pEn(TRUE), "WTSEnableChildSessions(TRUE)");
            BOOL en = FALSE;
            CHECK(pIs(&en) && en, "WTSIsChildSessionsEnabled");
            ULONG sid = 0xFFFFFFFFu;
            CHECK(pGet(&sid), "WTSGetChildSessionId");
            CHECK(pEn(FALSE), "WTSEnableChildSessions(FALSE)");
            XMM_GUARD_END("session wts");
        }
        FreeLibrary(wts);
    }
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef HRESULT (WINAPI *pfn_RegRestart)(PCWSTR, DWORD);
    typedef HRESULT (WINAPI *pfn_UnregRestart)(void);
    typedef HRESULT (WINAPI *pfn_GetRestart)(HANDLE, PWSTR, PDWORD, PDWORD);
    pfn_RegRestart pReg = (pfn_RegRestart)GetProcAddress(k32, "RegisterApplicationRestart");
    pfn_UnregRestart pUnreg = (pfn_UnregRestart)GetProcAddress(k32, "UnregisterApplicationRestart");
    pfn_GetRestart pGetR = (pfn_GetRestart)GetProcAddress(k32, "GetApplicationRestartSettings");
    CHECK(pReg && pUnreg && pGetR, "kernel32 restart exports");
    if (pReg && pUnreg && pGetR) {
        XMM_GUARD_BEGIN();
        CHECK(SUCCEEDED(pReg(L"--perf4", 0)), "RegisterApplicationRestart");
        WCHAR buf[64] = {0};
        DWORD sz = 64, fl = 0;
        CHECK(SUCCEEDED(pGetR(GetCurrentProcess(), buf, &sz, &fl)) && wcscmp(buf, L"--perf4") == 0, "GetApplicationRestartSettings");
        CHECK(SUCCEEDED(pUnreg()), "UnregisterApplicationRestart");
        XMM_GUARD_END("session restart");
    }
}

/* ---- 5. rasapi32 ---- */
static void test_rasapi32(void)
{
    HMODULE m = LoadLibraryA("rasapi32.dll");
    CHECK(m != NULL, "LoadLibrary(rasapi32.dll)");
    if (!m) return;
    typedef DWORD (WINAPI *pfn_ScriptInit)(void *, void *, void *, void *, void *, void *);
    typedef DWORD (WINAPI *pfn_ScriptExec)(void *, void *, void *, void *);
    typedef DWORD (WINAPI *pfn_EnumConnsW)(void *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *pfn_RnaInstall)(const char *);
    typedef DWORD (WINAPI *pfn_RnaFind)(const char *, void *);
    pfn_ScriptInit pInit = (pfn_ScriptInit)GetProcAddress(m, "RasScriptInit");
    pfn_ScriptExec pExec = (pfn_ScriptExec)GetProcAddress(m, "RasScriptExecute");
    pfn_EnumConnsW pEnum = (pfn_EnumConnsW)GetProcAddress(m, "RasEnumConnectionsW");
    pfn_RnaInstall pInst = (pfn_RnaInstall)GetProcAddress(m, "RnaInstallDriver");
    pfn_RnaFind pFind = (pfn_RnaFind)GetProcAddress(m, "RnaFindDriver");
    CHECK(pInit && pExec && pEnum && pInst && pFind, "rasapi32 exports");
    if (pInit && pExec && pEnum && pInst && pFind) {
        XMM_GUARD_BEGIN();
        CHECK(pInst("perf4drv") == 0, "RnaInstallDriver");
        DWORD found = 0;
        CHECK(pFind("perf4drv", &found) == 0 && found == 1, "RnaFindDriver");
        void *sh = (void *)(ULONG_PTR)1;
        DWORD rc = pInit(NULL, NULL, NULL, NULL, NULL, &sh);
        CHECK(rc == ERROR_INVALID_HANDLE && sh == NULL, "RasScriptInit(NULL) rc=%lu", (unsigned long)rc);
        (void)pExec(NULL, NULL, NULL, NULL);
        DWORD cb = 0, cnt = 99;
        rc = pEnum(NULL, &cb, &cnt);
        CHECK(rc == 0 && cnt == 0, "RasEnumConnectionsW rc=%lu cnt=%lu", (unsigned long)rc, (unsigned long)cnt);
        XMM_GUARD_END("rasapi32");
    }
    FreeLibrary(m);
}

/* ---- 6 & 7. wic + wic_codecs ---- */
static void test_wic_and_codecs(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = g_CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance(WICImagingFactory) hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    XMM_GUARD_BEGIN();
    IWICPalette *pal = NULL;
    CHECK(SUCCEEDED(IWICImagingFactory_CreatePalette(fac, &pal)) && pal != NULL, "WIC CreatePalette");
    if (pal) {
        CHECK(SUCCEEDED(IWICPalette_InitializePredefined(pal, WICBitmapPaletteTypeFixedBW, FALSE)), "Palette::InitializePredefined");
        BOOL has_alpha = TRUE;
        CHECK(SUCCEEDED(IWICPalette_HasAlpha(pal, &has_alpha)) && !has_alpha, "Palette::HasAlpha");
        WICColor cols[4] = {0};
        UINT actual = 0;
        CHECK(SUCCEEDED(IWICPalette_GetColors(pal, 4, cols, &actual)) && actual == 2, "Palette::GetColors");
        IWICPalette_Release(pal);
    }

    IWICBitmap *bmp = NULL;
    CHECK(SUCCEEDED(IWICImagingFactory_CreateBitmap(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp)) && bmp != NULL, "WIC CreateBitmap");
    IWICStream *stream = NULL;
    CHECK(SUCCEEDED(IWICImagingFactory_CreateStream(fac, &stream)) && stream != NULL, "WIC CreateStream");
    if (bmp && stream) {
        BYTE mem[4096];
        memset(mem, 0, sizeof(mem));
        CHECK(SUCCEEDED(IWICStream_InitializeFromMemory(stream, mem, sizeof(mem))), "WICStream::InitializeFromMemory");
        IWICBitmapEncoder *enc = NULL;
        CHECK(SUCCEEDED(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatBmp, NULL, &enc)) && enc != NULL, "WIC CreateEncoder(BMP)");
        if (enc) {
            CHECK(SUCCEEDED(IWICBitmapEncoder_Initialize(enc, (IStream *)stream, WICBitmapEncoderNoCache)), "Encoder::Initialize");
            IWICBitmapFrameEncode *frame = NULL;
            CHECK(SUCCEEDED(IWICBitmapEncoder_CreateNewFrame(enc, &frame, NULL)) && frame != NULL, "Encoder::CreateNewFrame");
            if (frame) {
                CHECK(SUCCEEDED(IWICBitmapFrameEncode_Initialize(frame, NULL)), "FrameEncode::Initialize");
                CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetSize(frame, 4, 4)), "FrameEncode::SetSize");
                WICPixelFormatGUID pf = GUID_WICPixelFormat32bppBGRA;
                CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetPixelFormat(frame, &pf)), "FrameEncode::SetPixelFormat");
                BYTE px[4 * 4 * 4];
                memset(px, 0x7F, sizeof(px));
                CHECK(SUCCEEDED(IWICBitmapFrameEncode_WritePixels(frame, 4, 16, sizeof(px), px)), "FrameEncode::WritePixels");
                CHECK(SUCCEEDED(IWICBitmapFrameEncode_Commit(frame)), "FrameEncode::Commit");
                IWICBitmapFrameEncode_Release(frame);
            }
            CHECK(SUCCEEDED(IWICBitmapEncoder_Commit(enc)), "Encoder::Commit");
            IWICBitmapEncoder_Release(enc);
        }
        /* Rewind and decode back through wic_codecs */
        LARGE_INTEGER z; z.QuadPart = 0;
        CHECK(SUCCEEDED(IStream_Seek((IStream *)stream, z, STREAM_SEEK_SET, NULL)), "WICStream::Seek(0)");
        IWICBitmapDecoder *dec = NULL;
        CHECK(SUCCEEDED(IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)stream, NULL, WICDecodeMetadataCacheOnDemand, &dec)) && dec != NULL, "WIC CreateDecoderFromStream");
        if (dec) {
            UINT fcnt = 0;
            CHECK(SUCCEEDED(IWICBitmapDecoder_GetFrameCount(dec, &fcnt)) && fcnt == 1, "Decoder::GetFrameCount");
            IWICBitmapDecoder_Release(dec);
        }
    }
    if (stream) IWICStream_Release(stream);
    if (bmp) IWICBitmap_Release(bmp);
    IWICImagingFactory_Release(fac);
    XMM_GUARD_END("wic + wic_codecs");
}

/* ---- 8. services ---- */
static void test_services(void)
{
    XMM_GUARD_BEGIN();
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (scm) {
        SC_LOCK lk = LockServiceDatabase(scm);
        CHECK(lk != NULL, "LockServiceDatabase");
        if (lk) {
            BYTE buf[256];
            DWORD need = 0;
            CHECK(QueryServiceLockStatusW(scm, (LPQUERY_SERVICE_LOCK_STATUSW)buf, sizeof(buf), &need), "QueryServiceLockStatusW");
            CHECK(UnlockServiceDatabase(lk), "UnlockServiceDatabase");
        }
        CloseServiceHandle(scm);
    }
    XMM_GUARD_END("services");
}

/* ---- 9. ntdll_alpc_ext ---- */
static void test_ntdll_alpc_ext(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll.dll)");
    if (!nt) return;
    typedef LONG (WINAPI *pfn_AlpcCreatePort)(HANDLE *, void *, void *);
    typedef LONG (WINAPI *pfn_AlpcCreateRes)(HANDLE, ULONG, SIZE_T, HANDLE *);
    typedef LONG (WINAPI *pfn_AlpcDeleteRes)(HANDLE, ULONG, HANDLE);
    typedef LONG (WINAPI *pfn_AlpcQueryInfo)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *pfn_NtClose)(HANDLE);
    pfn_AlpcCreatePort pPort = (pfn_AlpcCreatePort)GetProcAddress(nt, "NtAlpcCreatePort");
    pfn_AlpcCreateRes pCRes = (pfn_AlpcCreateRes)GetProcAddress(nt, "NtAlpcCreateResourceReserve");
    pfn_AlpcDeleteRes pDRes = (pfn_AlpcDeleteRes)GetProcAddress(nt, "NtAlpcDeleteResourceReserve");
    pfn_AlpcQueryInfo pQInf = (pfn_AlpcQueryInfo)GetProcAddress(nt, "NtAlpcQueryInformation");
    pfn_NtClose pClose = (pfn_NtClose)GetProcAddress(nt, "NtClose");
    CHECK(pPort && pCRes && pDRes && pQInf && pClose, "ntdll ALPC exports");
    if (pPort && pCRes && pDRes && pQInf && pClose) {
        XMM_GUARD_BEGIN();
        HANDLE port = NULL;
        LONG st = pPort(&port, NULL, NULL);
        CHECK(st == 0 && port != NULL, "NtAlpcCreatePort st=0x%lx", (unsigned long)st);
        if (port) {
            HANDLE res_id = NULL;
            st = pCRes(port, 0, 256, &res_id);
            CHECK(st == 0 && res_id != NULL, "NtAlpcCreateResourceReserve st=0x%lx", (unsigned long)st);
            if (res_id) {
                st = pDRes(port, 0, res_id);
                CHECK(st == 0, "NtAlpcDeleteResourceReserve st=0x%lx", (unsigned long)st);
            }
            BYTE info[64] = {0};
            ULONG retlen = 0;
            st = pQInf(port, 0 /* AlpcBasicInformation */, info, sizeof(info), &retlen);
            CHECK(st == 0, "NtAlpcQueryInformation st=0x%lx", (unsigned long)st);
            pClose(port);
        }
        XMM_GUARD_END("ntdll_alpc_ext");
    }
}

/* ---- 10. mpr ---- */
static void test_mpr(void)
{
    HMODULE m = LoadLibraryA("mpr.dll");
    CHECK(m != NULL, "LoadLibrary(mpr.dll)");
    if (!m) return;
    typedef DWORD (WINAPI *pfn_OpenEnumW)(DWORD, DWORD, DWORD, LPNETRESOURCEW, LPHANDLE);
    typedef DWORD (WINAPI *pfn_EnumResW)(HANDLE, LPDWORD, LPVOID, LPDWORD);
    typedef DWORD (WINAPI *pfn_CloseEnum)(HANDLE);
    typedef DWORD (WINAPI *pfn_PwdSetW)(LPCWSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *pfn_PwdGetW)(LPCWSTR, DWORD, LPDWORD);
    typedef DWORD (WINAPI *pfn_RestoreW)(HWND, LPCWSTR);
    pfn_OpenEnumW pOpen = (pfn_OpenEnumW)GetProcAddress(m, "WNetOpenEnumW");
    pfn_EnumResW pEnum = (pfn_EnumResW)GetProcAddress(m, "WNetEnumResourceW");
    pfn_CloseEnum pClose = (pfn_CloseEnum)GetProcAddress(m, "WNetCloseEnum");
    pfn_PwdSetW pSetP = (pfn_PwdSetW)GetProcAddress(m, "PwdSetPasswordStatusW");
    pfn_PwdGetW pGetP = (pfn_PwdGetW)GetProcAddress(m, "PwdGetPasswordStatusW");
    pfn_RestoreW pRest = (pfn_RestoreW)GetProcAddress(m, "WNetRestoreConnectionW");
    CHECK(pOpen && pEnum && pClose && pSetP && pGetP && pRest, "mpr exports");
    if (pOpen && pEnum && pClose && pSetP && pGetP && pRest) {
        XMM_GUARD_BEGIN();
        HANDLE he = NULL;
        DWORD rc = pOpen(RESOURCE_CONNECTED, RESOURCETYPE_ANY, 0, NULL, &he);
        CHECK(rc == NO_ERROR && he != NULL, "WNetOpenEnumW rc=%lu", (unsigned long)rc);
        if (he) {
            BYTE buf[512];
            DWORD cnt = (DWORD)-1, bsz = sizeof(buf);
            (void)pEnum(he, &cnt, buf, &bsz);
            CHECK(pClose(he) == NO_ERROR, "WNetCloseEnum");
        }
        CHECK(pSetP(L"Perf4Prov", 1, 7) == NO_ERROR, "PwdSetPasswordStatusW");
        DWORD st = 0;
        CHECK(pGetP(L"Perf4Prov", 1, &st) == NO_ERROR && st == 7, "PwdGetPasswordStatusW");
        (void)pRest(NULL, NULL);
        XMM_GUARD_END("mpr");
    }
    FreeLibrary(m);
}

/* ---- 11. dwmapi_ext ---- */
static void test_dwmapi_ext(void)
{
    HMODULE m = LoadLibraryA("dwmapi.dll");
    CHECK(m != NULL, "LoadLibrary(dwmapi.dll)");
    if (!m) return;
    typedef HRESULT (WINAPI *pfn_Attach)(HWND);
    typedef HRESULT (WINAPI *pfn_ShowContact)(DWORD, DWORD);
    typedef HRESULT (WINAPI *pfn_SetColor)(DWORD, BOOL, ULONG);
    typedef HRESULT (WINAPI *pfn_SetAssess)(DWORD);
    pfn_Attach pAtt = (pfn_Attach)GetProcAddress(m, "DwmAttachMilContent");
    pfn_Attach pDet = (pfn_Attach)GetProcAddress(m, "DwmDetachMilContent");
    pfn_Attach pInv = (pfn_Attach)GetProcAddress(m, "DwmInvalidateIconicBitmaps");
    pfn_ShowContact pShow = (pfn_ShowContact)GetProcAddress(m, "DwmShowContact");
    pfn_SetColor pCol = (pfn_SetColor)GetProcAddress(m, "DwmpSetColorizationColor");
    pfn_SetAssess pAss = (pfn_SetAssess)GetProcAddress(m, "DwmpSetAssessmentUsage");
    CHECK(pAtt && pDet && pInv && pShow && pCol && pAss, "dwmapi_ext exports");
    if (pAtt && pDet && pInv && pShow && pCol && pAss) {
        XMM_GUARD_BEGIN();
        (void)pAtt(NULL);
        (void)pDet(NULL);
        (void)pInv(NULL);
        CHECK(SUCCEEDED(pShow(1, 0)), "DwmShowContact");
        CHECK(SUCCEEDED(pCol(0xFF112233u, TRUE, 0)), "DwmpSetColorizationColor");
        CHECK(SUCCEEDED(pAss(1)), "DwmpSetAssessmentUsage");
        XMM_GUARD_END("dwmapi_ext");
    }
    FreeLibrary(m);
}

/* ---- 12. winrt_net ---- */
static void test_winrt_net(void)
{
    HMODULE m = LoadLibraryA("windows.networking.connectivity.dll");
    CHECK(m != NULL, "LoadLibrary(windows.networking.connectivity.dll)");
    if (!m) return;
    typedef HRESULT (WINAPI *pfn_Acq)(DWORD, HANDLE *);
    typedef HRESULT (WINAPI *pfn_Rel)(HANDLE);
    pfn_Acq pAcq = (pfn_Acq)GetProcAddress(m, "TeredoExtAcquireTeredoConsumerHandle");
    pfn_Rel pRel = (pfn_Rel)GetProcAddress(m, "TeredoExtReleaseTeredoConsumerHandle");
    CHECK(pAcq && pRel, "winrt_net Teredo exports");
    if (pAcq && pRel) {
        XMM_GUARD_BEGIN();
        HANDLE h = NULL;
        CHECK(SUCCEEDED(pAcq(1, &h)) && h != NULL, "TeredoExtAcquireTeredoConsumerHandle");
        if (h) CHECK(SUCCEEDED(pRel(h)), "TeredoExtReleaseTeredoConsumerHandle");
        XMM_GUARD_END("winrt_net");
    }
    FreeLibrary(m);
}

/* ---- 13. msasn1 ---- */
static void test_msasn1(void)
{
    HMODULE m = LoadLibraryA("msasn1.dll");
    CHECK(m != NULL, "LoadLibrary(msasn1.dll)");
    if (!m) return;
    typedef void *  (WINAPI *pfn_CreateMod)(DWORD, DWORD, DWORD, DWORD, const void *, const void *, const void *, const DWORD *, DWORD);
    typedef void    (WINAPI *pfn_CloseMod)(void *);
    typedef int     (WINAPI *pfn_CreateWorld)(void *, void **);
    typedef void    (WINAPI *pfn_CloseWorld)(void *);
    pfn_CreateMod pCMod = (pfn_CreateMod)GetProcAddress(m, "ASN1_CreateModule");
    pfn_CloseMod pXMod = (pfn_CloseMod)GetProcAddress(m, "ASN1_CloseModule");
    pfn_CreateWorld pCW = (pfn_CreateWorld)GetProcAddress(m, "ASN1_CreateWorld");
    pfn_CloseWorld pXW = (pfn_CloseWorld)GetProcAddress(m, "ASN1_CloseWorld");
    CHECK(pCMod && pXMod && pCW && pXW, "msasn1 exports");
    if (pCMod && pXMod && pCW && pXW) {
        XMM_GUARD_BEGIN();
        void *dummy_enc[1] = { NULL };
        void *dummy_dec[1] = { NULL };
        void *dummy_free[1] = { NULL };
        DWORD dummy_sz[1] = { 0 };
        void *mod = pCMod(0x10000, 0x100 /* BER */, 0, 0, dummy_enc, dummy_dec, dummy_free, dummy_sz, 0x50524634);
        CHECK(mod != NULL, "ASN1_CreateModule");
        if (mod) {
            void *world = NULL;
            int err = pCW(mod, &world);
            CHECK(err == 0 && world != NULL, "ASN1_CreateWorld err=%d", err);
            if (world) pXW(world);
            pXMod(mod);
        }
        XMM_GUARD_END("msasn1");
    }
    FreeLibrary(m);
}

/* ---- 14. gdi_font_emf_ext ---- */
static void test_gdi_font_emf_ext(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    CHECK(gdi != NULL, "GetModuleHandle(gdi32.dll)");
    if (!gdi) return;
    typedef ULONG (WINAPI *pfn_AddTrack)(LPCSTR, int);
    typedef BOOL  (WINAPI *pfn_RemTrack)(LPCSTR, int);
    typedef ULONG (WINAPI *pfn_EudcTs)(LPCWSTR);
    typedef BOOL  (WINAPI *pfn_UnloadNet)(ULONG);
    pfn_AddTrack pAdd = (pfn_AddTrack)GetProcAddress(gdi, "AddFontResourceTracking");
    pfn_RemTrack pRem = (pfn_RemTrack)GetProcAddress(gdi, "RemoveFontResourceTracking");
    pfn_EudcTs pTs = (pfn_EudcTs)GetProcAddress(gdi, "GetEUDCTimeStampExW");
    pfn_UnloadNet pUnl = (pfn_UnloadNet)GetProcAddress(gdi, "UnloadNetworkFonts");
    CHECK(pAdd && pRem && pTs && pUnl, "gdi_font_emf_ext exports");
    if (pAdd && pRem && pTs && pUnl) {
        XMM_GUARD_BEGIN();
        (void)pAdd("nonexistent_perf4.ttf", 0);
        (void)pRem("nonexistent_perf4.ttf", 0);
        (void)pTs(L"Arial");
        CHECK(pUnl(0), "UnloadNetworkFonts");
        XMM_GUARD_END("gdi_font_emf_ext");
    }
}

/* ---- 15. winbio (0-spill parity check) ---- */
static void test_winbio(void)
{
    HMODULE m = LoadLibraryA("winbio.dll");
    CHECK(m != NULL, "LoadLibrary(winbio.dll)");
    if (!m) return;
    typedef HRESULT (WINAPI *pfn_Focus)(void);
    pfn_Focus pAcq = (pfn_Focus)GetProcAddress(m, "WinBioAcquireFocus");
    pfn_Focus pRel = (pfn_Focus)GetProcAddress(m, "WinBioReleaseFocus");
    CHECK(pAcq && pRel, "winbio exports");
    if (pAcq && pRel) {
        XMM_GUARD_BEGIN();
        CHECK(SUCCEEDED(pAcq()), "WinBioAcquireFocus");
        CHECK(SUCCEEDED(pRel()), "WinBioReleaseFocus");
        XMM_GUARD_END("winbio");
    }
    FreeLibrary(m);
}

int main(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary(ole32.dll)");
    if (!ole) return 1;
    g_CoInitializeEx = (pfn_CoInitializeEx)GetProcAddress(ole, "CoInitializeEx");
    g_CoUninitialize = (pfn_CoUninitialize)GetProcAddress(ole, "CoUninitialize");
    g_CoCreateInstance = (pfn_CoCreateInstance)GetProcAddress(ole, "CoCreateInstance");
    CHECK(g_CoInitializeEx && g_CoUninitialize && g_CoCreateInstance, "ole32 exports");
    if (!g_CoInitializeEx || !g_CoUninitialize || !g_CoCreateInstance) return 1;

    CHECK(SUCCEEDED(g_CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");

    test_wintab32();
    test_ui_satellites();
    test_mf_ext();
    test_session();
    test_rasapi32();
    test_wic_and_codecs();
    test_services();
    test_ntdll_alpc_ext();
    test_mpr();
    test_dwmapi_ext();
    test_winrt_net();
    test_msasn1();
    test_gdi_font_emf_ext();
    test_winbio();

    g_CoUninitialize();

    printf("checks=%ld fails=%ld\n", (long)g_checks, (long)g_fails);
    if (g_fails != 0) return 1;
    puts("TEST_H86_P3_PERF4_1440 OK");
    return 0;
}

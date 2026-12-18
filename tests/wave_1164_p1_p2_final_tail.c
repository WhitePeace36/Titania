/*
 * Wave 1164: P1+P2 final tail stub burn-down & missing exports regression test.
 * Covers wininet, schannel, dplayx, comdlg32, wer, kernelbase/ntdsapi,
 * ucrtbase, msvcrt, wmvcore, combase, ddraw (+3), d3dim (13), d3dim700 (18).
 */
#define COBJMACROS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK wave1164_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_veh_jb, 1);
}

#define EXPECT_AV(stmt, msg) do { \
    g_veh_code = 0; \
    if (setjmp(g_veh_jb) == 0) { \
        g_veh_armed = 1; \
        stmt; \
        g_veh_armed = 0; \
        CHECK(0, msg " (did not fault)"); \
    } else { \
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, msg); \
    } \
} while (0)

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, msg, (unsigned long)GetLastError()); } \
} while (0)

/* Minimal DirectDraw7/Surface/Palette ABI definitions (no -lddraw needed) */
static const GUID kIID_IDirectDraw7 = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };
static const GUID kIID_IDirect3DHALDevice = { 0x84e63de0, 0x46aa, 0x11cf, { 0x81, 0x6f, 0x00, 0x00, 0xc0, 0x20, 0x15, 0x6e } };

typedef struct {
    DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount;
    DWORD dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask;
} TT_DDPIXELFORMAT;

typedef struct { DWORD dwCaps, dwCaps2, dwCaps3, dwCaps4; } TT_DDSCAPS2;
typedef struct { DWORD lo, hi; } TT_DDCOLORKEY;

typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG  lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    TT_DDCOLORKEY ckDestOverlay, ckDestBlt, ckSrcOverlay, ckSrcBlt;
    TT_DDPIXELFORMAT pf;
    TT_DDSCAPS2 caps;
    DWORD dwTextureStage;
} TT_DDSD2;

#define TT_DD_OK                 ((HRESULT)0)
#define TT_DDERR_INVALIDPARAMS   ((HRESULT)0x80070057u)
#define TT_DDERR_OUTOFMEMORY     ((HRESULT)0x8007000Eu)
#define TT_DDERR_UNSUPPORTED     ((HRESULT)0x80004001u)
#define TT_DDERR_NOHWND          ((HRESULT)0x88760239u)
#define TT_DDERR_SURFACEBUSY     ((HRESULT)0x887601AEu)
#define TT_DDERR_NOTLOCKED       ((HRESULT)0x88760248u)
#define TT_DDSD_CAPS             0x00000001u
#define TT_DDSD_HEIGHT           0x00000002u
#define TT_DDSD_WIDTH            0x00000004u
#define TT_DDSD_PIXELFORMAT      0x00001000u
#define TT_DDSCAPS_OFFSCREENPLAIN 0x00000040u
#define TT_DDSCAPS_3DDEVICE      0x00002000u
#define TT_DDSCAPS_SYSTEMMEMORY  0x00000800u
#define TT_DDPF_RGB              0x00000040u
#define TT_DDPF_ZBUFFER          0x00000400u
#define TT_DDPCAPS_8BIT          0x00000004u
#define TT_DDSCL_NORMAL          0x00000008u

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Compact)(void *);
    HRESULT (WINAPI *CreateClipper)(void *, DWORD, void **, void *);
    HRESULT (WINAPI *CreatePalette)(void *, DWORD, PALETTEENTRY *, void **, void *);
    HRESULT (WINAPI *CreateSurface)(void *, TT_DDSD2 *, void **, void *);
    HRESULT (WINAPI *DuplicateSurface)(void *, void *, void **);
    HRESULT (WINAPI *EnumDisplayModes)(void *, DWORD, TT_DDSD2 *, void *, void *);
    HRESULT (WINAPI *EnumSurfaces)(void *, DWORD, TT_DDSD2 *, void *, void *);
    HRESULT (WINAPI *FlipToGDISurface)(void *);
    HRESULT (WINAPI *GetCaps)(void *, void *, void *);
    HRESULT (WINAPI *GetDisplayMode)(void *, TT_DDSD2 *);
    HRESULT (WINAPI *GetFourCCCodes)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetGDISurface)(void *, void **);
    HRESULT (WINAPI *GetMonitorFrequency)(void *, DWORD *);
    HRESULT (WINAPI *GetScanLine)(void *, DWORD *);
    HRESULT (WINAPI *GetVerticalBlankStatus)(void *, BOOL *);
    HRESULT (WINAPI *Initialize)(void *, GUID *);
    HRESULT (WINAPI *RestoreDisplayMode)(void *);
    HRESULT (WINAPI *SetCooperativeLevel)(void *, HWND, DWORD);
} TT_IDD7Vtbl;

typedef struct { TT_IDD7Vtbl *lpVtbl; } TT_IDD7;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} TT_IUnkVtbl;
typedef struct { TT_IUnkVtbl *lpVtbl; } TT_IUnk;

static void test_wininet(void)
{
    HMODULE hm = LoadLibraryA("wininet.dll");
    CHECK(hm != NULL, "load wininet.dll");
    if (!hm) return;

    BOOL (WINAPI *pAutoCb)(DWORD, const void *) = (void *)GetProcAddress(hm, "InternetAutodialCallback");
    BOOL (WINAPI *pFort)(DWORD *, DWORD_PTR) = (void *)GetProcAddress(hm, "InternetQueryFortezzaStatus");
    BOOL (WINAPI *pShowA)(LPSTR, HWND) = (void *)GetProcAddress(hm, "InternetShowSecurityInfoByURLA");
    BOOL (WINAPI *pShowW)(LPWSTR, HWND) = (void *)GetProcAddress(hm, "InternetShowSecurityInfoByURLW");
    BOOL (WINAPI *pLoadCache)(void) = (void *)GetProcAddress(hm, "LoadUrlCacheContent");
    DWORD (WINAPI *pParseCert)(const BYTE *, DWORD, char *, DWORD *) = (void *)GetProcAddress(hm, "ParseX509EncodedCertificateForListBoxEntry");

    CHECK(pAutoCb && pFort && pShowA && pShowW && pLoadCache && pParseCert, "wininet exports present");
    if (pAutoCb) {
        SetLastError(99);
        CHECK(pAutoCb(0, NULL) && GetLastError() == 0, "InternetAutodialCallback(0, NULL) -> TRUE");
        SetLastError(0);
        CHECK(!pAutoCb(99, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "InternetAutodialCallback(99, NULL) invalid op");
        SetLastError(0);
        CHECK(!pAutoCb(1, (const void *)(uintptr_t)0x10) && GetLastError() == ERROR_INVALID_PARAMETER, "InternetAutodialCallback bad param ptr");
    }
    if (pFort) {
        DWORD st = 0xDEADBEEFu;
        SetLastError(0);
        CHECK(!pFort(&st, 0) && st == 0xDEADBEEFu && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "InternetQueryFortezzaStatus valid");
        SetLastError(0);
        CHECK(!pFort(NULL, 0) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "InternetQueryFortezzaStatus NULL");
    }
    if (pShowA) {
        SetLastError(0);
        CHECK(!pShowA((LPSTR)"", NULL) && GetLastError() == 0, "InternetShowSecurityInfoByURLA empty");
    }
    if (pShowW) {
        SetLastError(0);
        CHECK(!pShowW((LPWSTR)L"", NULL) && GetLastError() == 0, "InternetShowSecurityInfoByURLW empty");
    }
    if (pLoadCache) {
        CHECK(!pLoadCache(), "LoadUrlCacheContent -> FALSE");
    }
    if (pParseCert) {
        DWORD outlen = 0;
        CHECK(pParseCert(NULL, 0, NULL, &outlen) == ERROR_CALL_NOT_IMPLEMENTED, "ParseX509EncodedCertificateForListBoxEntry NULL -> 120");
    }
    FreeLibrary(hm);
}

static void test_schannel(void)
{
    HMODULE hm = LoadLibraryA("schannel.dll");
    CHECK(hm != NULL, "load schannel.dll");
    if (!hm) return;

    DWORD (WINAPI *pMaxKey)(DWORD) = (void *)GetProcAddress(hm, "SslGetMaximumKeySize");
    CHECK(pMaxKey != NULL, "schannel!SslGetMaximumKeySize");
    if (pMaxKey) {
        SetLastError(99);
        CHECK(pMaxKey(0) == 2048 && GetLastError() == 99, "SslGetMaximumKeySize(0) == 2048 preserving GLE");
        SetLastError(0);
        CHECK(pMaxKey(1) == 2048 && GetLastError() == 0, "SslGetMaximumKeySize(1) == 2048 preserving GLE");
    }
    FreeLibrary(hm);
}

static void test_dplayx(void)
{
    HMODULE hm = LoadLibraryA("dplayx.dll");
    CHECK(hm != NULL, "load dplayx.dll");
    if (!hm) return;

    DWORD *pByName = (DWORD *)GetProcAddress(hm, "gdwDPlaySPRefCount");
    DWORD *pByOrd  = (DWORD *)GetProcAddress(hm, (LPCSTR)(uintptr_t)6);
    CHECK(pByName != NULL && pByName == pByOrd, "dplayx!gdwDPlaySPRefCount name == #6");
    if (pByName) {
        CHECK(*pByName == 0, "gdwDPlaySPRefCount initially 0");
    }
    FreeLibrary(hm);
}

static void test_comdlg32(void)
{
    HMODULE hm = LoadLibraryA("comdlg32.dll");
    CHECK(hm != NULL, "load comdlg32.dll");
    if (!hm) return;

    HBITMAP (WINAPI *pLab)(int, DWORD, DWORD) = (void *)GetProcAddress(hm, "LoadAlterBitmap");
    CHECK(pLab != NULL, "comdlg32!LoadAlterBitmap");
    if (pLab) {
        SetLastError(0);
        CHECK(pLab(0, 0, 0) == NULL && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND, "LoadAlterBitmap(0) -> 1813");
        SetLastError(0);
        CHECK(pLab(-1, 0, 0) == NULL && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND, "LoadAlterBitmap(-1) -> 1813");
        SetLastError(0);
        CHECK(pLab(9999, 0x00FFFFFF, 0x00000000) == NULL && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND, "LoadAlterBitmap missing resource -> 1813");
    }
    FreeLibrary(hm);
}

static void test_wer(void)
{
    HMODULE hm = LoadLibraryA("wer.dll");
    CHECK(hm != NULL, "load wer.dll");
    if (!hm) return;

    HRESULT (WINAPI *pNx)(const void *) = (void *)GetProcAddress(hm, "WerpShowNXNotification");
    CHECK(pNx != NULL, "wer!WerpShowNXNotification");
    if (pNx) {
        CHECK(pNx(NULL) == E_INVALIDARG, "WerpShowNXNotification(NULL)");
        CHECK(pNx(L"") == E_INVALIDARG, "WerpShowNXNotification(empty)");
        CHECK(pNx((const void *)(uintptr_t)0x10) == E_INVALIDARG, "WerpShowNXNotification(bad ptr)");
        CHECK(pNx(L"test_nx_app.exe") == S_OK, "WerpShowNXNotification(valid)");
    }
    FreeLibrary(hm);
}

static void test_kernelbase_ds_and_crt_and_wmv_combase(void)
{
    HMODULE hkb = GetModuleHandleA("kernelbase.dll");
    HMODULE hntds = LoadLibraryA("ntdsapi.dll");
    void (WINAPI *pFreeKb)(DWORD, DWORD, void *) = hkb ? (void *)GetProcAddress(hkb, "DsFreeDomainControllerInfoW") : NULL;
    void (WINAPI *pFreeDs)(DWORD, DWORD, void *) = hntds ? (void *)GetProcAddress(hntds, "DsFreeDomainControllerInfoW") : NULL;
    CHECK(pFreeKb != NULL && pFreeDs != NULL, "DsFreeDomainControllerInfoW present in kernelbase and ntdsapi");
    if (pFreeKb) {
        DWORD dummy = 0;
        pFreeKb(1, 0, NULL);
        pFreeKb(0, 1, &dummy);
        pFreeKb(2, 1, &dummy); /* non-owned pointer safely ignored */
        g_pass++;
    }
    if (hntds) FreeLibrary(hntds);

    HMODULE hucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(hucrt != NULL, "load ucrtbase.dll");
    if (hucrt) {
        void (__cdecl *pNlg)(void) = (void *)GetProcAddress(hucrt, "_NLG_Return");
        CHECK(pNlg != NULL, "ucrtbase!_NLG_Return");
        if (pNlg) { pNlg(); g_pass++; }
        FreeLibrary(hucrt);
    }

    HMODULE hmsvcrt = LoadLibraryA("msvcrt.dll");
    CHECK(hmsvcrt != NULL, "load msvcrt.dll");
    if (hmsvcrt) {
        int (__cdecl *pAppType)(void) = (void *)GetProcAddress(hmsvcrt, "__get_app_type");
        CHECK(pAppType != NULL, "msvcrt!__get_app_type");
        if (pAppType) { int t = pAppType(); CHECK(t >= 0 && t <= 2, "__get_app_type valid"); }
        FreeLibrary(hmsvcrt);
    }

    HMODULE hwmv = LoadLibraryA("wmvcore.dll");
    CHECK(hwmv != NULL, "load wmvcore.dll");
    if (hwmv) {
        HRESULT (WINAPI *pBr)(void *, void **) = (void *)GetProcAddress(hwmv, "WMCreateBackupRestorer");
        HRESULT (WINAPI *pBrp)(void *, void **) = (void *)GetProcAddress(hwmv, "WMCreateBackupRestorerPrivate");
        void *sentinel = (void *)(uintptr_t)0x1234;
        CHECK(pBr && pBr(NULL, &sentinel) == (HRESULT)0xC00D271Du && sentinel == (void *)(uintptr_t)0x1234, "WMCreateBackupRestorer");
        CHECK(pBrp && pBrp(NULL, &sentinel) == (HRESULT)0xC00D271Du && sentinel == (void *)(uintptr_t)0x1234, "WMCreateBackupRestorerPrivate");
        FreeLibrary(hwmv);
    }

    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "load combase.dll");
    if (hcb) {
        void (WINAPI *pCfFree)(ULONG *, WORD *) = (void *)GetProcAddress(hcb, "CLIPFORMAT_UserFree");
        CHECK(pCfFree != NULL, "combase!CLIPFORMAT_UserFree");
        if (pCfFree) { ULONG fl = 0; WORD cf = 1; pCfFree(&fl, &cf); g_pass++; }
        FreeLibrary(hcb);
    }
}

static void test_ddraw_d3dim_d3dim700(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    HMODULE hd3d = LoadLibraryA("d3dim.dll");
    HMODULE hd3d7 = LoadLibraryA("d3dim700.dll");
    CHECK(hdd && hd3d && hd3d7, "load ddraw.dll, d3dim.dll, d3dim700.dll");
    if (!hdd || !hd3d || !hd3d7) return;

    HRESULT (WINAPI *pDDCreateEx)(GUID *, void **, const GUID *, void *) = (void *)GetProcAddress(hdd, "DirectDrawCreateEx");
    HRESULT (WINAPI *pDDEnumExW)(void *, void *, DWORD) = (void *)GetProcAddress(hdd, "DirectDrawEnumerateExW");
    HRESULT (WINAPI *pIntLock)(void *, void **) = (void *)GetProcAddress(hdd, "DDInternalLock");
    HRESULT (WINAPI *pIntUnlock)(void *) = (void *)GetProcAddress(hdd, "DDInternalUnlock");
    HRESULT (WINAPI *pDSoundHelp)(HWND, void *, DWORD) = (void *)GetProcAddress(hdd, "DSoundHelp");
    CHECK(pDDCreateEx && pDDEnumExW && pIntLock && pIntUnlock && pDSoundHelp, "ddraw exports present");

    CHECK(pDDEnumExW(NULL, NULL, 0) == TT_DDERR_UNSUPPORTED, "DirectDrawEnumerateExW DDERR_UNSUPPORTED");

    TT_IDD7 *dd7 = NULL;
    CHECK(pDDCreateEx(NULL, (void **)&dd7, &kIID_IDirectDraw7, NULL) == TT_DD_OK && dd7 != NULL, "DirectDrawCreateEx");
    if (!dd7) return;
    CHECK(dd7->lpVtbl->SetCooperativeLevel(dd7, NULL, TT_DDSCL_NORMAL) == TT_DD_OK, "SetCooperativeLevel");

    TT_DDSD2 dsd;
    memset(&dsd, 0, sizeof(dsd));
    dsd.dwSize = sizeof(dsd);
    dsd.dwFlags = TT_DDSD_CAPS | TT_DDSD_WIDTH | TT_DDSD_HEIGHT | TT_DDSD_PIXELFORMAT;
    dsd.dwWidth = 64;
    dsd.dwHeight = 64;
    dsd.caps.dwCaps = TT_DDSCAPS_OFFSCREENPLAIN | TT_DDSCAPS_3DDEVICE | TT_DDSCAPS_SYSTEMMEMORY;
    dsd.pf.dwSize = sizeof(dsd.pf);
    dsd.pf.dwFlags = TT_DDPF_RGB;
    dsd.pf.dwRGBBitCount = 32;
    dsd.pf.dwRBitMask = 0x00FF0000u;
    dsd.pf.dwGBitMask = 0x0000FF00u;
    dsd.pf.dwBBitMask = 0x000000FFu;

    TT_IUnk *surf = NULL;
    CHECK(dd7->lpVtbl->CreateSurface(dd7, &dsd, (void **)&surf, NULL) == TT_DD_OK && surf != NULL, "CreateSurface 3D RGB");

    PALETTEENTRY pe[256];
    memset(pe, 0, sizeof(pe));
    pe[0].peRed = 0x11; pe[1].peGreen = 0x22;
    TT_IUnk *pal = NULL;
    CHECK(dd7->lpVtbl->CreatePalette(dd7, TT_DDPCAPS_8BIT, pe, (void **)&pal, NULL) == TT_DD_OK && pal != NULL, "CreatePalette");

    /* ddraw: DDInternalLock / DDInternalUnlock / DSoundHelp (Win11 26100 parity) */
    void *bits = (void *)(uintptr_t)0x1;
    EXPECT_AV((void)pIntLock(NULL, &bits), "DDInternalLock NULL raises AV");
    CHECK(pIntLock((void *)(uintptr_t)0x10, &bits) == TT_DDERR_INVALIDPARAMS, "DDInternalLock bad ptr");
    EXPECT_AV((void)pIntUnlock(NULL), "DDInternalUnlock NULL raises AV");
    if (surf) {
        CHECK(pIntLock(surf, &bits) == TT_DD_OK && bits != NULL, "DDInternalLock valid surface");
        CHECK(pIntLock(surf, &bits) == TT_DDERR_SURFACEBUSY, "DDInternalLock already locked");
        CHECK(pIntUnlock(surf) == TT_DD_OK, "DDInternalUnlock valid surface");
        CHECK(pIntUnlock(surf) == TT_DDERR_NOTLOCKED, "DDInternalUnlock not locked");
    }

    CHECK(pDSoundHelp(NULL, NULL, 0) == TT_DDERR_NOHWND, "DSoundHelp NULL hwnd -> DDERR_NOHWND");
    HWND hwnd = CreateWindowExA(0, "STATIC", "ds_help", 0, 0, 0, 32, 32, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExA for DSoundHelp");
    if (hwnd) {
        CHECK(pDSoundHelp(hwnd, (void *)DefWindowProcA, GetCurrentProcessId()) == TT_DD_OK, "DSoundHelp register");
        CHECK(pDSoundHelp(hwnd, NULL, 0) == TT_DDERR_INVALIDPARAMS, "DSoundHelp NULL wndproc -> DDERR_INVALIDPARAMS");
        DestroyWindow(hwnd);
    }

    /* d3dim.dll (13 exports) */
    HRESULT (WINAPI *pMalloc)(void **, size_t) = (void *)GetProcAddress(hd3d, "D3DMalloc");
    HRESULT (WINAPI *pRealloc)(void **, size_t) = (void *)GetProcAddress(hd3d, "D3DRealloc");
    void    (WINAPI *pFree)(void *) = (void *)GetProcAddress(hd3d, "D3DFree");
    HRESULT (WINAPI *pD3DCreate)(void *, void **, void *) = (void *)GetProcAddress(hd3d, "Direct3DCreate");
    HRESULT (WINAPI *pD3DCreateDev)(const GUID *, void *, void *, void **, void *) = (void *)GetProcAddress(hd3d, "Direct3DCreateDevice");
    HRESULT (WINAPI *pD3DCreateTex)(void *, void *, void **, void *) = (void *)GetProcAddress(hd3d, "Direct3DCreateTexture");
    HRESULT (WINAPI *pZPixFmts)(void *, DWORD *) = (void *)GetProcAddress(hd3d, "Direct3DGetSWRastZPixFmts");
    HRESULT (WINAPI *pHalClean)(void *, DWORD) = (void *)GetProcAddress(hd3d, "Direct3D_HALCleanUp");
    HRESULT (WINAPI *pFlush)(void *) = (void *)GetProcAddress(hd3d, "FlushD3DDevices");
    HRESULT (WINAPI *pFlush2)(void *) = (void *)GetProcAddress(hd3d, "FlushD3DDevices2");
    HRESULT (WINAPI *pPalAssoc)(void *, DWORD, DWORD, void *) = (void *)GetProcAddress(hd3d, "PaletteAssociateNotify");
    HRESULT (WINAPI *pPalUpd)(void *, DWORD, DWORD, DWORD, void *) = (void *)GetProcAddress(hd3d, "PaletteUpdateNotify");
    HRESULT (WINAPI *pFlipNot)(void *) = (void *)GetProcAddress(hd3d, "SurfaceFlipNotify");

    CHECK(pMalloc && pRealloc && pFree && pD3DCreate && pD3DCreateDev && pD3DCreateTex &&
          pZPixFmts && pHalClean && pFlush && pFlush2 && pPalAssoc && pPalUpd && pFlipNot,
          "d3dim all 13 exports resolved");

    if (pMalloc && pRealloc && pFree) {
        void *mem = NULL;
        CHECK(pMalloc(NULL, 16) == TT_DDERR_OUTOFMEMORY, "D3DMalloc NULL out -> DDERR_OUTOFMEMORY");
        CHECK(pMalloc(&mem, 64) == TT_DD_OK && mem != NULL, "D3DMalloc 64");
        if (mem) {
            CHECK(((BYTE *)mem)[0] == 0 && ((BYTE *)mem)[63] == 0, "D3DMalloc zeroed");
            memset(mem, 0x5A, 64);
            CHECK(pRealloc(&mem, 256) == TT_DD_OK && mem != NULL, "D3DRealloc 256");
            CHECK(((BYTE *)mem)[0] == 0x5A && ((BYTE *)mem)[63] == 0x5A && ((BYTE *)mem)[255] == 0, "D3DRealloc preserves+zeroes");
            CHECK(pRealloc(&mem, 0) == TT_DD_OK && mem == NULL, "D3DRealloc 0 frees");
        }
        int bogus = 0;
        void *bp = &bogus;
        CHECK(pRealloc(&bp, 32) == TT_DDERR_INVALIDPARAMS, "D3DRealloc non-owned ptr");
        pFree(NULL);
    }

    if (pD3DCreate) {
        TT_IUnk *d3d1 = NULL;
        EXPECT_AV((void)pD3DCreate(NULL, (void **)&d3d1, NULL), "d3dim Direct3DCreate NULL dd AV");
        CHECK(pD3DCreate(dd7, (void **)&d3d1, (void *)1) == CLASS_E_NOAGGREGATION, "d3dim Direct3DCreate outer");
        CHECK(pD3DCreate(dd7, (void **)&d3d1, NULL) == TT_DD_OK && d3d1 != NULL, "d3dim Direct3DCreate valid");
        if (d3d1) d3d1->lpVtbl->Release(d3d1);
    }

    if (pD3DCreateDev && surf) {
        TT_IUnk *dev = NULL;
        EXPECT_AV((void)pD3DCreateDev(NULL, NULL, surf, (void **)&dev, NULL), "Direct3DCreateDevice NULL clsid AV");
        CHECK(pD3DCreateDev(&kIID_IDirect3DHALDevice, NULL, surf, (void **)&dev, NULL) == TT_DD_OK && dev != NULL, "Direct3DCreateDevice valid");
        if (dev) dev->lpVtbl->Release(dev);
    }

    if (pD3DCreateTex && surf) {
        TT_IUnk *tex = NULL;
        EXPECT_AV((void)pD3DCreateTex(NULL, NULL, (void **)&tex, NULL), "Direct3DCreateTexture NULL surf AV");
        CHECK(pD3DCreateTex(NULL, surf, (void **)&tex, NULL) == TT_DD_OK && tex != NULL, "Direct3DCreateTexture valid");
        if (tex) tex->lpVtbl->Release(tex);
    }

    if (pZPixFmts) {
        DWORD cnt = 0;
        TT_DDPIXELFORMAT zf[2];
        memset(zf, 0, sizeof(zf));
        EXPECT_AV((void)pZPixFmts(NULL, NULL), "Direct3DGetSWRastZPixFmts NULL cnt AV");
        CHECK(pZPixFmts(NULL, &cnt) == TT_DD_OK && cnt == 2, "Direct3DGetSWRastZPixFmts count");
        CHECK(pZPixFmts(zf, &cnt) == TT_DD_OK && cnt == 2 &&
              zf[0].dwFlags == TT_DDPF_ZBUFFER && zf[0].dwRGBBitCount == 16 &&
              zf[1].dwFlags == TT_DDPF_ZBUFFER && zf[1].dwRGBBitCount == 32,
              "Direct3DGetSWRastZPixFmts entries");
    }

    if (pHalClean) {
        void *cb = NULL;
        EXPECT_AV((void)pHalClean(NULL, 0), "Direct3D_HALCleanUp NULL AV");
        CHECK(pHalClean(&cb, GetCurrentProcessId()) == TT_DD_OK, "Direct3D_HALCleanUp valid");
    }

    if (pFlush && pFlush2 && surf) {
        EXPECT_AV((void)pFlush(NULL), "FlushD3DDevices NULL AV");
        CHECK(pFlush(surf) == TT_DD_OK, "FlushD3DDevices valid");
        EXPECT_AV((void)pFlush2(NULL), "FlushD3DDevices2 NULL AV");
        CHECK(pFlush2(surf) == TT_DD_OK, "FlushD3DDevices2 valid");
    }

    if (pPalAssoc && pPalUpd && surf && pal) {
        PALETTEENTRY upd[2] = { { 1, 2, 3, 0 }, { 4, 5, 6, 0 } };
        EXPECT_AV((void)pPalAssoc(NULL, 0, 0, NULL), "PaletteAssociateNotify NULL AV");
        CHECK(pPalAssoc(pal, 1, 0, surf) == TT_DD_OK, "PaletteAssociateNotify valid");
        EXPECT_AV((void)pPalUpd(NULL, 0, 0, 1, upd), "PaletteUpdateNotify NULL pal AV");
        CHECK(pPalUpd(pal, 1, 255, 4, upd) == TT_DDERR_INVALIDPARAMS, "PaletteUpdateNotify OOB");
        CHECK(pPalUpd(pal, 1, 0, 2, upd) == TT_DD_OK, "PaletteUpdateNotify valid");
    }

    if (pFlipNot && surf) {
        EXPECT_AV((void)pFlipNot(NULL), "SurfaceFlipNotify NULL AV");
        CHECK(pFlipNot(surf) == TT_DD_OK, "SurfaceFlipNotify valid");
    }

    /* d3dim700.dll (18 exports) */
    HRESULT (WINAPI *p7CreateTex)(void *) = (void *)GetProcAddress(hd3d7, "CreateTexture");
    HRESULT (WINAPI *p7BreakVB)(void *) = (void *)GetProcAddress(hd3d7, "D3DBreakVBLock");
    void    (WINAPI *p7Free)(void *) = (void *)GetProcAddress(hd3d7, "D3DFree");
    HRESULT (WINAPI *p7Malloc)(void **, size_t) = (void *)GetProcAddress(hd3d7, "D3DMalloc");
    HRESULT (WINAPI *p7Realloc)(void **, size_t) = (void *)GetProcAddress(hd3d7, "D3DRealloc");
    HRESULT (WINAPI *p7TexUpd)(void *) = (void *)GetProcAddress(hd3d7, "D3DTextureUpdate");
    HRESULT (WINAPI *p7DestroyTex)(void *) = (void *)GetProcAddress(hd3d7, "DestroyTexture");
    HRESULT (WINAPI *p7D3DCreate)(void *, void **, void *) = (void *)GetProcAddress(hd3d7, "Direct3DCreate");
    HRESULT (WINAPI *p7CreateDev)(const GUID *, void *, void *, void **, void *) = (void *)GetProcAddress(hd3d7, "Direct3DCreateDevice");
    HRESULT (WINAPI *p7HalClean)(void *, DWORD) = (void *)GetProcAddress(hd3d7, "Direct3D_HALCleanUp");
    HRESULT (WINAPI *p7Flush)(void *) = (void *)GetProcAddress(hd3d7, "FlushD3DDevices");
    HRESULT (WINAPI *p7GetLOD)(void *, DWORD *) = (void *)GetProcAddress(hd3d7, "GetLOD");
    HRESULT (WINAPI *p7GetPrio)(void *, DWORD *) = (void *)GetProcAddress(hd3d7, "GetPriority");
    HRESULT (WINAPI *p7PalAssoc)(void *, DWORD, DWORD, void *) = (void *)GetProcAddress(hd3d7, "PaletteAssociateNotify");
    HRESULT (WINAPI *p7PalUpd)(void *, DWORD, DWORD, DWORD, void *) = (void *)GetProcAddress(hd3d7, "PaletteUpdateNotify");
    HRESULT (WINAPI *p7SetLOD)(void *, DWORD) = (void *)GetProcAddress(hd3d7, "SetLOD");
    HRESULT (WINAPI *p7SetPrio)(void *, DWORD) = (void *)GetProcAddress(hd3d7, "SetPriority");
    HRESULT (WINAPI *p7FlipNot)(void *) = (void *)GetProcAddress(hd3d7, "SurfaceFlipNotify");

    CHECK(p7CreateTex && p7BreakVB && p7Free && p7Malloc && p7Realloc && p7TexUpd &&
          p7DestroyTex && p7D3DCreate && p7CreateDev && p7HalClean && p7Flush &&
          p7GetLOD && p7GetPrio && p7PalAssoc && p7PalUpd && p7SetLOD && p7SetPrio && p7FlipNot,
          "d3dim700 all 18 exports resolved");

    if (p7D3DCreate) {
        TT_IUnk *d3d7 = NULL;
        CHECK(p7D3DCreate(dd7, (void **)&d3d7, NULL) == TT_DD_OK && d3d7 != NULL, "d3dim700 Direct3DCreate valid");
        if (d3d7) d3d7->lpVtbl->Release(d3d7);
    }

    if (surf && p7CreateTex && p7TexUpd && p7SetLOD && p7GetLOD && p7SetPrio && p7GetPrio && p7DestroyTex && p7BreakVB) {
        DWORD lod = 99, prio = 99;
        EXPECT_AV((void)p7CreateTex(NULL), "d3dim700 CreateTexture NULL AV");
        CHECK(p7CreateTex(surf) == TT_DD_OK, "d3dim700 CreateTexture valid");
        EXPECT_AV((void)p7TexUpd(NULL), "d3dim700 D3DTextureUpdate NULL AV");
        CHECK(p7TexUpd(surf) == TT_DD_OK, "d3dim700 D3DTextureUpdate valid");
        EXPECT_AV((void)p7SetLOD(NULL, 1), "d3dim700 SetLOD NULL AV");
        CHECK(p7SetLOD(surf, 3) == TT_DD_OK, "d3dim700 SetLOD valid");
        CHECK(p7GetLOD(surf, NULL) == TT_DDERR_INVALIDPARAMS && p7GetLOD(surf, &lod) == TT_DD_OK && lod == 3, "d3dim700 GetLOD");
        EXPECT_AV((void)p7SetPrio(NULL, 1), "d3dim700 SetPriority NULL AV");
        CHECK(p7SetPrio(surf, 7) == TT_DD_OK, "d3dim700 SetPriority valid");
        CHECK(p7GetPrio(surf, NULL) == TT_DDERR_INVALIDPARAMS && p7GetPrio(surf, &prio) == TT_DD_OK && prio == 7, "d3dim700 GetPriority");
        EXPECT_AV((void)p7DestroyTex(NULL), "d3dim700 DestroyTexture NULL AV");
        CHECK(p7DestroyTex(surf) == TT_DD_OK, "d3dim700 DestroyTexture valid");
        CHECK(p7GetLOD(surf, &lod) == TT_DD_OK && lod == 0 && p7GetPrio(surf, &prio) == TT_DD_OK && prio == 0, "DestroyTexture resets LOD/Priority");

        /* D3DBreakVBLock breaks active surface lock */
        EXPECT_AV((void)p7BreakVB(NULL), "d3dim700 D3DBreakVBLock NULL AV");
        CHECK(pIntLock(surf, &bits) == TT_DD_OK, "lock before D3DBreakVBLock");
        CHECK(p7BreakVB(surf) == TT_DD_OK, "d3dim700 D3DBreakVBLock valid");
        CHECK(pIntUnlock(surf) == TT_DDERR_NOTLOCKED, "D3DBreakVBLock cleared lock");
    }

    if (pal) pal->lpVtbl->Release(pal);
    if (surf) surf->lpVtbl->Release(surf);
    dd7->lpVtbl->Release(dd7);
    FreeLibrary(hd3d7);
    FreeLibrary(hd3d);
    FreeLibrary(hdd);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, wave1164_veh);
    test_wininet();
    test_schannel();
    test_dplayx();
    test_comdlg32();
    test_wer();
    test_kernelbase_ds_and_crt_and_wmv_combase();
    test_ddraw_d3dim_d3dim700();
    if (vh) RemoveVectoredExceptionHandler(vh);
    printf("wave_1164_p1_p2_final_tail: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1164 OK\n");
    return g_fail ? 1 : 0;
}

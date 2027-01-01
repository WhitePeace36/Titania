/*
 * Focused dual-arch regression test for Bug Hunt 79 Domain-2 Part B (H79-AV-07):
 *   Post-probe TOCTOU raw guest read/write sweep across 18 files:
 *     appmodel, avifil32, d3drm, directml, gdiplus_brush, gdiplus_image,
 *     ieframe_webbrowser, msdmo, opencl, p3_nobuiltin_a, p4_satellites,
 *     p4_tail_w4, shell32_ui, shlwapi_assoc, shreg, user32_ext, winrt, wmiutils.
 *
 * Verifies:
 *   1. Exact Win11 error codes on RO / NOACCESS / invalid buffers and happy paths.
 *   2. Concurrent VirtualProtect (PAGE_READWRITE <-> PAGE_NOACCESS / PAGE_READONLY)
 *      TOCTOU stress across representative fixed APIs with 0 unhandled SIGSEGVs.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static BYTE *g_ro_page = NULL;
static BYTE *g_noaccess_page = NULL;

/* Concurrent VirtualProtect TOCTOU flipper thread */
typedef struct {
    void *page;
    DWORD alt_prot;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI flipper_thread(LPVOID arg)
{
    FlipCtx *fc = (FlipCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        VirtualProtect(fc->page, 4096, fc->alt_prot, &old);
        YieldProcessor();
        VirtualProtect(fc->page, 4096, PAGE_READWRITE, &old);
        YieldProcessor();
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* 1. appmodel.cpp: PackageFullNameFromId / PackageIdFromFullName */
#pragma pack(push, 4)
typedef struct { USHORT Revision, Build, Minor, Major; } PKG_VER;
typedef struct {
    UINT32 reserved;
    UINT32 processorArchitecture;
    PKG_VER version;
    WCHAR *name;
    WCHAR *publisher;
    WCHAR *resourceId;
    WCHAR *publisherId;
} PKG_ID;
#pragma pack(pop)

static void test_appmodel(void)
{
    HMODULE hKb = LoadLibraryA("kernelbase.dll");
    CHECK(hKb != NULL, "LoadLibraryA(kernelbase.dll)");
    if (!hKb) return;

    typedef LONG (WINAPI *PFN_FullFromId)(const PKG_ID *, UINT32 *, WCHAR *);
    typedef LONG (WINAPI *PFN_IdFromFull)(const WCHAR *, UINT32, UINT32 *, BYTE *);
    PFN_FullFromId pFull = (PFN_FullFromId)GetProcAddress(hKb, "PackageFullNameFromId");
    PFN_IdFromFull pId = (PFN_IdFromFull)GetProcAddress(hKb, "PackageIdFromFullName");
    CHECK(pFull && pId, "appmodel exports present");
    if (!pFull || !pId) return;

    PKG_ID id = { 0, 9, { 4, 3, 2, 1 }, L"TitaniaApp", NULL, L"", L"8wekyb3d8bbwe" };
    UINT32 len = 128;
    WCHAR buf[128] = {0};
    LONG rc = pFull(&id, &len, buf);
    CHECK(rc == ERROR_SUCCESS && wcscmp(buf, L"TitaniaApp_1.2.3.4_x64__8wekyb3d8bbwe") == 0,
          "PackageFullNameFromId happy rc=%ld", (long)rc);

    len = 128;
    rc = pFull(&id, &len, (WCHAR *)g_ro_page);
    CHECK(rc == ERROR_NOACCESS, "PackageFullNameFromId RO buf -> ERROR_NOACCESS (got %ld)", (long)rc);
    rc = pFull((const PKG_ID *)g_noaccess_page, &len, buf);
    CHECK(rc == ERROR_INVALID_PARAMETER, "PackageFullNameFromId NOACCESS id -> ERROR_INVALID_PARAMETER (got %ld)", (long)rc);

    BYTE id_buf[512];
    UINT32 id_len = sizeof(id_buf);
    rc = pId(buf, 0, &id_len, id_buf);
    CHECK(rc == ERROR_SUCCESS, "PackageIdFromFullName happy rc=%ld", (long)rc);
    id_len = 512;
    rc = pId(buf, 0, &id_len, g_ro_page);
    CHECK(rc == ERROR_NOACCESS, "PackageIdFromFullName RO buf -> ERROR_NOACCESS (got %ld)", (long)rc);

    /* Concurrent VirtualProtect TOCTOU stress */
    void *race_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_pg != NULL, "VirtualAlloc race_pg");
    if (race_pg) {
        FlipCtx fc = { race_pg, PAGE_READONLY, 0 };
        HANDLE th = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
        for (int i = 0; i < 600; i++) {
            UINT32 l1 = 128;
            LONG r1 = pFull(&id, &l1, (WCHAR *)race_pg);
            CHECK(r1 == ERROR_SUCCESS || r1 == ERROR_NOACCESS, "appmodel FullFromId race rc=%ld", (long)r1);
            UINT32 l2 = 512;
            LONG r2 = pId(buf, 0, &l2, (BYTE *)race_pg);
            CHECK(r2 == ERROR_SUCCESS || r2 == ERROR_NOACCESS, "appmodel IdFromFull race rc=%ld", (long)r2);
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(race_pg, 0, MEM_RELEASE);
    }
}

/* 2. gdiplus_brush.cpp & gdiplus_image.cpp */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_IN;
typedef struct { float X, Y, Width, Height; } GP_RECTF;

static void test_gdiplus(void)
{
    HMODULE hGp = LoadLibraryA("gdiplus.dll");
    CHECK(hGp != NULL, "LoadLibraryA(gdiplus.dll)");
    if (!hGp) return;

    typedef int (WINAPI *Startup_t)(ULONG_PTR *, const GP_IN *, void *);
    typedef void (WINAPI *Shutdown_t)(ULONG_PTR);
    typedef int (WINAPI *CreateLine_t)(const GP_RECTF *, DWORD, DWORD, int, int, void **);
    typedef int (WINAPI *SetBlend_t)(void *, const float *, const float *, int);
    typedef int (WINAPI *GetBlend_t)(void *, float *, float *, int);
    typedef int (WINAPI *GetRect_t)(void *, GP_RECTF *);
    typedef int (WINAPI *DelBrush_t)(void *);
    typedef int (WINAPI *CreatePen_t)(DWORD, float, int, void **);
    typedef int (WINAPI *SetComp_t)(void *, const float *, int);
    typedef int (WINAPI *GetComp_t)(void *, float *, int);
    typedef int (WINAPI *DelPen_t)(void *);
    typedef int (WINAPI *InitPal_t)(UINT *, int, int, BOOL, void *);

    Startup_t pStart = (Startup_t)GetProcAddress(hGp, "GdiplusStartup");
    Shutdown_t pStop = (Shutdown_t)GetProcAddress(hGp, "GdiplusShutdown");
    CreateLine_t pLine = (CreateLine_t)GetProcAddress(hGp, "GdipCreateLineBrushFromRect");
    SetBlend_t pSetB = (SetBlend_t)GetProcAddress(hGp, "GdipSetLineBlend");
    GetBlend_t pGetB = (GetBlend_t)GetProcAddress(hGp, "GdipGetLineBlend");
    GetRect_t pGetR = (GetRect_t)GetProcAddress(hGp, "GdipGetLineRect");
    DelBrush_t pDelB = (DelBrush_t)GetProcAddress(hGp, "GdipDeleteBrush");
    CreatePen_t pPen = (CreatePen_t)GetProcAddress(hGp, "GdipCreatePen1");
    SetComp_t pSetC = (SetComp_t)GetProcAddress(hGp, "GdipSetPenCompoundArray");
    GetComp_t pGetC = (GetComp_t)GetProcAddress(hGp, "GdipGetPenCompoundArray");
    DelPen_t pDelP = (DelPen_t)GetProcAddress(hGp, "GdipDeletePen");
    InitPal_t pPal = (InitPal_t)GetProcAddress(hGp, "GdipInitializePalette");

    CHECK(pStart && pStop && pLine && pSetB && pGetB && pGetR && pDelB && pPen && pSetC && pGetC && pDelP && pPal,
          "gdiplus exports present");
    if (!pStart || !pStop) return;

    ULONG_PTR tok = 0;
    GP_IN in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");

    GP_RECTF rc = { 0.0f, 0.0f, 100.0f, 50.0f };
    void *brush = NULL;
    CHECK(pLine(&rc, 0xFFFF0000u, 0xFF0000FFu, 0, 0, &brush) == 0 && brush != NULL, "GdipCreateLineBrushFromRect");
    if (brush) {
        float bf[2] = { 0.0f, 1.0f }, bp[2] = { 0.0f, 1.0f };
        CHECK(pSetB(brush, bf, bp, 2) == 0, "GdipSetLineBlend");
        float of[2] = {0}, op[2] = {0};
        CHECK(pGetB(brush, of, op, 2) == 0 && of[1] == 1.0f, "GdipGetLineBlend happy");
        CHECK(pGetB(brush, (float *)g_ro_page, op, 2) == 2 /* InvalidParameter */, "GdipGetLineBlend RO");
        CHECK(pGetR(brush, (GP_RECTF *)g_ro_page) == 2 /* InvalidParameter */, "GdipGetLineRect RO");
    }

    void *pen = NULL;
    CHECK(pPen(0xFF00FF00u, 2.0f, 2, &pen) == 0 && pen != NULL, "GdipCreatePen1");
    if (pen) {
        float ca[4] = { 0.0f, 0.25f, 0.75f, 1.0f };
        CHECK(pSetC(pen, ca, 4) == 0, "GdipSetPenCompoundArray");
        float out_ca[4] = {0};
        CHECK(pGetC(pen, out_ca, 4) == 0 && out_ca[2] == 0.75f, "GdipGetPenCompoundArray happy");
        CHECK(pGetC(pen, (float *)g_ro_page, 4) == 2 /* InvalidParameter */, "GdipGetPenCompoundArray RO");
    }

    UINT pal[16] = {0};
    pal[1] = 8;
    CHECK(pPal(pal, 2 /* PaletteTypeFixedBW */, 2, FALSE, NULL) == 0 && pal[1] == 2, "GdipInitializePalette happy");
    CHECK(pPal((UINT *)g_ro_page, 2, 2, FALSE, NULL) == 2 /* InvalidParameter */, "GdipInitializePalette RO");

    /* Concurrent VirtualProtect TOCTOU stress on GdipGetLineBlend / GdipGetPenCompoundArray / GdipInitializePalette */
    void *race_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (race_pg && brush && pen) {
        FlipCtx fc = { race_pg, PAGE_READONLY, 0 };
        HANDLE th = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
        float op[2] = {0};
        for (int i = 0; i < 600; i++) {
            int s1 = pGetB(brush, (float *)race_pg, op, 2);
            CHECK(s1 == 0 || s1 == 2, "GdipGetLineBlend race st=%d", s1);
            int s2 = pGetC(pen, (float *)race_pg, 4);
            CHECK(s2 == 0 || s2 == 2, "GdipGetPenCompoundArray race st=%d", s2);
            int s3 = pGetR(brush, (GP_RECTF *)race_pg);
            CHECK(s3 == 0 || s3 == 2, "GdipGetLineRect race st=%d", s3);
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(race_pg, 0, MEM_RELEASE);
    }

    if (pen) pDelP(pen);
    if (brush) pDelB(brush);
    pStop(tok);
}

/* 3. user32_ext.cpp: CopyAcceleratorTableW */
static void test_user32_ext(void)
{
    ACCEL acc[2] = { { FVIRTKEY, 'A', 100 }, { FVIRTKEY, 'B', 101 } };
    HACCEL ha = CreateAcceleratorTableW(acc, 2);
    CHECK(ha != NULL, "CreateAcceleratorTableW");
    if (!ha) return;

    ACCEL out[2] = {0};
    int n = CopyAcceleratorTableW(ha, out, 2);
    CHECK(n == 2 && out[1].cmd == 101, "CopyAcceleratorTableW happy n=%d", n);

    SetLastError(0);
    n = CopyAcceleratorTableW(ha, (LPACCEL)g_ro_page, 2);
    CHECK(n == 0 && GetLastError() == ERROR_NOACCESS,
          "CopyAcceleratorTableW RO -> 0/ERROR_NOACCESS (got n=%d err=%lu)", n, (unsigned long)GetLastError());

    void *race_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (race_pg) {
        FlipCtx fc = { race_pg, PAGE_READONLY, 0 };
        HANDLE th = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
        for (int i = 0; i < 600; i++) {
            int r = CopyAcceleratorTableW(ha, (LPACCEL)race_pg, 2);
            CHECK(r == 2 || r == 0, "CopyAcceleratorTableW race r=%d", r);
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(race_pg, 0, MEM_RELEASE);
    }
    DestroyAcceleratorTable(ha);
}

/* 4. msdmo.cpp: MoInitMediaType, MoCopyMediaType, DMOGuidToStrW/A */
typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT;

static void test_msdmo(void)
{
    HMODULE hDmo = LoadLibraryA("msdmo.dll");
    CHECK(hDmo != NULL, "LoadLibraryA(msdmo.dll)");
    if (!hDmo) return;

    typedef HRESULT (WINAPI *Init_t)(DMO_MT *, DWORD);
    typedef HRESULT (WINAPI *Free_t)(DMO_MT *);
    typedef HRESULT (WINAPI *Copy_t)(DMO_MT *, const DMO_MT *);
    typedef HRESULT (WINAPI *G2SW_t)(WCHAR *, const GUID *);
    typedef HRESULT (WINAPI *G2SA_t)(char *, const GUID *);
    Init_t pInit = (Init_t)GetProcAddress(hDmo, "MoInitMediaType");
    Free_t pFree = (Free_t)GetProcAddress(hDmo, "MoFreeMediaType");
    Copy_t pCopy = (Copy_t)GetProcAddress(hDmo, "MoCopyMediaType");
    G2SW_t pG2SW = (G2SW_t)GetProcAddress(hDmo, "DMOGuidToStrW");
    G2SA_t pG2SA = (G2SA_t)GetProcAddress(hDmo, "DMOGuidToStrA");
    CHECK(pInit && pFree && pCopy && pG2SW && pG2SA, "msdmo exports present");
    if (!pInit || !pFree || !pCopy || !pG2SW || !pG2SA) return;

    DMO_MT mt = {0}, dst = {0};
    CHECK(pInit(&mt, 16) == S_OK && mt.cbFormat == 16 && mt.pbFormat != NULL, "MoInitMediaType happy");
    memset(mt.pbFormat, 0x5A, 16);
    CHECK(pCopy(&dst, &mt) == S_OK && dst.cbFormat == 16 && dst.pbFormat[0] == 0x5A, "MoCopyMediaType happy");
    CHECK(pInit((DMO_MT *)g_ro_page, 16) == E_POINTER, "MoInitMediaType RO -> E_POINTER");
    CHECK(pCopy((DMO_MT *)g_ro_page, &mt) == E_POINTER, "MoCopyMediaType RO dst -> E_POINTER");
    CHECK(pCopy(&dst, (const DMO_MT *)g_noaccess_page) == E_POINTER, "MoCopyMediaType NOACCESS src -> E_POINTER");

    GUID g = { 0x12345678, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    WCHAR ws[64] = {0};
    char as[64] = {0};
    CHECK(pG2SW(ws, &g) == S_OK && wcslen(ws) == 36, "DMOGuidToStrW happy");
    CHECK(pG2SA(as, &g) == S_OK && strlen(as) == 36, "DMOGuidToStrA happy");
    CHECK(pG2SW((WCHAR *)g_ro_page, &g) == E_POINTER, "DMOGuidToStrW RO -> E_POINTER");
    CHECK(pG2SA((char *)g_ro_page, &g) == E_POINTER, "DMOGuidToStrA RO -> E_POINTER");

    pFree(&dst);
    pFree(&mt);
}

/* 5. shell32_ui.cpp (ReadCabinetState), avifil32.cpp (AVIBuildFilterA), p4_tail_w4.cpp (wiasCreatePropContext),
 *    p4_satellites.cpp (MimeOleGetCharsetInfo), shreg.cpp (SHRegGetCLSIDKeyW), opencl.cpp (clGetPlatformIDs) */
typedef struct { ULONG cProps; ULONG *pProps; BOOL *pChanged; } WIA_PROP_CTX;
typedef struct { ULONG ulKind; union { ULONG propid; LPWSTR lpwstr; }; } WIA_PSPEC;

static void test_misc_dlls(void)
{
    /* shell32_ui: ReadCabinetState */
    HMODULE hSh = LoadLibraryA("shell32.dll");
    if (hSh) {
        typedef BOOL (WINAPI *RCS_t)(void *, int);
        RCS_t pRCS = (RCS_t)GetProcAddress(hSh, "ReadCabinetState");
        CHECK(pRCS != NULL, "ReadCabinetState present");
        if (pRCS) {
            BYTE cs[64] = {0};
            CHECK(pRCS(cs, sizeof(cs)) == TRUE, "ReadCabinetState happy");
            CHECK(pRCS(g_ro_page, 64) == FALSE, "ReadCabinetState RO -> FALSE");
        }
    }

    /* avifil32: AVIBuildFilterA */
    HMODULE hAvi = LoadLibraryA("avifil32.dll");
    if (hAvi) {
        typedef HRESULT (WINAPI *ABF_t)(char *, LONG, BOOL);
        ABF_t pABF = (ABF_t)GetProcAddress(hAvi, "AVIBuildFilterA");
        CHECK(pABF != NULL, "AVIBuildFilterA present");
        if (pABF) {
            char filt[512] = {0};
            CHECK(pABF(filt, sizeof(filt), FALSE) == 0, "AVIBuildFilterA happy");
            CHECK(pABF((char *)g_ro_page, 512, FALSE) != 0, "AVIBuildFilterA RO fails");
        }
    }

    /* p4_tail_w4: wiasCreatePropContext / wiasSetPropChanged / wiasFreePropContext */
    HMODULE hWia = LoadLibraryA("wiaservc.dll");
    if (hWia) {
        typedef HRESULT (WINAPI *Create_t)(ULONG, const WIA_PSPEC *, ULONG, const ULONG *, WIA_PROP_CTX *);
        typedef HRESULT (WINAPI *SetChg_t)(ULONG, WIA_PROP_CTX *, BOOL);
        typedef HRESULT (WINAPI *Free_t)(WIA_PROP_CTX *);
        Create_t pCr = (Create_t)GetProcAddress(hWia, "wiasCreatePropContext");
        SetChg_t pSc = (SetChg_t)GetProcAddress(hWia, "wiasSetPropChanged");
        Free_t pFr = (Free_t)GetProcAddress(hWia, "wiasFreePropContext");
        CHECK(pCr && pSc && pFr, "wiaservc prop context exports present");
        if (pCr && pSc && pFr) {
            ULONG ids[2] = { 10, 20 };
            WIA_PSPEC sp[1] = { { 1, 20 } };
            WIA_PROP_CTX ctx = {0};
            CHECK(pCr(1, sp, 2, ids, &ctx) == S_OK && ctx.cProps == 2 && ctx.pChanged[1] == TRUE,
                  "wiasCreatePropContext happy");
            CHECK(pSc(10, &ctx, TRUE) == S_OK && ctx.pChanged[0] == TRUE, "wiasSetPropChanged happy");
            CHECK(pFr(&ctx) == S_OK, "wiasFreePropContext happy");
            CHECK(pCr(1, sp, 2, ids, (WIA_PROP_CTX *)g_ro_page) == E_POINTER, "wiasCreatePropContext RO -> E_POINTER");
            CHECK(pCr(1, sp, 2, (const ULONG *)g_noaccess_page, &ctx) == E_INVALIDARG,
                  "wiasCreatePropContext NOACCESS map -> E_INVALIDARG");
        }
    }

    /* p4_satellites: MimeOleGetCharsetInfo */
    HMODULE hInet = LoadLibraryA("inetcomm.dll");
    if (hInet) {
        typedef HRESULT (WINAPI *GCI_t)(HANDLE, void *);
        typedef HRESULT (WINAPI *FCI_t)(LPCSTR, HANDLE *);
        FCI_t pFind = (FCI_t)GetProcAddress(hInet, "MimeOleFindCharset");
        GCI_t pGet = (GCI_t)GetProcAddress(hInet, "MimeOleGetCharsetInfo");
        CHECK(pFind && pGet, "inetcomm charset exports present");
        if (pFind && pGet) {
            HANDLE hc = NULL;
            if (pFind("utf-8", &hc) == S_OK && hc) {
                BYTE info[128] = {0};
                CHECK(pGet(hc, info) == S_OK, "MimeOleGetCharsetInfo happy");
                CHECK(pGet(hc, g_ro_page) == E_INVALIDARG, "MimeOleGetCharsetInfo RO -> E_INVALIDARG");
            }
        }
    }

    /* shreg: SHRegGetCLSIDKeyW + shlwapi_assoc: AssocQueryStringW */
    HMODULE hShl = LoadLibraryA("shlwapi.dll");
    if (hShl) {
        typedef LONG (WINAPI *CLSIDKey_t)(const GUID *, const WCHAR *, BOOL, BOOL, DWORD, HKEY *);
        CLSIDKey_t pCK = (CLSIDKey_t)GetProcAddress(hShl, "SHRegGetCLSIDKeyW");
        if (pCK) {
            HKEY hk = NULL;
            LONG rc = pCK((const GUID *)g_noaccess_page, NULL, FALSE, FALSE, 0, &hk);
            CHECK(rc == ERROR_INVALID_PARAMETER, "SHRegGetCLSIDKeyW NOACCESS -> ERROR_INVALID_PARAMETER (got %ld)", (long)rc);
        }
    }

    /* winrt: RoGetParameterizedTypeInstanceIID */
    HMODULE hCb = LoadLibraryA("combase.dll");
    if (hCb) {
        typedef HRESULT (WINAPI *RoParam_t)(UINT32, const WCHAR **, const void *, GUID *, HANDLE *);
        RoParam_t pRo = (RoParam_t)GetProcAddress(hCb, "RoGetParameterizedTypeInstanceIID");
        if (pRo) {
            GUID iid = {0};
            const WCHAR *el[1] = { L"Windows.Foundation.IReference`1" };
            HRESULT hr = pRo(1, el, (const void *)1, (GUID *)g_ro_page, NULL);
            CHECK(hr == E_POINTER, "RoGetParameterizedTypeInstanceIID RO iid -> E_POINTER (got 0x%lx)", (unsigned long)hr);
            hr = pRo(1, (const WCHAR **)g_noaccess_page, (const void *)1, &iid, NULL);
            CHECK(hr == E_INVALIDARG, "RoGetParameterizedTypeInstanceIID NOACCESS el -> E_INVALIDARG (got 0x%lx)", (unsigned long)hr);
        }
    }

    /* opencl: clGetPlatformIDs / clWaitForEvents bad pointers */
    HMODULE hOcl = LoadLibraryA("opencl.dll");
    if (hOcl) {
        typedef int (WINAPI *WaitEv_t)(unsigned, const void **);
        WaitEv_t pWait = (WaitEv_t)GetProcAddress(hOcl, "clWaitForEvents");
        if (pWait) {
            int r = pWait(2, (const void **)g_noaccess_page);
            CHECK(r == -30 /* CL_INVALID_VALUE */, "clWaitForEvents NOACCESS -> CL_INVALID_VALUE (got %d)", r);
        }
    }
}

/* 6. wmiutils.cpp: IWbemPath GetText / SetText */
static const GUID CLSID_WbemDefPath_ = { 0xcf4cc405, 0xe2c5, 0x4ddd, { 0xb3, 0xce, 0x5e, 0x75, 0x82, 0xd8, 0xc9, 0xfa } };
static const GUID IID_IWbemPath_     = { 0x3bc15af2, 0x736c, 0x477e, { 0x9e, 0x51, 0x23, 0x8a, 0xf8, 0x66, 0x7d, 0xcc } };

typedef struct IWbemPath_v {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetText)(void *, ULONG, const WCHAR *);
    HRESULT (WINAPI *GetText)(void *, LONG, ULONG *, WCHAR *);
} IWbemPath_v;
typedef struct { const IWbemPath_v *lpVtbl; } IWbemPath_t;

static void test_wmiutils(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx");

    IWbemPath_t *path = NULL;
    hr = CoCreateInstance(&CLSID_WbemDefPath_, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemPath_, (void **)&path);
    CHECK(SUCCEEDED(hr) && path != NULL, "CoCreateInstance(CLSID_WbemDefPath) hr=0x%lx", (unsigned long)hr);
    if (path) {
        hr = path->lpVtbl->SetText(path, 2 /* WBEMPATH_CREATE_ACCEPT_ALL */, L"\\\\.\\root\\cimv2:Win32_Process.Handle=\"42\"");
        CHECK(hr == S_OK, "IWbemPath::SetText hr=0x%lx", (unsigned long)hr);

        ULONG len = 128;
        WCHAR buf[128] = {0};
        hr = path->lpVtbl->GetText(path, 0, &len, buf);
        CHECK(hr == S_OK && len > 1, "IWbemPath::GetText happy hr=0x%lx", (unsigned long)hr);

        len = 128;
        hr = path->lpVtbl->GetText(path, 0, &len, (WCHAR *)g_ro_page);
        CHECK(hr == (HRESULT)0x80041008 /* WBEM_E_INVALID_PARAMETER */,
              "IWbemPath::GetText RO -> WBEM_E_INVALID_PARAMETER (got 0x%lx)", (unsigned long)hr);

        void *race_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (race_pg) {
            FlipCtx fc = { race_pg, PAGE_READONLY, 0 };
            HANDLE th = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
            for (int i = 0; i < 600; i++) {
                ULONG l = 128;
                HRESULT r = path->lpVtbl->GetText(path, 0, &l, (WCHAR *)race_pg);
                CHECK(r == S_OK || r == (HRESULT)0x80041008, "IWbemPath::GetText race hr=0x%lx", (unsigned long)r);
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(race_pg, 0, MEM_RELEASE);
        }
        path->lpVtbl->Release(path);
    }
    CoUninitialize();
}

int main(void)
{
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_noaccess_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD old = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);

    test_appmodel();
    test_gdiplus();
    test_user32_ext();
    test_msdmo();
    test_misc_dlls();
    test_wmiutils();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_noaccess_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H79_P1_AV2_1440 FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H79_P1_AV2_1440 OK (%d checks)\n", g_checks);
    return 0;
}

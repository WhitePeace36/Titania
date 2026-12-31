/*
 * Regression test for Hunt 60 P0/P1/P2 (w1440-h60-p0-av1):
 *   - H60-AV-01: Caught guest faults (SEH/VEH unwind) must not leak live C++ stack objects
 *                in gdi_text, winmm_mci, cryptnet, setupapi_inf, ansi_compat, msvcrt_str.
 *   - H60-AV-02: Zero-probe guest output derefs & locked/resource-leak faults across
 *                gdiplus (GdipGetDC lock/busy safety + getters), shlwapi/ole32
 *                (CreateStreamOnHGlobal, StrRetToStr, PathCreateFromUrlAlloc, Url*W/A),
 *                crypt32 (CertAddCertificateContextToStore), dwrite (DWriteCreateFactory),
 *                MF factories (mfplat/mfsession/mfsource/mfsinks/mfformat), rtworkq.
 *   - H60-AV-04: Post-probe fault-safe peek/poke in gdi_text, gdi_ext, usp10, dwrite,
 *                crypto (CryptEnumProviders/Types), rpcrt4 (RpcAsyncInitializeHandle/GetCallStatus),
 *                comdlg (SHGetPathFromIDListEx/A).
 *   - H60-LIM-01: Dynamic buffer growth (no fixed stack truncation/rejection) in
 *                 urlmon (long extension >= 64 chars), shlwapi_url (long URL prefix > 62 chars),
 *                 winspool (long default printer registry value >= 300 chars),
 *                 mfsource (MFCreateTempFile with %TEMP% >= 260 chars).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <wincrypt.h>
#include <mmsystem.h>
#include <urlmon.h>
#include <usp10.h>
#include <winspool.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

static BYTE *g_na = NULL;    /* 1 page PAGE_NOACCESS */
static BYTE *g_ro = NULL;    /* 1 page PAGE_READONLY */
static BYTE *g_edge = NULL;  /* 1 RW page + 1 PAGE_NOACCESS page */

/* VEH + setjmp/longjmp catcher (works identically on x86_64 and i386 MinGW) */
static jmp_buf g_jmp;
static volatile LONG g_expect_av = 0;
static volatile DWORD g_last_exc = 0;

static LONG CALLBACK veh_catch(EXCEPTION_POINTERS *ep)
{
    if (g_expect_av &&
        (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
         ep->ExceptionRecord->ExceptionCode == EXCEPTION_GUARD_PAGE)) {
        g_last_exc = ep->ExceptionRecord->ExceptionCode;
        g_expect_av = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV_OR_RUN(did_fault_var, stmt) do { \
    g_last_exc = 0; \
    if (setjmp(g_jmp) == 0) { \
        g_expect_av = 1; \
        stmt; \
        g_expect_av = 0; \
        (did_fault_var) = 0; \
    } else { \
        (did_fault_var) = 1; \
    } \
} while (0)

static void setup_pages(void)
{
    g_na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_ro) {
        memset(g_ro, 0, 4096);
        DWORD old = 0;
        VirtualProtect(g_ro, 4096, PAGE_READONLY, &old);
    }
    g_edge = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_edge) {
        DWORD old = 0;
        VirtualProtect(g_edge + 4096, 4096, PAGE_NOACCESS, &old);
    }
    CHECK(g_na && g_ro && g_edge, "VirtualAlloc probe pages");
}

/* ---- 1. H60-AV-01: Caught guest faults with heap-backed C++ stack locals ---- */
static void test_h60_av01(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");

    /* gdi_text: GetCharWidth32W with n > 256 (heap guest_array) + RO output */
    if (hdc) {
        int faulted = 0;
        BOOL ok = TRUE;
        EXPECT_AV_OR_RUN(faulted, { ok = GetCharWidth32W(hdc, 0, 400, (LPINT)g_ro); });
#ifdef _WIN64
        CHECK(faulted == 1 || !ok, "GetCharWidth32W(n=401, ro) faulted=%d ok=%d", faulted, (int)ok);
#else
        CHECK(!ok && !faulted, "i386 GetCharWidth32W(n=401, ro) -> FALSE");
#endif

        /* DrawTextExA with >256-char string (heap guest_array a & w) + RO rect with DT_CALCRECT */
        char long_a[512];
        memset(long_a, 'A', sizeof(long_a) - 1);
        long_a[sizeof(long_a) - 1] = '\0';
        for (int i = 0; i < 4; i++) {
            int f = 0;
            EXPECT_AV_OR_RUN(f, { DrawTextExA(hdc, long_a, -1, (LPRECT)g_ro, DT_CALCRECT, NULL); });
            CHECK(f == 1, "DrawTextExA(long, DT_CALCRECT, ro) must raise AV (iter %d)", i);
        }

        /* DrawTextExW with >256-char edge-faulting string */
        WCHAR *edge_w = (WCHAR *)(g_edge + 4096 - 600);
        for (int i = 0; i < 300; i++) edge_w[i] = L'W';
        RECT rc = { 0, 0, 100, 100 };
        int f = 0;
        EXPECT_AV_OR_RUN(f, { DrawTextExW(hdc, edge_w, -1, &rc, DT_CALCRECT, NULL); });
        CHECK(f == 1, "DrawTextExW(edge_w, -1) must raise AV");

        /* DrawTextExW valid round-trip with DRAWTEXTPARAMS (H60-AV-04) */
        DRAWTEXTPARAMS dtp;
        memset(&dtp, 0, sizeof(dtp));
        dtp.cbSize = sizeof(dtp);
        dtp.iTabLength = 4;
        RECT rc2 = { 0, 0, 200, 100 };
        int h = DrawTextExW(hdc, L"Hello\tWorld", -1, &rc2, DT_CALCRECT | DT_TABSTOP, &dtp);
        CHECK(h > 0 && dtp.uiLengthDrawn == 11, "DrawTextExW valid round-trip h=%d drawn=%u", h, dtp.uiLengthDrawn);

        /* GrayStringW / GrayStringA with edge-faulting string (ansi_compat.cpp) */
        f = 0;
        EXPECT_AV_OR_RUN(f, { GrayStringW(hdc, NULL, NULL, (LPARAM)edge_w, 350, 0, 0, 0, 0); });
        CHECK(f == 1, "GrayStringW(edge_w, 350) must raise AV");

        char *edge_a = (char *)(g_edge + 4096 - 300);
        memset(edge_a, 'X', 300);
        f = 0;
        EXPECT_AV_OR_RUN(f, { GrayStringA(hdc, NULL, NULL, (LPARAM)edge_a, 350, 0, 0, 0, 0); });
        CHECK(f == 1, "GrayStringA(edge_a, 350) must raise AV");

        DeleteDC(hdc);
    }

    /* cryptnet: I_CryptConvertIriToAsciiOrUnicodeWithFlags with long >256 input + RO pcchOutput */
    HMODULE hCryptNet = LoadLibraryA("cryptnet.dll");
    if (hCryptNet) {
        typedef BOOL (WINAPI *pfn_iri)(DWORD, const WCHAR *, DWORD *, WCHAR *);
        pfn_iri pIri = (pfn_iri)(void *)GetProcAddress(hCryptNet, "I_CryptConvertIriToAsciiOrUnicodeWithFlags");
        if (pIri) {
            WCHAR long_iri[400];
            wcscpy(long_iri, L"http://example.com/");
            size_t base = wcslen(long_iri);
            for (size_t i = base; i < 390; i++) long_iri[i] = L'a';
            long_iri[390] = 0;
            for (int i = 0; i < 4; i++) {
                int f = 0;
                EXPECT_AV_OR_RUN(f, { pIri(0, long_iri, (DWORD *)g_ro, NULL); });
                CHECK(f == 1, "I_CryptConvertIriToAsciiOrUnicodeWithFlags(long, ro) AV (iter %d)", i);
            }
            DWORD cap = 512;
            int f = 0;
            EXPECT_AV_OR_RUN(f, { pIri(0, long_iri, &cap, (WCHAR *)g_ro); });
            CHECK(f == 1, "I_CryptConvertIriToAsciiOrUnicodeWithFlags(long, &cap, ro_out) AV");
        }
        FreeLibrary(hCryptNet);
    }

    /* setupapi: pSetupCreateTextLogSectionW/A, PnpIsFileAclIntact, pSetupUninstallCatalog */
    HMODULE hSetup = LoadLibraryA("setupapi.dll");
    if (hSetup) {
        typedef DWORD (WINAPI *pfn_tls_w)(const WCHAR *, DWORD, const WCHAR *, uint64_t *);
        typedef BOOL  (WINAPI *pfn_drp)(const WCHAR *, BOOL *);
        typedef DWORD (WINAPI *pfn_uncat)(const WCHAR *);
        pfn_tls_w pTlsW = (pfn_tls_w)(void *)GetProcAddress(hSetup, "pSetupCreateTextLogSectionW");
        pfn_drp pDrp = (pfn_drp)(void *)GetProcAddress(hSetup, "PnpIsFileAclIntact");
        pfn_uncat pUnCat = (pfn_uncat)(void *)GetProcAddress(hSetup, "pSetupUninstallCatalog");
        WCHAR long_name[300];
        for (int i = 0; i < 299; i++) long_name[i] = L'S';
        long_name[299] = 0;
        if (pTlsW) {
            uint64_t tok = 0;
            int f = 0;
            EXPECT_AV_OR_RUN(f, { pTlsW(long_name, 0, (const WCHAR *)g_na, &tok); });
            CHECK(f == 1, "pSetupCreateTextLogSectionW(long_name, na_inf) AV");
        }
        if (pDrp) {
            int f = 0;
            EXPECT_AV_OR_RUN(f, { pDrp(long_name, (BOOL *)g_ro); });
            CHECK(f == 1, "PnpIsFileAclIntact(long_name, ro_out) AV");
        }
        if (pUnCat) {
            WCHAR *edge_w = (WCHAR *)(g_edge + 4096 - 64);
            for (int i = 0; i < 32; i++) edge_w[i] = L'C';
            int f = 0;
            EXPECT_AV_OR_RUN(f, { pUnCat(edge_w); });
            CHECK(f == 1, "pSetupUninstallCatalog(edge_w) AV");
        }
        FreeLibrary(hSetup);
    }

    /* winmm MCI: MCI_OPEN cdaudio with RO param block, MCI_SYSINFO with RO return buffer, MCI_SOUND with NA name */
    {
        /* MCI_OPEN cdaudio with RO parameter block */
        MCI_OPEN_PARMSW *ro_op = (MCI_OPEN_PARMSW *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (ro_op) {
            memset(ro_op, 0, sizeof(*ro_op));
            ro_op->lpstrDeviceType = L"cdaudio";
            DWORD old = 0;
            VirtualProtect(ro_op, 4096, PAGE_READONLY, &old);
            int f = 0;
            EXPECT_AV_OR_RUN(f, { mciSendCommandW(0, MCI_OPEN, MCI_OPEN_TYPE, (DWORD_PTR)ro_op); });
            CHECK(f == 1, "mciSendCommandW(MCI_OPEN cdaudio, RO block) must raise AV");
            VirtualFree(ro_op, 0, MEM_RELEASE);
        }

        MCI_SYSINFO_PARMSW sip;
        memset(&sip, 0, sizeof(sip));
        sip.lpstrReturn = (LPWSTR)g_ro;
        sip.dwRetSize = 64;
        sip.dwNumber = 1;
        int f = 0;
        EXPECT_AV_OR_RUN(f, { mciSendCommandW(MCI_ALL_DEVICE_ID, MCI_SYSINFO, MCI_SYSINFO_NAME, (DWORD_PTR)&sip); });
        CHECK(f == 1, "mciSendCommandW(MCI_SYSINFO_NAME, RO return) must raise AV");

        struct { DWORD_PTR dwCallback; LPCWSTR lpstrSoundName; } sndp;
        sndp.dwCallback = 0;
        sndp.lpstrSoundName = (LPCWSTR)g_na;
        f = 0;
#ifndef MCI_SOUND
#define MCI_SOUND 0x0812
#endif
        EXPECT_AV_OR_RUN(f, { mciSendCommandW(0, MCI_SOUND, 0x00000100u /* MCI_SOUND_NAME */, (DWORD_PTR)&sndp); });
        CHECK(f == 1, "mciSendCommandW(MCI_SOUND, NA sound name) must raise AV");

        /* mciSendStringW / mciGetDeviceIDW with edge-faulting string */
        WCHAR *edge_w = (WCHAR *)(g_edge + 4096 - 128);
        for (int i = 0; i < 64; i++) edge_w[i] = L'a';
        f = 0;
        EXPECT_AV_OR_RUN(f, { mciSendStringW(edge_w, NULL, 0, NULL); });
        CHECK(f == 1, "mciSendStringW(edge_w) must raise AV");
        f = 0;
        EXPECT_AV_OR_RUN(f, { mciGetDeviceIDW(edge_w); });
        CHECK(f == 1, "mciGetDeviceIDW(edge_w) must raise AV");
    }

    /* msvcrt: _putenv / _wputenv sanity */
    CHECK(_putenv("TT_H60_ENV_TEST=hello_h60") == 0, "_putenv ok");
    const char *ev = getenv("TT_H60_ENV_TEST");
    CHECK(ev && strcmp(ev, "hello_h60") == 0, "getenv round-trip");
    CHECK(_wputenv(L"TT_H60_ENV_TEST=") == 0, "_wputenv delete ok");
}

/* ---- 2. H60-AV-02: Zero-probe guest output derefs & GdipGetDC lock/busy leak ---- */
static void test_h60_av02_gdiplus(void)
{
    HMODULE hGp = LoadLibraryA("gdiplus.dll");
    CHECK(hGp != NULL, "LoadLibrary(gdiplus)");
    if (!hGp) return;

    struct GdiplusStartupInput { UINT32 ver; void *cb; BOOL noBg; BOOL noCodecs; };
    typedef int (WINAPI *pfn_Startup)(ULONG_PTR *, const struct GdiplusStartupInput *, void *);
    typedef void (WINAPI *pfn_Shutdown)(ULONG_PTR);
    typedef int (WINAPI *pfn_CreateBmp)(INT, INT, INT, INT, void *, void **);
    typedef int (WINAPI *pfn_DisposeImg)(void *);
    typedef int (WINAPI *pfn_GetImgGfx)(void *, void **);
    typedef int (WINAPI *pfn_DelGfx)(void *);
    typedef int (WINAPI *pfn_GetDC)(void *, HDC *);
    typedef int (WINAPI *pfn_RelDC)(void *, HDC);
    typedef int (WINAPI *pfn_GetInt)(void *, INT *);
    typedef int (WINAPI *pfn_GetReal)(void *, float *);
    typedef int (WINAPI *pfn_CreateSolid)(UINT32, void **);
    typedef int (WINAPI *pfn_DelBrush)(void *);
    typedef int (WINAPI *pfn_GetColor)(void *, UINT32 *);
    typedef int (WINAPI *pfn_CreatePen)(UINT32, float, INT, void **);
    typedef int (WINAPI *pfn_DelPen)(void *);
    typedef int (WINAPI *pfn_CreatePath)(INT, void **);
    typedef int (WINAPI *pfn_DelPath)(void *);
    typedef int (WINAPI *pfn_CreateIter)(void **, void *);
    typedef int (WINAPI *pfn_DelIter)(void *);
    typedef int (WINAPI *pfn_CreateSF)(INT, WORD, void **);
    typedef int (WINAPI *pfn_DelSF)(void *);
    typedef int (WINAPI *pfn_SetRanges)(void *, INT, const INT *);

    pfn_Startup pStart = (pfn_Startup)(void *)GetProcAddress(hGp, "GdiplusStartup");
    pfn_Shutdown pStop = (pfn_Shutdown)(void *)GetProcAddress(hGp, "GdiplusShutdown");
    pfn_CreateBmp pCreateBmp = (pfn_CreateBmp)(void *)GetProcAddress(hGp, "GdipCreateBitmapFromScan0");
    pfn_DisposeImg pDispImg = (pfn_DisposeImg)(void *)GetProcAddress(hGp, "GdipDisposeImage");
    pfn_GetImgGfx pGetGfx = (pfn_GetImgGfx)(void *)GetProcAddress(hGp, "GdipGetImageGraphicsContext");
    pfn_DelGfx pDelGfx = (pfn_DelGfx)(void *)GetProcAddress(hGp, "GdipDeleteGraphics");
    pfn_GetDC pGetDC = (pfn_GetDC)(void *)GetProcAddress(hGp, "GdipGetDC");
    pfn_RelDC pRelDC = (pfn_RelDC)(void *)GetProcAddress(hGp, "GdipReleaseDC");
    pfn_GetInt pGetSmooth = (pfn_GetInt)(void *)GetProcAddress(hGp, "GdipGetSmoothingMode");
    pfn_GetReal pGetDpiX = (pfn_GetReal)(void *)GetProcAddress(hGp, "GdipGetDpiX");
    pfn_CreateSolid pNewBrush = (pfn_CreateSolid)(void *)GetProcAddress(hGp, "GdipCreateSolidFill");
    pfn_DelBrush pDelBrush = (pfn_DelBrush)(void *)GetProcAddress(hGp, "GdipDeleteBrush");
    pfn_GetColor pGetColor = (pfn_GetColor)(void *)GetProcAddress(hGp, "GdipGetSolidFillColor");
    pfn_CreatePen pNewPen = (pfn_CreatePen)(void *)GetProcAddress(hGp, "GdipCreatePen1");
    pfn_DelPen pDelPen = (pfn_DelPen)(void *)GetProcAddress(hGp, "GdipDeletePen");
    pfn_GetReal pGetPenW = (pfn_GetReal)(void *)GetProcAddress(hGp, "GdipGetPenWidth");
    pfn_CreatePath pNewPath = (pfn_CreatePath)(void *)GetProcAddress(hGp, "GdipCreatePath");
    pfn_DelPath pDelPath = (pfn_DelPath)(void *)GetProcAddress(hGp, "GdipDeletePath");
    pfn_GetInt pGetPtCnt = (pfn_GetInt)(void *)GetProcAddress(hGp, "GdipGetPointCount");
    pfn_CreateIter pNewIter = (pfn_CreateIter)(void *)GetProcAddress(hGp, "GdipCreatePathIter");
    pfn_DelIter pDelIter = (pfn_DelIter)(void *)GetProcAddress(hGp, "GdipDeletePathIter");
    pfn_GetInt pIterCnt = (pfn_GetInt)(void *)GetProcAddress(hGp, "GdipPathIterGetCount");
    pfn_CreateSF pNewSF = (pfn_CreateSF)(void *)GetProcAddress(hGp, "GdipCreateStringFormat");
    pfn_DelSF pDelSF = (pfn_DelSF)(void *)GetProcAddress(hGp, "GdipDeleteStringFormat");
    pfn_GetInt pGetTabCnt = (pfn_GetInt)(void *)GetProcAddress(hGp, "GdipGetStringFormatTabStopCount");
    pfn_GetInt pGetRngCnt = (pfn_GetInt)(void *)GetProcAddress(hGp, "GdipGetStringFormatMeasurableCharacterRangeCount");
    pfn_SetRanges pSetRng = (pfn_SetRanges)(void *)GetProcAddress(hGp, "GdipSetStringFormatMeasurableCharacterRanges");

    ULONG_PTR tok = 0;
    struct GdiplusStartupInput in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart && pStart(&tok, &in, NULL) == 0, "GdiplusStartup");

    void *bmp = NULL, *gfx = NULL;
    CHECK(pCreateBmp(16, 16, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp, "GdipCreateBitmapFromScan0");
    CHECK(pGetGfx(bmp, &gfx) == 0 && gfx, "GdipGetImageGraphicsContext");

    /* GdipGetDC with RO & NA output MUST return InvalidParameter (2) and MUST NOT stick ObjectBusy or leak b->busy */
    CHECK(pGetDC(gfx, (HDC *)g_ro) == 2, "GdipGetDC(ro) -> InvalidParameter");
    CHECK(pGetDC(gfx, (HDC *)g_na) == 2, "GdipGetDC(na) -> InvalidParameter");
    HDC dc = NULL;
    CHECK(pGetDC(gfx, &dc) == 0 && dc != NULL, "GdipGetDC after failed RO/NA succeeds (not stuck ObjectBusy)");
    if (dc) CHECK(pRelDC(gfx, dc) == 0, "GdipReleaseDC ok");

    CHECK(pGetSmooth(gfx, (INT *)g_ro) == 2, "GdipGetSmoothingMode(ro)");
    CHECK(pGetDpiX(gfx, (float *)g_ro) == 2, "GdipGetDpiX(ro)");

    void *br = NULL;
    if (pNewBrush(0xFF112233u, &br) == 0 && br) {
        CHECK(pGetColor(br, (UINT32 *)g_ro) == 2, "GdipGetSolidFillColor(ro)");
        pDelBrush(br);
    }
    void *pen = NULL;
    if (pNewPen(0xFF000000u, 2.0f, 0, &pen) == 0 && pen) {
        CHECK(pGetPenW(pen, (float *)g_ro) == 2, "GdipGetPenWidth(ro)");
        pDelPen(pen);
    }
    void *path = NULL;
    if (pNewPath(0, &path) == 0 && path) {
        CHECK(pGetPtCnt(path, (INT *)g_ro) == 2, "GdipGetPointCount(ro)");
        void *it = NULL;
        if (pNewIter(&it, path) == 0 && it) {
            CHECK(pIterCnt(it, (INT *)g_ro) == 2, "GdipPathIterGetCount(ro)");
            pDelIter(it);
        }
        pDelPath(path);
    }
    void *sf = NULL;
    if (pNewSF(0, 0, &sf) == 0 && sf) {
        CHECK(pGetTabCnt(sf, (INT *)g_ro) == 2, "GdipGetStringFormatTabStopCount(ro)");
        CHECK(pGetRngCnt(sf, (INT *)g_ro) == 2, "GdipGetStringFormatMeasurableCharacterRangeCount(ro)");
        CHECK(pSetRng(sf, 2, (const INT *)g_na) == 2, "GdipSetStringFormatMeasurableCharacterRanges(na)");
        pDelSF(sf);
    }

    typedef int (WINAPI *pfn_CreateTex)(void *, INT, void **);
    typedef int (WINAPI *pfn_GetTexImg)(void *, void **);
    pfn_CreateTex pNewTex = (pfn_CreateTex)(void *)GetProcAddress(hGp, "GdipCreateTexture");
    pfn_GetTexImg pGetTexImg = (pfn_GetTexImg)(void *)GetProcAddress(hGp, "GdipGetTextureImage");
    void *tex = NULL;
    if (pNewTex && pGetTexImg && pNewTex(bmp, 0, &tex) == 0 && tex) {
        CHECK(pGetTexImg(tex, (void **)g_ro) == 2, "GdipGetTextureImage(ro)");
        pDelBrush(tex);
    }

    pDelGfx(gfx);
    pDispImg(bmp);
    pStop(tok);
    FreeLibrary(hGp);
}

static void test_h60_av02_com_mf_shlwapi_crypt(void)
{
    /* ole32: CreateStreamOnHGlobal with RO & NA out (must not free caller's HGLOBAL on failure) */
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, (LPSTREAM *)g_ro) == E_POINTER, "CreateStreamOnHGlobal(ro)");
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, (LPSTREAM *)g_na) == E_POINTER, "CreateStreamOnHGlobal(na)");
    {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 64);
        CHECK(hg != NULL, "GlobalAlloc");
        if (hg) {
            CHECK(CreateStreamOnHGlobal(hg, TRUE, (LPSTREAM *)g_ro) == E_POINTER, "CreateStreamOnHGlobal(hg, TRUE, ro)");
            CHECK(GlobalSize(hg) >= 64, "caller HGLOBAL stays valid after CreateStreamOnHGlobal failure");
            CHECK(GlobalFree(hg) == NULL, "GlobalFree(hg) ok");
        }
    }

    /* crypt32: CertAddCertificateContextToStore with RO out (NULL store & memory store) */
    {
        /* Minimal self-signed DER cert or dummy encoded cert via CertCreateCertificateContext?
         * Build a valid minimal ASN.1 X.509 certificate? Use CertOpenStore + CertAddEncodedCertificateToStore if available,
         * or grab first cert from ROOT store. */
        HCERTSTORE hRoot = CertOpenSystemStoreA(0, "ROOT");
        if (hRoot) {
            PCCERT_CONTEXT c = CertEnumCertificatesInStore(hRoot, NULL);
            if (c) {
                SetLastError(0);
                BOOL r1 = CertAddCertificateContextToStore(NULL, c, CERT_STORE_ADD_ALWAYS, (PCCERT_CONTEXT *)g_ro);
                CHECK(!r1 && GetLastError() == (DWORD)E_INVALIDARG, "CertAddCertificateContextToStore(NULL, ro) -> FALSE/E_INVALIDARG (err=%#lx)", GetLastError());
                HCERTSTORE hMem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
                if (hMem) {
                    SetLastError(0);
                    BOOL r2 = CertAddCertificateContextToStore(hMem, c, CERT_STORE_ADD_ALWAYS, (PCCERT_CONTEXT *)g_ro);
                    CHECK(!r2 && GetLastError() == (DWORD)E_INVALIDARG, "CertAddCertificateContextToStore(mem, ro) -> FALSE/E_INVALIDARG (err=%#lx)", GetLastError());
                    CertCloseStore(hMem, 0);
                }
                CertFreeCertificateContext(c);
            }
            CertCloseStore(hRoot, 0);
        }
    }

    /* dwrite: DWriteCreateFactory with RO out and NA iid */
    {
        HMODULE hDw = LoadLibraryA("dwrite.dll");
        if (hDw) {
            typedef HRESULT (WINAPI *pfn_dw)(int, const GUID *, void **);
            pfn_dw pDw = (pfn_dw)(void *)GetProcAddress(hDw, "DWriteCreateFactory");
            static const GUID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
            if (pDw) {
                CHECK(pDw(0, &IID_IDWriteFactory_, (void **)g_ro) == E_POINTER, "DWriteCreateFactory(ro out)");
                void *outp = NULL;
                CHECK(pDw(0, (const GUID *)g_na, &outp) == E_POINTER, "DWriteCreateFactory(na iid)");
            }
            FreeLibrary(hDw);
        }
    }

    /* MF factories: mfplat, mf, evr */
    {
        HMODULE hMfp = LoadLibraryA("mfplat.dll");
        HMODULE hMf  = LoadLibraryA("mf.dll");
        HMODULE hEvr = LoadLibraryA("evr.dll");
        if (hMfp) {
            typedef HRESULT (WINAPI *pfn_Start)(ULONG, DWORD);
            typedef HRESULT (WINAPI *pfn_Stop)(void);
            typedef HRESULT (WINAPI *pfn_Buf)(DWORD, void **);
            typedef HRESULT (WINAPI *pfn_ABuf)(DWORD, DWORD, void **);
            typedef HRESULT (WINAPI *pfn_Attr)(void **, UINT);
            typedef HRESULT (WINAPI *pfn_Out1)(void **);
            typedef HRESULT (WINAPI *pfn_File)(DWORD, DWORD, DWORD, const WCHAR *, void **);
            typedef HRESULT (WINAPI *pfn_Temp)(DWORD, DWORD, DWORD, void **);
            pfn_Start pS = (pfn_Start)(void *)GetProcAddress(hMfp, "MFStartup");
            pfn_Stop  pE = (pfn_Stop)(void *)GetProcAddress(hMfp, "MFShutdown");
            if (pS) pS(0x00020070u, 0);

            pfn_Buf  pBuf  = (pfn_Buf)(void *)GetProcAddress(hMfp, "MFCreateMemoryBuffer");
            pfn_ABuf pABuf = (pfn_ABuf)(void *)GetProcAddress(hMfp, "MFCreateAlignedMemoryBuffer");
            pfn_Attr pAttr = (pfn_Attr)(void *)GetProcAddress(hMfp, "MFCreateAttributes");
            pfn_Out1 pTrk  = (pfn_Out1)(void *)GetProcAddress(hMfp, "MFCreateTrackedSample");
            pfn_File pFile = (pfn_File)(void *)GetProcAddress(hMfp, "MFCreateFile");
            pfn_Temp pTmp  = (pfn_Temp)(void *)GetProcAddress(hMfp, "MFCreateTempFile");
            pfn_Out1 pRes  = (pfn_Out1)(void *)GetProcAddress(hMfp, "MFCreateSourceResolver");

            if (pBuf)  CHECK(pBuf(64, (void **)g_ro) == E_POINTER, "MFCreateMemoryBuffer(ro)");
            if (pABuf) CHECK(pABuf(64, 15, (void **)g_ro) == E_POINTER, "MFCreateAlignedMemoryBuffer(ro)");
            if (pAttr) CHECK(pAttr((void **)g_ro, 4) == E_POINTER, "MFCreateAttributes(ro)");
            if (pTrk)  CHECK(pTrk((void **)g_ro) == E_POINTER, "MFCreateTrackedSample(ro)");
            if (pFile) {
                void *bs = NULL;
                CHECK(pFile(1, 0, 0, (const WCHAR *)g_na, &bs) == E_POINTER, "MFCreateFile(na url)");
                CHECK(pFile(1, 0, 0, L"C:\\nonexistent_h60.bin", (void **)g_ro) == E_POINTER, "MFCreateFile(ro out)");
            }
            if (pTmp)  CHECK(pTmp(3, 4, 0, (void **)g_ro) == E_POINTER, "MFCreateTempFile(ro)");
            if (pRes)  CHECK(pRes((void **)g_ro) == E_POINTER, "MFCreateSourceResolver(ro)");

            if (hMf) {
                typedef HRESULT (WINAPI *pfn_Node)(DWORD, void **);
                typedef HRESULT (WINAPI *pfn_AR)(void *, void **);
                typedef HRESULT (WINAPI *pfn_VRA)(HWND, void **);
                pfn_Out1 pTopo = (pfn_Out1)(void *)GetProcAddress(hMf, "MFCreateTopology");
                pfn_Node pNode = (pfn_Node)(void *)GetProcAddress(hMf, "MFCreateTopologyNode");
                pfn_Out1 pLoad = (pfn_Out1)(void *)GetProcAddress(hMf, "MFCreateTopoLoader");
                pfn_Out1 pSysT = (pfn_Out1)(void *)GetProcAddress(hMf, "MFCreateSystemTimeSource");
                pfn_Out1 pClk  = (pfn_Out1)(void *)GetProcAddress(hMf, "MFCreatePresentationClock");
                pfn_AR   pAR   = (pfn_AR)(void *)GetProcAddress(hMf, "MFCreateAudioRenderer");
                pfn_Out1 pARA  = (pfn_Out1)(void *)GetProcAddress(hMf, "MFCreateAudioRendererActivate");
                pfn_VRA  pVRA  = (pfn_VRA)(void *)GetProcAddress(hMf, "MFCreateVideoRendererActivate");

                if (pTopo) CHECK(pTopo((void **)g_ro) == E_POINTER, "MFCreateTopology(ro)");
                if (pNode) CHECK(pNode(0, (void **)g_ro) == E_POINTER, "MFCreateTopologyNode(ro)");
                if (pLoad) CHECK(pLoad((void **)g_ro) == E_POINTER, "MFCreateTopoLoader(ro)");
                if (pSysT) CHECK(pSysT((void **)g_ro) == E_POINTER, "MFCreateSystemTimeSource(ro)");
                if (pClk) {
                    CHECK(pClk((void **)g_ro) == E_POINTER, "MFCreatePresentationClock(ro)");
                    IUnknown *clk = NULL;
                    if (pClk((void **)&clk) == S_OK && clk) {
                        static const GUID IID_IMFRateControl_ = { 0x88dd8733, 0x2b0c, 0x43a4, { 0x95, 0x9b, 0xc8, 0x98, 0x4a, 0x05, 0xd4, 0x49 } };
                        CHECK(IUnknown_QueryInterface(clk, &IID_IMFRateControl_, (void **)g_ro) == E_POINTER, "PresentationClock::QI(ro)");
                        IUnknown_Release(clk);
                    }
                }
                if (pAR)   CHECK(pAR(NULL, (void **)g_ro) == E_POINTER, "MFCreateAudioRenderer(ro)");
                if (pARA)  CHECK(pARA((void **)g_ro) == E_POINTER, "MFCreateAudioRendererActivate(ro)");
                if (pVRA)  CHECK(pVRA(NULL, (void **)g_ro) == E_POINTER, "MFCreateVideoRendererActivate(ro)");
            }
            if (hEvr) {
                typedef HRESULT (WINAPI *pfn_Evr)(void *, const GUID *, const GUID *, void **);
                pfn_Evr pMix = (pfn_Evr)(void *)GetProcAddress(hEvr, "MFCreateVideoMixer");
                pfn_Evr pPrs = (pfn_Evr)(void *)GetProcAddress(hEvr, "MFCreateVideoPresenter");
                void *outp = NULL;
                if (pMix) {
                    CHECK(pMix(NULL, (const GUID *)g_na, (const GUID *)g_na, (void **)g_ro) == E_POINTER, "MFCreateVideoMixer(ro)");
                    CHECK(pMix(NULL, (const GUID *)g_na, (const GUID *)g_na, &outp) == E_POINTER, "MFCreateVideoMixer(na iid)");
                }
                if (pPrs) {
                    CHECK(pPrs(NULL, (const GUID *)g_na, (const GUID *)g_na, (void **)g_ro) == E_POINTER, "MFCreateVideoPresenter(ro)");
                    CHECK(pPrs(NULL, (const GUID *)g_na, (const GUID *)g_na, &outp) == E_POINTER, "MFCreateVideoPresenter(na iid)");
                }
            }
            if (pE) pE();
            if (hEvr) FreeLibrary(hEvr);
            if (hMf) FreeLibrary(hMf);
            FreeLibrary(hMfp);
        }
    }

    /* shlwapi: StrRetToStrW/A, PathCreateFromUrlAlloc, UrlEscape/Unescape/Canonicalize */
    {
        STRRET sr;
        memset(&sr, 0, sizeof(sr));
        sr.uType = STRRET_CSTR;
        strcpy(sr.cStr, "hello");
        CHECK(StrRetToStrW(&sr, NULL, (LPWSTR *)g_ro) == E_POINTER, "StrRetToStrW(ro)");
        CHECK(StrRetToStrA(&sr, NULL, (LPSTR *)g_ro) == E_POINTER, "StrRetToStrA(ro)");
        CHECK(PathCreateFromUrlAlloc(L"file:///C:/test.txt", (LPWSTR *)g_ro, 0) == E_POINTER, "PathCreateFromUrlAlloc(ro)");
        LPWSTR uout = NULL;
        CHECK(PathCreateFromUrlAlloc((LPCWSTR)g_na, &uout, 0) == E_POINTER, "PathCreateFromUrlAlloc(na)");

        WCHAR buf[64];
        DWORD len = 64;
        CHECK(UrlEscapeW((LPCWSTR)g_na, buf, &len, 0) == E_POINTER, "UrlEscapeW(na url)");
        CHECK(UrlEscapeW(L"http://a b", (LPWSTR)g_ro, &len, 0) == E_POINTER, "UrlEscapeW(ro out)");
        CHECK(UrlEscapeA("http://a b", (LPSTR)g_ro, &len, 0) == E_POINTER, "UrlEscapeA(ro out)");
        CHECK(UrlUnescapeW((LPWSTR)g_na, buf, &len, 0) == E_POINTER, "UrlUnescapeW(na url)");
        CHECK(UrlCanonicalizeW(L"http://example.com/a", (LPWSTR)g_ro, &len, 0) == E_POINTER, "UrlCanonicalizeW(ro out)");
        CHECK(UrlCanonicalizeA("http://example.com/a", (LPSTR)g_ro, &len, 0) == E_POINTER, "UrlCanonicalizeA(ro out)");
    }
}

/* ---- 3. H60-AV-04: Post-probe fault-safe reads/writes ---- */
static void test_h60_av04(void)
{
    /* gdi_ext: GdiGetEntry */
    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    if (hGdi) {
        typedef BOOL (WINAPI *pfn_Gge)(DWORD, void *);
        pfn_Gge pGge = (pfn_Gge)(void *)GetProcAddress(hGdi, "GdiGetEntry");
        if (pGge) {
            SetLastError(0);
            CHECK(!pGge(0, g_ro) && GetLastError() == ERROR_INVALID_PARAMETER, "GdiGetEntry(ro)");
        }
    }

    /* usp10: ScriptCacheGetHeight / ScriptGetFontProperties / ScriptGetGlyphABCWidth */
    {
        HDC hdc = CreateCompatibleDC(NULL);
        if (hdc) {
            SCRIPT_CACHE sc = NULL;
            LONG h = 0;
            CHECK(ScriptCacheGetHeight(hdc, &sc, &h) == S_OK && h > 0, "ScriptCacheGetHeight ok");
            int f = 0;
            EXPECT_AV_OR_RUN(f, { ScriptCacheGetHeight(hdc, &sc, (LONG *)g_ro); });
            CHECK(f == 1, "ScriptCacheGetHeight(ro) AV");

            SCRIPT_FONTPROPERTIES fp;
            memset(&fp, 0, sizeof(fp));
            fp.cBytes = sizeof(fp);
            CHECK(ScriptGetFontProperties(hdc, &sc, &fp) == S_OK, "ScriptGetFontProperties ok");

            ABC abc;
            memset(&abc, 0, sizeof(abc));
            CHECK(ScriptGetGlyphABCWidth(hdc, &sc, 1, &abc) == S_OK, "ScriptGetGlyphABCWidth ok");
            f = 0;
            EXPECT_AV_OR_RUN(f, { ScriptGetGlyphABCWidth(hdc, &sc, 1, (ABC *)g_ro); });
            CHECK(f == 1, "ScriptGetGlyphABCWidth(ro) AV");

            ScriptFreeCache(&sc);
            DeleteDC(hdc);
        }
    }

    /* crypto: CryptEnumProvidersW/A & CryptEnumProviderTypesW/A */
    {
        DWORD type = 0, len = 0;
        CHECK(CryptEnumProvidersW(0, NULL, 0, &type, NULL, &len) && len > 0, "CryptEnumProvidersW size query");
        CHECK(!CryptEnumProvidersW(0, NULL, 0, (DWORD *)g_ro, NULL, &len), "CryptEnumProvidersW(ro type)");
        CHECK(!CryptEnumProvidersW(0, NULL, 0, &type, (LPWSTR)g_ro, &len), "CryptEnumProvidersW(ro name)");
        DWORD tlen = 0;
        CHECK(CryptEnumProviderTypesA(0, NULL, 0, &type, NULL, &tlen) && tlen > 0, "CryptEnumProviderTypesA size query");
        CHECK(!CryptEnumProviderTypesA(0, NULL, 0, &type, (LPSTR)g_ro, &tlen), "CryptEnumProviderTypesA(ro name)");
    }

    /* rpcrt4: RpcAsyncInitializeHandle / RpcAsyncGetCallStatus */
    {
        HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
        if (hRpc) {
            typedef LONG (WINAPI *pfn_Init)(void *, unsigned int);
            typedef LONG (WINAPI *pfn_Stat)(void *);
            pfn_Init pInit = (pfn_Init)(void *)GetProcAddress(hRpc, "RpcAsyncInitializeHandle");
            pfn_Stat pStat = (pfn_Stat)(void *)GetProcAddress(hRpc, "RpcAsyncGetCallStatus");
            const unsigned int sz = sizeof(void *) == 8 ? 112u : 68u;
            if (pInit) {
                CHECK(pInit(g_ro, sz) != 0, "RpcAsyncInitializeHandle(ro)");
                BYTE buf[128];
                memset(buf, 0xCC, sizeof(buf));
                CHECK(pInit(buf, sz) == 0, "RpcAsyncInitializeHandle(valid)");
                if (pStat) {
                    CHECK(pStat(g_na) != 0, "RpcAsyncGetCallStatus(na)");
                    CHECK(pStat(buf) != 0, "RpcAsyncGetCallStatus(unstarted)");
                }
            }
            FreeLibrary(hRpc);
        }
    }

    /* shell32/comdlg: SHGetPathFromIDListEx / A */
    {
        CHECK(!SHGetPathFromIDListEx(NULL, (LPWSTR)g_ro, 16, 0), "SHGetPathFromIDListEx(ro)");
        CHECK(!SHGetPathFromIDListA(NULL, (LPSTR)g_ro), "SHGetPathFromIDListA(ro)");
    }
}

/* ---- 4. H60-LIM-01: Dynamic buffers (no fixed stack truncation/rejection) ---- */
static void test_h60_lim01(void)
{
    /* urlmon: extension >= 64 WCHARs */
    {
        WCHAR ext[100];
        ext[0] = L'.';
        for (int i = 1; i < 85; i++) ext[i] = L'z';
        ext[85] = 0;

        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CLASSES_ROOT, ext, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
            const WCHAR *mime = L"application/x-h60-long-ext";
            RegSetValueExW(hk, L"Content Type", 0, REG_SZ, (const BYTE *)mime, (DWORD)((wcslen(mime) + 1) * sizeof(WCHAR)));
            RegCloseKey(hk);

            WCHAR url[160];
            swprintf(url, 160, L"http://example.com/payload%ls", ext);
            LPWSTR found = NULL;
            HRESULT hr = FindMimeFromData(NULL, url, NULL, 0, NULL, 0, &found, 0);
            CHECK(hr == S_OK && found && wcscmp(found, mime) == 0,
                  "FindMimeFromData(85-char ext) hr=%#lx mime=%ls", (unsigned long)hr, found ? found : L"(null)");
            if (found) CoTaskMemFree(found);
            RegDeleteKeyW(HKEY_CLASSES_ROOT, ext);
        }
    }

    /* shlwapi_url: custom URL prefix > 62 WCHARs in HKLM\...\URL\Prefixes */
    {
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\URL\\Prefixes",
                            0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
            WCHAR long_pfx[96];
            wcscpy(long_pfx, L"https://");
            for (int i = 8; i < 80; i++) long_pfx[i] = L'p';
            wcscpy(long_pfx + 80, L".example/");
            RegSetValueExW(hk, L"h60pfx", 0, REG_SZ, (const BYTE *)long_pfx, (DWORD)((wcslen(long_pfx) + 1) * sizeof(WCHAR)));
            RegCloseKey(hk);

            WCHAR out[256];
            DWORD len = 256;
            HRESULT hr = UrlApplySchemeW(L"h60pfx.host/item", out, &len, URL_APPLY_GUESSSCHEME);
            CHECK(hr == S_OK && wcsncmp(out, long_pfx, wcslen(long_pfx)) == 0,
                  "UrlApplySchemeW(>62-char prefix) hr=%#lx len=%lu", (unsigned long)hr, (unsigned long)len);

            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\URL\\Prefixes",
                              0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
                RegDeleteValueW(hk, L"h60pfx");
                RegCloseKey(hk);
            }
        }
    }

    /* winspool: default printer registry value >= 300 WCHARs */
    {
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
                            0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
            WCHAR old_val[512];
            DWORD old_sz = sizeof(old_val), old_type = 0;
            BOOL had_old = (RegQueryValueExW(hk, L"Device", NULL, &old_type, (BYTE *)old_val, &old_sz) == ERROR_SUCCESS);

            WCHAR long_prn[360];
            for (int i = 0; i < 320; i++) long_prn[i] = L'P';
            long_prn[320] = 0;
            PRINTER_INFO_2W pi;
            memset(&pi, 0, sizeof(pi));
            pi.pPrinterName = long_prn;
            pi.pPortName = (LPWSTR)L"PORTPROMPT:";
            pi.pDriverName = (LPWSTR)L"Microsoft Print To PDF";
            pi.pPrintProcessor = (LPWSTR)L"winprint";
            HANDLE hPrn = AddPrinterW(NULL, 2, (LPBYTE)&pi);
            WCHAR dev_val[400];
            swprintf(dev_val, 400, L"%ls,winspool,PORTPROMPT:", long_prn);
            RegSetValueExW(hk, L"Device", 0, REG_SZ, (const BYTE *)dev_val, (DWORD)((wcslen(dev_val) + 1) * sizeof(WCHAR)));

            WCHAR got[512];
            DWORD cch = 512;
            BOOL ok = GetDefaultPrinterW(got, &cch);
            CHECK(ok && wcscmp(got, long_prn) == 0, "GetDefaultPrinterW(320-char name) ok=%d len=%zu", (int)ok, ok ? wcslen(got) : 0);

            if (hPrn) { DeletePrinter(hPrn); ClosePrinter(hPrn); }

            if (had_old) RegSetValueExW(hk, L"Device", 0, old_type, (const BYTE *)old_val, old_sz);
            else RegDeleteValueW(hk, L"Device");
            RegCloseKey(hk);
        }
    }

    /* mfsource: MFCreateTempFile with %TEMP% >= 260 WCHARs */
    {
        HMODULE hMfp = LoadLibraryA("mfplat.dll");
        if (hMfp) {
            typedef HRESULT (WINAPI *pfn_Start)(ULONG, DWORD);
            typedef HRESULT (WINAPI *pfn_Stop)(void);
            typedef HRESULT (WINAPI *pfn_Temp)(DWORD, DWORD, DWORD, void **);
            pfn_Start pS = (pfn_Start)(void *)GetProcAddress(hMfp, "MFStartup");
            pfn_Stop  pE = (pfn_Stop)(void *)GetProcAddress(hMfp, "MFShutdown");
            pfn_Temp  pTmp = (pfn_Temp)(void *)GetProcAddress(hMfp, "MFCreateTempFile");
            if (pS && pTmp) {
                pS(0x00020070u, 0);
                WCHAR old_temp[512];
                DWORD old_n = GetEnvironmentVariableW(L"TEMP", old_temp, 512);
                WCHAR long_tmp[320];
                wcscpy(long_tmp, L"C:\\");
                for (int i = 0; i < 6; i++) wcscat(long_tmp, L"h60_long_temp_dir_segment_01234567890123456789\\");
                /* length > 280 chars; MFCreateTempFile will either create there or fall back to memfd_create,
                 * but must NOT fail with E_FAIL due to fixed WCHAR dir[300] / n >= 260 check! */
                SetEnvironmentVariableW(L"TEMP", long_tmp);
                IUnknown *bs = NULL;
                HRESULT hr = pTmp(3 /* READWRITE */, 4 /* DELETE_IF_EXIST */, 0, (void **)&bs);
                CHECK(hr == S_OK && bs != NULL, "MFCreateTempFile(%TEMP% len=%zu >= 260) hr=%#lx", wcslen(long_tmp), (unsigned long)hr);
                if (bs) IUnknown_Release(bs);
                SetEnvironmentVariableW(L"TEMP", old_n ? old_temp : NULL);
                if (pE) pE();
            }
            FreeLibrary(hMfp);
        }
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_catch);
    setup_pages();

    test_h60_av01();
    test_h60_av02_gdiplus();
    test_h60_av02_com_mf_shlwapi_crypt();
    test_h60_av04();
    test_h60_lim01();

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fail) {
        fprintf(stderr, "TEST_H60_P0_AV1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H60_P0_AV1_1440 OK\n");
    return 0;
}

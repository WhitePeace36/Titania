/*
 * gdi_font_emf_558.c: comprehensive test for Topic 558 — gdi32.dll Wave GDI-2 (54 exports).
 * Exercises all 54 exports (Fonts/EUDC/Glyphs/VariationStore/UFI + EMF Spooling/Forms/
 * Printer/Script/GLS/DeviceCapabilitiesEx), real rendering/metrics/spooling behavior,
 * PAGE_NOACCESS / invalid-handle probing, and i386 ESP stdcall arity verification.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#if defined(__i386__)
static uintptr_t get_esp(void)
{
    uintptr_t sp;
    __asm__ __volatile__("mov %%esp, %0" : "=r"(sp));
    return sp;
}
#define ESP_BEGIN() uintptr_t _sp0 = get_esp()
#define ESP_END(tag) do { \
    uintptr_t _sp1 = get_esp(); \
    CHECK(_sp0 == _sp1, "i386 ESP drift in %s: before=%p after=%p", (tag), (void *)_sp0, (void *)_sp1); \
} while (0)
#else
#define ESP_BEGIN() do {} while (0)
#define ESP_END(tag) do { (void)(tag); } while (0)
#endif

typedef struct _EXTTEXTMETRIC_T {
    short emSize, emPointSize, emOrientation, emMasterHeight, emMinScale, emMaxScale;
    short emMasterUnits, emCapHeight, emXHeight, emLowerCaseAscent, emLowerCaseDescent;
    short emSlant, emSuperScript, emSubScript, emSuperScriptSize, emSubScriptSize;
    short emUnderlineOffset, emUnderlineWidth, emDoubleUpperUnderlineOffset;
    short emDoubleLowerUnderlineOffset, emDoubleUpperUnderlineWidth, emDoubleLowerUnderlineWidth;
    short emStrikeOutOffset, emStrikeOutWidth;
    WORD  emKernPairs, emKernTracks;
} EXTTEXTMETRIC_T;

typedef struct _UNIVERSAL_FONT_ID_T {
    ULONG CheckSum;
    ULONG Index;
} UNIVERSAL_FONT_ID_T;

typedef struct _STRINGBITMAP_HDR_T {
    UINT uiWidth;
    UINT uiHeight;
} STRINGBITMAP_HDR_T;

typedef struct _UMTHDR_T {
    ULONG cjSize;
    ULONG ulID;
} UMTHDR_T;

static const char *const kAll54Exports[54] = {
    /* Group A (29) */
    "AddFontResourceTracking", "AnyLinkedFonts", "EudcLoadLinkW", "EudcUnloadLinkW",
    "GdiAddFontResourceW", "GdiAddInitialFonts", "GdiConsoleTextOut", "GdiGetVariationStoreDelta",
    "GdiLoadType1Fonts", "GdiQueryFonts", "GdiSupportsFontChangeEvent", "GetCharABCWidthsFloatI",
    "GetCharWidthWOW", "GetETM", "GetEUDCTimeStamp", "GetEUDCTimeStampExW",
    "GetFontAssocStatus", "GetFontResourceInfo", "GetGlyphOutlineWow", "GetHFONT",
    "GetProcessSessionFonts", "GetStringBitmapA", "GetStringBitmapW", "GetTextExtentExPointWPri",
    "GetTextFaceAliasW", "QueryFontAssocStatus", "RemoveFontResourceTracking", "SetFontEnumeration",
    "UnloadNetworkFonts",
    /* Group B (25) */
    "DeviceCapabilitiesEx", "DeviceCapabilitiesExA", "DeviceCapabilitiesExW", "EndFormPage",
    "GdiAddGlsBounds", "GdiAddGlsRecord", "GdiArtificialDecrementDriver", "GdiEndDocEMF",
    "GdiEndPageEMF", "GdiGetPageCount", "GdiGetPageHandle", "GdiPlayDCScript",
    "GdiPlayEMF", "GdiPlayJournal", "GdiPlayPageEMF", "GdiPlayPrivatePageEMF",
    "GdiPlayScript", "GdiPrinterThunk", "GdiResetDCEMF", "GdiStartDocEMF",
    "GdiStartPageEMF", "IsValidEnhMetaRecord", "IsValidEnhMetaRecordOffExt", "StartFormPage",
    "gdiPlaySpoolStream"
};

static int g_play_emf_called = 0;
static HANDLE g_play_emf_cookie = NULL;

static BOOL WINAPI test_emf_play_cb(HDC hdc, INT page, HANDLE cookie)
{
    g_play_emf_called++;
    g_play_emf_cookie = cookie;
    return (hdc != NULL && page == 1) ? TRUE : FALSE;
}

static void put_be16(BYTE *p, uint16_t v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void put_be32(BYTE *p, uint32_t v) {
    p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v;
}

/* Locate any readable .ttf/.otf font file under C:\windows\Fonts or Z:\usr\share\fonts */
static BOOL find_any_ttf(WCHAR *out_w, size_t cap_w, char *out_a, size_t cap_a)
{
    static const WCHAR *const dirs[] = {
        L"C:\\windows\\Fonts\\*.ttf",
        L"Z:\\usr\\share\\fonts\\truetype\\dejavu\\*.ttf",
        L"Z:\\usr\\share\\fonts\\TTF\\*.ttf",
        L"Z:\\usr\\share\\fonts\\noto\\*.ttf",
        L"Z:\\usr\\share\\fonts\\liberation\\*.ttf",
        L"Z:\\usr\\share\\fonts\\gnu-free\\*.ttf",
        L"Z:\\usr\\share\\fonts\\truetype\\liberation\\*.ttf",
    };
    static const WCHAR *const prefixes[] = {
        L"C:\\windows\\Fonts\\",
        L"Z:\\usr\\share\\fonts\\truetype\\dejavu\\",
        L"Z:\\usr\\share\\fonts\\TTF\\",
        L"Z:\\usr\\share\\fonts\\noto\\",
        L"Z:\\usr\\share\\fonts\\liberation\\",
        L"Z:\\usr\\share\\fonts\\gnu-free\\",
        L"Z:\\usr\\share\\fonts\\truetype\\liberation\\",
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(dirs[i], &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            FindClose(hf);
            _snwprintf(out_w, cap_w, L"%ls%ls", prefixes[i], fd.cFileName);
            out_w[cap_w - 1] = 0;
            WideCharToMultiByte(CP_ACP, 0, out_w, -1, out_a, (int)cap_a, NULL, NULL);
            return TRUE;
        }
    }
    return FALSE;
}

int main(void)
{
    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    CHECK(hGdi != NULL, "GetModuleHandleA(gdi32.dll)");
    if (!hGdi) return 1;

    /* 1. Resolve all 54 exports */
    for (int i = 0; i < 54; i++) {
        FARPROC fp = GetProcAddress(hGdi, kAll54Exports[i]);
        CHECK(fp != NULL, "GetProcAddress(%s) returned NULL", kAll54Exports[i]);
    }

    /* Allocate a PAGE_NOACCESS guard page for pointer-probing tests */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc(PAGE_NOACCESS)");

    /* Function pointers */
    typedef ULONG     (WINAPI *pAddFontResourceTracking_t)(LPCSTR, int);
    typedef BOOL      (WINAPI *pAnyLinkedFonts_t)(void);
    typedef BOOL      (WINAPI *pEudcLoadLinkW_t)(LPCWSTR, LPCWSTR, int, int);
    typedef BOOL      (WINAPI *pEudcUnloadLinkW_t)(LPCWSTR, LPCWSTR);
    typedef int       (WINAPI *pGdiAddFontResourceW_t)(LPCWSTR, DWORD, void *);
    typedef BOOL      (WINAPI *pGdiAddInitialFonts_t)(void);
    typedef BOOL      (WINAPI *pGdiConsoleTextOut_t)(HDC, const POLYTEXTW *, UINT, const RECT *);
    typedef int       (WINAPI *pGdiGetVariationStoreDelta_t)(const void *, DWORD, DWORD, DWORD, const int16_t *, DWORD);
    typedef BOOL      (WINAPI *pGdiLoadType1Fonts_t)(void);
    typedef int       (WINAPI *pGdiQueryFonts_t)(UNIVERSAL_FONT_ID_T *, ULONG, LARGE_INTEGER *);
    typedef BOOL      (WINAPI *pGdiSupportsFontChangeEvent_t)(void);
    typedef BOOL      (WINAPI *pGetCharABCWidthsFloatI_t)(HDC, UINT, UINT, const WORD *, LPABCFLOAT);
    typedef BOOL      (WINAPI *pGetCharWidthWOW_t)(HDC, UINT, UINT, LPINT);
    typedef BOOL      (WINAPI *pGetETM_t)(HDC, EXTTEXTMETRIC_T *);
    typedef ULONG     (WINAPI *pGetEUDCTimeStamp_t)(void);
    typedef ULONG     (WINAPI *pGetEUDCTimeStampExW_t)(LPCWSTR);
    typedef DWORD     (WINAPI *pGetFontAssocStatus_t)(HDC);
    typedef BOOL      (WINAPI *pGetFontResourceInfo_t)(LPCSTR, DWORD *, void *, DWORD);
    typedef DWORD     (WINAPI *pGetGlyphOutlineWow_t)(HDC, UINT, UINT, LPGLYPHMETRICS, DWORD, LPVOID, const MAT2 *);
    typedef HFONT     (WINAPI *pGetHFONT_t)(HDC);
    typedef DWORD     (WINAPI *pGetProcessSessionFonts_t)(ULONG_PTR, ULONG_PTR, void *, DWORD, DWORD *);
    typedef UINT      (WINAPI *pGetStringBitmapA_t)(HDC, LPCSTR, BOOL, UINT, BYTE *);
    typedef UINT      (WINAPI *pGetStringBitmapW_t)(HDC, LPCWSTR, BOOL, UINT, BYTE *);
    typedef BOOL      (WINAPI *pGetTextExtentExPointWPri_t)(HDC, LPCWSTR, int, int, LPINT, LPINT, LPSIZE);
    typedef int       (WINAPI *pGetTextFaceAliasW_t)(HDC, int, LPWSTR);
    typedef DWORD     (WINAPI *pQueryFontAssocStatus_t)(void);
    typedef BOOL      (WINAPI *pRemoveFontResourceTracking_t)(LPCSTR, int);
    typedef ULONG     (WINAPI *pSetFontEnumeration_t)(ULONG);
    typedef BOOL      (WINAPI *pUnloadNetworkFonts_t)(ULONG);

    typedef int       (WINAPI *pDeviceCapabilitiesEx_t)(LPCSTR, LPCSTR, LPCSTR, WORD, LPSTR, const void *);
    typedef int       (WINAPI *pDeviceCapabilitiesExA_t)(LPCSTR, LPCSTR, LPCSTR, WORD, LPSTR, const void *);
    typedef int       (WINAPI *pDeviceCapabilitiesExW_t)(LPCWSTR, LPCWSTR, LPCWSTR, WORD, LPWSTR, const void *);
    typedef int       (WINAPI *pStartFormPage_t)(HDC);
    typedef int       (WINAPI *pEndFormPage_t)(HDC);
    typedef BOOL      (WINAPI *pGdiAddGlsBounds_t)(HDC, const RECT *);
    typedef BOOL      (WINAPI *pGdiAddGlsRecord_t)(HDC, DWORD, const BYTE *, const RECT *);
    typedef BOOL      (WINAPI *pGdiArtificialDecrementDriver_t)(LPCWSTR, BOOL);
    typedef BOOL      (WINAPI *pGdiStartDocEMF_t)(HANDLE, const DOCINFOW *);
    typedef BOOL      (WINAPI *pGdiStartPageEMF_t)(HANDLE);
    typedef BOOL      (WINAPI *pGdiEndPageEMF_t)(HANDLE, DWORD);
    typedef BOOL      (WINAPI *pGdiEndDocEMF_t)(HANDLE);
    typedef DWORD     (WINAPI *pGdiGetPageCount_t)(HANDLE);
    typedef HANDLE    (WINAPI *pGdiGetPageHandle_t)(HANDLE, DWORD, DWORD *);
    typedef BOOL      (WINAPI *pGdiPlayDCScript_t)(HDC, const void *, DWORD, void *, DWORD, DWORD);
    typedef BOOL      (WINAPI *pGdiPlayEMF_t)(LPWSTR, void *, LPWSTR, void *, HANDLE);
    typedef BOOL      (WINAPI *pGdiPlayJournal_t)(HDC, LPCWSTR, DWORD, DWORD, DWORD);
    typedef BOOL      (WINAPI *pGdiPlayPageEMF_t)(HANDLE, HANDLE, const RECT *, const RECT *, const RECT *);
    typedef BOOL      (WINAPI *pGdiPlayPrivatePageEMF_t)(HANDLE, DWORD, const RECT *);
    typedef BOOL      (WINAPI *pGdiPlayScript_t)(HDC, const void *, DWORD, void *, DWORD, const void *, DWORD);
    typedef ULONG_PTR (WINAPI *pGdiPrinterThunk_t)(void *, void *, ULONG, ULONG);
    typedef BOOL      (WINAPI *pGdiResetDCEMF_t)(HANDLE, const void *);
    typedef BOOL      (WINAPI *pIsValidEnhMetaRecord_t)(const void *, const void *);
    typedef BOOL      (WINAPI *pIsValidEnhMetaRecordOffExt_t)(const void *, const void *, DWORD, DWORD);
    typedef DWORD     (WINAPI *pgdiPlaySpoolStream_t)(LPCSTR, LPCSTR, LPCSTR, DWORD, DWORD, HANDLE);

    typedef HANDLE    (WINAPI *pGdiGetSpoolFileHandle_t)(LPWSTR, void *, LPWSTR);
    typedef BOOL      (WINAPI *pGdiDeleteSpoolFileHandle_t)(HANDLE);

    #define LOAD(n) p##n##_t fn_##n = (p##n##_t)GetProcAddress(hGdi, #n)
    LOAD(AddFontResourceTracking);
    LOAD(AnyLinkedFonts);
    LOAD(EudcLoadLinkW);
    LOAD(EudcUnloadLinkW);
    LOAD(GdiAddFontResourceW);
    LOAD(GdiAddInitialFonts);
    LOAD(GdiConsoleTextOut);
    LOAD(GdiGetVariationStoreDelta);
    LOAD(GdiLoadType1Fonts);
    LOAD(GdiQueryFonts);
    LOAD(GdiSupportsFontChangeEvent);
    LOAD(GetCharABCWidthsFloatI);
    LOAD(GetCharWidthWOW);
    LOAD(GetETM);
    LOAD(GetEUDCTimeStamp);
    LOAD(GetEUDCTimeStampExW);
    LOAD(GetFontAssocStatus);
    LOAD(GetFontResourceInfo);
    LOAD(GetGlyphOutlineWow);
    LOAD(GetHFONT);
    LOAD(GetProcessSessionFonts);
    LOAD(GetStringBitmapA);
    LOAD(GetStringBitmapW);
    LOAD(GetTextExtentExPointWPri);
    LOAD(GetTextFaceAliasW);
    LOAD(QueryFontAssocStatus);
    LOAD(RemoveFontResourceTracking);
    LOAD(SetFontEnumeration);
    LOAD(UnloadNetworkFonts);

    LOAD(DeviceCapabilitiesEx);
    LOAD(DeviceCapabilitiesExA);
    LOAD(DeviceCapabilitiesExW);
    LOAD(StartFormPage);
    LOAD(EndFormPage);
    LOAD(GdiAddGlsBounds);
    LOAD(GdiAddGlsRecord);
    LOAD(GdiArtificialDecrementDriver);
    LOAD(GdiStartDocEMF);
    LOAD(GdiStartPageEMF);
    LOAD(GdiEndPageEMF);
    LOAD(GdiEndDocEMF);
    LOAD(GdiGetPageCount);
    LOAD(GdiGetPageHandle);
    LOAD(GdiPlayDCScript);
    LOAD(GdiPlayEMF);
    LOAD(GdiPlayJournal);
    LOAD(GdiPlayPageEMF);
    LOAD(GdiPlayPrivatePageEMF);
    LOAD(GdiPlayScript);
    LOAD(GdiPrinterThunk);
    LOAD(GdiResetDCEMF);
    LOAD(IsValidEnhMetaRecord);
    LOAD(IsValidEnhMetaRecordOffExt);
    LOAD(gdiPlaySpoolStream);
    LOAD(GdiGetSpoolFileHandle);
    LOAD(GdiDeleteSpoolFileHandle);
    #undef LOAD

    /* Create a 128x64 32-bpp DIB memory DC for real rendering & metrics checks */
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 128;
    bmi.bmiHeader.biHeight = -64;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    uint32_t *dib_px = NULL;
    HBITMAP hbm = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, (void **)&dib_px, NULL, 0);
    CHECK(hbm != NULL && dib_px != NULL, "CreateDIBSection");
    HGDIOBJ old_bm = SelectObject(hdc, hbm);

    /* ---- Group A tests ---- */

    /* Init / capabilities / enum / assoc */
    {
        ESP_BEGIN();
        CHECK(fn_GdiAddInitialFonts() == TRUE, "GdiAddInitialFonts");
        CHECK(fn_GdiLoadType1Fonts() == TRUE, "GdiLoadType1Fonts");
        CHECK(fn_GdiSupportsFontChangeEvent() == TRUE, "GdiSupportsFontChangeEvent");
        ULONG prev1 = fn_SetFontEnumeration(1u);
        ULONG prev2 = fn_SetFontEnumeration(prev1);
        CHECK(prev2 == 1u, "SetFontEnumeration round-trip: prev2=%lu", (unsigned long)prev2);
        DWORD qa = fn_QueryFontAssocStatus();
        DWORD ga = fn_GetFontAssocStatus(hdc);
        CHECK(ga == qa, "GetFontAssocStatus matches QueryFontAssocStatus");
        CHECK(fn_GetFontAssocStatus((HDC)(uintptr_t)0xDEAD) == 0, "GetFontAssocStatus invalid DC");
        CHECK(fn_UnloadNetworkFonts(0) == TRUE, "UnloadNetworkFonts");
        ESP_END("init/enum/assoc");
    }

    /* GetHFONT + GetTextFaceAliasW */
    {
        ESP_BEGIN();
        HFONT cur0 = fn_GetHFONT(hdc);
        CHECK(cur0 == (HFONT)GetCurrentObject(hdc, OBJ_FONT), "GetHFONT initial");
        CHECK(fn_GetHFONT(NULL) == NULL, "GetHFONT(NULL)");

        LOGFONTW lf;
        memset(&lf, 0, sizeof lf);
        lf.lfHeight = -18;
        lf.lfWeight = FW_NORMAL;
        lf.lfCharSet = DEFAULT_CHARSET;
        wcscpy(lf.lfFaceName, L"MS Shell Dlg");
        HFONT hf = CreateFontIndirectW(&lf);
        CHECK(hf != NULL, "CreateFontIndirectW");
        HGDIOBJ old_f = SelectObject(hdc, hf);
        CHECK(fn_GetHFONT(hdc) == hf, "GetHFONT after SelectObject");

        int need_alias = fn_GetTextFaceAliasW(hdc, 0, NULL);
        CHECK(need_alias == (int)wcslen(L"MS Shell Dlg") + 1, "GetTextFaceAliasW size=%d", need_alias);
        WCHAR alias_buf[64] = {0};
        int got_alias = fn_GetTextFaceAliasW(hdc, 64, alias_buf);
        CHECK(got_alias == need_alias && wcscmp(alias_buf, L"MS Shell Dlg") == 0,
              "GetTextFaceAliasW buf='%ls' got=%d", alias_buf, got_alias);
        CHECK(fn_GetTextFaceAliasW(hdc, 64, (LPWSTR)noacc) == 0, "GetTextFaceAliasW PAGE_NOACCESS");
        CHECK(fn_GetTextFaceAliasW(NULL, 64, alias_buf) == 0, "GetTextFaceAliasW invalid DC");

        /* GetETM */
        EXTTEXTMETRIC_T etm;
        memset(&etm, 0, sizeof etm);
        CHECK(fn_GetETM(hdc, &etm) == TRUE, "GetETM");
        CHECK(etm.emSize == sizeof(EXTTEXTMETRIC_T), "etm.emSize=%d", etm.emSize);
        CHECK(etm.emPointSize > 0 && etm.emMasterHeight > 0 && etm.emMasterUnits > 0,
              "etm metrics pt=%d mh=%d mu=%d", etm.emPointSize, etm.emMasterHeight, etm.emMasterUnits);
        CHECK(fn_GetETM(hdc, (EXTTEXTMETRIC_T *)noacc) == FALSE, "GetETM PAGE_NOACCESS");
        CHECK(fn_GetETM(NULL, &etm) == FALSE, "GetETM NULL DC");

        /* GetCharWidthWOW */
        int w_wow[4] = {0}, w_32[4] = {0};
        CHECK(fn_GetCharWidthWOW(hdc, 'A', 'D', w_wow) == TRUE, "GetCharWidthWOW");
        CHECK(GetCharWidth32A(hdc, 'A', 'D', w_32) == TRUE, "GetCharWidth32A");
        CHECK(memcmp(w_wow, w_32, sizeof w_wow) == 0 && w_wow[0] > 0, "GetCharWidthWOW matches GetCharWidth32A");
        CHECK(fn_GetCharWidthWOW(hdc, 'D', 'A', w_wow) == FALSE, "GetCharWidthWOW reversed range");
        CHECK(fn_GetCharWidthWOW(hdc, 'A', 'D', (LPINT)noacc) == FALSE, "GetCharWidthWOW PAGE_NOACCESS");

        /* GetCharABCWidthsFloatI */
        WORD gis[3] = { 0, 1, 2 };
        GetGlyphIndicesW(hdc, L"ABC", 3, gis, 0);
        ABCFLOAT abcf[3];
        ABC abci[3];
        memset(abcf, 0, sizeof abcf);
        memset(abci, 0, sizeof abci);
        CHECK(fn_GetCharABCWidthsFloatI(hdc, 0, 3, gis, abcf) == TRUE, "GetCharABCWidthsFloatI explicit");
        CHECK(GetCharABCWidthsI(hdc, 0, 3, gis, abci) == TRUE, "GetCharABCWidthsI");
        CHECK(abcf[0].abcfA == (float)abci[0].abcA && abcf[0].abcfB == (float)abci[0].abcB && abcf[0].abcfC == (float)abci[0].abcC,
              "GetCharABCWidthsFloatI matches GetCharABCWidthsI");
        CHECK(fn_GetCharABCWidthsFloatI(hdc, 1, 2, NULL, abcf) == TRUE, "GetCharABCWidthsFloatI sequential");
        CHECK(fn_GetCharABCWidthsFloatI(hdc, 0, 0, NULL, NULL) == TRUE, "GetCharABCWidthsFloatI cgi=0");
        CHECK(fn_GetCharABCWidthsFloatI(hdc, 0, 3, (const WORD *)noacc, abcf) == FALSE, "GetCharABCWidthsFloatI noacc pgi");
        CHECK(fn_GetCharABCWidthsFloatI(hdc, 0, 3, gis, (LPABCFLOAT)noacc) == FALSE, "GetCharABCWidthsFloatI noacc pabc");

        /* GetGlyphOutlineWow */
        GLYPHMETRICS gm;
        MAT2 mat = { {0, 1}, {0, 0}, {0, 0}, {0, 1} };
        memset(&gm, 0, sizeof gm);
        DWORD ggo_m = fn_GetGlyphOutlineWow(hdc, 'A', GGO_METRICS, &gm, 0, NULL, &mat);
        CHECK(ggo_m != GDI_ERROR && gm.gmBlackBoxX > 0 && gm.gmBlackBoxY > 0, "GetGlyphOutlineWow GGO_METRICS");
        DWORD ggo_sz = fn_GetGlyphOutlineWow(hdc, 'A', GGO_BITMAP, &gm, 0, NULL, &mat);
        CHECK(ggo_sz != GDI_ERROR && ggo_sz > 0, "GetGlyphOutlineWow GGO_BITMAP size=%lu", (unsigned long)ggo_sz);
        BYTE gbuf[1024];
        if (ggo_sz <= sizeof gbuf) {
            DWORD ggo_r = fn_GetGlyphOutlineWow(hdc, 'A', GGO_BITMAP, &gm, ggo_sz, gbuf, &mat);
            CHECK(ggo_r == ggo_sz, "GetGlyphOutlineWow GGO_BITMAP fill=%lu", (unsigned long)ggo_r);
        }
        CHECK(fn_GetGlyphOutlineWow(hdc, 'A', GGO_METRICS, (LPGLYPHMETRICS)noacc, 0, NULL, &mat) == GDI_ERROR,
              "GetGlyphOutlineWow noacc gm");
        CHECK(fn_GetGlyphOutlineWow(hdc, 'A', GGO_METRICS, &gm, 0, NULL, (const MAT2 *)noacc) == GDI_ERROR,
              "GetGlyphOutlineWow noacc mat");
        /* m4 regression: GGO_METRICS ignores pvBuffer/cjBuffer even when PAGE_NOACCESS */
        CHECK(fn_GetGlyphOutlineWow(hdc, 'A', GGO_METRICS, &gm, 64, noacc, &mat) != GDI_ERROR,
              "GetGlyphOutlineWow GGO_METRICS ignores noacc pvBuffer");

        /* GetTextExtentExPointWPri */
        SIZE sz_pri = {0}, sz_std = {0};
        int fit_pri = 0, fit_std = 0;
        int dx_pri[5] = {0}, dx_std[5] = {0};
        CHECK(fn_GetTextExtentExPointWPri(hdc, L"Hello", 5, 1000, &fit_pri, dx_pri, &sz_pri) == TRUE,
              "GetTextExtentExPointWPri");
        CHECK(GetTextExtentExPointW(hdc, L"Hello", 5, 1000, &fit_std, dx_std, &sz_std) == TRUE,
              "GetTextExtentExPointW");
        CHECK(fit_pri == fit_std && sz_pri.cx == sz_std.cx && sz_pri.cy == sz_std.cy &&
              memcmp(dx_pri, dx_std, sizeof dx_pri) == 0, "GetTextExtentExPointWPri parity");
        CHECK(fn_GetTextExtentExPointWPri(hdc, (LPCWSTR)noacc, 5, 100, &fit_pri, dx_pri, &sz_pri) == FALSE,
              "GetTextExtentExPointWPri noacc str");
        CHECK(fn_GetTextExtentExPointWPri(hdc, L"Hello", 5, 100, (LPINT)noacc, dx_pri, &sz_pri) == FALSE,
              "GetTextExtentExPointWPri noacc fit");
        CHECK(fn_GetTextExtentExPointWPri(hdc, L"Hello", 5, 100, &fit_pri, (LPINT)noacc, &sz_pri) == FALSE,
              "GetTextExtentExPointWPri noacc dx");
        CHECK(fn_GetTextExtentExPointWPri(hdc, L"Hello", 5, 100, &fit_pri, dx_pri, (LPSIZE)noacc) == FALSE,
              "GetTextExtentExPointWPri noacc sz");

        /* GetStringBitmapW & GetStringBitmapA */
        CHECK(fn_GetStringBitmapW(hdc, L"H", FALSE, 0, NULL) == 0, "GetStringBitmapW bDoCall=FALSE");
        UINT sb_need = fn_GetStringBitmapW(hdc, L"H", TRUE, 0, NULL);
        CHECK(sb_need > sizeof(STRINGBITMAP_HDR_T), "GetStringBitmapW need=%u", sb_need);
        BYTE sb_buf[4096];
        memset(sb_buf, 0, sizeof sb_buf);
        UINT sb_got = fn_GetStringBitmapW(hdc, L"H", TRUE, sizeof sb_buf, sb_buf);
        CHECK(sb_got == sb_need, "GetStringBitmapW got=%u need=%u", sb_got, sb_need);
        STRINGBITMAP_HDR_T sbh;
        memcpy(&sbh, sb_buf, sizeof sbh);
        int nz_bits = 0;
        for (UINT k = sizeof(STRINGBITMAP_HDR_T); k < sb_got; k++) if (sb_buf[k]) nz_bits++;
        CHECK(sbh.uiWidth > 0 && sbh.uiHeight > 0 && nz_bits > 0,
              "GetStringBitmapW rasterized w=%u h=%u nz=%d", sbh.uiWidth, sbh.uiHeight, nz_bits);
        CHECK(fn_GetStringBitmapW(hdc, L"H", TRUE, 4, sb_buf) == 0, "GetStringBitmapW small buf");
        CHECK(fn_GetStringBitmapW(hdc, (LPCWSTR)noacc, TRUE, sizeof sb_buf, sb_buf) == 0, "GetStringBitmapW noacc str");
        CHECK(fn_GetStringBitmapW(hdc, L"H", TRUE, sizeof sb_buf, (BYTE *)noacc) == 0, "GetStringBitmapW noacc out");

        UINT sba_got = fn_GetStringBitmapA(hdc, "H", TRUE, sizeof sb_buf, sb_buf);
        CHECK(sba_got == sb_need, "GetStringBitmapA got=%u need=%u", sba_got, sb_need);
        CHECK(fn_GetStringBitmapA(hdc, (LPCSTR)noacc, TRUE, sizeof sb_buf, sb_buf) == 0, "GetStringBitmapA noacc str");

        /* GdiConsoleTextOut — verify actual rendered pixels on DIB */
        memset(dib_px, 0, 128 * 64 * 4);
        SetBkMode(hdc, OPAQUE);
        SetBkColor(hdc, RGB(0, 0, 0));
        SetTextColor(hdc, RGB(255, 255, 255));
        POLYTEXTW pt;
        memset(&pt, 0, sizeof pt);
        pt.x = 4;
        pt.y = 4;
        pt.n = 2;
        pt.lpstr = L"HI";
        pt.uiFlags = ETO_OPAQUE;
        pt.rcl.left = 0; pt.rcl.top = 0; pt.rcl.right = 128; pt.rcl.bottom = 64;
        RECT bnd = { 0, 0, 128, 64 };
        CHECK(fn_GdiConsoleTextOut(hdc, &pt, 1, &bnd) == TRUE, "GdiConsoleTextOut");
        int lit = 0;
        for (int i = 0; i < 128 * 64; i++) if ((dib_px[i] & 0xFFFFFFu) != 0) lit++;
        CHECK(lit > 0, "GdiConsoleTextOut drew lit=%d pixels", lit);
        CHECK(fn_GdiConsoleTextOut(hdc, NULL, 0, NULL) == TRUE, "GdiConsoleTextOut n=0");
        CHECK(fn_GdiConsoleTextOut(hdc, (const POLYTEXTW *)noacc, 1, &bnd) == FALSE, "GdiConsoleTextOut noacc lpto");
        CHECK(fn_GdiConsoleTextOut(hdc, &pt, 1, (const RECT *)noacc) == FALSE, "GdiConsoleTextOut noacc bounds");

        SelectObject(hdc, old_f);
        DeleteObject(hf);
        ESP_END("font/metrics/glyph/console");
    }

    /* GdiGetVariationStoreDelta (real OpenType Format 1 ItemVariationStore) */
    {
        ESP_BEGIN();
        /*
         * Layout:
         *  0..7:   Header: format=1, regionListOffset=12, itemVariationDataCount=1
         *  8..11:  itemVariationDataOffsets[0] = 22
         *  12..21: VariationRegionList: axisCount=1, regionCount=1, region0=(start=0, peak=0x4000 (+1.0), end=0x4000 (+1.0))
         *  22..33: ItemVariationData: itemCount=2, shortDeltaCount=1, regionIndexCount=1, regionIdx[0]=0,
         *          delta[0]=+100 (int16), delta[1]=-40 (int16)
         */
        BYTE ivs[34];
        memset(ivs, 0, sizeof ivs);
        put_be16(ivs + 0, 1);
        put_be32(ivs + 2, 12);
        put_be16(ivs + 6, 1);
        put_be32(ivs + 8, 22);
        /* VariationRegionList @ 12 */
        put_be16(ivs + 12, 1);      /* axisCount */
        put_be16(ivs + 14, 1);      /* regionCount */
        put_be16(ivs + 16, 0x0000); /* start = 0.0 */
        put_be16(ivs + 18, 0x4000); /* peak  = 1.0 */
        put_be16(ivs + 20, 0x4000); /* end   = 1.0 */
        /* ItemVariationData @ 22 */
        put_be16(ivs + 22, 2);      /* itemCount */
        put_be16(ivs + 24, 1);      /* wordDeltaCount */
        put_be16(ivs + 26, 1);      /* regionIndexCount */
        put_be16(ivs + 28, 0);      /* regionIndex[0] = 0 */
        put_be16(ivs + 30, (uint16_t)100);
        put_be16(ivs + 32, (uint16_t)(int16_t)-40);

        int16_t c_one  = 0x4000; /* 1.0 */
        int16_t c_half = 0x2000; /* 0.5 */
        int16_t c_zero = 0x0000; /* 0.0 */
        CHECK(fn_GdiGetVariationStoreDelta(ivs, sizeof ivs, 0, 0, &c_one, 1) == 100, "IVS peak item 0");
        CHECK(fn_GdiGetVariationStoreDelta(ivs, sizeof ivs, 0, 0, &c_half, 1) == 50, "IVS half item 0");
        CHECK(fn_GdiGetVariationStoreDelta(ivs, sizeof ivs, 0, 0, &c_zero, 1) == 0, "IVS zero item 0");
        CHECK(fn_GdiGetVariationStoreDelta(ivs, sizeof ivs, 0, 1, &c_one, 1) == -40, "IVS peak item 1");
        CHECK(fn_GdiGetVariationStoreDelta(noacc, sizeof ivs, 0, 0, &c_one, 1) == 0, "IVS noacc store");
        CHECK(fn_GdiGetVariationStoreDelta(ivs, sizeof ivs, 0, 0, (const int16_t *)noacc, 1) == 0, "IVS noacc coords");

        /* C1 regression: 32-bit wraparound offsets data_off=0xFFFFFFFC & region_list_off=0xFFFFFFFE */
        {
            BYTE bad_wrap[16];
            memset(bad_wrap, 0, sizeof bad_wrap);
            put_be16(bad_wrap + 0, 1);
            put_be32(bad_wrap + 2, 12);
            put_be16(bad_wrap + 6, 1);
            put_be32(bad_wrap + 8, 0xFFFFFFFCu); /* data_off wrap */
            SetLastError(0);
            CHECK(fn_GdiGetVariationStoreDelta(bad_wrap, sizeof bad_wrap, 0, 0, &c_one, 1) == 0 &&
                  GetLastError() == ERROR_INVALID_DATA, "C1 IVS data_off wrap");
            put_be32(bad_wrap + 2, 0xFFFFFFFEu); /* region_list_off wrap */
            put_be32(bad_wrap + 8, 12);
            SetLastError(0);
            CHECK(fn_GdiGetVariationStoreDelta(bad_wrap, sizeof bad_wrap, 0, 0, &c_one, 1) == 0 &&
                  GetLastError() == ERROR_INVALID_DATA, "C1 IVS region_list_off wrap");
        }

        /* M4 regression: zero regionIndexCount (delta_base == store.size()) & zero axisCount (region_list_off+4 == store.size()) */
        {
            BYTE empty_ivs[22];
            memset(empty_ivs, 0, sizeof empty_ivs);
            put_be16(empty_ivs + 0, 1);
            put_be32(empty_ivs + 2, 18); /* region_list_off + 4 == 22 == store.size() */
            put_be16(empty_ivs + 6, 1);
            put_be32(empty_ivs + 8, 12);
            put_be16(empty_ivs + 12, 1); /* itemCount = 1 */
            put_be16(empty_ivs + 14, 0); /* wordDeltaCount = 0 */
            put_be16(empty_ivs + 16, 0); /* regionIndexCount = 0 -> row_bytes = 0 */
            put_be16(empty_ivs + 18, 0); /* axisCount = 0 -> reg_stride = 0 */
            put_be16(empty_ivs + 20, 1); /* regionCount = 1 */
            CHECK(fn_GdiGetVariationStoreDelta(empty_ivs, sizeof empty_ivs, 0, 0, NULL, 0) == 0,
                  "M4 IVS zero-row/zero-axis no UB");

            /* M4 regression: long_words (0x8000 | 2) clamping INT_MAX + INT_MAX -> INT_MAX and INT_MIN + INT_MIN -> INT_MIN */
            BYTE clamp_ivs[42];
            memset(clamp_ivs, 0, sizeof clamp_ivs);
            put_be16(clamp_ivs + 0, 1);
            put_be32(clamp_ivs + 2, 12);
            put_be16(clamp_ivs + 6, 1);
            put_be32(clamp_ivs + 8, 16);
            put_be16(clamp_ivs + 12, 0); /* axisCount = 0 -> scalar = 1.0 */
            put_be16(clamp_ivs + 14, 1); /* regionCount = 1 */
            put_be16(clamp_ivs + 16, 2); /* itemCount = 2 */
            put_be16(clamp_ivs + 18, 0x8002u); /* long_words=1, word_cnt=2 */
            put_be16(clamp_ivs + 20, 2); /* regionIndexCount = 2 */
            put_be16(clamp_ivs + 22, 0);
            put_be16(clamp_ivs + 24, 0);
            put_be32(clamp_ivs + 26, (uint32_t)INT_MAX);
            put_be32(clamp_ivs + 30, (uint32_t)INT_MAX);
            put_be32(clamp_ivs + 34, (uint32_t)INT_MIN);
            put_be32(clamp_ivs + 38, (uint32_t)INT_MIN);
            CHECK(fn_GdiGetVariationStoreDelta(clamp_ivs, sizeof clamp_ivs, 0, 0, NULL, 0) == INT_MAX,
                  "M4 IVS clamp INT_MAX");
            CHECK(fn_GdiGetVariationStoreDelta(clamp_ivs, sizeof clamp_ivs, 0, 1, NULL, 0) == INT_MIN,
                  "M4 IVS clamp INT_MIN");
        }
        ESP_END("GdiGetVariationStoreDelta");
    }

    /* GdiQueryFonts + GetProcessSessionFonts + GetFontResourceInfo */
    {
        ESP_BEGIN();
        LARGE_INTEGER ts;
        ts.QuadPart = 0;
        int nfonts = fn_GdiQueryFonts(NULL, 0, &ts);
        CHECK(nfonts >= 1 && ts.QuadPart > 0, "GdiQueryFonts count=%d ts=%lld", nfonts, (long long)ts.QuadPart);
        UNIVERSAL_FONT_ID_T ufis[16];
        memset(ufis, 0, sizeof ufis);
        int n2 = fn_GdiQueryFonts(ufis, 16, &ts);
        CHECK(n2 == nfonts && ufis[0].CheckSum != 0 && ufis[0].Index == 1,
              "GdiQueryFonts fill n2=%d cs=0x%lx idx=%lu", n2, (unsigned long)ufis[0].CheckSum, (unsigned long)ufis[0].Index);
        CHECK(fn_GdiQueryFonts(ufis, 16, NULL) == -1, "GdiQueryFonts NULL ts");
        CHECK(fn_GdiQueryFonts(ufis, 16, (LARGE_INTEGER *)noacc) == -1, "GdiQueryFonts noacc ts");
        /* m5 regression: pTimeStamp not mutated when pufiFontList probe fails */
        ts.QuadPart = 0x12345678LL;
        CHECK(fn_GdiQueryFonts((UNIVERSAL_FONT_ID_T *)noacc, 4, &ts) == -1 && ts.QuadPart == 0x12345678LL,
              "GdiQueryFonts noacc buf leaves ts untouched");

        DWORD need_sf = 0;
        DWORD cnt_sf = fn_GetProcessSessionFonts(0, 0, NULL, 0, &need_sf);
        CHECK(cnt_sf >= 1 && need_sf == cnt_sf * sizeof(UNIVERSAL_FONT_ID_T),
              "GetProcessSessionFonts query cnt=%lu need=%lu", (unsigned long)cnt_sf, (unsigned long)need_sf);
        DWORD got_sf = fn_GetProcessSessionFonts(0, 0, ufis, sizeof ufis, &need_sf);
        CHECK(got_sf >= 1, "GetProcessSessionFonts fill got=%lu", (unsigned long)got_sf);
        /* m5 regression: pcbNeeded not mutated when pBuffer probe fails */
        need_sf = 0xDEADBEEFu;
        CHECK(fn_GetProcessSessionFonts(0, 0, noacc, 64, &need_sf) == 0 && need_sf == 0xDEADBEEFu,
              "GetProcessSessionFonts noacc buf leaves pcbNeeded untouched");
        CHECK(fn_GetProcessSessionFonts(0, 0, NULL, 0, (DWORD *)noacc) == 0, "GetProcessSessionFonts noacc needed");

        DWORD cb = 0;
        CHECK(fn_GetFontResourceInfo("arial.ttf", &cb, NULL, 1) == TRUE && cb == 10, "GetFontResourceInfo desc size=%lu", (unsigned long)cb);
        char desc[32] = {0};
        cb = sizeof desc;
        CHECK(fn_GetFontResourceInfo("arial.ttf", &cb, desc, 1) == TRUE && strcmp(desc, "arial.ttf") == 0,
              "GetFontResourceInfo desc='%s'", desc);
        LOGFONTA lfa;
        memset(&lfa, 0, sizeof lfa);
        cb = sizeof lfa;
        CHECK(fn_GetFontResourceInfo("arial.ttf", &cb, &lfa, 2) == TRUE && strcmp(lfa.lfFaceName, "arial.ttf") == 0,
              "GetFontResourceInfo LOGFONTA");
        BOOL is_tt = FALSE;
        cb = sizeof is_tt;
        CHECK(fn_GetFontResourceInfo("arial.ttf", &cb, &is_tt, 3) == TRUE && is_tt == TRUE, "GetFontResourceInfo isTT");
        CHECK(fn_GetFontResourceInfo((LPCSTR)noacc, &cb, desc, 1) == FALSE, "GetFontResourceInfo noacc name");
        CHECK(fn_GetFontResourceInfo("arial.ttf", (DWORD *)noacc, desc, 1) == FALSE, "GetFontResourceInfo noacc cb");
        cb = sizeof desc;
        CHECK(fn_GetFontResourceInfo("arial.ttf", &cb, noacc, 1) == FALSE, "GetFontResourceInfo noacc buf");
        ESP_END("QueryFonts/SessionFonts/FontResourceInfo");
    }

    /* Font resource tracking & EUDC lifecycle */
    {
        ESP_BEGIN();
        WCHAR ttf_w[512] = {0};
        char  ttf_a[512] = {0};
        BOOL have_ttf = find_any_ttf(ttf_w, 512, ttf_a, 512);

        /* Win11 26100: system font links (FontLink\SystemLink) are active by default (#7003). */
        CHECK(fn_AnyLinkedFonts() == TRUE, "AnyLinkedFonts initially TRUE");
        ULONG ts0 = fn_GetEUDCTimeStamp();
        CHECK(ts0 >= 1, "GetEUDCTimeStamp=%lu", (unsigned long)ts0);
        CHECK(fn_GetEUDCTimeStampExW(NULL) == ts0, "GetEUDCTimeStampExW(NULL)");
        CHECK(fn_GetEUDCTimeStampExW((LPCWSTR)noacc) == 0, "GetEUDCTimeStampExW(noacc)");

        if (have_ttf) {
            /* GdiAddFontResourceW with valid DESIGNVECTOR */
            DWORD dv[4] = { 0x08007664u, 1u, 400u, 0u };
            int r_add = fn_GdiAddFontResourceW(ttf_w, FR_PRIVATE, dv);
            CHECK(r_add >= 1, "GdiAddFontResourceW(%ls) -> %d", ttf_w, r_add);
            RemoveFontResourceExW(ttf_w, FR_PRIVATE, NULL);

            /* AddFontResourceTracking / RemoveFontResourceTracking */
            ULONG tr = fn_AddFontResourceTracking(ttf_a, 0);
            CHECK(tr >= 1, "AddFontResourceTracking(%s) -> %lu", ttf_a, (unsigned long)tr);
            CHECK(fn_RemoveFontResourceTracking(ttf_a, 0) == TRUE, "RemoveFontResourceTracking");

            /* EudcLoadLinkW / duplicate update (M1) / AnyLinkedFonts / GetEUDCTimeStamp / EudcUnloadLinkW */
            CHECK(fn_EudcLoadLinkW(L"Segoe UI", ttf_w, 0, 1) == TRUE, "EudcLoadLinkW");
            CHECK(fn_AnyLinkedFonts() == TRUE, "AnyLinkedFonts after load");
            ULONG ts1 = fn_GetEUDCTimeStamp();
            CHECK(ts1 > ts0, "EUDC timestamp incremented %lu -> %lu", (unsigned long)ts0, (unsigned long)ts1);
            CHECK(fn_GetEUDCTimeStampExW(L"Segoe UI") == ts1, "GetEUDCTimeStampExW matched face ts");
            /* M1 regression: updating existing (base, path) advances timestamp without leaking a second resource */
            CHECK(fn_EudcLoadLinkW(L"Segoe UI", ttf_w, 2, 1) == TRUE, "EudcLoadLinkW update existing");
            ULONG ts1b = fn_GetEUDCTimeStamp();
            CHECK(ts1b > ts1 && fn_GetEUDCTimeStampExW(L"Segoe UI") == ts1b, "EudcLoadLinkW update ts");
            CHECK(fn_EudcUnloadLinkW(L"Segoe UI", ttf_w) == TRUE, "EudcUnloadLinkW");
            CHECK(fn_AnyLinkedFonts() == TRUE, "AnyLinkedFonts after unload (system links active)");
            CHECK(fn_GetEUDCTimeStamp() > ts1b, "EUDC timestamp incremented on unload");
        }

        /* Bad DESIGNVECTOR & PAGE_NOACCESS probes */
        DWORD bad_dv[2] = { 0x12345678u, 0u };
        CHECK(fn_GdiAddFontResourceW(L"nonexistent.ttf", 0, bad_dv) == 0, "GdiAddFontResourceW bad dv");
        CHECK(fn_GdiAddFontResourceW((LPCWSTR)noacc, 0, NULL) == 0, "GdiAddFontResourceW noacc path");
        CHECK(fn_GdiAddFontResourceW(L"nonexistent.ttf", 0, noacc) == 0, "GdiAddFontResourceW noacc dv");
        CHECK(fn_AddFontResourceTracking((LPCSTR)noacc, 0) == 0, "AddFontResourceTracking noacc");
        CHECK(fn_RemoveFontResourceTracking((LPCSTR)noacc, 0) == FALSE, "RemoveFontResourceTracking noacc");
        CHECK(fn_EudcLoadLinkW((LPCWSTR)noacc, L"x.ttf", 0, 0) == FALSE, "EudcLoadLinkW noacc base");
        CHECK(fn_EudcLoadLinkW(NULL, (LPCWSTR)noacc, 0, 0) == FALSE, "EudcLoadLinkW noacc path");
        CHECK(fn_EudcUnloadLinkW(NULL, (LPCWSTR)noacc) == FALSE, "EudcUnloadLinkW noacc path");
        ESP_END("FontTracking/EUDC");
    }

    /* ---- Group B tests ---- */

    /* DeviceCapabilitiesEx / A / W */
    {
        ESP_BEGIN();
        int ver_w = fn_DeviceCapabilitiesExW(NULL, L"Microsoft Print to PDF", NULL, DC_VERSION, NULL, NULL);
        int ver_a = fn_DeviceCapabilitiesExA(NULL, "Microsoft Print to PDF", NULL, DC_VERSION, NULL, NULL);
        int ver_x = fn_DeviceCapabilitiesEx(NULL, "Microsoft Print to PDF", NULL, DC_VERSION, NULL, NULL);
        CHECK(ver_w > 0 && ver_a == ver_w && ver_x == ver_w, "DeviceCapabilitiesEx* DC_VERSION=%d/%d/%d", ver_w, ver_a, ver_x);
        int npapers = fn_DeviceCapabilitiesExW(NULL, L"Microsoft Print to PDF", NULL, DC_PAPERS, NULL, NULL);
        CHECK(npapers > 0, "DeviceCapabilitiesExW DC_PAPERS count=%d", npapers);
        WORD papers[64];
        memset(papers, 0, sizeof papers);
        if (npapers <= 64) {
            int r = fn_DeviceCapabilitiesExW(NULL, L"Microsoft Print to PDF", NULL, DC_PAPERS, (LPWSTR)papers, NULL);
            CHECK(r == npapers && papers[0] != 0, "DeviceCapabilitiesExW DC_PAPERS fill");
        }
        CHECK(fn_DeviceCapabilitiesExW(NULL, (LPCWSTR)noacc, NULL, DC_VERSION, NULL, NULL) == -1, "DCExW noacc dev");
        CHECK(fn_DeviceCapabilitiesExA(NULL, (LPCSTR)noacc, NULL, DC_VERSION, NULL, NULL) == -1, "DCExA noacc dev");
        CHECK(fn_DeviceCapabilitiesExW(NULL, L"Microsoft Print to PDF", NULL, DC_PAPERS, (LPWSTR)noacc, NULL) == -1,
              "DCExW noacc out");
        CHECK(fn_DeviceCapabilitiesExW(NULL, L"Microsoft Print to PDF", NULL, DC_VERSION, NULL, noacc) == -1,
              "DCExW noacc dm");
        ESP_END("DeviceCapabilitiesEx");
    }

    /* StartFormPage / EndFormPage */
    {
        ESP_BEGIN();
        CHECK(fn_EndFormPage(hdc) < 0, "EndFormPage before StartFormPage fails");
        CHECK(fn_StartFormPage(hdc) > 0, "StartFormPage");
        CHECK(fn_EndFormPage(hdc) > 0, "EndFormPage");
        CHECK(fn_EndFormPage(hdc) < 0, "EndFormPage twice fails");
        CHECK(fn_StartFormPage(NULL) < 0, "StartFormPage(NULL)");
        CHECK(fn_EndFormPage(NULL) < 0, "EndFormPage(NULL)");
        ESP_END("FormPage");
    }

    /* GdiAddGlsBounds / GdiAddGlsRecord / GdiArtificialDecrementDriver */
    {
        ESP_BEGIN();
        SetBoundsRect(hdc, NULL, DCB_ENABLE | DCB_RESET);
        RECT r1 = { 10, 20, 40, 50 };
        RECT r2 = { 30, 10, 80, 60 };
        CHECK(fn_GdiAddGlsBounds(hdc, &r1) == TRUE, "GdiAddGlsBounds");
        BYTE gls_payload[16] = { 1, 2, 3, 4 };
        CHECK(fn_GdiAddGlsRecord(hdc, sizeof gls_payload, gls_payload, &r2) == TRUE, "GdiAddGlsRecord");
        RECT got_b = {0};
        UINT bres = GetBoundsRect(hdc, &got_b, 0);
        CHECK(bres != 0 && got_b.left == 10 && got_b.top == 10 && got_b.right == 80 && got_b.bottom == 60,
              "GLS bounds accumulated: (%ld,%ld,%ld,%ld)", got_b.left, got_b.top, got_b.right, got_b.bottom);
        CHECK(fn_GdiAddGlsBounds(hdc, (const RECT *)noacc) == FALSE, "GdiAddGlsBounds noacc");
        CHECK(fn_GdiAddGlsRecord(hdc, 16, (const BYTE *)noacc, NULL) == FALSE, "GdiAddGlsRecord noacc pb");
        CHECK(fn_GdiAddGlsRecord(hdc, 16, gls_payload, (const RECT *)noacc) == FALSE, "GdiAddGlsRecord noacc rc");

        CHECK(fn_GdiArtificialDecrementDriver(L"Microsoft Print To PDF", FALSE) == TRUE, "GdiArtificialDecrementDriver");
        CHECK(fn_GdiArtificialDecrementDriver(NULL, FALSE) == FALSE, "GdiArtificialDecrementDriver NULL");
        CHECK(fn_GdiArtificialDecrementDriver((LPCWSTR)noacc, FALSE) == FALSE, "GdiArtificialDecrementDriver noacc");
        ESP_END("GLS/DriverDec");
    }

    /* EMF Spooler pipeline: StartDocEMF -> StartPageEMF -> EndPageEMF -> GetPageCount/Handle -> PlayPageEMF/Private -> ResetDCEMF -> EndDocEMF */
    {
        ESP_BEGIN();
        HANDLE hSpool = fn_GdiGetSpoolFileHandle(L"Microsoft Print to PDF", NULL, L"TestDoc558");
        CHECK(hSpool != NULL, "GdiGetSpoolFileHandle");
        /* m6 regression: StartPageEMF before StartDocEMF fails with ERROR_INVALID_STATE */
        SetLastError(0);
        CHECK(fn_GdiStartPageEMF(hSpool) == FALSE && GetLastError() == 5023u,
              "GdiStartPageEMF before StartDocEMF");
        DOCINFOW di;
        memset(&di, 0, sizeof di);
        di.cbSize = sizeof di;
        di.lpszDocName = L"TestDoc558";
        CHECK(fn_GdiStartDocEMF(hSpool, &di) == TRUE, "GdiStartDocEMF");
        CHECK(fn_GdiStartDocEMF(hSpool, (const DOCINFOW *)noacc) == FALSE, "GdiStartDocEMF noacc di");

        CHECK(fn_GdiStartPageEMF(hSpool) == TRUE, "GdiStartPageEMF page 1");
        CHECK(fn_GdiEndPageEMF(hSpool, 0) == TRUE, "GdiEndPageEMF page 1");
        CHECK(fn_GdiStartPageEMF(hSpool) == TRUE, "GdiStartPageEMF page 2");
        CHECK(fn_GdiEndPageEMF(hSpool, 1) == TRUE, "GdiEndPageEMF page 2");

        DWORD pcnt = fn_GdiGetPageCount(hSpool);
        CHECK(pcnt == 2, "GdiGetPageCount=%lu", (unsigned long)pcnt);

        DWORD ptype = 0;
        HANDLE hp1 = fn_GdiGetPageHandle(hSpool, 1, &ptype);
        CHECK(hp1 != NULL && ptype == 1 && GetObjectType((HGDIOBJ)hp1) == OBJ_ENHMETAFILE,
              "GdiGetPageHandle(1) hp1=%p ptype=%lu objtype=%lu",
              hp1, (unsigned long)ptype, (unsigned long)GetObjectType((HGDIOBJ)hp1));
        CHECK(fn_GdiGetPageHandle(hSpool, 3, &ptype) == NULL, "GdiGetPageHandle out of range");
        CHECK(fn_GdiGetPageHandle(hSpool, 1, (DWORD *)noacc) == NULL, "GdiGetPageHandle noacc ptype");

        RECT rdoc = { 0, 0, 100, 100 }, rclip = { 0, 0, 50, 50 };
        CHECK(fn_GdiPlayPageEMF(hSpool, hp1, &rdoc, NULL, &rclip) == TRUE, "GdiPlayPageEMF");
        CHECK(fn_GdiPlayPageEMF(hSpool, hp1, (const RECT *)noacc, NULL, NULL) == FALSE, "GdiPlayPageEMF noacc doc");
        CHECK(fn_GdiPlayPageEMF(hSpool, hp1, &rdoc, (const RECT *)noacc, NULL) == FALSE, "GdiPlayPageEMF noacc border");
        CHECK(fn_GdiPlayPageEMF(hSpool, hp1, &rdoc, NULL, (const RECT *)noacc) == FALSE, "GdiPlayPageEMF noacc clip");

        CHECK(fn_GdiPlayPrivatePageEMF(hSpool, 2, &rdoc) == TRUE, "GdiPlayPrivatePageEMF(2)");
        CHECK(fn_GdiPlayPrivatePageEMF(hSpool, 9, &rdoc) == FALSE, "GdiPlayPrivatePageEMF(9) oob");
        CHECK(fn_GdiPlayPrivatePageEMF(hSpool, 1, (const RECT *)noacc) == FALSE, "GdiPlayPrivatePageEMF noacc");

        DEVMODEW dm;
        memset(&dm, 0, sizeof dm);
        dm.dmSize = sizeof dm;
        CHECK(fn_GdiResetDCEMF(hSpool, &dm) == TRUE, "GdiResetDCEMF");
        CHECK(fn_GdiResetDCEMF(hSpool, noacc) == FALSE, "GdiResetDCEMF noacc");

        CHECK(fn_GdiEndDocEMF(hSpool) == TRUE, "GdiEndDocEMF");
        CHECK(fn_GdiEndDocEMF(hSpool) == FALSE, "GdiEndDocEMF twice fails");
        CHECK(fn_GdiDeleteSpoolFileHandle(hSpool) == TRUE, "GdiDeleteSpoolFileHandle");

        /* Invalid handle checks */
        CHECK(fn_GdiGetPageCount(NULL) == 0, "GdiGetPageCount(NULL)");
        CHECK(fn_GdiStartPageEMF(NULL) == FALSE, "GdiStartPageEMF(NULL)");
        CHECK(fn_GdiEndPageEMF(NULL, 0) == FALSE, "GdiEndPageEMF(NULL)");
        ESP_END("EMFSpoolPipeline");
    }

    /* GdiPlayEMF with real callback */
    {
        ESP_BEGIN();
        g_play_emf_called = 0;
        g_play_emf_cookie = NULL;
        HANDLE cookie = (HANDLE)(uintptr_t)0x12345;
        CHECK(fn_GdiPlayEMF(L"Microsoft Print to PDF", NULL, L"PlayDoc", (void *)test_emf_play_cb, cookie) == TRUE,
              "GdiPlayEMF");
        CHECK(g_play_emf_called == 1 && g_play_emf_cookie == cookie, "GdiPlayEMF callback invoked");
        CHECK(fn_GdiPlayEMF((LPWSTR)noacc, NULL, NULL, NULL, NULL) == FALSE, "GdiPlayEMF noacc printer");
        CHECK(fn_GdiPlayEMF(L"Microsoft Print to PDF", noacc, NULL, NULL, NULL) == FALSE, "GdiPlayEMF noacc dm");
        CHECK(fn_GdiPlayEMF(L"Microsoft Print to PDF", NULL, NULL, noacc, NULL) == FALSE, "GdiPlayEMF noacc cb");
        ESP_END("GdiPlayEMF");
    }

    /* Record a real EMF (file + bytes) to test IsValidEnhMetaRecord*, GdiPlayDCScript, GdiPlayScript, GdiPlayJournal, gdiPlaySpoolStream */
    {
        ESP_BEGIN();
        WCHAR tmp_dir[MAX_PATH] = {0}, emf_path_w[MAX_PATH] = {0};
        char  emf_path_a[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, tmp_dir);
        _snwprintf(emf_path_w, MAX_PATH, L"%lsgdi_558_test_%lu.emf", tmp_dir, (unsigned long)GetCurrentProcessId());
        WideCharToMultiByte(CP_ACP, 0, emf_path_w, -1, emf_path_a, MAX_PATH, NULL, NULL);

        RECT frame = { 0, 0, 1000, 1000 };
        HDC emfdc = CreateEnhMetaFileW(hdc, emf_path_w, &frame, L"Test558\0Desc\0");
        CHECK(emfdc != NULL, "CreateEnhMetaFileW");
        HBRUSH hbr = CreateSolidBrush(RGB(0x20, 0xA0, 0x40));
        HGDIOBJ old_br = SelectObject(emfdc, hbr);
        Rectangle(emfdc, 4, 4, 60, 40);
        SelectObject(emfdc, old_br);
        DeleteObject(hbr);
        HENHMETAFILE hemf = CloseEnhMetaFile(emfdc);
        CHECK(hemf != NULL, "CloseEnhMetaFile");

        UINT emf_sz = GetEnhMetaFileBits(hemf, 0, NULL);
        CHECK(emf_sz >= 88 && emf_sz < 65536, "GetEnhMetaFileBits size=%u", emf_sz);
        BYTE emf_bits[65536];
        UINT got_bits = GetEnhMetaFileBits(hemf, emf_sz, emf_bits);
        CHECK(got_bits == emf_sz, "GetEnhMetaFileBits read=%u", got_bits);
        DeleteEnhMetaFile(hemf);

        /* IsValidEnhMetaRecord / IsValidEnhMetaRecordOffExt */
        CHECK(fn_IsValidEnhMetaRecord(NULL, emf_bits) == TRUE, "IsValidEnhMetaRecord valid EMR_HEADER");
        DWORD hdr_sz = 0;
        memcpy(&hdr_sz, emf_bits + 4, 4);
        CHECK(fn_IsValidEnhMetaRecordOffExt(NULL, emf_bits, 0, hdr_sz) == TRUE, "IsValidEnhMetaRecordOffExt exact");
        CHECK(fn_IsValidEnhMetaRecordOffExt(NULL, emf_bits, hdr_sz - 4, 8) == FALSE, "IsValidEnhMetaRecordOffExt oob");
        CHECK(fn_IsValidEnhMetaRecordOffExt(NULL, emf_bits, 0xFFFFFFF0u, 0x20u) == FALSE, "IsValidEnhMetaRecordOffExt wrap");
        DWORD bad_rec[4] = { 999u, 16u, 0u, 0u };
        CHECK(fn_IsValidEnhMetaRecord(NULL, bad_rec) == FALSE, "IsValidEnhMetaRecord bad iType");
        DWORD unaligned_rec[4] = { 14u, 21u, 0u, 0u };
        CHECK(fn_IsValidEnhMetaRecord(NULL, unaligned_rec) == FALSE, "IsValidEnhMetaRecord unaligned");
        CHECK(fn_IsValidEnhMetaRecord(NULL, noacc) == FALSE, "IsValidEnhMetaRecord noacc");
        CHECK(fn_IsValidEnhMetaRecord(noacc, emf_bits) == FALSE, "IsValidEnhMetaRecord noacc pht");
        CHECK(fn_IsValidEnhMetaRecordOffExt(NULL, noacc, 0, 8) == FALSE, "IsValidEnhMetaRecordOffExt noacc");

        /* GdiPlayDCScript / GdiPlayScript */
        memset(dib_px, 0, 128 * 64 * 4);
        BYTE out_scratch[16] = { 0xAA, 0xBB };
        CHECK(fn_GdiPlayDCScript(hdc, emf_bits, emf_sz, out_scratch, sizeof out_scratch, 0) == TRUE, "GdiPlayDCScript");
        int drawn1 = 0;
        for (int i = 0; i < 128 * 64; i++) if ((dib_px[i] & 0xFFFFFFu) != 0) drawn1++;
        CHECK(drawn1 > 0 && out_scratch[0] == 0, "GdiPlayDCScript rendered drawn=%d", drawn1);
        CHECK(fn_GdiPlayDCScript(hdc, NULL, 0, NULL, 0, 0) == TRUE, "GdiPlayDCScript empty");
        CHECK(fn_GdiPlayDCScript(hdc, noacc, 16, NULL, 0, 0) == FALSE, "GdiPlayDCScript noacc in");
        CHECK(fn_GdiPlayDCScript(hdc, emf_bits, emf_sz, noacc, 16, 0) == FALSE, "GdiPlayDCScript noacc out");

        memset(dib_px, 0, 128 * 64 * 4);
        CHECK(fn_GdiPlayScript(hdc, emf_bits, emf_sz, out_scratch, sizeof out_scratch, NULL, 0) == TRUE, "GdiPlayScript");
        int drawn2 = 0;
        for (int i = 0; i < 128 * 64; i++) if ((dib_px[i] & 0xFFFFFFu) != 0) drawn2++;
        CHECK(drawn2 > 0, "GdiPlayScript rendered drawn=%d", drawn2);
        /* m5 regression: pOut not zeroed when pAux probe fails */
        out_scratch[0] = 0x5Au;
        CHECK(fn_GdiPlayScript(hdc, emf_bits, emf_sz, out_scratch, sizeof out_scratch, noacc, 8) == FALSE &&
              out_scratch[0] == 0x5Au, "GdiPlayScript noacc aux leaves pOut untouched");

        /* GdiPlayJournal & gdiPlaySpoolStream */
        memset(dib_px, 0, 128 * 64 * 4);
        CHECK(fn_GdiPlayJournal(hdc, emf_path_w, 0, 1, 1) == TRUE, "GdiPlayJournal");
        int drawn3 = 0;
        for (int i = 0; i < 128 * 64; i++) if ((dib_px[i] & 0xFFFFFFu) != 0) drawn3++;
        CHECK(drawn3 > 0, "GdiPlayJournal rendered drawn=%d", drawn3);
        CHECK(fn_GdiPlayJournal(hdc, (LPCWSTR)noacc, 0, 1, 1) == FALSE, "GdiPlayJournal noacc");

        CHECK(fn_gdiPlaySpoolStream("Microsoft Print to PDF", NULL, emf_path_a, 1, 0, NULL) == 1, "gdiPlaySpoolStream");
        CHECK(fn_gdiPlaySpoolStream(NULL, NULL, (LPCSTR)noacc, 1, 0, NULL) == 0, "gdiPlaySpoolStream noacc");

        DeleteFileW(emf_path_w);
        ESP_END("EMFRecord/Script/Journal/SpoolStream");
    }

    /* GdiPrinterThunk */
    {
        ESP_BEGIN();
        UMTHDR_T hdr0 = { sizeof(UMTHDR_T), 0u };
        BYTE out_b[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        CHECK(fn_GdiPrinterThunk(&hdr0, out_b, sizeof out_b, 0) == 0 && out_b[0] == 0, "GdiPrinterThunk id=0");
        UMTHDR_T hdr_unk = { sizeof(UMTHDR_T), 999u };
        CHECK(fn_GdiPrinterThunk(&hdr_unk, NULL, 0, 0) == (ULONG_PTR)GDI_ERROR, "GdiPrinterThunk unknown id");
        CHECK(fn_GdiPrinterThunk(NULL, NULL, 0, 0) == (ULONG_PTR)GDI_ERROR, "GdiPrinterThunk NULL");
        CHECK(fn_GdiPrinterThunk(noacc, NULL, 0, 0) == (ULONG_PTR)GDI_ERROR, "GdiPrinterThunk noacc in");
        CHECK(fn_GdiPrinterThunk(&hdr0, noacc, 8, 0) == (ULONG_PTR)GDI_ERROR, "GdiPrinterThunk noacc out");
        ESP_END("GdiPrinterThunk");
    }

    SelectObject(hdc, old_bm);
    DeleteObject(hbm);
    DeleteDC(hdc);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);

    if (g_fail != 0) {
        fprintf(stderr, "GDI_FONT_EMF_558 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("GDI_FONT_EMF_558 OK\n");
    return 0;
}

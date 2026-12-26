/*
 * Regression tests for Hunt-14 Priority #1B GDI findings:
 * - H14B-14: SelectPalette G_METADC refcount underflow & !stock guards (gdi_dc.cpp, gdi_blit.cpp)
 * - H14B-15: Unterminated 32-WCHAR lfFaceName over-read & unbounded ANSI face reads (gdi_text.cpp)
 * - H14B-16: DrawTextExA/W DT_MODIFYSTRING AV / +4B overflow / embedded NUL / DT_WORD_ELLIPSIS (gdi_text.cpp)
 * - H14B-17: ExtTextOutA embedded-NUL truncation & UTF-8 surrogate lpDx misalignment (gdi_text.cpp)
 * - H14B-28: GDI font-enum & AbortProc tt_code_callable / tt::AppCall (gdi_text.cpp, gdi_misc.cpp)
 * - H14B-35: Signed 32-bit overflow in ETO_CLIPPED/ETO_OPAQUE/fill_* & fetch_filtered 16.16 overflow (gdi_text.cpp, gdi_blit.cpp)
 * - H14B-39: StartPage p->busy re-check after re-acquiring gdi_lock (gdi_misc.cpp)
 * - H14B-40: path_region OOM return from gdi_region_from_spans (gdi_draw.cpp)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

static int fails = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (le=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

static HBITMAP make_dib32(int w, int h, DWORD **bits_out)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bits_out) *bits_out = (DWORD *)bits;
    return bm;
}

static int count_dark_pixels(const DWORD *px, int w, int h, int x0, int x1)
{
    int n = 0;
    if (x0 < 0) x0 = 0;
    if (x1 > w) x1 = w;
    for (int y = 0; y < h; y++) {
        for (int x = x0; x < x1; x++) {
            DWORD c = px[y * w + x] & 0x00FFFFFFu;
            if (c != 0x00FFFFFFu) n++;
        }
    }
    return n;
}

/* =========================================================================
 * H14B-14: select_palette_slow G_METADC refcount underflow & !stock guards
 * ========================================================================= */
static void test_h14b_14(void)
{
    struct {
        WORD palVersion;
        WORD palNumEntries;
        PALETTEENTRY palPalEntry[4];
    } lp;
    lp.palVersion = 0x300;
    lp.palNumEntries = 4;
    for (int i = 0; i < 4; i++) {
        lp.palPalEntry[i].peRed = (BYTE)(i * 60);
        lp.palPalEntry[i].peGreen = (BYTE)(i * 40);
        lp.palPalEntry[i].peBlue = (BYTE)(i * 20);
        lp.palPalEntry[i].peFlags = 0;
    }
    HPALETTE hp = CreatePalette((const LOGPALETTE *)&lp);
    CHECK(hp != NULL, "H14B-14 CreatePalette");
    if (!hp) return;

    HDC memdc = CreateCompatibleDC(NULL);
    CHECK(memdc != NULL, "H14B-14 CreateCompatibleDC");
    HPALETTE oldp = SelectPalette(memdc, hp, FALSE);
    CHECK(oldp != NULL, "H14B-14 SelectPalette into memdc");

    HDC mfdc = CreateMetaFileW(NULL);
    CHECK(mfdc != NULL, "H14B-14 CreateMetaFileW");
    HPALETTE mfr = SelectPalette(mfdc, hp, FALSE);
    CHECK(mfr != NULL, "H14B-14 SelectPalette into WMF DC");
    HMETAFILE hmf = CloseMetaFile(mfdc);
    CHECK(hmf != NULL, "H14B-14 CloseMetaFile");
    if (hmf) DeleteMetaFile(hmf);

    /* DeleteObject while hp is still selected in memdc must mark doomed, not free immediately */
    CHECK(DeleteObject(hp) != 0, "H14B-14 DeleteObject(hp) while selected");
    CHECK(GetObjectType(hp) == OBJ_PAL, "H14B-14 hp must remain alive while selected in memdc");
    PALETTEENTRY pe;
    memset(&pe, 0, sizeof pe);
    CHECK(GetPaletteEntries(hp, 1, 1, &pe) == 1 && pe.peRed == 60, "H14B-14 GetPaletteEntries on live selected hp");

    /* Now deselect from memdc -> hp must be destroyed */
    SelectPalette(memdc, (HPALETTE)GetStockObject(DEFAULT_PALETTE), FALSE);
    CHECK(GetObjectType(hp) == 0, "H14B-14 hp destroyed after final deselect");

    /* Stock brush replacing doomed brush in FillRect (gdi_blit.cpp:93 !nb->stock) */
    DWORD *px = NULL;
    HBITMAP bm = make_dib32(8, 8, &px);
    HGDIOBJ obm = SelectObject(memdc, bm);
    HBRUSH br = CreateSolidBrush(RGB(11, 22, 33));
    SelectObject(memdc, br);
    CHECK(DeleteObject(br) != 0, "H14B-14 DeleteObject doomed brush");
    CHECK(GetObjectType(br) == OBJ_BRUSH, "H14B-14 doomed brush stays alive while selected");
    RECT rc = { 0, 0, 8, 8 };
    HBRUSH white = (HBRUSH)GetStockObject(WHITE_BRUSH);
    CHECK(FillRect(memdc, &rc, white) != 0, "H14B-14 FillRect with stock brush");
    CHECK(GetObjectType(br) == 0, "H14B-14 doomed brush destroyed after FillRect replacement");
    CHECK(GetCurrentObject(memdc, OBJ_BRUSH) == white, "H14B-14 stock brush selected in DC");
    CHECK(GetObjectType(white) == OBJ_BRUSH, "H14B-14 stock brush remains valid");

    SelectObject(memdc, obm);
    DeleteObject(bm);
    DeleteDC(memdc);
}

/* =========================================================================
 * H14B-15: Unterminated 32-WCHAR lfFaceName & unbounded ANSI face reads
 * ========================================================================= */
static int CALLBACK enum_a_noop(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM l)
{
    (void)lf; (void)tm; (void)type;
    (*(int *)l)++;
    return 1;
}

static int CALLBACK enum_w_noop(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM l)
{
    (void)lf; (void)tm; (void)type;
    (*(int *)l)++;
    return 1;
}

static void test_h14b_15(void)
{
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "H14B-15 VirtualAlloc");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "H14B-15 guard page");

    /* 31 non-NUL bytes right before PAGE_NOACCESS */
    char *edge31 = (char *)(pages + 4096 - 31);
    memset(edge31, 'X', 31);

    HFONT f = CreateFontA(16, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, edge31);
    CHECK(f != NULL, "H14B-15 CreateFontA bounded at 31 bytes before guard page");
    if (f) {
        LOGFONTW lf;
        memset(&lf, 0, sizeof lf);
        CHECK(GetObjectW(f, sizeof lf, &lf) == sizeof lf, "H14B-15 GetObjectW");
        CHECK(lf.lfFaceName[30] == L'X' && lf.lfFaceName[31] == 0, "H14B-15 CreateFontA face NUL-terminated at 31");
        DeleteObject(f);
    }

    HDC dc = CreateCompatibleDC(NULL);
    int cnt = 0;
    int er = EnumFontFamiliesA(dc, edge31, enum_a_noop, (LPARAM)&cnt);
    CHECK(er == 1 && cnt == 0, "H14B-15 EnumFontFamiliesA bounded at 31 bytes before guard page");

    /* 32-WCHAR unterminated LOGFONTW::lfFaceName right before PAGE_NOACCESS */
    LOGFONTW *lf_edge = (LOGFONTW *)(pages + 4096 - sizeof(LOGFONTW));
    memset(lf_edge, 0, sizeof *lf_edge);
    lf_edge->lfCharSet = DEFAULT_CHARSET;
    for (int i = 0; i < 32; i++) lf_edge->lfFaceName[i] = L'Q';
    cnt = 0;
    int ew = EnumFontFamiliesExW(dc, lf_edge, enum_w_noop, (LPARAM)&cnt, 0);
    CHECK(ew == 1 && cnt == 0, "H14B-15 EnumFontFamiliesExW unterminated 32-WCHAR lfFaceName");

    DeleteDC(dc);
    VirtualFree(pages, 0, MEM_RELEASE);
}

/* =========================================================================
 * H14B-16: draw_text_ex_a / draw_text_ex_w DT_MODIFYSTRING fixes
 * ========================================================================= */
static void test_h14b_16(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "H14B-16 CreateCompatibleDC");
    if (!dc) return;

    /* Read-only page for .rodata simulation */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ro != NULL, "H14B-16 VirtualAlloc ro");
    char *ro_hi = (char *)ro;
    strcpy(ro_hi, "Hi");
    char *ro_long = (char *)(ro + 64);
    strcpy(ro_long, "VeryLongReadOnlyStringThatDoesNotFitIn20Px");
    WCHAR *ro_wlong = (WCHAR *)(ro + 256);
    lstrcpyW(ro_wlong, L"VeryLongReadOnlyStringThatDoesNotFitIn20Px");
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "H14B-16 VirtualProtect PAGE_READONLY");

    /* Fits without truncation -> DT_MODIFYSTRING must NOT write ro_hi */
    RECT wide = { 0, 0, 500, 50 };
    CHECK(DrawTextExA(dc, ro_hi, -1, &wide, DT_SINGLELINE | DT_END_ELLIPSIS | DT_MODIFYSTRING, NULL) > 0,
          "H14B-16 DrawTextExA DT_MODIFYSTRING no-truncation on PAGE_READONLY");

    /* No ellipsis flag -> DT_MODIFYSTRING must NOT write ro_long */
    RECT narrow = { 0, 0, 20, 50 };
    CHECK(DrawTextExA(dc, ro_long, -1, &narrow, DT_SINGLELINE | DT_MODIFYSTRING, NULL) > 0,
          "H14B-16 DrawTextExA DT_MODIFYSTRING without ellipsis on PAGE_READONLY");

    /* DT_WORD_ELLIPSIS must NOT trigger DT_MODIFYSTRING in W or A */
    CHECK(DrawTextExA(dc, ro_long, -1, &narrow, DT_SINGLELINE | DT_WORD_ELLIPSIS | DT_MODIFYSTRING, NULL) > 0,
          "H14B-16 DrawTextExA DT_WORD_ELLIPSIS + DT_MODIFYSTRING on PAGE_READONLY");
    CHECK(DrawTextExW(dc, ro_wlong, -1, &narrow, DT_SINGLELINE | DT_WORD_ELLIPSIS | DT_MODIFYSTRING, NULL) > 0,
          "H14B-16 DrawTextExW DT_WORD_ELLIPSIS + DT_MODIFYSTRING on PAGE_READONLY");

    WCHAR wbuf[64];
    lstrcpyW(wbuf, L"VeryLongWritableStringThatDoesNotFitIn20Px");
    CHECK(DrawTextExW(dc, wbuf, -1, &narrow, DT_SINGLELINE | DT_WORD_ELLIPSIS | DT_MODIFYSTRING, NULL) > 0,
          "H14B-16 DrawTextExW DT_WORD_ELLIPSIS writable");
    CHECK(lstrcmpW(wbuf, L"VeryLongWritableStringThatDoesNotFitIn20Px") == 0,
          "H14B-16 DrawTextExW DT_WORD_ELLIPSIS must not modify string");

    /* Explicit n > 0 at page edge -> must NOT overflow +4B into guard page */
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard != NULL, "H14B-16 VirtualAlloc guard");
    CHECK(VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp), "H14B-16 guard PAGE_NOACCESS");
    char *p1 = (char *)(guard + 4096 - 1);
    *p1 = 'A';
    RECT tiny = { 0, 0, 1, 50 };
    CHECK(DrawTextExA(dc, p1, 1, &tiny, DT_SINGLELINE | DT_END_ELLIPSIS | DT_MODIFYSTRING, NULL) > 0 && *p1 == 'A',
          "H14B-16 DrawTextExA n > 0 + DT_MODIFYSTRING no +4B overflow");

    /* Embedded NUL with n > 0 + DT_MODIFYSTRING must NOT truncate at NUL */
    char emb[16];
    memcpy(emb, "A\0BBBBBBBBBB", 12);
    RECT r1 = { 0, 0, 500, 50 }, r2 = { 0, 0, 500, 50 };
    CHECK(DrawTextExA(dc, emb, 12, &r1, DT_SINGLELINE | DT_CALCRECT, NULL) > 0, "H14B-16 emb baseline");
    CHECK(DrawTextExA(dc, emb, 12, &r2, DT_SINGLELINE | DT_CALCRECT | DT_MODIFYSTRING, NULL) > 0, "H14B-16 emb modify");
    CHECK(r2.right == r1.right && r2.right > 30, "H14B-16 n > 0 + DT_MODIFYSTRING preserves embedded NUL");

    /* Positive test: writable n = -1 + DT_END_ELLIPSIS + DT_MODIFYSTRING still writes ellipsis */
    char mod[64];
    strcpy(mod, "VeryLongStringThatWillDefinitelyBeTruncatedHere");
    RECT nr = { 0, 0, 30, 50 };
    CHECK(DrawTextExA(dc, mod, -1, &nr, DT_SINGLELINE | DT_END_ELLIPSIS | DT_MODIFYSTRING, NULL) > 0 && strstr(mod, "...") != NULL,
          "H14B-16 writable n=-1 DT_END_ELLIPSIS | DT_MODIFYSTRING still modifies");

    VirtualFree(guard, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
    DeleteDC(dc);
}

/* =========================================================================
 * H14B-17: tt_ExtTextOutA embedded NUL & UTF-8 surrogate lpDx alignment
 * ========================================================================= */
static void test_h14b_17(void)
{
    CHECK(GetACP() == 65001, "H14B-17 expects TITANIA_ACP=utf8 (65001)");

    DWORD *px = NULL;
    HBITMAP bm = make_dib32(160, 40, &px);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ obm = SelectObject(dc, bm);
    HFONT f = CreateFontW(-16, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, NONANTIALIASED_QUALITY, 0, L"Arial");
    HGDIOBJ of = SelectObject(dc, f);
    SetTextColor(dc, RGB(0, 0, 0));
    SetBkMode(dc, TRANSPARENT);

    /* Embedded NUL: "A\0B" with n=3 and explicit dx={20, 30, 40} -> total advance 90 */
    for (int i = 0; i < 160 * 40; i++) px[i] = 0x00FFFFFFu;
    SetTextAlign(dc, TA_LEFT | TA_TOP | TA_UPDATECP);
    MoveToEx(dc, 0, 4, NULL);
    const char emb[3] = { 'A', '\0', 'B' };
    const int dx_emb[3] = { 20, 30, 40 };
    CHECK(ExtTextOutA(dc, 0, 4, 0, NULL, emb, 3, dx_emb), "H14B-17 ExtTextOutA embedded NUL");
    POINT pt = { 0, 0 };
    CHECK(GetCurrentPositionEx(dc, &pt) && pt.x == 90, "H14B-17 embedded NUL preserves full advance (90)");

    /* 4-byte UTF-8 surrogate pair U+1F600 + 'A' with lpDx:
     * Emoji gets advance 40 (bytes 0..3), 'A' starts at x=40 with advance 60 (byte 4).
     * Before fix, low surrogate ate 'A''s advance 60 so 'A' rendered at x=100! */
    for (int i = 0; i < 160 * 40; i++) px[i] = 0x00FFFFFFu;
    SetTextAlign(dc, TA_LEFT | TA_TOP);
    const char u8[5] = { (char)0xF0, (char)0x9F, (char)0x98, (char)0x80, 'A' };
    const int dx_u[5] = { 40, 0, 0, 0, 60 };
    CHECK(ExtTextOutA(dc, 0, 4, 0, NULL, u8, 5, dx_u), "H14B-17 ExtTextOutA UTF-8 surrogate lpDx");
    int at40 = count_dark_pixels(px, 160, 40, 36, 65);
    int at100 = count_dark_pixels(px, 160, 40, 95, 130);
    CHECK(at40 > 0 && at100 == 0, "H14B-17 'A' rendered at x=40 (not shifted to x=100)");

    /* Same with ETO_PDY (0x2000) */
    for (int i = 0; i < 160 * 40; i++) px[i] = 0x00FFFFFFu;
    const int dx_pdy[10] = { 40, 0,  0, 0,  0, 0,  0, 0,  60, 0 };
    CHECK(ExtTextOutA(dc, 0, 4, ETO_PDY, NULL, u8, 5, dx_pdy), "H14B-17 ExtTextOutA UTF-8 surrogate ETO_PDY");
    at40 = count_dark_pixels(px, 160, 40, 36, 65);
    at100 = count_dark_pixels(px, 160, 40, 95, 130);
    CHECK(at40 > 0 && at100 == 0, "H14B-17 ETO_PDY 'A' rendered at x=40 (not shifted to x=100)");

    SelectObject(dc, of);
    SelectObject(dc, obm);
    DeleteObject(f);
    DeleteObject(bm);
    DeleteDC(dc);
}

/* =========================================================================
 * H14B-28: GDI font-enum & AbortProc tt_code_callable + tt::AppCall
 * ========================================================================= */
static int CALLBACK enum_w_appcall(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM l)
{
    (void)lf; (void)tm; (void)type;
    /* Call Win32 APIs inside callback to exercise tt::AppCall stack bookmark on x64 */
    DWORD tid = GetCurrentThreadId();
    void *p = HeapAlloc(GetProcessHeap(), 0, 64);
    if (p) HeapFree(GetProcessHeap(), 0, p);
    if (tid) (*(int *)l)++;
    return 0; /* stop after first */
}

static int CALLBACK enum_a_appcall(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM l)
{
    (void)lf; (void)tm; (void)type;
    DWORD tid = GetCurrentThreadId();
    void *p = HeapAlloc(GetProcessHeap(), 0, 64);
    if (p) HeapFree(GetProcessHeap(), 0, p);
    if (tid) (*(int *)l)++;
    return 0;
}

static int g_abort_calls = 0;
static BOOL CALLBACK valid_abort_proc(HDC hdc, int err)
{
    (void)hdc; (void)err;
    if (GetCurrentThreadId()) g_abort_calls++;
    return TRUE;
}

static void make_temp_pdf(WCHAR *out, DWORD cap, const WCHAR *tag)
{
    WCHAR dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    _snwprintf(out, cap, L"%sh14b_%s_%lu.pdf", dir, tag, (unsigned long)GetCurrentProcessId());
}

static void test_h14b_28(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(nx != NULL, "H14B-28 VirtualAlloc NX");
    if (!nx) { DeleteDC(dc); return; }
    nx[0] = 0xC3; /* ret, on a non-executable page */

    /* All 6 font-enum APIs must reject NX callback pointers without faulting */
    CHECK(EnumFontFamiliesExW(dc, NULL, (FONTENUMPROCW)nx, 0, 0) == 0, "H14B-28 EnumFontFamiliesExW rejects NX");
    CHECK(EnumFontFamiliesExA(dc, NULL, (FONTENUMPROCA)nx, 0, 0) == 0, "H14B-28 EnumFontFamiliesExA rejects NX");
    CHECK(EnumFontFamiliesW(dc, L"Arial", (FONTENUMPROCW)nx, 0) == 0, "H14B-28 EnumFontFamiliesW rejects NX");
    CHECK(EnumFontFamiliesA(dc, "Arial", (FONTENUMPROCA)nx, 0) == 0, "H14B-28 EnumFontFamiliesA rejects NX");
    CHECK(EnumFontsW(dc, L"Arial", (FONTENUMPROCW)nx, 0) == 0, "H14B-28 EnumFontsW rejects NX");
    CHECK(EnumFontsA(dc, "Arial", (FONTENUMPROCA)nx, 0) == 0, "H14B-28 EnumFontsA rejects NX");

    /* Valid callbacks run cleanly under tt::AppCall */
    int cw = 0, ca = 0;
    EnumFontFamiliesExW(dc, NULL, enum_w_appcall, (LPARAM)&cw, 0);
    EnumFontFamiliesExA(dc, NULL, enum_a_appcall, (LPARAM)&ca, 0);
    CHECK(cw == 1 && ca == 1, "H14B-28 valid EnumFontFamiliesExW/A callbacks under AppCall");

    /* AbortProc NX rejection in SetAbortProc and EndPage */
    DEVMODEW dm;
    memset(&dm, 0, sizeof dm);
    dm.dmSize = sizeof dm;
    dm.dmFields = DM_PAPERSIZE | DM_PRINTQUALITY;
    dm.dmPaperSize = DMPAPER_A5;
    dm.dmPrintQuality = 72;
    HDC pdc = CreateDCW(NULL, L"Microsoft Print to PDF", NULL, &dm);
    CHECK(pdc != NULL, "H14B-28 CreateDCW Print to PDF");
    if (pdc) {
        CHECK(SetAbortProc(pdc, (ABORTPROC)nx) == SP_ERROR, "H14B-28 SetAbortProc rejects NX");
        CHECK(SetAbortProc(pdc, NULL) > 0, "H14B-28 SetAbortProc allows NULL clear");

        /* Valid AbortProc runs cleanly under AppCall */
        WCHAR pdf[MAX_PATH];
        make_temp_pdf(pdf, MAX_PATH, L"abort");
        DOCINFOW di;
        memset(&di, 0, sizeof di);
        di.cbSize = sizeof di;
        di.lpszDocName = L"h14b28";
        di.lpszOutput = pdf;
        g_abort_calls = 0;
        CHECK(SetAbortProc(pdc, valid_abort_proc) > 0, "H14B-28 SetAbortProc valid");
        CHECK(StartDocW(pdc, &di) > 0 && StartPage(pdc) > 0 && EndPage(pdc) > 0 && EndDoc(pdc) > 0,
              "H14B-28 valid AbortProc EndPage/EndDoc");
        CHECK(g_abort_calls == 1, "H14B-28 valid AbortProc invoked once");
        DeleteFileW(pdf);

        /* Executable stub registered, then flipped to NX before EndPage -> EndPage must reject */
        BYTE *stub = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        CHECK(stub != NULL, "H14B-28 VirtualAlloc stub");
        if (stub) {
            /* mov eax, 1; ret 8 (i386 stdcall) / ret (x64) */
            stub[0] = 0xB8; stub[1] = 1; stub[2] = 0; stub[3] = 0; stub[4] = 0;
#ifdef _WIN64
            stub[5] = 0xC3;
#else
            stub[5] = 0xC2; stub[6] = 8; stub[7] = 0;
#endif
            CHECK(SetAbortProc(pdc, (ABORTPROC)stub) > 0, "H14B-28 SetAbortProc accepts RX stub");
            DWORD oldp = 0;
            CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "H14B-28 flip stub to NX");
            CHECK(StartDocW(pdc, &di) > 0 && StartPage(pdc) > 0, "H14B-28 StartDoc/StartPage for flipped NX");
            CHECK(EndPage(pdc) == SP_ERROR, "H14B-28 EndPage rejects stub flipped to NX");
            AbortDoc(pdc);
            DeleteFileW(pdf);
            VirtualFree(stub, 0, MEM_RELEASE);
        }
        DeleteDC(pdc);
    }

    VirtualFree(nx, 0, MEM_RELEASE);
    DeleteDC(dc);
}

/* =========================================================================
 * H14B-35: Signed 32-bit overflow in ETO_CLIPPED/ETO_OPAQUE/fill_* &
 *          fetch_filtered Pixman 16.16 overflow
 * ========================================================================= */
static void test_h14b_35(void)
{
    /* A & B: ETO_CLIPPED & FillRect with INT_MAX rect on DIB */
    DWORD *px = NULL;
    HBITMAP bm = make_dib32(64, 32, &px);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ obm = SelectObject(dc, bm);
    HFONT f = CreateFontW(-16, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, NONANTIALIASED_QUALITY, 0, L"Arial");
    HGDIOBJ of = SelectObject(dc, f);
    SetTextColor(dc, RGB(0, 0, 0));
    SetBkMode(dc, TRANSPARENT);

    for (int i = 0; i < 64 * 32; i++) px[i] = 0x00FFFFFFu;
    RECT big = { -10, -10, INT_MAX, INT_MAX };
    CHECK(ExtTextOutW(dc, 4, 4, ETO_CLIPPED, &big, L"X", 1, NULL), "H14B-35 ExtTextOutW ETO_CLIPPED INT_MAX");
    CHECK(count_dark_pixels(px, 64, 32, 0, 64) > 0, "H14B-35 ETO_CLIPPED INT_MAX draws text");

    for (int i = 0; i < 64 * 32; i++) px[i] = 0;
    CHECK(FillRect(dc, &big, (HBRUSH)GetStockObject(WHITE_BRUSH)) != 0, "H14B-35 FillRect INT_MAX");
    CHECK((px[10 * 64 + 10] & 0x00FFFFFFu) == 0x00FFFFFFu, "H14B-35 FillRect INT_MAX fills surface");

    /* C: Child window (dc->origin != 0) with FillRgn & ETO_OPAQUE INT_MAX */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H14B35ChildCls";
    RegisterClassW(&wc);
    HWND parent = CreateWindowExW(0, wc.lpszClassName, L"p", WS_POPUP | WS_VISIBLE, 0, 0, 120, 120, NULL, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExW(0, wc.lpszClassName, L"c", WS_CHILD | WS_VISIBLE, 20, 20, 60, 60, parent, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL && child != NULL, "H14B-35 create parent/child windows");
    if (child) {
        HDC cdc = GetDC(child);
        CHECK(cdc != NULL, "H14B-35 GetDC(child)");
        if (cdc) {
            HRGN rgn = CreateRectRgn(0, 0, INT_MAX, INT_MAX);
            HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
            CHECK(FillRgn(cdc, rgn, red) != 0, "H14B-35 FillRgn INT_MAX on child DC");
            CHECK(GetPixel(cdc, 10, 10) == RGB(255, 0, 0), "H14B-35 FillRgn INT_MAX fills child DC");
            DeleteObject(red);
            DeleteObject(rgn);

            SetBkColor(cdc, RGB(0, 255, 0));
            RECT big0 = { 0, 0, INT_MAX, INT_MAX };
            CHECK(ExtTextOutW(cdc, 0, 0, ETO_OPAQUE, &big0, L"", 0, NULL), "H14B-35 ETO_OPAQUE INT_MAX on child DC");
            CHECK(GetPixel(cdc, 10, 10) == RGB(0, 255, 0), "H14B-35 ETO_OPAQUE INT_MAX fills child DC");
            ReleaseDC(child, cdc);
        }
    }
    if (parent) DestroyWindow(parent);

    /* D: fetch_filtered Pixman 16.16 overflow on off-bitmap HALFTONE StretchBlt */
    DWORD *spx = NULL, *dpx = NULL;
    HBITMAP sbm = make_dib32(16, 16, &spx);
    HBITMAP dbm = make_dib32(16, 16, &dpx);
    HDC sdc = CreateCompatibleDC(NULL), ddc = CreateCompatibleDC(NULL);
    HGDIOBJ os = SelectObject(sdc, sbm), od = SelectObject(ddc, dbm);
    for (int y = 0; y < 16; y++)
        for (int x = 0; x < 16; x++)
            spx[y * 16 + x] = (x < 8) ? 0x00FF0000u : 0x000000FFu; /* left red, right blue */
    SetStretchBltMode(ddc, HALFTONE);

    for (int i = 0; i < 256; i++) dpx[i] = 0x0000FF00u;
    CHECK(StretchBlt(ddc, 0, 0, 16, 16, sdc, 40000, 0, 8, 8, SRCCOPY), "H14B-35 HALFTONE StretchBlt +40000");
    CHECK((dpx[8 * 16 + 8] & 0x00FFFFFFu) == 0u, "H14B-35 HALFTONE +40000 bails cleanly (no 16.16 wrap)");

    for (int i = 0; i < 256; i++) dpx[i] = 0x0000FF00u;
    CHECK(StretchBlt(ddc, 0, 0, 16, 16, sdc, -40000, 0, 8, 8, SRCCOPY), "H14B-35 HALFTONE StretchBlt -40000");
    CHECK((dpx[8 * 16 + 8] & 0x00FFFFFFu) == 0u, "H14B-35 HALFTONE -40000 bails cleanly (no 16.16 wrap)");

    /* Normal in-bounds scaled HALFTONE StretchBlt still works */
    for (int i = 0; i < 256; i++) dpx[i] = 0;
    CHECK(StretchBlt(ddc, 0, 0, 16, 16, sdc, 0, 0, 16, 16, SRCCOPY), "H14B-35 HALFTONE in-bounds");
    CHECK((dpx[8 * 16 + 2] & 0x00FFFFFFu) == 0x00FF0000u && (dpx[8 * 16 + 13] & 0x00FFFFFFu) == 0x000000FFu,
          "H14B-35 HALFTONE in-bounds pixels preserved");

    SelectObject(sdc, os); SelectObject(ddc, od);
    DeleteObject(sbm); DeleteObject(dbm);
    DeleteDC(sdc); DeleteDC(ddc);

    SelectObject(dc, of); SelectObject(dc, obm);
    DeleteObject(f); DeleteObject(bm); DeleteDC(dc);
}

/* =========================================================================
 * H14B-39: tt_StartPage p->busy re-check after re-acquiring gdi_lock
 * ========================================================================= */
typedef struct {
    HDC pdc;
    int ret;
    DWORD err;
} StartPageArg;

static DWORD WINAPI start_page_worker(LPVOID arg)
{
    StartPageArg *a = (StartPageArg *)arg;
    SetLastError(0);
    a->ret = StartPage(a->pdc);
    a->err = GetLastError();
    return 0;
}

static void test_h14b_39_child(void)
{
    DEVMODEW dm;
    memset(&dm, 0, sizeof dm);
    dm.dmSize = sizeof dm;
    dm.dmFields = DM_PAPERSIZE | DM_PRINTQUALITY;
    dm.dmPaperSize = DMPAPER_A5;
    dm.dmPrintQuality = 72;
    HDC pdc = CreateDCW(NULL, L"Microsoft Print to PDF", NULL, &dm);
    CHECK(pdc != NULL, "H14B-39 CreateDCW");
    if (!pdc) return;

    WCHAR pdf[MAX_PATH];
    make_temp_pdf(pdf, MAX_PATH, L"busy");
    DOCINFOW di;
    memset(&di, 0, sizeof di);
    di.cbSize = sizeof di;
    di.lpszDocName = L"h14b39";
    di.lpszOutput = pdf;
    CHECK(StartDocW(pdc, &di) > 0, "H14B-39 StartDocW");

    StartPageArg a = { pdc, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, start_page_worker, &a, 0, NULL);
    CHECK(th != NULL, "H14B-39 CreateThread");
    /* Wait 20ms so worker enters StartPage and pauses off-lock (hook pauses first StartPage 80ms) */
    Sleep(20);
    /* Main thread starts & ends page; hook holds EndPage with p->busy=true for 140ms so worker wakes during busy */
    CHECK(StartPage(pdc) > 0, "H14B-39 main StartPage");
    CHECK(EndPage(pdc) > 0, "H14B-39 main EndPage");
    WaitForSingleObject(th, 5000);
    CloseHandle(th);

    CHECK(a.ret == SP_ERROR && a.err == ERROR_INVALID_PARAMETER,
          "H14B-39 racing StartPage sees p->busy and fails with SP_ERROR/ERROR_INVALID_PARAMETER");
    CHECK(EndDoc(pdc) > 0, "H14B-39 EndDoc clean after busy race");
    DeleteFileW(pdf);
    DeleteDC(pdc);
}

/* =========================================================================
 * H14B-40: path_region OOM return from gdi_region_from_spans
 * ========================================================================= */
static void build_triangle_path(HDC dc)
{
    BeginPath(dc);
    MoveToEx(dc, 2, 2, NULL);
    LineTo(dc, 14, 2);
    LineTo(dc, 8, 14);
    CloseFigure(dc);
    EndPath(dc);
}

static void test_h14b_40_normal(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    build_triangle_path(dc);
    HRGN r = PathToRegion(dc);
    CHECK(r != NULL, "H14B-40 normal PathToRegion succeeds");
    if (r) {
        RECT box = { 0, 0, 0, 0 };
        CHECK(GetRgnBox(r, &box) != NULLREGION && box.right > box.left, "H14B-40 normal PathToRegion non-empty");
        DeleteObject(r);
    }
    DeleteDC(dc);
}

static void test_h14b_40_oom_child(void)
{
    DWORD *px = NULL;
    HBITMAP bm = make_dib32(32, 32, &px);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ obm = SelectObject(dc, bm);
    HRGN init_clip = CreateRectRgn(0, 0, 16, 16);
    CHECK(SelectClipRgn(dc, init_clip) == SIMPLEREGION, "H14B-40 initial clip");
    DeleteObject(init_clip);

    build_triangle_path(dc);
    SetLastError(0);
    HRGN r = PathToRegion(dc);
    CHECK(r == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "H14B-40 PathToRegion returns NULL + ERROR_NOT_ENOUGH_MEMORY on gdi_region_from_spans OOM");
    if (r) DeleteObject(r);

    build_triangle_path(dc);
    SetLastError(0);
    BOOL ok = SelectClipPath(dc, RGN_COPY);
    CHECK(!ok && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "H14B-40 SelectClipPath returns FALSE + ERROR_NOT_ENOUGH_MEMORY on OOM");
    RECT cb = { 0, 0, 0, 0 };
    CHECK(GetClipBox(dc, &cb) == SIMPLEREGION && cb.right == 16 && cb.bottom == 16,
          "H14B-40 SelectClipPath OOM preserves existing DC clip region");

    SelectObject(dc, obm);
    DeleteObject(bm);
    DeleteDC(dc);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "busy") == 0) {
        test_h14b_39_child();
        return fails ? 1 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "path_oom") == 0) {
        test_h14b_40_oom_child();
        if (fails) return 1;
        printf("TEST_H14B_GDI_1440 OK\n");
        return 0;
    }

    test_h14b_14();
    test_h14b_15();
    test_h14b_16();
    test_h14b_17();
    test_h14b_28();
    test_h14b_35();
    test_h14b_40_normal();

    if (fails) {
        fprintf(stderr, "TEST_H14B_GDI_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    return 0;
}

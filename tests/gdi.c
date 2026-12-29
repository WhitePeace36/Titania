/* gdi32: objects, DIBs, blits and ROPs, lines and shapes, regions and clipping, mapping modes,
 * paths, alpha blending, text, and window DCs. Pixels are read back from DIB sections. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <stdlib.h>
#include <limits.h>
#include <setjmp.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static DWORD *dib(HDC *dc, HBITMAP *bm, int w, int h, BOOL topdown)
{
    BITMAPINFO bi = { 0 };
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = topdown ? -h : h;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    *bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    *dc = CreateCompatibleDC(NULL);
    SelectObject(*dc, *bm);
    return (DWORD *)bits;
}
#define PX(p, w, x, y) ((p)[(y) * (w) + (x)] & 0xFFFFFF)
static void clear(DWORD *p, int n, DWORD v) { for (int i = 0; i < n; i++) p[i] = v; }

static int fonts_seen;
static int CALLBACK font_cb(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM l) { (void)lf; (void)tm; (void)type; (void)l; fonts_seen++; return 1; }
static LRESULT CALLBACK wproc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }

static jmp_buf null_rect_jb;
static volatile LONG null_rect_armed;
static LONG CALLBACK null_rect_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !InterlockedExchange(&null_rect_armed, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(null_rect_jb, 1);
}
/* DrawFrameControl(DFC_BUTTON): check boxes and radio buttons in every state, as Windows 10's themed
 * glyphs. Inno Setup's task list (TNewCheckListBox, unthemed) draws its boxes this way and showed no
 * check boxes at all: DFC_BUTTON drew a plain raised button face for every kind. */
static void test_frame_control(void)
{
    HDC dc; HBITMAP bm;
    DWORD *p = dib(&dc, &bm, 16, 16, TRUE);
    RECT r = { 0, 0, 13, 13 };
    /* unchecked: dark 1 px frame, white inside, nothing in the middle */
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONCHECK));
    CHECK(PX(p, 16, 0, 0) == 0x333333 && PX(p, 16, 12, 12) == 0x333333 && PX(p, 16, 6, 0) == 0x333333 && PX(p, 16, 0, 6) == 0x333333);
    CHECK(PX(p, 16, 1, 1) == 0xFFFFFF && PX(p, 16, 6, 6) == 0xFFFFFF && PX(p, 16, 11, 11) == 0xFFFFFF);
    CHECK(PX(p, 16, 13, 13) == 0x00FF00 && PX(p, 16, 13, 0) == 0x00FF00);   /* nothing outside the rectangle */
    /* checked: the check mark (its corner near (5,8), its long stroke up to the right) */
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONCHECK | DFCS_CHECKED));
    CHECK(PX(p, 16, 5, 8) == 0 && PX(p, 16, 8, 5) == 0 && PX(p, 16, 3, 6) == 0);
    CHECK(PX(p, 16, 2, 10) == 0xFFFFFF && PX(p, 16, 10, 10) == 0xFFFFFF && PX(p, 16, 0, 0) == 0x333333);
    /* mixed (3-state checked): a filled square */
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTON3STATE | DFCS_CHECKED));
    CHECK(PX(p, 16, 6, 6) == 0 && PX(p, 16, 3, 3) == 0 && PX(p, 16, 9, 9) == 0 && PX(p, 16, 2, 2) == 0xFFFFFF && PX(p, 16, 10, 10) == 0xFFFFFF);
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTON3STATE));   /* 3-state unchecked: empty */
    CHECK(PX(p, 16, 6, 6) == 0xFFFFFF && PX(p, 16, 0, 0) == 0x333333);
    /* hot, pressed, disabled */
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONCHECK | DFCS_HOT));
    CHECK(PX(p, 16, 0, 0) == 0x0078D7 && PX(p, 16, 6, 6) == 0xFFFFFF);
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONCHECK | DFCS_PUSHED | DFCS_CHECKED));
    CHECK(PX(p, 16, 0, 0) == 0x005499 && PX(p, 16, 2, 10) == 0xCCE4F7 && PX(p, 16, 5, 8) == 0x005499);
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONCHECK | DFCS_INACTIVE | DFCS_CHECKED));
    CHECK(PX(p, 16, 0, 0) == 0xCCCCCC && PX(p, 16, 5, 8) == 0xCCCCCC && PX(p, 16, 2, 10) == 0xFFFFFF);
    /* radio: a circle (corners untouched), the dot when checked */
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONRADIO));
    CHECK(PX(p, 16, 0, 0) == 0x00FF00 && PX(p, 16, 12, 12) == 0x00FF00 && PX(p, 16, 6, 0) == 0x333333 && PX(p, 16, 0, 6) == 0x333333);
    CHECK(PX(p, 16, 6, 6) == 0xFFFFFF && PX(p, 16, 3, 6) == 0xFFFFFF);
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONRADIO | DFCS_CHECKED));
    CHECK(PX(p, 16, 6, 6) == 0 && PX(p, 16, 5, 7) == 0 && PX(p, 16, 2, 6) == 0xFFFFFF && PX(p, 16, 6, 0) == 0x333333);
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONRADIO | DFCS_CHECKED | DFCS_INACTIVE));
    CHECK(PX(p, 16, 6, 6) == 0xCCCCCC && PX(p, 16, 6, 0) == 0xCCCCCC);
    /* push button: still the raised face */
    clear(p, 16 * 16, 0x00FF00);
    CHECK(DrawFrameControl(dc, &r, DFC_BUTTON, DFCS_BUTTONPUSH));
    CHECK(PX(p, 16, 6, 6) == (GetSysColor(COLOR_BTNFACE) & 0xFFFFFF));
    /* a bigger rectangle: the glyph is square and centred */
    DeleteDC(dc); DeleteObject(bm);
    p = dib(&dc, &bm, 32, 32, TRUE);
    clear(p, 32 * 32, 0x00FF00);
    RECT wide = { 0, 0, 30, 20 };
    CHECK(DrawFrameControl(dc, &wide, DFC_BUTTON, DFCS_BUTTONCHECK));
    CHECK(PX(p, 32, 5, 0) == 0x333333 && PX(p, 32, 4, 0) == 0x00FF00 && PX(p, 32, 24, 19) == 0x333333 && PX(p, 32, 25, 19) == 0x00FF00);
    /* LoadBitmap(NULL, OBM_CHECKBOXES): 4x3 cells of 13 px (VCL and Inno Setup size their boxes from
     * it: Width / 4, Height / 3; it was missing and Inno's task list drew 0 px boxes) */
    HBITMAP cbm = LoadBitmapW(NULL, MAKEINTRESOURCEW(32759 /* OBM_CHECKBOXES */));
    BITMAP bmi;
    CHECK(cbm && GetObjectW(cbm, sizeof bmi, &bmi) == sizeof bmi && bmi.bmWidth / 4 == 13 && bmi.bmHeight / 3 == 13);
    if (cbm) {
        HDC cdc = CreateCompatibleDC(NULL); HGDIOBJ o = SelectObject(cdc, cbm);
        CHECK(GetPixel(cdc, 0, 0) == RGB(0x33, 0x33, 0x33) && GetPixel(cdc, 6, 6) == RGB(255, 255, 255));   /* unchecked box */
        CHECK(GetPixel(cdc, 13 + 5, 8) == RGB(0, 0, 0));                                                    /* checked: the mark */
        CHECK(GetPixel(cdc, 13 + 6, 13 + 6) == RGB(0, 0, 0) && GetPixel(cdc, 0, 13) == RGB(255, 255, 255));   /* radio row */
        SelectObject(cdc, o); DeleteDC(cdc); DeleteObject(cbm);
    }
    SetLastError(0xdeadbeef);
    CHECK(!LoadBitmapW(NULL, MAKEINTRESOURCEW(12345)) && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND);
    /* no rectangle: an access violation on Windows 10.0.26100 (sweep112_win26100_x64.tsv and _x86.tsv,
     * q1440.gdiptr.DrawFrameControl.rect.null: EXC:C0000005); an unknown type fails */
    void *veh = AddVectoredExceptionHandler(1, null_rect_veh);
    volatile int raised = 0;
    if (!setjmp(null_rect_jb)) { null_rect_armed = 1; DrawFrameControl(dc, NULL, DFC_BUTTON, DFCS_BUTTONCHECK); null_rect_armed = 0; }
    else raised = 1;
    RemoveVectoredExceptionHandler(veh);
    CHECK(raised);
    CHECK(!DrawFrameControl(dc, &r, 0, DFCS_BUTTONCHECK));
    DeleteDC(dc); DeleteObject(bm);
}


/* ---- metafiles: recording, playback, conversions (src/metafile.cpp) ---- */
static DWORD *mf_bits;
static HDC mf_target(void)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 64, -64, 1, 32, BI_RGB } };
    HDC dc = CreateCompatibleDC(NULL);
    SelectObject(dc, CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&mf_bits, NULL, 0));
    PatBlt(dc, 0, 0, 64, 64, WHITENESS);
    return dc;
}
static DWORD mf_px(int x, int y) { return mf_bits[y * 64 + x] & 0xFFFFFF; }
static int mf_records, mf_stop_after;
static int mf_playing;   /* GdiIsPlayMetafileDC of the target in the callbacks */
static int CALLBACK count_wmf(HDC h, HANDLETABLE *t, METARECORD *r, int n, LPARAM lp)
{
    (void)t; (void)r; (void)n; (void)lp;
    BOOL (WINAPI *play)(HDC) = (void *)GetProcAddress(GetModuleHandleA("gdi32"), "GdiIsPlayMetafileDC");
    if (play && play(h)) mf_playing++;
    mf_records++; return mf_stop_after ? mf_records < mf_stop_after : 1;
}
static int CALLBACK count_emf(HDC h, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM lp) { (void)h; (void)t; (void)n; (void)lp; if (r->iType == EMR_ELLIPSE) mf_records++; return 1; }
static void test_metafiles(void)
{
    /* WMF: record a red rectangle and a line, play it */
    HDC rec = CreateMetaFileW(NULL);
    CHECK(rec && GetObjectType(rec) == OBJ_METADC);
    HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
    HGDIOBJ old = SelectObject(rec, red);
    CHECK(Rectangle(rec, 10, 10, 50, 50));
    SelectObject(rec, GetStockObject(BLACK_PEN));
    CHECK(MoveToEx(rec, 0, 60, NULL) && LineTo(rec, 63, 60));
    CHECK(SetPixel(rec, 5, 5, RGB(0, 0, 255)) == 1);   /* Win11: OBJ_METADC returns 1, OBJ_ENHMETADC returns CLR_INVALID */
    SelectObject(rec, old);
    DeleteObject(red);
    HMETAFILE wmf = CloseMetaFile(rec);
    CHECK(wmf != NULL && GetObjectType(wmf) == OBJ_METAFILE);
    UINT n = GetMetaFileBitsEx(wmf, 0, NULL);
    BYTE *bits = malloc(n);
    CHECK(n > 18 && GetMetaFileBitsEx(wmf, n, bits) == n && *(WORD *)bits == 1 && ((WORD *)bits)[2] == 0x300);
    HDC dc = mf_target();
    CHECK(PlayMetaFile(dc, wmf));
    CHECK(mf_px(30, 30) == 0xFF0000 && mf_px(10, 10) == 0 && mf_px(5, 5) == 0x0000FF && mf_px(30, 60) == 0 && mf_px(55, 30) == 0xFFFFFF);
    /* bits -> handle, a file and back */
    HMETAFILE w2 = SetMetaFileBitsEx(n, bits);
    CHECK(w2 != NULL);
    WCHAR tmp[MAX_PATH], file[MAX_PATH]; GetTempPathW(MAX_PATH, tmp);
    swprintf(file, MAX_PATH, L"%sttsweep.wmf", tmp);
    HMETAFILE w3 = CopyMetaFileW(w2, file);
    CHECK(w3 != NULL);
    HMETAFILE w4 = GetMetaFileW(file);
    CHECK(w4 != NULL);
    PatBlt(dc, 0, 0, 64, 64, WHITENESS);
    CHECK(PlayMetaFile(dc, w4) && mf_px(30, 30) == 0xFF0000);
    mf_records = 0; mf_stop_after = 0; mf_playing = 0;
    CHECK(EnumMetaFile(dc, w4, count_wmf, 0) && mf_records >= 8 && mf_playing == mf_records);   /* played into, and for good (recorded on Windows 11, sweep143 q1440.cb2_state.EnumMetaFile.no_exception, x64 = x86): */
    { BOOL (WINAPI *play)(HDC) = (void *)GetProcAddress(GetModuleHandleA("gdi32"), "GdiIsPlayMetafileDC"); CHECK(play && play(dc) == 1 && SaveDC(dc) == 1); }
    mf_records = 0; mf_stop_after = 2;
    CHECK(!EnumMetaFile(dc, w4, count_wmf, 0) && mf_records == 2);     /* the callback stops it */
    DeleteFileW(file);
    /* failures */
    SetLastError(0xdeadbeef);
    CHECK(SetMetaFileBitsEx(4, (const BYTE *)"junk") == NULL && GetLastError() == ERROR_INVALID_DATA);
    CHECK(!PlayMetaFile(NULL, wmf));
    CHECK(CloseMetaFile(dc) == NULL);                                       /* not a metafile DC */
    CHECK(GetMetaFileW(L"C:\\no\\such.wmf") == NULL);
    CHECK(DeleteMetaFile(w2) && DeleteMetaFile(w3) && DeleteMetaFile(w4) && !DeleteMetaFile(w4));

    /* EMF: a blue ellipse; bug: CloseEnhMetaFile made an empty metafile and PlayEnhMetaFile drew nothing */
    rec = CreateEnhMetaFileW(NULL, NULL, NULL, L"app\0pic\0\0");
    CHECK(rec && GetObjectType(rec) == OBJ_ENHMETADC);
    HBRUSH blue = CreateSolidBrush(RGB(0, 0, 255));
    old = SelectObject(rec, blue);
    SelectObject(rec, GetStockObject(NULL_PEN));
    CHECK(Ellipse(rec, 0, 0, 64, 64));
    SelectObject(rec, old); DeleteObject(blue);
    HENHMETAFILE emf = CloseEnhMetaFile(rec);
    CHECK(emf != NULL);
    ENHMETAHEADER eh;
    CHECK(GetEnhMetaFileHeader(emf, sizeof eh, &eh) == sizeof eh && eh.dSignature == ENHMETA_SIGNATURE && eh.nRecords >= 5 && eh.nHandles >= 2);
    CHECK(eh.rclBounds.left == 0 && eh.rclBounds.right == 63);
    WCHAR desc[16];
    CHECK(GetEnhMetaFileDescriptionW(emf, 16, desc) == 9 && !wcscmp(desc, L"app") && !wcscmp(desc + 4, L"pic"));
    CHECK(GetEnhMetaFileDescriptionW(emf, 0, desc) == 0);
    {   /* Topic 381: zero-count palette read when EMR_EOF offPalEntries sits at exact buffer end */
        BYTE buf[108] = { 0 };
        DWORD d;
        d = 1; memcpy(buf + 0, &d, 4);        /* EMR_HEADER */
        d = 88; memcpy(buf + 4, &d, 4);       /* nSize */
        d = 0x464D4520; memcpy(buf + 40, &d, 4); /* ENHMETA_SIGNATURE */
        d = 0x10000; memcpy(buf + 44, &d, 4); /* nVersion */
        d = 108; memcpy(buf + 48, &d, 4);     /* nBytes */
        d = 2; memcpy(buf + 52, &d, 4);       /* nRecords */
        { WORD sh = 1; memcpy(buf + 56, &sh, 2); } /* sHandles >= 1 (Win11 26100) */
        d = 1; memcpy(buf + 68, &d, 4);       /* nPalEntries */
        d = 14; memcpy(buf + 88, &d, 4);      /* EMR_EOF */
        d = 20; memcpy(buf + 92, &d, 4);      /* nSize */
        d = 0; memcpy(buf + 96, &d, 4);       /* nPalEntries in EOF */
        d = 20; memcpy(buf + 100, &d, 4);     /* offPalEntries == exact end of buffer */
        d = 20; memcpy(buf + 104, &d, 4);     /* nSizeLast */
        HENHMETAFILE ep = SetEnhMetaFileBits(sizeof buf, buf);
        PALETTEENTRY pe = { 0 };
        CHECK(ep && GetEnhMetaFilePaletteEntries(ep, 0, &pe) == 0 && GetEnhMetaFilePaletteEntries(ep, 1, &pe) == 0);
        if (ep) DeleteEnhMetaFile(ep);
        /* M1: malformed EMR_EOF claiming 1 palette entry past buffer end must return 0 (not 1) without touching out */
        d = 1; memcpy(buf + 96, &d, 4);       /* nPalEntries in EOF = 1, offPalEntries still 20 == end */
        HENHMETAFILE ep2 = SetEnhMetaFileBits(sizeof buf, buf);
        memset(&pe, 0xAA, sizeof pe);
        CHECK(ep2 && GetEnhMetaFilePaletteEntries(ep2, 1, &pe) == 0 && pe.peRed == 0xAA && pe.peFlags == 0xAA);
        if (ep2) DeleteEnhMetaFile(ep2);
    }
    RECT all = { 0, 0, 64, 64 };
    PatBlt(dc, 0, 0, 64, 64, WHITENESS);
    CHECK(PlayEnhMetaFile(dc, emf, &all));
    CHECK(mf_px(32, 32) == 0x0000FF && mf_px(1, 1) == 0xFFFFFF);
    RECT half = { 0, 0, 32, 32 };                                           /* scaled into the given rectangle */
    PatBlt(dc, 0, 0, 64, 64, WHITENESS);
    CHECK(PlayEnhMetaFile(dc, emf, &half) && mf_px(16, 16) == 0x0000FF && mf_px(48, 48) == 0xFFFFFF);
    mf_records = 0;
    CHECK(EnumEnhMetaFile(NULL, emf, count_emf, NULL, NULL) && mf_records == 1);
    SetLastError(0xdeadbeef);
    CHECK(!PlayEnhMetaFile(dc, emf, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    UINT en = GetEnhMetaFileBits(emf, 0, NULL);
    BYTE *eb = malloc(en);
    CHECK(GetEnhMetaFileBits(emf, en, eb) == en);
    HENHMETAFILE e2 = SetEnhMetaFileBits(en, eb);
    CHECK(e2 != NULL);
    swprintf(file, MAX_PATH, L"%sttsweep.emf", tmp);
    HENHMETAFILE e3 = CopyEnhMetaFileW(e2, file), e4 = GetEnhMetaFileW(file);
    CHECK(e3 && e4);
    PatBlt(dc, 0, 0, 64, 64, WHITENESS);
    CHECK(PlayEnhMetaFile(dc, e4, &all) && mf_px(32, 32) == 0x0000FF);
    DeleteFileW(file);
    CHECK(SetEnhMetaFileBits(4, (const BYTE *)"junk") == NULL);
    /* conversions: the WMF as an EMF, the EMF as a WMF */
    METAFILEPICT mfp = { MM_ANISOTROPIC, 0, 0, NULL };
    HENHMETAFILE conv = SetWinMetaFileBits(n, bits, NULL, &mfp);
    CHECK(conv != NULL);
    mf_records = 0;
    CHECK(conv && EnumEnhMetaFile(NULL, conv, count_emf, NULL, NULL));
    UINT wn = GetWinMetaFileBits(emf, 0, NULL, MM_ANISOTROPIC, dc);
    BYTE *wb = malloc(wn ? wn : 1);
    CHECK(wn > 18 && GetWinMetaFileBits(emf, wn, wb, MM_ANISOTROPIC, dc) == wn && ((WORD *)wb)[2] == 0x300);
    HMETAFILE back = SetMetaFileBitsEx(wn, wb);
    PatBlt(dc, 0, 0, 64, 64, WHITENESS);
    SaveDC(dc); SetMapMode(dc, MM_ANISOTROPIC); SetViewportExtEx(dc, 64, 64, NULL);
    CHECK(back && PlayMetaFile(dc, back) && mf_px(32, 32) == 0x0000FF);
    RestoreDC(dc, -1);
    DeleteMetaFile(back); free(wb);
    DeleteEnhMetaFile(conv); DeleteEnhMetaFile(e2); DeleteEnhMetaFile(e3); DeleteEnhMetaFile(e4);
    CHECK(DeleteEnhMetaFile(emf) && !DeleteEnhMetaFile(emf));
    free(eb); free(bits); DeleteMetaFile(wmf);
    /* SetMapperFlags */
    CHECK(SetMapperFlags(dc, 1) == 0 && SetMapperFlags(dc, 0) == 1);
    CHECK(SetMapperFlags((HDC)0x1234, 1) == GDI_ERROR);
    DeleteDC(dc);
    /* DeleteDC does not end a recording on Windows 10.0.26100 (sweep118_win26100_x64.tsv and _x86.tsv,
     * q1440.metafile.metafile_dc.DeleteDC: 0, last error 6): it goes on, up to CloseMetaFile */
    rec = CreateMetaFileW(NULL);
    Rectangle(rec, 0, 0, 5, 5);
    SetLastError(0xdeadbeef);
    CHECK(!DeleteDC(rec) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(Rectangle(rec, 0, 0, 5, 5));
    HMETAFILE mf = CloseMetaFile(rec);
    CHECK(mf && DeleteMetaFile(mf));
}

/* ---- metafiles: unusual and malformed input ---- */
static void test_metafile_edges(void)
{
    HDC dc = mf_target();
    HANDLETABLE *ht = calloc(1, sizeof(HANDLETABLE) + 8 * sizeof(HGDIOBJ));
    /* an EMR_POLYLINE claiming 0x7FFFFFFF points in a 28-byte record: refused, no huge allocation */
    DWORD poly[7] = { EMR_POLYLINE, 28, 0, 0, 0, 0, 0x7FFFFFFF };
    CHECK(!PlayEnhMetaFileRecord(dc, ht, (const ENHMETARECORD *)poly, 8));
    /* EMR_POLYPOLYGON whose counts do not add up to its points */
    DWORD pp[12] = { EMR_POLYPOLYGON, 48, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0 };
    CHECK(!PlayEnhMetaFileRecord(dc, ht, (const ENHMETARECORD *)pp, 8));
    /* META_STRETCHDIB whose pixels run past the record */
    WORD sd[40] = { 0 };
    *(DWORD *)sd = 40; sd[2] = META_STRETCHDIB;
    BITMAPINFOHEADER *bh = (BITMAPINFOHEADER *)(sd + 3 + 11);
    bh->biSize = sizeof *bh; bh->biWidth = 1000; bh->biHeight = 1000; bh->biPlanes = 1; bh->biBitCount = 32;
    CHECK(!PlayMetaFileRecord(dc, ht, (METARECORD *)sd, 8));
    CHECK(!PlayEnhMetaFileRecord(NULL, ht, (const ENHMETARECORD *)poly, 8));
    free(ht);
    /* a header claiming more bytes than the file: GetEnhMetaFileHeader copies only what exists */
    HDC rec = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    Rectangle(rec, 0, 0, 4, 4);
    HENHMETAFILE e = CloseEnhMetaFile(rec);
    UINT n = GetEnhMetaFileBits(e, 0, NULL);
    BYTE *b = malloc(n);
    GetEnhMetaFileBits(e, n, b);
    ((ENHMETAHEADER *)b)->nSize = 100000;
    HENHMETAFILE big = SetEnhMetaFileBits(n, b);
    CHECK(big && GetEnhMetaFileHeader(big, 0, NULL) <= n);
    DeleteEnhMetaFile(big); free(b);
    /* handles of the wrong kind, twice, after close */
    SetLastError(0xdeadbeef);
    CHECK(!PlayMetaFile(dc, (HMETAFILE)e) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!DeleteMetaFile((HMETAFILE)e) && GetEnhMetaFileBits(e, 0, NULL) == n);
    CHECK(CloseEnhMetaFile(rec) == NULL);                                   /* closed already */
    CHECK(GetEnhMetaFileDescriptionW(e, 0, NULL) == 0);                     /* none given */
    CHECK(DeleteEnhMetaFile(e) && GetEnhMetaFileBits(e, 0, NULL) == 0 && GetEnhMetaFileDescriptionW(e, 0, NULL) == GDI_ERROR);
    /* deleting an object while it is in a recording frees its slot (META_DELETEOBJECT) */
    rec = CreateMetaFileW(NULL);
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(1, 2, 3));
    SelectObject(rec, pen);
    SelectObject(rec, GetStockObject(BLACK_PEN));
    DeleteObject(pen);
    HMETAFILE m = CloseMetaFile(rec);
    UINT wn = GetMetaFileBitsEx(m, 0, NULL);
    BYTE *wb = malloc(wn); GetMetaFileBitsEx(m, wn, wb);
    int del = 0;
    for (UINT off = 18; off + 6 <= wn; ) { DWORD sz = *(DWORD *)(wb + off) * 2; if (*(WORD *)(wb + off + 4) == META_DELETEOBJECT) del++; if (!sz) break; off += sz; }
    CHECK(del == 1);
    { BYTE p[8]; memset(p, 0xCC, sizeof p); SetLastError(0xdeadbeef); CHECK(GetMetaFileBitsEx(m, 4, p) == 0 && p[0] == 0xCC && GetLastError() == 0xdeadbeef); }
    free(wb); DeleteMetaFile(m);
    DeleteDC(dc);
}

/* ---- LineDDA, ResizePalette ---- */
static int dda_n; static POINT dda_pts[16];
static void CALLBACK dda_cb(int x, int y, LPARAM lp) { if (lp == 7 && dda_n < 16) { dda_pts[dda_n].x = x; dda_pts[dda_n].y = y; } dda_n++; }
static void test_linedda_palette(void)
{
    dda_n = 0;
    CHECK(LineDDA(0, 0, 3, 0, dda_cb, 7) && dda_n == 3 && dda_pts[2].x == 2 && dda_pts[2].y == 0);   /* end point excluded */
    dda_n = 0;
    CHECK(LineDDA(0, 0, 3, 3, dda_cb, 7) && dda_n == 3 && dda_pts[1].x == 1 && dda_pts[1].y == 1);
    dda_n = 0;
    CHECK(LineDDA(5, 2, 0, 0, dda_cb, 7) && dda_n == 5 && dda_pts[0].x == 5 && dda_pts[4].x == 1);
    dda_n = 0;
    CHECK(LineDDA(1, 1, 1, 1, dda_cb, 7) && dda_n == 0);
    struct { WORD ver, n; PALETTEENTRY e[2]; } lp = { 0x300, 2, { { 1, 2, 3, 0 }, { 4, 5, 6, 0 } } };
    HPALETTE pal = CreatePalette((LOGPALETTE *)&lp);
    CHECK(ResizePalette(pal, 4) && GetPaletteEntries(pal, 0, 0, NULL) == 4);
    PALETTEENTRY e[4];
    CHECK(GetPaletteEntries(pal, 0, 4, e) == 4 && e[1].peRed == 4 && e[3].peRed == 0);
    CHECK(ResizePalette(pal, 1) && GetPaletteEntries(pal, 0, 0, NULL) == 1);
    SetLastError(0xdeadbeef);
    CHECK(!ResizePalette(pal, 0) && GetLastError() == 0xdeadbeef);   /* recorded: the last error stays */
    CHECK(!ResizePalette(GetStockObject(DEFAULT_PALETTE), 8));
    DeleteObject(pal);
}

/* ---- CreatePen/ExtCreatePen: styles, widths and validation (pen.c of Wine's tests, Windows results) ---- */
static void test_pens(void)
{
    LOGPEN lp; EXTLOGPEN elp; char buf[128]; EXTLOGPEN *ep = (EXTLOGPEN *)buf;
    /* negative widths keep their magnitude; unknown styles become PS_SOLID (the width used to become 0) */
    HPEN pen = CreatePen(PS_SOLID, -123, RGB(1, 2, 3));
    CHECK(pen && GetObjectW(pen, sizeof lp, &lp) == sizeof lp && lp.lopnStyle == PS_SOLID && lp.lopnWidth.x == 123 && lp.lopnWidth.y == 0 && lp.lopnColor == RGB(1, 2, 3));
    DeleteObject(pen);
    pen = CreatePen(13, 5, 0);
    CHECK(pen && GetObjectW(pen, sizeof lp, &lp) == sizeof lp && lp.lopnStyle == PS_SOLID && lp.lopnWidth.x == 5);
    DeleteObject(pen);
    pen = CreatePen(PS_USERSTYLE, 5, 0);
    CHECK(pen && GetObjectW(pen, sizeof lp, &lp) == sizeof lp && lp.lopnStyle == PS_SOLID);
    DeleteObject(pen);
    /* PS_NULL is the stock NULL_PEN: 1 wide, black; as an EXTLOGPEN 0 wide */
    pen = CreatePen(PS_NULL, 77, RGB(9, 9, 9));
    CHECK(pen == GetStockObject(NULL_PEN));
    CHECK(GetObjectW(pen, sizeof lp, &lp) == sizeof lp && lp.lopnStyle == PS_NULL && lp.lopnWidth.x == 1 && lp.lopnColor == 0);
    memset(&elp, 0xb0, sizeof elp);
    CHECK(GetObjectW(pen, sizeof elp, &elp) == sizeof elp && elp.elpPenStyle == PS_NULL && elp.elpWidth == 0 && elp.elpBrushStyle == BS_SOLID && elp.elpNumEntries == 0);
    CHECK(GetObjectW(pen, sizeof lp * 4, &lp) == sizeof lp);   /* other large sizes: a LOGPEN */
    CHECK(GetObjectW(pen, sizeof lp.lopnStyle, &lp) == 0);       /* too small */
    LOGBRUSH lb = { BS_SOLID, RGB(0, 0, 255), 0 };
    static DWORD style[17] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17 };
    static DWORD zero[5], neg[5] = { 4, 7, 8, 3, (DWORD)-1 };
#define BAD_PEN(st, w, n, ent, err) do { SetLastError(0xdeadbeef); HPEN p_ = ExtCreatePen(st, w, &lb, n, ent); CHECK(!p_ && GetLastError() == (err)); if (p_) DeleteObject(p_); } while (0)
    /* PS_USERSTYLE: 1..16 entries, entries required; ExtCreatePen(.., 17, ..) read past a 16 entry limit,
     * NULL entries with a count crashed in the vector copy */
    BAD_PEN(PS_GEOMETRIC | PS_USERSTYLE, 50, 3, NULL, ERROR_INVALID_PARAMETER);
    BAD_PEN(PS_GEOMETRIC | PS_USERSTYLE, 50, 17, style, ERROR_INVALID_PARAMETER);
    BAD_PEN(PS_GEOMETRIC | PS_USERSTYLE, 50, (DWORD)-1, style, 0xdeadbeef);   /* fails without an error code */
    BAD_PEN(PS_GEOMETRIC | PS_USERSTYLE, 50, 0, style, 0xdeadbeef);
    BAD_PEN(PS_GEOMETRIC | PS_USERSTYLE, 50, 5, zero, ERROR_INVALID_PARAMETER);   /* all zero */
    BAD_PEN(PS_GEOMETRIC | PS_USERSTYLE, 50, 5, neg, ERROR_INVALID_PARAMETER);    /* a negative entry */
    /* entries with another style; cosmetic pens other than 1 wide or not solid; style/type mismatches */
    BAD_PEN(PS_GEOMETRIC | PS_SOLID, 50, 2, style, ERROR_INVALID_PARAMETER);
    BAD_PEN(PS_COSMETIC | PS_SOLID, 2, 0, NULL, ERROR_INVALID_PARAMETER);
    BAD_PEN(PS_COSMETIC | PS_INSIDEFRAME, 1, 0, NULL, ERROR_INVALID_PARAMETER);
    BAD_PEN(PS_GEOMETRIC | PS_ALTERNATE, 5, 0, NULL, ERROR_INVALID_PARAMETER);
    BAD_PEN(PS_GEOMETRIC | 9, 5, 0, NULL, ERROR_INVALID_PARAMETER);
    lb.lbStyle = BS_HATCHED;
    BAD_PEN(PS_COSMETIC | PS_SOLID, 1, 0, NULL, ERROR_INVALID_PARAMETER);
    lb.lbStyle = BS_NULL;   /* a geometric pen with a NULL brush is NULL_PEN */
    CHECK(ExtCreatePen(PS_GEOMETRIC | PS_SOLID, 5, &lb, 0, NULL) == GetStockObject(NULL_PEN));
    lb.lbStyle = BS_SOLID;
    CHECK(ExtCreatePen(PS_NULL, 123, &lb, 0, NULL) == GetStockObject(NULL_PEN));
    /* valid ones */
    pen = ExtCreatePen(PS_COSMETIC | PS_ALTERNATE, 1, &lb, 0, NULL);
    CHECK(pen && GetObjectType(pen) == OBJ_EXTPEN && GetObjectW(pen, sizeof buf, buf) == (int)offsetof(EXTLOGPEN, elpStyleEntry) && ep->elpPenStyle == PS_ALTERNATE && ep->elpWidth == 1);
    DeleteObject(pen);
    pen = ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE | PS_ENDCAP_FLAT, 7, &lb, 16, style);
    CHECK(pen && GetObjectW(pen, 0, NULL) == (int)offsetof(EXTLOGPEN, elpStyleEntry[16]));
    CHECK(GetObjectW(pen, sizeof buf, buf) == (int)offsetof(EXTLOGPEN, elpStyleEntry[16]) && ep->elpNumEntries == 16 && ep->elpStyleEntry[15] == 16 && ep->elpWidth == 7 && ep->elpColor == RGB(0, 0, 255));
    CHECK(GetObjectW(pen, (int)offsetof(EXTLOGPEN, elpStyleEntry[15]), buf) == 0);   /* too small */
    DeleteObject(pen);
#undef BAD_PEN
}

/* ---- text with bad counts: ExtTextOutA(.., -1, ..) read 4 GB of string and crashed the process ---- */
static void test_text_counts(void)
{
    HDC dc; HBITMAP bm;
    DWORD *p = dib(&dc, &bm, 32, 32, TRUE);
    clear(p, 32 * 32, 0xFFFFFF);
    RECT r = { 0, 0, 32, 32 };
    CHECK(!ExtTextOutA(dc, 1, 1, ETO_OPAQUE, &r, "Test", (UINT)-1, NULL));
    CHECK(!ExtTextOutA(dc, 1, 1, 0, NULL, "Test", 0x80000000u, NULL));
    CHECK(!ExtTextOutW(dc, 1, 1, ETO_OPAQUE, &r, L"Test", (UINT)-1, NULL));
    CHECK(!TextOutA(dc, 1, 1, "Test", -1) && !TextOutW(dc, 1, 1, L"Test", -1));
    CHECK(PX(p, 32, 0, 0) == 0xFFFFFF);   /* nothing drawn, not even the opaque rectangle */
    CHECK(ExtTextOutA(dc, 1, 1, 0, NULL, "Test", 0, NULL) && ExtTextOutA(dc, 1, 1, 0, NULL, NULL, 0, NULL));
    /* a metafile DC records nothing for them */
    HDC mf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(!ExtTextOutA(mf, 1, 1, ETO_OPAQUE, &r, "Test", (UINT)-1, NULL));
    HENHMETAFILE emf = CloseEnhMetaFile(mf);
    CHECK(emf && GetEnhMetaFileBits(emf, 0, NULL) < 200);
    DeleteEnhMetaFile(emf);
    DeleteDC(dc); DeleteObject(bm);
}

/* ---- blits: clipping to the source, huge rectangles, overlap, paletted and 16 bpp bitmaps ---- */
static HBITMAP dib_bpp(HDC *dc, int w, int h, int bpp, const RGBQUAD *pal, int ncolors, void **bits)
{
    struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } bi = { 0 };
    bi.h.biSize = sizeof bi.h; bi.h.biWidth = w; bi.h.biHeight = -h; bi.h.biPlanes = 1; bi.h.biBitCount = bpp;
    if (pal) memcpy(bi.c, pal, ncolors * sizeof *pal);
    HBITMAP bm = CreateDIBSection(NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS, bits, NULL, 0);
    *dc = CreateCompatibleDC(NULL); SelectObject(*dc, bm);
    return bm;
}
static void test_blits(void)
{
    HDC d, s; HBITMAP db, sb;
    DWORD *dp = dib(&d, &db, 16, 16, TRUE), *sp = dib(&s, &sb, 8, 8, TRUE);
    clear(dp, 256, 0x123456); clear(sp, 64, 0xFF0000);
    /* a 1:1 blit whose source leaves the source bitmap: those destination pixels stay (they became black) */
    CHECK(BitBlt(d, 0, 0, 16, 16, s, -4, -4, SRCCOPY));
    CHECK(PX(dp, 16, 3, 3) == 0x123456 && PX(dp, 16, 4, 4) == 0xFF0000 && PX(dp, 16, 11, 11) == 0xFF0000 && PX(dp, 16, 12, 12) == 0x123456 && PX(dp, 16, 15, 0) == 0x123456);
    /* huge rectangles only touch what is visible (they allocated width x height pixels and crashed) */
    clear(dp, 256, 0);
    SelectObject(d, GetStockObject(WHITE_BRUSH));
    CHECK(PatBlt(d, -1000000, -1000000, 0x7FFFFFFF, 0x7FFFFFFF, PATCOPY) && PX(dp, 16, 0, 0) == 0xFFFFFF && PX(dp, 16, 15, 15) == 0xFFFFFF);
    CHECK(BitBlt(d, 0, 0, 0x7FFFFFFF, 0x7FFFFFFF, s, 0, 0, SRCCOPY) && PX(dp, 16, 7, 7) == 0xFF0000 && PX(dp, 16, 8, 8) == 0xFFFFFF);
    /* recorded on Windows 11 (gdi.c:452, sweep298 huge.StretchBlt.both.40000000): >= 0x7FFFFFF fails and leaves dst untouched */
    SetLastError(0xdeadbeef);
    CHECK(!StretchBlt(d, 0, 0, 0x40000000, 0x40000000, s, 0, 0, 8, 8, SRCCOPY) && GetLastError() == 0xdeadbeef && PX(dp, 16, 15, 15) == 0xFFFFFF);
    /* overlapping blits within one bitmap (scrolling), both directions */
    for (int i = 0; i < 256; i++) dp[i] = i;
    CHECK(BitBlt(d, 1, 1, 15, 15, d, 0, 0, SRCCOPY) && PX(dp, 16, 1, 1) == 0 && PX(dp, 16, 15, 15) == 14 * 16 + 14 && PX(dp, 16, 5, 9) == 8 * 16 + 4);
    for (int i = 0; i < 256; i++) dp[i] = i;
    CHECK(BitBlt(d, 0, 0, 15, 15, d, 1, 1, SRCCOPY) && PX(dp, 16, 0, 0) == 17 && PX(dp, 16, 14, 14) == 255 && PX(dp, 16, 15, 15) == 255);
    /* mirrored 1:1 StretchBlt */
    for (int i = 0; i < 64; i++) sp[i] = i;
    CHECK(StretchBlt(d, 7, 0, -8, 8, s, 0, 0, 8, 8, SRCCOPY) && PX(dp, 16, 7, 0) == 0 && PX(dp, 16, 0, 0) == 7 && PX(dp, 16, 0, 3) == 31);
    /* 8 bpp to 8 bpp maps colours, not indexes; 32 to 8 the nearest entry; 16 bpp keeps 5 bits */
    RGBQUAD p1[4] = { { 0, 0, 0 }, { 0, 0, 255 }, { 0, 255, 0 }, { 255, 0, 0 } }, p2[4] = { { 255, 0, 0 }, { 0, 255, 0 }, { 0, 0, 255 }, { 0, 0, 0 } };
    HDC a8, b8, c16; BYTE *ab, *bb; WORD *cb;
    HBITMAP a8b = dib_bpp(&a8, 8, 2, 8, p1, 4, (void **)&ab), b8b = dib_bpp(&b8, 8, 2, 8, p2, 4, (void **)&bb), c16b = dib_bpp(&c16, 8, 2, 16, NULL, 0, (void **)&cb);
    for (int i = 0; i < 8; i++) ab[i] = (BYTE)(i & 3);
    CHECK(BitBlt(b8, 0, 0, 8, 1, a8, 0, 0, SRCCOPY));
    CHECK(bb[0] == 3 && bb[1] == 2 && bb[2] == 1 && bb[3] == 0 && bb[8] == 0);   /* black, red, green, blue; row 1 untouched */
    clear(dp, 256, 0x00FF01);
    CHECK(BitBlt(b8, 0, 1, 8, 1, d, 0, 0, SRCCOPY) && bb[8] == 1 && bb[15] == 1);
    clear(dp, 256, 0x10FF08);
    CHECK(BitBlt(c16, 0, 0, 8, 1, d, 0, 0, SRCCOPY) && cb[0] == ((0x10 >> 3) << 10 | 31 << 5 | 1) && cb[8] == 0);
    CHECK(BitBlt(d, 0, 0, 8, 1, c16, 0, 0, SRCCOPY) && PX(dp, 16, 0, 0) == 0x10FF08 && PX(dp, 16, 0, 1) == 0x10FF08);
    CHECK(SetPixel(b8, 1, 1, RGB(250, 0, 0)) == RGB(255, 0, 0) && bb[9] == 2);   /* SetPixel returns the colour set */
    CHECK(GetNearestColor(b8, RGB(0, 200, 30)) == RGB(0, 255, 0) && GetNearestColor(d, RGB(1, 2, 3)) == RGB(1, 2, 3));
    /* rops work on all 32 bits of a 32 bpp pixel, alpha too (they masked it to 0) */
    clear(dp, 256, 0);
    SetROP2(d, R2_NOT); MoveToEx(d, 0, 0, NULL); LineTo(d, 4, 0); SetROP2(d, R2_COPYPEN);
    CHECK(dp[0] == 0xFFFFFFFF && dp[3] == 0xFFFFFFFF && dp[4] == 0);
    clear(sp, 64, 0x80102030); clear(dp, 256, 0x01000001);
    CHECK(BitBlt(d, 0, 0, 2, 1, s, 0, 0, SRCINVERT) && dp[0] == 0x81102031 && dp[2] == 0x01000001);
    CHECK(PatBlt(d, 0, 1, 2, 1, DSTINVERT) && dp[16] == 0xFEFFFFFE);
    /* fills and stretches into an 8 bpp bitmap keep the pixels around them (only the area drawn on is converted) */
    memset(bb, 3, 16);
    RECT fr = { 2, 0, 4, 1 };
    CHECK(FillRect(b8, &fr, (HBRUSH)GetStockObject(WHITE_BRUSH)) && bb[1] == 3 && bb[4] == 3 && bb[9] == 3);
    CHECK(StretchBlt(b8, 0, 1, 8, 1, a8, 0, 0, 4, 1, SRCCOPY) && bb[8] == 3 && bb[9] == 3 && bb[10] == 2 && bb[14] == 0 && bb[0] == 3);
    /* stretches: mirrored, from a mono DDB (text/background colours), with rops */
    HDC mdc = CreateCompatibleDC(NULL); HBITMAP mb = CreateBitmap(2, 1, 1, 1, NULL); SelectObject(mdc, mb);
    SetPixel(mdc, 0, 0, RGB(255, 255, 255));
    SetTextColor(d, RGB(9, 9, 9)); SetBkColor(d, RGB(7, 7, 7));
    clear(dp, 256, 0);
    CHECK(StretchBlt(d, 0, 0, 8, 2, mdc, 0, 0, 2, 1, SRCCOPY) && PX(dp, 16, 0, 0) == 0x070707 && PX(dp, 16, 3, 1) == 0x070707 && PX(dp, 16, 4, 0) == 0x090909 && PX(dp, 16, 8, 0) == 0);
    CHECK(StretchBlt(d, 7, 0, -8, 1, mdc, 0, 0, 2, 1, SRCCOPY) && PX(dp, 16, 7, 0) == 0x070707 && PX(dp, 16, 0, 0) == 0x090909);
    clear(dp, 256, 0x0000FF);
    CHECK(StretchBlt(d, 0, 0, 8, 1, mdc, 0, 0, 2, 1, SRCPAINT) && PX(dp, 16, 0, 0) == 0x0707FF && PX(dp, 16, 7, 0) == 0x0909FF);
    DeleteDC(mdc); DeleteObject(mb);
    /* MaskBlt: foreground rop where the mask is 1; a huge rectangle allocated width x height pixels */
    HDC mk = CreateCompatibleDC(NULL); HBITMAP mask = CreateBitmap(16, 1, 1, 1, NULL); SelectObject(mk, mask);
    PatBlt(mk, 0, 0, 8, 1, WHITENESS); PatBlt(mk, 8, 0, 8, 1, BLACKNESS);
    clear(dp, 256, 0x111111); clear(sp, 64, 0x00FF00);
    CHECK(MaskBlt(d, 0, 0, 16, 1, s, 0, 0, mask, 0, 0, MAKEROP4(SRCCOPY, BLACKNESS)) && PX(dp, 16, 0, 0) == 0x00FF00 && PX(dp, 16, 7, 0) == 0x00FF00 && PX(dp, 16, 8, 0) == 0 && PX(dp, 16, 0, 1) == 0x111111);
    CHECK(MaskBlt(d, 0, 0, 0x7FFFFFFF, 0x7FFFFFFF, s, 0, 0, mask, 0, 0, MAKEROP4(SRCCOPY, WHITENESS)) && PX(dp, 16, 9, 0) == 0xFFFFFF && PX(dp, 16, 3, 0) == 0x00FF00);
    DeleteDC(mk); DeleteObject(mask);
    DeleteDC(a8); DeleteDC(b8); DeleteDC(c16); DeleteObject(a8b); DeleteObject(b8b); DeleteObject(c16b);
    DeleteDC(d); DeleteDC(s); DeleteObject(db); DeleteObject(sb);
}

/* ---- 1 bpp bitmaps: masks for transparency, as Windows maps colours to and from them ---- */
static void test_mono(void)
{
    static const WORD pattern[8] = { 0x5555, 0xaaaa, 0x5555, 0xaaaa, 0x5555, 0xaaaa, 0x5555, 0xaaaa };
    HDC m = CreateCompatibleDC(NULL), src = CreateCompatibleDC(NULL);
    HBITMAP mono = CreateBitmap(16, 8, 1, 1, NULL), pat = CreateBitmap(16, 8, 1, 1, pattern);
    SelectObject(m, mono); SelectObject(src, pat);
    WORD bits[8];
    /* DDB to DDB copies the bits whatever the colours (white text on black made them inverted) */
    SetTextColor(src, RGB(255, 255, 255)); SetBkColor(src, RGB(0, 0, 0));
    SetTextColor(m, RGB(255, 255, 255)); SetBkColor(m, RGB(0, 0, 0));
    CHECK(BitBlt(m, 0, 0, 16, 8, src, 0, 0, SRCCOPY) && GetBitmapBits(mono, sizeof bits, bits) == sizeof bits && bits[0] == 0x5555 && bits[1] == 0xaaaa);
    /* a mono pattern brush on a mono bitmap: its bits too */
    HBRUSH br = CreatePatternBrush(pat), old = SelectObject(m, br);
    CHECK(PatBlt(m, 0, 0, 16, 8, PATCOPY) && GetBitmapBits(mono, sizeof bits, bits) && bits[0] == 0x5555);
    DeleteObject(SelectObject(m, old));
    /* colour to mono: the source DC's background colour becomes 1, everything else 0 */
    HDC c; HBITMAP cb; DWORD *cp = dib(&c, &cb, 16, 8, TRUE);
    for (int i = 0; i < 128; i++) cp[i] = (i & 1) ? 0x00FF00 : 0xFF00FF;
    SetBkColor(c, RGB(0, 255, 0));
    CHECK(BitBlt(m, 0, 0, 16, 8, c, 0, 0, SRCCOPY) && GetBitmapBits(mono, sizeof bits, bits) && bits[0] == 0x5555);
    SetBkColor(c, RGB(255, 0, 255));
    CHECK(BitBlt(m, 0, 0, 16, 8, c, 0, 0, SRCCOPY) && GetBitmapBits(mono, sizeof bits, bits) && bits[0] == 0xaaaa);
    /* a mono DIB section into a DDB: 1 where the index is the one of the source DC's background */
    RGBQUAD t[2] = { { 0xf0, 0xff, 0xff }, { 0, 0, 0x20 } };
    HDC md; BYTE *mb; HBITMAP mdb = dib_bpp(&md, 16, 8, 1, t, 2, (void **)&mb);
    memset(mb, 0x55, 32);
    SetBkColor(md, RGB(0, 0, 0));    /* nearest entry 1 */
    CHECK(BitBlt(m, 0, 0, 16, 8, md, 0, 0, SRCCOPY) && GetBitmapBits(mono, sizeof bits, bits) && bits[0] == 0x5555);
    SetBkColor(md, RGB(255, 255, 255));   /* nearest entry 0 */
    CHECK(BitBlt(m, 0, 0, 16, 8, md, 0, 0, SRCCOPY) && GetBitmapBits(mono, sizeof bits, bits) && bits[0] == 0xaaaa);
    /* mono to colour: 0 is the destination's text colour, 1 its background */
    SetTextColor(c, RGB(1, 2, 3)); SetBkColor(c, RGB(4, 5, 6));
    CHECK(BitBlt(c, 0, 0, 16, 8, src, 0, 0, SRCCOPY) && PX(cp, 16, 0, 0) == 0x010203 && PX(cp, 16, 1, 0) == 0x040506);
    /* pens on a mono bitmap: an exact table colour is itself, others the opposite of the background */
    SetBkColor(m, RGB(255, 255, 255));
    HPEN red = CreatePen(PS_SOLID, 1, RGB(255, 0, 0)), oldp = SelectObject(m, red);
    PatBlt(m, 0, 0, 16, 8, WHITENESS);
    MoveToEx(m, 0, 0, NULL); LineTo(m, 16, 0);
    CHECK(GetBitmapBits(mono, sizeof bits, bits) && bits[0] == 0 && bits[1] == 0xffff);
    HPEN grey = CreatePen(PS_SOLID, 1, RGB(200, 200, 200));
    DeleteObject(SelectObject(m, grey));
    SetBkColor(m, RGB(200, 200, 200));   /* the pen has the background colour: it takes the background's entry (white) */
    PatBlt(m, 0, 0, 16, 8, BLACKNESS);
    MoveToEx(m, 0, 0, NULL); LineTo(m, 16, 0);
    CHECK(GetBitmapBits(mono, sizeof bits, bits) && bits[0] == 0xffff && bits[1] == 0);
    DeleteObject(SelectObject(m, oldp));
    /* SetPixel/GetNearestColor give the colour the bitmap holds */
    CHECK(SetPixel(m, 0, 0, RGB(200, 200, 200)) == RGB(255, 255, 255) && SetPixel(m, 1, 0, RGB(40, 0, 0)) == 0);
    CHECK(GetNearestColor(m, RGB(200, 200, 200)) == RGB(255, 255, 255) && GetNearestColor(m, RGB(1, 100, 1)) == 0);
    /* PALETTEINDEX through the DC's palette (entry 0 out of range), DIBINDEX through the colour table */
    CHECK(SetPixel(c, 0, 0, PALETTEINDEX(1)) == RGB(0x80, 0, 0) && PX(cp, 16, 0, 0) == 0x800000);
    CHECK(SetPixel(c, 0, 0, PALETTEINDEX(300)) == 0 && SetPixel(c, 0, 0, DIBINDEX(1)) == 0);
    CHECK(SetPixel(md, 0, 0, DIBINDEX(1)) == RGB(0x20, 0, 0) && (mb[0] & 0x80));
    DeleteDC(md); DeleteObject(mdb); DeleteDC(c); DeleteObject(cb);
    DeleteDC(m); DeleteDC(src); DeleteObject(mono); DeleteObject(pat);
}

/* CreateDIBSection on a file mapping: the bits at any offset that is a multiple of 4 (12, 4096: not on the 64 KiB
 * allocation granularity, which MapViewOfFile wants; bug: such offsets failed), shared with the program's own view;
 * an offset that is not a multiple of 4 fails. DeleteObject unmaps GDI's view (it was never unmapped). */
static void test_dib_section_mapping(void)
{
    HANDLE sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x30000, NULL);
    BYTE *own = sec ? (BYTE *)MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(sec && own);
    if (!own) return;
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 4, -4, 1, 32, BI_RGB } };
    static const DWORD offs[] = { 0, 12, 4096, 0x10000 + 8, 0x20000 };
    for (unsigned i = 0; i < sizeof offs / sizeof offs[0]; i++) {
        void *bits = NULL;
        HBITMAP b = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, sec, offs[i]);
        CHECK(b && bits);
        if (!b || !bits) continue;
        ((DWORD *)(own + offs[i]))[0] = 0x00123456 + i;   /* written through the program's view, read through GDI's */
        CHECK(((DWORD *)bits)[0] == 0x00123456 + i);
        HDC dc = CreateCompatibleDC(NULL);
        HGDIOBJ old = SelectObject(dc, b);
        CHECK(GetPixel(dc, 0, 0) == RGB(0x12, 0x34, 0x56 + i));
        SetPixel(dc, 1, 0, RGB(1, 2, 3));                  /* drawn by GDI, seen in the program's view */
        CHECK(((DWORD *)(own + offs[i]))[1] == 0x00010203);
        DIBSECTION ds;
        CHECK(GetObjectA(b, sizeof ds, &ds) == sizeof ds && ds.dsBm.bmBits == bits);
        SelectObject(dc, old); DeleteDC(dc);
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(DeleteObject(b));
        CHECK(VirtualQuery(bits, &mbi, sizeof mbi) && mbi.State == MEM_FREE);   /* GDI's view is gone */
    }
    void *bits = (void *)1;
    SetLastError(0xdeadbeef);
    CHECK(!CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, sec, 6) && !bits);
    UnmapViewOfFile(own); CloseHandle(sec);
}

/* ---- BITMAPINFO checking and the DIB functions' row mapping ---- */
static void test_dib_info(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } bi = { 0 };
    void *bits;
    bi.h.biSize = sizeof bi.h; bi.h.biWidth = 4; bi.h.biHeight = 4; bi.h.biPlanes = 1; bi.h.biBitCount = 32;
    /* overflowing sizes, negative widths, bad depths and compressions fail (sizes overflowed int) */
    bi.h.biWidth = 0x7FFFFFFF;
    SetLastError(0xdeadbeef);
    /* recorded on Windows 11 (gdi.c:612): overflowing dimensions fail without touching LastError */
    CHECK(!CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0) && GetLastError() == 0xdeadbeef);
    bi.h.biWidth = 70000; bi.h.biHeight = 70000;
    CHECK(!CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0));
    bi.h.biWidth = -2; bi.h.biHeight = 2;
    DWORD data[64] = { 0 };
    HBITMAP b32 = CreateBitmap(4, 4, 1, 32, NULL);
    CHECK(!CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0));
    CHECK(!SetDIBits(dc, b32, 0, 1, data, (BITMAPINFO *)&bi, DIB_RGB_COLORS));
    CHECK(!GetDIBits(dc, b32, 0, 2, data, (BITMAPINFO *)&bi, DIB_RGB_COLORS));   /* wrote before the buffer */
    CHECK(!SetDIBitsToDevice(dc, 0, 0, 1, 1, 0, 0, 0, 1, data, (BITMAPINFO *)&bi, DIB_RGB_COLORS));
    bi.h.biWidth = 2; bi.h.biBitCount = 24; bi.h.biCompression = BI_BITFIELDS;
    CHECK(!CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0));
    bi.h.biBitCount = 32; bi.h.biCompression = BI_RGB;
    CHECK(!CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_PAL_COLORS + 1, &bits, NULL, 0));
    CHECK(!GetDIBits(NULL, b32, 0, 2, data, (BITMAPINFO *)&bi, DIB_RGB_COLORS) && GetLastError() == ERROR_INVALID_PARAMETER);   /* a DC is required */
    /* a BITMAPCOREHEADER: WORD sizes and an RGBTRIPLE colour table (read as a BITMAPINFOHEADER before) */
    struct { BITMAPCOREHEADER h; RGBTRIPLE c[2]; } core = { { sizeof(BITMAPCOREHEADER), 8, 2, 1, 1 }, { { 0, 0, 255 }, { 255, 0, 0 } } };
    HDC t; HBITMAP tb; DWORD *tp = dib(&t, &tb, 8, 2, TRUE);
    BYTE cbits[8] = { 0xF0, 0, 0, 0, 0x0F, 0, 0, 0 };   /* bottom-up: row 0 is the bottom one */
    CHECK(SetDIBitsToDevice(t, 0, 0, 8, 2, 0, 0, 0, 2, cbits, (BITMAPINFO *)&core, DIB_RGB_COLORS) == 2);
    CHECK(PX(tp, 8, 0, 1) == 0x0000FF && PX(tp, 8, 4, 1) == 0xFF0000 && PX(tp, 8, 0, 0) == 0xFF0000 && PX(tp, 8, 7, 0) == 0x0000FF);
    CHECK(StretchDIBits(t, 0, 0, 8, 2, 0, 0, 8, 2, cbits, (BITMAPINFO *)&core, DIB_RGB_COLORS, NOTSRCCOPY) && PX(tp, 8, 0, 1) == 0xFFFF00);
    /* DIB_PAL_COLORS: indexes into the DC's palette */
    struct { WORD ver, n; PALETTEENTRY e[2]; } lp = { 0x300, 2, { { 10, 20, 30, 0 }, { 40, 50, 60, 0 } } };
    HPALETTE pal = CreatePalette((LOGPALETTE *)&lp), oldpal = SelectPalette(t, pal, FALSE);
    struct { BITMAPINFOHEADER h; WORD idx[2]; } pc = { { sizeof(BITMAPINFOHEADER), 8, -1, 1, 1, BI_RGB }, { 1, 2 } };   /* 2 wraps to 0 */
    BYTE pbits[4] = { 0x0F };
    CHECK(SetDIBitsToDevice(t, 0, 0, 8, 1, 0, 0, 0, 1, pbits, (BITMAPINFO *)&pc, DIB_PAL_COLORS) == 1);
    CHECK(PX(tp, 8, 0, 0) == 0x28323C && PX(tp, 8, 7, 0) == 0x0A141E);
    SelectPalette(t, oldpal, FALSE); DeleteObject(pal);
    /* GetDIBits of a top-down DIB counts lines from the bottom too; missing rows are 0 */
    HBITMAP b4 = CreateBitmap(1, 4, 1, 32, NULL); HDC m4 = CreateCompatibleDC(NULL); HGDIOBJ old4 = SelectObject(m4, b4);
    for (int y = 0; y < 4; y++) SetPixel(m4, 0, y, RGB(y + 1, 0, 0));
    SelectObject(m4, old4);
    BITMAPINFOHEADER q = { sizeof q, 1, -4, 1, 32, BI_RGB };
    DWORD out[4];
    memset(out, 0xcc, sizeof out);
    CHECK(GetDIBits(dc, b4, 0, 2, out, (BITMAPINFO *)&q, DIB_RGB_COLORS) == 2 && out[0] == 0x030000 && out[1] == 0x040000 && out[2] == 0xcccccccc);
    q.biHeight = 4;
    CHECK(GetDIBits(dc, b4, 1, 2, out, (BITMAPINFO *)&q, DIB_RGB_COLORS) == 2 && out[0] == 0x030000 && out[1] == 0x020000);
    q.biHeight = 6;   /* taller than the bitmap: the rows it lacks are 0 */
    CHECK(GetDIBits(dc, b4, 0, 2, out, (BITMAPINFO *)&q, DIB_RGB_COLORS) == 0 && out[0] == 0 && out[1] == 0);
    /* 8 bpp of a 32 bpp bitmap: Windows' default colour table (static colours, then a 3-3-2 cube) */
    struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } q8 = { { sizeof(BITMAPINFOHEADER), 1, 1, 1, 8, BI_RGB } };
    BYTE o8[4];
    CHECK(GetDIBits(dc, b4, 0, 1, o8, (BITMAPINFO *)&q8, DIB_RGB_COLORS) == 1);
    CHECK(q8.c[1].rgbRed == 0x80 && q8.c[1].rgbBlue == 0 && q8.c[10].rgbRed == 0x40 && q8.c[10].rgbGreen == 0x20 && q8.c[100].rgbBlue == 0x40 && q8.c[255].rgbRed == 0xff && q8.c[255].rgbBlue == 0xff);
    DeleteDC(m4); DeleteObject(b4);
    DeleteDC(t); DeleteObject(tb); DeleteObject(b32); DeleteDC(dc);
}

/* ---- palettes and GetObject buffers ---- */
static void test_palette_objects(void)
{
    HDC dc = GetDC(NULL);
    PALETTEENTRY e[256];
    memset(e, 0x55, sizeof e);
    /* a true colour display: 0 entries, but the static colours filled in (they were left uninitialised) */
    CHECK(GetSystemPaletteEntries(dc, 0, 256, e) == 0);
    CHECK(e[0].peRed == 0 && e[0].peFlags == 0 && e[1].peRed == 0x80 && e[9].peBlue == 0xf0 && e[10].peRed == 0 && e[245].peBlue == 0);
    CHECK(e[246].peRed == 0xff && e[246].peGreen == 0xfb && e[255].peRed == 0xff && e[255].peGreen == 0xff && e[255].peBlue == 0xff);
    memset(e, 0x55, sizeof e);
    CHECK(GetSystemPaletteEntries(dc, 246, 10, e) == 0 && e[0].peRed == 0xff && e[0].peGreen == 0xfb && e[9].peRed == 0xff && e[10].peRed == 0x55);
    ReleaseDC(NULL, dc);
    /* GetObject into a pointer in the never-mapped first 64 KB: ERROR_NOACCESS in a 32-bit program, on x64 the last error stays (recorded; it crashed) */
    SetLastError(0);
    CHECK(GetObjectA(GetStockObject(BLACK_PEN), 1000, (void *)64) == 0 && GetLastError() == (sizeof(void *) == 8 ? 0 : ERROR_NOACCESS));
}

/* ---- GradientFill (msimg32 and gdi32; it was missing: installers' banners came out empty) ---- */
static void test_gradient(void)
{
    HDC dc; HBITMAP bm;
    DWORD *p = dib(&dc, &bm, 16, 16, TRUE);
    clear(p, 256, 0x123456);
    TRIVERTEX v[3] = { { 0, 0, 0xff00, 0, 0, 0 }, { 8, 2, 0, 0, 0xff00, 0xff00 }, { 0, 15, 0, 0xff00, 0, 0 } };
    GRADIENT_RECT r = { 0, 1 };
    CHECK(GradientFill(dc, v, 2, &r, 1, GRADIENT_FILL_RECT_H));
    CHECK(PX(p, 16, 0, 0) == 0xFF0000 && PX(p, 16, 4, 1) == 0x7F007F && PX(p, 16, 7, 1) == 0x1F00DF && PX(p, 16, 8, 0) == 0x123456 && PX(p, 16, 0, 2) == 0x123456);
    CHECK((p[7] >> 24) == 0xDF);   /* alpha is interpolated too */
    clear(p, 256, 0x123456);
    CHECK(GdiGradientFill(dc, v, 2, &r, 1, GRADIENT_FILL_RECT_V) && PX(p, 16, 3, 0) == 0xFF0000 && PX(p, 16, 3, 1) == 0x7F007F && PX(p, 16, 8, 0) == 0x123456);
    clear(p, 256, 0x123456);
    GRADIENT_TRIANGLE t = { 0, 1, 2 };
    CHECK(GradientFill(dc, v, 3, &t, 1, GRADIENT_FILL_TRIANGLE) && PX(p, 16, 0, 5) != 0x123456 && PX(p, 16, 6, 5) != 0x123456 && PX(p, 16, 7, 5) == 0x123456 && PX(p, 16, 15, 15) == 0x123456);
    /* misuse */
    SetLastError(0xdeadbeef);
    CHECK(!GradientFill(dc, v, 2, &r, 1, 3) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!GradientFill(dc, NULL, 2, &r, 1, GRADIENT_FILL_RECT_H) && !GradientFill(dc, v, 0, &r, 1, GRADIENT_FILL_RECT_H) && !GradientFill(dc, v, 2, NULL, 1, GRADIENT_FILL_RECT_H));
    GRADIENT_RECT bad = { 0, 5 };
    CHECK(!GradientFill(dc, v, 2, &bad, 1, GRADIENT_FILL_RECT_H));   /* a vertex index past the array */
    SetLastError(0xdeadbeef);
    CHECK(!GradientFill(NULL, v, 2, &r, 1, GRADIENT_FILL_RECT_H) && GetLastError() == ERROR_INVALID_PARAMETER);
    TRIVERTEX flat[3] = { { 0, 0 }, { 5, 0 }, { 9, 0 } };   /* a flat triangle without an area: nothing to do */
    CHECK(GradientFill(dc, flat, 3, &t, 1, GRADIENT_FILL_TRIANGLE));
    TRIVERTEX line[3] = { { 0, 0 }, { 4, 4 }, { 8, 8 } };   /* collinear over a box it would cover: fails */
    CHECK(!GradientFill(dc, line, 3, &t, 1, GRADIENT_FILL_TRIANGLE));
    DeleteDC(dc); DeleteObject(bm);
}
/* ---- AnimatePalette, SetSystemPaletteUse, CreateDIBPatternBrush, EnumObjects and friends (missing before) ---- */
static int enum_n;
static int CALLBACK enum_cb(void *obj, LPARAM l) { (void)obj; enum_n++; return enum_n < (int)l; }
static void test_gdi_odds(void)
{
    struct { WORD ver, n; PALETTEENTRY e[3]; } lp = { 0x300, 3, { { 1, 2, 3, PC_RESERVED }, { 4, 5, 6, 0 }, { 7, 8, 9, PC_RESERVED } } };
    HPALETTE pal = CreatePalette((LOGPALETTE *)&lp);
    PALETTEENTRY ne[3] = { { 10, 11, 12, 0 }, { 13, 14, 15, 0 }, { 16, 17, 18, 0 } }, got[3];
    CHECK(AnimatePalette(pal, 0, 3, ne) && GetPaletteEntries(pal, 0, 3, got) == 3);
    CHECK(got[0].peRed == 10 && got[0].peFlags == PC_RESERVED && got[1].peRed == 4 && got[2].peBlue == 18);   /* only PC_RESERVED entries change */
    CHECK(AnimatePalette(pal, 2, 5, ne) && GetPaletteEntries(pal, 2, 1, got) == 1 && got[0].peRed == 10);   /* clamped to the palette */
    CHECK(!AnimatePalette(pal, 3, 1, ne) && !AnimatePalette((HPALETTE)0xdead, 0, 1, ne) && !AnimatePalette(GetStockObject(DEFAULT_PALETTE), 0, 1, ne));
    DeleteObject(pal);
    HDC dc = GetDC(NULL);
    CHECK(SetSystemPaletteUse(dc, SYSPAL_NOSTATIC) == SYSPAL_STATIC && SetSystemPaletteUse(dc, SYSPAL_STATIC) == SYSPAL_NOSTATIC);
    CHECK(SetSystemPaletteUse(dc, 77) == SYSPAL_ERROR && SetSystemPaletteUse(NULL, SYSPAL_STATIC) == SYSPAL_ERROR);
    /* GetSystemPaletteUse was always SYSPAL_STATIC */
    CHECK(SetSystemPaletteUse(dc, SYSPAL_NOSTATIC256) == SYSPAL_STATIC && GetSystemPaletteUse(dc) == SYSPAL_NOSTATIC256);
    CHECK(SetSystemPaletteUse(dc, SYSPAL_STATIC) == SYSPAL_NOSTATIC256 && GetSystemPaletteUse(dc) == SYSPAL_STATIC);
    /* COLORADJUSTMENT: was all zero and every value accepted; Windows' default, kept per DC within the ranges */
    {
        HDC mdc = CreateCompatibleDC(dc);
        COLORADJUSTMENT ca, c2;
        memset(&ca, 0x55, sizeof ca);
        CHECK(GetColorAdjustment(mdc, &ca) && ca.caSize == sizeof ca && ca.caFlags == 0 && ca.caRedGamma == 10000 && ca.caReferenceWhite == 10000 && ca.caContrast == 0);
        ca.caFlags = CA_NEGATIVE; ca.caRedGamma = 20000; ca.caBrightness = -50; ca.caReferenceBlack = 4000;
        CHECK(SetColorAdjustment(mdc, &ca) && GetColorAdjustment(mdc, &c2) && !memcmp(&ca, &c2, sizeof ca));
        CHECK(GetColorAdjustment(dc, &c2) && c2.caRedGamma == 10000);   /* another DC keeps its own */
        c2 = ca; c2.caSize = 20; SetLastError(0xdeadbeef); CHECK(!SetColorAdjustment(mdc, &c2) && GetLastError() == ERROR_INVALID_PARAMETER);
        c2 = ca; c2.caGreenGamma = 2499; CHECK(!SetColorAdjustment(mdc, &c2));
        c2 = ca; c2.caBlueGamma = 65001; CHECK(!SetColorAdjustment(mdc, &c2));
        c2 = ca; c2.caReferenceWhite = 5999; CHECK(!SetColorAdjustment(mdc, &c2));
        c2 = ca; c2.caRedGreenTint = 101; CHECK(!SetColorAdjustment(mdc, &c2));
        c2 = ca; c2.caIlluminantIndex = ILLUMINANT_MAX_INDEX + 1; CHECK(!SetColorAdjustment(mdc, &c2));
        c2 = ca; c2.caFlags = 4; CHECK(!SetColorAdjustment(mdc, &c2));
        CHECK(!SetColorAdjustment(mdc, NULL) && !SetColorAdjustment(NULL, &ca) && !GetColorAdjustment(NULL, &c2));
        CHECK(GetColorAdjustment(mdc, &c2) && c2.caRedGamma == 20000);   /* the failures changed nothing */
        BOOL (WINAPI *pmp)(HDC) = (void *)GetProcAddress(GetModuleHandleA("gdi32"), "GdiIsMetaPrintDC");
        CHECK(pmp && !pmp(mdc) && !pmp(NULL));   /* no EMF-spooling printer DC here */
        DeleteDC(mdc);
    }
    POINT o = { 5, 5 };
    CHECK(!FixBrushOrgEx(dc, 3, 3, &o) && o.x == 5 && o.y == 5 && UpdateColors(dc) && !UpdateColors(NULL));   /* does nothing since Windows 2000 */
    enum_n = 0; CHECK(EnumObjects(dc, OBJ_PEN, (GOBJENUMPROC)enum_cb, 100) == 1 && enum_n == 16);   /* all 16 seen, the last result returned */
    enum_n = 0; CHECK(EnumObjects(dc, OBJ_BRUSH, (GOBJENUMPROC)enum_cb, 3) == 0 && enum_n == 3);    /* stops when the callback returns 0 */
    enum_n = 0; CHECK(EnumObjects(dc, OBJ_BRUSH, (GOBJENUMPROC)enum_cb, 1000) == 1 && enum_n == 22);
    CHECK(EnumObjects(dc, OBJ_FONT, (GOBJENUMPROC)enum_cb, 1) == 0 && EnumObjects(NULL, OBJ_PEN, (GOBJENUMPROC)enum_cb, 1) == 0);
    ReleaseDC(NULL, dc);
    HDC mf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL), mem = CreateCompatibleDC(NULL);
    BOOL (WINAPI *pGdiIsMetaFileDC)(HDC) = (void *)GetProcAddress(GetModuleHandleA("gdi32"), "GdiIsMetaFileDC");
    BOOL (WINAPI *pGdiIsPlayMetafileDC)(HDC) = (void *)GetProcAddress(GetModuleHandleA("gdi32"), "GdiIsPlayMetafileDC");
    CHECK(pGdiIsMetaFileDC && pGdiIsPlayMetafileDC);
    if (pGdiIsMetaFileDC && pGdiIsPlayMetafileDC) CHECK(pGdiIsMetaFileDC(mf) && !pGdiIsMetaFileDC(mem) && !pGdiIsMetaFileDC(NULL) && !pGdiIsPlayMetafileDC(mem));
    DeleteEnhMetaFile(CloseEnhMetaFile(mf));
    /* CreateDIBPatternBrush takes a global memory handle */
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, sizeof(BITMAPINFOHEADER) + 8 + 32);
    BITMAPINFOHEADER *bi = GlobalLock(g);
    memset(bi, 0, sizeof *bi + 8 + 32);
    bi->biSize = sizeof *bi; bi->biWidth = 8; bi->biHeight = 8; bi->biPlanes = 1; bi->biBitCount = 1;
    ((RGBQUAD *)(bi + 1))[1].rgbRed = 0xff;
    memset((BYTE *)(bi + 1) + 8, 0xff, 32);
    GlobalUnlock(g);
    HBRUSH br = CreateDIBPatternBrush(g, DIB_RGB_COLORS);
    HDC t; HBITMAP tb; DWORD *tp = dib(&t, &tb, 4, 4, TRUE);
    CHECK(br && SelectObject(t, br) && PatBlt(t, 0, 0, 4, 4, PATCOPY) && PX(tp, 4, 2, 2) == 0xFF0000);
    CHECK(!CreateDIBPatternBrush(NULL, DIB_RGB_COLORS));
    DeleteDC(t); DeleteObject(tb); DeleteObject(br); GlobalFree(g); DeleteDC(mem);
}

/* ---- shapes and regions with extreme coordinates: only the visible part costs anything (a line
 * to x = 2^30 walked a billion steps, a polygon 2^31 rows tall hung, region sizes overflowed) ---- */
static void test_huge_shapes(void)
{
    HDC dc; HBITMAP bm;
    DWORD *p = dib(&dc, &bm, 32, 32, TRUE);
    DWORD t0 = GetTickCount();
    clear(p, 1024, 0xFFFFFF);
    SelectObject(dc, GetStockObject(BLACK_PEN));
    /* recorded on Windows 11 (gdi.c:789/791/794, sweep298 huge.LineTo.*): >= 0x7FFFFFF fails without moving or drawing; <= 0x3FFFFFF draws */
    DWORD want_lt_err = sizeof(void *) == 8 ? ERROR_INVALID_PARAMETER : 0xdeadbeef;
    POINT cp = { 0, 0 };
    MoveToEx(dc, 0, 5, NULL); SetLastError(0xdeadbeef);
    CHECK(!LineTo(dc, 0x3FFFFFFF, 5) && GetLastError() == want_lt_err && GetCurrentPositionEx(dc, &cp) && cp.x == 0 && cp.y == 5 && PX(p, 32, 0, 5) == 0xFFFFFF);
    MoveToEx(dc, 0, 5, NULL); CHECK(LineTo(dc, 0x3FFFFFF, 5));
    CHECK(PX(p, 32, 0, 5) == 0 && PX(p, 32, 31, 5) == 0 && PX(p, 32, 31, 4) == 0xFFFFFF);
    MoveToEx(dc, -0x3FFFFFFF, -0x3FFFFFFF, NULL); SetLastError(0xdeadbeef);
    CHECK(!LineTo(dc, 0x3FFFFFFF, 0x3FFFFFFF) && GetLastError() == want_lt_err && GetCurrentPositionEx(dc, &cp) && cp.x == -0x3FFFFFFF && cp.y == -0x3FFFFFFF && PX(p, 32, 10, 10) == 0xFFFFFF);
    MoveToEx(dc, -0x3FFFFFF, -0x3FFFFFF, NULL); CHECK(LineTo(dc, 0x3FFFFFF, 0x3FFFFFF));   /* the diagonal through the bitmap */
    CHECK(PX(p, 32, 10, 10) == 0 && PX(p, 32, 20, 20) == 0 && PX(p, 32, 10, 11) == 0xFFFFFF);
    HPEN dash = CreatePen(PS_DOT, 1, RGB(255, 0, 0)), old = SelectObject(dc, dash);
    MoveToEx(dc, 0x3FFFFFF0, 20, NULL); SetLastError(0xdeadbeef);
    CHECK(!LineTo(dc, -0x3FFFFFF0, 20) && GetLastError() == want_lt_err && GetCurrentPositionEx(dc, &cp) && cp.x == 0x3FFFFFF0 && cp.y == 20);
    MoveToEx(dc, 0x3FFFFF0, 20, NULL); CHECK(LineTo(dc, -0x3FFFFF0, 20));
    DeleteObject(SelectObject(dc, old));
    SelectObject(dc, GetStockObject(GRAY_BRUSH));
    POINT tall[3] = { { 0, -0x7FFFFFF }, { 31, 0x7FFFFFF }, { 0, 0x7FFFFFF } };
    CHECK(Polygon(dc, tall, 3) && PX(p, 32, 5, 30) == 0x808080 && PX(p, 32, 0, 30) == 0);
    CHECK(Ellipse(dc, -0x7FFFFFF, -0x7FFFFFF, 0x7FFFFFF, 0x7FFFFFF) && PX(p, 32, 16, 16) == 0x808080);
    CHECK(GetTickCount() - t0 < 3000);
    /* regions */
    POINT over[3] = { { 0, 0 }, { 1, 0 }, { 0, (LONG)0x80000000 } };
    INT cnt = 3, neg[2] = { 3, -1 };
    HRGN r = CreatePolyPolygonRgn(over, &cnt, 1, ALTERNATE);
    RECT box;
    CHECK(r && GetRgnBox(r, &box) == NULLREGION);
    DeleteObject(r);
    SetLastError(0xdeadbeef);
    CHECK(!CreatePolyPolygonRgn(over, neg, 2, ALTERNATE));   /* a negative count (summed into a huge allocation) */
    r = CreateEllipticRgn(-0x7FFFF, -0x7FFFF, 0x7FFFF, 0x7FFFF);
    CHECK(r && GetRgnBox(r, &box) == COMPLEXREGION && box.top == -0x7FFFF && PtInRegion(r, 0, 0));
    DeleteObject(r);
    SetLastError(0xdeadbeef);   /* a region of more rows than memory allows fails instead of aborting */
    CHECK(!CreateEllipticRgn(-0x7FFFFFF, -0x7FFFFFF, 0x7FFFFFF, 0x7FFFFFF) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    CHECK(!CreateRoundRectRgn(0, -0x7FFFFFF, 10, 0x7FFFFFF, 0x7FFFFFF, 0x7FFFFFF));
    CHECK(GetTickCount() - t0 < 6000);
    DeleteDC(dc); DeleteObject(bm);
}
/* ---- review fixes (topic 87 round 2): sizes, ranges and fixed-point limits that overflowed ---- */
static int CALLBACK grad_rec_cb(HDC h, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM l)
{
    (void)h; (void)t; (void)n;
    if (r->iType == EMR_GRADIENTFILL) { const EMRGRADIENTFILL *g = (const EMRGRADIENTFILL *)r; *(RECTL *)l = g->rclBounds; ((RECTL *)l)[1].left = (LONG)g->nVer; ((RECTL *)l)[1].top = (LONG)g->nTri; }
    return 1;
}
/* review 87 R1: a window too big for a surface gets a 1x1 fallback surface; filling it with the window's size
 * wrote far past the 1x1 bitmap (segfault in GetDC on x64) */
static LRESULT CALLBACK bigproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_GETMINMAXINFO) { MINMAXINFO *mi = (MINMAXINFO *)l; mi->ptMaxTrackSize.x = mi->ptMaxSize.x = 32767; mi->ptMaxTrackSize.y = mi->ptMaxSize.y = 32767; return 0; }
    return DefWindowProcW(h, m, w, l);
}
static void test_huge_window_surface(void)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = bigproc; wc.lpszClassName = L"TitaniaGdiBig";
    RegisterClassW(&wc);
    HWND big = CreateWindowExW(0, L"TitaniaGdiBig", L"big", WS_POPUP, 0, 0, 30000, 20000, NULL, NULL, NULL, NULL);
    CHECK(big != NULL);
    RECT r; GetClientRect(big, &r);
    CHECK(r.right >= 30000 && r.bottom >= 20000);   /* really that big, else the test proves nothing */
    HDC dc = GetDC(big);
    CHECK(dc != NULL);
    CHECK(PatBlt(dc, 0, 0, 100, 100, BLACKNESS));
    ReleaseDC(big, dc);
    DestroyWindow(big);
}
static void test_robust_r2(void)
{
    HDC dc; HBITMAP bm;
    DWORD *p = dib(&dc, &bm, 32, 32, TRUE);
    BITMAP info;
    /* F1: bitmap size math in 64 bits. w * bpp wrapped the int stride (a 4-byte buffer for a bitmap
     * 134217729 pixels wide; PatBlt overflowed the heap); i386 wrapped stride * h. */
    SetLastError(0xdeadbeef);
    CHECK(!CreateBitmap(0x8000001, 1, 1, 32, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!CreateBitmap(0x7ffffff + 1, 1, 1, 1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);   /* Wine's test, as Windows */
    SetLastError(0xdeadbeef);
    CHECK(!CreateCompatibleBitmap(dc, 100000, 100000) && GetLastError() == 0xdeadbeef);   /* 40 GB; recorded: the last error stays */
    SetLastError(0xdeadbeef);
    CHECK(!CreateBitmap(0x40000, 0x10000, 1, 1, NULL) && GetLastError() == 0xdeadbeef);   /* 2 GB: over 31 bits; recorded: the last error stays */
    HBITMAP wide = CreateBitmap(0x4000000, 1, 1, 32, NULL);   /* w * bpp = 2^31: the stride must not wrap */
    CHECK(wide && GetObjectA(wide, sizeof info, &info) == sizeof info && info.bmWidthBytes == 0x10000000);
    if (wide) {
        HDC m = CreateCompatibleDC(NULL); SelectObject(m, wide);
        CHECK(PatBlt(m, 0x3FFFFF0, 0, 16, 1, WHITENESS) && GetPixel(m, 0x3FFFFFF, 0) == 0xFFFFFF && GetPixel(m, 0, 0) == 0);
        BYTE buf[8]; CHECK(GetBitmapBits(wide, sizeof buf, buf) == sizeof buf);
        DeleteDC(m); DeleteObject(wide);
    }
    BITMAPINFOHEADER bih = { sizeof bih, 0x7FFFFFF, 0x7FFFFFF, 1, 32 };
    CHECK(!CreateDIBitmap(NULL, &bih, 0, NULL, NULL, DIB_RGB_COLORS));
    /* 2-byte-aligned BITMAPINFOHEADER (as right after a 14-byte BITMAPFILEHEADER) */
    {
        _Alignas(4) BYTE raw[14 + sizeof(BITMAPINFOHEADER) + 16];
        memset(raw, 0, sizeof raw);
        BITMAPINFOHEADER small_bih = { sizeof small_bih, 2, 2, 1, 32 };
        DWORD px[4] = { 0x112233, 0x445566, 0x778899, 0xaabbcc };
        memcpy(raw + 14, &small_bih, sizeof small_bih);
        HBITMAP ub = CreateDIBitmap(dc, (const BITMAPINFOHEADER *)(raw + 14), CBM_INIT, px, (const BITMAPINFO *)(raw + 14), DIB_RGB_COLORS);
        CHECK(ub != NULL);
        if (ub) {
            memset(raw + 14, 0, sizeof small_bih);
            DWORD bsz = sizeof(BITMAPINFOHEADER);
            memcpy(raw + 14, &bsz, 4);
            CHECK(GetDIBits(dc, ub, 0, 0, NULL, (BITMAPINFO *)(raw + 14), DIB_RGB_COLORS) == 1);
            DeleteObject(ub);
        }
    }
    /* F2: SetDIBits sized its row buffer by biWidth (0x7FFFFFFF at 1 bpp aborted on i386, 8 GB on x64) */
    HBITMAP mono = CreateBitmap(8, 8, 1, 1, NULL);
    struct { BITMAPINFOHEADER h; RGBQUAD c[2]; } bi1 = { { sizeof bi1.h, 0x7FFFFFFF, 1, 1, 1 }, { { 0 }, { 255, 255, 255, 0 } } };
    BYTE *bits = calloc(1, 4096); bits[0] = 0xF0;
    DWORD t0 = GetTickCount();
    CHECK(SetDIBits(dc, mono, 0, 1, bits, (BITMAPINFO *)&bi1, DIB_RGB_COLORS) == 1);
    CHECK(GetTickCount() - t0 < 1000);
    BYTE got[16] = { 0 }; CHECK(GetBitmapBits(mono, sizeof got, got) == 16 && got[0] == 0xF0 && got[2] == 0);   /* scan line 0 of a one-line DIB is bitmap row 0 */
    free(bits); DeleteObject(mono);
    /* F3: a polygon wholly beyond device row 2^31 ran 2^31 rows under the GDI lock (8 s) */
    clear(p, 1024, 0xFFFFFF);
    SelectObject(dc, GetStockObject(BLACK_BRUSH));
    POINT tri[3] = { { 0, 0 }, { 30, 0 }, { 0, 30 } };
    t0 = GetTickCount();
    POINT low[3] = { { 0, 10 }, { 30, 10 }, { 0, 40 } };   /* device rows from 2^31 + 9 */
    SetViewportOrgEx(dc, 7, 0x7FFFFFFF, NULL); CHECK(Polygon(dc, low, 3));
    SetViewportOrgEx(dc, 7, INT_MIN, NULL); CHECK(Polygon(dc, tri, 3));
    SetViewportOrgEx(dc, 0, 0, NULL);
    CHECK(GetTickCount() - t0 < 1000 && PX(p, 32, 7, 0) == 0xFFFFFF && PX(p, 32, 10, 5) == 0xFFFFFF);
    /* F5: polygon and path regions go through the row guard (a triangle 2^26 rows tall aborted on i386) */
    POINT tall[3] = { { 0, -0x2000000 }, { 100, 0 }, { 0, 0x2000000 } };
    t0 = GetTickCount();
    SetLastError(0xdeadbeef);
    CHECK(!CreatePolygonRgn(tall, 3, ALTERNATE) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    BeginPath(dc); Polygon(dc, tall, 3); EndPath(dc);
    SetLastError(0xdeadbeef);
    CHECK(!PathToRegion(dc) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    BeginPath(dc); Polygon(dc, tall, 3); EndPath(dc);
    CHECK(!SelectClipPath(dc, RGN_COPY));
    CHECK(GetTickCount() - t0 < 2000);
    POINT small[3] = { { 0, 0 }, { 10, 0 }, { 0, 10 } };
    HRGN rg = CreatePolygonRgn(small, 3, ALTERNATE); CHECK(rg && PtInRegion(rg, 1, 1)); DeleteObject(rg);
    /* F9: the dash pattern continues after a long (clipped) segment: the steps past the visible part
     * were not counted, the next segment started at the wrong phase */
    clear(p, 1024, 0xFFFFFF);
    HPEN dot = CreatePen(PS_DOT, 1, RGB(255, 0, 0)), oldp = SelectObject(dc, dot);
    POINT pl[3] = { { 0, 5 }, { 70001, 5 }, { 0, 10 } };
    CHECK(Polyline(dc, pl, 3));
    int bad = 0;   /* global step k draws when k % 6 < 3; row 10 pixel x is step 140002 - x */
    for (int x = 1; x < 32; x++) bad += (PX(p, 32, x, 10) == 0xFF0000) != (((140002 - x) % 6) < 3);
    CHECK(bad == 0);
    DeleteObject(SelectObject(dc, oldp));
    /* F12: rectangles scaled beyond 32 bits saturate (x = 2^32 wrapped to 0 and drew in view) */
    clear(p, 1024, 0xFFFFFF);
    SetMapMode(dc, MM_ANISOTROPIC); SetWindowExtEx(dc, 1, 1, NULL); SetViewportExtEx(dc, 0x10000, 0x10000, NULL);
    PatBlt(dc, 0x10000, 0, 1, 1, BLACKNESS);
    RECT fr = { 0x10000, 0, 0x10001, 1 }; FillRect(dc, &fr, GetStockObject(BLACK_BRUSH));
    SetMapMode(dc, MM_TEXT);
    CHECK(PX(p, 32, 0, 0) == 0xFFFFFF);
    /* F8: MaskBlt returns the inner blit's result (an invalid source DC returned TRUE) */
    HBITMAP mask = CreateBitmap(8, 8, 1, 1, NULL);
    SetLastError(0xdeadbeef);
    CHECK(!MaskBlt(dc, 0, 0, 8, 8, (HDC)0xdead, 0, 0, mask, 0, 0, MAKEROP4(SRCCOPY, SRCCOPY)));
    CHECK(MaskBlt(dc, 0, 0, 8, 8, NULL, 0, 0, mask, 0, 0, MAKEROP4(BLACKNESS, WHITENESS)));
    DeleteObject(mask);
    DeleteDC(dc); DeleteObject(bm);

    /* F4: HALFTONE stretches more than 32767 pixels into the destination (pixman's 16.16 offsets
     * overflowed: black where COLORONCOLOR gave the right colour) */
    HDC s, d; HBITMAP sb, db;
    DWORD *S = dib(&s, &sb, 100, 100, TRUE), *D = dib(&d, &db, 64, 64, TRUE);
    for (int y = 0; y < 100; y++) for (int x = 0; x < 100; x++) S[y * 100 + x] = (x * 2) << 16 | (y * 2) << 8;
    static const int offs[] = { 1000, 40000, 70000 };
    for (int i = 0; i < 3; i++) {
        DWORD ref[2];
        for (int mode = COLORONCOLOR; mode <= HALFTONE; mode++) {
            clear(D, 64 * 64, 0xDEADBEEF);
            SetStretchBltMode(d, mode);
            CHECK(StretchBlt(d, -offs[i], -offs[i], 80000, 80000, s, 0, 0, 100, 100, SRCCOPY));
            if (mode == COLORONCOLOR) { ref[0] = D[0] & 0xFFFFFF; ref[1] = D[63 * 64 + 63] & 0xFFFFFF; continue; }
            for (int k = 0; k < 2; k++) {
                DWORD h = (k ? D[63 * 64 + 63] : D[0]) & 0xFFFFFF;
                int dr = (int)(h >> 16) - (int)(ref[k] >> 16), dg = (int)((h >> 8) & 0xFF) - (int)((ref[k] >> 8) & 0xFF);
                if (abs(dr) > 2 || abs(dg) > 2 || ref[k] == 0) { printf("FAIL halftone offset %d px %d: %06lx vs %06lx\n", offs[i], k, h, ref[k]); fails++; }
            }
        }
    }
    /* a downscale by more than pixman can express samples the nearest pixels instead of nothing */
    SetStretchBltMode(d, HALFTONE); clear(D, 64 * 64, 0xDEADBEEF);
    CHECK(StretchBlt(d, 0, 0, 1, 1, s, 0, 0, 100, 100, SRCCOPY) && (D[0] & 0xFFFFFF) != 0xADBEEF);
    DeleteDC(s); DeleteObject(sb); DeleteDC(d); DeleteObject(db);

    /* F6/F7: GradientFill. Enhanced metafiles record EMR_GRADIENTFILL (bounds of the used vertices,
     * right/bottom inclusive) and play it back; old-style metafile DCs fail (Wine's tests, Windows) */
    TRIVERTEX gv[3] = { { 1, 2, 0xff00, 0, 0, 0 }, { 9, 6, 0, 0, 0xff00, 0 }, { 50, 50, 0, 0, 0, 0 } };
    GRADIENT_RECT gr = { 0, 1 };
    HDC emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(GdiGradientFill(emf, gv, 3, &gr, 1, GRADIENT_FILL_RECT_H));
    HENHMETAFILE he = CloseEnhMetaFile(emf);
    RECTL rec[2] = { { 0 } };
    CHECK(he && EnumEnhMetaFile(NULL, he, grad_rec_cb, rec, NULL));
    CHECK(rec[0].left == 1 && rec[0].top == 2 && rec[0].right == 8 && rec[0].bottom == 5 && rec[1].left == 3 && rec[1].top == 1);
    DWORD *q = dib(&dc, &bm, 16, 16, TRUE);
    clear(q, 256, 0x123456);
    RECT all = { 0, 0, 16, 16 };
    ENHMETAHEADER hdr; GetEnhMetaFileHeader(he, sizeof hdr, &hdr);
    /* played 1:1 into its own frame: the record draws the gradient again */
    RECT fb = { hdr.rclBounds.left, hdr.rclBounds.top, hdr.rclBounds.right + 1, hdr.rclBounds.bottom + 1 };
    CHECK(PlayEnhMetaFile(dc, he, &fb) && PX(q, 16, 1, 2) == 0xFF0000 && PX(q, 16, 0, 0) == 0x123456);
    (void)all;
    DeleteEnhMetaFile(he);
    HDC wmf = CreateMetaFileW(NULL);
    SetLastError(0xdeadbeef);
    CHECK(!GdiGradientFill(wmf, gv, 3, &gr, 1, GRADIENT_FILL_RECT_H) && GetLastError() == ERROR_INVALID_PARAMETER);
    DeleteMetaFile(CloseMetaFile(wmf));
    /* a triangle with corners near 2^30 (products overflowed 64 bits into garbage colours) */
    clear(q, 256, 0x123456);
    TRIVERTEX huge[3] = { { -0x40000000, -0x40000000, 0xff00, 0x8000, 0, 0 }, { 0x40000000, -0x40000000, 0xff00, 0x8000, 0, 0 }, { 0, 0x40000000, 0xff00, 0x8000, 0, 0 } };
    GRADIENT_TRIANGLE gt = { 0, 1, 2 };
    CHECK(GradientFill(dc, huge, 3, &gt, 1, GRADIENT_FILL_TRIANGLE) && PX(q, 16, 0, 0) == 0xFF8000 && PX(q, 16, 15, 15) == 0xFF8000);
    /* a horizontal gradient over many rows: every row the same (one row computed, then copied) */
    TRIVERTEX hv[2] = { { 0, 0, 0, 0, 0, 0 }, { 16, 16, 0xff00, 0xff00, 0xff00, 0 } };
    CHECK(GradientFill(dc, hv, 2, &gr, 1, GRADIENT_FILL_RECT_H) && PX(q, 16, 8, 0) == 0x7F7F7F && PX(q, 16, 8, 15) == 0x7F7F7F && PX(q, 16, 15, 9) == PX(q, 16, 15, 3));
    DeleteDC(dc); DeleteObject(bm);

    /* F10: GetCharacterPlacementA trusted nGlyphs (0xFFFFFFFF wrapped to an empty buffer, the
     * glyph string never came back) */
    dc = CreateCompatibleDC(NULL);
    char outs[8] = { 0 };
    GCP_RESULTSA gcp = { sizeof gcp }; gcp.lpOutString = outs; gcp.nGlyphs = 0xFFFFFFFF;
    CHECK(GetCharacterPlacementA(dc, "abc", 3, 0, &gcp, 0) && !memcmp(outs, "abc", 3) && gcp.nGlyphs == 3);
    /* F11: GetGlyphOutline's bitmap formats have render()'s 4096 x 4096 limit (a 30000 ppem glyph
     * rendered ~1 GB under the GDI lock) */
    LOGFONTA lf = { -30000 }; strcpy(lf.lfFaceName, "Arial");
    HFONT big = CreateFontIndirectA(&lf), oldf = SelectObject(dc, big);
    GLYPHMETRICS gm; MAT2 mat = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } };
    t0 = GetTickCount();
    CHECK(GetGlyphOutlineW(dc, 'W', GGO_GRAY8_BITMAP, &gm, 0, NULL, &mat) == GDI_ERROR);
    CHECK(GetGlyphOutlineW(dc, 'W', GGO_METRICS, &gm, 0, NULL, &mat) != GDI_ERROR && gm.gmBlackBoxX > 4096);
    CHECK(GetTickCount() - t0 < 2000);
    DeleteObject(SelectObject(dc, oldf));
    lf.lfHeight = -20; big = CreateFontIndirectA(&lf); oldf = SelectObject(dc, big);
    CHECK(GetGlyphOutlineW(dc, 'W', GGO_GRAY8_BITMAP, &gm, 0, NULL, &mat) != GDI_ERROR);
    DeleteObject(SelectObject(dc, oldf));
    DeleteDC(dc);
}
/* Gamma ramps: no gamma control on Wayland, never the user's display: the identity is reported, a
   ramp keeping every 8-bit level is accepted, any other one fails; metafile/NULL DCs and NULL ramps fail. */
static void test_gamma_ramp(void)
{
    static WORD ramp[3 * 256], ramp2[3 * 256];
    HDC screen = GetDC(NULL), mem = CreateCompatibleDC(NULL), emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    int i;
    memset(ramp, 0xcc, sizeof(ramp));
    CHECK(GetDeviceGammaRamp(screen, ramp));
    for (i = 0; i < 3 * 256; i++) if (ramp[i] != (WORD)((i & 255) * 257)) break;
    CHECK(i == 3 * 256);
    CHECK(GetDeviceGammaRamp(mem, ramp2));
    CHECK(!memcmp(ramp, ramp2, sizeof(ramp)));
    CHECK(SetDeviceGammaRamp(screen, ramp));                    /* restoring the saved ramp */
    for (i = 0; i < 3 * 256; i++) ramp2[i] = (WORD)((i & 255) << 8);
    CHECK(SetDeviceGammaRamp(screen, ramp2));                   /* i << 8: same 8-bit levels */
    for (i = 0; i < 3 * 256; i++) ramp2[i] = (WORD)((i & 255) * 257 + 255 - (i & 255));
    CHECK(SetDeviceGammaRamp(screen, ramp2));                   /* top of each level's range */
    ramp2[511] = 0xfeff;                                        /* green 255 -> 254: a real change */
    CHECK(SetDeviceGammaRamp(screen, ramp2));
    CHECK(SetDeviceGammaRamp(screen, ramp));                    /* restore identity */
    for (i = 0; i < 3 * 256; i++) ramp2[i] = (WORD)min(65535, (i & 255) * 257 * 2);  /* brighter */
    CHECK(SetDeviceGammaRamp(screen, ramp2));
    CHECK(SetDeviceGammaRamp(screen, ramp));                    /* restore identity */
    memset(ramp2, 0, sizeof(ramp2));                            /* all black */
    CHECK(!SetDeviceGammaRamp(screen, ramp2));
    memset(ramp2, 0xff, sizeof(ramp2));                         /* all white */
    CHECK(!SetDeviceGammaRamp(screen, ramp2));
    CHECK(GetDeviceGammaRamp(screen, ramp2));                   /* still the identity */
    CHECK(!memcmp(ramp, ramp2, sizeof(ramp)));
    CHECK(!GetDeviceGammaRamp(screen, NULL));
    CHECK(!SetDeviceGammaRamp(screen, NULL));
    CHECK(!GetDeviceGammaRamp(NULL, ramp2));
    CHECK(!SetDeviceGammaRamp(NULL, ramp));
    CHECK(!GetDeviceGammaRamp((HDC)(ULONG_PTR)0xdead0, ramp2));
    /* Win11 26100 (own-tests/classified.tsv:4312-4313): EMF DC returns TRUE/0 for Get/SetDeviceGammaRamp */
    CHECK(GetDeviceGammaRamp(emf, ramp2) && !memcmp(ramp, ramp2, sizeof(ramp)));
    CHECK(SetDeviceGammaRamp(emf, ramp));
    DeleteEnhMetaFile(CloseEnhMetaFile(emf));
    DeleteDC(mem);
    ReleaseDC(NULL, screen);
}

/* uxtheme without visual styles: buffered paint buffers for real (drawn in target coordinates, copied or blended
 * at the end, pixels reachable); DrawThemeParentBackground has the parent paint, offset to the child */
typedef struct { DWORD cbSize, dwFlags; const RECT *prcExclude; const BLENDFUNCTION *pBlendFunction; } BPP;
static HANDLE (WINAPI *pBeginBP)(HDC, const RECT *, int, const BPP *, HDC *);
static HRESULT (WINAPI *pEndBP)(HANDLE, BOOL);
static HRESULT (WINAPI *pBits)(HANDLE, void **, int *);
static HRESULT (WINAPI *pClear)(HANDLE, const RECT *);
static HRESULT (WINAPI *pAlpha)(HANDLE, const RECT *, BYTE);
static HRESULT (WINAPI *pTargetRect)(HANDLE, RECT *);
static HDC (WINAPI *pBPDC)(HANDLE);
static HRESULT (WINAPI *pParentBg)(HWND, HDC, const RECT *);
static HRESULT (WINAPI *pSetTheme)(HWND, LPCWSTR, LPCWSTR);
static HRESULT (WINAPI *pCloseTheme)(HANDLE);
static HRESULT (WINAPI *pDlgTex)(HWND, DWORD);
static HRESULT (WINAPI *pStopAnims)(HWND);
static int theme_changed, erased, printed; static POINT erase_org;
static HWND theme_order[8], theme_kill_from, theme_kill;                    /* WM_THEMECHANGED: who got it, in order */
static HWND ux_reenter; static HRESULT ux_reenter_hr = 1;                  /* WM_ERASEBKGND asks for this window's parent background */
static LRESULT CALLBACK ux_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_ERASEBKGND && ux_reenter) { HWND again = ux_reenter; erased++; ux_reenter_hr = pParentBg(again, (HDC)w, NULL); return 1; }
    if (m == WM_ERASEBKGND) { RECT r = { 0, 0, 200, 200 }; HBRUSH b = CreateSolidBrush(RGB(0, 0, 255)); FillRect((HDC)w, &r, b); DeleteObject(b); GetViewportOrgEx((HDC)w, &erase_org); erased++; return 1; }
    if (m == WM_PRINTCLIENT) { printed++; return 0; }
    if (m == WM_THEMECHANGED) {
        if (theme_changed < 8) theme_order[theme_changed] = h;
        theme_changed++;
        if (h == theme_kill_from && theme_kill) { DestroyWindow(theme_kill); theme_kill = NULL; }
    }
    return DefWindowProcW(h, m, w, l);
}
static void test_uxtheme(void)
{
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL);
    if (!ux) return;
#define LOADUX(v, n) *(FARPROC *)&v = GetProcAddress(ux, n); CHECK(v != NULL)
    LOADUX(pBeginBP, "BeginBufferedPaint"); LOADUX(pEndBP, "EndBufferedPaint"); LOADUX(pBits, "GetBufferedPaintBits");
    LOADUX(pClear, "BufferedPaintClear"); LOADUX(pAlpha, "BufferedPaintSetAlpha"); LOADUX(pTargetRect, "GetBufferedPaintTargetRect");
    LOADUX(pBPDC, "GetBufferedPaintDC"); LOADUX(pParentBg, "DrawThemeParentBackground"); LOADUX(pSetTheme, "SetWindowTheme");
    LOADUX(pCloseTheme, "CloseThemeData"); LOADUX(pDlgTex, "EnableThemeDialogTexture"); LOADUX(pStopAnims, "BufferedPaintStopAllAnimations");
#undef LOADUX
    HDC dc; HBITMAP bm;
    DWORD *p = dib(&dc, &bm, 16, 16, TRUE);
    clear(p, 256, 0x00112233);
    RECT rc = { 4, 4, 12, 10 }, got;
    HDC mem = NULL;
    BPP pp = { sizeof pp, 1 /* BPPF_ERASE */, NULL, NULL };
    HANDLE b = pBeginBP(dc, &rc, 2 /* BPBF_TOPDOWNDIB */, &pp, &mem);
    CHECK(b && mem && mem != dc && pBPDC(b) == mem);
    CHECK(pTargetRect(b, &got) == S_OK && EqualRect(&got, &rc));
    DWORD *bits = NULL; int row = 0;
    CHECK(pBits(b, (void **)&bits, &row) == S_OK && bits && row == 8);
    CHECK(bits && bits[0] == 0 && bits[8 * 6 - 1] == 0);                       /* erased to transparent black */
    RECT fill = { 4, 4, 6, 6 }; HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
    FillRect(mem, &fill, red);                                                  /* target coordinates */
    CHECK(bits && (bits[0] & 0xFFFFFF) == 0xFF0000 && (bits[8 + 1] & 0xFFFFFF) == 0xFF0000 && bits[2] == 0);
    CHECK(PX(p, 16, 4, 4) == 0x112233);                                         /* nothing reaches the target yet */
    RECT half = { 0, 0, 5, 100 };                                               /* clipped to the buffer: column 4 */
    CHECK(pAlpha(b, &half, 0x80) == S_OK);
    CHECK(bits && bits[0] >> 24 == 0x80 && bits[1] >> 24 == 0 && bits[8 * 5] >> 24 == 0x80);
    CHECK(pAlpha(b, NULL, 0xFF) == S_OK && bits && bits[8 * 6 - 1] >> 24 == 0xFF);
    RECT outside = { 100, 100, 200, 200 };
    CHECK(pClear(b, &outside) == S_OK && bits && bits[0] >> 24 == 0xFF);          /* empty intersection */
    RECT one = { 5, 4, 6, 5 };
    CHECK(pClear(b, &one) == S_OK && bits && bits[1] == 0 && (bits[0] & 0xFFFFFF) == 0xFF0000);
    CHECK(pEndBP(b, TRUE) == S_OK);
    CHECK(PX(p, 16, 4, 4) == 0xFF0000 && PX(p, 16, 5, 4) == 0 && PX(p, 16, 11, 9) == 0 && PX(p, 16, 3, 3) == 0x112233 && PX(p, 16, 12, 10) == 0x112233);
    /* BPBF_DIB is bottom-up: the rectangle's top row is the last in memory; clear and alpha follow the rows */
    clear(p, 256, 0x00112233);
    b = pBeginBP(dc, &rc, 1 /* BPBF_DIB */, &pp, &mem);
    CHECK(b != NULL);
    CHECK(pBits(b, (void **)&bits, &row) == S_OK && bits && row == 8);
    FillRect(mem, &fill, red);                                                  /* (4,4)-(6,6): buffer rows 0-1 */
    CHECK(bits && (bits[8 * 5] & 0xFFFFFF) == 0xFF0000 && (bits[8 * 4 + 1] & 0xFFFFFF) == 0xFF0000 && bits[0] == 0 && bits[8 * 3] == 0);
    RECT toprow = { 4, 4, 12, 5 };
    CHECK(pAlpha(b, &toprow, 0x40) == S_OK && bits && bits[8 * 5] >> 24 == 0x40 && bits[8 * 5 + 7] >> 24 == 0x40 && bits[8 * 4] >> 24 == 0);
    RECT corner = { 4, 9, 5, 10 };                                              /* the bottom-left pixel: memory's first */
    CHECK(pAlpha(b, &corner, 0x20) == S_OK && bits && bits[0] >> 24 == 0x20 && bits[1] >> 24 == 0);
    CHECK(pClear(b, &toprow) == S_OK && bits && bits[8 * 5] == 0 && (bits[8 * 4] & 0xFFFFFF) == 0xFF0000);
    CHECK(pEndBP(b, TRUE) == S_OK);
    CHECK(PX(p, 16, 4, 4) == 0 && PX(p, 16, 4, 5) == 0xFF0000 && PX(p, 16, 5, 5) == 0xFF0000 && PX(p, 16, 6, 5) == 0 && PX(p, 16, 3, 3) == 0x112233);
    /* the target's font is the buffer's (text drawn in it matches the target); the target keeps it, and it is
     * free to delete once the target lets go of it */
    HFONT tf = CreateFontA(-13, 0, 0, 0, FW_BOLD, 0, 0, 0, 0, 0, 0, 0, 0, "Arial");
    HGDIOBJ oldf = SelectObject(dc, tf);
    b = pBeginBP(dc, &rc, 2, NULL, &mem);
    CHECK(b && GetCurrentObject(mem, OBJ_FONT) == tf);
    CHECK(pEndBP(b, FALSE) == S_OK);
    CHECK(GetCurrentObject(dc, OBJ_FONT) == tf && GetObjectType(tf) == OBJ_FONT);
    SelectObject(dc, oldf);
    CHECK(DeleteObject(tf) && GetObjectType(tf) == 0);
    b = pBeginBP(dc, &rc, 0, NULL, &mem);                                         /* the target's default font */
    CHECK(b && GetCurrentObject(mem, OBJ_FONT) == GetCurrentObject(dc, OBJ_FONT));
    CHECK(pEndBP(b, TRUE) == S_OK);
    /* BP_PAINTPARAMS.prcExclude (target coordinates): that part of the target keeps its pixels; the target's
     * clip is the same afterwards (none, or the one it had) */
    clear(p, 256, 0x00112233);
    RECT ex = { 6, 6, 8, 8 };
    BPP pe = { sizeof pe, 1, &ex, NULL };
    b = pBeginBP(dc, &rc, 2, &pe, &mem);
    FillRect(mem, &rc, red);
    CHECK(pEndBP(b, TRUE) == S_OK);
    CHECK(PX(p, 16, 6, 6) == 0x112233 && PX(p, 16, 7, 7) == 0x112233 && PX(p, 16, 5, 5) == 0xFF0000 && PX(p, 16, 8, 8) == 0xFF0000 && PX(p, 16, 11, 9) == 0xFF0000);
    HRGN tc = CreateRectRgn(0, 0, 1, 1);
    CHECK(GetClipRgn(dc, tc) == 0);
    clear(p, 256, 0x00112233);
    HRGN half_clip = CreateRectRgn(0, 0, 10, 16);
    SelectClipRgn(dc, half_clip);
    RECT ex_all = { 0, 0, 16, 16 }, ex_out = { 100, 100, 120, 120 };
    pe.prcExclude = &ex_out;                                                    /* outside the rectangle: all copied */
    b = pBeginBP(dc, &rc, 2, &pe, &mem); FillRect(mem, &rc, red);
    CHECK(pEndBP(b, TRUE) == S_OK);
    CHECK(PX(p, 16, 4, 4) == 0xFF0000 && PX(p, 16, 9, 9) == 0xFF0000 && PX(p, 16, 10, 9) == 0x112233);   /* the target's clip still applies */
    RECT box; CHECK(GetClipRgn(dc, tc) == 1 && GetRgnBox(tc, &box) == SIMPLEREGION && box.left == 0 && box.right == 10 && box.bottom == 16);
    clear(p, 256, 0x00112233);
    pe.prcExclude = &ex_all;                                                    /* all of it: nothing copied */
    b = pBeginBP(dc, &rc, 2, &pe, &mem); FillRect(mem, &rc, red);
    CHECK(pEndBP(b, TRUE) == S_OK);
    CHECK(PX(p, 16, 4, 4) == 0x112233 && PX(p, 16, 9, 9) == 0x112233);
    CHECK(GetClipRgn(dc, tc) == 1 && GetRgnBox(tc, &box) == SIMPLEREGION && box.right == 10);
    SelectClipRgn(dc, NULL);
    DeleteObject(half_clip); DeleteObject(tc);
    /* not updating leaves the target alone; a compatible bitmap has no bits */
    b = pBeginBP(dc, &rc, 0 /* BPBF_COMPATIBLEBITMAP */, NULL, &mem);
    CHECK(b != NULL);
    bits = (DWORD *)1; row = 5;
    CHECK(pBits(b, (void **)&bits, &row) == E_FAIL && !bits && !row);
    FillRect(mem, &rc, red);
    CHECK(pEndBP(b, FALSE) == S_OK);
    CHECK(PX(p, 16, 5, 4) == 0x112233);                                         /* as the excluded copy above left it */
    /* blended with the paint parameters' function */
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    BPP pb = { sizeof pb, 1, NULL, &bf };
    clear(p, 256, 0x000000FF);
    b = pBeginBP(dc, &rc, 2 /* BPBF_TOPDOWNDIB */, &pb, &mem);
    CHECK(b != NULL);
    CHECK(pEndBP(b, TRUE) == S_OK);                                             /* all transparent: target kept */
    CHECK(PX(p, 16, 6, 6) == 0x0000FF);
    /* bad arguments */
    RECT empty = { 5, 5, 5, 9 }, inverted = { 9, 9, 1, 1 };
    mem = (HDC)1; CHECK(!pBeginBP(dc, &empty, 1, NULL, &mem) && !mem);
    CHECK(!pBeginBP(dc, &inverted, 1, NULL, &mem));
    CHECK(!pBeginBP(dc, &rc, 4, NULL, &mem));
    CHECK(!pBeginBP(dc, &rc, -1, NULL, &mem));
    CHECK(!pBeginBP(dc, NULL, 1, NULL, &mem));
    CHECK(!pBeginBP(NULL, &rc, 1, NULL, &mem));
    CHECK(!pBeginBP(dc, &rc, 1, NULL, NULL));
    CHECK(pEndBP(NULL, TRUE) == E_INVALIDARG && pEndBP((HANDLE)dc, TRUE) == E_FAIL);
    CHECK(pClear(NULL, NULL) == E_FAIL && pAlpha(NULL, NULL, 0) == E_FAIL && pBits(NULL, (void **)&bits, &row) == E_FAIL);
    CHECK(!pBPDC(NULL) && pTargetRect(NULL, &got) == E_FAIL);
    DeleteObject(red);
    DeleteDC(dc); DeleteObject(bm);
    /* windows: theme change notice, parent background, dialog texture, animations */
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = ux_parent_proc; wc.lpszClassName = L"UxParent";
    RegisterClassW(&wc);
    HWND parent = CreateWindowExW(0, L"UxParent", L"p", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    HWND child = CreateWindowExW(0, L"UxParent", L"c", WS_CHILD, 30, 40, 50, 50, parent, NULL, NULL, NULL);
    CHECK(parent && child);
    theme_changed = 0;
    CHECK(pSetTheme(child, L"Explorer", NULL) == S_OK && theme_changed == 1);
    CHECK(pSetTheme(child, NULL, NULL) == S_OK && theme_changed == 2);
    /* the window first, then every descendant once, depth first (bug: only the window was told) */
    HWND grand = CreateWindowExW(0, L"UxParent", L"g", WS_CHILD, 0, 0, 10, 10, child, NULL, NULL, NULL);
    HWND child2 = CreateWindowExW(0, L"UxParent", L"c2", WS_CHILD | WS_DISABLED, 0, 0, 10, 10, parent, NULL, NULL, NULL);
    CHECK(grand && child2);
    theme_changed = 0; memset(theme_order, 0, sizeof theme_order);
    /* Windows sends WM_THEMECHANGED only to the target window, not its descendants (Wave 845). */
    CHECK(pSetTheme(parent, L"Explorer", NULL) == S_OK && theme_changed == 1 && theme_order[0] == parent);
    theme_changed = 0; memset(theme_order, 0, sizeof theme_order);
    CHECK(pSetTheme(child, NULL, NULL) == S_OK && theme_changed == 1 && theme_order[0] == child);
    theme_changed = 0;
    CHECK(pSetTheme(grand, NULL, NULL) == S_OK && theme_changed == 1 && theme_order[0] == grand);
    /* a descendant destroyed by an earlier one's handler is skipped */
    theme_changed = 0; memset(theme_order, 0, sizeof theme_order); theme_kill_from = child; theme_kill = grand;
    CHECK(pSetTheme(child, NULL, NULL) == S_OK && theme_changed == 1 && !IsWindow(grand));
    /* the window destroying itself in its handler: S_OK, no descendant reached */
    HWND g2 = CreateWindowExW(0, L"UxParent", L"g2", WS_CHILD, 0, 0, 10, 10, child2, NULL, NULL, NULL);
    theme_changed = 0; theme_kill_from = child2; theme_kill = child2;
    CHECK(g2 && pSetTheme(child2, NULL, NULL) == S_OK && theme_changed == 1 && !IsWindow(child2) && !IsWindow(g2));
    theme_kill_from = NULL;
    CHECK(pSetTheme((HWND)(ULONG_PTR)0xdead0, L"Explorer", NULL) == E_HANDLE);
    CHECK(pSetTheme(NULL, NULL, NULL) == E_HANDLE);
    p = dib(&dc, &bm, 50, 50, TRUE);
    clear(p, 2500, 0);
    erased = printed = 0;
    CHECK(pParentBg(child, dc, NULL) == S_OK && erased == 1 && printed == 1);
    CHECK(erase_org.x == -30 && erase_org.y == -40);                            /* the parent's (30, 40) at the child's (0, 0) */
    CHECK(PX(p, 50, 0, 0) == 0x0000FF && PX(p, 50, 49, 49) == 0x0000FF);
    POINT org; GetViewportOrgEx(dc, &org); CHECK(org.x == 0 && org.y == 0);    /* restored */
    clear(p, 2500, 0);
    RECT part = { 10, 10, 20, 20 };
    CHECK(pParentBg(child, dc, &part) == S_OK && erased == 2);
    CHECK(PX(p, 50, 10, 10) == 0x0000FF && PX(p, 50, 19, 19) == 0x0000FF && PX(p, 50, 9, 9) == 0 && PX(p, 50, 20, 20) == 0);   /* clipped */
    HRGN cr = CreateRectRgn(0, 0, 1, 1);
    CHECK(GetClipRgn(dc, cr) == 0);                                             /* the clip is back to none */
    DeleteObject(cr);
    /* a top-level window has no parent to ask, nor an owned popup (its owner is not its parent): nothing drawn */
    clear(p, 2500, 0);
    CHECK(pParentBg(parent, dc, NULL) == S_OK && erased == 2 && printed == 2 && PX(p, 50, 0, 0) == 0);
    HWND owned = CreateWindowExW(0, L"UxParent", L"o", WS_POPUP, 0, 0, 20, 20, parent, NULL, NULL, NULL);
    CHECK(owned && GetParent(owned) == parent);
    CHECK(pParentBg(owned, dc, NULL) == S_OK && erased == 2 && PX(p, 50, 0, 0) == 0);
    /* the parent asks for the child's parent background again from its WM_ERASEBKGND (the common
     * pattern of calling it from a control's own erase handler): the nested call draws nothing */
    ux_reenter = child; ux_reenter_hr = 1;
    CHECK(pParentBg(child, dc, NULL) == S_OK && erased == 3 && ux_reenter_hr == S_OK);
    /* the parent asking for its own parent background instead: a top-level window, nothing */
    ux_reenter = parent; ux_reenter_hr = 1;
    CHECK(pParentBg(child, dc, NULL) == S_OK && erased == 4 && ux_reenter_hr == S_OK);
    ux_reenter = NULL;
    CHECK(pParentBg(child, dc, NULL) == S_OK && erased == 5 && PX(p, 50, 0, 0) == 0x0000FF);   /* the guard is gone after */
    DestroyWindow(owned);
    CHECK(pParentBg((HWND)(ULONG_PTR)0xdead0, dc, NULL) == E_HANDLE);
    CHECK(pParentBg(child, NULL, NULL) == E_INVALIDARG);
    DeleteDC(dc); DeleteObject(bm);
    CHECK(pDlgTex(parent, 6 /* ETDT_ENABLETAB */) == S_OK);
    CHECK(pDlgTex((HWND)(ULONG_PTR)0xdead0, 6) == HRESULT_FROM_WIN32(ERROR_INVALID_WINDOW_HANDLE));
    CHECK(pStopAnims(parent) == S_OK && pStopAnims(NULL) == S_OK);
    CHECK(pCloseTheme(NULL) == E_HANDLE);
    /* visual styles active (Topic 384): real refcounted HTHEME handles, per-HWND GetWindowTheme, GDI control drawing,
     * part metrics, content rects, palette colors, transparency, text extent, and buffered animation handles */
    {
        HANDLE (WINAPI *pOpen)(HWND, LPCWSTR); HANDLE (WINAPI *pOpenEx)(HWND, LPCWSTR, DWORD); HANDLE (WINAPI *pOpenDpi)(HWND, LPCWSTR, UINT);
        HANDLE (WINAPI *pGetWT)(HWND); BOOL (WINAPI *pActive)(void); BOOL (WINAPI *pAppThemed)(void);
        HRESULT (WINAPI *pGetName)(LPWSTR, int, LPWSTR, int, LPWSTR, int);
        HRESULT (WINAPI *pDrawBg)(HANDLE, HDC, int, int, const RECT *, const RECT *); HRESULT (WINAPI *pDrawBgEx)(HANDLE, HDC, int, int, const RECT *, const void *);
        HRESULT (WINAPI *pContent)(HANDLE, HDC, int, int, const RECT *, RECT *); HRESULT (WINAPI *pColor)(HANDLE, int, int, int, COLORREF *);
        HRESULT (WINAPI *pPartSize)(HANDLE, HDC, int, int, const RECT *, int, SIZE *); BOOL (WINAPI *pTransp)(HANDLE, int, int);
        HRESULT (WINAPI *pTextExt)(HANDLE, HDC, int, int, LPCWSTR, int, DWORD, const RECT *, RECT *);
        HANDLE (WINAPI *pBeginAnim)(HWND, HDC, const RECT *, int, const void *, const void *, HDC *, HDC *);
        HRESULT (WINAPI *pEndAnim)(HANDLE, BOOL); BOOL (WINAPI *pRenderAnim)(HWND, HDC);
#define LOADUX(v, n) *(FARPROC *)&v = GetProcAddress(ux, n); CHECK(v != NULL)
        LOADUX(pOpen, "OpenThemeData"); LOADUX(pOpenEx, "OpenThemeDataEx"); LOADUX(pOpenDpi, "OpenThemeDataForDpi");
        LOADUX(pGetWT, "GetWindowTheme"); LOADUX(pActive, "IsThemeActive"); LOADUX(pAppThemed, "IsAppThemed");
        LOADUX(pGetName, "GetCurrentThemeName");
        LOADUX(pDrawBg, "DrawThemeBackground"); LOADUX(pDrawBgEx, "DrawThemeBackgroundEx"); LOADUX(pContent, "GetThemeBackgroundContentRect");
        LOADUX(pColor, "GetThemeColor"); LOADUX(pPartSize, "GetThemePartSize"); LOADUX(pTransp, "IsThemeBackgroundPartiallyTransparent");
        LOADUX(pTextExt, "GetThemeTextExtent");
        LOADUX(pBeginAnim, "BeginBufferedAnimation"); LOADUX(pEndAnim, "EndBufferedAnimation"); LOADUX(pRenderAnim, "BufferedPaintRenderAnimation");
#undef LOADUX
        if (pOpen && pOpenEx && pOpenDpi && pGetWT && pActive && pAppThemed && pGetName &&
            pDrawBg && pDrawBgEx && pContent && pColor && pPartSize && pTransp && pTextExt && pBeginAnim && pEndAnim && pRenderAnim) {
            RECT r = { 0, 0, 10, 10 }, out = { 7, 7, 7, 7 }; COLORREF c = 0x123456; SIZE sz = { 7, 7 };
            HDC sdc = GetDC(NULL);
            CHECK(pActive() && pAppThemed());
            WCHAR tname[128] = { 0 }, tcol[64] = { 0 }, tsz[64] = { 0 };
            CHECK(pGetName(tname, 128, tcol, 64, tsz, 64) == S_OK && tname[0] && !wcscmp(tcol, L"NormalColor") && !wcscmp(tsz, L"NormalSize"));
            CHECK(pGetName(tname, 2, NULL, 0, NULL, 0) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
            /* NULL class list fails with E_POINTER; empty / unknown class lists fail with E_PROP_ID_UNSUPPORTED */
            SetLastError(0xdeadbeef);
            CHECK(pOpen(parent, NULL) == NULL && GetLastError() == (DWORD)E_POINTER);
            SetLastError(0xdeadbeef);
            CHECK(pOpen(parent, L"") == NULL && GetLastError() == 0x80070490);
            SetLastError(0xdeadbeef);
            CHECK(pOpen(parent, L" ;; ") == NULL && GetLastError() == 0x80070490);
            SetLastError(0xdeadbeef);
            CHECK(pOpen(parent, L"NoSuchControlClass99") == NULL && GetLastError() == 0x80070490);
            CHECK(pGetWT(parent) == NULL && pGetWT(NULL) == NULL);
            /* NULL HTHEME still fails with E_HANDLE everywhere */
            CHECK(pDrawBg(NULL, sdc, 1, 1, &r, NULL) == E_HANDLE && pDrawBgEx(NULL, sdc, 1, 1, &r, NULL) == E_HANDLE);
            CHECK(pContent(NULL, sdc, 1, 1, &r, &out) == E_HANDLE && out.left == 7);
            CHECK(pColor(NULL, 1, 1, 3803 /* TMT_TEXTCOLOR */, &c) == E_HANDLE && c == 0x123456);
            CHECK(pPartSize(NULL, sdc, 1, 1, &r, 1 /* TS_TRUE */, &sz) == E_HANDLE && sz.cx == 7);
            CHECK(!pTransp(NULL, 1, 1));
            CHECK(pEndAnim(NULL, TRUE) == E_INVALIDARG && !pRenderAnim(parent, sdc));

            /* OpenThemeData / OpenThemeDataEx / GetWindowTheme / CloseThemeData lifecycle */
            HANDLE hbtn = pOpen(parent, L"NoSuch;bUtToN;WINDOW");
            CHECK(hbtn != NULL && pGetWT(parent) == hbtn);
            /* SetWindowTheme(L"", L"") disables theming on that window; (NULL, NULL) restores it */
            CHECK(pSetTheme(child, L"", L"") == S_OK && pOpen(child, L"BUTTON") == NULL);
            CHECK(pSetTheme(child, NULL, NULL) == S_OK);
            HANDLE htv = pOpenEx(child, L"Explorer::TreeView", 0);
            CHECK(htv != NULL && pGetWT(child) == htv);
            HDC hdib_dc = NULL; HBITMAP hbm = NULL;
            DWORD *px = dib(&hdib_dc, &hbm, 64, 64, TRUE);
            clear(px, 64 * 64, 0);
            RECT br = { 4, 4, 54, 28 };
            CHECK(pDrawBg(hbtn, hdib_dc, 1 /* BP_PUSHBUTTON */, 2 /* PBS_HOT */, &br, NULL) == S_OK);
            CHECK(PX(px, 64, 4, 4) != 0 && PX(px, 64, 20, 14) != 0 && PX(px, 64, 0, 0) == 0);
            /* DTBGOPTS: clip rect, omit border, omit content */
            struct { DWORD sz, flags; RECT clip; } opts = { 24, 1 /* DTBG_CLIPRECT */, { 10, 10, 20, 20 } };
            clear(px, 64 * 64, 0);
            CHECK(pDrawBgEx(hbtn, hdib_dc, 1, 1, &br, &opts) == S_OK);
            CHECK(PX(px, 64, 15, 15) != 0 && PX(px, 64, 5, 5) == 0 && PX(px, 64, 25, 15) == 0);
            opts.flags = 4 /* DTBG_OMITBORDER */;
            clear(px, 64 * 64, 0);
            CHECK(pDrawBgEx(hbtn, hdib_dc, 1, 1, &br, &opts) == S_OK);
            CHECK(PX(px, 64, 4, 4) != 0 && PX(px, 64, 20, 14) == PX(px, 64, 4, 4));
            opts.flags = 8 /* DTBG_OMITCONTENT */;
            clear(px, 64 * 64, 0);
            CHECK(pDrawBgEx(hbtn, hdib_dc, 1, 1, &br, &opts) == S_OK);
            CHECK(PX(px, 64, 4, 4) != 0 && PX(px, 64, 20, 14) == 0);
            opts.sz = 4;
            CHECK(pDrawBgEx(hbtn, hdib_dc, 1, 1, &br, &opts) == E_INVALIDARG);
            /* draw across core control classes */
            static const LPCWSTR classes[] = {
                L"EDIT", L"SCROLLBAR", L"PROGRESS", L"TAB", L"HEADER", L"LISTVIEW",
                L"TREEVIEW", L"TRACKBAR", L"TOOLBAR", L"STATUS", L"TOOLTIP", L"WINDOW",
                L"MENU", L"REBAR", L"COMBOBOX"
            };
            for (size_t ci = 0; ci < sizeof classes / sizeof classes[0]; ci++) {
                HANDLE hc = pOpen(NULL, classes[ci]);
                CHECK(hc != NULL);
                if (hc) {
                    clear(px, 64 * 64, 0);
                    MoveToEx(hdib_dc, 7, 11, NULL);
                    CHECK(pDrawBg(hc, hdib_dc, 1, 1, &br, NULL) == S_OK);
                    POINT cp = { 0, 0 };
                    CHECK(GetCurrentPositionEx(hdib_dc, &cp) && cp.x == 7 && cp.y == 11); /* L1: DC pos preserved */
                    CHECK(pCloseTheme(hc) == S_OK);
                }
            }
            /* GetThemePartSize (including DPI scaling) */
            CHECK(pPartSize(hbtn, hdib_dc, 3 /* BP_CHECKBOX */, 1, NULL, 1 /* TS_TRUE */, &sz) == S_OK && sz.cx == 13 && sz.cy == 13);
            CHECK(pPartSize(hbtn, hdib_dc, 2 /* BP_RADIOBUTTON */, 1, NULL, 1, &sz) == S_OK && sz.cx == 13 && sz.cy == 13);
            HANDLE hbtn192 = pOpenDpi(NULL, L"BUTTON", 192);
            CHECK(hbtn192 != NULL && pPartSize(hbtn192, hdib_dc, 3, 1, NULL, 1, &sz) == S_OK && sz.cx == 26 && sz.cy == 26);
            if (hbtn192) CHECK(pCloseTheme(hbtn192) == S_OK);
            HANDLE hsb = pOpen(NULL, L"SCROLLBAR");
            CHECK(hsb != NULL && pPartSize(hsb, hdib_dc, 1 /* SBP_ARROWBTN */, 1, NULL, 1, &sz) == S_OK && sz.cx == 17 && sz.cy == 17);
            CHECK(pPartSize(hbtn, hdib_dc, 1, 1, NULL, 99, &sz) == E_INVALIDARG);
            /* GetThemeBackgroundContentRect */
            RECT bnd = { 0, 0, 100, 30 }, crect = { 0 };
            CHECK(pContent(hbtn, hdib_dc, 1 /* BP_PUSHBUTTON */, 1, &bnd, &crect) == S_OK &&
                  crect.left == 3 && crect.top == 3 && crect.right == 97 && crect.bottom == 27);
            RECT tiny = { 10, 10, 12, 12 };
            CHECK(pContent(hbtn, hdib_dc, 1, 1, &tiny, &crect) == S_OK && crect.left <= crect.right && crect.top <= crect.bottom);
            /* GetThemeColor + E_PROP_ID_UNSUPPORTED */
            COLORREF c1 = 0x123456, c2 = 0x123456;
            CHECK(pColor(hbtn, 1, 1, 3803 /* TMT_TEXTCOLOR */, &c1) == S_OK && c1 == RGB(0, 0, 0));
            CHECK(pColor(hbtn, 1, 4 /* PBS_DISABLED */, 3803, &c2) == S_OK && c2 != c1);
            c1 = 0x654321;
            CHECK(pColor(hbtn, 1, 1, 9999, &c1) == 0x80070490 && c1 == 0x654321);
            /* IsThemeBackgroundPartiallyTransparent */
            CHECK(pTransp(hbtn, 2 /* BP_RADIOBUTTON */, 1) == TRUE);
            CHECK(pTransp(hbtn, 3 /* BP_CHECKBOX */, 1) == TRUE);
            CHECK(pTransp(hsb, 4 /* SBP_LOWERTRACKHORZ */, 1) == FALSE);
            HANDLE htab = pOpen(NULL, L"TAB");
            CHECK(htab != NULL && pTransp(htab, 1 /* TABP_TABITEM */, 1) == TRUE && pTransp(htab, 9 /* TABP_PANE */, 1) == FALSE);
            if (htab) CHECK(pCloseTheme(htab) == S_OK);
            /* GetThemeTextExtent */
            RECT ext = { 0 };
            CHECK(pTextExt(hbtn, hdib_dc, 1, 1, L"Hello", -1, 0, NULL, &ext) == S_OK && ext.right > ext.left && ext.bottom > ext.top);
            /* BeginBufferedAnimation / BufferedPaintRenderAnimation / EndBufferedAnimation */
            struct { DWORD cb, flags; int style; DWORD dur; } ap = { 16, 0, 1 /* BPAS_LINEAR */, 0 };
            RECT ar = { 2, 2, 18, 18 };
            HDC fdc = NULL, tdc = NULL;
            clear(px, 64 * 64, 0);
            HANDLE ha = pBeginAnim(parent, hdib_dc, &ar, 2 /* BPBF_TOPDOWNDIB */, NULL, &ap, &fdc, &tdc);
            CHECK(ha != NULL && fdc != NULL && tdc != NULL);
            if (ha) {
                HBRUSH gb = CreateSolidBrush(RGB(0, 255, 0));
                FillRect(tdc, &ar, gb);
                DeleteObject(gb);
                CHECK(pEndAnim(ha, TRUE) == S_OK);
                CHECK(PX(px, 64, 5, 5) == 0x00FF00);
                CHECK(pEndAnim(ha, TRUE) == E_FAIL); /* already ended */
            }
            ap.dur = 500;
            clear(px, 64 * 64, 0);
            ha = pBeginAnim(parent, hdib_dc, &ar, 2, NULL, &ap, &fdc, &tdc);
            CHECK(ha != NULL && fdc != NULL && tdc != NULL);
            if (ha) {
                HBRUSH rb = CreateSolidBrush(RGB(255, 0, 0)), bb = CreateSolidBrush(RGB(0, 0, 255));
                FillRect(fdc, &ar, rb); FillRect(tdc, &ar, bb);
                DeleteObject(rb); DeleteObject(bb);
                CHECK(pEndAnim(ha, TRUE) == S_OK);
                CHECK(pRenderAnim(parent, hdib_dc) == TRUE);
                CHECK(PX(px, 64, 5, 5) != 0);
                CHECK(pStopAnims(parent) == S_OK);
                CHECK(pRenderAnim(parent, hdib_dc) == FALSE);
            }
            /* M3 regression: BPAS_NONE completes immediately even when dwDuration > 0, and NULL `from` is safe */
            ap.style = 0 /* BPAS_NONE */; ap.dur = 500;
            clear(px, 64 * 64, 0);
            ha = pBeginAnim(parent, hdib_dc, &ar, 2, NULL, &ap, NULL, &tdc);
            CHECK(ha != NULL && tdc != NULL);
            if (ha) {
                HBRUSH yb = CreateSolidBrush(RGB(255, 255, 0));
                FillRect(tdc, &ar, yb);
                DeleteObject(yb);
                CHECK(pEndAnim(ha, TRUE) == S_OK);
                CHECK(PX(px, 64, 5, 5) == 0xFFFF00);
                CHECK(pRenderAnim(parent, hdib_dc) == FALSE);
            }
            /* M1 regression: destroying a window mid-animation cleans up safely */
            HWND anim_w = CreateWindowExW(0, L"UxParent", L"a", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
            CHECK(anim_w != NULL);
            if (anim_w) {
                ap.style = 1 /* BPAS_LINEAR */; ap.dur = 500;
                ha = pBeginAnim(anim_w, hdib_dc, &ar, 2, NULL, &ap, &fdc, &tdc);
                CHECK(ha != NULL);
                if (ha) CHECK(pEndAnim(ha, TRUE) == S_OK);
                DestroyWindow(anim_w);
                CHECK(pRenderAnim(anim_w, hdib_dc) == FALSE);
            }
            /* Windows 11 26100 retains GetWindowTheme after CloseThemeData and returns E_HANDLE on double-close */
            CHECK(pCloseTheme(hbtn) == S_OK && pGetWT(parent) == hbtn && pCloseTheme(hbtn) == E_HANDLE);
            CHECK(pCloseTheme(htv) == S_OK && pGetWT(child) == htv);
            if (hsb) CHECK(pCloseTheme(hsb) == S_OK);
            DeleteDC(hdib_dc); DeleteObject(hbm);
            ReleaseDC(NULL, sdc);
        }
    }
    DestroyWindow(child); DestroyWindow(parent);
}

/* ExtCreateRegion: header validation, rectangle filtering, XFORMs and the 100000-rect build that
 * was quadratic (each rectangle unioned on its own: 7 s, the .NET Region-from-bitmap path) */
static HRGN ecr(const XFORM *xf, DWORD size, DWORD dwSize, DWORD type, DWORD count, const RECT *rects, int n)
{
    static BYTE buf[sizeof(RGNDATAHEADER) + 9 * sizeof(RECT)];
    RGNDATA *d = (RGNDATA *)buf;
    memset(buf, 0, sizeof buf);
    d->rdh.dwSize = dwSize; d->rdh.iType = type; d->rdh.nCount = count; d->rdh.nRgnSize = 0;
    DWORD at = dwSize >= sizeof(RGNDATAHEADER) && dwSize <= sizeof(RGNDATAHEADER) + 16 ? dwSize : sizeof(RGNDATAHEADER);   /* the rectangles follow dwSize */
    memcpy(buf + at, rects, n * sizeof(RECT));
    return ExtCreateRegion(xf, size, d);
}
static BOOL rgn_is(HRGN h, int l, int t, int r, int b, int type)
{
    RECT box;
    return h && GetRgnBox(h, &box) == type && box.left == l && box.top == t && box.right == r && box.bottom == b;
}
static void test_ext_create_region(void)
{
    const RECT one = { 0, 0, 100, 100 };
    const DWORD hs = sizeof(RGNDATAHEADER);
    HRGN h;
    /* NULL data: ERROR_INVALID_PARAMETER */
    SetLastError(0xdeadbeef);
    CHECK(!ExtCreateRegion(NULL, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!ExtCreateRegion(NULL, 1000, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* malformed headers fail without touching the last error */
    SetLastError(0xdeadbeef);
    CHECK(!ecr(NULL, hs + 16, 0, RDH_RECTANGLES, 1, &one, 1) && GetLastError() == 0xdeadbeef);        /* dwSize 0 */
    CHECK(!ecr(NULL, hs + 16, hs - 1, RDH_RECTANGLES, 1, &one, 1) && GetLastError() == 0xdeadbeef);   /* dwSize too small */
    CHECK(!ecr(NULL, hs + 16, hs + 4, RDH_RECTANGLES, 1, &one, 1) && GetLastError() == 0xdeadbeef);   /* a larger dwSize: the rectangle no longer fits */
    CHECK(!ecr(NULL, hs + 16, hs + 17, RDH_RECTANGLES, 0, &one, 0) && GetLastError() == 0xdeadbeef);  /* dwSize past the buffer */
    CHECK(!ecr(NULL, hs + 16, 0xFFFFFFF0, RDH_RECTANGLES, 0, &one, 0) && GetLastError() == 0xdeadbeef);   /* (no wrap in size - dwSize) */
    /* a buffer smaller than the header: ERROR_INVALID_PARAMETER (Wine's clipping.c tests; old Windows left it) */
    CHECK(!ecr(NULL, hs - 1, hs, RDH_RECTANGLES, 0, &one, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!ecr(NULL, 0, hs, RDH_RECTANGLES, 0, &one, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!ecr(NULL, hs + 15, hs, RDH_RECTANGLES, 1, &one, 1) && GetLastError() == 0xdeadbeef);       /* nCount 1 does not fit */
    CHECK(!ecr(NULL, hs + 16, hs, RDH_RECTANGLES, 2, &one, 1) && GetLastError() == 0xdeadbeef);       /* nCount 2 in a buffer of 1 */
    CHECK(!ecr(NULL, hs + 16, hs, RDH_RECTANGLES, 0x10000001, &one, 1) && GetLastError() == 0xdeadbeef);  /* nCount * 16 wraps to 16 */
    CHECK(!ecr(NULL, hs + 16, hs, RDH_RECTANGLES, 0xFFFFFFFF, &one, 1) && GetLastError() == 0xdeadbeef);
    /* nCount 0 with exactly a header: an empty region; a larger buffer is fine too */
    h = ecr(NULL, hs, hs, RDH_RECTANGLES, 0, &one, 0);
    CHECK(rgn_is(h, 0, 0, 0, 0, NULLREGION)); DeleteObject(h);
    h = ecr(NULL, hs + 64, hs, RDH_RECTANGLES, 1, &one, 1);
    CHECK(rgn_is(h, 0, 0, 100, 100, SIMPLEREGION)); DeleteObject(h);
    /* iType is not checked (NT; Wine: "XP doesn't care about the type") */
    h = ecr(NULL, hs + 16, hs, 0, 1, &one, 1);
    CHECK(rgn_is(h, 0, 0, 100, 100, SIMPLEREGION)); DeleteObject(h);
    h = ecr(NULL, hs + 16, hs, 0xFFFFFFFF, 1, &one, 1);
    CHECK(rgn_is(h, 0, 0, 100, 100, SIMPLEREGION)); DeleteObject(h);
    /* a larger dwSize: the rectangles start there */
    h = ecr(NULL, hs + 4 + 16, hs + 4, RDH_RECTANGLES, 1, &one, 1);
    CHECK(rgn_is(h, 0, 0, 100, 100, SIMPLEREGION)); DeleteObject(h);
    h = ecr(NULL, hs + 16 + 16, hs + 16, RDH_RECTANGLES, 1, &one, 1);
    CHECK(rgn_is(h, 0, 0, 100, 100, SIMPLEREGION)); DeleteObject(h);
    /* empty and inverted rectangles are ignored without a transform; overlap merges */
    {
        const RECT r[5] = { { 10, 10, 10, 50 }, { 10, 10, 50, 10 }, { 50, 50, 10, 10 }, { 0, 0, 20, 20 }, { 10, 0, 30, 20 } };
        h = ecr(NULL, hs + 5 * 16, hs, RDH_RECTANGLES, 5, r, 5);
        CHECK(rgn_is(h, 0, 0, 30, 20, SIMPLEREGION));
        CHECK(!PtInRegion(h, 40, 40));
        DeleteObject(h);
        h = ecr(NULL, hs + 3 * 16, hs, RDH_RECTANGLES, 3, r, 3);
        CHECK(rgn_is(h, 0, 0, 0, 0, NULLREGION)); DeleteObject(h);
    }
    /* extreme coordinates survive */
    {
        const RECT r = { INT_MIN, INT_MIN, INT_MAX, INT_MAX };
        h = ecr(NULL, hs + 16, hs, RDH_RECTANGLES, 1, &r, 1);
        CHECK(h && PtInRegion(h, 0, 0) && PtInRegion(h, -1000000000, 1000000000)); DeleteObject(h);
    }
    /* XFORM: scale and translate (Wine's test: 50% and +20,+40) */
    {
        XFORM xf = { 0.5f, 0, 0, 0.5f, 20, 40 };
        h = ecr(&xf, hs + 16, hs, RDH_RECTANGLES, 1, &one, 1);
        CHECK(rgn_is(h, 20, 40, 70, 90, SIMPLEREGION)); DeleteObject(h);
        XFORM mirror = { -1, 0, 0, -2, 0, 0 };   /* a negative scale mirrors, it does not empty the region */
        h = ecr(&mirror, hs + 16, hs, RDH_RECTANGLES, 1, &one, 1);
        CHECK(rgn_is(h, -100, -200, 0, 0, SIMPLEREGION)); DeleteObject(h);
        XFORM zero = { 0, 0, 0, 1, 0, 0 };       /* scaled to nothing: empty */
        h = ecr(&zero, hs + 16, hs, RDH_RECTANGLES, 1, &one, 1);
        CHECK(rgn_is(h, 0, 0, 0, 0, NULLREGION)); DeleteObject(h);
        XFORM huge = { 1e30f, 0, 0, 1e30f, 0, 0 };   /* clamped to the 27-bit space, no overflow */
        h = ecr(&huge, hs + 16, hs, RDH_RECTANGLES, 1, &one, 1);
        CHECK(h && PtInRegion(h, 1000000, 1000000)); DeleteObject(h);
        /* shear: the rectangle becomes a parallelogram (Windows rasterises it like a polygon) */
        XFORM shear = { 1, 1, 0, 1, 0, 0 };      /* y' = x + y */
        h = ecr(&shear, hs + 16, hs, RDH_RECTANGLES, 1, &one, 1);
        {   /* the same parallelogram as a polygon region */
            const POINT pg[4] = { { 0, 0 }, { 100, 100 }, { 100, 200 }, { 0, 100 } };
            HRGN poly = CreatePolygonRgn(pg, 4, WINDING);
            RECT box;
            CHECK(h && EqualRgn(h, poly) && GetRgnBox(h, &box) == COMPLEXREGION && box.left == 0 && box.right == 100 && box.top <= 1 && box.bottom >= 199);
            DeleteObject(poly);
        }
        CHECK(h && PtInRegion(h, 90, 150) && !PtInRegion(h, 10, 150) && !PtInRegion(h, 90, 50));
        DeleteObject(h);
        {   /* sheared regions have no artificial 4M-row cap: 8 parallelograms of 1M rows each succeed cleanly */
            RECT tall[8];
            for (int i = 0; i < 8; i++) SetRect(&tall[i], i * 20, 0, i * 20 + 10, 1000000);
            h = ecr(&shear, hs + 16, hs, RDH_RECTANGLES, 1, tall, 1);
            CHECK(h && PtInRegion(h, 5, 500000)); DeleteObject(h);
            h = ecr(&shear, hs + 8 * 16, hs, RDH_RECTANGLES, 8, tall, 8);
            CHECK(h && PtInRegion(h, 5, 500000) && PtInRegion(h, 145, 500000));
            if (h) DeleteObject(h);
        }
        SetLastError(0xdeadbeef);
        CHECK(!ecr(&xf, hs + 16, hs - 1, RDH_RECTANGLES, 1, &one, 1) && GetLastError() == 0xdeadbeef);   /* validation first */
    }
    /* 100000 rectangles (a 1000x100 checkerboard of 1x1 pixels plus overlapping strips): one pass,
     * GetRegionData round trip */
    {
        const int n = 100000;
        DWORD bytes = sizeof(RGNDATAHEADER) + n * sizeof(RECT);
        RGNDATA *d = (RGNDATA *)malloc(bytes);
        d->rdh.dwSize = sizeof d->rdh; d->rdh.iType = RDH_RECTANGLES; d->rdh.nCount = n; d->rdh.nRgnSize = n * sizeof(RECT);
        SetRectEmpty(&d->rdh.rcBound);
        RECT *r = (RECT *)d->Buffer;
        for (int i = 0; i < n; i++) { int y = i / 500, x = (i % 500) * 2 + (y & 1); SetRect(&r[i], x, y, x + 1, y + 1); }
        LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f);
        QueryPerformanceCounter(&t0);
        h = ExtCreateRegion(NULL, bytes, d);
        QueryPerformanceCounter(&t1);
        double ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
        if (ms >= 200) printf("ExtCreateRegion 100000 rects: %.0f ms\n", ms);
        CHECK(h && ms < 200);
        CHECK(rgn_is(h, 0, 0, 1000, 200, COMPLEXREGION));
        CHECK(PtInRegion(h, 0, 0) && !PtInRegion(h, 1, 0) && PtInRegion(h, 1, 1) && !PtInRegion(h, 0, 1));
        DWORD need = GetRegionData(h, 0, NULL);
        CHECK(need == bytes);
        RGNDATA *o = (RGNDATA *)malloc(need);
        CHECK(GetRegionData(h, need - 1, o) == 0);
        CHECK(GetRegionData(h, need, o) == need && o->rdh.nCount == (DWORD)n && o->rdh.dwSize == sizeof o->rdh && o->rdh.iType == RDH_RECTANGLES);
        HRGN back = ExtCreateRegion(NULL, need, o);
        CHECK(back && EqualRgn(h, back));
        DeleteObject(back);
        /* the same rectangles in reverse order plus 1000 overlapping full-width strips */
        for (int i = 0; i < n / 2; i++) { RECT t = r[i]; r[i] = r[n - 1 - i]; r[n - 1 - i] = t; }
        for (int i = 0; i < 1000; i++) SetRect(&r[i * 100], 0, i % 200, 1000, i % 200 + 1);
        QueryPerformanceCounter(&t0);
        back = ExtCreateRegion(NULL, bytes, d);
        QueryPerformanceCounter(&t1);
        ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
        if (ms >= 200) printf("ExtCreateRegion 100000 overlapping rects: %.0f ms\n", ms);
        CHECK(back && ms < 200);
        CHECK(rgn_is(back, 0, 0, 1000, 200, SIMPLEREGION));   /* every row covered by a strip */
        DeleteObject(back); DeleteObject(h);
        free(o); free(d);
    }
}
static void test_overflow_and_ub_safety(void)
{
    /* C4: 65536x65536 1-bpp bitmap (512 MiB) wraps w * h to 0 on i386 and would OOM-abort (16 GiB) on x64
     * in CreatePatternBrush / CreateDIBPatternBrushPt */
    HBITMAP huge_mono = CreateBitmap(65536, 65536, 1, 1, NULL);
    if (huge_mono) {
        SetLastError(0);
        HBRUSH br = CreatePatternBrush(huge_mono);
        CHECK(!br && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
        if (br) DeleteObject(br);
        DeleteObject(huge_mono);
    }
    struct { BITMAPINFOHEADER h; DWORD pal[2]; BYTE bits[8]; } huge_dib = { 0 };
    huge_dib.h.biSize = sizeof(BITMAPINFOHEADER);
    huge_dib.h.biWidth = 65536;
    huge_dib.h.biHeight = 65536;
    huge_dib.h.biPlanes = 1;
    huge_dib.h.biBitCount = 1;
    SetLastError(0);
    HBRUSH dbr = CreateDIBPatternBrushPt(&huge_dib, DIB_RGB_COLORS);
    CHECK(!dbr && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    if (dbr) DeleteObject(dbr);

    /* C4: row-by-row conversion in CreateBitmap (24-bpp, WORD-aligned rows) and CreateDIBitmap (CBM_INIT, DWORD-aligned rows) */
    BYTE b24_ddb[2 * 6] = {
        0x11, 0x22, 0x33,  0x44, 0x55, 0x66,
        0x77, 0x88, 0x99,  0xAA, 0xBB, 0xCC,
    };
    HBITMAP bm24 = CreateBitmap(2, 2, 1, 24, b24_ddb);
    CHECK(bm24 != NULL);
    if (bm24) {
        HDC mdc = CreateCompatibleDC(NULL);
        /* 24-bpp DDB cannot be selected into or read via GetDIBits on a 32-bpp screen-compatible DC on Windows */
        CHECK(SelectObject(mdc, bm24) == NULL);
        BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 2, -2, 1, 32, BI_RGB } };
        DWORD px[4] = { 0 };
        CHECK(GetDIBits(mdc, bm24, 0, 2, px, &bi, DIB_RGB_COLORS) == 0);
        BYTE raw24[sizeof b24_ddb] = { 0 };
        CHECK(GetBitmapBits(bm24, (LONG)sizeof raw24, raw24) == (LONG)sizeof raw24 &&
              memcmp(raw24, b24_ddb, sizeof b24_ddb) == 0);
        DeleteDC(mdc);
        DeleteObject(bm24);
    }
    /* M1 (361-review): CreateBitmap with bpp == 0 and non-NULL bits must zero-fill rather than copy uninit heap */
    {
        BYTE dummy[64]; memset(dummy, 0xA5, sizeof dummy);
        HBITMAP bm0 = CreateBitmap(4, 4, 1, 0, dummy);
        CHECK(bm0 != NULL);
        if (bm0) {
            HDC mdc = CreateCompatibleDC(NULL);
            HGDIOBJ old = SelectObject(mdc, bm0);
            for (int y = 0; y < 4; y++)
                for (int x = 0; x < 4; x++)
                    CHECK(GetPixel(mdc, x, y) == RGB(0, 0, 0));
            SelectObject(mdc, old);
            DeleteDC(mdc);
            DeleteObject(bm0);
        }
    }
    {
        BYTE b24_dib[2 * 8] = {
            0x11, 0x22, 0x33,  0x44, 0x55, 0x66,  0, 0,
            0x77, 0x88, 0x99,  0xAA, 0xBB, 0xCC,  0, 0,
        };
        HDC sdc = GetDC(NULL);
        HDC dc = CreateCompatibleDC(sdc);
        BITMAPINFOHEADER bih = { 0 };
        bih.biSize = sizeof bih; bih.biWidth = 2; bih.biHeight = -2; bih.biPlanes = 1; bih.biBitCount = 24;
        HBITMAP dib = CreateDIBitmap(sdc, &bih, CBM_INIT, b24_dib, (const BITMAPINFO *)&bih, DIB_RGB_COLORS);
        CHECK(dib != NULL);
        if (dib) {
            HGDIOBJ old = SelectObject(dc, dib);
            CHECK(GetPixel(dc, 0, 0) == RGB(0x33, 0x22, 0x11));
            CHECK(GetPixel(dc, 1, 0) == RGB(0x66, 0x55, 0x44));
            CHECK(GetPixel(dc, 0, 1) == RGB(0x99, 0x88, 0x77));
            CHECK(GetPixel(dc, 1, 1) == RGB(0xCC, 0xBB, 0xAA));
            SelectObject(dc, old);
            DeleteObject(dib);
        }
        DeleteDC(dc);
        ReleaseDC(NULL, sdc);
    }

    /* M5: RoundRect / Arc with INT_MIN and INT_MAX coordinates (no -INT_MIN or signed overflow UB) */
    {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateBitmap(32, 32, 1, 32, NULL);
        HGDIOBJ old = SelectObject(dc, bm);
        CHECK(RoundRect(dc, 0, 0, 20, 20, INT_MIN, INT_MIN));
        CHECK(RoundRect(dc, INT_MIN, INT_MIN, INT_MAX, INT_MAX, 4, 4));
        CHECK(RoundRect(dc, 0, 0, INT_MAX, INT_MAX, 0, 0));
        CHECK(BeginPath(dc) && RoundRect(dc, 2, 2, 12, 12, 0, 0) && EndPath(dc));
        CHECK(Arc(dc, INT_MIN, INT_MIN, INT_MAX, INT_MAX, 0, 0, 10, 10));
        SelectObject(dc, old);
        DeleteObject(bm);
        DeleteDC(dc);
    }
}

/* Topic 390: GetMetaRgn/SetMetaRgn + SaveDC/RestoreDC, GdiSetBatchLimit/GdiGetBatchLimit, GetICMProfileA/W */
static DWORD WINAPI batch_limit_worker(void *p)
{
    DWORD *out = (DWORD *)p;
    out[0] = GdiGetBatchLimit();
    out[1] = GdiSetBatchLimit(3);
    out[2] = GdiGetBatchLimit();
    return 0;
}
static void test_topic_390_gdi(void)
{
    /* 1. GetMetaRgn / SetMetaRgn / GetRandomRgn + SaveDC / RestoreDC + real clipping */
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 100, 100);
    HGDIOBJ old = SelectObject(dc, bm);
    HRGN out = CreateRectRgn(0, 0, 1, 1);
    RECT box;

    CHECK(GetMetaRgn(NULL, out) == -1);
    /* Win11 26100 (windows-26100-{x86_64,i386}.tsv gdi32:clipping:46,291,343):
     * NtGdiGetRandomRgn validates hrgn before checking whether a region is set, so NULL hrgn returns -1. */
    CHECK(GetMetaRgn(dc, NULL) == -1);
    CHECK(SetMetaRgn(NULL) == 0);
    CHECK(GetMetaRgn(dc, out) == 0);
    CHECK(GetRandomRgn(dc, out, 2 /* METARGN */) == 0);
    CHECK(GetRandomRgn(dc, out, 3 /* APIRGN */) == 0);

    int saved0 = SaveDC(dc);
    CHECK(saved0 > 0);
    HRGN r1 = CreateRectRgn(10, 10, 50, 50);
    CHECK(SelectClipRgn(dc, r1) == SIMPLEREGION);
    CHECK(SetMetaRgn(dc) == SIMPLEREGION);
    CHECK(GetClipRgn(dc, out) == 0);   /* SetMetaRgn resets clip region to null */
    CHECK(GetMetaRgn(dc, out) == 1 && GetRgnBox(out, &box) == SIMPLEREGION &&
          box.left == 10 && box.top == 10 && box.right == 50 && box.bottom == 50);
    CHECK(GetRandomRgn(dc, out, 2 /* METARGN */) == 1);
    CHECK(PtVisible(dc, 25, 25) && !PtVisible(dc, 5, 5) && !PtVisible(dc, 60, 60));

    int saved1 = SaveDC(dc);
    CHECK(saved1 > saved0);
    HRGN r2 = CreateRectRgn(30, 30, 80, 80);
    CHECK(SelectClipRgn(dc, r2) == SIMPLEREGION);
    CHECK(GetRandomRgn(dc, out, 3 /* APIRGN */) == 1 && GetRgnBox(out, &box) == SIMPLEREGION &&
          box.left == 30 && box.top == 30 && box.right == 50 && box.bottom == 50);
    CHECK(SetMetaRgn(dc) == SIMPLEREGION);
    CHECK(GetClipRgn(dc, out) == 0);
    CHECK(GetMetaRgn(dc, out) == 1 && GetRgnBox(out, &box) == SIMPLEREGION &&
          box.left == 30 && box.top == 30 && box.right == 50 && box.bottom == 50);
    CHECK(PtVisible(dc, 40, 40) && !PtVisible(dc, 20, 20));

    /* RestoreDC restores prior meta region, then restores no-meta state */
    CHECK(RestoreDC(dc, saved1));
    CHECK(GetMetaRgn(dc, out) == 1 && GetRgnBox(out, &box) == SIMPLEREGION &&
          box.left == 10 && box.top == 10 && box.right == 50 && box.bottom == 50);
    CHECK(RestoreDC(dc, saved0));
    CHECK(GetMetaRgn(dc, out) == 0);
    CHECK(PtVisible(dc, 5, 5));

    DeleteObject(r1); DeleteObject(r2); DeleteObject(out);

    /* 2. GdiSetBatchLimit / GdiGetBatchLimit (per-thread, 0 -> 20, reject > 20) */
    DWORD init_lim = GdiGetBatchLimit();
    CHECK(init_lim == 20);
    CHECK(GdiSetBatchLimit(7) == 20 && GdiGetBatchLimit() == 7);
    CHECK(GdiSetBatchLimit(1) == 7 && GdiGetBatchLimit() == 1);
    CHECK(GdiSetBatchLimit(0) == 1 && GdiGetBatchLimit() == 20);
    SetLastError(0xdeadbeef);
    CHECK(GdiSetBatchLimit(21) == 0 && GetLastError() == ERROR_INVALID_PARAMETER && GdiGetBatchLimit() == 20);
    CHECK(GdiSetBatchLimit(9) == 20 && GdiGetBatchLimit() == 9);
    DWORD t_out[3] = { 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, batch_limit_worker, t_out, 0, NULL);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CloseHandle(th);
    CHECK(t_out[0] == 20 && t_out[1] == 20 && t_out[2] == 3);
    CHECK(GdiGetBatchLimit() == 9);
    GdiSetBatchLimit(0);

    /* 3. GetICMProfileW / GetICMProfileA validation & exact buffer sizing */
    static const WCHAR want_w[] = L"C:\\windows\\system32\\spool\\drivers\\color\\sRGB Color Space Profile.icm";
    static const char  want_a[] = "C:\\windows\\system32\\spool\\drivers\\color\\sRGB Color Space Profile.icm";
    const DWORD need_len = (DWORD)(sizeof(want_a));   /* 69 incl. NUL */
    WCHAR wbuf[128]; char abuf[128];
    DWORD n = 128;

    SetLastError(0xdeadbeef);
    CHECK(!GetICMProfileW(NULL, &n, wbuf) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetICMProfileA(NULL, &n, abuf) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetICMProfileW(dc, NULL, wbuf) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!GetICMProfileA(dc, NULL, abuf) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* Size query with NULL output buffer */
    n = 0; SetLastError(0xdeadbeef);
    CHECK(!GetICMProfileW(dc, &n, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == need_len);
    n = 0; SetLastError(0xdeadbeef);
    CHECK(!GetICMProfileA(dc, &n, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == need_len);

    /* One character short of NUL: fails with ERROR_INSUFFICIENT_BUFFER, leaves buffer intact */
    wbuf[0] = L'Z'; n = need_len - 1; SetLastError(0xdeadbeef);
    CHECK(!GetICMProfileW(dc, &n, wbuf) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == need_len && wbuf[0] == L'Z');
    abuf[0] = 'Z'; n = need_len - 1; SetLastError(0xdeadbeef);
    CHECK(!GetICMProfileA(dc, &n, abuf) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == need_len && abuf[0] == 'Z');

    /* Exact fit */
    memset(wbuf, 0xCC, sizeof wbuf); n = need_len;
    CHECK(GetICMProfileW(dc, &n, wbuf) && n == need_len && !wcscmp(wbuf, want_w));
    memset(abuf, 0xCC, sizeof abuf); n = need_len;
    CHECK(GetICMProfileA(dc, &n, abuf) && n == need_len && !strcmp(abuf, want_a));

    /* Larger buffer */
    n = 128;
    CHECK(GetICMProfileW(dc, &n, wbuf) && n == need_len && !wcscmp(wbuf, want_w));
    n = 128;
    CHECK(GetICMProfileA(dc, &n, abuf) && n == need_len && !strcmp(abuf, want_a));

    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
}

/* rev-821: on 8/16/24 bpp only the reach rectangle of a drawing is converted: wide lines, Rectangle, Ellipse and
 * DrawFocusRect still draw all of what they reach, nothing outside it changes */
/* Arc/Chord/Pie with an empty bounding box draw nothing (Windows, Wine gdi32:dc/path); GetBoundsRect keeps DCB_SET
 * when a smaller bitmap clips the accumulated bounds to an inverted rectangle (Wine gdi32:dc test_boundsrect) */
static void test_empty_arc_bounds(void)
{
    HDC dc; HBITMAP bm;
    DWORD *p = dib(&dc, &bm, 16, 16, TRUE);
    if (!p) { CHECK(0); return; }
    clear(p, 16 * 16, 0xFFFFFF);
    SelectObject(dc, GetStockObject(BLACK_PEN)); SelectObject(dc, GetStockObject(BLACK_BRUSH));
    CHECK(Arc(dc, 2, 8, 12, 8, 0, 0, 0, 0));
    CHECK(Chord(dc, 8, 2, 8, 12, 0, 0, 0, 0));
    CHECK(Pie(dc, 2, 8, 12, 8, 0, 0, 0, 0));
    int dirty = 0;
    for (int i = 0; i < 16 * 16; i++) dirty += (p[i] & 0xFFFFFF) != 0xFFFFFF;
    CHECK(dirty == 0);
    CHECK(Arc(dc, 2, 2, 12, 12, 0, 0, 0, 0));   /* a real box still draws */
    dirty = 0;
    for (int i = 0; i < 16 * 16; i++) dirty += (p[i] & 0xFFFFFF) != 0xFFFFFF;
    CHECK(dirty > 0);

    RECT set = { 10, 12, 14, 15 }, got;
    SetBoundsRect(dc, &set, DCB_SET);
    HBITMAP one = CreateCompatibleBitmap(dc, 1, 1);
    HGDIOBJ old = SelectObject(dc, one);
    CHECK(GetBoundsRect(dc, &got, 0) == DCB_SET);
    CHECK(got.left == 10 && got.top == 12 && got.right == 1 && got.bottom == 1);
    SelectObject(dc, old);
    DeleteObject(one);
    DeleteDC(dc); DeleteObject(bm);
}

static void test_lowbpp_shapes(void)
{
    static const WORD depths[] = { 8, 16, 24 };
    for (int d = 0; d < 3; d++) {
        struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } bi = { { sizeof(BITMAPINFOHEADER), 64, -64, 1, depths[d], BI_RGB } };
        for (int i = 0; i < 256; i++) bi.pal[i] = (RGBQUAD){ (BYTE)i, (BYTE)i, (BYTE)i, 0 };   /* gray: index i ^ 0xFF inverts */
        if (depths[d] == 8) bi.h.biClrUsed = 256;
        void *bits = NULL;
        HBITMAP bm = CreateDIBSection(NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
        HDC dc = CreateCompatibleDC(NULL);
        CHECK(bm && bits && dc);
        if (!bm || !dc) { if (bm) DeleteObject(bm); if (dc) DeleteDC(dc); continue; }
        HGDIOBJ obm = SelectObject(dc, bm);
        RECT all = { 0, 0, 64, 64 };
        FillRect(dc, &all, (HBRUSH)GetStockObject(WHITE_BRUSH));
#define DARK(x, y) (GetRValue(GetPixel(dc, x, y)) < 0x80)
        HPEN wide = CreatePen(PS_SOLID, 7, RGB(0, 0, 0));
        HGDIOBJ op = SelectObject(dc, wide);
        MoveToEx(dc, 10, 10, NULL); LineTo(dc, 50, 10);
        CHECK(DARK(30, 7) && DARK(30, 10) && DARK(30, 13) && !DARK(30, 16));   /* the full 7 px width */
        SelectObject(dc, op); DeleteObject(wide);
        Rectangle(dc, 5, 30, 25, 50);
        CHECK(DARK(5, 40) && DARK(24, 40) && DARK(15, 30) && DARK(15, 49) && !DARK(15, 40) && !DARK(25, 40));
        Ellipse(dc, 35, 30, 59, 54);
        CHECK(!DARK(47, 42) && (DARK(35, 42) || DARK(36, 42)) && (DARK(57, 42) || DARK(58, 42)) && !DARK(34, 42));
        RECT fr = { 30, 56, 50, 62 };
        DrawFocusRect(dc, &fr);
        int dots = 0;
        for (int x = 30; x < 50; x++) dots += DARK(x, 56) + DARK(x, 61);
        CHECK(dots >= 10 && !DARK(40, 58) && !DARK(29, 56) && !DARK(50, 61));
        CHECK(!DARK(63, 0) && !DARK(0, 63) && !DARK(63, 63) && !DARK(0, 20));   /* far away: untouched */
#undef DARK
        SelectObject(dc, obm); DeleteObject(bm); DeleteDC(dc);
    }
}

int main(void)
{
    test_ext_create_region();
    test_lowbpp_shapes();
    test_empty_arc_bounds();
    /* stock objects */
    HGDIOBJ wb = GetStockObject(WHITE_BRUSH);
    CHECK(wb && GetObjectType(wb) == OBJ_BRUSH && GetObjectType(GetStockObject(BLACK_PEN)) == OBJ_PEN && GetObjectType(GetStockObject(SYSTEM_FONT)) == OBJ_FONT);
    CHECK(DeleteObject(wb) && GetObjectType(wb) == OBJ_BRUSH);   /* stock objects survive DeleteObject */
    LOGBRUSH lb; CHECK(GetObjectW(wb, sizeof lb, &lb) == sizeof lb && lb.lbColor == RGB(255, 255, 255));

    HDC dc; HBITMAP bm;
    DWORD *p = dib(&dc, &bm, 64, 64, TRUE);
    CHECK(p && dc && GetObjectType(dc) == OBJ_MEMDC);
    DIBSECTION ds; CHECK(GetObjectW(bm, sizeof ds, &ds) == sizeof ds && ds.dsBm.bmWidth == 64 && ds.dsBmih.biBitCount == 32 && ds.dsBm.bmBits == p);

    /* fills */
    HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
    RECT r = { 0, 0, 64, 64 };
    CHECK(FillRect(dc, &r, (HBRUSH)GetStockObject(WHITE_BRUSH)));
    RECT r2 = { 2, 2, 6, 6 };
    FillRect(dc, &r2, red);
    CHECK(PX(p, 64, 2, 2) == 0xFF0000 && PX(p, 64, 5, 5) == 0xFF0000 && PX(p, 64, 6, 6) == 0xFFFFFF);   /* right/bottom excluded */
    CHECK(GetPixel(dc, 3, 3) == RGB(255, 0, 0) && SetPixel(dc, 1, 1, RGB(0, 0, 255)) == RGB(0, 0, 255) && PX(p, 64, 1, 1) == 0x0000FF);

    /* Rectangle: pen outline on l..r-1, brush inside */
    clear(p, 64 * 64, 0xFFFFFF);
    SelectObject(dc, GetStockObject(BLACK_PEN)); SelectObject(dc, red);
    CHECK(Rectangle(dc, 10, 10, 20, 20));
    CHECK(PX(p, 64, 10, 10) == 0 && PX(p, 64, 19, 19) == 0 && PX(p, 64, 15, 15) == 0xFF0000 && PX(p, 64, 20, 20) == 0xFFFFFF && PX(p, 64, 15, 10) == 0);
    /* lines leave out their end point */
    clear(p, 64 * 64, 0xFFFFFF);
    MoveToEx(dc, 0, 30, NULL); LineTo(dc, 10, 30);
    CHECK(PX(p, 64, 0, 30) == 0 && PX(p, 64, 9, 30) == 0 && PX(p, 64, 10, 30) == 0xFFFFFF);
    POINT cp; CHECK(GetCurrentPositionEx(dc, &cp) && cp.x == 10 && cp.y == 30);
    /* XOR twice restores */
    SetROP2(dc, R2_XORPEN);
    HPEN wp = CreatePen(PS_SOLID, 1, RGB(255, 255, 255));
    SelectObject(dc, wp);
    MoveToEx(dc, 0, 31, NULL); LineTo(dc, 10, 31);
    CHECK(PX(p, 64, 5, 31) == 0);
    MoveToEx(dc, 0, 31, NULL); LineTo(dc, 10, 31);
    CHECK(PX(p, 64, 5, 31) == 0xFFFFFF);
    SetROP2(dc, R2_COPYPEN);
    /* a wide pen */
    HPEN thick = CreatePen(PS_SOLID, 5, RGB(0, 128, 0));
    SelectObject(dc, thick);
    MoveToEx(dc, 5, 45, NULL); LineTo(dc, 40, 45);
    CHECK(PX(p, 64, 20, 43) == 0x008000 && PX(p, 64, 20, 47) == 0x008000 && PX(p, 64, 20, 49) == 0xFFFFFF);
    /* dashed cosmetic pen: gaps */
    clear(p, 64 * 64, 0xFFFFFF);
    HPEN dash = CreatePen(PS_DOT, 1, RGB(0, 0, 0));
    SelectObject(dc, dash); SetBkMode(dc, TRANSPARENT);
    MoveToEx(dc, 0, 5, NULL); LineTo(dc, 20, 5);
    CHECK(PX(p, 64, 0, 5) == 0 && PX(p, 64, 3, 5) == 0xFFFFFF && PX(p, 64, 6, 5) == 0);
    SetBkMode(dc, OPAQUE);
    SelectObject(dc, GetStockObject(BLACK_PEN));

    /* ellipse and polygon fills */
    clear(p, 64 * 64, 0xFFFFFF);
    SelectObject(dc, GetStockObject(NULL_PEN));
    CHECK(Ellipse(dc, 0, 0, 21, 21));
    CHECK(PX(p, 64, 10, 10) == 0xFF0000 && PX(p, 64, 0, 0) == 0xFFFFFF && PX(p, 64, 1, 10) == 0xFF0000);
    POINT tri[3] = { { 30, 0 }, { 60, 0 }, { 30, 30 } };
    CHECK(Polygon(dc, tri, 3));
    CHECK(PX(p, 64, 32, 2) == 0xFF0000 && PX(p, 64, 58, 28) == 0xFFFFFF);

    /* blits between DIBs and ROPs */
    HDC dc2; HBITMAP bm2; DWORD *q = dib(&dc2, &bm2, 16, 16, TRUE);
    clear(q, 256, 0x00123456);
    clear(p, 64 * 64, 0);
    CHECK(BitBlt(dc, 4, 4, 8, 8, dc2, 0, 0, SRCCOPY));
    CHECK(PX(p, 64, 4, 4) == 0x123456 && PX(p, 64, 11, 11) == 0x123456 && PX(p, 64, 12, 12) == 0);
    CHECK(BitBlt(dc, 4, 4, 8, 8, dc2, 0, 0, SRCINVERT) && PX(p, 64, 5, 5) == 0);
    CHECK(PatBlt(dc, 0, 0, 4, 4, DSTINVERT) && PX(p, 64, 1, 1) == 0xFFFFFF);
    CHECK(PatBlt(dc, 0, 0, 4, 4, BLACKNESS) && PX(p, 64, 1, 1) == 0);
    SelectObject(dc, red);
    CHECK(PatBlt(dc, 0, 0, 4, 4, PATCOPY) && PX(p, 64, 2, 2) == 0xFF0000);
    /* StretchBlt doubles */
    q[0] = 0x0000FF; q[1] = 0x00FF00; q[16] = 0xFF0000; q[17] = 0xFFFFFF;
    CHECK(StretchBlt(dc, 20, 20, 4, 4, dc2, 0, 0, 2, 2, SRCCOPY));
    CHECK(PX(p, 64, 20, 20) == 0x0000FF && PX(p, 64, 21, 21) == 0x0000FF && PX(p, 64, 22, 20) == 0x00FF00 && PX(p, 64, 20, 22) == 0xFF0000 && PX(p, 64, 23, 23) == 0xFFFFFF);
    /* mirrored */
    CHECK(StretchBlt(dc, 30, 20, 2, 1, dc2, 1, 0, -2, 1, SRCCOPY) && PX(p, 64, 30, 20) == 0x00FF00 && PX(p, 64, 31, 20) == 0x0000FF);

    /* monochrome to colour: 0 bits take the text colour, 1 bits the background colour */
    static const BYTE mono_bits[16] = { 0xF0, 0, 0xF0, 0, 0xF0, 0, 0xF0, 0, 0xF0, 0, 0xF0, 0, 0xF0, 0, 0xF0, 0 };
    HBITMAP mono = CreateBitmap(8, 8, 1, 1, mono_bits);
    HDC mdc = CreateCompatibleDC(dc);
    SelectObject(mdc, mono);
    SetTextColor(dc, RGB(255, 0, 0)); SetBkColor(dc, RGB(0, 255, 0));
    CHECK(BitBlt(dc, 40, 0, 8, 8, mdc, 0, 0, SRCCOPY));
    CHECK(PX(p, 64, 40, 0) == 0x00FF00 && PX(p, 64, 44, 0) == 0xFF0000);
    /* colour to monochrome: the source background colour becomes white */
    HBITMAP mono2 = CreateCompatibleBitmap(mdc, 8, 8);
    HDC mdc2 = CreateCompatibleDC(NULL);
    SelectObject(mdc2, mono2);
    clear(q, 256, 0x000000); q[0] = 0x00FFFF00;
    SetBkColor(dc2, RGB(255, 255, 0));   /* the pixel 0x00FFFF00 */
    CHECK(BitBlt(mdc2, 0, 0, 8, 8, dc2, 0, 0, SRCCOPY));
    CHECK(GetPixel(mdc2, 0, 0) == RGB(255, 255, 255) && GetPixel(mdc2, 1, 0) == 0);
    BITMAP bmo; CHECK(GetObjectW(mono2, sizeof bmo, &bmo) == sizeof bmo && bmo.bmBitsPixel == 1);

    /* bottom-up DIB sources */
    DWORD src[4] = { 0x111111, 0x222222, 0x333333, 0x444444 };   /* bottom row first */
    BITMAPINFO bi = { 0 }; bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 2; bi.bmiHeader.biHeight = 2; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    CHECK(StretchDIBits(dc, 50, 50, 2, 2, 0, 0, 2, 2, src, &bi, DIB_RGB_COLORS, SRCCOPY) == 2);
    CHECK(PX(p, 64, 50, 50) == 0x333333 && PX(p, 64, 50, 51) == 0x111111);
    CHECK(SetDIBitsToDevice(dc, 54, 50, 2, 2, 0, 0, 0, 2, src, &bi, DIB_RGB_COLORS) == 2 && PX(p, 64, 55, 50) == 0x444444 && PX(p, 64, 55, 51) == 0x222222);
    /* GetDIBits from a display-compatible bitmap */
    HBITMAP ddb = CreateCompatibleBitmap(dc, 4, 4);
    HDC ddc = CreateCompatibleDC(dc); HGDIOBJ old = SelectObject(ddc, ddb);
    RECT four = { 0, 0, 4, 4 }; FillRect(ddc, &four, red);
    SelectObject(ddc, old);
    BITMAPINFO gi = { 0 }; gi.bmiHeader.biSize = sizeof gi.bmiHeader;
    CHECK(GetDIBits(dc, ddb, 0, 0, NULL, &gi, DIB_RGB_COLORS) && gi.bmiHeader.biWidth == 4 && gi.bmiHeader.biHeight == 4 && gi.bmiHeader.biBitCount == 32);
    DWORD got[16] = { 0 };
    gi.bmiHeader.biHeight = -4; gi.bmiHeader.biCompression = BI_RGB;
    CHECK(GetDIBits(dc, ddb, 0, 4, got, &gi, DIB_RGB_COLORS) == 4 && (got[5] & 0xFFFFFF) == 0xFF0000);

    /* regions */
    HRGN a = CreateRectRgn(0, 0, 10, 10), b = CreateRectRgn(5, 5, 15, 15), c = CreateRectRgn(0, 0, 0, 0);
    CHECK(CombineRgn(c, a, b, RGN_OR) == COMPLEXREGION && PtInRegion(c, 12, 12) && !PtInRegion(c, 12, 2));
    CHECK(CombineRgn(c, a, b, RGN_AND) == SIMPLEREGION);
    RECT box; CHECK(GetRgnBox(c, &box) == SIMPLEREGION && box.left == 5 && box.right == 10);
    CHECK(CombineRgn(c, a, b, RGN_DIFF) == COMPLEXREGION && !PtInRegion(c, 7, 7) && PtInRegion(c, 2, 2));
    CHECK(CombineRgn(c, a, b, RGN_XOR) == COMPLEXREGION && !PtInRegion(c, 7, 7) && PtInRegion(c, 12, 12));
    HRGN e = CreateEllipticRgn(0, 0, 20, 20);
    CHECK(PtInRegion(e, 10, 10) && !PtInRegion(e, 0, 0));
    DWORD rd = GetRegionData(c, 0, NULL);
    CHECK(rd > sizeof(RGNDATAHEADER));
    CHECK(EqualRgn(a, a) && !EqualRgn(a, b));
    /* clipping */
    clear(p, 64 * 64, 0);
    CHECK(SelectClipRgn(dc, a) == SIMPLEREGION);
    FillRect(dc, &r, (HBRUSH)GetStockObject(WHITE_BRUSH));
    CHECK(PX(p, 64, 5, 5) == 0xFFFFFF && PX(p, 64, 12, 12) == 0);
    CHECK(GetClipBox(dc, &box) == SIMPLEREGION && box.right == 10);
    CHECK(ExcludeClipRect(dc, 0, 0, 5, 5) == COMPLEXREGION);
    clear(p, 64 * 64, 0);
    FillRect(dc, &r, (HBRUSH)GetStockObject(WHITE_BRUSH));
    CHECK(PX(p, 64, 2, 2) == 0 && PX(p, 64, 7, 7) == 0xFFFFFF);
    SelectClipRgn(dc, NULL);
    CHECK(GetClipBox(dc, &box) == SIMPLEREGION && box.right == 64);

    /* SaveDC/RestoreDC */
    SetTextColor(dc, RGB(1, 2, 3));
    HGDIOBJ pen_before = GetCurrentObject(dc, OBJ_PEN);
    int saved = SaveDC(dc);
    SetTextColor(dc, RGB(9, 9, 9)); SelectObject(dc, thick);
    CHECK(RestoreDC(dc, saved) && GetTextColor(dc) == RGB(1, 2, 3) && GetCurrentObject(dc, OBJ_PEN) == pen_before && pen_before != thick);

    /* mapping modes and world transforms */
    clear(p, 64 * 64, 0);
    SetMapMode(dc, MM_ANISOTROPIC); SetWindowExtEx(dc, 100, 100, NULL); SetViewportExtEx(dc, 50, 50, NULL);
    RECT big = { 0, 0, 40, 40 };
    FillRect(dc, &big, (HBRUSH)GetStockObject(WHITE_BRUSH));
    CHECK(PX(p, 64, 19, 19) == 0xFFFFFF && PX(p, 64, 20, 20) == 0);
    POINT lp = { 100, 100 }; CHECK(LPtoDP(dc, &lp, 1) && lp.x == 50 && lp.y == 50);
    SetMapMode(dc, MM_TEXT);
    CHECK(SetGraphicsMode(dc, GM_ADVANCED));
    XFORM xf = { 1, 0, 0, 1, 30, 0 };
    CHECK(SetWorldTransform(dc, &xf));
    clear(p, 64 * 64, 0);
    RECT sm = { 0, 0, 4, 4 }; FillRect(dc, &sm, (HBRUSH)GetStockObject(WHITE_BRUSH));
    CHECK(PX(p, 64, 31, 1) == 0xFFFFFF && PX(p, 64, 1, 1) == 0);
    CHECK(ModifyWorldTransform(dc, NULL, MWT_IDENTITY) && SetGraphicsMode(dc, GM_COMPATIBLE));

    /* paths */
    clear(p, 64 * 64, 0);
    CHECK(BeginPath(dc) && Rectangle(dc, 10, 10, 30, 30) && EndPath(dc));
    CHECK(GetPath(dc, NULL, NULL, 0) == 4);
    SelectObject(dc, red);
    CHECK(FillPath(dc));
    CHECK(PX(p, 64, 15, 15) == 0xFF0000 && PX(p, 64, 35, 35) == 0);
    CHECK(BeginPath(dc) && Ellipse(dc, 0, 0, 20, 20) && EndPath(dc));
    HRGN pr = PathToRegion(dc);
    CHECK(pr && PtInRegion(pr, 10, 10) && !PtInRegion(pr, 1, 1));

    /* alpha blending and transparency */
    clear(p, 64 * 64, 0);
    clear(q, 256, 0xFFFFFF);
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
    CHECK(AlphaBlend(dc, 0, 0, 4, 4, dc2, 0, 0, 4, 4, bf));
    DWORD v = PX(p, 64, 1, 1);
    CHECK((v & 0xFF) >= 0x7E && (v & 0xFF) <= 0x81);
    q[0] = 0x00FF00FF;   /* the key colour */
    clear(p, 64 * 64, 0);
    CHECK(TransparentBlt(dc, 0, 0, 2, 1, dc2, 0, 0, 2, 1, RGB(255, 0, 255)));
    CHECK(PX(p, 64, 0, 0) == 0 && PX(p, 64, 1, 0) == 0xFFFFFF);
    /* GradientFill (it was unresolved): rectangles left to right / top to bottom, triangles; alpha lands too */
    {
        TRIVERTEX tv[3] = { { 0, 0, 0x0000, 0x0000, 0xff00, 0x8000 }, { 10, 4, 0xff00, 0x0000, 0x0000, 0xff00 }, { 0, 20, 0, 0xff00, 0, 0 } };
        GRADIENT_RECT gr = { 0, 1 };
        clear(p, 64 * 64, 0x123456);
        CHECK(GradientFill(dc, tv, 2, &gr, 1, GRADIENT_FILL_RECT_H));
        CHECK(PX(p, 64, 0, 0) == 0x0000FF && (p[0] >> 24) == 0x80);                 /* the left vertex's colour and alpha */
        CHECK(PX(p, 64, 5, 2) == 0x7F007F && PX(p, 64, 9, 3) == 0xE50019);           /* (x - left) / width of the way */
        CHECK(PX(p, 64, 10, 0) == 0x123456 && PX(p, 64, 0, 4) == 0x123456);          /* right and bottom edges excluded */
        GRADIENT_RECT back = { 1, 0 };                                                 /* the vertices the other way round */
        clear(p, 64 * 64, 0);
        CHECK(GradientFill(dc, tv, 2, &back, 1, GRADIENT_FILL_RECT_H) && PX(p, 64, 0, 0) == 0x0000FF && PX(p, 64, 9, 0) == 0xE50019);
        clear(p, 64 * 64, 0);
        CHECK(GradientFill(dc, tv, 2, &gr, 1, GRADIENT_FILL_RECT_V));
        CHECK(PX(p, 64, 3, 0) == 0x0000FF && PX(p, 64, 3, 2) == 0x7F007F && PX(p, 64, 3, 4) == 0);
        GRADIENT_TRIANGLE gt = { 0, 1, 2 };
        clear(p, 64 * 64, 0x123456);
        CHECK(GradientFill(dc, tv, 3, &gt, 1, GRADIENT_FILL_TRIANGLE));
        CHECK((PX(p, 64, 1, 2) & 0xFF) > 0xC0);                                      /* next to the blue vertex: mostly blue */
        CHECK(PX(p, 64, 1, 10) != 0x123456 && PX(p, 64, 9, 15) == 0x123456);          /* inside / outside */
        DWORD c = PX(p, 64, 2, 8);                                                     /* green grows towards (0,20) */
        CHECK(((c >> 8) & 0xFF) > 0x40 && ((c >> 8) & 0xFF) < 0xC0);
        /* errors: an unknown mode, a vertex index past the end */
        SetLastError(0xdeadbeef);
        CHECK(!GradientFill(dc, tv, 2, &gr, 1, 3) && GetLastError() == ERROR_INVALID_PARAMETER);
        GRADIENT_RECT bad = { 0, 2 };
        clear(p, 64 * 64, 0);
        CHECK(!GradientFill(dc, tv, 2, &bad, 1, GRADIENT_FILL_RECT_H) && PX(p, 64, 0, 0) == 0);
        /* no meshes: FALSE with ERROR_INVALID_PARAMETER, as Windows (Wine's gdi32 test_GdiGradientFill,
         * which passes on Windows; this check expected TRUE before topic 87 reconciled the two) */
        SetLastError(0xdeadbeef);
        CHECK(!GradientFill(dc, tv, 2, &gr, 0, GRADIENT_FILL_RECT_H) && GetLastError() == ERROR_INVALID_PARAMETER && PX(p, 64, 0, 0) == 0);
        CHECK(!GradientFill(NULL, tv, 2, &gr, 1, GRADIENT_FILL_RECT_H));
        /* clipping: only the clip region */
        HRGN cr = CreateRectRgn(0, 0, 3, 3);
        SelectClipRgn(dc, cr);
        clear(p, 64 * 64, 0);
        CHECK(GradientFill(dc, tv, 2, &gr, 1, GRADIENT_FILL_RECT_H) && PX(p, 64, 2, 2) != 0 && PX(p, 64, 5, 2) == 0);
        SelectClipRgn(dc, NULL);
        DeleteObject(cr);
        /* bug: the loops ran over the whole shape, not its visible part: a huge rectangle on this 64x64 DIB took
         * seconds (0..2e9 never finished), extreme coordinates overflowed int */
        TRIVERTEX big[3] = { { -2000000000, -2000000000, 0, 0, 0, 0 }, { 2000000000, 2000000000, 0xff00, 0xff00, 0xff00, 0 },
                             { 2000000000, -2000000000, 0, 0, 0xff00, 0 } };
        clear(p, 64 * 64, 0x123456);
        DWORD t0 = GetTickCount();
        CHECK(GradientFill(dc, big, 2, &gr, 1, GRADIENT_FILL_RECT_H));
        CHECK(GradientFill(dc, big, 2, &gr, 1, GRADIENT_FILL_RECT_V));
        CHECK(PX(p, 64, 0, 0) == 0x7F7F7F && PX(p, 64, 63, 63) == 0x7F7F7F);      /* the middle of the gradient */
        TRIVERTEX huge[2] = { { 0, 0, 0, 0, 0xff00, 0 }, { 2000000000, 2000000000, 0xff00, 0, 0, 0 } };
        clear(p, 64 * 64, 0);
        CHECK(GradientFill(dc, huge, 2, &gr, 1, GRADIENT_FILL_RECT_H) && PX(p, 64, 0, 0) == 0x0000FF && PX(p, 64, 63, 63) >= 0x0000FE && PX(p, 64, 63, 63) <= 0x0000FF);
        TRIVERTEX ext[2] = { { LONG_MIN, LONG_MIN, 0, 0, 0, 0 }, { LONG_MAX, LONG_MAX, 0xff00, 0xff00, 0xff00, 0 } };
        CHECK(GradientFill(dc, ext, 2, &gr, 1, GRADIENT_FILL_RECT_H));
        CHECK(GradientFill(dc, big, 3, &gt, 1, GRADIENT_FILL_TRIANGLE));
        DWORD dt = GetTickCount() - t0;
        CHECK(dt < 200);
        if (dt >= 200) printf("GradientFill on huge shapes: %lu ms\n", (unsigned long)dt);
        /* bug: nmesh * 2 wrapped in 32 bits (0x80000000 * 2 = 0) and validated nothing */
        GRADIENT_RECT bad2[1] = { { 0, 5 } };
        SetLastError(0xdeadbeef);
        CHECK(!GradientFill(dc, tv, 2, bad2, 0x80000000u, GRADIENT_FILL_RECT_H) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* MaskBlt: the source where the mask is 1, the destination where it is 0. Regression: the mask
     * offset (mx, my) was ignored, so image-list strips used the first image's mask for all */
    {
        BYTE mbits[2 * 8] = { 0 };   /* 16x8, word-aligned rows: left 8 columns 0, right 8 columns 1 */
        for (int y = 0; y < 8; y++) mbits[y * 2 + 1] = 0xFF;
        HBITMAP mk = CreateBitmap(16, 8, 1, 1, mbits);
        clear(q, 256, 0x00FF00);
        clear(p, 64 * 64, 0x0000FF);
        CHECK(MaskBlt(dc, 0, 0, 4, 4, dc2, 0, 0, mk, 8, 0, MAKEROP4(SRCCOPY, 0x00AA0029)));
        CHECK(PX(p, 64, 1, 1) == 0x00FF00);   /* the mask from column 8: 1, so the source */
        clear(p, 64 * 64, 0x0000FF);
        CHECK(MaskBlt(dc, 0, 0, 4, 4, dc2, 0, 0, mk, 0, 0, MAKEROP4(SRCCOPY, 0x00AA0029)));
        CHECK(PX(p, 64, 1, 1) == 0x0000FF);   /* column 0: 0, so the destination stays */
        DeleteObject(mk);
    }

    /* text */
    HFONT f = CreateFontW(-20, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Arial");
    CHECK(f && GetObjectType(f) == OBJ_FONT);
    SelectObject(dc, f);
    TEXTMETRICW tm;
    CHECK(GetTextMetricsW(dc, &tm) && tm.tmHeight >= 20 && tm.tmAscent > tm.tmDescent && tm.tmAveCharWidth > 0 && (tm.tmPitchAndFamily & TMPF_TRUETYPE));
    WCHAR face[64]; CHECK(GetTextFaceW(dc, 64, face) && !wcscmp(face, L"Arial"));
    SIZE sz; CHECK(GetTextExtentPoint32W(dc, L"Hello", 5, &sz) && sz.cx > 20 && sz.cy == tm.tmHeight);
    int wi = 0, ww = 0; CHECK(GetCharWidth32W(dc, 'i', 'i', &wi) && GetCharWidth32W(dc, 'W', 'W', &ww) && wi < ww);
    int fit = 0, dxs[5]; SIZE fs;
    CHECK(GetTextExtentExPointW(dc, L"Hello", 5, sz.cx / 2, &fit, dxs, &fs) && fit > 0 && fit < 5 && dxs[4] == sz.cx);
    clear(p, 64 * 64, 0xFFFFFF);
    SetTextColor(dc, RGB(0, 0, 0)); SetBkMode(dc, TRANSPARENT);
    CHECK(TextOutW(dc, 2, 2, L"Wg", 2));
    int dark = 0;
    for (int y = 0; y < 30; y++) for (int x = 0; x < 40; x++) if ((PX(p, 64, x, y) & 0xFF) < 0x80) dark++;
    CHECK(dark > 20);
    SetBkColor(dc, RGB(0, 0, 255));
    RECT op = { 40, 40, 60, 60 };
    CHECK(ExtTextOutW(dc, 40, 40, ETO_OPAQUE, &op, L"", 0, NULL) && PX(p, 64, 59, 59) == 0x0000FF);
    RECT calc = { 0, 0, 200, 0 };
    CHECK(DrawTextW(dc, L"one", -1, &calc, DT_CALCRECT) == tm.tmHeight && calc.right > 0);
    calc.right = 200; calc.bottom = 0;
    CHECK(DrawTextW(dc, L"one\ntwo", -1, &calc, DT_CALCRECT) == 2 * tm.tmHeight);
    GLYPHMETRICS gm; MAT2 mat = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } };
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_METRICS, &gm, 0, NULL, &mat) != GDI_ERROR && gm.gmCellIncX > 0 && gm.gmBlackBoxY > 5);
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_GRAY8_BITMAP, &gm, 0, NULL, &mat) > 0 && GetGlyphOutlineW(dc, 'A', GGO_NATIVE, &gm, 0, NULL, &mat) > 16);
    UINT otm = GetOutlineTextMetricsW(dc, 0, NULL);
    CHECK(otm > sizeof(OUTLINETEXTMETRICW));
    OUTLINETEXTMETRICW *o = (OUTLINETEXTMETRICW *)malloc(otm);
    CHECK(GetOutlineTextMetricsW(dc, otm, o) == otm && o->otmEMSquare > 0 && o->otmTextMetrics.tmHeight == tm.tmHeight);
    free(o);
    CHECK(GetFontData(dc, 0x656D616E /* 'name' */, 0, NULL, 0) != GDI_ERROR);
    LOGFONTW lf = { 0 }; lf.lfCharSet = DEFAULT_CHARSET;
    EnumFontFamiliesExW(dc, &lf, (FONTENUMPROCW)font_cb, 0, 0);
    CHECK(fonts_seen > 0);

    /* system colours */
    CHECK(GetSysColor(COLOR_WINDOW) == RGB(255, 255, 255) && GetSysColor(COLOR_BTNFACE) == RGB(240, 240, 240));
    HBRUSH sb = GetSysColorBrush(COLOR_WINDOW);
    CHECK(GetObjectType(sb) == OBJ_BRUSH && GetObjectW(sb, sizeof lb, &lb) && lb.lbColor == RGB(255, 255, 255));

    /* window DCs: the class background, then drawing that GetPixel reads back */
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = wproc; wc.lpszClassName = L"TitaniaGdiTest"; wc.hbrBackground = CreateSolidBrush(RGB(0, 200, 0));
    RegisterClassW(&wc);
    HWND wnd = CreateWindowExW(0, L"TitaniaGdiTest", L"gdi", WS_OVERLAPPEDWINDOW, 0, 0, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(wnd != NULL);
    ShowWindow(wnd, SW_SHOW);
    UpdateWindow(wnd);
    MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    HDC wdc = GetDC(wnd);
    CHECK(wdc && WindowFromDC(wdc) == wnd);
    /* regression: GetDC(NULL)'s screen DC belongs to the desktop window (ANGLE checks it; Chromium had no GPU) */
    {
        HDC sdc = GetDC(NULL);
        CHECK(sdc && WindowFromDC(sdc) == GetDesktopWindow() && GetDesktopWindow() != NULL);
        ReleaseDC(NULL, sdc);
        HDC ddc = CreateDCW(L"DISPLAY", NULL, NULL, NULL);
        CHECK(ddc && WindowFromDC(ddc) == NULL);   /* a display DC from CreateDC has no window */
        DeleteDC(ddc);
        HDC mdc = CreateCompatibleDC(NULL);
        CHECK(WindowFromDC(mdc) == NULL);
        DeleteDC(mdc);
        CHECK(WindowFromDC((HDC)(ULONG_PTR)0xdead0) == NULL);
    }
    PAINTSTRUCT ps;
    /* UpdateWindow left no update region, and BeginPaint's DC is clipped to it: GetPixel there is CLR_INVALID (Win11
     * 26100, Sweep 75/76 a89ec50b); invalidated, BeginPaint erases with the class brush and the pixel reads back */
    CHECK(InvalidateRect(wnd, NULL, TRUE));
    HDC pdc = BeginPaint(wnd, &ps);
    CHECK(pdc && ps.fErase == FALSE && GetPixel(pdc, 5, 5) == RGB(0, 200, 0));   /* WM_ERASEBKGND filled it with the class brush */
    EndPaint(wnd, &ps);
    RECT wr = { 0, 0, 10, 10 }; FillRect(wdc, &wr, red);
    CHECK(GetPixel(wdc, 5, 5) == RGB(255, 0, 0) && GetPixel(wdc, 15, 15) == RGB(0, 200, 0));
    CHECK(ReleaseDC(wnd, wdc) == 1);
    DestroyWindow(wnd);

    DeleteObject(f); DeleteObject(red); DeleteObject(wp); DeleteObject(thick); DeleteObject(dash);
    DeleteDC(dc); DeleteDC(dc2); DeleteDC(mdc); DeleteDC(mdc2); DeleteDC(ddc);
    DeleteObject(bm); DeleteObject(bm2); DeleteObject(mono); DeleteObject(mono2); DeleteObject(ddb);
    test_frame_control();
    test_metafiles();
    test_metafile_edges();
    test_linedda_palette();
    test_pens();
    test_text_counts();
    test_blits();
    test_mono();
    test_dib_info();
    test_dib_section_mapping();
    test_palette_objects();
    test_gradient();
    test_gdi_odds();
    test_huge_shapes();
    test_robust_r2();
    test_huge_window_surface();
    test_gamma_ramp();
    test_uxtheme();
    test_overflow_and_ub_safety();
    test_topic_390_gdi();
    if (!fails) printf("GDI OK\n");
    return fails;
}

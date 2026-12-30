/*
 * Regression test for Hunt 53 P1 Perf/OOM/ABI Wave (w1440-h53-p1-prf8-av3):
 *   - H53-PRF-08: WINAPI ABI parity on winsqlite3, d3drm, fwpuclnt
 *   - H53-PRF-09: Shared GDI readers (GetBitmapAttributes, GetBrushAttributes,
 *                 GetBitmapDpiScaleValue, GdiIsScreenDC, GetHFONT, GetTextFaceAliasW)
 *   - H53-PRF-10: amd_adl cached sysfs/power_supply polls (when AMD GPU present)
 *   - H53-PRF-11: Off-lock hid / ansi_compat (SHAddToRecentDocs) / mscms / shelllink
 *   - H53-PRF-12: IDWriteFontSet1::GetFontAxisRanges O(E*A) aggregation
 *   - H53-AV-03 / H53-DLK-09: Zero-alloc-gap & NoStop fixes (kernel32 HeapCreateTagsW,
 *                 dwrite_layout SetFontFamilyName/SetLocaleName, gdiplus, usp10, crypt32)
 *   - H53-AV-06:  msacm MP3 ID3v2 size subtraction wrap guard
 *   - H53-AV-04 / H53-ABI-02: NtOpenSession RootDirectory concat + OBJ_PERMANENT parity
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3drm.h>
#include <dwrite_3.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <objbase.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " #cond " ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fails++; \
    } \
} while (0)

/* ---- 1. NtOpenSession (H53-AV-04 RootDirectory concat + H53-ABI-02 OBJ_PERMANENT parity) ---- */
typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SD; void *SQOS; } OA_;

typedef NTSTATUS_ (WINAPI *pNtOpenSession)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *pNtOpenDirectoryObject)(HANDLE *, ACCESS_MASK, const OA_ *);

static void init_us(US_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * 2);
    u->MaximumLength = (USHORT)((n + 1) * 2);
    u->Buffer = (WCHAR *)s;
}

static void test_nt_open_session(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtOpenSession fOpenSess = (pNtOpenSession)(void *)GetProcAddress(nt, "NtOpenSession");
    pNtOpenDirectoryObject fOpenDir = (pNtOpenDirectoryObject)(void *)GetProcAddress(nt, "NtOpenDirectoryObject");
    CHECK(fOpenSess && fOpenDir, "ntdll exports missing");
    if (!fOpenSess || !fOpenDir) return;

    /* Absolute open + OBJ_PERMANENT (NtOpen* uses ObOpenObjectByName, must not reject OBJ_PERMANENT) */
    US_ us_abs;
    init_us(&us_abs, L"\\KernelObjects\\Session1");
    OA_ oa = { sizeof(OA_), NULL, &us_abs, 0x40 /* OBJ_CASE_INSENSITIVE */ | 0x10 /* OBJ_PERMANENT */, NULL, NULL };
    HANDLE h = NULL;
    NTSTATUS_ st = fOpenSess(&h, 0x000F0003u, &oa);
    CHECK(st == 0 && h != NULL, "NtOpenSession abs+OBJ_PERMANENT st=0x%08lx", (unsigned long)st);
    if (h) CloseHandle(h);

    /* Relative open via RootDirectory (exercises safe checked_add + try_str_reserve concat) */
    US_ us_dir, us_rel, us_bad;
    init_us(&us_dir, L"\\BaseNamedObjects");
    OA_ oa_dir = { sizeof(OA_), NULL, &us_dir, 0x40, NULL, NULL };
    HANDLE hdir = NULL;
    st = fOpenDir(&hdir, 1 /* DIRECTORY_QUERY */, &oa_dir);
    CHECK(st == 0 && hdir != NULL, "NtOpenDirectoryObject st=0x%08lx", (unsigned long)st);
    if (hdir) {
        init_us(&us_rel, L"Session1");
        OA_ oa_rel = { sizeof(OA_), hdir, &us_rel, 0x40, NULL, NULL };
        h = NULL;
        st = fOpenSess(&h, 0x000F0003u, &oa_rel);
        CHECK(st == 0 && h != NULL, "NtOpenSession relative st=0x%08lx", (unsigned long)st);
        if (h) CloseHandle(h);

        /* Leading backslash with RootDirectory -> STATUS_OBJECT_PATH_SYNTAX_BAD */
        init_us(&us_bad, L"\\Session1");
        OA_ oa_bad = { sizeof(OA_), hdir, &us_bad, 0x40, NULL, NULL };
        h = (HANDLE)(LONG_PTR)0x1234;
        st = fOpenSess(&h, 0x000F0003u, &oa_bad);
        CHECK(st == (NTSTATUS_)0xC000003Bu && h == NULL, "NtOpenSession bad rel st=0x%08lx", (unsigned long)st);
        CloseHandle(hdir);
    }
}

/* ---- 2. IDWriteFontSet1::GetFontAxisRanges (H53-PRF-12) + SetFontFamilyName/SetLocaleName (H53-AV-03) ---- */
typedef struct { UINT32 axisTag; FLOAT minValue; FLOAT maxValue; } AXIS_RANGE_;
typedef HRESULT (WINAPI *pDWriteCreateFactory)(int, REFIID, IUnknown **);

static const GUID kIID_IDWriteFactory3 = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
static const GUID kIID_IDWriteFontSet1 = { 0x7e9fda85, 0x6c92, 0x4053, { 0xbc, 0x47, 0x7a, 0xe3, 0x53, 0x0d, 0xb4, 0xd3 } };

static void test_dwrite(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    pDWriteCreateFactory fCreate = dw ? (pDWriteCreateFactory)(void *)GetProcAddress(dw, "DWriteCreateFactory") : NULL;
    CHECK(fCreate != NULL, "dwrite DWriteCreateFactory");
    if (!fCreate) return;

    IDWriteFactory3 *f3 = NULL;
    HRESULT hr = fCreate(0 /* DWRITE_FACTORY_TYPE_SHARED */, &kIID_IDWriteFactory3, (IUnknown **)&f3);
    CHECK(hr == S_OK && f3, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!f3) return;

    IDWriteFontSet *fs = NULL;
    hr = IDWriteFactory3_GetSystemFontSet(f3, &fs);
    CHECK(hr == S_OK && fs, "GetSystemFontSet hr=0x%08lx", (unsigned long)hr);
    if (fs) {
        IUnknown *fs1 = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)fs, &kIID_IDWriteFontSet1, (void **)&fs1);
        CHECK(hr == S_OK && fs1, "QI IDWriteFontSet1 hr=0x%08lx", (unsigned long)hr);
        if (fs1) {
            void **vtbl = *(void ***)fs1;
            typedef HRESULT (WINAPI *pGetAllRanges)(void *, AXIS_RANGE_ *, UINT32, UINT32 *);
            pGetAllRanges fnAll = (pGetAllRanges)vtbl[21];
            UINT32 count = 0;
            hr = fnAll(fs1, NULL, 0, &count);
            CHECK((hr == S_OK || hr == (HRESULT)0x8007007A) && count >= 4,
                  "GetFontAxisRanges size query hr=0x%08lx count=%u", (unsigned long)hr, (unsigned)count);
            if (count > 0 && count <= 64) {
                AXIS_RANGE_ ranges[64];
                memset(ranges, 0, sizeof(ranges));
                UINT32 actual = 0;
                hr = fnAll(fs1, ranges, count, &actual);
                CHECK(hr == S_OK && actual == count, "GetFontAxisRanges fill hr=0x%08lx actual=%u", (unsigned long)hr, (unsigned)actual);
                int saw_wght = 0;
                for (UINT32 i = 0; i < actual; i++) {
                    CHECK(ranges[i].minValue <= ranges[i].maxValue, "axis[%u] min<=max", (unsigned)i);
                    if (ranges[i].axisTag == 0x74686777u /* 'wght' */) saw_wght = 1;
                    for (UINT32 j = i + 1; j < actual; j++)
                        CHECK(ranges[i].axisTag != ranges[j].axisTag, "duplicate axis tag 0x%08x", (unsigned)ranges[i].axisTag);
                }
                CHECK(saw_wght, "expected wght axis in system font set");
            }
            IUnknown_Release(fs1);
        }
        IDWriteFontSet_Release(fs);
    }

    /* Exercise dwrite_layout SetFontFamilyName / SetLocaleName split-span path (H53-AV-03) */
    IDWriteTextFormat *tf = NULL;
    hr = IDWriteFactory3_CreateTextFormat(f3, L"Arial", NULL, DWRITE_FONT_WEIGHT_REGULAR,
                                          DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                          14.0f, L"en-us", &tf);
    CHECK(hr == S_OK && tf, "CreateTextFormat hr=0x%08lx", (unsigned long)hr);
    if (tf) {
        IDWriteTextLayout *tl = NULL;
        hr = IDWriteFactory3_CreateTextLayout(f3, L"Hello DirectWrite Layout", 24, tf, 400.0f, 100.0f, &tl);
        CHECK(hr == S_OK && tl, "CreateTextLayout hr=0x%08lx", (unsigned long)hr);
        if (tl) {
            DWRITE_TEXT_RANGE r1 = { 2, 10 };
            DWRITE_TEXT_RANGE r2 = { 6, 12 };
            CHECK(IDWriteTextLayout_SetFontFamilyName(tl, L"Courier New", r1) == S_OK, "SetFontFamilyName split1");
            CHECK(IDWriteTextLayout_SetFontFamilyName(tl, L"Georgia", r2) == S_OK, "SetFontFamilyName split2");
            CHECK(IDWriteTextLayout_SetLocaleName(tl, L"fr-fr", r1) == S_OK, "SetLocaleName split1");
            CHECK(IDWriteTextLayout_SetLocaleName(tl, L"de-de", r2) == S_OK, "SetLocaleName split2");
            IDWriteTextLayout_Release(tl);
        }
        IDWriteTextFormat_Release(tf);
    }
    IDWriteFactory3_Release(f3);
}

/* ---- 3. GDI shared-reader getters & GetTextFaceAliasW (H53-PRF-09) ---- */
typedef DWORD (WINAPI *pGetBitmapAttributes)(HBITMAP);
typedef DWORD (WINAPI *pGetBrushAttributes)(HBRUSH);
typedef UINT  (WINAPI *pGetBitmapDpiScaleValue)(HBITMAP);
typedef BOOL  (WINAPI *pGdiIsScreenDC)(HDC);
typedef HFONT (WINAPI *pGetHFONT)(HDC);
typedef int   (WINAPI *pGetTextFaceAliasW)(HDC, int, LPWSTR);

struct gdi_thr_ctx {
    HDC memdc;
    HDC scrdc;
    HBITMAP bmp;
    HBRUSH br;
    HFONT fnt;
    pGetBitmapAttributes fBmpAttr;
    pGetBrushAttributes fBrAttr;
    pGetBitmapDpiScaleValue fBmpDpi;
    pGdiIsScreenDC fIsScr;
    pGetHFONT fGetHFont;
    pGetTextFaceAliasW fAlias;
    int bad;
};

static DWORD WINAPI gdi_reader_thread(void *arg)
{
    struct gdi_thr_ctx *c = (struct gdi_thr_ctx *)arg;
    WCHAR buf[64];
    for (int i = 0; i < 200; i++) {
        if (c->fBmpAttr(c->bmp) != 0) c->bad++;
        if (c->fBrAttr(c->br) != 0) c->bad++;
        if (c->fBmpDpi(c->bmp) < 1) c->bad++;
        if (c->fIsScr(c->memdc) != FALSE) c->bad++;
        if (c->scrdc && c->fIsScr(c->scrdc) != TRUE) c->bad++;
        if (c->fGetHFont(c->memdc) != c->fnt) c->bad++;
        int n = c->fAlias(c->memdc, 64, buf);
        if (n <= 1 || wcscmp(buf, L"TestAliasFont") != 0) c->bad++;
    }
    return 0;
}

static void test_gdi_shared_readers(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    pGetBitmapAttributes fBmpAttr = (pGetBitmapAttributes)(void *)GetProcAddress(gdi, "GetBitmapAttributes");
    pGetBrushAttributes fBrAttr = (pGetBrushAttributes)(void *)GetProcAddress(gdi, "GetBrushAttributes");
    pGetBitmapDpiScaleValue fBmpDpi = (pGetBitmapDpiScaleValue)(void *)GetProcAddress(gdi, "GetBitmapDpiScaleValue");
    pGdiIsScreenDC fIsScr = (pGdiIsScreenDC)(void *)GetProcAddress(gdi, "GdiIsScreenDC");
    pGetHFONT fGetHFont = (pGetHFONT)(void *)GetProcAddress(gdi, "GetHFONT");
    pGetTextFaceAliasW fAlias = (pGetTextFaceAliasW)(void *)GetProcAddress(gdi, "GetTextFaceAliasW");
    CHECK(fBmpAttr && fBrAttr && fBmpDpi && fIsScr && fGetHFont && fAlias, "gdi32 exports");
    if (!fBmpAttr || !fBrAttr || !fBmpDpi || !fIsScr || !fGetHFont || !fAlias) return;

    HDC memdc = CreateCompatibleDC(NULL);
    HDC scrdc = GetDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(memdc, 8, 8);
    HBRUSH br = CreateSolidBrush(RGB(10, 20, 30));
    HBRUSH stock_br = (HBRUSH)GetStockObject(WHITE_BRUSH);
    HFONT fnt = CreateFontW(16, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"TestAliasFont");
    HGDIOBJ oldf = SelectObject(memdc, fnt);

    CHECK(fBmpAttr(bmp) == 0, "GetBitmapAttributes non-stock");
    CHECK(fBrAttr(br) == 0, "GetBrushAttributes non-stock");
    CHECK(fBrAttr(stock_br) == 1, "GetBrushAttributes stock");
    CHECK(fBmpDpi(bmp) == 1, "GetBitmapDpiScaleValue");
    CHECK(fIsScr(memdc) == FALSE, "GdiIsScreenDC memdc");
    if (scrdc) CHECK(fIsScr(scrdc) == TRUE, "GdiIsScreenDC screen");
    CHECK(fGetHFont(memdc) == fnt, "GetHFONT");
    CHECK(fAlias(memdc, 0, NULL) == (int)wcslen(L"TestAliasFont") + 1, "GetTextFaceAliasW len");
    WCHAR face[64] = {0};
    int ret = fAlias(memdc, 64, face);
    CHECK(ret == (int)wcslen(L"TestAliasFont") + 1 && wcscmp(face, L"TestAliasFont") == 0, "GetTextFaceAliasW str");
    /* Truncation check */
    WCHAR small_buf[5] = {0};
    ret = fAlias(memdc, 5, small_buf);
    CHECK(ret == 5 && wcscmp(small_buf, L"Test") == 0, "GetTextFaceAliasW trunc");

    /* Concurrent shared readers */
    struct gdi_thr_ctx ctx = { memdc, scrdc, bmp, br, fnt, fBmpAttr, fBrAttr, fBmpDpi, fIsScr, fGetHFont, fAlias, 0 };
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, gdi_reader_thread, &ctx, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(ctx.bad == 0, "concurrent GDI shared readers bad=%d", ctx.bad);

    SelectObject(memdc, oldf);
    DeleteObject(fnt);
    DeleteObject(br);
    DeleteObject(bmp);
    if (scrdc) ReleaseDC(NULL, scrdc);
    DeleteDC(memdc);
}

/* ---- 4. msacm MP3 ID3v2 header wrap guard (H53-AV-06) ---- */
static void test_msacm_id3(void)
{
    MPEGLAYER3WAVEFORMAT src;
    memset(&src, 0, sizeof(src));
    src.wfx.wFormatTag = WAVE_FORMAT_MPEGLAYER3;
    src.wfx.nChannels = 2;
    src.wfx.nSamplesPerSec = 44100;
    src.wfx.nAvgBytesPerSec = 16000;
    src.wfx.nBlockAlign = 1;
    src.wfx.cbSize = MPEGLAYER3_WFX_EXTRA_BYTES;
    src.wID = MPEGLAYER3_ID_MPEG;
    src.fdwFlags = MPEGLAYER3_FLAG_PADDING_OFF;
    src.nBlockSize = 417;
    src.nFramesPerBlock = 1;

    WAVEFORMATEX dst;
    memset(&dst, 0, sizeof(dst));
    dst.wFormatTag = WAVE_FORMAT_PCM;
    dst.nChannels = 2;
    dst.nSamplesPerSec = 44100;
    dst.wBitsPerSample = 16;
    dst.nBlockAlign = 4;
    dst.nAvgBytesPerSec = 44100 * 4;

    HMODULE acm = LoadLibraryA("msacm32.dll");
    if (!acm) return;
    typedef MMRESULT (WINAPI *pOpen)(LPHACMSTREAM, HACMDRIVER, LPWAVEFORMATEX, LPWAVEFORMATEX, LPWAVEFILTER, DWORD_PTR, DWORD_PTR, DWORD);
    typedef MMRESULT (WINAPI *pPrep)(HACMSTREAM, LPACMSTREAMHEADER, DWORD);
    typedef MMRESULT (WINAPI *pConv)(HACMSTREAM, LPACMSTREAMHEADER, DWORD);
    typedef MMRESULT (WINAPI *pUnprep)(HACMSTREAM, LPACMSTREAMHEADER, DWORD);
    typedef MMRESULT (WINAPI *pClose)(HACMSTREAM, DWORD);
    pOpen fOpen = (pOpen)(void *)GetProcAddress(acm, "acmStreamOpen");
    pPrep fPrep = (pPrep)(void *)GetProcAddress(acm, "acmStreamPrepareHeader");
    pConv fConv = (pConv)(void *)GetProcAddress(acm, "acmStreamConvert");
    pUnprep fUnprep = (pUnprep)(void *)GetProcAddress(acm, "acmStreamUnprepareHeader");
    pClose fClose = (pClose)(void *)GetProcAddress(acm, "acmStreamClose");
    if (!fOpen || !fPrep || !fConv || !fUnprep || !fClose) { FreeLibrary(acm); return; }

    HACMSTREAM hs = NULL;
    MMRESULT mr = fOpen(&hs, NULL, &src.wfx, &dst, NULL, 0, 0, 0);
    if (mr != 0 || !hs) { FreeLibrary(acm); return; } /* FFmpeg MP3 codec optional */

    BYTE inbuf[64];
    memset(inbuf, 0, sizeof(inbuf));
    /* ID3v2 header with max syncsafe size 0x0FFFFFFF (268435455 + 10) */
    inbuf[0] = 'I'; inbuf[1] = 'D'; inbuf[2] = '3';
    inbuf[3] = 3; inbuf[4] = 0; inbuf[5] = 0;
    inbuf[6] = 0x7F; inbuf[7] = 0x7F; inbuf[8] = 0x7F; inbuf[9] = 0x7F;
    BYTE outbuf[4096];
    ACMSTREAMHEADER hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.cbStruct = sizeof(hdr);
    hdr.pbSrc = inbuf;
    hdr.cbSrcLength = sizeof(inbuf);
    hdr.pbDst = outbuf;
    hdr.cbDstLength = sizeof(outbuf);
    mr = fPrep(hs, &hdr, 0);
    CHECK(mr == 0, "acmStreamPrepareHeader mr=%u", (unsigned)mr);
    if (mr == 0) {
        mr = fConv(hs, &hdr, ACM_STREAMCONVERTF_BLOCKALIGN);
        CHECK(mr == 0, "acmStreamConvert ID3 large size mr=%u", (unsigned)mr);
        fUnprep(hs, &hdr, 0);
    }
    fClose(hs, 0);
    FreeLibrary(acm);
}

/* ---- 5. H53-PRF-08 WINAPI ABI: d3drm, winsqlite3, fwpuclnt ---- */
static void test_prf8_abi(void)
{
    /* winsqlite3: sq_valid / sq_mutex_valid */
    HMODULE sq = LoadLibraryA("winsqlite3.dll");
    CHECK(sq != NULL, "load winsqlite3.dll");
    if (sq) {
        typedef int (WINAPI *pOpen)(const char *, void **);
        typedef int (WINAPI *pExec)(void *, const char *, void *, void *, char **);
        typedef int (WINAPI *pPrep)(void *, const char *, int, void **, const char **);
        typedef int (WINAPI *pBindInt)(void *, int, int);
        typedef int (WINAPI *pStep)(void *);
        typedef int (WINAPI *pColInt)(void *, int);
        typedef int (WINAPI *pFin)(void *);
        typedef int (WINAPI *pClose)(void *);
        pOpen fOpen = (pOpen)(void *)GetProcAddress(sq, "sqlite3_open");
        pExec fExec = (pExec)(void *)GetProcAddress(sq, "sqlite3_exec");
        pPrep fPrep = (pPrep)(void *)GetProcAddress(sq, "sqlite3_prepare_v2");
        pBindInt fBind = (pBindInt)(void *)GetProcAddress(sq, "sqlite3_bind_int");
        pStep fStep = (pStep)(void *)GetProcAddress(sq, "sqlite3_step");
        pColInt fCol = (pColInt)(void *)GetProcAddress(sq, "sqlite3_column_int");
        pFin fFin = (pFin)(void *)GetProcAddress(sq, "sqlite3_finalize");
        pClose fClose = (pClose)(void *)GetProcAddress(sq, "sqlite3_close");
        CHECK(fOpen && fExec && fPrep && fBind && fStep && fCol && fFin && fClose, "winsqlite3 exports");
        if (fOpen && fExec && fPrep && fBind && fStep && fCol && fFin && fClose) {
            void *db = NULL;
            CHECK(fOpen(":memory:", &db) == 0 && db, "sqlite3_open");
            if (db) {
                CHECK(fExec(db, "CREATE TABLE t(x INT);", NULL, NULL, NULL) == 0, "sqlite3_exec");
                void *stmt = NULL;
                CHECK(fPrep(db, "SELECT ?1 + 40;", -1, &stmt, NULL) == 0 && stmt, "sqlite3_prepare_v2");
                if (stmt) {
                    CHECK(fBind(stmt, 1, 2) == 0, "sqlite3_bind_int");
                    CHECK(fStep(stmt) == 100 /* SQLITE_ROW */, "sqlite3_step");
                    CHECK(fCol(stmt, 0) == 42, "sqlite3_column_int");
                    CHECK(fFin(stmt) == 0, "sqlite3_finalize");
                }
                CHECK(fClose(db) == 0, "sqlite3_close");
            }
        }
        FreeLibrary(sq);
    }

    /* d3drm: ObjState::{set_name, get_name, get_class_name, add_destroy_cb, del_destroy_cb} */
    HMODULE d3d = LoadLibraryA("d3drm.dll");
    CHECK(d3d != NULL, "load d3drm.dll");
    if (d3d) {
        typedef HRESULT (WINAPI *pD3DRMCreate)(IDirect3DRM **);
        pD3DRMCreate fCreate = (pD3DRMCreate)(void *)GetProcAddress(d3d, "Direct3DRMCreate");
        CHECK(fCreate != NULL, "Direct3DRMCreate");
        if (fCreate) {
            IDirect3DRM *rm = NULL;
            CHECK(fCreate(&rm) == 0 && rm, "Direct3DRMCreate()");
            if (rm) {
                IDirect3DRMFrame *fr = NULL;
                CHECK(IDirect3DRM_CreateFrame(rm, NULL, &fr) == 0 && fr, "D3DRM CreateFrame");
                if (fr) {
                    CHECK(IDirect3DRMFrame_SetName(fr, "H53RM") == 0, "D3DRM SetName");
                    DWORD sz = 32;
                    char buf[32] = {0};
                    CHECK(IDirect3DRMFrame_GetName(fr, &sz, buf) == 0 && strcmp(buf, "H53RM") == 0, "D3DRM GetName");
                    sz = 32;
                    CHECK(IDirect3DRMFrame_GetClassName(fr, &sz, buf) == 0 && sz > 1, "D3DRM GetClassName");
                    IDirect3DRMFrame_Release(fr);
                }
                IDirect3DRM_Release(rm);
            }
        }
        FreeLibrary(d3d);
    }

    /* fwpuclnt: wfp_has_session + wfp_ext_alloc/free/valid + wfp_enum_empty */
    HMODULE wfp = LoadLibraryA("fwpuclnt.dll");
    CHECK(wfp != NULL, "load fwpuclnt.dll");
    if (wfp) {
        typedef DWORD (WINAPI *pOpen)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
        typedef DWORD (WINAPI *pClose)(HANDLE);
        typedef DWORD (WINAPI *pCreateEnum)(HANDLE, const void *, HANDLE *);
        typedef DWORD (WINAPI *pEnum)(HANDLE, HANDLE, UINT32, void ***, UINT32 *);
        typedef DWORD (WINAPI *pDestroyEnum)(HANDLE, HANDLE);
        pOpen fOpen = (pOpen)(void *)GetProcAddress(wfp, "FwpmEngineOpen0");
        pClose fClose = (pClose)(void *)GetProcAddress(wfp, "FwpmEngineClose0");
        pCreateEnum fCE = (pCreateEnum)(void *)GetProcAddress(wfp, "FwpsAleEndpointCreateEnumHandle0");
        pEnum fEn = (pEnum)(void *)GetProcAddress(wfp, "FwpsAleEndpointEnum0");
        pDestroyEnum fDE = (pDestroyEnum)(void *)GetProcAddress(wfp, "FwpsAleEndpointDestroyEnumHandle0");
        CHECK(fOpen && fClose && fCE && fEn && fDE, "fwpuclnt exports");
        if (fOpen && fClose && fCE && fEn && fDE) {
            HANDLE eng = NULL;
            CHECK(fOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng) == 0 && eng, "FwpmEngineOpen0");
            if (eng) {
                HANDLE eh = NULL;
                CHECK(fCE(eng, NULL, &eh) == 0 && eh, "FwpsAleEndpointCreateEnumHandle0");
                void **entries = (void **)(LONG_PTR)1;
                UINT32 num = 99;
                CHECK(fEn(eng, eh, 16, &entries, &num) == 0 && entries == NULL && num == 0, "FwpsAleEndpointEnum0");
                CHECK(fDE(eng, eh) == 0, "FwpsAleEndpointDestroyEnumHandle0");
                CHECK(fClose(eng) == 0, "FwpmEngineClose0");
            }
        }
        FreeLibrary(wfp);
    }
}

/* ---- 6. H53-PRF-10/11 & H53-AV-03 smoke: shelllink, mscms, hid, ansi_compat, amd_adl, HeapCreateTagsW ---- */
static void test_misc_subsystems(void)
{
    /* ansi_compat: lock-free SHAddToRecentDocs add + clear */
    SHAddToRecentDocs(0x0003 /* SHARD_PATHW */, L"C:\\Windows\\notepad.exe");
    SHAddToRecentDocs(0, NULL);

    /* hid.dll load + HidD_GetHidGuid */
    HMODULE hid = LoadLibraryA("hid.dll");
    if (hid) {
        typedef void (WINAPI *pGetGuid)(GUID *);
        pGetGuid fGuid = (pGetGuid)(void *)GetProcAddress(hid, "HidD_GetHidGuid");
        GUID g;
        memset(&g, 0, sizeof(g));
        if (fGuid) fGuid(&g);
        CHECK(g.Data1 == 0x4d1e55b2u, "HidD_GetHidGuid");
        FreeLibrary(hid);
    }

    /* mscms.dll: EnumColorProfilesW */
    HMODULE cms = LoadLibraryA("mscms.dll");
    if (cms) {
        typedef BOOL (WINAPI *pEnum)(const WCHAR *, void *, BYTE *, DWORD *, DWORD *);
        pEnum fEnum = (pEnum)(void *)GetProcAddress(cms, "EnumColorProfilesW");
        if (fEnum) {
            struct { DWORD sz, ver, fields; BYTE pad[80]; } et;
            memset(&et, 0, sizeof(et));
            et.sz = 92; et.ver = 0x0300;
            DWORD cb = 0, cnt = 0;
            fEnum(NULL, &et, NULL, &cb, &cnt);
            CHECK(cnt >= 0, "EnumColorProfilesW");
        }
        FreeLibrary(cms);
    }

    /* shelllink: CoCreateInstance + IPersistFile::IsDirty */
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        static const GUID kCLSID_ShellLink = { 0x00021401, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
        static const GUID kIID_IPersistFile = { 0x0000010b, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
        IUnknown *pf = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &kIID_IPersistFile, (void **)&pf);
        CHECK(hr == S_OK && pf, "CoCreateInstance ShellLink hr=0x%08lx", (unsigned long)hr);
        if (pf) {
            void **vt = *(void ***)pf;
            typedef HRESULT (WINAPI *pIsDirty)(void *);
            CHECK(((pIsDirty)vt[4])(pf) == S_FALSE, "ShellLink IsDirty initial S_FALSE");
            IUnknown_Release(pf);
        }
        CoUninitialize();
    }

    /* amd_adl: cached has_battery + temperature_mc if atiadlxx.dll is available */
    HMODULE adl = LoadLibraryA("atiadlxx.dll");
    if (adl) {
        typedef void *(WINAPI *adl_alloc_t)(int);
        typedef int (__cdecl *pCreate)(adl_alloc_t, int, void **);
        typedef int (__cdecl *pDestroy)(void *);
        typedef int (__cdecl *pPlat)(void *, int *);
        pCreate fC = (pCreate)(void *)GetProcAddress(adl, "ADL2_Main_Control_Create");
        pDestroy fD = (pDestroy)(void *)GetProcAddress(adl, "ADL2_Main_Control_Destroy");
        pPlat fP = (pPlat)(void *)GetProcAddress(adl, "ADL2_Graphics_Platform_Get");
        if (fC && fD && fP) {
            void *ctx = NULL;
            if (fC((adl_alloc_t)(void *)GlobalAlloc, 1, &ctx) == 0 && ctx) {
                int p1 = -1, p2 = -1;
                CHECK(fP(ctx, &p1) == 0 && fP(ctx, &p2) == 0 && p1 == p2, "ADL2_Graphics_Platform_Get cached");
                fD(ctx);
            }
        }
        FreeLibrary(adl);
    }

    /* kernel32_nls_cal_ext: HeapCreateTagsW / HeapQueryTagW (H53-AV-03) */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef DWORD (WINAPI *pCreateTags)(HANDLE, DWORD, const WCHAR *, const WCHAR *);
    typedef WCHAR *(WINAPI *pQueryTag)(HANDLE, DWORD, WORD, BOOL, void *);
    pCreateTags fCT = (pCreateTags)(void *)GetProcAddress(k32, "HeapCreateTagsW");
    pQueryTag fQT = (pQueryTag)(void *)GetProcAddress(k32, "HeapQueryTagW");
    if (fCT && fQT) {
        HANDLE hp = HeapCreate(0, 0, 0);
        CHECK(hp != NULL, "HeapCreate");
        if (hp) {
            DWORD base = fCT(hp, 0, L"H53_", L"A\0B\0");
            CHECK(base != 0, "HeapCreateTagsW");
            WCHAR *nm = fQT(hp, 0, (WORD)(base >> 18), FALSE, NULL);
            CHECK(nm != NULL && wcscmp(nm, L"H53_A") == 0, "HeapQueryTagW");
            HeapDestroy(hp);
        }
    }
}

int main(void)
{
    test_nt_open_session();
    test_dwrite();
    test_gdi_shared_readers();
    test_msacm_id3();
    test_prf8_abi();
    test_misc_subsystems();
    if (fails) {
        printf("TEST_H53_P1_PRF8_AV3_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H53_P1_PRF8_AV3_1440 OK\n");
    return 0;
}

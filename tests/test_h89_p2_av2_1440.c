/*
 * Bug Hunt 89 P2+P3 (w-h89-p2-av2) regression test:
 *  - P2 #6: UINT32/DWORD chunk-loop wraparounds near UINT32_MAX across:
 *      dwrite (GetGdiCompatibleGlyphAdvances), dwrite_text (snapshot_zws / GetGlyphPlacements),
 *      gdi_opm_icm_dpi (PolyPatBlt + tt_peek_copy), mscms (TranslateBitmapBits / CheckBitmapBits),
 *      wininet (UrlCacheCheckEntriesExist)
 *  - P3 #10: shell32_folder EnumIDListImpl::Next host-vector staging, tt_poke_copy,
 *      *fetched zeroing on E_POINTER, PIDL cleanup & idx_ rollback on fault/RO.
 */
#define COBJMACROS
#define _WIN32_IE 0x0A00
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <shlobj.h>
#include <dwrite_3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

static const IID IID_IShellFolder_  = { 0x000214E6, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const IID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };

static BYTE *g_ro_page = NULL;
static BYTE *g_noaccess = NULL;
static BYTE *g_rw_ro = NULL;      /* page 0: RW, page 1: RO */
static BYTE *g_rw_na = NULL;      /* page 0: RW, page 1: NOACCESS */

static void init_guard_pages(void)
{
    DWORD oldp = 0;
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (g_ro_page) VirtualProtect(g_ro_page, 0x1000, PAGE_READONLY, &oldp);
    g_noaccess = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);

    g_rw_ro = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (g_rw_ro) VirtualProtect(g_rw_ro + 0x1000, 0x1000, PAGE_READONLY, &oldp);

    g_rw_na = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_NOACCESS);
    if (g_rw_na) VirtualAlloc(g_rw_na, 0x1000, MEM_COMMIT, PAGE_READWRITE);
}

static void free_guard_pages(void)
{
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_rw_ro) VirtualFree(g_rw_ro, 0, MEM_RELEASE);
    if (g_rw_na) VirtualFree(g_rw_na, 0, MEM_RELEASE);
}

/* ==================================================================
 * 1. P3 #10: shell32_folder EnumIDListImpl::Next
 * ================================================================== */
static void test_enum_idlist_next(void)
{
    HMODULE shell32 = LoadLibraryA("shell32.dll");
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(shell32 && ole32, "shell32/ole32 loaded");
    if (!shell32 || !ole32) return;

    typedef HRESULT (WINAPI *fn_SHGetDesktopFolder)(IShellFolder **);
    typedef void (WINAPI *fn_CoTaskMemFree)(LPVOID);
    fn_SHGetDesktopFolder pDesk = (fn_SHGetDesktopFolder)(void *)GetProcAddress(shell32, "SHGetDesktopFolder");
    fn_CoTaskMemFree pFree = (fn_CoTaskMemFree)(void *)GetProcAddress(ole32, "CoTaskMemFree");
    CHECK(pDesk && pFree, "SHGetDesktopFolder/CoTaskMemFree exports");
    if (!pDesk || !pFree) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmp);
    CHECK(tlen > 0 && tlen < MAX_PATH - 40, "GetTempPathW");
    if (!tlen) return;
    wsprintfW(dir, L"%sh89_p2_av2_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    for (int i = 0; i < 5; i++) {
        wsprintfW(fpath, L"%s\\item_%d.txt", dir, i);
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }

    IShellFolder *desk = NULL, *folder = NULL;
    LPITEMIDLIST dir_pidl = NULL;
    IEnumIDList *en = NULL;
    HRESULT hr = pDesk(&desk);
    CHECK(hr == S_OK && desk, "SHGetDesktopFolder hr=0x%08lx", (unsigned long)hr);
    if (desk) {
        hr = IShellFolder_ParseDisplayName(desk, NULL, NULL, dir, NULL, &dir_pidl, NULL);
        CHECK(hr == S_OK && dir_pidl, "ParseDisplayName temp dir hr=0x%08lx", (unsigned long)hr);
    }
    if (desk && dir_pidl) {
        hr = IShellFolder_BindToObject(desk, dir_pidl, NULL, &IID_IShellFolder_, (void **)&folder);
        CHECK(hr == S_OK && folder, "BindToObject temp dir hr=0x%08lx", (unsigned long)hr);
    }
    if (folder) {
        hr = IShellFolder_EnumObjects(folder, NULL, SHCONTF_NONFOLDERS, &en);
        CHECK(hr == S_OK && en, "EnumObjects hr=0x%08lx", (unsigned long)hr);
    }

    if (en) {
        LPITEMIDLIST out[10];
        ULONG got = 0;

        /* Unwritable fetched -> E_POINTER, cursor untouched */
        hr = IEnumIDList_Next(en, 1, out, (ULONG *)g_ro_page);
        CHECK(hr == E_POINTER, "Next(ro fetched) -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
        hr = IEnumIDList_Next(en, 1, out, (ULONG *)g_noaccess);
        CHECK(hr == E_POINTER, "Next(noaccess fetched) -> E_POINTER (got 0x%08lx)", (unsigned long)hr);

        /* celt > 1 && !fetched -> E_INVALIDARG */
        hr = IEnumIDList_Next(en, 2, out, NULL);
        CHECK(hr == E_INVALIDARG, "Next(celt=2, fetched=NULL) -> E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);

        /* NULL rgelt clears *fetched = 0 and returns E_POINTER */
        got = 0xDEAD1234u;
        hr = IEnumIDList_Next(en, 2, NULL, &got);
        CHECK(hr == E_POINTER && got == 0, "Next(NULL rgelt) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

        /* RO & NOACCESS rgelt clear *fetched = 0 and return E_POINTER */
        got = 0xDEAD1234u;
        hr = IEnumIDList_Next(en, 2, (LPITEMIDLIST *)g_ro_page, &got);
        CHECK(hr == E_POINTER && got == 0, "Next(ro rgelt) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        got = 0xDEAD1234u;
        hr = IEnumIDList_Next(en, 2, (LPITEMIDLIST *)g_noaccess, &got);
        CHECK(hr == E_POINTER && got == 0, "Next(noaccess rgelt) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

        /* Straddling rgelt: 1st slot in RW page, 2nd slot in RO/NOACCESS page -> E_POINTER, *fetched == 0, cursor untouched */
        LPITEMIDLIST *straddle_ro = (LPITEMIDLIST *)(g_rw_ro + 0x1000 - sizeof(void *));
        straddle_ro[0] = (LPITEMIDLIST)(uintptr_t)0xCAFEBABEu;
        got = 0xDEAD1234u;
        hr = IEnumIDList_Next(en, 2, straddle_ro, &got);
        CHECK(hr == E_POINTER && got == 0 && straddle_ro[0] == (LPITEMIDLIST)(uintptr_t)0xCAFEBABEu,
              "Next(straddle RW|RO) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

        LPITEMIDLIST *straddle_na = (LPITEMIDLIST *)(g_rw_na + 0x1000 - sizeof(void *));
        straddle_na[0] = (LPITEMIDLIST)(uintptr_t)0xCAFEBABEu;
        got = 0xDEAD1234u;
        hr = IEnumIDList_Next(en, 2, straddle_na, &got);
        CHECK(hr == E_POINTER && got == 0 && straddle_na[0] == (LPITEMIDLIST)(uintptr_t)0xCAFEBABEu,
              "Next(straddle RW|NA) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

        /* Overflow/huge celt -> E_POINTER, *fetched == 0 */
        got = 0xDEAD1234u;
        hr = IEnumIDList_Next(en, 0xFFFFFFFFu, out, &got);
        CHECK(hr == E_POINTER && got == 0, "Next(celt=UINT32_MAX) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

        /* celt == 0 -> S_OK, *fetched == 0, cursor untouched */
        got = 0xDEAD1234u;
        hr = IEnumIDList_Next(en, 0, NULL, &got);
        CHECK(hr == S_OK && got == 0, "Next(celt=0) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

        /* Cursor must still be at 0: fetch 1 into single valid slot at page boundary */
        got = 99;
        hr = IEnumIDList_Next(en, 1, straddle_ro, &got);
        CHECK(hr == S_OK && got == 1 && straddle_ro[0] != NULL,
              "Next(1 at RW|RO boundary) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        if (hr == S_OK && straddle_ro[0]) pFree(straddle_ro[0]);

        /* Now fail again with straddle celt=2, then verify remaining 4 items are intact */
        got = 0xDEAD1234u;
        hr = IEnumIDList_Next(en, 2, straddle_ro, &got);
        CHECK(hr == E_POINTER && got == 0, "Next(straddle after 1) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

        memset(out, 0, sizeof out);
        got = 0;
        hr = IEnumIDList_Next(en, 10, out, &got);
        CHECK(hr == S_OK && got == 4, "Next(remaining 4 of 5) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        for (ULONG i = 0; i < got; i++) {
            CHECK(out[i] != NULL, "Next item %lu non-NULL", (unsigned long)i);
            if (out[i]) pFree(out[i]);
        }

        /* At end (avail == 0): RO rgelt returns E_POINTER with *fetched == 0 */
        got = 0xDEAD1234u;
        hr = IEnumIDList_Next(en, 1, (LPITEMIDLIST *)g_ro_page, &got);
        CHECK(hr == E_POINTER && got == 0, "Next(end, ro rgelt) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

        /* At end (avail == 0): valid rgelt returns S_FALSE, clears rgelt[0] = NULL, *fetched = 0 */
        out[0] = (LPITEMIDLIST)(uintptr_t)0x12345678u;
        got = 0xDEAD1234u;
        hr = IEnumIDList_Next(en, 3, out, &got);
        CHECK(hr == S_FALSE && got == 0 && out[0] == NULL,
              "Next(end) hr=0x%08lx got=%lu out[0]=%p", (unsigned long)hr, (unsigned long)got, (void *)out[0]);

        /* Reset & re-fetch all 5 */
        CHECK(IEnumIDList_Reset(en) == S_OK, "Reset");
        memset(out, 0, sizeof out);
        got = 0;
        hr = IEnumIDList_Next(en, 5, out, &got);
        CHECK(hr == S_OK && got == 5, "Next(all 5 after Reset) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        for (ULONG i = 0; i < got; i++) {
            if (out[i]) pFree(out[i]);
        }

        IEnumIDList_Release(en);
    }

    if (folder) IShellFolder_Release(folder);
    if (dir_pidl) pFree(dir_pidl);
    if (desk) IShellFolder_Release(desk);

    for (int i = 0; i < 5; i++) {
        wsprintfW(fpath, L"%s\\item_%d.txt", dir, i);
        DeleteFileW(fpath);
    }
    RemoveDirectoryW(dir);
}

/* ==================================================================
 * 2. P2 #6: gdi_opm_icm_dpi PolyPatBlt multi-chunk + tt_peek_copy
 * ================================================================== */
typedef struct {
    int x;
    int y;
    int w;
    int h;
    HBRUSH hBrush;
} POLYPATBLT_T;

static void test_polypatblt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "gdi32 loaded");
    if (!gdi) return;

    typedef HDC (WINAPI *fn_CreateCompatibleDC)(HDC);
    typedef HBITMAP (WINAPI *fn_CreateDIBSection)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
    typedef HBRUSH (WINAPI *fn_CreateSolidBrush)(COLORREF);
    typedef HGDIOBJ (WINAPI *fn_SelectObject)(HDC, HGDIOBJ);
    typedef BOOL (WINAPI *fn_DeleteObject)(HGDIOBJ);
    typedef BOOL (WINAPI *fn_DeleteDC)(HDC);
    typedef BOOL (WINAPI *fn_PolyPatBlt)(HDC, DWORD, const POLYPATBLT_T *, DWORD, DWORD);

    fn_CreateCompatibleDC pCompatDC = (fn_CreateCompatibleDC)(void *)GetProcAddress(gdi, "CreateCompatibleDC");
    fn_CreateDIBSection pDIB = (fn_CreateDIBSection)(void *)GetProcAddress(gdi, "CreateDIBSection");
    fn_CreateSolidBrush pBrush = (fn_CreateSolidBrush)(void *)GetProcAddress(gdi, "CreateSolidBrush");
    fn_SelectObject pSelect = (fn_SelectObject)(void *)GetProcAddress(gdi, "SelectObject");
    fn_DeleteObject pDelObj = (fn_DeleteObject)(void *)GetProcAddress(gdi, "DeleteObject");
    fn_DeleteDC pDelDC = (fn_DeleteDC)(void *)GetProcAddress(gdi, "DeleteDC");
    fn_PolyPatBlt pPolyPatBlt = (fn_PolyPatBlt)(void *)GetProcAddress(gdi, "PolyPatBlt");
    CHECK(pCompatDC && pDIB && pBrush && pSelect && pDelObj && pDelDC && pPolyPatBlt, "gdi32 PolyPatBlt procs");
    if (!pCompatDC || !pDIB || !pBrush || !pSelect || !pDelObj || !pDelDC || !pPolyPatBlt) return;

    HDC dc = pCompatDC(NULL);
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 32;
    bmi.bmiHeader.biHeight = -32;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    uint32_t *px = NULL;
    HBITMAP bm = pDIB(dc, &bmi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    CHECK(dc && bm && px, "PolyPatBlt DIB");
    if (!dc || !bm || !px) { if (dc) pDelDC(dc); return; }

    HGDIOBJ old_bm = pSelect(dc, bm);
    HBRUSH r_br = pBrush(RGB(255, 0, 0));
    HBRUSH b_br = pBrush(RGB(0, 0, 255));
    HBRUSH g_br = pBrush(RGB(0, 255, 0));

    /* 135 entries: exercises 3 chunks (64 + 64 + 7) */
    POLYPATBLT_T rects[135];
    for (int i = 0; i < 135; i++) {
        rects[i].x = 8; rects[i].y = 0; rects[i].w = 8; rects[i].h = 8; rects[i].hBrush = b_br;
    }
    rects[0].x = 0;  rects[0].y = 0; rects[0].w = 8; rects[0].h = 8; rects[0].hBrush = r_br;
    rects[134].x = 16; rects[134].y = 0; rects[134].w = 8; rects[134].h = 8; rects[134].hBrush = g_br;

    CHECK(pPolyPatBlt(dc, PATCOPY, rects, 135, 0) == TRUE, "PolyPatBlt 135 rects (3 chunks)");
    CHECK((px[2 * 32 + 2] & 0xFFFFFFu) == 0xFF0000u, "PolyPatBlt chunk0 red (got 0x%08x)", px[2 * 32 + 2]);
    CHECK((px[2 * 32 + 10] & 0xFFFFFFu) == 0x0000FFu, "PolyPatBlt chunk1 blue (got 0x%08x)", px[2 * 32 + 10]);
    CHECK((px[2 * 32 + 18] & 0xFFFFFFu) == 0x00FF00u, "PolyPatBlt chunk2 green (got 0x%08x)", px[2 * 32 + 18]);

    /* Huge count near UINT32_MAX must fail cleanly without wrapping/hanging */
    CHECK(pPolyPatBlt(dc, PATCOPY, rects, 0xFFFFFFFFu, 0) == FALSE, "PolyPatBlt count=UINT32_MAX fails");

    /* Straddling pPoly across RW|NOACCESS boundary at entry 65 */
    POLYPATBLT_T *straddle = (POLYPATBLT_T *)(g_rw_na + 0x1000 - 64 * sizeof(POLYPATBLT_T));
    memcpy(straddle, rects, 64 * sizeof(POLYPATBLT_T));
    CHECK(pPolyPatBlt(dc, PATCOPY, straddle, 64, 0) == TRUE, "PolyPatBlt exact 64 at RW|NA boundary");
    CHECK(pPolyPatBlt(dc, PATCOPY, straddle, 65, 0) == FALSE, "PolyPatBlt 65 crossing into NOACCESS fails");

    pSelect(dc, old_bm);
    pDelObj(r_br); pDelObj(b_br); pDelObj(g_br); pDelObj(bm); pDelDC(dc);
}

/* ==================================================================
 * 3. P2 #6: mscms TranslateBitmapBits & CheckBitmapBits (>2*256 chunks)
 * ================================================================== */
typedef struct {
    DWORD dwType;
    PVOID pProfileData;
    DWORD cbDataSize;
} TEST_PROFILE_T;

static void test_mscms_chunks(void)
{
    HMODULE m = LoadLibraryA("mscms.dll");
    CHECK(m != NULL, "mscms loaded");
    if (!m) return;

    typedef BOOL   (WINAPI *fn_CreateProfLcsW)(LPLOGCOLORSPACEW, PBYTE *);
    typedef HANDLE (WINAPI *fn_OpenProfW)(TEST_PROFILE_T *, DWORD, DWORD, DWORD);
    typedef BOOL   (WINAPI *fn_CloseProf)(HANDLE);
    typedef HANDLE (WINAPI *fn_CreateXformW)(LPLOGCOLORSPACEW, HANDLE, HANDLE, DWORD);
    typedef BOOL   (WINAPI *fn_DelXform)(HANDLE);
    typedef BOOL   (WINAPI *fn_TransBits)(HANDLE, PVOID, DWORD, DWORD, DWORD, DWORD, PVOID, DWORD, DWORD, PVOID, LPARAM);
    typedef BOOL   (WINAPI *fn_CheckBits)(HANDLE, PVOID, DWORD, DWORD, DWORD, DWORD, PBYTE, PVOID, LPARAM);

    fn_CreateProfLcsW pFromLcs = (fn_CreateProfLcsW)(void *)GetProcAddress(m, "CreateProfileFromLogColorSpaceW");
    fn_OpenProfW pOpen = (fn_OpenProfW)(void *)GetProcAddress(m, "OpenColorProfileW");
    fn_CloseProf pClose = (fn_CloseProf)(void *)GetProcAddress(m, "CloseColorProfile");
    fn_CreateXformW pXform = (fn_CreateXformW)(void *)GetProcAddress(m, "CreateColorTransformW");
    fn_DelXform pDelX = (fn_DelXform)(void *)GetProcAddress(m, "DeleteColorTransform");
    fn_TransBits pTrans = (fn_TransBits)(void *)GetProcAddress(m, "TranslateBitmapBits");
    fn_CheckBits pCheck = (fn_CheckBits)(void *)GetProcAddress(m, "CheckBitmapBits");
    CHECK(pFromLcs && pOpen && pClose && pXform && pDelX && pTrans && pCheck, "mscms procs");
    if (!pFromLcs || !pOpen || !pClose || !pXform || !pDelX || !pTrans || !pCheck) return;

    LOGCOLORSPACEW lcs;
    memset(&lcs, 0, sizeof lcs);
    lcs.lcsSignature = 0x50534F43u; /* LCS_SIGNATURE */
    lcs.lcsVersion = 0x400;
    lcs.lcsSize = sizeof lcs;
    lcs.lcsCSType = LCS_CALIBRATED_RGB;
    lcs.lcsEndpoints.ciexyzRed.ciexyzX = 0x28F5C28F;
    lcs.lcsEndpoints.ciexyzRed.ciexyzY = 0x1547AE14;
    lcs.lcsEndpoints.ciexyzRed.ciexyzZ = 0x01EB851F;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzX = 0x13333333;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzY = 0x26666666;
    lcs.lcsEndpoints.ciexyzGreen.ciexyzZ = 0x06666666;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzX = 0x0999999A;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzY = 0x03D70A3D;
    lcs.lcsEndpoints.ciexyzBlue.ciexyzZ = 0x328F5C29;
    lcs.lcsGammaRed = 0x00023333;
    lcs.lcsGammaGreen = 0x00023333;
    lcs.lcsGammaBlue = 0x00023333;

    BYTE *icc = NULL;
    CHECK(pFromLcs(&lcs, &icc) && icc != NULL, "CreateProfileFromLogColorSpaceW");
    if (!icc) return;
    TEST_PROFILE_T pr = { 2 /* PROFILE_MEMBUFFER */, icc, (DWORD)GlobalSize(icc) };
    HANDLE hp = pOpen(&pr, 1 /* PROFILE_READ */, 0, 3);
    HANDLE hx = hp ? pXform(&lcs, hp, NULL, 0) : NULL;
    CHECK(hp && hx, "mscms profile & transform");

    if (hx) {
        enum { W = 520 }; /* 256 + 256 + 8 */
        BYTE src[W * 3], dst[W * 4], gamut[W];
        for (int i = 0; i < W; i++) {
            src[i * 3 + 0] = 10;
            src[i * 3 + 1] = 128;
            src[i * 3 + 2] = 250;
        }
        memset(dst, 0xAA, sizeof dst);
        memset(gamut, 0x77, sizeof gamut);

        CHECK(pTrans(hx, src, 2 /* BM_RGBTRIPLETS */, W, 1, W * 3, dst, 8 /* BM_xRGBQUADS */, W * 4, NULL, 0) == TRUE,
              "TranslateBitmapBits W=520 (3 chunks)");
        CHECK(dst[2] > 230 && dst[3] == 0 &&
              dst[256 * 4 + 2] == dst[2] && dst[256 * 4 + 3] == 0 &&
              dst[519 * 4 + 2] == dst[2] && dst[519 * 4 + 3] == 0,
              "TranslateBitmapBits chunk 0/1/2 parity");
        CHECK(pTrans(hx, src, 2, 0xFFFFFFFFu, 1, 0, dst, 8, 0, NULL, 0) == FALSE,
              "TranslateBitmapBits width=UINT32_MAX fails");

        CHECK(pCheck(hx, src, 2 /* BM_RGBTRIPLETS */, W, 1, W * 3, gamut, NULL, 0) == TRUE,
              "CheckBitmapBits W=520 (3 chunks)");
        CHECK(gamut[0] == 0 && gamut[256] == 0 && gamut[519] == 0,
              "CheckBitmapBits chunk 0/1/2 results");
        CHECK(pCheck(hx, src, 2, 0xFFFFFFFFu, 1, 0, gamut, NULL, 0) == FALSE,
              "CheckBitmapBits width=UINT32_MAX fails");

        pDelX(hx);
    }
    if (hp) pClose(hp);
    GlobalFree(icc);
}

/* ==================================================================
 * 4. P2 #6: wininet UrlCacheCheckEntriesExist (>2*64 batches)
 * ================================================================== */
static void test_wininet_chunks(void)
{
    HMODULE wi = LoadLibraryA("wininet.dll");
    CHECK(wi != NULL, "wininet loaded");
    if (!wi) return;

    typedef DWORD (WINAPI *fn_CheckExist)(const WCHAR **, DWORD, BOOL *);
    fn_CheckExist pCheck = (fn_CheckExist)(void *)GetProcAddress(wi, "UrlCacheCheckEntriesExist");
    CHECK(pCheck != NULL, "UrlCacheCheckEntriesExist export");
    if (!pCheck) return;

    enum { N = 135 }; /* 64 + 64 + 7 */
    const WCHAR *urls[N];
    BOOL exist[N];
    for (int i = 0; i < N; i++) {
        urls[i] = L"http://h89-p2-av2.invalid/nonexistent";
        exist[i] = 0x55555555;
    }
    DWORD rc = pCheck(urls, N, exist);
    CHECK(rc == ERROR_SUCCESS, "UrlCacheCheckEntriesExist N=135 rc=%lu", (unsigned long)rc);
    CHECK(exist[0] == FALSE && exist[64] == FALSE && exist[134] == FALSE,
          "UrlCacheCheckEntriesExist batch 0/1/2 written");

    rc = pCheck(urls, 0xFFFFFFFFu, exist);
    CHECK(rc == ERROR_INVALID_PARAMETER, "UrlCacheCheckEntriesExist count=UINT32_MAX rc=%lu", (unsigned long)rc);
}

/* ==================================================================
 * 5. P2 #6: dwrite GetGdiCompatibleGlyphAdvances & dwrite_text GetGlyphPlacements
 * ================================================================== */
static void test_dwrite_chunks(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "dwrite loaded");
    if (!dw) return;

    typedef HRESULT (WINAPI *fn_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    fn_DWriteCreateFactory pCreate = (fn_DWriteCreateFactory)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory export");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteFontCollection *coll = NULL;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    if (IDWriteFactory_GetSystemFontCollection(fac, &coll, FALSE) == S_OK && coll &&
        IDWriteFontCollection_GetFontFamilyCount(coll) > 0 &&
        IDWriteFontCollection_GetFontFamily(coll, 0, &fam) == S_OK && fam &&
        IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font) == S_OK && font) {
        IDWriteFont_CreateFontFace(font, &face);
    }

    if (face) {
        UINT32 cp = 'A';
        UINT16 gA = 0;
        IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &gA);

        /* 520 glyphs (> 2 * 256): exercises GetGdiCompatibleGlyphAdvances chunk loop */
        IDWriteFontFace1 *fc1 = NULL;
        hr = IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace1, (void **)&fc1);
        CHECK(hr == S_OK && fc1, "QueryInterface IDWriteFontFace1 hr=0x%08lx", (unsigned long)hr);
        if (fc1) {
            enum { NG = 520 };
            UINT16 glyphs[NG];
            INT32 adv[NG];
            for (int i = 0; i < NG; i++) { glyphs[i] = gA; adv[i] = -12345; }
            hr = IDWriteFontFace1_GetGdiCompatibleGlyphAdvances(fc1, 16.0f, 1.0f, NULL, TRUE, FALSE, NG, glyphs, adv);
            CHECK(hr == S_OK, "GetGdiCompatibleGlyphAdvances n=520 hr=0x%08lx", (unsigned long)hr);
            CHECK(adv[0] != -12345 && adv[256] == adv[0] && adv[519] == adv[0],
                  "GetGdiCompatibleGlyphAdvances chunk 0/1/2 parity (%d/%d/%d)", (int)adv[0], (int)adv[256], (int)adv[519]);

            hr = IDWriteFontFace1_GetGdiCompatibleGlyphAdvances(fc1, 16.0f, 1.0f, NULL, TRUE, FALSE, 256, glyphs, adv);
            CHECK(hr == S_OK && adv[255] == adv[0], "GetGdiCompatibleGlyphAdvances n=256 exact chunk hr=0x%08lx", (unsigned long)hr);
            hr = IDWriteFontFace1_GetGdiCompatibleGlyphAdvances(fc1, 16.0f, 1.0f, NULL, TRUE, FALSE, 257, glyphs, adv);
            CHECK(hr == S_OK && adv[256] == adv[0], "GetGdiCompatibleGlyphAdvances n=257 boundary+1 hr=0x%08lx", (unsigned long)hr);
            hr = IDWriteFontFace1_GetGdiCompatibleGlyphAdvances(fc1, 16.0f, 1.0f, NULL, TRUE, FALSE, 0, NULL, NULL);
            CHECK(hr == S_OK, "GetGdiCompatibleGlyphAdvances n=0 hr=0x%08lx", (unsigned long)hr);
            IDWriteFontFace1_Release(fc1);
        }

        /* 135 glyphs (> 2 * 64): exercises snapshot_zws & GetGlyphPlacements chunk loops */
        IDWriteTextAnalyzer *ta = NULL;
        hr = IDWriteFactory_CreateTextAnalyzer(fac, &ta);
        CHECK(hr == S_OK && ta, "CreateTextAnalyzer hr=0x%08lx", (unsigned long)hr);
        if (ta) {
            enum { NP = 135 };
            WCHAR text[NP];
            UINT16 clusters[NP], pglyphs[NP];
            DWRITE_SHAPING_TEXT_PROPERTIES tprops[NP];
            DWRITE_SHAPING_GLYPH_PROPERTIES gprops[NP];
            FLOAT padv[NP];
            DWRITE_GLYPH_OFFSET poff[NP];
            DWRITE_SCRIPT_ANALYSIS sa;
            memset(&sa, 0, sizeof sa);
            sa.script = 1;
            for (int i = 0; i < NP; i++) {
                text[i] = L'A';
                clusters[i] = (UINT16)i;
                pglyphs[i] = gA;
                memset(&tprops[i], 0, sizeof tprops[i]);
                memset(&gprops[i], 0, sizeof gprops[i]);
                padv[i] = -1.0f;
                poff[i].advanceOffset = 0.0f;
                poff[i].ascenderOffset = 0.0f;
            }
            hr = IDWriteTextAnalyzer_GetGlyphPlacements(ta, text, clusters, tprops, NP,
                pglyphs, gprops, NP, face, 16.0f, FALSE, FALSE, &sa, L"en-us",
                NULL, NULL, 0, padv, poff);
            CHECK(hr == S_OK, "GetGlyphPlacements n=135 hr=0x%08lx", (unsigned long)hr);
            CHECK(padv[0] >= 0.0f && padv[64] == padv[0] && padv[134] == padv[0],
                  "GetGlyphPlacements chunk 0/1/2 parity");

            hr = IDWriteTextAnalyzer_GetGlyphPlacements(ta, text, clusters, tprops, NP,
                pglyphs, gprops, 0xFFFFFFFFu, face, 16.0f, FALSE, FALSE, &sa, L"en-us",
                NULL, NULL, 0, padv, poff);
            CHECK(hr == E_INVALIDARG, "GetGlyphPlacements n=UINT32_MAX hr=0x%08lx", (unsigned long)hr);

            IDWriteTextAnalyzer_Release(ta);
        }
        IDWriteFontFace_Release(face);
    }

    if (font) IDWriteFont_Release(font);
    if (fam) IDWriteFontFamily_Release(fam);
    if (coll) IDWriteFontCollection_Release(coll);
    IDWriteFactory_Release(fac);
}

int main(void)
{
    init_guard_pages();
    CHECK(g_ro_page && g_noaccess && g_rw_ro && g_rw_na, "guard pages allocated");
    if (g_ro_page && g_noaccess && g_rw_ro && g_rw_na) {
        test_enum_idlist_next();
        test_polypatblt();
        test_mscms_chunks();
        test_wininet_chunks();
        test_dwrite_chunks();
    }
    free_guard_pages();
    if (fails) {
        printf("TEST_H89_P2_AV2_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H89_P2_AV2_1440 OK\n");
    return 0;
}

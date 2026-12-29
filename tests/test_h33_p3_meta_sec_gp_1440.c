/*
 * Regression tests for Push 287 P3 fixes:
 *  1. RF-1 (src/metafile.cpp): EMF reversed/empty rectangles (MM_TEXT + MM_LOMETRIC),
 *     Ellipse/RoundRect/Arc, reversed FillRect/InvertRect EMR_BITBLT rclBounds, and
 *     GM_COMPATIBLE MM_LOMETRIC PlayEnhMetaFileRecord adjustment.
 *  2. SEC-4 (src/security_objects.cpp): reading/writing security descriptor on a deleted
 *     registry key returns ERROR_KEY_DELETED (1018) / STATUS_KEY_DELETED (0xC000017C),
 *     handle access check precedes key-deleted (ERROR_ACCESS_DENIED = 5), invalid handle
 *     still returns ERROR_INVALID_HANDLE (6).
 *  3. H33-CONT-16 (src/gdiplus.cpp): concurrent read-mostly GpImage validation / GpImgBusyPin
 *     save-to-stream + concurrent create/dispose + multi-frame TIFF save/flush under rwlock.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <objbase.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== 1. RF-1 (metafile.cpp) */

typedef struct {
    int count;
    int rect_count;
    int bitblt_count;
    RECT last_rect;
    RECT last_blt_bounds;
    int last_blt_cx;
    int last_blt_cy;
} EmfScan;

static int CALLBACK scan_emf_proc(HDC hdc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nobj, LPARAM lp)
{
    (void)hdc; (void)ht; (void)nobj;
    EmfScan *s = (EmfScan *)lp;
    s->count++;
    if (rec->iType == EMR_RECTANGLE || rec->iType == EMR_ELLIPSE ||
        rec->iType == EMR_ROUNDRECT || rec->iType == EMR_ARC) {
        s->rect_count++;
        s->last_rect.left   = (LONG)rec->dParm[0];
        s->last_rect.top    = (LONG)rec->dParm[1];
        s->last_rect.right  = (LONG)rec->dParm[2];
        s->last_rect.bottom = (LONG)rec->dParm[3];
    } else if (rec->iType == EMR_BITBLT) {
        s->bitblt_count++;
        s->last_blt_bounds.left   = (LONG)rec->dParm[0];
        s->last_blt_bounds.top    = (LONG)rec->dParm[1];
        s->last_blt_bounds.right  = (LONG)rec->dParm[2];
        s->last_blt_bounds.bottom = (LONG)rec->dParm[3];
        s->last_blt_cx = (int)(LONG)rec->dParm[6];
        s->last_blt_cy = (int)(LONG)rec->dParm[7];
    }
    return 1;
}

static int count_nonwhite_dib(HDC memdc, const DWORD *px, int w, int h, RECT *bbox)
{
    (void)memdc;
    int cnt = 0;
    bbox->left = w; bbox->top = h; bbox->right = -1; bbox->bottom = -1;
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
            if ((px[y * w + x] & 0x00FFFFFFu) != 0x00FFFFFFu) {
                cnt++;
                if (x < bbox->left) bbox->left = x;
                if (y < bbox->top) bbox->top = y;
                if (x > bbox->right) bbox->right = x;
                if (y > bbox->bottom) bbox->bottom = y;
            }
        }
    }
    return cnt;
}

static void test_rf1_metafile(void)
{
    HDC ref = CreateCompatibleDC(NULL);
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 100;
    bmi.bmiHeader.biHeight = -100;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    DWORD *bits = NULL;
    HBITMAP dib = CreateDIBSection(ref, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    HGDIOBJ old_bmp = SelectObject(ref, dib);
    CHECK(ref && dib && bits, "create DIB");

    HBRUSH blue = CreateSolidBrush(RGB(0, 0, 255));
    HPEN null_pen = (HPEN)GetStockObject(NULL_PEN);

    /* 1a. MM_TEXT Rectangle: all 4 orientations produce identical (10,20,59,49) record + bounds + 1500 px */
    const int rects[4][4] = {
        { 10, 20, 60, 50 }, /* normal */
        { 10, 50, 60, 20 }, /* y_up */
        { 60, 20, 10, 50 }, /* right_to_left */
        { 60, 50, 10, 20 }, /* both */
    };
    const char *names[4] = { "normal", "y_up", "right_to_left", "both" };
    for (int i = 0; i < 4; i++) {
        HDC edc = CreateEnhMetaFileW(ref, NULL, NULL, NULL);
        HGDIOBJ ob = SelectObject(edc, blue);
        CHECK(Rectangle(edc, rects[i][0], rects[i][1], rects[i][2], rects[i][3]), "Rectangle %s", names[i]);
        SelectObject(edc, ob);
        HENHMETAFILE hemf = CloseEnhMetaFile(edc);
        CHECK(hemf != NULL, "CloseEnhMetaFile %s", names[i]);

        ENHMETAHEADER hdr;
        memset(&hdr, 0, sizeof(hdr));
        CHECK(GetEnhMetaFileHeader(hemf, sizeof(hdr), &hdr) > 0, "hdr %s", names[i]);
        CHECK(hdr.rclBounds.left == 10 && hdr.rclBounds.top == 20 &&
              hdr.rclBounds.right == 59 && hdr.rclBounds.bottom == 49,
              "MM_TEXT bounds %s: got (%ld,%ld,%ld,%ld)", names[i],
              hdr.rclBounds.left, hdr.rclBounds.top, hdr.rclBounds.right, hdr.rclBounds.bottom);

        EmfScan sc;
        memset(&sc, 0, sizeof(sc));
        EnumEnhMetaFile(NULL, hemf, scan_emf_proc, &sc, NULL);
        CHECK(sc.rect_count == 1 &&
              sc.last_rect.left == 10 && sc.last_rect.top == 20 &&
              sc.last_rect.right == 59 && sc.last_rect.bottom == 49,
              "MM_TEXT EMR_RECTANGLE %s: count=%d (%ld,%ld,%ld,%ld)", names[i], sc.rect_count,
              sc.last_rect.left, sc.last_rect.top, sc.last_rect.right, sc.last_rect.bottom);

        memset(bits, 0xFF, 100 * 100 * sizeof(DWORD));
        RECT play_rc = { 10, 20, 59, 49 };
        CHECK(PlayEnhMetaFile(ref, hemf, &play_rc), "PlayEnhMetaFile %s", names[i]);
        RECT bb;
        int n = count_nonwhite_dib(ref, bits, 100, 100, &bb);
        CHECK(n == 1500 && bb.left == 10 && bb.top == 20 && bb.right == 59 && bb.bottom == 49,
              "MM_TEXT play %s: n=%d bb=(%ld,%ld-%ld,%ld)", names[i], n, bb.left, bb.top, bb.right, bb.bottom);
        DeleteEnhMetaFile(hemf);
    }

    /* 1b. MM_TEXT empty Rectangle records nothing and leaves bounds empty (0,0,-1,-1) */
    {
        HDC edc = CreateEnhMetaFileW(ref, NULL, NULL, NULL);
        HGDIOBJ ob = SelectObject(edc, blue);
        CHECK(Rectangle(edc, 10, 20, 10, 50), "Rectangle empty");
        SelectObject(edc, ob);
        HENHMETAFILE hemf = CloseEnhMetaFile(edc);
        ENHMETAHEADER hdr;
        memset(&hdr, 0, sizeof(hdr));
        GetEnhMetaFileHeader(hemf, sizeof(hdr), &hdr);
        CHECK(hdr.rclBounds.left == 0 && hdr.rclBounds.top == 0 &&
              hdr.rclBounds.right == -1 && hdr.rclBounds.bottom == -1,
              "empty rect bounds: (%ld,%ld,%ld,%ld)",
              hdr.rclBounds.left, hdr.rclBounds.top, hdr.rclBounds.right, hdr.rclBounds.bottom);
        EmfScan sc;
        memset(&sc, 0, sizeof(sc));
        EnumEnhMetaFile(NULL, hemf, scan_emf_proc, &sc, NULL);
        CHECK(sc.rect_count == 0, "empty rect should emit 0 EMR_RECTANGLE, got %d", sc.rect_count);
        DeleteEnhMetaFile(hemf);
    }

    /* 1c. MM_LOMETRIC Rectangle: all 4 orientations produce identical sorted record + bounds, empty emits nothing */
    {
        const int lrects[4][4] = {
            { 50, -100, 300, -250 },
            { 50, -250, 300, -100 },
            { 300, -100, 50, -250 },
            { 300, -250, 50, -100 },
        };
        RECT first_rec = { 0, 0, 0, 0 };
        RECTL first_bounds = { 0, 0, 0, 0 };
        for (int i = 0; i < 4; i++) {
            HDC edc = CreateEnhMetaFileW(ref, NULL, NULL, NULL);
            SetMapMode(edc, MM_LOMETRIC);
            POINT u[2] = { { 0, 0 }, { 1, 1 } };
            DPtoLP(edc, u, 2);
            int dx = u[1].x - u[0].x, dy = u[1].y - u[0].y;
            HGDIOBJ ob = SelectObject(edc, blue);
            CHECK(Rectangle(edc, lrects[i][0], lrects[i][1], lrects[i][2], lrects[i][3]),
                  "LOMETRIC Rectangle %s", names[i]);
            SelectObject(edc, ob);
            HENHMETAFILE hemf = CloseEnhMetaFile(edc);

            ENHMETAHEADER hdr;
            memset(&hdr, 0, sizeof(hdr));
            GetEnhMetaFileHeader(hemf, sizeof(hdr), &hdr);
            EmfScan sc;
            memset(&sc, 0, sizeof(sc));
            EnumEnhMetaFile(NULL, hemf, scan_emf_proc, &sc, NULL);

            CHECK(sc.rect_count == 1, "LOMETRIC rect count %s: %d", names[i], sc.rect_count);
            CHECK(sc.last_rect.left == 50 && sc.last_rect.top == -100 &&
                  sc.last_rect.right == 300 - dx && sc.last_rect.bottom == -250 - dy,
                  "LOMETRIC rec %s: got (%ld,%ld,%ld,%ld) want (50,-100,%d,%d)", names[i],
                  sc.last_rect.left, sc.last_rect.top, sc.last_rect.right, sc.last_rect.bottom,
                  300 - dx, -250 - dy);
            CHECK(hdr.rclBounds.right >= hdr.rclBounds.left && hdr.rclBounds.bottom >= hdr.rclBounds.top,
                  "LOMETRIC bounds non-empty %s", names[i]);
            if (i == 0) {
                first_rec = sc.last_rect;
                first_bounds = hdr.rclBounds;
            } else {
                CHECK(memcmp(&first_rec, &sc.last_rect, sizeof(RECT)) == 0, "LOMETRIC rec match %s", names[i]);
                CHECK(memcmp(&first_bounds, &hdr.rclBounds, sizeof(RECT)) == 0, "LOMETRIC bounds match %s", names[i]);
            }
            DeleteEnhMetaFile(hemf);
        }

        /* Empty LOMETRIC Rectangle emits nothing */
        HDC edc = CreateEnhMetaFileW(ref, NULL, NULL, NULL);
        SetMapMode(edc, MM_LOMETRIC);
        Rectangle(edc, 50, -100, 50, -250);
        HENHMETAFILE hemf = CloseEnhMetaFile(edc);
        EmfScan sc;
        memset(&sc, 0, sizeof(sc));
        EnumEnhMetaFile(NULL, hemf, scan_emf_proc, &sc, NULL);
        CHECK(sc.rect_count == 0, "LOMETRIC empty rect emits 0 records, got %d", sc.rect_count);
        DeleteEnhMetaFile(hemf);
    }

    /* 1d. Reversed FillRect / InvertRect EMR_BITBLT rclBounds and negative sizes */
    {
        HDC edc = CreateEnhMetaFileW(ref, NULL, NULL, NULL);
        RECT rc = { 60, 50, 10, 20 };
        CHECK(FillRect(edc, &rc, blue) != 0, "FillRect reversed");
        HENHMETAFILE hemf = CloseEnhMetaFile(edc);
        ENHMETAHEADER hdr;
        memset(&hdr, 0, sizeof(hdr));
        GetEnhMetaFileHeader(hemf, sizeof(hdr), &hdr);
        EmfScan sc;
        memset(&sc, 0, sizeof(sc));
        EnumEnhMetaFile(NULL, hemf, scan_emf_proc, &sc, NULL);
        CHECK(sc.bitblt_count == 1 && sc.last_blt_cx == -50 && sc.last_blt_cy == -30,
              "FillRect reversed bitblt: cnt=%d cx=%d cy=%d", sc.bitblt_count, sc.last_blt_cx, sc.last_blt_cy);
        CHECK(sc.last_blt_bounds.left == 10 && sc.last_blt_bounds.top == 20 &&
              sc.last_blt_bounds.right == 59 && sc.last_blt_bounds.bottom == 49,
              "FillRect reversed rclBounds: (%ld,%ld,%ld,%ld)",
              sc.last_blt_bounds.left, sc.last_blt_bounds.top,
              sc.last_blt_bounds.right, sc.last_blt_bounds.bottom);
        CHECK(hdr.rclBounds.left == 10 && hdr.rclBounds.top == 20 &&
              hdr.rclBounds.right == 59 && hdr.rclBounds.bottom == 49,
              "FillRect reversed hdr bounds: (%ld,%ld,%ld,%ld)",
              hdr.rclBounds.left, hdr.rclBounds.top, hdr.rclBounds.right, hdr.rclBounds.bottom);
        DeleteEnhMetaFile(hemf);

        /* Empty FillRect -> empty rclBounds */
        edc = CreateEnhMetaFileW(ref, NULL, NULL, NULL);
        RECT erc = { 10, 20, 10, 50 };
        FillRect(edc, &erc, blue);
        hemf = CloseEnhMetaFile(edc);
        memset(&sc, 0, sizeof(sc));
        EnumEnhMetaFile(NULL, hemf, scan_emf_proc, &sc, NULL);
        CHECK(sc.bitblt_count == 1 &&
              sc.last_blt_bounds.right < sc.last_blt_bounds.left,
              "FillRect empty rclBounds: (%ld,%ld,%ld,%ld)",
              sc.last_blt_bounds.left, sc.last_blt_bounds.top,
              sc.last_blt_bounds.right, sc.last_blt_bounds.bottom);
        DeleteEnhMetaFile(hemf);
    }

    /* 1e. Reversed Ellipse & RoundRect + empty Ellipse/RoundRect */
    {
        HDC edc = CreateEnhMetaFileW(ref, NULL, NULL, NULL);
        Ellipse(edc, 60, 50, 10, 20);
        Ellipse(edc, 10, 20, 10, 50);
        RoundRect(edc, 60, 50, 10, 20, 4, 4);
        RoundRect(edc, 10, 20, 60, 20, 4, 4);
        HENHMETAFILE hemf = CloseEnhMetaFile(edc);
        EmfScan sc;
        memset(&sc, 0, sizeof(sc));
        EnumEnhMetaFile(NULL, hemf, scan_emf_proc, &sc, NULL);
        CHECK(sc.rect_count == 2 &&
              sc.last_rect.left == 10 && sc.last_rect.top == 20 &&
              sc.last_rect.right == 59 && sc.last_rect.bottom == 49,
              "Ellipse+RoundRect reversed/empty: cnt=%d last=(%ld,%ld,%ld,%ld)", sc.rect_count,
              sc.last_rect.left, sc.last_rect.top, sc.last_rect.right, sc.last_rect.bottom);
        DeleteEnhMetaFile(hemf);
    }

    /* 1f. Edge cases: empty PatBlt at INT_MIN, extreme WindowOrgEx/ViewportOrgEx, narrow reversed MM_LOMETRIC */
    {
        /* Empty PatBlt at INT_MIN must keep rclBounds & header bounds empty (no INT_MIN - 1 wrap) */
        HDC edc = CreateEnhMetaFileW(ref, NULL, NULL, NULL);
        CHECK(PatBlt(edc, INT_MIN, 10, 0, 20, PATCOPY), "PatBlt empty at INT_MIN");
        HENHMETAFILE hemf = CloseEnhMetaFile(edc);
        ENHMETAHEADER hdr;
        memset(&hdr, 0, sizeof(hdr));
        GetEnhMetaFileHeader(hemf, sizeof(hdr), &hdr);
        EmfScan sc;
        memset(&sc, 0, sizeof(sc));
        EnumEnhMetaFile(NULL, hemf, scan_emf_proc, &sc, NULL);
        CHECK(sc.bitblt_count == 1 && sc.last_blt_bounds.right < sc.last_blt_bounds.left &&
              hdr.rclBounds.right < hdr.rclBounds.left,
              "INT_MIN empty PatBlt bounds: blt=(%ld,%ld,%ld,%ld) hdr=(%ld,%ld,%ld,%ld)",
              sc.last_blt_bounds.left, sc.last_blt_bounds.top, sc.last_blt_bounds.right, sc.last_blt_bounds.bottom,
              hdr.rclBounds.left, hdr.rclBounds.top, hdr.rclBounds.right, hdr.rclBounds.bottom);
        DeleteEnhMetaFile(hemf);

        /* Extreme SetWindowOrgEx(INT_MAX, INT_MAX): DPtoLP({1,1})-DPtoLP({0,0}) wraps safely to (1,1) */
        edc = CreateEnhMetaFileW(ref, NULL, NULL, NULL);
        SetWindowOrgEx(edc, INT_MAX, INT_MAX, NULL);
        CHECK(Rectangle(edc, 60, 50, 10, 20), "Rectangle under WindowOrg INT_MAX");
        hemf = CloseEnhMetaFile(edc);
        memset(&sc, 0, sizeof(sc));
        EnumEnhMetaFile(NULL, hemf, scan_emf_proc, &sc, NULL);
        CHECK(sc.rect_count == 1 && sc.last_rect.left == 10 && sc.last_rect.top == 20 &&
              sc.last_rect.right == 59 && sc.last_rect.bottom == 49,
              "WindowOrg INT_MAX rect: (%ld,%ld,%ld,%ld)",
              sc.last_rect.left, sc.last_rect.top, sc.last_rect.right, sc.last_rect.bottom);
        DeleteEnhMetaFile(hemf);

        /* Narrow reversed MM_LOMETRIC box (1 logical unit < 1 pixel, LPtoDP ties) still sorts corners */
        edc = CreateEnhMetaFileW(ref, NULL, NULL, NULL);
        SetMapMode(edc, MM_LOMETRIC);
        POINT u[2] = { { 0, 0 }, { 1, 1 } };
        DPtoLP(edc, u, 2);
        int dx = (int)((DWORD)u[1].x - (DWORD)u[0].x), dy = (int)((DWORD)u[1].y - (DWORD)u[0].y);
        CHECK(Rectangle(edc, 50, -101, 49, -100), "narrow reversed MM_LOMETRIC");
        hemf = CloseEnhMetaFile(edc);
        memset(&sc, 0, sizeof(sc));
        EnumEnhMetaFile(NULL, hemf, scan_emf_proc, &sc, NULL);
        CHECK(sc.rect_count == 1 && sc.last_rect.left == 49 && sc.last_rect.top == -100 &&
              sc.last_rect.right == 50 - dx && sc.last_rect.bottom == -101 - dy,
              "narrow reversed LOMETRIC: (%ld,%ld,%ld,%ld) want (49,-100,%d,%d)",
              sc.last_rect.left, sc.last_rect.top, sc.last_rect.right, sc.last_rect.bottom,
              50 - dx, -101 - dy);
        DeleteEnhMetaFile(hemf);

        /* Saturated SetViewportOrgEx(INT_MAX, 0): LPtoDP ties at INT_MAX, still sorts reversed corners */
        edc = CreateEnhMetaFileW(ref, NULL, NULL, NULL);
        SetViewportOrgEx(edc, INT_MAX, 0, NULL);
        CHECK(Rectangle(edc, 60, 50, 10, 20), "saturated reversed rect");
        hemf = CloseEnhMetaFile(edc);
        memset(&sc, 0, sizeof(sc));
        EnumEnhMetaFile(NULL, hemf, scan_emf_proc, &sc, NULL);
        CHECK(sc.rect_count == 1 && sc.last_rect.left == 10 && sc.last_rect.top == 20 &&
              sc.last_rect.right == 59 && sc.last_rect.bottom == 49,
              "saturated ViewportOrg rect: (%ld,%ld,%ld,%ld)",
              sc.last_rect.left, sc.last_rect.top, sc.last_rect.right, sc.last_rect.bottom);
        DeleteEnhMetaFile(hemf);
    }

    /* 1g. Direct PlayEnhMetaFileRecord in GM_COMPATIBLE + MM_LOMETRIC */
    {
        memset(bits, 0xFF, 100 * 100 * sizeof(DWORD));
        int sv = SaveDC(ref);
        SetGraphicsMode(ref, GM_COMPATIBLE);
        SetMapMode(ref, MM_LOMETRIC);
        HGDIOBJ ob = SelectObject(ref, blue);
        HGDIOBJ op = SelectObject(ref, null_pen);
        POINT u[2] = { { 0, 0 }, { 1, 1 } };
        DPtoLP(ref, u, 2);
        struct { DWORD type; DWORD size; LONG l, t, r, b; } rec = {
            EMR_RECTANGLE, 24, 50, -50, 150 - (u[1].x - u[0].x), -150 - (u[1].y - u[0].y)
        };
        CHECK(PlayEnhMetaFileRecord(ref, NULL, (const ENHMETARECORD *)&rec, 0), "PlayEnhMetaFileRecord LOMETRIC");
        SelectObject(ref, op);
        SelectObject(ref, ob);
        RestoreDC(ref, sv);
        RECT bb;
        int n = count_nonwhite_dib(ref, bits, 100, 100, &bb);
        CHECK(n > 1000 && bb.left >= 18 && bb.top >= 18 && bb.right <= 58 && bb.bottom <= 58,
              "PlayEnhMetaFileRecord LOMETRIC pixels: n=%d bb=(%ld,%ld-%ld,%ld)",
              n, bb.left, bb.top, bb.right, bb.bottom);
    }

    DeleteObject(blue);
    SelectObject(ref, old_bmp);
    DeleteObject(dib);
    DeleteDC(ref);
}

/* ================================================================== 2. SEC-4 (security_objects.cpp) */

typedef LONG (WINAPI *pfn_NtQuerySecurityObject)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, ULONG, PULONG);
typedef LONG (WINAPI *pfn_NtSetSecurityObject)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);

static void test_sec4_deleted_key_sd(void)
{
    WCHAR sub[128];
    swprintf(sub, 128, L"Software\\TitaniaTest_H33_SEC4_%lu", (unsigned long)GetCurrentProcessId());
    RegDeleteKeyW(HKEY_CURRENT_USER, sub);

    HKEY h_full = NULL, h_no_rc = NULL;
    DWORD disp = 0;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, REG_OPTION_VOLATILE,
                              KEY_ALL_ACCESS, NULL, &h_full, &disp);
    CHECK(rc == ERROR_SUCCESS && h_full, "create key: %ld", rc);

    rc = RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_SET_VALUE, &h_no_rc);
    CHECK(rc == ERROR_SUCCESS && h_no_rc, "open KEY_SET_VALUE: %ld", rc);

    SECURITY_DESCRIPTOR sd_abs;
    CHECK(InitializeSecurityDescriptor(&sd_abs, SECURITY_DESCRIPTOR_REVISION), "init SD");
    CHECK(SetSecurityDescriptorDacl(&sd_abs, TRUE, NULL, FALSE), "set null DACL");

    /* Sanity: live key works */
    BYTE buf[1024];
    DWORD sz = sizeof(buf);
    rc = RegGetKeySecurity(h_full, DACL_SECURITY_INFORMATION, buf, &sz);
    CHECK(rc == ERROR_SUCCESS, "live RegGetKeySecurity: %ld", rc);

    /* Delete the key while handles remain open */
    rc = RegDeleteKeyW(HKEY_CURRENT_USER, sub);
    CHECK(rc == ERROR_SUCCESS, "delete key: %ld", rc);

    /* Full-access handle on deleted key -> ERROR_KEY_DELETED (1018) across all APIs */
    sz = sizeof(buf);
    rc = RegGetKeySecurity(h_full, DACL_SECURITY_INFORMATION, buf, &sz);
    CHECK(rc == ERROR_KEY_DELETED, "deleted RegGetKeySecurity: got %ld want 1018", rc);

    rc = RegSetKeySecurity(h_full, DACL_SECURITY_INFORMATION, &sd_abs);
    CHECK(rc == ERROR_KEY_DELETED, "deleted RegSetKeySecurity: got %ld want 1018", rc);

    PSECURITY_DESCRIPTOR p_sd = NULL;
    DWORD gsi = GetSecurityInfo(h_full, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION,
                                NULL, NULL, NULL, NULL, &p_sd);
    CHECK(gsi == ERROR_KEY_DELETED && p_sd == NULL, "deleted GetSecurityInfo: got %lu want 1018", gsi);
    if (p_sd) LocalFree(p_sd);

    DWORD ssi = SetSecurityInfo(h_full, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION,
                                NULL, NULL, NULL, NULL);
    CHECK(ssi == ERROR_KEY_DELETED, "deleted SetSecurityInfo: got %lu want 1018", ssi);

    DWORD need = 0;
    SetLastError(0);
    BOOL gko = GetKernelObjectSecurity(h_full, DACL_SECURITY_INFORMATION, buf, sizeof(buf), &need);
    CHECK(!gko && GetLastError() == ERROR_KEY_DELETED,
          "deleted GetKernelObjectSecurity: ok=%d err=%lu want 1018", gko, GetLastError());

    SetLastError(0);
    BOOL sko = SetKernelObjectSecurity(h_full, DACL_SECURITY_INFORMATION, &sd_abs);
    CHECK(!sko && GetLastError() == ERROR_KEY_DELETED,
          "deleted SetKernelObjectSecurity: ok=%d err=%lu want 1018", sko, GetLastError());

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtQuerySecurityObject pNtQ = (pfn_NtQuerySecurityObject)GetProcAddress(nt, "NtQuerySecurityObject");
    pfn_NtSetSecurityObject pNtS = (pfn_NtSetSecurityObject)GetProcAddress(nt, "NtSetSecurityObject");
    if (pNtQ && pNtS) {
        ULONG nt_need = 0;
        LONG st = pNtQ(h_full, DACL_SECURITY_INFORMATION, buf, sizeof(buf), &nt_need);
        CHECK(st == (LONG)0xC000017C, "deleted NtQuerySecurityObject: 0x%08lX want 0xC000017C", (unsigned long)st);
        st = pNtS(h_full, DACL_SECURITY_INFORMATION, &sd_abs);
        CHECK(st == (LONG)0xC000017C, "deleted NtSetSecurityObject: 0x%08lX want 0xC000017C", (unsigned long)st);
    }

    /* Handle without READ_CONTROL / WRITE_DAC on deleted key -> ERROR_ACCESS_DENIED (5) */
    sz = sizeof(buf);
    rc = RegGetKeySecurity(h_no_rc, DACL_SECURITY_INFORMATION, buf, &sz);
    CHECK(rc == ERROR_ACCESS_DENIED, "no-rc deleted RegGetKeySecurity: got %ld want 5", rc);

    rc = RegSetKeySecurity(h_no_rc, DACL_SECURITY_INFORMATION, &sd_abs);
    CHECK(rc == ERROR_ACCESS_DENIED, "no-wd deleted RegSetKeySecurity: got %ld want 5", rc);

    RegCloseKey(h_no_rc);
    RegCloseKey(h_full);

    /* Closed handle -> ERROR_INVALID_HANDLE (6) */
    sz = sizeof(buf);
    rc = RegGetKeySecurity(h_full, DACL_SECURITY_INFORMATION, buf, &sz);
    CHECK(rc == ERROR_INVALID_HANDLE, "closed RegGetKeySecurity: got %ld want 6", rc);

    gsi = GetSecurityInfo(h_full, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, NULL, &p_sd);
    CHECK(gsi == ERROR_INVALID_HANDLE, "closed GetSecurityInfo: got %lu want 6", gsi);
}

/* ================================================================== 3. H33-CONT-16 (gdiplus.cpp) */

typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GpStartupIn;
typedef struct { GUID Guid; ULONG NumberOfValues; ULONG Type; void *Value; } GpEncParam;
typedef struct { UINT Count; GpEncParam Parameter[1]; } GpEncParams;

typedef int (WINAPI *pfn_GdiplusStartup)(ULONG_PTR *, const GpStartupIn *, void *);
typedef void (WINAPI *pfn_GdiplusShutdown)(ULONG_PTR);
typedef int (WINAPI *pfn_GdipCreateBitmapFromScan0)(int, int, int, int, BYTE *, void **);
typedef int (WINAPI *pfn_GdipDisposeImage)(void *);
typedef int (WINAPI *pfn_GdipSaveImageToStream)(void *, IStream *, const GUID *, const GpEncParams *);
typedef int (WINAPI *pfn_GdipSaveAddImage)(void *, void *, const GpEncParams *);
typedef int (WINAPI *pfn_GdipSaveAdd)(void *, const GpEncParams *);
typedef HRESULT (WINAPI *pfn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);

static const GUID kClsidBmp  = { 0x557cf400, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID kClsidTiff = { 0x557cf405, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID kEncSaveFlag = { 0x292266fc, 0xac40, 0x47bf, { 0x8c, 0xfc, 0xa8, 0x5b, 0x89, 0xa6, 0x55, 0xde } };

static pfn_GdipCreateBitmapFromScan0 gp_create_bmp;
static pfn_GdipDisposeImage gp_dispose;
static pfn_GdipSaveImageToStream gp_save_stream;
static pfn_GdipSaveAddImage gp_save_add_img;
static pfn_GdipSaveAdd gp_save_add;
static pfn_CreateStreamOnHGlobal p_create_stream;

typedef struct {
    void *shared_bmp;
    volatile LONG *stop;
    LONG saves;
    LONG errs;
} GpWorkerArg;

static DWORD WINAPI gp_reader_worker(LPVOID lp)
{
    GpWorkerArg *a = (GpWorkerArg *)lp;
    for (int i = 0; i < 60; i++) {
        IStream *st = NULL;
        if (FAILED(p_create_stream(NULL, TRUE, &st)) || !st) {
            InterlockedIncrement(&a->errs);
            continue;
        }
        int r = gp_save_stream(a->shared_bmp, st, &kClsidBmp, NULL);
        st->lpVtbl->Release(st);
        if (r == 0) InterlockedIncrement(&a->saves);
        else InterlockedIncrement(&a->errs);
    }
    return 0;
}

static DWORD WINAPI gp_churn_worker(LPVOID lp)
{
    GpWorkerArg *a = (GpWorkerArg *)lp;
    while (!InterlockedCompareExchange(a->stop, 0, 0)) {
        void *bmp = NULL;
        if (gp_create_bmp(16, 16, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0 && bmp) {
            int r = gp_dispose(bmp);
            if (r != 0) InterlockedIncrement(&a->errs);
        } else {
            InterlockedIncrement(&a->errs);
        }
    }
    return 0;
}

static void test_h33_cont16_gdiplus_rwlock(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(gp && ole, "load gdiplus/ole32");
    if (!gp || !ole) return;

    pfn_GdiplusStartup gp_startup = (pfn_GdiplusStartup)GetProcAddress(gp, "GdiplusStartup");
    pfn_GdiplusShutdown gp_shutdown = (pfn_GdiplusShutdown)GetProcAddress(gp, "GdiplusShutdown");
    gp_create_bmp = (pfn_GdipCreateBitmapFromScan0)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    gp_dispose = (pfn_GdipDisposeImage)GetProcAddress(gp, "GdipDisposeImage");
    gp_save_stream = (pfn_GdipSaveImageToStream)GetProcAddress(gp, "GdipSaveImageToStream");
    gp_save_add_img = (pfn_GdipSaveAddImage)GetProcAddress(gp, "GdipSaveAddImage");
    gp_save_add = (pfn_GdipSaveAdd)GetProcAddress(gp, "GdipSaveAdd");
    p_create_stream = (pfn_CreateStreamOnHGlobal)GetProcAddress(ole, "CreateStreamOnHGlobal");
    CHECK(gp_startup && gp_shutdown && gp_create_bmp && gp_dispose && gp_save_stream && p_create_stream,
          "resolve gdiplus/ole32 exports");

    ULONG_PTR tok = 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    CHECK(gp_startup(&tok, &in, NULL) == 0 && tok != 0, "GdiplusStartup");

    void *shared = NULL;
    CHECK(gp_create_bmp(16, 16, 0, 0x26200A /* 32bppARGB */, NULL, &shared) == 0 && shared, "create shared bmp");

    volatile LONG stop = 0;
    GpWorkerArg args[4];
    HANDLE th[5];
    for (int i = 0; i < 4; i++) {
        memset(&args[i], 0, sizeof(args[i]));
        args[i].shared_bmp = shared;
        args[i].stop = &stop;
        th[i] = CreateThread(NULL, 0, gp_reader_worker, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "spawn reader %d", i);
    }
    GpWorkerArg churn;
    memset(&churn, 0, sizeof(churn));
    churn.stop = &stop;
    th[4] = CreateThread(NULL, 0, gp_churn_worker, &churn, 0, NULL);
    CHECK(th[4] != NULL, "spawn churn");

    WaitForMultipleObjects(4, th, TRUE, 30000);
    InterlockedExchange(&stop, 1);
    WaitForSingleObject(th[4], 30000);
    for (int i = 0; i < 5; i++) CloseHandle(th[i]);

    LONG total_saves = 0, total_errs = churn.errs;
    for (int i = 0; i < 4; i++) {
        total_saves += args[i].saves;
        total_errs += args[i].errs;
    }
    CHECK(total_saves == 240 && total_errs == 0,
          "concurrent gdiplus rwlock saves=%ld errs=%ld", total_saves, total_errs);

    /* Multi-frame TIFF save + AddImage + Flush exercises both WrLock and RdLock enc_hold paths */
    if (gp_save_add_img && gp_save_add) {
        void *page2 = NULL;
        CHECK(gp_create_bmp(16, 16, 0, 0x26200A, NULL, &page2) == 0 && page2, "create page2");
        IStream *tst = NULL;
        CHECK(SUCCEEDED(p_create_stream(NULL, TRUE, &tst)) && tst, "create tiff stream");
        ULONG v_multi = 18 /* EncoderValueMultiFrame */;
        ULONG v_page  = 23 /* EncoderValueFrameDimensionPage */;
        ULONG v_flush = 20 /* EncoderValueFlush */;
        GpEncParams ep;
        ep.Count = 1;
        ep.Parameter[0].Guid = kEncSaveFlag;
        ep.Parameter[0].NumberOfValues = 1;
        ep.Parameter[0].Type = 4;
        ep.Parameter[0].Value = &v_multi;
        CHECK(gp_save_stream(shared, tst, &kClsidTiff, &ep) == 0, "tiff save multi");
        ep.Parameter[0].Value = &v_page;
        CHECK(gp_save_add_img(shared, page2, &ep) == 0, "tiff save add page2");
        ep.Parameter[0].Value = &v_flush;
        CHECK(gp_save_add(shared, &ep) == 0, "tiff save flush");
        tst->lpVtbl->Release(tst);
        CHECK(gp_dispose(page2) == 0, "dispose page2");
    }

    CHECK(gp_dispose(shared) == 0, "dispose shared");
    /* Double-dispose returns ObjectBusy (4) */
    CHECK(gp_dispose(shared) == 4, "double dispose ObjectBusy");

    gp_shutdown(tok);
    FreeLibrary(ole);
    FreeLibrary(gp);
}

int main(void)
{
    test_rf1_metafile();
    test_sec4_deleted_key_sd();
    test_h33_cont16_gdiplus_rwlock();
    if (g_fails) {
        fprintf(stderr, "TEST_H33_P3_META_SEC_GP_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H33_P3_META_SEC_GP_1440 OK\n");
    return 0;
}

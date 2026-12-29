/*
 * Regression test for P3 GDI/Time/ACM wave (TIME-18 live fix + GD-10/GD-11, GD-13/GD-13b, ACM-1 verification).
 *
 * Usage:
 *   test_p3_gdi_time_acm_1440.exe <zone>  (with host TZ=<zone>: Asia/Tokyo, Australia/Lord_Howe,
 *                                          Europe/Vienna, America/New_York, Europe/Dublin, America/Santiago)
 *   test_p3_gdi_time_acm_1440.exe check   (GDI GD-10/11, GD-13/13b, ACM-1 verification)
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

struct ms_tm {
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
};

typedef int64_t (__cdecl *mk64_fn)(struct ms_tm *);
typedef int32_t (__cdecl *mk32_fn)(struct ms_tm *);
typedef int64_t (__cdecl *mkgm64_fn)(struct ms_tm *);
typedef int (__cdecl *get_dstbias_fn)(long *);

static struct ms_tm make_tm(int y, int mo, int d, int h, int mi, int s, int isdst)
{
    struct ms_tm t;
    memset(&t, 0, sizeof t);
    t.tm_year = y - 1900;
    t.tm_mon = mo - 1;
    t.tm_mday = d;
    t.tm_hour = h;
    t.tm_min = mi;
    t.tm_sec = s;
    t.tm_isdst = isdst;
    return t;
}

static void check_mk(const char *dll, mk64_fn mk64, mk32_fn mk32, const char *label,
                     int y, int mo, int d, int h, int mi, int isdst,
                     int64_t want_t, int want_h, int want_mi, int want_isdst)
{
    struct ms_tm t = make_tm(y, mo, d, h, mi, 0, isdst);
    int64_t r = mk64(&t);
    CHECK(r == want_t && t.tm_hour == want_h && t.tm_min == want_mi && t.tm_isdst == want_isdst,
          "%s _mktime64 %s isdst=%d: got t=%lld (%02d:%02d isdst=%d), want t=%lld (%02d:%02d isdst=%d)",
          dll, label, isdst, (long long)r, t.tm_hour, t.tm_min, t.tm_isdst,
          (long long)want_t, want_h, want_mi, want_isdst);
    if (mk32 && want_t >= 0 && want_t <= 0x7FFFFFFFLL) {
        struct ms_tm t32 = make_tm(y, mo, d, h, mi, 0, isdst);
        int32_t r32 = mk32(&t32);
        CHECK((int64_t)r32 == want_t && t32.tm_hour == want_h && t32.tm_min == want_mi && t32.tm_isdst == want_isdst,
              "%s _mktime32 %s isdst=%d: got t=%d (%02d:%02d isdst=%d), want t=%lld",
              dll, label, isdst, r32, t32.tm_hour, t32.tm_min, t32.tm_isdst, (long long)want_t);
    }
}

static void test_zone(const char *zone)
{
    static const char *dlls[2] = { "ucrtbase.dll", "msvcrt.dll" };
    for (int i = 0; i < 2; i++) {
        HMODULE m = LoadLibraryA(dlls[i]);
        CHECK(m != NULL, "LoadLibraryA(%s) failed", dlls[i]);
        if (!m) continue;
        mk64_fn mk64 = (mk64_fn)GetProcAddress(m, "_mktime64");
        mk32_fn mk32 = (mk32_fn)GetProcAddress(m, "_mktime32");
        mkgm64_fn mkgm = (mkgm64_fn)GetProcAddress(m, "_mkgmtime64");
        get_dstbias_fn get_dst = (get_dstbias_fn)GetProcAddress(m, "_get_dstbias");
        CHECK(mk64 && mk32 && mkgm, "%s exports missing", dlls[i]);
        if (!mk64 || !mk32 || !mkgm) continue;

        if (!strcmp(zone, "Asia/Tokyo")) {
            /* No DST: _dstbias == 0; tm_isdst = -1/0/1 must all return identical timestamps. */
            check_mk(dlls[i], mk64, mk32, "Tokyo 2026-07-01", 2026, 7, 1, 12, 0, -1, 1782874800LL, 12, 0, 0);
            check_mk(dlls[i], mk64, mk32, "Tokyo 2026-07-01", 2026, 7, 1, 12, 0,  0, 1782874800LL, 12, 0, 0);
            check_mk(dlls[i], mk64, mk32, "Tokyo 2026-07-01", 2026, 7, 1, 12, 0,  1, 1782874800LL, 12, 0, 0);
            check_mk(dlls[i], mk64, mk32, "Tokyo 2026-01-15", 2026, 1, 15, 12, 0, -1, 1768446000LL, 12, 0, 0);
            check_mk(dlls[i], mk64, mk32, "Tokyo 2026-01-15", 2026, 1, 15, 12, 0,  0, 1768446000LL, 12, 0, 0);
            check_mk(dlls[i], mk64, mk32, "Tokyo 2026-01-15", 2026, 1, 15, 12, 0,  1, 1768446000LL, 12, 0, 0);
            if (get_dst) {
                long bias = 99;
                CHECK(get_dst(&bias) == 0 && bias == 0, "%s Tokyo _dstbias=%ld want 0", dlls[i], bias);
            }
        } else if (!strcmp(zone, "Australia/Lord_Howe")) {
            /* 30-minute DST (UTC+10:30 std, UTC+11:00 dst, _dstbias == -1800). */
            struct ms_tm u;
            u = make_tm(2026, 7, 1, 12, 0, 0, 0);
            int64_t win_std = mkgm(&u) - 37800;
            check_mk(dlls[i], mk64, mk32, "LordHowe winter", 2026, 7, 1, 12, 0, -1, win_std, 12, 0, 0);
            check_mk(dlls[i], mk64, mk32, "LordHowe winter", 2026, 7, 1, 12, 0,  0, win_std, 12, 0, 0);
            check_mk(dlls[i], mk64, mk32, "LordHowe winter", 2026, 7, 1, 12, 0,  1, win_std - 1800, 11, 30, 0);

            u = make_tm(2026, 1, 15, 12, 0, 0, 0);
            int64_t sum_std = mkgm(&u) - 37800;
            check_mk(dlls[i], mk64, mk32, "LordHowe summer", 2026, 1, 15, 12, 0, -1, sum_std - 1800, 12, 0, 1);
            check_mk(dlls[i], mk64, mk32, "LordHowe summer", 2026, 1, 15, 12, 0,  0, sum_std, 12, 30, 1);
            check_mk(dlls[i], mk64, mk32, "LordHowe summer", 2026, 1, 15, 12, 0,  1, sum_std - 1800, 12, 0, 1);

            /* Repeated half-hour (2026-04-05 01:45): -1 picks standard time, 1 picks daylight (-1800s). */
            u = make_tm(2026, 4, 5, 1, 45, 0, 0);
            int64_t rep_std = mkgm(&u) - 37800;
            check_mk(dlls[i], mk64, mk32, "LordHowe repeated", 2026, 4, 5, 1, 45, -1, rep_std, 1, 45, 0);
            check_mk(dlls[i], mk64, mk32, "LordHowe repeated", 2026, 4, 5, 1, 45,  0, rep_std, 1, 45, 0);
            check_mk(dlls[i], mk64, mk32, "LordHowe repeated", 2026, 4, 5, 1, 45,  1, rep_std - 1800, 1, 45, 1);

            /* Missing half-hour (2026-10-04 02:15): -1 and 1 become 01:45 std; 0 becomes 02:45 dst. */
            u = make_tm(2026, 10, 4, 2, 15, 0, 0);
            int64_t mis_std = mkgm(&u) - 37800;
            check_mk(dlls[i], mk64, mk32, "LordHowe missing", 2026, 10, 4, 2, 15, -1, mis_std - 1800, 1, 45, 0);
            check_mk(dlls[i], mk64, mk32, "LordHowe missing", 2026, 10, 4, 2, 15,  0, mis_std, 2, 45, 1);
            check_mk(dlls[i], mk64, mk32, "LordHowe missing", 2026, 10, 4, 2, 15,  1, mis_std - 1800, 1, 45, 0);

            if (get_dst) {
                long bias = 99;
                CHECK(get_dst(&bias) == 0 && bias == -1800, "%s LordHowe _dstbias=%ld want -1800", dlls[i], bias);
            }
        } else if (!strcmp(zone, "Europe/Vienna")) {
            /* Exact Win11 26100 recorded timestamps (run17 p17_sweep214). */
            check_mk(dlls[i], mk64, mk32, "Vienna repeated", 2026, 10, 25, 2, 30, -1, 1792891800LL, 2, 30, 0);
            check_mk(dlls[i], mk64, mk32, "Vienna repeated", 2026, 10, 25, 2, 30,  0, 1792891800LL, 2, 30, 0);
            check_mk(dlls[i], mk64, mk32, "Vienna repeated", 2026, 10, 25, 2, 30,  1, 1792888200LL, 2, 30, 1);

            check_mk(dlls[i], mk64, mk32, "Vienna missing",  2026, 3, 29, 2, 30, -1, 1774744200LL, 1, 30, 0);
            check_mk(dlls[i], mk64, mk32, "Vienna missing",  2026, 3, 29, 2, 30,  0, 1774747800LL, 3, 30, 1);
            check_mk(dlls[i], mk64, mk32, "Vienna missing",  2026, 3, 29, 2, 30,  1, 1774744200LL, 1, 30, 0);

            check_mk(dlls[i], mk64, mk32, "Vienna summer",   2026, 7, 1, 12, 0, -1, 1782900000LL, 12, 0, 1);
            check_mk(dlls[i], mk64, mk32, "Vienna summer",   2026, 7, 1, 12, 0,  0, 1782903600LL, 13, 0, 1);
            check_mk(dlls[i], mk64, mk32, "Vienna summer",   2026, 7, 1, 12, 0,  1, 1782900000LL, 12, 0, 1);

            check_mk(dlls[i], mk64, mk32, "Vienna winter",   2026, 1, 15, 12, 0, -1, 1768474800LL, 12, 0, 0);
            check_mk(dlls[i], mk64, mk32, "Vienna winter",   2026, 1, 15, 12, 0,  0, 1768474800LL, 12, 0, 0);
            check_mk(dlls[i], mk64, mk32, "Vienna winter",   2026, 1, 15, 12, 0,  1, 1768471200LL, 11, 0, 0);
        } else if (!strcmp(zone, "America/New_York")) {
            /* Exact Win11 26100 recorded timestamps (run17 p17_sweep214). */
            check_mk(dlls[i], mk64, mk32, "NewYork repeated", 2026, 11, 1, 1, 30, -1, 1793514600LL, 1, 30, 0);
            check_mk(dlls[i], mk64, mk32, "NewYork repeated", 2026, 11, 1, 1, 30,  0, 1793514600LL, 1, 30, 0);
            check_mk(dlls[i], mk64, mk32, "NewYork repeated", 2026, 11, 1, 1, 30,  1, 1793511000LL, 1, 30, 1);

            check_mk(dlls[i], mk64, mk32, "NewYork missing",  2026, 3, 8, 2, 30, -1, 1772951400LL, 1, 30, 0);
            check_mk(dlls[i], mk64, mk32, "NewYork missing",  2026, 3, 8, 2, 30,  0, 1772955000LL, 3, 30, 1);
            check_mk(dlls[i], mk64, mk32, "NewYork missing",  2026, 3, 8, 2, 30,  1, 1772951400LL, 1, 30, 0);

            check_mk(dlls[i], mk64, mk32, "NewYork summer",   2026, 7, 1, 12, 0, -1, 1782921600LL, 12, 0, 1);
            check_mk(dlls[i], mk64, mk32, "NewYork summer",   2026, 7, 1, 12, 0,  0, 1782925200LL, 13, 0, 1);
            check_mk(dlls[i], mk64, mk32, "NewYork summer",   2026, 7, 1, 12, 0,  1, 1782921600LL, 12, 0, 1);

            check_mk(dlls[i], mk64, mk32, "NewYork winter",   2026, 1, 15, 12, 0, -1, 1768496400LL, 12, 0, 0);
            check_mk(dlls[i], mk64, mk32, "NewYork winter",   2026, 1, 15, 12, 0,  0, 1768496400LL, 12, 0, 0);
            check_mk(dlls[i], mk64, mk32, "NewYork winter",   2026, 1, 15, 12, 0,  1, 1768492800LL, 11, 0, 0);
        } else if (!strcmp(zone, "Europe/Dublin")) {
            /* Negative-DST tzdata (GMT winter UTC+0, IST summer UTC+1); repeated hour 2026-10-25 01:30. */
            struct ms_tm u = make_tm(2026, 10, 25, 1, 30, 0, 0);
            int64_t rep_std = mkgm(&u);
            check_mk(dlls[i], mk64, mk32, "Dublin repeated", 2026, 10, 25, 1, 30, -1, rep_std, 1, 30, 0);
            check_mk(dlls[i], mk64, mk32, "Dublin repeated", 2026, 10, 25, 1, 30,  0, rep_std, 1, 30, 0);
            check_mk(dlls[i], mk64, mk32, "Dublin repeated", 2026, 10, 25, 1, 30,  1, rep_std - 3600, 1, 30, 1);
        } else if (!strcmp(zone, "America/Santiago")) {
            /* Southern-hemisphere west-of-UTC (CLT UTC-4 std, CLST UTC-3 dst); repeated hour 2026-04-04 23:30. */
            struct ms_tm u = make_tm(2026, 4, 4, 23, 30, 0, 0);
            int64_t rep_std = mkgm(&u) + 14400;
            check_mk(dlls[i], mk64, mk32, "Santiago repeated", 2026, 4, 4, 23, 30, -1, rep_std, 23, 30, 0);
            check_mk(dlls[i], mk64, mk32, "Santiago repeated", 2026, 4, 4, 23, 30,  0, rep_std, 23, 30, 0);
            check_mk(dlls[i], mk64, mk32, "Santiago repeated", 2026, 4, 4, 23, 30,  1, rep_std - 3600, 23, 30, 1);
        } else {
            CHECK(0, "unknown zone %s", zone);
        }
    }
}

/* ---- Verification of GD-10/GD-11, GD-13/GD-13b, and ACM-1 ---- */
static void test_gdi_already_fixed(void)
{
    /* GD-11 / GDL-7: GetDIBits exact in-place preserves pixels; shifted 32bpp self-overlap matches Win11. */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 4;
    bi.bmiHeader.biHeight = -8;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    DWORD *px = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    CHECK(bm && px, "CreateDIBSection");
    if (bm && px) {
        HGDIOBJ old = SelectObject(dc, bm);
        for (int y = 0; y < 8; y++)
            for (int x = 0; x < 4; x++)
                px[y * 4 + x] = 0xFF000000u | (DWORD)((y + 1) * 0x10101u);
        int got = GetDIBits(dc, bm, 0, 8, px, &bi, DIB_RGB_COLORS);
        CHECK(got == 8 && px[0] == 0xFF010101u && px[7 * 4] == 0xFF080808u,
              "GetDIBits in-place got=%d p0=%08lx p7=%08lx", got, (unsigned long)px[0], (unsigned long)px[7 * 4]);

        /* GD-10: SetDIBitsToDevice scrolling own top-down DIB rows 0..6 down to 1..7 (ySrc=1 from bottom) must not smear. */
        int set = SetDIBitsToDevice(dc, 0, 1, 4, 7, 0, 1, 0, 8, px, &bi, DIB_RGB_COLORS);
        CHECK(set == 8 && px[1 * 4] == 0xFF010101u && px[2 * 4] == 0xFF020202u && px[7 * 4] == 0xFF070707u,
              "GD-10 self-scroll set=%d r1=%08lx r2=%08lx r7=%08lx",
              set, (unsigned long)px[1 * 4], (unsigned long)px[2 * 4], (unsigned long)px[7 * 4]);
        SelectObject(dc, old);
        DeleteObject(bm);
    }
    DeleteDC(dc);

    /* GD-13 / GD-13b: RestoreDC(-1) without saved state on WMF and EMF DCs preserves last error. */
    HDC wmf = CreateMetaFileW(NULL);
    CHECK(wmf != NULL, "CreateMetaFileW");
    if (wmf) {
        SetLastError(0x12345u);
        BOOL r = RestoreDC(wmf, -1);
        DWORD le = GetLastError();
        CHECK(r == TRUE && le == 0x12345u, "WMF RestoreDC(-1) r=%d le=%lu", r, (unsigned long)le);
        HMETAFILE hm = CloseMetaFile(wmf);
        if (hm) DeleteMetaFile(hm);
    }
    HDC emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(emf != NULL, "CreateEnhMetaFileW");
    if (emf) {
        SetLastError(0x12345u);
        BOOL r = RestoreDC(emf, -1);
        DWORD le = GetLastError();
        CHECK(r == FALSE && le == 0x12345u, "EMF RestoreDC(-1) r=%d le=%lu", r, (unsigned long)le);
        HENHMETAFILE he = CloseEnhMetaFile(emf);
        if (he) DeleteEnhMetaFile(he);
    }
}

static int g_acm_saw_details, g_acm_saw_tag, g_acm_saw_qcfg, g_acm_saw_about;
static HANDLE g_acm_added;
static int g_acm_enum_found;

#pragma pack(push, 1)
typedef struct {
    DWORD cbStruct, fccType, fccComp;
    WORD wMid, wPid;
    DWORD vdwACM, vdwDriver, fdwSupport, cFormatTags, cFilterTags;
    HANDLE hicon;
    WCHAR szShortName[32], szLongName[128], szCopyright[80], szLicensing[128], szFeatures[512];
} MY_ACMDRIVERDETAILSW;
#pragma pack(pop)

static LRESULT CALLBACK my_acm_drv(DWORD_PTR id, HANDLE hadid, UINT msg, LPARAM lp1, LPARAM lp2)
{
    (void)id; (void)hadid; (void)lp2;
    switch (msg) {
    case 0x0001: /* DRV_LOAD */
    case 0x0002: /* DRV_ENABLE */
    case 0x0003: /* DRV_OPEN */
    case 0x0004: /* DRV_CLOSE */
    case 0x0005: /* DRV_DISABLE */
    case 0x0006: /* DRV_FREE */
        return 1;
    case 0x0008: /* DRV_QUERYCONFIGURE */
        g_acm_saw_qcfg++;
        return 0;
    case 0x600A: /* ACMDM_DRIVER_DETAILS */
        g_acm_saw_details++;
        if (lp1) {
            MY_ACMDRIVERDETAILSW *dd = (MY_ACMDRIVERDETAILSW *)lp1;
            dd->fccType = 0x63647561u;
            dd->fdwSupport = 1;
            dd->cFormatTags = 1;
        }
        return 0;
    case 0x6019: /* ACMDM_FORMATTAG_DETAILS */
        g_acm_saw_tag++;
        return 0;
    case 0x600B: /* ACMDM_DRIVER_ABOUT */
        g_acm_saw_about++;
        return 8; /* MMSYSERR_NOTSUPPORTED */
    default:
        return 0;
    }
}

static BOOL CALLBACK my_acm_enum(HANDLE hadid, DWORD_PTR inst, DWORD support)
{
    (void)inst; (void)support;
    if (hadid == g_acm_added) g_acm_enum_found++;
    return TRUE;
}

static void test_acm_already_fixed(void)
{
    HMODULE m = LoadLibraryA("msacm32.dll");
    CHECK(m != NULL, "LoadLibraryA(msacm32.dll)");
    if (!m) return;
    UINT (WINAPI *pAddW)(HANDLE *, HINSTANCE, LPARAM, DWORD, DWORD) = (void *)GetProcAddress(m, "acmDriverAddW");
    UINT (WINAPI *pRem)(HANDLE, DWORD) = (void *)GetProcAddress(m, "acmDriverRemove");
    UINT (WINAPI *pEnum)(BOOL (CALLBACK *)(HANDLE, DWORD_PTR, DWORD), DWORD_PTR, DWORD) = (void *)GetProcAddress(m, "acmDriverEnum");
    CHECK(pAddW && pRem && pEnum, "msacm32 exports");
    if (!pAddW || !pRem || !pEnum) return;

    SetLastError(0x12345u);
    HANDLE hadid = NULL;
    UINT mr = pAddW(&hadid, GetModuleHandleW(NULL), (LPARAM)my_acm_drv, 0, 3 /* ACM_DRIVERADDF_FUNCTION */);
    DWORD le = GetLastError();
    CHECK(mr == 0 && hadid != NULL && le == 0, "acmDriverAddW mr=%u hadid=%p le=%lu", mr, hadid, (unsigned long)le);
    CHECK(g_acm_saw_details == 1 && g_acm_saw_tag == 1 && g_acm_saw_qcfg == 1 && g_acm_saw_about == 1,
          "acmDriverAdd msgs details=%d tag=%d qcfg=%d about=%d",
          g_acm_saw_details, g_acm_saw_tag, g_acm_saw_qcfg, g_acm_saw_about);
    if (hadid) {
        g_acm_added = hadid;
        mr = pEnum(my_acm_enum, 0, 0);
        CHECK(mr == 0 && g_acm_enum_found == 1, "acmDriverEnum mr=%u found=%d", mr, g_acm_enum_found);
        CHECK(pRem(hadid, 0) == 0, "acmDriverRemove");
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && strcmp(argv[1], "check") != 0) {
        test_zone(argv[1]);
    } else {
        test_gdi_already_fixed();
        test_acm_already_fixed();
    }
    if (!fails) printf("TEST_P3_GDI_TIME_ACM_1440 OK\n");
    return fails != 0;
}

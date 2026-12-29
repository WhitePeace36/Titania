/*
 * Regression test for H13Z-64 (odbcbcp bcp_setcolfmt/bcp_getcolfmt BCP_FMT_COLLATION
 * fault-safe probes) and H13Z-68 (icmui SetupColorMatchingW/A unaligned snapshot &
 * RO/NOACCESS fault safety with zero partial mutation).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    DWORD dwSize;
    DWORD dwVersion;
    DWORD dwFlags;
    HWND hwndOwner;
    const WCHAR *pSourceName;
    const WCHAR *pDisplayName;
    const WCHAR *pPrinterName;
    DWORD dwRenderIntent;
    DWORD dwProofingIntent;
    WCHAR *pMonitorProfile;
    DWORD ccMonitorProfile;
    WCHAR *pPrinterProfile;
    DWORD ccPrinterProfile;
    WCHAR *pTargetProfile;
    DWORD ccTargetProfile;
    void *lpfnHook;
    LPARAM lParam;
    void *lpfnApplyCallback;
    LPARAM lParamApplyCallback;
} T_CMSW;

typedef struct {
    DWORD dwSize;
    DWORD dwVersion;
    DWORD dwFlags;
    HWND hwndOwner;
    const char *pSourceName;
    const char *pDisplayName;
    const char *pPrinterName;
    DWORD dwRenderIntent;
    DWORD dwProofingIntent;
    char *pMonitorProfile;
    DWORD ccMonitorProfile;
    char *pPrinterProfile;
    DWORD ccPrinterProfile;
    char *pTargetProfile;
    DWORD ccTargetProfile;
    void *lpfnHook;
    LPARAM lParam;
    void *lpfnApplyCallback;
    LPARAM lParamApplyCallback;
} T_CMSA;

static void test_h13z64_bcp_collation(BYTE *rw_page, BYTE *ro_page, BYTE *noacc_page)
{
    HMODULE h = LoadLibraryA("odbcbcp.dll");
    CHECK(h != NULL, "LoadLibrary(odbcbcp.dll)");
    if (!h) return;

    typedef INT  (WINAPI *pfn_initW)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, INT);
    typedef INT  (WINAPI *pfn_cols)(HANDLE, INT);
    typedef INT  (WINAPI *pfn_setfmt)(HANDLE, INT, INT, const void *, INT);
    typedef INT  (WINAPI *pfn_getfmt)(HANDLE, INT, INT, void *, INT, INT *);
    typedef LONG (WINAPI *pfn_done)(HANDLE);

    pfn_initW  fInit   = (pfn_initW)(void *)GetProcAddress(h, "bcp_initW");
    pfn_cols   fCols   = (pfn_cols)(void *)GetProcAddress(h, "bcp_columns");
    pfn_setfmt fSetFmt = (pfn_setfmt)(void *)GetProcAddress(h, "bcp_setcolfmt");
    pfn_getfmt fGetFmt = (pfn_getfmt)(void *)GetProcAddress(h, "bcp_getcolfmt");
    pfn_done   fDone   = (pfn_done)(void *)GetProcAddress(h, "bcp_done");
    CHECK(fInit && fCols && fSetFmt && fGetFmt && fDone, "odbcbcp exports present");
    if (!fInit || !fCols || !fSetFmt || !fGetFmt || !fDone) { FreeLibrary(h); return; }

    HANDLE hdbc = (HANDLE)(uintptr_t)0x1440BC64u;
    CHECK(fInit(hdbc, L"dbo.CollationTest", NULL, NULL, 1) == 1, "bcp_initW");
    CHECK(fCols(hdbc, 1) == 1, "bcp_columns(1)");

    /* Round-trip BCP_FMT_COLLATION (case 6) */
    const char *c1 = "SQL_Latin1_General_CP1_CI_AS";
    INT c1_len = (INT)strlen(c1);
    CHECK(fSetFmt(hdbc, 1, 6, c1, c1_len) == 1, "bcp_setcolfmt(6) c1");

    char got[64];
    memset(got, 0xCC, sizeof(got));
    INT glen = -1;
    CHECK(fGetFmt(hdbc, 1, 6, got, (INT)sizeof(got), &glen) == 1 &&
          glen == c1_len && memcmp(got, c1, (size_t)c1_len) == 0,
          "bcp_getcolfmt(6) round-trip c1: glen=%d", glen);

    /* Unaligned pValue and unaligned pcbLen */
    BYTE u_val[80], u_len[16];
    memset(u_val, 0x55, sizeof(u_val));
    memset(u_len, 0x55, sizeof(u_len));
    INT rc = fGetFmt(hdbc, 1, 6, u_val + 1, 64, (INT *)(u_len + 1));
    INT unaligned_out = 0;
    memcpy(&unaligned_out, u_len + 1, sizeof(INT));
    CHECK(rc == 1 && unaligned_out == c1_len && memcmp(u_val + 1, c1, (size_t)c1_len) == 0,
          "bcp_getcolfmt(6) unaligned pValue & pcbLen: rc=%d len=%d", rc, unaligned_out);

    /* Short buffer (including cbValue == 0) reports required length and fails */
    char small[4] = { 0 };
    INT slen = -1;
    CHECK(fGetFmt(hdbc, 1, 6, small, (INT)sizeof(small), &slen) == 0 && slen == c1_len,
          "bcp_getcolfmt(6) short buf: slen=%d", slen);
    slen = -1;
    CHECK(fGetFmt(hdbc, 1, 6, small, 0, &slen) == 0 && slen == c1_len,
          "bcp_getcolfmt(6) zero cbValue size query: slen=%d", slen);

    /* Fault-safe bad pointers: NULL, RO, NOACCESS for pValue and pcbLen */
    INT sentinel = 0x13572468;
    CHECK(fGetFmt(hdbc, 1, 6, NULL, 64, &sentinel) == 0 && sentinel == 0x13572468,
          "bcp_getcolfmt(6) NULL pValue leaves pcbLen untouched");
    CHECK(fGetFmt(hdbc, 1, 6, ro_page, 64, &sentinel) == 0 && sentinel == 0x13572468,
          "bcp_getcolfmt(6) RO pValue fails cleanly");
    CHECK(fGetFmt(hdbc, 1, 6, noacc_page, 64, &sentinel) == 0 && sentinel == 0x13572468,
          "bcp_getcolfmt(6) NOACCESS pValue fails cleanly");
    CHECK(fGetFmt(hdbc, 1, 6, noacc_page, 4, &sentinel) == 0 && sentinel == 0x13572468,
          "bcp_getcolfmt(6) NOACCESS short pValue fails without touching pcbLen");
    CHECK(fGetFmt(hdbc, 1, 6, rw_page + 4096 - 8, 64, &sentinel) == 0 && sentinel == 0x13572468,
          "bcp_getcolfmt(6) guard-straddling pValue fails cleanly");

    memset(got, 0xAA, sizeof(got));
    CHECK(fGetFmt(hdbc, 1, 6, got, (INT)sizeof(got), NULL) == 0 && (BYTE)got[0] == 0xAA,
          "bcp_getcolfmt(6) NULL pcbLen fails cleanly");
    CHECK(fGetFmt(hdbc, 1, 6, got, (INT)sizeof(got), (INT *)ro_page) == 0 && (BYTE)got[0] == 0xAA,
          "bcp_getcolfmt(6) RO pcbLen fails cleanly");
    CHECK(fGetFmt(hdbc, 1, 6, got, (INT)sizeof(got), (INT *)noacc_page) == 0 && (BYTE)got[0] == 0xAA,
          "bcp_getcolfmt(6) NOACCESS pcbLen fails cleanly");

    /* bcp_setcolfmt bad source pointer leaves existing collation intact */
    CHECK(fSetFmt(hdbc, 1, 6, noacc_page, 16) == 0, "bcp_setcolfmt(6) NOACCESS rejected");
    CHECK(fSetFmt(hdbc, 1, 6, NULL, 16) == 0, "bcp_setcolfmt(6) NULL with cb>0 rejected");
    glen = -1;
    CHECK(fGetFmt(hdbc, 1, 6, got, (INT)sizeof(got), &glen) == 1 &&
          glen == c1_len && memcmp(got, c1, (size_t)c1_len) == 0,
          "bcp_getcolfmt(6) preserved after failed setcolfmt");

    /* Clear collation to empty (cbValue == 0) and read back */
    CHECK(fSetFmt(hdbc, 1, 6, NULL, 0) == 1, "bcp_setcolfmt(6) clear with 0 len");
    glen = -1;
    CHECK(fGetFmt(hdbc, 1, 6, got, (INT)sizeof(got), &glen) == 1 && glen == 0,
          "bcp_getcolfmt(6) empty collation returns 0 len");
    glen = -1;
    CHECK(fGetFmt(hdbc, 1, 6, got, 0, &glen) == 1 && glen == 0,
          "bcp_getcolfmt(6) empty collation with cbValue=0 succeeds");

    /* Unaligned integer property (BCP_FMT_COLLATION_ID = 7) */
    INT cid = 0x0409;
    CHECK(fSetFmt(hdbc, 1, 7, &cid, (INT)sizeof(cid)) == 1, "bcp_setcolfmt(7)");
    rc = fGetFmt(hdbc, 1, 7, u_val + 3, 8, (INT *)(u_len + 3));
    INT cid_out = 0, cid_len = 0;
    memcpy(&cid_out, u_val + 3, sizeof(INT));
    memcpy(&cid_len, u_len + 3, sizeof(INT));
    CHECK(rc == 1 && cid_out == 0x0409 && cid_len == (INT)sizeof(INT),
          "bcp_getcolfmt(7) unaligned round-trip");

    CHECK(fDone(hdbc) == 0, "bcp_done");
    FreeLibrary(h);
}

static void test_h13z68_setup_color_matching(BYTE *rw_page, BYTE *ro_page, BYTE *noacc_page)
{
    HMODULE h = LoadLibraryA("icmui.dll");
    CHECK(h != NULL, "LoadLibrary(icmui.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *pfn_scmW)(void *);
    typedef BOOL (WINAPI *pfn_scmA)(void *);
    pfn_scmW fScmW = (pfn_scmW)(void *)GetProcAddress(h, "SetupColorMatchingW");
    pfn_scmA fScmA = (pfn_scmA)(void *)GetProcAddress(h, "SetupColorMatchingA");
    CHECK(fScmW != NULL && fScmA != NULL, "SetupColorMatchingW/A exported");
    if (!fScmW || !fScmA) { FreeLibrary(h); return; }

    /* ---- SetupColorMatchingW ---- */
    SetLastError(0);
    CHECK(!fScmW(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "SCMW NULL rejected");
    SetLastError(0);
    CHECK(!fScmW(noacc_page) && GetLastError() == ERROR_INVALID_PARAMETER, "SCMW NOACCESS rejected");
    SetLastError(0);
    CHECK(!fScmW(ro_page) && GetLastError() == ERROR_INVALID_PARAMETER, "SCMW RO rejected");
    SetLastError(0);
    CHECK(!fScmW(rw_page + 4096 - 16) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SCMW guard-straddling pcms rejected");

    /* Valid unaligned pcms + unaligned pMonitorProfile */
    BYTE raw_w[sizeof(T_CMSW) + 16];
    BYTE prof_w[160];
    memset(raw_w, 0, sizeof(raw_w));
    memset(prof_w, 0, sizeof(prof_w));
    T_CMSW cmsw;
    memset(&cmsw, 0, sizeof(cmsw));
    cmsw.dwSize = sizeof(cmsw);
    cmsw.dwVersion = 0x0200u;
    cmsw.pMonitorProfile = (WCHAR *)(prof_w + 1);
    cmsw.ccMonitorProfile = 64;
    memcpy(raw_w + 1, &cmsw, sizeof(cmsw));
    BOOL ok = fScmW(raw_w + 1);
    WCHAR copied_w[64];
    memcpy(copied_w, prof_w + 1, sizeof(copied_w));
    CHECK(ok && wcscmp(copied_w, L"sRGB Color Space Profile.icm") == 0,
          "SCMW unaligned pcms + unaligned profile succeeded (ok=%d)", ok);

    /* Non-empty profile must not be overwritten */
    WCHAR keep_w[64] = L"CustomMonitor.icm";
    cmsw.pMonitorProfile = keep_w;
    cmsw.ccMonitorProfile = 64;
    ok = fScmW(&cmsw);
    CHECK(ok && wcscmp(keep_w, L"CustomMonitor.icm") == 0,
          "SCMW preserves existing non-empty profile");

    /* Partial mutation checks: valid pMonitorProfile + bad pPrinterProfile / pTargetProfile */
    WCHAR mon_w[64];
    memset(mon_w, 0, sizeof(mon_w));
    cmsw.pMonitorProfile = mon_w;
    cmsw.ccMonitorProfile = 64;
    cmsw.pPrinterProfile = (WCHAR *)ro_page;
    cmsw.ccPrinterProfile = 64;
    cmsw.pTargetProfile = NULL;
    cmsw.ccTargetProfile = 0;
    SetLastError(0);
    ok = fScmW(&cmsw);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && mon_w[0] == 0,
          "SCMW RO pPrinterProfile fails without mutating pMonitorProfile");

    cmsw.pPrinterProfile = NULL;
    cmsw.ccPrinterProfile = 0;
    cmsw.pTargetProfile = (WCHAR *)noacc_page;
    cmsw.ccTargetProfile = 4; /* shorter than srgb_len, must still fail */
    SetLastError(0);
    ok = fScmW(&cmsw);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && mon_w[0] == 0,
          "SCMW short NOACCESS pTargetProfile fails without mutating pMonitorProfile");

    cmsw.pTargetProfile = (WCHAR *)(rw_page + 4096 - 8);
    cmsw.ccTargetProfile = 64; /* straddles into NOACCESS page */
    SetLastError(0);
    ok = fScmW(&cmsw);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && mon_w[0] == 0,
          "SCMW guard-straddling pTargetProfile fails without mutating pMonitorProfile");

    /* ---- SetupColorMatchingA ---- */
    SetLastError(0);
    CHECK(!fScmA(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "SCMA NULL rejected");
    SetLastError(0);
    CHECK(!fScmA(noacc_page) && GetLastError() == ERROR_INVALID_PARAMETER, "SCMA NOACCESS rejected");
    SetLastError(0);
    CHECK(!fScmA(ro_page) && GetLastError() == ERROR_INVALID_PARAMETER, "SCMA RO rejected");

    BYTE raw_a[sizeof(T_CMSA) + 16];
    char mon_a[64];
    memset(raw_a, 0, sizeof(raw_a));
    memset(mon_a, 0, sizeof(mon_a));
    T_CMSA cmsa;
    memset(&cmsa, 0, sizeof(cmsa));
    cmsa.dwSize = sizeof(cmsa);
    cmsa.dwVersion = 0x0200u;
    cmsa.pMonitorProfile = mon_a;
    cmsa.ccMonitorProfile = sizeof(mon_a);
    cmsa.pTargetProfile = (char *)ro_page;
    cmsa.ccTargetProfile = 64;
    memcpy(raw_a + 3, &cmsa, sizeof(cmsa));
    SetLastError(0);
    ok = fScmA(raw_a + 3);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && mon_a[0] == 0,
          "SCMA unaligned + RO pTargetProfile fails without mutating pMonitorProfile");

    cmsa.pTargetProfile = NULL;
    cmsa.ccTargetProfile = 0;
    memcpy(raw_a + 3, &cmsa, sizeof(cmsa));
    ok = fScmA(raw_a + 3);
    CHECK(ok && strcmp(mon_a, "sRGB Color Space Profile.icm") == 0,
          "SCMA unaligned valid call succeeded");

    FreeLibrary(h);
}

int main(void)
{
    /* 3 contiguous pages: [0]=RW, [1]=NOACCESS (guard), [2]=RO */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 4096 * 3, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 3 pages");
    if (!pages) return 1;

    DWORD oldp = 0;
    BYTE *rw_page = pages;
    BYTE *noacc_page = pages + 4096;
    BYTE *ro_page = pages + 8192;
    memset(ro_page, 0, 4096);
    CHECK(VirtualProtect(noacc_page, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect READONLY");

    test_h13z64_bcp_collation(rw_page, ro_page, noacc_page);
    test_h13z68_setup_color_matching(rw_page, ro_page, noacc_page);

    VirtualFree(pages, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_P3_BCP_UISAT_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_P3_BCP_UISAT_1440 OK\n");
    return 0;
}

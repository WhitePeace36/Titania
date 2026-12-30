/*
 * Regression test for H47-SIB-02 P1-C batch C (custom two-pass guest C-string helpers delegated to the
 * single-pass tt_peek_cstr_u8/u16 readers) and H49-UNI-04 (regf/gdeflate/v4l2_cam try_vec_push -> tt::try_vec_grow):
 *   - strings whose NUL is the last unit before a PAGE_NOACCESS page are read (no over-read);
 *   - unterminated strings running into PAGE_NOACCESS and bad pointers keep the API's own error code;
 *   - lifted caps: iphlpapi SetDnsSettings (was 1024), mscms standard profile names round-trip unbounded;
 *   - icu SortGetHandle keeps its 128-unit locale limit (ERROR_INVALID_PARAMETER) and still opens "en-US";
 *   - a racing writer flipping a NUL in and out mid-string never yields an embedded NUL in what is stored.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

static void *fn(const char *dll, const char *name)
{
    HMODULE h = LoadLibraryA(dll);
    return h ? (void *)GetProcAddress(h, name) : NULL;
}

/* Two pages: RW then NOACCESS. */
static BYTE *g_pg;
static void *tail_w(const WCHAR *s, BOOL terminate)
{
    size_t n = wcslen(s) + (terminate ? 1 : 0);
    WCHAR *p = (WCHAR *)(g_pg + 4096) - n;
    memcpy(p, s, n * sizeof(WCHAR));
    return p;
}
static void *tail_a(const char *s, BOOL terminate)
{
    size_t n = strlen(s) + (terminate ? 1 : 0);
    char *p = (char *)(g_pg + 4096) - n;
    memcpy(p, s, n);
    return p;
}
#define BAD_PTR ((void *)(g_pg + 4096))

/* ---- msi: msi_probe_wstr / msi_probe_astr_to_u16 ---- */
static void test_msi(void)
{
    UINT (WINAPI *ow)(LPCWSTR, LPCWSTR, DWORD *) = fn("msi.dll", "MsiOpenDatabaseW");
    UINT (WINAPI *oa)(LPCSTR, LPCSTR, DWORD *) = fn("msi.dll", "MsiOpenDatabaseA");
    CHECK(ow && oa, "msi exports");
    if (!ow || !oa) return;
    DWORD h = 0;
    UINT r = ow((LPCWSTR)BAD_PTR, NULL, &h);
    CHECK(r == ERROR_INVALID_PARAMETER, "MsiOpenDatabaseW bad ptr got %u", r);
    r = ow((LPCWSTR)tail_w(L"C:\\nope_1440\\x.msi", FALSE), NULL, &h);
    CHECK(r == ERROR_INVALID_PARAMETER, "MsiOpenDatabaseW unterminated got %u", r);
    r = ow((LPCWSTR)tail_w(L"C:\\nope_1440\\x.msi", TRUE), NULL, &h);
    CHECK(r != ERROR_INVALID_PARAMETER && r != ERROR_SUCCESS, "MsiOpenDatabaseW page-end string got %u", r);
    r = oa((LPCSTR)BAD_PTR, NULL, &h);
    CHECK(r == ERROR_INVALID_PARAMETER, "MsiOpenDatabaseA bad ptr got %u", r);
    r = oa((LPCSTR)tail_a("C:\\nope_1440\\x.msi", FALSE), NULL, &h);
    CHECK(r == ERROR_INVALID_PARAMETER, "MsiOpenDatabaseA unterminated got %u", r);
    r = oa((LPCSTR)tail_a("C:\\nope_1440\\x.msi", TRUE), NULL, &h);
    CHECK(r != ERROR_INVALID_PARAMETER && r != ERROR_SUCCESS, "MsiOpenDatabaseA page-end string got %u", r);
}

/* ---- iphlpapi: iph_read_wstr (1024 cap lifted) + race ---- */
typedef struct { DWORD version, pad; ULONG64 flags; WCHAR *hostname, *domain, *searchlist; } DNS_SETTINGS_;
static volatile LONG g_race;
static WCHAR *g_race_str;
static DWORD WINAPI flipper(void *arg)
{
    (void)arg;
    while (g_race) { g_race_str[40] = 0; g_race_str[40] = L'x'; }
    return 0;
}
static void test_iphlpapi(void)
{
    DWORD (WINAPI *set)(DNS_SETTINGS_ *) = fn("iphlpapi.dll", "SetDnsSettings");
    DWORD (WINAPI *get)(DNS_SETTINGS_ *) = fn("iphlpapi.dll", "GetDnsSettings");
    void (WINAPI *fr)(DNS_SETTINGS_ *) = fn("iphlpapi.dll", "FreeDnsSettings");
    CHECK(set && get && fr, "iphlpapi exports");
    if (!set || !get || !fr) return;
    static WCHAR big[3001];
    for (int i = 0; i < 3000; i++) big[i] = L'a' + i % 26;
    DNS_SETTINGS_ s = { 1, 0, 0, big, NULL, NULL };
    CHECK(set(&s) == NO_ERROR, "SetDnsSettings 3000-char hostname");
    DNS_SETTINGS_ g = { 0 };
    if (get(&g) == NO_ERROR) {
        CHECK(g.hostname && wcslen(g.hostname) == 3000 && !memcmp(g.hostname, big, 3000 * sizeof(WCHAR)),
              "GetDnsSettings hostname round-trip len %u", g.hostname ? (unsigned)wcslen(g.hostname) : 0u);
        fr(&g);
    } else CHECK(0, "GetDnsSettings");
    s.hostname = (WCHAR *)BAD_PTR;
    CHECK(set(&s) == ERROR_INVALID_PARAMETER, "SetDnsSettings bad hostname");
    s.hostname = (WCHAR *)tail_w(L"unterminated", FALSE);
    CHECK(set(&s) == ERROR_INVALID_PARAMETER, "SetDnsSettings unterminated hostname");
    s.hostname = (WCHAR *)tail_w(L"pagehost", TRUE);
    CHECK(set(&s) == NO_ERROR, "SetDnsSettings page-end hostname");

    static WCHAR race[81];
    for (int i = 0; i < 80; i++) race[i] = L'x';
    g_race_str = race;
    g_race = 1;
    HANDLE t = CreateThread(NULL, 0, flipper, NULL, 0, NULL);
    for (int i = 0; i < 2000; i++) {
        s.hostname = race;
        if (set(&s) != NO_ERROR) { CHECK(0, "SetDnsSettings race"); break; }
        DNS_SETTINGS_ q = { 0 };
        if (get(&q) != NO_ERROR) { CHECK(0, "GetDnsSettings race"); break; }
        size_t n = q.hostname ? wcslen(q.hostname) : 0;
        int ok = n == 40 || n == 80;
        for (size_t k = 0; ok && k < n; k++) ok = q.hostname[k] == L'x';
        fr(&q);
        if (!ok) { CHECK(0, "race hostname len %u", (unsigned)n); break; }
    }
    g_race = 0;
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
}

/* ---- mscms: cms_copy_wstr / cms_copy_astr ---- */
static void test_mscms(void)
{
    BOOL (WINAPI *dirw)(LPCWSTR, LPWSTR, DWORD *) = fn("mscms.dll", "GetColorDirectoryW");
    BOOL (WINAPI *dira)(LPCSTR, LPSTR, DWORD *) = fn("mscms.dll", "GetColorDirectoryA");
    BOOL (WINAPI *setw)(LPCWSTR, DWORD, LPWSTR) = fn("mscms.dll", "SetStandardColorSpaceProfileW");
    BOOL (WINAPI *getw)(LPCWSTR, DWORD, LPWSTR, DWORD *) = fn("mscms.dll", "GetStandardColorSpaceProfileW");
    CHECK(dirw && dira && setw && getw, "mscms exports");
    if (!dirw || !dira || !setw || !getw) return;
    WCHAR buf[MAX_PATH];
    char abuf[MAX_PATH];
    DWORD sz = sizeof buf;
    SetLastError(0);
    CHECK(!dirw((LPCWSTR)BAD_PTR, buf, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "GetColorDirectoryW bad machine err %lu", GetLastError());
    sz = sizeof buf;
    CHECK(!dirw((LPCWSTR)tail_w(L"mach", FALSE), buf, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "GetColorDirectoryW unterminated");
    sz = sizeof buf;
    CHECK(dirw((LPCWSTR)tail_w(L"", TRUE), buf, &sz), "GetColorDirectoryW empty page-end machine");
    sz = sizeof abuf;
    CHECK(!dira((LPCSTR)BAD_PTR, abuf, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "GetColorDirectoryA bad machine");
    sz = sizeof abuf;
    CHECK(dira((LPCSTR)tail_a("", TRUE), abuf, &sz), "GetColorDirectoryA empty page-end machine");

    const DWORD srgb = 0x73524742; /* LCS_sRGB */
    static WCHAR name[5001];
    for (int i = 0; i < 5000; i++) name[i] = L'p';
    CHECK(setw(NULL, srgb, name), "SetStandardColorSpaceProfileW 5000 chars");
    DWORD need = 0;
    getw(NULL, srgb, NULL, &need);
    CHECK(need > 5000 * sizeof(WCHAR), "GetStandardColorSpaceProfileW size %lu", need);
    SetLastError(0);
    CHECK(!setw(NULL, srgb, (LPWSTR)BAD_PTR) && GetLastError() == ERROR_INVALID_PARAMETER, "SetStandardColorSpaceProfileW bad ptr");
    CHECK(setw(NULL, srgb, NULL), "SetStandardColorSpaceProfileW reset");
}

/* ---- icu: read_icu_locale_arg (128-unit limit kept) ---- */
static void test_icu(void)
{
    HANDLE (WINAPI *geth)(LPCWSTR, DWORD, void *) = fn("icu.dll", "SortGetHandle");
    BOOL (WINAPI *closeh)(HANDLE) = fn("icu.dll", "SortCloseHandle");
    CHECK(geth && closeh, "icu exports");
    if (!geth || !closeh) return;
    HANDLE h = geth((LPCWSTR)tail_w(L"en-US", TRUE), 0, NULL);
    CHECK(h != NULL, "SortGetHandle page-end en-US err %lu", GetLastError());
    if (h) closeh(h);
    static WCHAR lng[129];
    for (int i = 0; i < 128; i++) lng[i] = L'a';
    SetLastError(0);
    CHECK(geth(lng, 0, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "SortGetHandle 128 chars err %lu", GetLastError());
    SetLastError(0);
    lng[0] = 0x100;
    lng[1] = 0;
    CHECK(geth(lng, 0, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "SortGetHandle non-ASCII err %lu", GetLastError());
}

/* ---- gdi StartDocW / faultrep / rtutils: bad pointers fail cleanly ---- */
typedef struct { int cbSize; LPCWSTR lpszDocName, lpszOutput, lpszDatatype; DWORD fwType; } DOCINFOW_;
static void test_misc(void)
{
    DOCINFOW_ di = { sizeof di, (LPCWSTR)BAD_PTR, NULL, NULL, 0 };
    CHECK(StartDocW(NULL, (const DOCINFOW *)&di) <= 0, "StartDocW bad doc name");

    BOOL (WINAPI *addw)(LPCWSTR) = fn("faultrep.dll", "AddERExcludedApplicationW");
    BOOL (WINAPI *adda)(LPCSTR) = fn("faultrep.dll", "AddERExcludedApplicationA");
    CHECK(addw && adda, "faultrep exports");
    if (addw && adda) {
        SetLastError(0);
        CHECK(!addw((LPCWSTR)BAD_PTR) && GetLastError() == ERROR_INVALID_PARAMETER, "AddERExcludedApplicationW bad ptr");
        SetLastError(0);
        CHECK(!addw((LPCWSTR)tail_w(L"x.exe", FALSE)) && GetLastError() == ERROR_INVALID_PARAMETER, "AddERExcludedApplicationW unterminated");
        SetLastError(0);
        CHECK(!adda((LPCSTR)tail_a("x.exe", FALSE)) && GetLastError() == ERROR_INVALID_PARAMETER, "AddERExcludedApplicationA unterminated");
    }

    void (WINAPI *logw)(DWORD, DWORD, DWORD, LPWSTR *) = fn("rtutils.dll", "LogEventW");
    void (WINAPI *loga)(DWORD, DWORD, DWORD, LPSTR *) = fn("rtutils.dll", "LogEventA");
    CHECK(logw && loga, "rtutils exports");
    if (logw && loga) {
        LPWSTR wa[3] = { (LPWSTR)L"ok", (LPWSTR)tail_w(L"page", TRUE), (LPWSTR)BAD_PTR };
        LPSTR aa[3] = { (LPSTR)"ok", (LPSTR)tail_a("page", TRUE), (LPSTR)BAD_PTR };
        logw(1, 1, 3, wa);
        loga(1, 1, 3, aa);
        aa[2] = (LPSTR)tail_a("unterm", FALSE);
        loga(1, 1, 3, aa);
    }
}

int main(void)
{
    g_pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    if (!g_pg || !VirtualProtect(g_pg + 4096, 4096, PAGE_NOACCESS, &old)) {
        printf("setup failed\n");
        return 1;
    }
    test_msi();
    test_iphlpapi();
    test_mscms();
    test_icu();
    test_misc();
    if (g_fails) {
        printf("%d failure(s)\n", g_fails);
        return 1;
    }
    printf("TEST_H47_P1_STR_CUSTOM_C_1440 OK\n");
    return 0;
}

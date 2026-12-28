/* Printing: winspool (src/winspool.cpp), printer DCs (src/gdi.cpp) and the comdlg32 print dialogs
 * (src/comdlg_print.cpp). Run with TITANIA_PRINT_CUPS=0 (only "Microsoft Print to PDF": never a host
 * queue) and without a desktop portal (the PDF printer's save dialog fails: ERROR_CANCELLED).
 *   printing.exe     everything */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <winspool.h>
#include <commdlg.h>
#include <cderr.h>
#include <dlgs.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static const WCHAR PDF[] = L"Microsoft Print to PDF";
static WCHAR tmpdir[MAX_PATH];
static int no_cups;

static void out_path(WCHAR *buf, const WCHAR *name) { swprintf(buf, MAX_PATH, L"%ls%ls", tmpdir, name); }

/* the whole file (malloc'd), its size in *n */
static char *slurp(const WCHAR *path, DWORD *n)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    *n = 0;
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD size = GetFileSize(f, NULL), rd = 0;
    char *b = malloc(size + 1);
    ReadFile(f, b, size, &rd, NULL);
    CloseHandle(f);
    b[rd] = 0; *n = rd;
    return b;
}
static int count_of(const char *b, DWORD n, const char *what)
{
    int c = 0; size_t k = strlen(what);
    for (DWORD i = 0; i + k <= n; i++) if (!memcmp(b + i, what, k)) c++;
    return c;
}
static int exists(const WCHAR *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }

/* a valid PDF with 'pages' pages: header, trailer, page count; its size */
static DWORD check_pdf(const WCHAR *path, int pages, int line)
{
    DWORD n;
    char *b = slurp(path, &n);
    char cnt[32]; snprintf(cnt, sizeof cnt, "/Count %d ", pages);
    int ok = b && n > 200 && !memcmp(b, "%PDF-1.", 7) && !memcmp(b + n - 6, "%%EOF\n", 6) && count_of(b, n, "/Type /Page ") == pages &&
             count_of(b, n, cnt) == 1 && count_of(b, n, "startxref") == 1 && count_of(b, n, "/Root 1 0 R") == 1;
    if (!ok) { printf("FAIL line %d: not a PDF with %d pages (%lu bytes)\n", line, pages, n); fails++; }
    free(b);
    return n;
}

/* ================================================================== winspool */

static void test_enum(void)
{
    DWORD need = 0, n = 0xdead;
    BYTE *buf;
    /* errors */
    SetLastError(0xdeadbeef);
    CHECK(!EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 3, NULL, 0, &need, &n) && GetLastError() == ERROR_INVALID_LEVEL);
    SetLastError(0xdeadbeef);
    CHECK(!EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, NULL, 0, NULL, &n) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, NULL, 100, &need, &n) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    /* the size, then the list */
    for (DWORD level = 1; level <= 5; level++) {
        if (level == 3) continue;
        need = 0; n = 0xdead;
        SetLastError(0xdeadbeef);
        CHECK(!EnumPrintersW(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS, NULL, level, NULL, 0, &need, &n) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0 && n == 0);
        buf = malloc(need);
        n = 0xdead;
        SetLastError(0xdeadbeef);
        CHECK(!EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, level, buf, need - 1, &need, &n) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == 0);
        CHECK(EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, level, buf, need, &need, &n) && n >= 1);
        if (no_cups) CHECK(n == 1);
        int found = 0;
        for (DWORD i = 0; i < n; i++) {
            if (level == 1) { PRINTER_INFO_1W *p = (PRINTER_INFO_1W *)buf + i; if (!wcscmp(p->pName, PDF)) found = !wcsncmp(p->pDescription, L"Microsoft Print to PDF,Microsoft Print To PDF,", 46) && p->pComment && !*p->pComment; }
            if (level == 2) {
                PRINTER_INFO_2W *p = (PRINTER_INFO_2W *)buf + i;
                if (!wcscmp(p->pPrinterName, PDF))
                    found = !wcscmp(p->pPortName, L"PORTPROMPT:") && !wcscmp(p->pDriverName, L"Microsoft Print To PDF") && p->pDevMode &&
                            p->pDevMode->dmSize == sizeof(DEVMODEW) && !wcscmp(p->pDevMode->dmDeviceName, PDF) && (p->Attributes & PRINTER_ATTRIBUTE_LOCAL) &&
                            !wcscmp(p->pDatatype, L"RAW") && !wcscmp(p->pPrintProcessor, L"winprint");
            }
            if (level == 4) { PRINTER_INFO_4W *p = (PRINTER_INFO_4W *)buf + i; if (!wcscmp(p->pPrinterName, PDF)) found = !p->pServerName && (p->Attributes & PRINTER_ATTRIBUTE_LOCAL); }
            if (level == 5) { PRINTER_INFO_5W *p = (PRINTER_INFO_5W *)buf + i; if (!wcscmp(p->pPrinterName, PDF)) found = !wcscmp(p->pPortName, L"PORTPROMPT:"); }
        }
        CHECK(found);
        free(buf);
    }
    /* only the default printer */
    need = 0;
    EnumPrintersW(PRINTER_ENUM_DEFAULT, NULL, 4, NULL, 0, &need, &n);
    buf = malloc(need);
    CHECK(EnumPrintersW(PRINTER_ENUM_DEFAULT, NULL, 4, buf, need, &need, &n) && n == 1 && (((PRINTER_INFO_4W *)buf)->Attributes & PRINTER_ATTRIBUTE_DEFAULT));
    free(buf);
    /* no flags: nothing, successfully */
    CHECK(EnumPrintersW(0, NULL, 4, NULL, 0, &need, &n) && n == 0 && need == 0);
    /* A: ANSI strings and a DEVMODEA */
    need = 0;
    EnumPrintersA(PRINTER_ENUM_LOCAL, NULL, 2, NULL, 0, &need, &n);
    buf = malloc(need);
    CHECK(EnumPrintersA(PRINTER_ENUM_LOCAL, NULL, 2, buf, need, &need, &n) && n >= 1);
    int found = 0;
    for (DWORD i = 0; i < n; i++) {
        PRINTER_INFO_2A *p = (PRINTER_INFO_2A *)buf + i;
        if (!strcmp(p->pPrinterName, "Microsoft Print to PDF")) found = p->pDevMode && p->pDevMode->dmSize == sizeof(DEVMODEA) && !strcmp((char *)p->pDevMode->dmDeviceName, "Microsoft Print to PDF");
    }
    CHECK(found);
    free(buf);
}

static void test_default(void)
{
    WCHAR b[100]; DWORD n = 0;
    char a[100];
    SetLastError(0xdeadbeef);
    CHECK(!GetDefaultPrinterW(NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!GetDefaultPrinterW(NULL, &n) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n > 1);
    DWORD need = n; n = need - 1;
    SetLastError(0xdeadbeef);
    CHECK(!GetDefaultPrinterW(b, &n) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == need);
    n = 100;
    CHECK(GetDefaultPrinterW(b, &n) && n == wcslen(b) + 1);
    if (no_cups) CHECK(!wcscmp(b, PDF));
    n = 100;
    CHECK(GetDefaultPrinterA(a, &n) && n == strlen(a) + 1);
    /* SetDefaultPrinter: an unknown printer; the PDF printer (case-insensitive) */
    SetLastError(0xdeadbeef);
    CHECK(!SetDefaultPrinterW(L"No Such Printer") && GetLastError() == ERROR_INVALID_PRINTER_NAME);
    CHECK(SetDefaultPrinterW(L"microsoft print to pdf"));
    n = 100;
    CHECK(GetDefaultPrinterW(b, &n) && !wcscmp(b, PDF));   /* the printer's own name, not the caller's spelling */
    HKEY k; WCHAR v[300]; DWORD vn = sizeof v;
    CHECK(!RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows", 0, KEY_READ, &k));
    CHECK(!RegQueryValueExW(k, L"Device", NULL, NULL, (BYTE *)v, &vn) && !wcscmp(v, L"Microsoft Print to PDF,winspool,PORTPROMPT:"));
    RegCloseKey(k);
    CHECK(SetDefaultPrinterA(NULL));   /* NULL: the first printer */
    /* ordinals #201-#204 (delay-loaded by Chromium/Unity Hub as winspool.drv!#203) */
    HMODULE ws = LoadLibraryA("winspool.drv");
    CHECK(ws != NULL);
    if (ws) {
        typedef BOOL (WINAPI *fn_gdpw)(LPWSTR, LPDWORD);
        FARPROC p201 = GetProcAddress(ws, MAKEINTRESOURCEA(201));
        FARPROC p202 = GetProcAddress(ws, MAKEINTRESOURCEA(202));
        FARPROC p203 = GetProcAddress(ws, MAKEINTRESOURCEA(203));
        FARPROC p204 = GetProcAddress(ws, MAKEINTRESOURCEA(204));
        CHECK(p201 && p201 == GetProcAddress(ws, "GetDefaultPrinterA"));
        CHECK(p202 && p202 == GetProcAddress(ws, "SetDefaultPrinterA"));
        CHECK(p203 && p203 == GetProcAddress(ws, "GetDefaultPrinterW"));
        CHECK(p204 && p204 == GetProcAddress(ws, "SetDefaultPrinterW"));
        if (p203) {
            WCHAR bo[100]; DWORD no = 100;
            CHECK(((fn_gdpw)p203)(bo, &no) && no == wcslen(bo) + 1);
        }
        FreeLibrary(ws);
    }
}

static void test_printer_driver(void)
{
    /* Pin Windows SDK DRIVER_INFO sizes/offsets on both x64 and i386 */
    _Static_assert(sizeof(DRIVER_INFO_1W) == (sizeof(void *) == 8 ? 8 : 4), "DRIVER_INFO_1W");
    _Static_assert(sizeof(DRIVER_INFO_2W) == (sizeof(void *) == 8 ? 48 : 24), "DRIVER_INFO_2W");
    _Static_assert(sizeof(DRIVER_INFO_3W) == (sizeof(void *) == 8 ? 80 : 40), "DRIVER_INFO_3W");
    _Static_assert(sizeof(DRIVER_INFO_4W) == (sizeof(void *) == 8 ? 88 : 44), "DRIVER_INFO_4W");
    _Static_assert(sizeof(DRIVER_INFO_5W) == (sizeof(void *) == 8 ? 64 : 36), "DRIVER_INFO_5W");
    _Static_assert(sizeof(DRIVER_INFO_6W) == (sizeof(void *) == 8 ? 136 : 80), "DRIVER_INFO_6W");
    _Static_assert(sizeof(DRIVER_INFO_8W) == (sizeof(void *) == 8 ? 200 : 120), "DRIVER_INFO_8W");
    HANDLE h = NULL, srv = NULL;
    DWORD need = 0;
    CHECK(OpenPrinterW((WCHAR *)PDF, &h, NULL) && h);
    /* Invalid handle, server handle, closed handle */
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverW(NULL, NULL, 2, NULL, 0, &need) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverW((HANDLE)0x1234, NULL, 2, NULL, 0, &need) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(OpenPrinterW(NULL, &srv, NULL) && srv);
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverW(srv, NULL, 2, NULL, 0, &need) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(ClosePrinter(srv));
    /* Invalid levels (0, 7, 9, -1) */
    const DWORD bad_levels[] = { 0, 7, 9, 0xFFFFFFFFu };
    for (size_t i = 0; i < sizeof(bad_levels) / sizeof(bad_levels[0]); i++) {
        SetLastError(0xdeadbeef);
        CHECK(!GetPrinterDriverW(h, NULL, bad_levels[i], NULL, 0, &need) && GetLastError() == ERROR_INVALID_LEVEL);
    }
    /* Invalid environment ("all" is only valid for EnumPrinterDrivers), NULL pcbNeeded, NULL buf with nonzero cbBuf */
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverW(h, L"NoSuchEnv", 2, NULL, 0, &need) && GetLastError() == ERROR_INVALID_ENVIRONMENT);
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverW(h, L"all", 2, NULL, 0, &need) && GetLastError() == ERROR_INVALID_ENVIRONMENT);
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverA(h, "NoSuchEnv", 2, NULL, 0, &need) && GetLastError() == ERROR_INVALID_ENVIRONMENT);
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverW(h, NULL, 2, NULL, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverW(h, NULL, 2, NULL, 128, &need) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    /* L6: invalid handle / level / env must not clobber caller buffer */
    {
        BYTE sentinel[16];
        memset(sentinel, 0x5A, sizeof sentinel);
        SetLastError(0xdeadbeef);
        CHECK(!GetPrinterDriverW(NULL, NULL, 2, sentinel, sizeof sentinel, &need) && GetLastError() == ERROR_INVALID_HANDLE);
        CHECK(sentinel[0] == 0x5A && sentinel[15] == 0x5A);
        SetLastError(0xdeadbeef);
        CHECK(!GetPrinterDriverW(h, NULL, 99, sentinel, sizeof sentinel, &need) && GetLastError() == ERROR_INVALID_LEVEL);
        CHECK(sentinel[0] == 0x5A && sentinel[15] == 0x5A);
    }
    /* Valid levels 1, 2, 3, 4, 5, 6, 8 (W and A) */
    const DWORD levels[] = { 1, 2, 3, 4, 5, 6, 8 };
    const WCHAR *exp_env_w = sizeof(void *) == 8 ? L"Windows x64" : L"Windows NT x86";
    const char *exp_env_a = sizeof(void *) == 8 ? "Windows x64" : "Windows NT x86";
    for (size_t i = 0; i < sizeof(levels) / sizeof(levels[0]); i++) {
        DWORD lv = levels[i], n2 = 0;
        need = 0;
        SetLastError(0xdeadbeef);
        CHECK(!GetPrinterDriverW(h, NULL, lv, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0);
        BYTE *buf = malloc(need);
        memset(buf, 0xAA, need);
        /* Undersized buffer fails AND zeroes the caller buffer */
        SetLastError(0xdeadbeef);
        CHECK(!GetPrinterDriverW(h, NULL, lv, buf, need - 1, &n2) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n2 == need);
        CHECK(buf[0] == 0 && buf[need - 2] == 0);
        CHECK(GetPrinterDriverW(h, NULL, lv, buf, need, &n2) && n2 == need);
        if (lv == 1) {
            DRIVER_INFO_1W *d = (DRIVER_INFO_1W *)buf;
            CHECK(d->pName && d->pName[0]);
        } else if (lv == 2) {
            DRIVER_INFO_2W *d = (DRIVER_INFO_2W *)buf;
            CHECK(d->cVersion == 3 && d->pName && d->pName[0] && d->pEnvironment && !wcscmp(d->pEnvironment, exp_env_w));
            CHECK(d->pDriverPath && d->pDataFile && d->pConfigFile);
            HANDLE hf = CreateFileW(d->pDriverPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        } else if (lv == 3) {
            DRIVER_INFO_3W *d = (DRIVER_INFO_3W *)buf;
            CHECK(d->cVersion == 3 && d->pDefaultDataType && !wcscmp(d->pDefaultDataType, L"RAW"));
        } else if (lv == 5) {
            DRIVER_INFO_5W *d = (DRIVER_INFO_5W *)buf;
            CHECK(d->cVersion == 3 && d->dwConfigVersion == 3 && d->dwDriverVersion == 3);
        } else if (lv == 6) {
            DRIVER_INFO_6W *d = (DRIVER_INFO_6W *)buf;
            CHECK(d->cVersion == 3 && d->dwlDriverVersion != 0 && d->pszMfgName && !wcscmp(d->pszMfgName, L"Microsoft") &&
                  d->pszProvider && !wcscmp(d->pszProvider, L"Microsoft"));
        } else if (lv == 8) {
            DRIVER_INFO_8W *d = (DRIVER_INFO_8W *)buf;
            CHECK(d->cVersion == 3 && d->dwlDriverVersion != 0 && d->dwPrinterDriverAttributes == 0 &&
                  d->pszPrintProcessor && !wcscmp(d->pszPrintProcessor, L"winprint"));
        }
        free(buf);
        /* ANSI variant */
        need = 0;
        SetLastError(0xdeadbeef);
        CHECK(!GetPrinterDriverA(h, NULL, lv, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0);
        buf = malloc(need);
        CHECK(GetPrinterDriverA(h, NULL, lv, buf, need, &n2) && n2 == need);
        if (lv == 2) {
            DRIVER_INFO_2A *d = (DRIVER_INFO_2A *)buf;
            CHECK(d->cVersion == 3 && d->pName && d->pName[0] && d->pEnvironment && !strcmp(d->pEnvironment, exp_env_a));
        } else if (lv == 6) {
            DRIVER_INFO_6A *d = (DRIVER_INFO_6A *)buf;
            CHECK(d->cVersion == 3 && d->dwlDriverVersion != 0 && d->pszMfgName && !strcmp(d->pszMfgName, "Microsoft"));
        } else if (lv == 8) {
            DRIVER_INFO_8A *d = (DRIVER_INFO_8A *)buf;
            CHECK(d->cVersion == 3 && d->pszPrintProcessor && !strcmp(d->pszPrintProcessor, "winprint"));
        }
        free(buf);
    }
    /* Explicit environment strings (case-insensitive and empty string) */
    need = 0;
    CHECK(!GetPrinterDriverW(h, L"windows x64", 2, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0);
    BYTE *eb = malloc(need);
    DWORD en = 0;
    CHECK(GetPrinterDriverW(h, L"windows x64", 2, eb, need, &en) && !wcscmp(((DRIVER_INFO_2W *)eb)->pEnvironment, L"Windows x64"));
    free(eb);
    CHECK(ClosePrinter(h));
    /* Closed handle rejected */
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterDriverW(h, NULL, 2, NULL, 0, &need) && GetLastError() == ERROR_INVALID_HANDLE);
}

static void test_open_get(void)
{
    HANDLE h = (HANDLE)0x1234;
    DWORD need = 0;
    SetLastError(0xdeadbeef);
    CHECK(!OpenPrinterW(L"No Such Printer", &h, NULL) && GetLastError() == ERROR_INVALID_PRINTER_NAME && h == NULL);
    SetLastError(0xdeadbeef);
    CHECK(!OpenPrinterW((WCHAR *)PDF, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!ClosePrinter(NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!ClosePrinter((HANDLE)0x1234) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(OpenPrinterW(L"MICROSOFT PRINT TO PDF", &h, NULL) && h);
    /* GetPrinter */
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterW(h, 3, NULL, 0, &need) && GetLastError() == ERROR_INVALID_LEVEL);
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterW(h, 2, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > sizeof(PRINTER_INFO_2W));
    BYTE *buf = malloc(need);
    CHECK(GetPrinterW(h, 2, buf, need, &need));
    PRINTER_INFO_2W *p2 = (PRINTER_INFO_2W *)buf;
    CHECK(!wcscmp(p2->pPrinterName, PDF) && !wcscmp(p2->pPortName, L"PORTPROMPT:") && p2->pDevMode && p2->pDevMode->dmPrintQuality == 600 &&
          p2->pDevMode->dmYResolution == 600 && p2->pDevMode->dmCopies == 1 && p2->pDevMode->dmOrientation == DMORIENT_PORTRAIT &&
          (p2->pDevMode->dmPaperSize == DMPAPER_A4 || p2->pDevMode->dmPaperSize == DMPAPER_LETTER) && p2->Status == 0);
    free(buf);
    PRINTER_INFO_6 p6 = { 0xdead };
    CHECK(GetPrinterW(h, 6, (BYTE *)&p6, sizeof p6, &need) && p6.dwStatus == 0);
    need = 0;
    GetPrinterA(h, 2, NULL, 0, &need);
    buf = malloc(need);
    CHECK(GetPrinterA(h, 2, buf, need, &need) && !strcmp(((PRINTER_INFO_2A *)buf)->pPrinterName, "Microsoft Print to PDF"));
    free(buf);
    /* the DEVMODE given to OpenPrinter is the handle's (GetPrinter level 8 and DocumentProperties) */
    DEVMODEW dm = { 0 };
    dm.dmSize = sizeof dm; dm.dmFields = DM_ORIENTATION; dm.dmOrientation = DMORIENT_LANDSCAPE;
    PRINTER_DEFAULTSW def = { NULL, &dm, PRINTER_ACCESS_USE };
    HANDLE h2;
    CHECK(OpenPrinterW((WCHAR *)PDF, &h2, &def));
    BYTE b8[512];
    CHECK(GetPrinterW(h2, 8, b8, sizeof b8, &need) && ((PRINTER_INFO_8W *)b8)->pDevMode->dmOrientation == DMORIENT_LANDSCAPE);
    CHECK(ClosePrinter(h2));
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterW(h2, 2, NULL, 0, &need) && GetLastError() == ERROR_INVALID_HANDLE);   /* closed */
    CHECK(ClosePrinter(h));
    SetLastError(0xdeadbeef);
    CHECK(!ClosePrinter(h) && GetLastError() == ERROR_INVALID_HANDLE);   /* twice */
    /* the local server: opens, has no printer data */
    CHECK(OpenPrinterW(NULL, &h, NULL) && h);
    SetLastError(0xdeadbeef);
    CHECK(!GetPrinterW(h, 2, NULL, 0, &need) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(ClosePrinter(h));
    /* A */
    CHECK(OpenPrinterA("Microsoft Print to PDF", &h, NULL) && ClosePrinter(h));
    SetLastError(0xdeadbeef);
    CHECK(!OpenPrinterA("nope", &h, NULL) && GetLastError() == ERROR_INVALID_PRINTER_NAME);
}

static void test_devmode(void)
{
    HANDLE h;
    CHECK(OpenPrinterW((WCHAR *)PDF, &h, NULL));
    CHECK(DocumentPropertiesW(NULL, h, (WCHAR *)PDF, NULL, NULL, 0) == sizeof(DEVMODEW));
    CHECK(DocumentPropertiesA(NULL, h, "Microsoft Print to PDF", NULL, NULL, 0) == sizeof(DEVMODEA));
    CHECK(DocumentPropertiesW(NULL, NULL, (WCHAR *)PDF, NULL, NULL, 0) == sizeof(DEVMODEW));   /* by name */
    SetLastError(0xdeadbeef);
    CHECK(DocumentPropertiesW(NULL, NULL, L"No Such Printer", NULL, NULL, 0) < 0 && GetLastError() == ERROR_INVALID_PRINTER_NAME);
    SetLastError(0xdeadbeef);
    CHECK(DocumentPropertiesW(NULL, (HANDLE)0x1234, NULL, NULL, NULL, 0) < 0 && GetLastError() == ERROR_INVALID_HANDLE);
    DEVMODEW out, in;
    memset(&out, 0xcc, sizeof out);
    CHECK(DocumentPropertiesW(NULL, h, NULL, &out, NULL, DM_OUT_BUFFER) == IDOK);
    CHECK(out.dmSize == sizeof out && out.dmDriverExtra == 0 && out.dmSpecVersion == DM_SPECVERSION && !wcscmp(out.dmDeviceName, PDF) &&
          (out.dmFields & (DM_ORIENTATION | DM_PAPERSIZE | DM_COPIES | DM_PRINTQUALITY)) == (DM_ORIENTATION | DM_PAPERSIZE | DM_COPIES | DM_PRINTQUALITY) &&
          out.dmColor == DMCOLOR_COLOR && out.dmScale == 100);
    /* round trip: the fields set come back; bad values are not taken */
    in = out;
    in.dmFields = DM_ORIENTATION | DM_PAPERSIZE | DM_COPIES | DM_PRINTQUALITY | DM_COLOR;
    in.dmOrientation = DMORIENT_LANDSCAPE; in.dmPaperSize = DMPAPER_A3; in.dmCopies = 3; in.dmPrintQuality = 300; in.dmColor = DMCOLOR_MONOCHROME;
    CHECK(DocumentPropertiesW(NULL, h, NULL, &out, &in, DM_IN_BUFFER | DM_OUT_BUFFER) == IDOK);
    CHECK(out.dmOrientation == DMORIENT_LANDSCAPE && out.dmPaperSize == DMPAPER_A3 && !wcscmp(out.dmFormName, L"A3") && out.dmCopies == 3 &&
          out.dmPrintQuality == 300 && out.dmYResolution == 300 && out.dmColor == DMCOLOR_MONOCHROME);
    in.dmFields = DM_ORIENTATION | DM_PAPERSIZE; in.dmOrientation = 7; in.dmPaperSize = 9999;
    CHECK(DocumentPropertiesW(NULL, h, NULL, &out, &in, DM_IN_BUFFER | DM_OUT_BUFFER) == IDOK);
    CHECK(out.dmOrientation == DMORIENT_PORTRAIT && out.dmPaperSize != 9999);   /* the handle's, not the bad values */
    /* a form by name; a custom size */
    in.dmFields = DM_FORMNAME; wcscpy(in.dmFormName, L"legal");
    CHECK(DocumentPropertiesW(NULL, h, NULL, &out, &in, DM_IN_BUFFER | DM_OUT_BUFFER) == IDOK && out.dmPaperSize == DMPAPER_LEGAL && !wcscmp(out.dmFormName, L"Legal"));
    in.dmFields = DM_PAPERLENGTH | DM_PAPERWIDTH; in.dmPaperWidth = 1000; in.dmPaperLength = 1500;
    CHECK(DocumentPropertiesW(NULL, h, NULL, &out, &in, DM_IN_BUFFER | DM_OUT_BUFFER) == IDOK && out.dmPaperSize == DMPAPER_USER &&
          out.dmPaperWidth == 1000 && out.dmPaperLength == 1500 && (out.dmFields & (DM_PAPERLENGTH | DM_PAPERWIDTH)) == (DM_PAPERLENGTH | DM_PAPERWIDTH));
    /* DM_IN_BUFFER without DM_OUT_BUFFER: IDOK, nothing written */
    memset(&out, 0xcc, sizeof out);
    CHECK(DocumentPropertiesW(NULL, h, NULL, &out, &in, DM_IN_BUFFER) == IDOK && out.dmSize == 0xcccc);
    /* A: DEVMODEA both ways */
    DEVMODEA ao, ai;
    CHECK(DocumentPropertiesA(NULL, h, NULL, &ao, NULL, DM_OUT_BUFFER) == IDOK && ao.dmSize == sizeof ao && !strcmp((char *)ao.dmDeviceName, "Microsoft Print to PDF"));
    ai = ao; ai.dmFields = DM_PAPERSIZE | DM_ORIENTATION; ai.dmPaperSize = DMPAPER_A5; ai.dmOrientation = DMORIENT_LANDSCAPE;
    CHECK(DocumentPropertiesA(NULL, h, NULL, &ao, &ai, DM_IN_BUFFER | DM_OUT_BUFFER) == IDOK && ao.dmPaperSize == DMPAPER_A5 &&
          ao.dmOrientation == DMORIENT_LANDSCAPE && !strcmp((char *)ao.dmFormName, "A5"));
    /* an older, smaller DEVMODEA (no form name): its fields are taken, the rest ignored */
    ai.dmSize = offsetof(DEVMODEA, dmFormName); ai.dmFields = DM_COPIES | DM_FORMNAME; ai.dmCopies = 2; strcpy((char *)ai.dmFormName, "A3");
    CHECK(DocumentPropertiesA(NULL, h, NULL, &ao, &ai, DM_IN_BUFFER | DM_OUT_BUFFER) == IDOK && ao.dmCopies == 2 && ao.dmPaperSize != DMPAPER_A3);
    CHECK(ClosePrinter(h));
}

static void test_device_caps(void)
{
    int n = DeviceCapabilitiesW(PDF, L"PORTPROMPT:", DC_PAPERS, NULL, NULL);
    CHECK(n >= 10);
    WORD papers[64]; POINT sizes[64]; WCHAR names[64][64];
    CHECK(DeviceCapabilitiesW(PDF, NULL, DC_PAPERS, (WCHAR *)papers, NULL) == n);
    CHECK(DeviceCapabilitiesW(PDF, NULL, DC_PAPERSIZE, (WCHAR *)sizes, NULL) == n);
    CHECK(DeviceCapabilitiesW(PDF, NULL, DC_PAPERNAMES, (WCHAR *)names, NULL) == n);
    int a4 = 0, letter = 0;
    for (int i = 0; i < n; i++) {
        if (papers[i] == DMPAPER_A4) a4 = sizes[i].x == 2100 && sizes[i].y == 2970 && !wcscmp(names[i], L"A4");
        if (papers[i] == DMPAPER_LETTER) letter = sizes[i].x == 2159 && sizes[i].y == 2794 && !wcscmp(names[i], L"Letter");
    }
    CHECK(a4 && letter);
    LONG res[8] = { 0 };
    CHECK(DeviceCapabilitiesW(PDF, NULL, DC_ENUMRESOLUTIONS, (WCHAR *)res, NULL) == 1 && res[0] == 600 && res[1] == 600);
    CHECK(DeviceCapabilitiesW(PDF, NULL, DC_ORIENTATION, NULL, NULL) == 90);
    CHECK(DeviceCapabilitiesW(PDF, NULL, DC_SIZE, NULL, NULL) == sizeof(DEVMODEW));
    CHECK(DeviceCapabilitiesA("Microsoft Print to PDF", NULL, DC_SIZE, NULL, NULL) == sizeof(DEVMODEA));
    CHECK(DeviceCapabilitiesW(PDF, NULL, DC_COLORDEVICE, NULL, NULL) == 1);
    CHECK(DeviceCapabilitiesW(PDF, NULL, DC_COPIES, NULL, NULL) == 1);
    CHECK(DeviceCapabilitiesW(PDF, NULL, DC_DUPLEX, NULL, NULL) == 0);
    WORD bins[4]; char bn[4][24];
    CHECK(DeviceCapabilitiesW(PDF, NULL, DC_BINS, (WCHAR *)bins, NULL) == 1 && bins[0] == DMBIN_FORMSOURCE);
    CHECK(DeviceCapabilitiesA("Microsoft Print to PDF", NULL, DC_BINNAMES, (char *)bn, NULL) == 1 && !strcmp(bn[0], "Automatically Select"));
    char an[64][64];
    CHECK(DeviceCapabilitiesA("Microsoft Print to PDF", NULL, DC_PAPERNAMES, (char *)an, NULL) == n);
    /* errors */
    SetLastError(0xdeadbeef);
    CHECK(DeviceCapabilitiesW(L"No Such Printer", NULL, DC_PAPERS, NULL, NULL) == -1 && GetLastError() == ERROR_INVALID_PRINTER_NAME);
    CHECK(DeviceCapabilitiesW(NULL, NULL, DC_PAPERS, NULL, NULL) == -1);
    SetLastError(0xdeadbeef);
    CHECK(DeviceCapabilitiesW(PDF, NULL, 999, NULL, NULL) == -1 && GetLastError() == ERROR_NOT_SUPPORTED);
}

static void test_forms(void)
{
    HANDLE h;
    DWORD need = 0, n = 0;
    CHECK(OpenPrinterW((WCHAR *)PDF, &h, NULL));
    SetLastError(0xdeadbeef);
    CHECK(!EnumFormsW(h, 2, NULL, 0, &need, &n) && GetLastError() == ERROR_INVALID_LEVEL);
    SetLastError(0xdeadbeef);
    CHECK(!EnumFormsW(h, 1, NULL, 0, &need, &n) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0);
    BYTE *buf = malloc(need);
    CHECK(EnumFormsW(h, 1, buf, need, &need, &n) && n >= 10);
    int a4 = 0;
    for (DWORD i = 0; i < n; i++) {
        FORM_INFO_1W *f = (FORM_INFO_1W *)buf + i;
        if (!wcscmp(f->pName, L"A4")) a4 = f->Size.cx == 210000 && f->Size.cy == 297000 && f->ImageableArea.right == 210000 && f->Flags == FORM_BUILTIN;
    }
    CHECK(a4);
    free(buf);
    need = 0;
    EnumFormsA(h, 1, NULL, 0, &need, &n);
    buf = malloc(need);
    CHECK(EnumFormsA(h, 1, buf, need, &need, &n) && n >= 10 && ((FORM_INFO_1A *)buf)->pName[0]);
    free(buf);
    BYTE fb[256];
    CHECK(GetFormW(h, L"letter", 1, fb, sizeof fb, &need) && !wcscmp(((FORM_INFO_1W *)fb)->pName, L"Letter") && ((FORM_INFO_1W *)fb)->Size.cx == 215900);
    SetLastError(0xdeadbeef);
    CHECK(!GetFormW(h, L"No Such Form", 1, fb, sizeof fb, &need) && GetLastError() == ERROR_INVALID_FORM_NAME);
    SetLastError(0xdeadbeef);
    CHECK(!GetFormW(h, L"A4", 1, fb, 4, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > sizeof(FORM_INFO_1W));
    CHECK(GetFormA(h, "A5", 1, fb, sizeof fb, &need) && !strcmp(((FORM_INFO_1A *)fb)->pName, "A5"));
    CHECK(ClosePrinter(h));
    SetLastError(0xdeadbeef);
    CHECK(!EnumFormsW(h, 1, NULL, 0, &need, &n) && GetLastError() == ERROR_INVALID_HANDLE);
}

/* raw jobs: StartDocPrinter / WritePrinter / EndDocPrinter, AbortPrinter, AddJob */
static void test_raw(void)
{
    HANDLE h;
    WCHAR path[MAX_PATH];
    DWORD w = 0xdead;
    out_path(path, L"tt_raw.bin");
    DeleteFileW(path);
    CHECK(OpenPrinterW((WCHAR *)PDF, &h, NULL));
    SetLastError(0xdeadbeef);
    CHECK(!WritePrinter(h, "x", 1, &w) && GetLastError() == ERROR_SPL_NO_STARTDOC && w == 0);
    SetLastError(0xdeadbeef);
    CHECK(!EndDocPrinter(h) && GetLastError() == ERROR_SPL_NO_STARTDOC);
    DOC_INFO_1W di = { L"raw doc", path, L"NT EMF 1.008" };
    SetLastError(0xdeadbeef);
    CHECK(!StartDocPrinterW(h, 1, (BYTE *)&di) && GetLastError() == ERROR_INVALID_DATATYPE);
    SetLastError(0xdeadbeef);
    CHECK(!StartDocPrinterW(h, 4, (BYTE *)&di) && GetLastError() == ERROR_INVALID_LEVEL);
    di.pDatatype = L"RAW";
    DWORD job = StartDocPrinterW(h, 1, (BYTE *)&di);
    CHECK(job > 0);
    SetLastError(0xdeadbeef);
    CHECK(!StartDocPrinterW(h, 1, (BYTE *)&di) && GetLastError() == ERROR_INVALID_PRINTER_STATE);   /* one document at a time */
    CHECK(StartPagePrinter(h));
    CHECK(WritePrinter(h, "hello ", 6, &w) && w == 6);
    CHECK(WritePrinter(h, "raw", 3, &w) && w == 3);
    CHECK(WritePrinter(h, NULL, 0, &w) && w == 0);
    CHECK(EndPagePrinter(h));
    CHECK(EndDocPrinter(h));
    DWORD n;
    char *b = slurp(path, &n);
    CHECK(b && n == 9 && !memcmp(b, "hello raw", 9));
    free(b);
    DeleteFileW(path);
    /* AbortPrinter: the file goes */
    DOC_INFO_1A da = { "raw doc", NULL, NULL };
    char apath[MAX_PATH]; WideCharToMultiByte(CP_ACP, 0, path, -1, apath, MAX_PATH, NULL, NULL);
    da.pOutputFile = apath;
    CHECK(StartDocPrinterA(h, 1, (BYTE *)&da) > 0);
    CHECK(WritePrinter(h, "abc", 3, &w));
    CHECK(exists(path));
    CHECK(AbortPrinter(h));
    CHECK(!exists(path));
    SetLastError(0xdeadbeef);
    CHECK(!AbortPrinter(h) && GetLastError() == ERROR_SPL_NO_STARTDOC);
    /* a path that cannot be created */
    di.pOutputFile = L"C:\\no\\such\\dir\\x.bin";
    SetLastError(0xdeadbeef);
    CHECK(!StartDocPrinterW(h, 1, (BYTE *)&di) && GetLastError() == ERROR_PATH_NOT_FOUND);
    /* no output file: the PDF printer asks (no portal here: cancelled) */
    di.pOutputFile = NULL;
    SetLastError(0xdeadbeef);
    CHECK(!StartDocPrinterW(h, 1, (BYTE *)&di) && GetLastError() == ERROR_CANCELLED);
    /* AddJob: the size, then a spool file the program writes; ScheduleJob of an unknown job */
    DWORD need = 0;
    SetLastError(0xdeadbeef);
    CHECK(!AddJobW(h, 1, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > sizeof(ADDJOB_INFO_1W));
    BYTE jb[1024];
    CHECK(AddJobW(h, 1, jb, sizeof jb, &need));
    ADDJOB_INFO_1W *aj = (ADDJOB_INFO_1W *)jb;
    CHECK(aj->JobId > 0 && aj->Path && exists(aj->Path));
    HANDLE f = CreateFileW(aj->Path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, "spool", 5, &w, NULL));
    CloseHandle(f);
    SetLastError(0xdeadbeef);
    CHECK(!ScheduleJob(h, aj->JobId + 1000) && GetLastError() == ERROR_INVALID_PARAMETER);
    WCHAR spl[MAX_PATH]; wcscpy(spl, aj->Path);
    SetLastError(0xdeadbeef);
    CHECK(!ScheduleJob(h, aj->JobId) && GetLastError() == ERROR_CANCELLED);   /* the PDF printer's save dialog: no portal */
    CHECK(!exists(spl));   /* the spool file is gone either way */
    SetLastError(0xdeadbeef);
    CHECK(!AddJobW(h, 2, jb, sizeof jb, &need) && GetLastError() == ERROR_INVALID_LEVEL);
    /* ClosePrinter with a document open: cancelled */
    di.pOutputFile = path;
    CHECK(StartDocPrinterW(h, 1, (BYTE *)&di) > 0);
    CHECK(ClosePrinter(h));
    CHECK(!exists(path));
    SetLastError(0xdeadbeef);
    CHECK(!StartPagePrinter(h) && GetLastError() == ERROR_INVALID_HANDLE);
}

/* ================================================================== printer DCs */

static HDC pdf_dc(int paper, int orient, int dpi)
{
    DEVMODEW dm = { 0 };
    dm.dmSize = sizeof dm;
    dm.dmFields = DM_PAPERSIZE | DM_ORIENTATION | (dpi ? DM_PRINTQUALITY : 0);
    dm.dmPaperSize = paper; dm.dmOrientation = orient; dm.dmPrintQuality = dpi;
    return CreateDCW(L"WINSPOOL", PDF, NULL, &dm);
}

/* ClosePrinter racing WritePrinter / EndDocPrinter on the same handle: neither frees the handle or its job
 * under the other (writes to a closed FILE, double fclose), and the closed handle is then invalid */
static HANDLE race_h; static volatile LONG race_go, race_done, race_writes, race_nwrites;
static char race_buf[4096];
static DWORD WINAPI race_worker(void *arg)
{
    (void)arg;
    for (;;) {
        while (!race_go) if (race_done) return 0;
        DWORD w;
        for (int i = 0; i < race_nwrites && WritePrinter(race_h, race_buf, sizeof race_buf, &w); i++) InterlockedIncrement(&race_writes);
        EndDocPrinter(race_h);
        InterlockedExchange(&race_go, 0);
    }
}
static void test_handle_race(void)
{
    WCHAR path[MAX_PATH];
    out_path(path, L"tt_race.bin");
    HANDLE t = CreateThread(NULL, 0, race_worker, NULL, 0, NULL);
    int bad = 0;
    for (int i = 0; i < 2000; i++) {
        HANDLE h;
        if (!OpenPrinterW((WCHAR *)PDF, &h, NULL)) { bad++; break; }
        DOC_INFO_1W di = { L"race", path, L"RAW" };
        if (!StartDocPrinterW(h, 1, (BYTE *)&di)) { bad++; ClosePrinter(h); break; }
        race_h = h; race_writes = 0; race_nwrites = i & 1 ? 32 : 0;   /* odd: close during the writes; even: against EndDocPrinter */
        InterlockedExchange(&race_go, 1);
        while (race_nwrites && race_go && race_writes < 1 + i % 4) YieldProcessor();
        if (!ClosePrinter(h)) bad++;
        while (race_go) YieldProcessor();
        DWORD w = 0;
        SetLastError(0xdeadbeef);
        if (WritePrinter(h, "x", 1, &w) || GetLastError() != ERROR_INVALID_HANDLE) bad++;
        SetLastError(0xdeadbeef);
        if (EndDocPrinter(h) || GetLastError() != ERROR_INVALID_HANDLE) bad++;
    }
    InterlockedExchange(&race_done, 1);
    WaitForSingleObject(t, 10000); CloseHandle(t);
    CHECK(bad == 0);
    DeleteFileW(path);
}

static void test_dc_caps(void)
{
    SetLastError(0xdeadbeef);
    CHECK(CreateDCW(L"WINSPOOL", L"No Such Printer", NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_PRINTER_NAME);
    HDC dc = pdf_dc(DMPAPER_A4, DMORIENT_PORTRAIT, 0);
    CHECK(dc != NULL);
    CHECK(GetObjectType(dc) == OBJ_DC);
    CHECK(GetDeviceCaps(dc, TECHNOLOGY) == DT_RASPRINTER);
    CHECK(GetDeviceCaps(dc, LOGPIXELSX) == 600 && GetDeviceCaps(dc, LOGPIXELSY) == 600);
    CHECK(GetDeviceCaps(dc, PHYSICALWIDTH) == 4960 && GetDeviceCaps(dc, PHYSICALHEIGHT) == 7015);   /* 210 x 297 mm at 600 dpi */
    CHECK(GetDeviceCaps(dc, HORZRES) == 4960 && GetDeviceCaps(dc, VERTRES) == 7015);
    CHECK(GetDeviceCaps(dc, PHYSICALOFFSETX) == 0 && GetDeviceCaps(dc, PHYSICALOFFSETY) == 0);
    CHECK(GetDeviceCaps(dc, HORZSIZE) == 210 && GetDeviceCaps(dc, VERTSIZE) == 297);
    CHECK(GetDeviceCaps(dc, BITSPIXEL) == 24 && GetDeviceCaps(dc, PLANES) == 1 && GetDeviceCaps(dc, NUMCOLORS) == -1);
    CHECK(GetDeviceCaps(dc, RASTERCAPS) & RC_STRETCHDIB);
    CHECK(GetDeviceCaps(dc, VREFRESH) == 0);
    /* escapes on a printer DC */
    int q = NEWFRAME; POINT pt = { 0 };
    CHECK(Escape(dc, QUERYESCSUPPORT, sizeof q, (char *)&q, NULL) == 1);
    q = 4000;
    CHECK(Escape(dc, QUERYESCSUPPORT, sizeof q, (char *)&q, NULL) == 0);
    q = GETPHYSPAGESIZE;
    CHECK(ExtEscape(dc, QUERYESCSUPPORT, sizeof q, (char *)&q, 0, NULL) == 1);
    CHECK(Escape(dc, GETPHYSPAGESIZE, 0, NULL, &pt) == 1 && pt.x == 4960 && pt.y == 7015);
    CHECK(Escape(dc, GETPRINTINGOFFSET, 0, NULL, &pt) == 1 && pt.x == 0 && pt.y == 0);
    /* ResetDC: landscape from now on */
    DEVMODEW dm = { 0 };
    dm.dmSize = sizeof dm; dm.dmFields = DM_ORIENTATION | DM_PAPERSIZE; dm.dmOrientation = DMORIENT_LANDSCAPE; dm.dmPaperSize = DMPAPER_A4;
    CHECK(ResetDCW(dc, &dm) == dc);
    CHECK(GetDeviceCaps(dc, PHYSICALWIDTH) == 7015 && GetDeviceCaps(dc, HORZRES) == 7015 && GetDeviceCaps(dc, VERTRES) == 4960);
    CHECK(DeleteDC(dc));
    /* landscape letter at 300 dpi, ANSI */
    DEVMODEA da = { 0 };
    da.dmSize = sizeof da; da.dmFields = DM_PAPERSIZE | DM_ORIENTATION | DM_PRINTQUALITY;
    da.dmPaperSize = DMPAPER_LETTER; da.dmOrientation = DMORIENT_LANDSCAPE; da.dmPrintQuality = 300;
    dc = CreateDCA(NULL, "Microsoft Print to PDF", NULL, &da);
    CHECK(dc && GetDeviceCaps(dc, PHYSICALWIDTH) == 3300 && GetDeviceCaps(dc, PHYSICALHEIGHT) == 2550 && GetDeviceCaps(dc, LOGPIXELSX) == 300);
    DeleteDC(dc);
    /* an information context: the caps, but no printing */
    HDC ic = CreateICW(NULL, PDF, NULL, NULL);
    CHECK(ic && GetDeviceCaps(ic, TECHNOLOGY) == DT_RASPRINTER && GetDeviceCaps(ic, LOGPIXELSX) == 600);
    DOCINFOW di = { sizeof di, L"ic" };
    CHECK(StartDocW(ic, &di) <= 0);
    DeleteDC(ic);
    /* the display stays a display */
    HDC disp = CreateDCW(L"DISPLAY", NULL, NULL, NULL);
    CHECK(disp && GetDeviceCaps(disp, TECHNOLOGY) == DT_RASDISPLAY);
    CHECK(StartDocW(disp, &di) <= 0 && StartPage(disp) <= 0 && EndDoc(disp) <= 0);
    q = NEWFRAME;
    CHECK(Escape(disp, QUERYESCSUPPORT, sizeof q, (char *)&q, NULL) == 0);
    DeleteDC(disp);
}

/* page limits: custom sizes clamped to DC_MAXEXTENT, the raster resolution capped at 80 Mpx a page */
static void test_limits(void)
{
    HANDLE h;
    CHECK(OpenPrinterW((WCHAR *)PDF, &h, NULL));
    DWORD ext = DeviceCapabilitiesW(PDF, NULL, DC_MAXEXTENT, NULL, NULL), mn = DeviceCapabilitiesW(PDF, NULL, DC_MINEXTENT, NULL, NULL);
    CHECK(LOWORD(ext) == 4318 && HIWORD(ext) == 4318 && LOWORD(mn) == 100);
    DEVMODEW in = { 0 }, out;
    in.dmSize = sizeof in; in.dmFields = DM_PAPERLENGTH | DM_PAPERWIDTH; in.dmPaperWidth = 30000; in.dmPaperLength = 30000;   /* 3 x 3 m */
    CHECK(DocumentPropertiesW(NULL, h, NULL, &out, &in, DM_IN_BUFFER | DM_OUT_BUFFER) == IDOK && out.dmPaperSize == DMPAPER_USER &&
          out.dmPaperWidth == 4318 && out.dmPaperLength == 4318);
    in.dmPaperWidth = 20; in.dmPaperLength = 5000;
    CHECK(DocumentPropertiesW(NULL, h, NULL, &out, &in, DM_IN_BUFFER | DM_OUT_BUFFER) == IDOK && out.dmPaperWidth == 100 && out.dmPaperLength == 4318);
    CHECK(ClosePrinter(h));
    /* the clamped sheet prints; 431.8 mm square at 600 dpi would be 104 Mpx: rendered at less */
    in.dmFields |= DM_PRINTQUALITY; in.dmPaperWidth = 30000; in.dmPaperLength = 30000; in.dmPrintQuality = 600;
    HDC dc = CreateDCW(L"WINSPOOL", PDF, NULL, &in);
    CHECK(dc != NULL);
    int dpi = GetDeviceCaps(dc, LOGPIXELSX), w = GetDeviceCaps(dc, PHYSICALWIDTH), ht = GetDeviceCaps(dc, PHYSICALHEIGHT);
    CHECK(dpi < 600 && dpi > 400 && GetDeviceCaps(dc, LOGPIXELSY) == dpi && (long long)w * ht <= 80000000LL && w == 4318 * dpi / 254);
    CHECK(GetDeviceCaps(dc, HORZSIZE) == 432);
    DOCINFOW di = { sizeof di, L"big", L"NUL:" };
    CHECK(StartDocW(dc, &di) > 0 && StartPage(dc) > 0 && EndPage(dc) > 0 && EndDoc(dc) > 0);
    DeleteDC(dc);
    /* A4 at 1200 dpi (139 Mpx) is capped too; tabloid at 600 dpi (67 Mpx) is not */
    dc = pdf_dc(DMPAPER_A4, DMORIENT_PORTRAIT, 1200);
    dpi = GetDeviceCaps(dc, LOGPIXELSX);
    CHECK(dpi < 1200 && dpi > 800 && (long long)GetDeviceCaps(dc, PHYSICALWIDTH) * GetDeviceCaps(dc, PHYSICALHEIGHT) <= 80000000LL);
    DeleteDC(dc);
    dc = pdf_dc(DMPAPER_TABLOID, DMORIENT_PORTRAIT, 600);
    CHECK(GetDeviceCaps(dc, LOGPIXELSX) == 600 && GetDeviceCaps(dc, PHYSICALWIDTH) == 6600 && GetDeviceCaps(dc, PHYSICALHEIGHT) == 10200);
    /* no RC_BANDING: NEXTBAND/BANDINFO are not implemented */
    CHECK(!(GetDeviceCaps(dc, RASTERCAPS) & RC_BANDING));
    DeleteDC(dc);
}

/* ResetDC between pages only; drawing between pages touches no shared bitmap; "NUL:" discards */
static void test_dc_state(void)
{
    HDC dc = pdf_dc(DMPAPER_A4, DMORIENT_PORTRAIT, 150);
    DEVMODEW dm = { 0 };
    dm.dmSize = sizeof dm; dm.dmFields = DM_ORIENTATION; dm.dmOrientation = DMORIENT_LANDSCAPE;
    WCHAR path[MAX_PATH];
    out_path(path, L"tt_reset.pdf");
    DOCINFOW di = { sizeof di, L"reset", path };
    CHECK(StartDocW(dc, &di) > 0);
    CHECK(StartPage(dc) > 0);
    CHECK(ResetDCW(dc, &dm) == NULL);   /* not during a page */
    CHECK(GetDeviceCaps(dc, PHYSICALWIDTH) < GetDeviceCaps(dc, PHYSICALHEIGHT));
    CHECK(EndPage(dc) > 0);
    CHECK(ResetDCW(dc, &dm) == dc);
    CHECK(GetDeviceCaps(dc, PHYSICALWIDTH) > GetDeviceCaps(dc, PHYSICALHEIGHT));
    CHECK(StartPage(dc) > 0 && EndPage(dc) > 0 && EndDoc(dc) > 0);
    check_pdf(path, 2, __LINE__);
    DeleteFileW(path);
    di.lpszOutput = L"NUL:";
    CHECK(StartDocW(dc, &di) > 0 && StartPage(dc) > 0 && EndPage(dc) > 0 && EndDoc(dc) > 0);
    di.lpszOutput = L"nul";
    CHECK(StartDocW(dc, &di) > 0 && AbortDoc(dc) > 0);
    /* between pages (here before any document): FillRect lands nowhere a memory DC sees */
    HDC m0 = CreateCompatibleDC(NULL);
    COLORREF before = GetPixel(m0, 0, 0);
    DeleteDC(m0);
    RECT r = { 0, 0, 100, 100 };
    FillRect(dc, &r, GetStockObject(before == RGB(0, 0, 0) ? WHITE_BRUSH : BLACK_BRUSH));
    HDC m1 = CreateCompatibleDC(NULL);
    CHECK(GetPixel(m1, 0, 0) == before);
    DeleteDC(m1);
    DeleteDC(dc);
    /* raw jobs to NUL too */
    HANDLE h;
    CHECK(OpenPrinterW((WCHAR *)PDF, &h, NULL));
    DOC_INFO_1W d1 = { L"raw nul", L"NUL", L"RAW" };
    DWORD w = 0;
    CHECK(StartDocPrinterW(h, 1, (BYTE *)&d1) > 0 && WritePrinter(h, "abc", 3, &w) && w == 3 && EndDocPrinter(h));
    CHECK(ClosePrinter(h));
}

/* text, shapes and a bitmap on one page */
static void draw_page(HDC dc)
{
    HFONT f = CreateFontW(-MulDiv(24, GetDeviceCaps(dc, LOGPIXELSY), 72), 0, 0, 0, FW_BOLD, 0, 0, 0, 0, 0, 0, 0, 0, L"Arial");
    HGDIOBJ of = SelectObject(dc, f);
    CHECK(TextOutW(dc, 100, 100, L"Hello, printer", 14));
    SelectObject(dc, of); DeleteObject(f);
    HBRUSH br = CreateSolidBrush(RGB(200, 30, 30));
    HGDIOBJ ob = SelectObject(dc, br);
    CHECK(Rectangle(dc, 100, 400, 1200, 900));
    CHECK(Ellipse(dc, 1400, 400, 2400, 1200));
    SelectObject(dc, ob); DeleteObject(br);
    DWORD px[16];
    for (int i = 0; i < 16; i++) px[i] = i & 1 ? 0x0000FF : 0x00FF00;
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 4, -4, 1, 32, BI_RGB } };
    CHECK(StretchDIBits(dc, 100, 1400, 800, 800, 0, 0, 4, 4, px, &bi, DIB_RGB_COLORS, SRCCOPY) == 4);
    /* Topic 363 M5: an INT_MIN source height on a metafile DC is no abs(INT_MIN) UB. The result is the DIB's
     * scan lines (|biHeight| for SRCCOPY), not the source height: Wine's gdi32 metafile.c test_emf_StretchDIBits
     * (src height 3, biHeight 4 -> 4 on Windows); d623fe56 */
    {
        HDC mdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        CHECK(mdc != NULL);
        if (mdc) {
            CHECK(StretchDIBits(mdc, 0, 0, 4, 4, 0, 0, 4, (-2147483647 - 1), px, &bi, DIB_RGB_COLORS, SRCCOPY) == 4);
            HENHMETAFILE emf = CloseEnhMetaFile(mdc);
            if (emf) DeleteEnhMetaFile(emf);
        }
    }
}

static int abort_calls; static HDC abort_dc; static BOOL abort_answer;
static BOOL CALLBACK abort_proc(HDC dc, int code) { abort_calls++; abort_dc = dc; return code == 0 ? abort_answer : TRUE; }

static void test_print_to_pdf(void)
{
    WCHAR path[MAX_PATH], blank[MAX_PATH];
    out_path(path, L"tt_print.pdf"); out_path(blank, L"tt_blank.pdf");
    DeleteFileW(path); DeleteFileW(blank);
    HDC dc = pdf_dc(DMPAPER_A4, DMORIENT_PORTRAIT, 0);
    /* wrong order */
    SetLastError(0xdeadbeef);
    CHECK(StartPage(dc) <= 0);
    CHECK(EndPage(dc) <= 0 && EndDoc(dc) <= 0 && AbortDoc(dc) <= 0);
    SetLastError(0xdeadbeef);
    CHECK(StartDocW(dc, NULL) <= 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* two pages: one drawn on at 600 dpi, one blank */
    DOCINFOW di = { sizeof di, L"Titania test", path };
    int job = StartDocW(dc, &di);
    CHECK(job > 0);
    CHECK(StartDocW(dc, &di) <= 0);   /* one document at a time */
    CHECK(EndPage(dc) <= 0);          /* no page started */
    CHECK(StartPage(dc) > 0);
    RECT clip;
    CHECK(GetClipBox(dc, &clip) != ERROR && clip.right == 4960 && clip.bottom == 7015);
    draw_page(dc);
    CHECK(EndPage(dc) > 0);
    CHECK(StartPage(dc) > 0);
    CHECK(EndPage(dc) > 0);
    CHECK(EndDoc(dc) > 0);
    CHECK(EndDoc(dc) <= 0);   /* twice */
    DWORD drawn = check_pdf(path, 2, __LINE__);
    DWORD n;
    char *b = slurp(path, &n);
    CHECK(b && count_of(b, n, "/Width 4960 /Height 7015") == 2 && count_of(b, n, "/MediaBox [0 0 595.20 841.80]") == 2 &&
          count_of(b, n, "/ColorSpace /DeviceRGB") == 2 && count_of(b, n, "/Title <FEFF005400690074") == 1);
    free(b);
    /* the same DC prints again; a blank page is smaller than the drawn one */
    di.lpszOutput = blank;
    CHECK(StartDocW(dc, &di) > 0 && StartPage(dc) > 0 && EndPage(dc) > 0 && EndDoc(dc) > 0);
    DWORD empty = check_pdf(blank, 1, __LINE__);
    CHECK(drawn > empty * 2 - 600);   /* page 1 holds the drawing */
    DeleteFileW(path); DeleteFileW(blank);
    /* EndDoc with a page still open ends it; no page at all: a PDF without pages is not valid, still written */
    CHECK(StartDocW(dc, &di) > 0 && StartPage(dc) > 0);
    CHECK(Rectangle(dc, 10, 10, 100, 100));
    CHECK(EndDoc(dc) > 0);
    check_pdf(blank, 1, __LINE__);
    DeleteFileW(blank);
    CHECK(DeleteDC(dc));

    /* monochrome at 150 dpi: gray images */
    DEVMODEW dm = { 0 };
    dm.dmSize = sizeof dm; dm.dmFields = DM_PAPERSIZE | DM_PRINTQUALITY | DM_COLOR; dm.dmPaperSize = DMPAPER_A5; dm.dmPrintQuality = 150; dm.dmColor = DMCOLOR_MONOCHROME;
    dc = CreateDCW(NULL, PDF, NULL, &dm);
    CHECK(dc && GetDeviceCaps(dc, BITSPIXEL) == 1 && GetDeviceCaps(dc, NUMCOLORS) == 2);
    DOCINFOA da = { sizeof da, "gray", NULL };
    char apath[MAX_PATH]; WideCharToMultiByte(CP_ACP, 0, path, -1, apath, MAX_PATH, NULL, NULL);
    da.lpszOutput = apath;
    CHECK(StartDocA(dc, &da) > 0 && StartPage(dc) > 0);
    draw_page(dc);
    CHECK(EndPage(dc) > 0 && EndDoc(dc) > 0);
    check_pdf(path, 1, __LINE__);
    b = slurp(path, &n);
    CHECK(b && count_of(b, n, "/ColorSpace /DeviceGray") == 1 && count_of(b, n, "/Width 874 /Height 1240") == 1);
    free(b);
    DeleteFileW(path);

    /* AbortDoc: nothing left behind; EndDoc after it fails */
    CHECK(StartDocW(dc, &di) > 0 && StartPage(dc) > 0);
    CHECK(exists(blank));
    CHECK(AbortDoc(dc) > 0);
    CHECK(!exists(blank));
    CHECK(EndDoc(dc) <= 0 && AbortDoc(dc) <= 0);
    /* the abort procedure: called with the DC at EndPage; FALSE cancels the document */
    CHECK(SetAbortProc(dc, abort_proc) > 0);
    abort_calls = 0; abort_answer = TRUE;
    CHECK(StartDocW(dc, &di) > 0 && StartPage(dc) > 0 && EndPage(dc) > 0);
    CHECK(abort_calls >= 1 && abort_dc == dc);
    abort_answer = FALSE;
    CHECK(StartPage(dc) > 0);
    CHECK(EndPage(dc) == SP_APPABORT);
    CHECK(!exists(blank));
    CHECK(EndDoc(dc) <= 0);
    CHECK(SetAbortProc(dc, NULL) > 0);
    CHECK(SetAbortProc(NULL, abort_proc) == SP_ERROR);
    /* a bad output path; no output: the save dialog (no portal: cancelled) */
    di.lpszOutput = L"C:\\no\\such\\dir\\x.pdf";
    SetLastError(0xdeadbeef);
    CHECK(StartDocW(dc, &di) == SP_ERROR && GetLastError() == ERROR_PATH_NOT_FOUND);
    di.lpszOutput = NULL;
    SetLastError(0xdeadbeef);
    CHECK(StartDocW(dc, &di) == SP_ERROR && GetLastError() == ERROR_CANCELLED);
    di.lpszOutput = L"PORTPROMPT:";
    SetLastError(0xdeadbeef);
    CHECK(StartDocW(dc, &di) == SP_ERROR && GetLastError() == ERROR_CANCELLED);
    /* DeleteDC with a document open cancels it */
    di.lpszOutput = blank;
    CHECK(StartDocW(dc, &di) > 0 && StartPage(dc) > 0);
    CHECK(DeleteDC(dc));
    CHECK(!exists(blank));

    /* 16-bit style escapes: STARTDOC starts the first page, NEWFRAME the next, ENDDOC ends */
    dm.dmColor = DMCOLOR_COLOR;
    dc = CreateDCW(NULL, PDF, NULL, &dm);
    DOCINFOA eo = { sizeof eo, NULL, apath };
    CHECK(Escape(dc, STARTDOC, 8, "escapes!", &eo) > 0);
    CHECK(Rectangle(dc, 10, 10, 200, 200));
    CHECK(Escape(dc, NEWFRAME, 0, NULL, NULL) > 0);
    CHECK(Escape(dc, ENDDOC, 0, NULL, NULL) > 0);
    check_pdf(path, 2, __LINE__);
    DeleteFileW(path);
    DeleteDC(dc);
}

/* ================================================================== comdlg32 */

static void check_devnames(HGLOBAL hn, int wide)
{
    void *p = GlobalLock(hn);
    CHECK(p != NULL);
    if (!p) return;
    DEVNAMES *d = p;
    if (wide) CHECK(!wcscmp((WCHAR *)p + d->wDriverOffset, L"winspool") && !wcscmp((WCHAR *)p + d->wDeviceOffset, PDF) && !wcscmp((WCHAR *)p + d->wOutputOffset, L"PORTPROMPT:"));
    else CHECK(!strcmp((char *)p + d->wDriverOffset, "winspool") && !strcmp((char *)p + d->wDeviceOffset, "Microsoft Print to PDF"));
    GlobalUnlock(hn);
}

static void test_dlg_defaults(void)
{
    PRINTDLGW pd = { sizeof pd };
    pd.Flags = PD_RETURNDEFAULT | PD_RETURNDC;
    CHECK(PrintDlgW(&pd) && pd.hDevMode && pd.hDevNames && pd.hDC);
    DEVMODEW *dm = GlobalLock(pd.hDevMode);
    CHECK(dm && dm->dmSize == sizeof(DEVMODEW) && !wcscmp(dm->dmDeviceName, PDF));
    GlobalUnlock(pd.hDevMode);
    check_devnames(pd.hDevNames, 1);
    CHECK(GetDeviceCaps(pd.hDC, TECHNOLOGY) == DT_RASPRINTER);
    DeleteDC(pd.hDC);
    /* RETURNDEFAULT with handles in: an error */
    pd.Flags = PD_RETURNDEFAULT;
    CHECK(!PrintDlgW(&pd) && CommDlgExtendedError() == PDERR_RETDEFFAILURE);
    GlobalFree(pd.hDevMode); GlobalFree(pd.hDevNames);
    pd.lStructSize = sizeof pd - 1;
    CHECK(!PrintDlgW(&pd) && CommDlgExtendedError() == CDERR_STRUCTSIZE);
    CHECK(!PrintDlgW(NULL) && CommDlgExtendedError() == CDERR_INITIALIZATION);
    PRINTDLGW hk = { sizeof hk };
    hk.Flags = PD_ENABLEPRINTHOOK;
    CHECK(!PrintDlgW(&hk) && CommDlgExtendedError() == CDERR_NOHOOK);
    /* A: DEVMODEA, ANSI DEVNAMES, an IC */
    PRINTDLGA pa = { sizeof pa };
    pa.Flags = PD_RETURNDEFAULT | PD_RETURNIC;
    CHECK(PrintDlgA(&pa) && pa.hDC && CommDlgExtendedError() == 0);
    DEVMODEA *da = GlobalLock(pa.hDevMode);
    CHECK(da && da->dmSize == sizeof(DEVMODEA) && !strcmp((char *)da->dmDeviceName, "Microsoft Print to PDF"));
    GlobalUnlock(pa.hDevMode);
    check_devnames(pa.hDevNames, 0);
    CHECK(GetDeviceCaps(pa.hDC, LOGPIXELSX) == 600);
    DeleteDC(pa.hDC); GlobalFree(pa.hDevMode); GlobalFree(pa.hDevNames);
    /* PrintDlgEx (Win11 26100 S141-RP-06: hwndOwner=NULL -> E_HANDLE even with PD_RETURNDEFAULT) */
    PRINTDLGEXW px = { sizeof px };
    px.Flags = PD_RETURNDEFAULT;
    CHECK(PrintDlgExW(&px) == E_HANDLE);
    px.hwndOwner = GetDesktopWindow();
    CHECK(PrintDlgExW(&px) == S_OK && px.hDevMode && px.hDevNames);
    GlobalFree(px.hDevMode); GlobalFree(px.hDevNames);
    px.hDevMode = px.hDevNames = NULL;
    px.lStructSize = sizeof px + 4;
    CHECK(PrintDlgExW(&px) == E_INVALIDARG && CommDlgExtendedError() == CDERR_STRUCTSIZE);
    /* PrintDlgExW(NULL) faults on Win11 26100 (tests/wave_1003_sweep55_56.c) */
    px.lStructSize = sizeof px; px.Flags = 0; px.hwndOwner = NULL;
    CHECK(PrintDlgExW(&px) == E_HANDLE);   /* the dialog needs an owner */
    /* PageSetupDlg */
    PAGESETUPDLGW ps = { sizeof ps };
    ps.Flags = PSD_RETURNDEFAULT | PSD_INHUNDREDTHSOFMILLIMETERS;
    CHECK(PageSetupDlgW(&ps) && ps.hDevMode && ps.hDevNames);
    dm = GlobalLock(ps.hDevMode);
    if (dm->dmPaperSize == DMPAPER_A4) CHECK(ps.ptPaperSize.x == 21000 && ps.ptPaperSize.y == 29700);
    else CHECK(ps.ptPaperSize.x == 21590 && ps.ptPaperSize.y == 27940);
    GlobalUnlock(ps.hDevMode);
    CHECK(ps.rtMargin.left == 2500 && ps.rtMargin.bottom == 2500 && ps.rtMinMargin.left == 0);
    GlobalFree(ps.hDevMode); GlobalFree(ps.hDevNames);
    PAGESETUPDLGA pz = { sizeof pz };
    pz.Flags = PSD_RETURNDEFAULT | PSD_INTHOUSANDTHSOFINCHES | PSD_MARGINS;
    pz.rtMargin.left = 123;
    CHECK(PageSetupDlgA(&pz) && pz.rtMargin.left == 123 && pz.ptPaperSize.x > 8000 && pz.ptPaperSize.x < 9000);
    GlobalFree(pz.hDevMode); GlobalFree(pz.hDevNames);
    pz.lStructSize = 4;
    CHECK(!PageSetupDlgA(&pz) && CommDlgExtendedError() == CDERR_STRUCTSIZE);
}

/* the dialogs, driven from another thread */
static const WCHAR *dlg_title; static int dlg_mode; static int dlg_seen; static WCHAR dlg_copies[16]; static int dlg_tofile;
static DWORD WINAPI driver(void *arg)
{
    (void)arg;
    HWND d = NULL;
    for (int i = 0; i < 500 && !d; i++) { d = FindWindowW(L"#32770", dlg_title); if (!d) Sleep(20); }
    if (!d) return 1;
    Sleep(50);
    dlg_seen = 1;
    switch (dlg_mode) {
    case 0: {   /* Print: the printer list, 3 copies, pages 2-3 */
        WCHAR name[128] = { 0 };
        LRESULT cnt = SendDlgItemMessageW(d, cmb4, CB_GETCOUNT, 0, 0), sel = SendDlgItemMessageW(d, cmb4, CB_GETCURSEL, 0, 0);
        SendDlgItemMessageW(d, cmb4, CB_GETLBTEXT, sel, (LPARAM)name);
        if (cnt >= 1 && !wcscmp(name, PDF)) dlg_seen = 2;
        SetDlgItemTextW(d, edt3, L"3");
        SetDlgItemTextW(d, edt1, L"2"); SetDlgItemTextW(d, edt2, L"3");
        CheckRadioButton(d, rad1, rad4, rad3);
        PostMessageW(d, WM_COMMAND, IDOK, 0);
        break;
    }
    case 1: PostMessageW(d, WM_COMMAND, IDCANCEL, 0); break;
    case 4:   /* what the Print dialog took from the handles: copies, print to file; cancelled */
        GetDlgItemTextW(d, edt3, dlg_copies, 16);
        dlg_tofile = IsDlgButtonChecked(d, chx1) == BST_CHECKED;
        PostMessageW(d, WM_COMMAND, IDCANCEL, 0);
        break;
    case 2:   /* PrintDlgEx: two page ranges */
        SetDlgItemTextW(d, edt1, L"1-2, 4");
        CheckRadioButton(d, rad1, rad4, rad3);
        PostMessageW(d, WM_COMMAND, IDOK, 0);
        break;
    case 3:   /* Page Setup: landscape, a 10 mm left margin */
        CheckRadioButton(d, rad1, rad2, rad2);
        SetDlgItemTextW(d, edt4, L"10");
        PostMessageW(d, WM_COMMAND, IDOK, 0);
        break;
    }
    return 0;
}
static HANDLE drive(const WCHAR *title, int mode) { dlg_title = title; dlg_mode = mode; dlg_seen = 0; return CreateThread(NULL, 0, driver, NULL, 0, NULL); }

static void test_dialogs(void)
{
    HWND owner = CreateWindowW(L"STATIC", L"print owner", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    PRINTDLGW pd = { sizeof pd };
    pd.hwndOwner = owner;
    pd.Flags = PD_RETURNDC;
    pd.nMinPage = 1; pd.nMaxPage = 5; pd.nFromPage = 1; pd.nToPage = 5; pd.nCopies = 1;
    HANDLE t = drive(L"Print", 0);
    BOOL r = PrintDlgW(&pd);
    WaitForSingleObject(t, 10000); CloseHandle(t);
    CHECK(dlg_seen == 2);
    CHECK(r && pd.nCopies == 3 && (pd.Flags & PD_PAGENUMS) && pd.nFromPage == 2 && pd.nToPage == 3 && pd.hDC && pd.hDevMode);
    if (pd.hDC) { CHECK(GetDeviceCaps(pd.hDC, TECHNOLOGY) == DT_RASPRINTER); DeleteDC(pd.hDC); }
    /* again with the handles it returned; cancelled */
    pd.Flags = 0;
    t = drive(L"Print", 1);
    r = PrintDlgW(&pd);
    WaitForSingleObject(t, 10000); CloseHandle(t);
    CHECK(dlg_seen && !r && CommDlgExtendedError() == 0);
    GlobalFree(pd.hDevMode); GlobalFree(pd.hDevNames);
    /* PrintDlgEx */
    PRINTPAGERANGE ranges[4] = { { 1, 1 } };
    PRINTDLGEXW px = { sizeof px };
    px.hwndOwner = owner; px.nMinPage = 1; px.nMaxPage = 10; px.nMaxPageRanges = 4; px.nPageRanges = 1; px.lpPageRanges = ranges;
    px.nCopies = 1; px.nStartPage = START_PAGE_GENERAL;
    t = drive(L"Print", 2);
    HRESULT hr = PrintDlgExW(&px);
    WaitForSingleObject(t, 10000); CloseHandle(t);
    CHECK(dlg_seen && hr == S_OK && px.dwResultAction == PD_RESULT_PRINT && (px.Flags & PD_PAGENUMS) && px.nPageRanges == 2 &&
          ranges[0].nFromPage == 1 && ranges[0].nToPage == 2 && ranges[1].nFromPage == 4 && ranges[1].nToPage == 4);
    GlobalFree(px.hDevMode); GlobalFree(px.hDevNames);
    px.hDevMode = px.hDevNames = NULL;
    t = drive(L"Print", 1);
    hr = PrintDlgExW(&px);
    WaitForSingleObject(t, 10000); CloseHandle(t);
    CHECK(hr == S_OK && px.dwResultAction == PD_RESULT_CANCEL);
    px.nPageRanges = 5;   /* more ranges than room */
    CHECK(PrintDlgExW(&px) == E_INVALIDARG);
    /* hDevMode / hDevNames beyond their blocks: a DEVMODE whose dmSize + dmDriverExtra exceeds GlobalSize is
       ignored (the copies field lies past the block), a DEVNAMES offset past the end too ("FILE:" lies there).
       Both blocks are shrunk from larger ones, so the bytes past the end are still what was written */
    {
        HGLOBAL hm = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DEVMODEW));
        DEVMODEW *dm = GlobalLock(hm);
        wcscpy(dm->dmDeviceName, PDF); dm->dmSize = sizeof(DEVMODEW); dm->dmFields = DM_COPIES; dm->dmCopies = 7;
        GlobalUnlock(hm);
        hm = GlobalReAlloc(hm, offsetof(DEVMODEW, dmPaperLength), 0);
        HGLOBAL hn = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 256);
        WCHAR *n = GlobalLock(hn);
        DEVNAMES *dn = (DEVNAMES *)n;
        dn->wDriverOffset = 4; wcscpy(n + 4, L"winspool");
        dn->wDeviceOffset = 13; wcscpy(n + 13, PDF);
        dn->wOutputOffset = 60; wcscpy(n + 60, L"FILE:");
        GlobalUnlock(hn);
        hn = GlobalReAlloc(hn, 60 * sizeof(WCHAR), 0);
        CHECK(hm && hn && GlobalSize(hm) == offsetof(DEVMODEW, dmPaperLength) && GlobalSize(hn) == 120);
        PRINTDLGW pb = { sizeof pb };
        pb.hwndOwner = owner; pb.hDevMode = hm; pb.hDevNames = hn; pb.nCopies = 1;
        dlg_copies[0] = 0; dlg_tofile = -1;
        t = drive(L"Print", 4);
        r = PrintDlgW(&pb);
        WaitForSingleObject(t, 10000); CloseHandle(t);
        CHECK(dlg_seen && !r && !wcscmp(dlg_copies, L"1") && dlg_tofile == 0);
        GlobalFree(pb.hDevMode); GlobalFree(pb.hDevNames);
    }
    /* PD_NOPAGENUMS: nPageRanges is not checked, and not read either */
    {
        PRINTPAGERANGE one = { 1, 1 };
        PRINTDLGEXW pn = { sizeof pn };
        pn.hwndOwner = owner; pn.Flags = PD_NOPAGENUMS; pn.nMinPage = 1; pn.nMaxPage = 10;
        pn.nPageRanges = 0x7FFFFFFF; pn.nMaxPageRanges = 1; pn.lpPageRanges = &one; pn.nCopies = 1; pn.nStartPage = START_PAGE_GENERAL;
        t = drive(L"Print", 1);
        hr = PrintDlgExW(&pn);
        WaitForSingleObject(t, 10000); CloseHandle(t);
        CHECK(dlg_seen && hr == S_OK && pn.dwResultAction == PD_RESULT_CANCEL && pn.nPageRanges == 0x7FFFFFFF && one.nFromPage == 1);
        GlobalFree(pn.hDevMode); GlobalFree(pn.hDevNames);
    }
    /* PageSetupDlg */
    PAGESETUPDLGW ps = { sizeof ps };
    ps.hwndOwner = owner; ps.Flags = PSD_INHUNDREDTHSOFMILLIMETERS;
    t = drive(L"Page Setup", 3);
    r = PageSetupDlgW(&ps);
    WaitForSingleObject(t, 10000); CloseHandle(t);
    CHECK(dlg_seen && r && ps.ptPaperSize.x > ps.ptPaperSize.y && ps.rtMargin.left == 1000 && ps.rtMargin.top == 2500);
    DEVMODEW *dm = ps.hDevMode ? GlobalLock(ps.hDevMode) : NULL;
    CHECK(dm && dm->dmOrientation == DMORIENT_LANDSCAPE);
    if (dm) GlobalUnlock(ps.hDevMode);
    GlobalFree(ps.hDevMode); GlobalFree(ps.hDevNames);
    DestroyWindow(owner);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* the FAIL lines survive a crash */
    const char *c = getenv("TITANIA_PRINT_CUPS");
    no_cups = c && *c == '0';
    GetTempPathW(MAX_PATH, tmpdir);
    test_enum();
    test_default();
    test_printer_driver();
    test_open_get();
    test_devmode();
    test_device_caps();
    test_forms();
    test_raw();
    test_handle_race();
    test_dc_caps();
    test_limits();
    test_dc_state();
    test_print_to_pdf();
    test_dlg_defaults();
    test_dialogs();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("PRINTING OK\n");
    return 0;
}

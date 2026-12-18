/*
 * wave_1206_conf_regressions.c - Regression test pinning all 9 Wine/Win11 conformance
 * regression fixes:
 *  1. ntdll!RtlFormatMessage overflow (stop_limit prevents eating later va_list args; *retsize untouched)
 *  2. kernel32!ReadConsoleA/W invalid/oversize buffer (no hang, ERROR_NOACCESS, *nread untouched)
 *  3. kernel32!GetDiskFreeSpaceA/W("") & GetDiskFreeSpaceExW("") -> ERROR_PATH_NOT_FOUND
 *  4. gdi32 EnumFontFamilies("System"/"Tahoma") + comctl32 Rebar header measurement
 *  5. odbc32 unconnected 08003 parity + driver-manager handle/connect-attr contracts
 *  6. riched32 (RichEdit 1.0) word wrap (WS_HSCROLL wraps, ES_AUTOHSCROLL latched), ECO_AUTOHSCROLL clear, WM_CHAR '\r' vs WM_KEYDOWN VK_RETURN
 *  7. mspatcha!ApplyPatchToFileA/W missing file -> ERROR_FILE_NOT_FOUND, missing dir/NULL -> ERROR_PATH_NOT_FOUND
 *  8. ntdll PEB->ProcessParameters contiguous process-heap layout
 *  9. xaudio2_8!XAudio2Create single matching IXAudio2 interface (IID_IXAudio2_29 only)
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <richedit.h>
#include <objbase.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- 1. ntdll!RtlFormatMessage overflow ---- */
typedef LONG (WINAPI *p_RtlFormatMessage_t)(const WCHAR *, ULONG, BOOLEAN, BOOLEAN, BOOLEAN,
                                            va_list *, WCHAR *, ULONG, ULONG *);

static void call_rtlfmt_arg_eaten(p_RtlFormatMessage_t fn, const WCHAR *src, ...)
{
    va_list args;
    WCHAR buf[1];
    ULONG sz = 0xdeadbeef;
    buf[0] = 0xcccc;
    va_start(args, src);
    LONG st = fn(src, 0, FALSE, FALSE, FALSE, &args, buf, 1, &sz);
    WCHAR *arg = va_arg(args, WCHAR *);
    va_end(args);
    CHECK(st == (LONG)0x80000005u, "RtlFormatMessage 1-byte overflow status=%#lx", (unsigned long)st);
    CHECK(buf[0] == 0xcccc, "RtlFormatMessage 1-byte overflow buf[0]=%#x", (unsigned)buf[0]);
    CHECK(sz == 0xdeadbeef, "RtlFormatMessage overflow leaves retsize untouched (got %#lx)", (unsigned long)sz);
    CHECK(arg != NULL && wcscmp(arg, L"unused") == 0, "RtlFormatMessage overflow did not eat 2nd arg");
}

static void call_rtlfmt_partial(p_RtlFormatMessage_t fn, const WCHAR *src, ...)
{
    va_list args;
    WCHAR buf[12];
    ULONG sz = 0xdeadbeef;
    wcscpy(buf, L"xxxxxxxxxx");
    va_start(args, src);
    LONG st = fn(src, 0, FALSE, FALSE, FALSE, &args, buf, 8, &sz);
    va_end(args);
    CHECK(st == (LONG)0x80000005u, "RtlFormatMessage 8-byte overflow status=%#lx", (unsigned long)st);
    CHECK(sz == 0xdeadbeef, "RtlFormatMessage 8-byte overflow retsize untouched (%#lx)", (unsigned long)sz);
    CHECK(memcmp(buf, L"tes\0xxxxxx", 10 * sizeof(WCHAR)) == 0, "RtlFormatMessage 8-byte partial write");
}

static void test_rtl_format_message(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    p_RtlFormatMessage_t fn = nt ? (p_RtlFormatMessage_t)(void *)GetProcAddress(nt, "RtlFormatMessage") : NULL;
    CHECK(fn != NULL, "GetProcAddress ntdll!RtlFormatMessage");
    if (!fn) return;
    call_rtlfmt_arg_eaten(fn, L"%1!s! %2!s!", L"eaten", L"unused");
    call_rtlfmt_partial(fn, L"%1", L"test");

    WCHAR okbuf[32];
    ULONG oksz = 0;
    LONG st = fn(L"hello", 0, FALSE, FALSE, FALSE, NULL, okbuf, sizeof(okbuf), &oksz);
    CHECK(st == 0 && wcscmp(okbuf, L"hello") == 0 && oksz == 12,
          "RtlFormatMessage normal st=%#lx sz=%lu", (unsigned long)st, (unsigned long)oksz);
}

/* ---- 2. kernel32!ReadConsoleA/W oversize/invalid buffer ---- */
static void test_console_read_oversize(void)
{
    HANDLE conin = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    BOOL alloced = FALSE;
    if (conin == INVALID_HANDLE_VALUE) {
        alloced = AllocConsole();
        conin = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    }
    CHECK(conin != INVALID_HANDLE_VALUE, "open CONIN$ gle=%lu", (unsigned long)GetLastError());
    if (conin == INVALID_HANDLE_VALUE) return;

    char buf[64];
    DWORD bytes = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    BOOL ret = ReadFile(conin, buf, (DWORD)-128, &bytes, NULL);
    DWORD err = GetLastError();
    CHECK(!ret && (err == ERROR_NOACCESS || err == ERROR_NOT_ENOUGH_MEMORY) && bytes == 0,
          "ReadFile(CONIN$, -128) ret=%d err=%lu bytes=%#lx", ret, (unsigned long)err, (unsigned long)bytes);

    bytes = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    ret = ReadConsoleA(conin, buf, (DWORD)-128, &bytes, NULL);
    err = GetLastError();
    CHECK(!ret && (err == ERROR_NOACCESS || err == ERROR_NOT_ENOUGH_MEMORY) && bytes == 0xdeadbeef,
          "ReadConsoleA(CONIN$, -128) ret=%d err=%lu bytes=%#lx", ret, (unsigned long)err, (unsigned long)bytes);

    bytes = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    ret = ReadConsoleW(conin, buf, (DWORD)-128, &bytes, NULL);
    err = GetLastError();
    CHECK(!ret && (err == ERROR_NOACCESS || err == ERROR_NOT_ENOUGH_MEMORY) && bytes == 0xdeadbeef,
          "ReadConsoleW(CONIN$, -128) ret=%d err=%lu bytes=%#lx", ret, (unsigned long)err, (unsigned long)bytes);

    bytes = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    ret = ReadConsoleW(conin, NULL, 10, &bytes, NULL);
    err = GetLastError();
    CHECK(!ret && err == ERROR_NOACCESS && bytes == 0xdeadbeef,
          "ReadConsoleW(CONIN$, NULL, 10) ret=%d err=%lu bytes=%#lx", ret, (unsigned long)err, (unsigned long)bytes);

    CloseHandle(conin);
    if (alloced) FreeConsole();
}

/* ---- 3. kernel32!GetDiskFreeSpaceA/W & Ex on "" ---- */
static void test_disk_free_space_empty(void)
{
    DWORD spc = 0, bps = 0, fc = 0, tc = 0;
    SetLastError(0xdeadbeef);
    BOOL r = GetDiskFreeSpaceA("", &spc, &bps, &fc, &tc);
    CHECK(!r && GetLastError() == ERROR_PATH_NOT_FOUND,
          "GetDiskFreeSpaceA(\"\") r=%d gle=%lu", r, (unsigned long)GetLastError());

    SetLastError(0xdeadbeef);
    r = GetDiskFreeSpaceW(L"", &spc, &bps, &fc, &tc);
    CHECK(!r && GetLastError() == ERROR_PATH_NOT_FOUND,
          "GetDiskFreeSpaceW(L\"\") r=%d gle=%lu", r, (unsigned long)GetLastError());

    ULARGE_INTEGER av = {{0}}, tot = {{0}}, fr = {{0}};
    SetLastError(0xdeadbeef);
    r = GetDiskFreeSpaceExW(L"", &av, &tot, &fr);
    CHECK(!r && GetLastError() == ERROR_PATH_NOT_FOUND,
          "GetDiskFreeSpaceExW(L\"\") r=%d gle=%lu", r, (unsigned long)GetLastError());

    CHECK(GetDiskFreeSpaceA(NULL, &spc, &bps, &fc, &tc) != 0, "GetDiskFreeSpaceA(NULL) ok");
    CHECK(GetDiskFreeSpaceW(NULL, &spc, &bps, &fc, &tc) != 0, "GetDiskFreeSpaceW(NULL) ok");
}

/* ---- 4. gdi32 System/Tahoma enum + comctl32 Rebar header ---- */
static int CALLBACK enum_font_found_proc(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)type; (void)lp;
    return 0; /* stop enumeration -> font exists */
}

static void test_system_font_and_rebar(void)
{
    HDC hdc = GetDC(NULL);
    CHECK(hdc != NULL, "GetDC(NULL)");
    if (!hdc) return;
    CHECK(EnumFontFamiliesA(hdc, "System", enum_font_found_proc, 0) == 0, "EnumFontFamiliesA(\"System\") found");
    CHECK(EnumFontFamiliesA(hdc, "Tahoma", enum_font_found_proc, 0) == 0, "EnumFontFamiliesA(\"Tahoma\") found");
    ReleaseDC(NULL, hdc);

    HDC cdc = CreateCompatibleDC(NULL);
    TEXTMETRICA tm;
    memset(&tm, 0, sizeof(tm));
    GetTextMetricsA(cdc, &tm);
    DeleteDC(cdc);
    int sys_h = tm.tmHeight;
    CHECK(sys_h > 0, "SYSTEM_FONT tmHeight=%d", sys_h);

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_COOL_CLASSES };
    InitCommonControlsEx(&icc);

    HWND parent = CreateWindowA("STATIC", "", WS_POPUP, 0, 0, 400, 200, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HWND rb = CreateWindowA(REBARCLASSNAMEA, NULL, WS_CHILD | WS_VISIBLE, 0, 0, 300, 40,
                            parent, (HMENU)17, GetModuleHandleA(NULL), NULL);
    CHECK(rb != NULL, "CreateWindowA Rebar");
    if (rb) {
        SendMessageA(rb, WM_SETFONT, (WPARAM)GetStockObject(SYSTEM_FONT), 0);
        REBARBANDINFOA bi;
        memset(&bi, 0, sizeof(bi));
        bi.cbSize = REBARBANDINFOA_V6_SIZE;
        bi.fMask = RBBIM_TEXT;
        bi.lpText = (LPSTR)"ABC";
        CHECK(SendMessageA(rb, RB_INSERTBANDA, 0, (LPARAM)&bi) != 0, "RB_INSERTBANDA band 0");

        bi.fMask = RBBIM_HEADERSIZE;
        bi.cxHeader = 0;
        CHECK(SendMessageA(rb, RB_GETBANDINFOA, 0, (LPARAM)&bi) != 0, "RB_GETBANDINFOA band 0");
        UINT exp0 = (UINT)(3 + 2 * sys_h);
        CHECK(bi.cxHeader == exp0 || bi.cxHeader == exp0 + 1,
              "Rebar band 0 cxHeader=%u expected %u..%u", bi.cxHeader, exp0, exp0 + 1);

        memset(&bi, 0, sizeof(bi));
        bi.cbSize = REBARBANDINFOA_V6_SIZE;
        CHECK(SendMessageA(rb, RB_INSERTBANDA, 1, (LPARAM)&bi) != 0, "RB_INSERTBANDA band 1");

        bi.fMask = RBBIM_HEADERSIZE;
        bi.cxHeader = 0;
        CHECK(SendMessageA(rb, RB_GETBANDINFOA, 0, (LPARAM)&bi) != 0, "RB_GETBANDINFOA band 0 with gripper");
        UINT exp1 = (UINT)(8 + 2 * sys_h);
        CHECK(bi.cxHeader == exp1 || bi.cxHeader == exp1 + 1,
              "Rebar band 0 gripper cxHeader=%u expected %u..%u", bi.cxHeader, exp1, exp1 + 1);

        DestroyWindow(rb);
    }
    if (parent) DestroyWindow(parent);
}

/* ---- 5. odbc32 unconnected 08003 + driver attr buffering ---- */
static void test_odbc32_contracts(void)
{
    HMODULE mod = LoadLibraryA("odbc32.dll");
    CHECK(mod != NULL, "LoadLibrary odbc32.dll");
    if (!mod) return;

    typedef short (WINAPI *p_SQLAllocHandle_t)(short, void *, void **);
    typedef short (WINAPI *p_SQLFreeHandle_t)(short, void *);
    typedef short (WINAPI *p_SQLSetEnvAttr_t)(void *, int, void *, int);
    typedef short (WINAPI *p_SQLSetConnectAttr_t)(void *, int, void *, int);
    typedef short (WINAPI *p_SQLGetConnectAttr_t)(void *, int, void *, int, int *);
    typedef short (WINAPI *p_SQLDriverConnect_t)(void *, HWND, unsigned char *, short, unsigned char *, short, short *, unsigned short);
    typedef short (WINAPI *p_SQLGetDiagRec_t)(short, void *, short, unsigned char *, int *, unsigned char *, short, short *);

    p_SQLAllocHandle_t pAlloc = (p_SQLAllocHandle_t)(void *)GetProcAddress(mod, "SQLAllocHandle");
    p_SQLFreeHandle_t pFree = (p_SQLFreeHandle_t)(void *)GetProcAddress(mod, "SQLFreeHandle");
    p_SQLSetEnvAttr_t pSetEnv = (p_SQLSetEnvAttr_t)(void *)GetProcAddress(mod, "SQLSetEnvAttr");
    p_SQLSetConnectAttr_t pSetConn = (p_SQLSetConnectAttr_t)(void *)GetProcAddress(mod, "SQLSetConnectAttr");
    p_SQLGetConnectAttr_t pGetConn = (p_SQLGetConnectAttr_t)(void *)GetProcAddress(mod, "SQLGetConnectAttr");
    p_SQLDriverConnect_t pDrvConn = (p_SQLDriverConnect_t)(void *)GetProcAddress(mod, "SQLDriverConnect");
    p_SQLGetDiagRec_t pDiag = (p_SQLGetDiagRec_t)(void *)GetProcAddress(mod, "SQLGetDiagRec");

    CHECK(pAlloc && pFree && pSetEnv && pSetConn && pGetConn && pDrvConn && pDiag, "odbc32 exports");
    if (!pAlloc || !pFree || !pSetEnv || !pSetConn || !pGetConn || !pDrvConn || !pDiag) { FreeLibrary(mod); return; }

    void *env = NULL, *dbc = NULL, *stmt = NULL;
    CHECK(pAlloc(1, NULL, &env) == 0 && env, "SQLAllocHandle ENV");
    CHECK(pSetEnv(env, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr ODBC3");
    CHECK(pAlloc(2, env, &dbc) == 0 && dbc, "SQLAllocHandle DBC");

    /* Driver-defined connect attr >= 1000 succeeds before connect */
    unsigned int drv_attr = 0xdeadbeef;
    CHECK(pSetConn(dbc, 1000, &drv_attr, sizeof(drv_attr)) == 0, "SQLSetConnectAttr(1000) buffered");

    /* Unconnected STMT and CONNECTION_TIMEOUT stay 08003 (Win11 26100 parity) */
    unsigned char st[6] = {0}, msg[128] = {0};
    int nat = 0; short ml = 0;
    CHECK(pAlloc(3, dbc, &stmt) == -1 && stmt == NULL, "unconnected SQLAllocHandle(STMT) -> SQL_ERROR");
    CHECK(pDiag(2, dbc, 1, st, &nat, msg, sizeof(msg), &ml) == 0 && strcmp((char *)st, "08003") == 0,
          "unconnected STMT diag 08003 (got '%s')", (char *)st);

    unsigned int timeout = 0xdeadbeef; int sl = -1;
    CHECK(pGetConn(dbc, 113 /* SQL_ATTR_CONNECTION_TIMEOUT */, &timeout, sizeof(timeout), &sl) == -1,
          "unconnected SQLGetConnectAttr(CONNECTION_TIMEOUT) -> SQL_ERROR");
    CHECK(pDiag(2, dbc, 1, st, &nat, msg, sizeof(msg), &ml) == 0 && strcmp((char *)st, "08003") == 0,
          "unconnected CONNECTION_TIMEOUT diag 08003 (got '%s')", (char *)st);

    /* Missing DSN -> IM002 */
    unsigned char outcs[64] = {0}; short outlen = 0;
    CHECK(pDrvConn(dbc, NULL, (unsigned char *)"DSN=no_such_wave_1206_dsn;", -3, outcs, sizeof(outcs), &outlen, 0) == -1,
          "SQLDriverConnect missing DSN -> SQL_ERROR");
    CHECK(pDiag(2, dbc, 1, st, &nat, msg, sizeof(msg), &ml) == 0 && strcmp((char *)st, "IM002") == 0,
          "missing DSN diag IM002 (got '%s')", (char *)st);

    CHECK(pFree(2, dbc) == 0, "SQLFreeHandle DBC");
    CHECK(pFree(1, env) == 0, "SQLFreeHandle ENV");
    FreeLibrary(mod);
}

/* ---- 6. riched32 (RichEdit 1.0) word wrap, ECO_AUTOHSCROLL, Enter ---- */
static void test_riched32_v1(void)
{
    HMODULE re32 = LoadLibraryA("riched32.dll");
    CHECK(re32 != NULL, "LoadLibrary riched32.dll");
    if (!re32) return;

    const char *long_txt = "Must be long enough to test line wrapping in RichEdit 1.0 control width";
    HWND h1 = CreateWindowA(RICHEDIT_CLASS10A, NULL, WS_POPUP | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL,
                            0, 0, 200, 80, NULL, NULL, re32, NULL);
    CHECK(h1 != NULL, "CreateWindowA RichEdit 1.0 WS_HSCROLL");
    if (h1) {
        LRESULT opts = SendMessageA(h1, EM_GETOPTIONS, 0, 0);
        CHECK((opts & ECO_AUTOVSCROLL) != 0, "RichEdit 1.0 WS_VSCROLL sets ECO_AUTOVSCROLL");
        CHECK((opts & ECO_AUTOHSCROLL) == 0, "RichEdit 1.0 WS_HSCROLL does NOT set ECO_AUTOHSCROLL (opts=%#lx)", (unsigned long)opts);
        SendMessageA(h1, WM_SETTEXT, 0, (LPARAM)long_txt);
        LRESULT lines = SendMessageA(h1, EM_GETLINECOUNT, 0, 0);
        CHECK(lines > 1, "RichEdit 1.0 with WS_HSCROLL still wraps (lines=%ld)", (long)lines);

        /* WM_KEYDOWN VK_RETURN does not insert newline; WM_CHAR '\r' does */
        SendMessageA(h1, WM_SETTEXT, 0, (LPARAM)"");
        SendMessageW(h1, WM_CHAR, 'T', 0);
        SendMessageW(h1, WM_KEYDOWN, VK_RETURN, 0);
        char tbuf[32] = {0};
        GETTEXTEX gte = { sizeof(tbuf), GT_DEFAULT, CP_ACP, NULL, NULL };
        LRESULT n1 = SendMessageA(h1, EM_GETTEXTEX, (WPARAM)&gte, (LPARAM)tbuf);
        CHECK(n1 == 1 && strcmp(tbuf, "T") == 0, "RichEdit 1.0 WM_KEYDOWN VK_RETURN -> 'T' (n=%ld '%s')", (long)n1, tbuf);

        SendMessageA(h1, WM_SETTEXT, 0, (LPARAM)"");
        SendMessageW(h1, WM_CHAR, 'T', 0);
        SendMessageW(h1, WM_CHAR, '\r', 0);
        memset(tbuf, 0, sizeof(tbuf));
        LRESULT n2 = SendMessageA(h1, EM_GETTEXTEX, (WPARAM)&gte, (LPARAM)tbuf);
        CHECK(n2 >= 2 && tbuf[0] == 'T' && tbuf[1] == '\r', "RichEdit 1.0 WM_CHAR '\\r' inserts break (n=%ld)", (long)n2);
        DestroyWindow(h1);
    }

    HWND h2 = CreateWindowA(RICHEDIT_CLASS10A, NULL, WS_POPUP | ES_MULTILINE | ES_AUTOHSCROLL,
                            0, 0, 200, 80, NULL, NULL, re32, NULL);
    CHECK(h2 != NULL, "CreateWindowA RichEdit 1.0 ES_AUTOHSCROLL");
    if (h2) {
        SendMessageA(h2, WM_SETTEXT, 0, (LPARAM)long_txt);
        CHECK(SendMessageA(h2, EM_GETLINECOUNT, 0, 0) == 1, "RichEdit 1.0 ES_AUTOHSCROLL no wrap");
        SetWindowLongA(h2, GWL_STYLE, WS_POPUP | ES_MULTILINE);
        CHECK(SendMessageA(h2, EM_GETLINECOUNT, 0, 0) == 1, "RichEdit 1.0 no-wrap latched across SetWindowLong");
        DestroyWindow(h2);
    }
    FreeLibrary(re32);
}

/* ---- 7. mspatcha!ApplyPatchToFileA/W file-vs-path error parity ---- */
static void test_mspatcha_errors(void)
{
    HMODULE mod = LoadLibraryA("mspatcha.dll");
    CHECK(mod != NULL, "LoadLibrary mspatcha.dll");
    if (!mod) return;

    typedef BOOL (WINAPI *p_ApplyA_t)(LPCSTR, LPCSTR, LPCSTR, ULONG);
    typedef BOOL (WINAPI *p_ApplyW_t)(LPCWSTR, LPCWSTR, LPCWSTR, ULONG);
    p_ApplyA_t pA = (p_ApplyA_t)(void *)GetProcAddress(mod, "ApplyPatchToFileA");
    p_ApplyW_t pW = (p_ApplyW_t)(void *)GetProcAddress(mod, "ApplyPatchToFileW");
    CHECK(pA && pW, "mspatcha ApplyPatchToFileA/W");
    if (pA && pW) {
        SetLastError(0xdeadbeef);
        CHECK(!pA("no_such_patch_wave1206.pat", "no_such_old_wave1206.bin", "out_wave1206.bin", 0) &&
              GetLastError() == ERROR_FILE_NOT_FOUND,
              "ApplyPatchToFileA missing file -> ERROR_FILE_NOT_FOUND (got %lu)", (unsigned long)GetLastError());

        SetLastError(0xdeadbeef);
        CHECK(!pW(L"no_such_patch_wave1206.pat", L"no_such_old_wave1206.bin", L"out_wave1206.bin", 0) &&
              GetLastError() == ERROR_FILE_NOT_FOUND,
              "ApplyPatchToFileW missing file -> ERROR_FILE_NOT_FOUND (got %lu)", (unsigned long)GetLastError());

        SetLastError(0xdeadbeef);
        CHECK(!pA("no_such_dir_1206\\sub\\p.pat", "old.bin", "out.bin", 0) &&
              GetLastError() == ERROR_PATH_NOT_FOUND,
              "ApplyPatchToFileA missing dir -> ERROR_PATH_NOT_FOUND (got %lu)", (unsigned long)GetLastError());

        SetLastError(0xdeadbeef);
        CHECK(!pA(NULL, NULL, NULL, 0) && GetLastError() == ERROR_PATH_NOT_FOUND,
              "ApplyPatchToFileA(NULL) -> ERROR_PATH_NOT_FOUND (got %lu)", (unsigned long)GetLastError());
    }
    FreeLibrary(mod);
}

/* ---- 8. ntdll PEB->ProcessParameters contiguous heap block ---- */
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } T_USTR;
typedef struct {
    ULONG MaximumLength, Length, Flags, DebugFlags;
    HANDLE ConsoleHandle; ULONG ConsoleFlags;
#ifdef _WIN64
    ULONG pad0;
#endif
    HANDLE StdIn, StdOut, StdErr;
    T_USTR CurDirPath; HANDLE CurDirHandle;
    T_USTR DllPath, ImagePathName, CommandLine;
    void *Environment;
    ULONG StartingX, StartingY, CountX, CountY, CountCharsX, CountCharsY, FillAttr, WindowFlags, ShowWindowFlags;
#ifdef _WIN64
    ULONG pad1;
#endif
    T_USTR WindowTitle, DesktopInfo, ShellInfo, RuntimeData;
} T_RUPP;

typedef struct {
    void *Reserved1;
    void *PebBaseAddress;
    void *Reserved2[2];
    ULONG_PTR UniqueProcessId;
    void *Reserved3;
} T_PBI;

static void test_peb_process_params(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *p_NtQIP_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    p_NtQIP_t pQip = nt ? (p_NtQIP_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess") : NULL;
    CHECK(pQip != NULL, "NtQueryInformationProcess");
    if (!pQip) return;

    T_PBI pbi;
    memset(&pbi, 0, sizeof(pbi));
    LONG st = pQip(GetCurrentProcess(), 0 /* ProcessBasicInformation */, &pbi, sizeof(pbi), NULL);
    CHECK(st == 0 && pbi.PebBaseAddress != NULL, "NtQueryInformationProcess PBI");
    if (st != 0 || !pbi.PebBaseAddress) return;

    T_RUPP *pp = *(T_RUPP **)((unsigned char *)pbi.PebBaseAddress + (sizeof(void *) == 8 ? 0x20 : 0x10));
    CHECK(pp != NULL, "PEB->ProcessParameters non-NULL");
    if (!pp) return;

    SIZE_T hsz = HeapSize(GetProcessHeap(), 0, pp);
    CHECK(hsz != (SIZE_T)-1, "PEB->ProcessParameters is a process heap block");
    CHECK(pp->MaximumLength == pp->Length && pp->Length == hsz,
          "ProcessParameters MaxLen=%lu Len=%lu HeapSize=%lu",
          (unsigned long)pp->MaximumLength, (unsigned long)pp->Length, (unsigned long)hsz);

    uintptr_t pos = (uintptr_t)pp->ImagePathName.Buffer;
    CHECK(pos == (uintptr_t)pp + (sizeof(void *) == 8 ? 0x410u : 0x2A4u),
          "ImagePathName starts right after RUPP header");
    pos += pp->ImagePathName.MaximumLength;
    CHECK((uintptr_t)pp->CommandLine.Buffer == pos, "CommandLine contiguous after ImagePathName");
    pos += pp->CommandLine.MaximumLength;
    CHECK((uintptr_t)pp->WindowTitle.Buffer == pos, "WindowTitle contiguous after CommandLine");
    pos += pp->WindowTitle.MaximumLength;
    CHECK((uintptr_t)pp->DesktopInfo.Buffer == pos, "DesktopInfo contiguous after WindowTitle");
    pos += pp->DesktopInfo.MaximumLength;
    if (pp->ShellInfo.MaximumLength) {
        CHECK((uintptr_t)pp->ShellInfo.Buffer == pos, "ShellInfo contiguous after DesktopInfo");
        pos += pp->ShellInfo.MaximumLength;
    }
    if (pp->RuntimeData.MaximumLength) {
        CHECK((uintptr_t)pp->RuntimeData.Buffer == pos, "RuntimeData contiguous after ShellInfo");
        pos += pp->RuntimeData.MaximumLength;
    }
    CHECK(pos == (uintptr_t)pp + pp->Length, "ProcessParameters strings end at pp + pp->Length");
}

/* ---- 9. xaudio2_8!XAudio2Create single matching IXAudio2 interface ---- */
static const GUID kIID_IXAudio27 = { 0x8bcf1f58, 0x9fe7, 0x4583, { 0x8a, 0xc6, 0xe2, 0xad, 0xc4, 0x65, 0xc8, 0xbb } };
static const GUID kIID_IXAudio28 = { 0x60d8dac8, 0x5aa1, 0x4e8e, { 0xb5, 0x97, 0x2f, 0x5e, 0x28, 0x83, 0xd4, 0x84 } };
static const GUID kIID_IXAudio29 = { 0x2b02e3cf, 0x2e0b, 0x4ec3, { 0xbe, 0x45, 0x1b, 0x2a, 0x3f, 0xe7, 0x21, 0x0d } };

static void test_xaudio2_8_single_iid(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_8.dll");
    CHECK(mod != NULL, "LoadLibrary xaudio2_8.dll");
    if (!mod) return;

    typedef HRESULT (WINAPI *p_XAudio2Create_t)(IUnknown **, UINT32, UINT32);
    p_XAudio2Create_t fn = (p_XAudio2Create_t)(void *)GetProcAddress(mod, "XAudio2Create");
    CHECK(fn != NULL, "GetProcAddress xaudio2_8!XAudio2Create");
    if (!fn) { FreeLibrary(mod); return; }

    IUnknown *xa = NULL;
    HRESULT hr = fn(&xa, 0, 0);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=%#lx", (unsigned long)hr);
    if (xa) {
        const GUID *iids[3] = { &kIID_IXAudio27, &kIID_IXAudio28, &kIID_IXAudio29 };
        int matches = 0, last_match = -1;
        for (int i = 0; i < 3; i++) {
            void *p = NULL;
            HRESULT qhr = IUnknown_QueryInterface(xa, iids[i], &p);
            CHECK(qhr == S_OK || qhr == E_NOINTERFACE, "QI[%d] hr=%#lx", i, (unsigned long)qhr);
            if (qhr == S_OK && p) {
                IUnknown_Release((IUnknown *)p);
                matches++;
                last_match = i;
            }
        }
        CHECK(matches == 1 && last_match == 2, "xaudio2_8 matches=%d last_match=%d (expected 1, 2)", matches, last_match);
        IUnknown_Release(xa);
    }
    FreeLibrary(mod);
}

int main(void)
{
    test_rtl_format_message();
    test_console_read_oversize();
    test_disk_free_space_empty();
    test_system_font_and_rebar();
    test_odbc32_contracts();
    test_riched32_v1();
    test_mspatcha_errors();
    test_peb_process_params();
    test_xaudio2_8_single_iid();

    printf("wave_1206_conf_regressions: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1206 OK\n");
    return g_fail ? 1 : 0;
}

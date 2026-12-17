/* Wave 1040: Win11 26100 parity for Sweep Packs 81 and 82 (tools/win_probe/sweep{81,82}_oracle.c):
 *   NtAllocateVirtualMemory below 64 KiB and with 22..31 zero bits, MEM_RESET_UNDO errors, VirtualProtect's
 *   PAGE_NOACCESS on reserved pages, ReadDirectoryChangesW buffer/handle errors, UTC times that parse but are no
 *   calendar time, hex SID authorities, Crypt(Un)ProtectMemory = RtlEncrypt/DecryptMemory, exports Windows keeps
 *   ordinal-only or elsewhere, single-line EDIT (line breaks, EM_SETSEL clamping, EM_SETLIMITTEXT, WM_KEYDOWN),
 *   MSI view modify/primary keys/summary info, VarMod overflow, DirectShow AddFilter again and allocator alignment,
 *   MBCS lone lead bytes, raster/singular-matrix font errors, InternetGetCookieEx names, CoInternetParseIUri.
 *   (The SVG document fixes are pinned in tests/d2d1_svg.c.)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <wincrypt.h>
#include <sddl.h>
#include <wininet.h>
#include <urlmon.h>
#include <msi.h>
#include <msiquery.h>
#include <dshow.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static FARPROC gp(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}

/* ---- kernel32 / ntdll memory */
typedef LONG (WINAPI *nt_alloc_t)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
static void test_vm(void)
{
    nt_alloc_t nt_alloc = (nt_alloc_t)gp("ntdll.dll", "NtAllocateVirtualMemory");
    CHECK(nt_alloc != NULL, "NtAllocateVirtualMemory");
    if (nt_alloc) {
        void *a = (void *)0x1000; SIZE_T sz = 0x1000;
        LONG st = nt_alloc(GetCurrentProcess(), &a, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(st == (LONG)0xC0000018, "the first 64 KiB: STATUS_CONFLICTING_ADDRESSES, got %#lx", st);
        a = NULL; sz = 0x1000;
        st = nt_alloc(GetCurrentProcess(), &a, 25, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(st == (LONG)0xC000000D && !a, "25 zero bits: STATUS_INVALID_PARAMETER, got %#lx", st);
    }
    SetLastError(0);
    CHECK(!VirtualAlloc((void *)0x1000, 0x1000, MEM_RESERVE, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "VirtualAlloc below 64 KiB");

    char *r = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
    CHECK(r != NULL, "reserve");
    if (!r) return;
    DWORD old = 0xDEAD;
    SetLastError(0);
    CHECK(!VirtualProtect(r, 0x1000, PAGE_READONLY, &old) && GetLastError() == ERROR_INVALID_ADDRESS && old == PAGE_NOACCESS,
          "VirtualProtect of reserved pages: old %#lx", old);
    SetLastError(0);
    CHECK(!VirtualAlloc(r, 0x1000, MEM_RESET_UNDO, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_ADDRESS,
          "MEM_RESET_UNDO of a reserved page");
    CHECK(VirtualAlloc(r, 0x1000, MEM_COMMIT, PAGE_READWRITE) == r, "commit");
    r[0] = 1;
    SetLastError(0);
    CHECK(!VirtualAlloc(r, 0x1000, MEM_RESET_UNDO, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "MEM_RESET_UNDO with protection 0");
    CHECK(VirtualAlloc(r, 0x1000, MEM_RESET_UNDO, PAGE_WRITECOPY) == r, "MEM_RESET_UNDO takes any protection");
    CHECK(VirtualProtect(r, 0x1000, PAGE_NOACCESS, &old), "protect");
    SetLastError(0);
    CHECK(!VirtualAlloc(r, 0x1000, MEM_RESET_UNDO, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_ADDRESS,
          "MEM_RESET_UNDO of a PAGE_NOACCESS page");
    VirtualFree(r, 0, MEM_RELEASE);

    /* PAGE_NOCACHE on a commit into a plain reservation is dropped */
    char *c = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
    if (c && VirtualAlloc(c, 0x1000, MEM_COMMIT, PAGE_READWRITE | PAGE_NOCACHE) == c) {
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(c, &mbi, sizeof mbi) && mbi.Protect == PAGE_READWRITE, "NOCACHE commit: %#lx", mbi.Protect);
    }
    if (c) VirtualFree(c, 0, MEM_RELEASE);
}

/* ---- ReadDirectoryChangesW */
static void test_dirwatch(void)
{
    char dir[MAX_PATH], file[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    strcat(dir, "w1040dir");
    CreateDirectoryA(dir, NULL);
    snprintf(file, sizeof file, "%s\\f.txt", dir);
    HANDLE d = CreateFileA(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS, NULL);
    HANDLE f = CreateFileA(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(d != INVALID_HANDLE_VALUE && f != INVALID_HANDLE_VALUE, "open");
    static DWORD buf[64];
    DWORD got = 0;
    SetLastError(0);
    CHECK(!ReadDirectoryChangesW(d, (char *)buf + 1, 100, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &got, NULL, NULL)
          && GetLastError() == ERROR_NOACCESS, "misaligned buffer: ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!ReadDirectoryChangesW(d, buf, sizeof buf, FALSE, 0, &got, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "no filter");
    SetLastError(0);
    CHECK(!ReadDirectoryChangesW(f, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &got, NULL, NULL)
          && GetLastError() == ERROR_INVALID_PARAMETER, "a file handle: ERROR_INVALID_PARAMETER");
    CloseHandle(f);
    CloseHandle(d);
    RemoveDirectoryA(dir);
}

/* ---- crypt32 / advapi32 */
typedef LONG (WINAPI *rtl_mem_t)(void *, ULONG, ULONG);
static void test_crypt(void)
{
    static const BYTE feb29_2023[] = { 0x17, 0x0d, '2', '3', '0', '2', '2', '9', '0', '0', '0', '0', '0', '0', 'Z' };
    static const BYTE feb29_2024[] = { 0x17, 0x0d, '2', '4', '0', '2', '2', '9', '0', '0', '0', '0', '0', '0', 'Z' };
    FILETIME ft;
    DWORD n = sizeof ft;
    SetLastError(0);
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, PKCS_UTC_TIME, feb29_2023, sizeof feb29_2023, 0, NULL, &ft, &n)
          && GetLastError() == (DWORD)CRYPT_E_BAD_ENCODE, "Feb 29 2023: CRYPT_E_BAD_ENCODE");
    n = sizeof ft;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, PKCS_UTC_TIME, feb29_2024, sizeof feb29_2024, 0, NULL, &ft, &n), "Feb 29 2024");
    n = 0;   /* a size query does not convert */
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, feb29_2023, sizeof feb29_2023, 0, NULL, NULL, &n) && n,
          "X509_CHOICE_OF_TIME size of Feb 29 2023");
    n = sizeof ft;
    SetLastError(0);
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, feb29_2023, sizeof feb29_2023, 0, NULL, &ft, &n)
          && GetLastError() == (DWORD)CRYPT_E_BAD_ENCODE, "X509_CHOICE_OF_TIME Feb 29 2023");

    SID_IDENTIFIER_AUTHORITY auth = { { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 } };
    PSID sid = NULL;
    char *s = NULL;
    CHECK(AllocateAndInitializeSid(&auth, 1, 7, 0, 0, 0, 0, 0, 0, 0, &sid), "AllocateAndInitializeSid");
    CHECK(sid && ConvertSidToStringSidA(sid, &s) && !strcmp(s, "S-1-0x10203040506-7"), "hex authority: %s", s ? s : "(null)");
    LocalFree(s);
    FreeSid(sid);

    rtl_mem_t rtl_dec = (rtl_mem_t)gp("advapi32.dll", "SystemFunction041");
    BYTE b[16], plain[16];
    for (int i = 0; i < 16; i++) b[i] = plain[i] = (BYTE)i;
    CHECK(CryptProtectMemory(b, 16, CRYPTPROTECTMEMORY_SAME_PROCESS) && memcmp(b, plain, 16), "CryptProtectMemory");
    CHECK(rtl_dec && rtl_dec(b, 16, 0) == 0 && !memcmp(b, plain, 16), "RtlDecryptMemory undoes CryptProtectMemory");
    CHECK(CryptProtectMemory(b, 8, CRYPTPROTECTMEMORY_SAME_PROCESS) && CryptUnprotectMemory(b, 8, CRYPTPROTECTMEMORY_SAME_PROCESS)
          && !memcmp(b, plain, 16), "8 bytes round trip");
    SetLastError(0);
    CHECK(!CryptProtectMemory(b, 0, CRYPTPROTECTMEMORY_SAME_PROCESS) && GetLastError() == ERROR_INVALID_PARAMETER, "0 bytes");
    SetLastError(0);
    CHECK(!CryptProtectMemory(b, 12, CRYPTPROTECTMEMORY_SAME_PROCESS) && GetLastError() == ERROR_INVALID_PARAMETER, "12 bytes");
    SetLastError(0);
    CHECK(!CryptProtectMemory(b, 16, 3) && GetLastError() == ERROR_INVALID_PARAMETER, "flags 3");
}

/* ---- exports Windows keeps ordinal-only or in another DLL */
static void test_exports(void)
{
    CHECK(!gp("comctl32.dll", "SetPathWordBreakProc") && gp("comctl32.dll", (const char *)(ULONG_PTR)384), "comctl32 #384");
    CHECK(!gp("shell32.dll", "SetPathWordBreakProc") && !gp("shlwapi.dll", "SetPathWordBreakProc"), "SetPathWordBreakProc by name");
    CHECK(!gp("msvcrt.dll", "_set_invalid_parameter_handler") && !gp("msvcrt.dll", "_get_invalid_parameter_handler"),
          "msvcrt lacks the invalid parameter handler");
    CHECK(gp("ucrtbase.dll", "_set_invalid_parameter_handler") && gp("ucrtbase.dll", "_get_invalid_parameter_handler"), "ucrtbase has it");
    CHECK(!gp("wininet.dll", "IsDomainLegalCookieDomainW") && !gp("wininet.dll", "IsDomainlegalCookieDomainA")
          && gp("wininet.dll", (const char *)(ULONG_PTR)116) && gp("wininet.dll", (const char *)(ULONG_PTR)117), "wininet #116/#117");
    CHECK(!gp("wininet.dll", "GetDiskInfoA") && gp("wininet.dll", (const char *)(ULONG_PTR)102), "wininet #102");
}

/* ---- EDIT */
static void test_edit(void)
{
    HWND e = CreateWindowExW(0, L"EDIT", L"", WS_POPUP | ES_AUTOHSCROLL, 0, 0, 200, 30, NULL, NULL, NULL, NULL);
    HWND m = CreateWindowExW(0, L"EDIT", L"", WS_POPUP | ES_MULTILINE, 0, 0, 200, 60, NULL, NULL, NULL, NULL);
    CHECK(e && m, "CreateWindow EDIT");
    if (!e || !m) return;
    WCHAR t[32];
    SendMessageW(e, EM_REPLACESEL, FALSE, (LPARAM)L"ab\r\ncd");
    CHECK(GetWindowTextW(e, t, 32) == 6 && !wcscmp(t, L"ab\r\ncd"), "single-line EM_REPLACESEL keeps line breaks: %ls", t);
    SetWindowTextW(e, L"hello");
    DWORD a = 0, b = 0;
    SendMessageW(e, EM_SETSEL, 1, -5);
    SendMessageW(e, EM_GETSEL, (WPARAM)&a, (LPARAM)&b);
    CHECK(a == 1 && b == 5, "EM_SETSEL(1, -5): %lu %lu", a, b);
    SendMessageW(e, EM_SETSEL, 100, 200);
    SendMessageW(e, EM_GETSEL, (WPARAM)&a, (LPARAM)&b);
    CHECK(a == 5 && b == 5, "EM_SETSEL past the end: %lu %lu", a, b);
    SendMessageW(e, EM_SETLIMITTEXT, 0x7FFFFFFF, 0);
    CHECK(SendMessageW(e, EM_GETLIMITTEXT, 0, 0) == 0x7FFFFFFE, "single-line limit clamps");
    SendMessageW(e, EM_SETLIMITTEXT, 0, 0);
    CHECK(SendMessageW(e, EM_GETLIMITTEXT, 0, 0) == 0x7FFFFFFE, "single-line limit 0");
    SendMessageW(m, EM_SETLIMITTEXT, 0, 0);
    CHECK((DWORD)SendMessageW(m, EM_GETLIMITTEXT, 0, 0) == 0xFFFFFFFF, "multi-line limit 0");
    CHECK(SendMessageW(e, WM_KEYDOWN, VK_RIGHT, 0) == 1, "WM_KEYDOWN returns TRUE");
    DestroyWindow(e);
    DestroyWindow(m);
}

/* ---- MSI */
static UINT run_sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0;
    UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (!r) r = MsiViewExecute(v, 0);
    if (v) MsiCloseHandle(v);
    return r;
}
static void test_msi(void)
{
    char p[MAX_PATH];
    GetTempPathA(MAX_PATH, p);
    strcat(p, "w1040.msi");
    DeleteFileA(p);
    MSIHANDLE db = 0, v = 0, rec = 0, pk = 0, si = 0;
    CHECK(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &db) == 0, "create db");
    if (!db) return;
    CHECK(run_sql(db, "CREATE TABLE `T` (`K` CHAR(16) NOT NULL, `V` SHORT PRIMARY KEY `K`)") == 0, "CREATE");
    CHECK(run_sql(db, "INSERT INTO `T` (`K`, `V`) VALUES ('a', 1)") == 0, "INSERT");
    CHECK(MsiDatabaseGetPrimaryKeysA(db, "_Tables", &pk) == ERROR_INVALID_TABLE, "_Tables primary keys");
    CHECK(MsiDatabaseGetPrimaryKeysA(db, "_Columns", &pk) == ERROR_INVALID_TABLE, "_Columns primary keys");
    CHECK(MsiDatabaseOpenViewA(db, "SELECT `K`, `V` FROM `T`", &v) == 0 && MsiViewExecute(v, 0) == 0, "SELECT");
    rec = MsiCreateRecord(2);
    MsiRecordSetStringA(rec, 1, "a");
    MsiRecordSetInteger(rec, 2, 2);
    CHECK(MsiViewModify(v, MSIMODIFY_INSERT, rec) == ERROR_FUNCTION_FAILED, "duplicate INSERT");
    char col[32] = "x";
    DWORD cl = sizeof col;
    CHECK(MsiViewGetErrorA(v, col, &cl) == MSIDBERROR_NOERROR && !col[0], "no view error after a duplicate: %s", col);
    CHECK(MsiViewModify(v, MSIMODIFY_REPLACE, rec) == ERROR_FUNCTION_FAILED, "REPLACE of an unfetched record");
    CHECK(MsiViewModify(v, MSIMODIFY_VALIDATE, rec) == ERROR_FUNCTION_FAILED, "VALIDATE of an unfetched record");
    CHECK(MsiViewModify(v, MSIMODIFY_VALIDATE_DELETE, rec) == ERROR_FUNCTION_FAILED, "VALIDATE_DELETE without _Validation");
    MsiCloseHandle(rec);
    MsiViewClose(v);
    MsiCloseHandle(v);
    CHECK(MsiGetSummaryInformationA(db, NULL, 4, &si) == 0, "summary info");
    CHECK(MsiSummaryInfoSetPropertyA(si, 2 /* PID_TITLE */, VT_EMPTY, 0, NULL, NULL) == ERROR_FUNCTION_FAILED, "VT_EMPTY property");
    MsiCloseHandle(si);
    MsiCloseHandle(db);
    DeleteFileA(p);
}

/* ---- oleaut32 */
static void test_varmod(void)
{
    VARIANT l, r, out;
    VariantInit(&l); VariantInit(&r); VariantInit(&out);
    V_VT(&l) = VT_R8; V_R8(&l) = 3e9;
    V_VT(&r) = VT_I4; V_I4(&r) = 7;
    CHECK(VarMod(&l, &r, &out) == DISP_E_OVERFLOW, "VarMod(3e9 R8, 7)");
    V_R8(&l) = 3e8;
    CHECK(VarMod(&l, &r, &out) == S_OK && V_VT(&out) == VT_I4 && V_I4(&out) == 300000000 % 7, "VarMod(3e8 R8, 7)");
}

/* ---- DirectShow */
static const GUID CLSID_NullRend = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static void test_dshow(void)
{
    IGraphBuilder *g = NULL;
    IBaseFilter *n = NULL, *f = NULL;
    IMemAllocator *al = NULL;
    CHECK(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g) == S_OK, "graph");
    CHECK(CoCreateInstance(&CLSID_NullRend, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&n) == S_OK, "null renderer");
    if (g && n) {
        CHECK(IGraphBuilder_AddFilter(g, n, L"first") == S_OK, "AddFilter");
        CHECK(IGraphBuilder_AddFilter(g, n, L"second") == S_OK, "AddFilter again: S_OK");
        CHECK(IGraphBuilder_FindFilterByName(g, L"second", &f) == S_OK && f == n, "found by the new name");
        if (f) IBaseFilter_Release(f);
        CHECK(IGraphBuilder_RemoveFilter(g, n) == S_OK, "RemoveFilter");
        CHECK(IGraphBuilder_FindFilterByName(g, L"second", &f) == VFW_E_NOT_FOUND, "one entry");
    }
    if (n) IBaseFilter_Release(n);
    if (g) IGraphBuilder_Release(g);

    CHECK(CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&al) == S_OK, "allocator");
    if (al) {
        ALLOCATOR_PROPERTIES req = { 1, 4096, 3, 8 }, act;
        CHECK(IMemAllocator_SetProperties(al, &req, &act) == S_OK, "{1, 4096, 3, 8}");
        ALLOCATOR_PROPERTIES bad = { 2, 100, 3, 0 };
        CHECK(IMemAllocator_SetProperties(al, &bad, &act) == VFW_E_BADALIGN, "{2, 100, 3, 0}");
        ALLOCATOR_PROPERTIES zero = { 1, 100, 0, 0 };
        CHECK(IMemAllocator_SetProperties(al, &zero, &act) == VFW_E_BADALIGN, "align 0");
        IMemAllocator_Release(al);
    }
}

/* ---- MBCS (ucrtbase) */
typedef int (__cdecl *setmbcp_t)(int);
typedef unsigned char *(__cdecl *mbsdec_t)(const unsigned char *, const unsigned char *);
typedef unsigned char *(__cdecl *mbschr_t)(const unsigned char *, unsigned);
typedef int (__cdecl *mbscmp_t)(const unsigned char *, const unsigned char *);
static void test_mbcs(void)
{
    setmbcp_t setmbcp = (setmbcp_t)gp("ucrtbase.dll", "_setmbcp");
    mbsdec_t dec = (mbsdec_t)gp("ucrtbase.dll", "_mbsdec");
    mbschr_t chr = (mbschr_t)gp("ucrtbase.dll", "_mbschr"), rchr = (mbschr_t)gp("ucrtbase.dll", "_mbsrchr");
    mbscmp_t icmp = (mbscmp_t)gp("ucrtbase.dll", "_mbsicmp");
    CHECK(setmbcp && dec && chr && rchr && icmp, "ucrtbase mbcs");
    if (!setmbcp || !dec || !chr || !rchr || !icmp) return;
    static const unsigned char k[] = "\xe3\x81\x82z", lone[] = "a\x81";
    if (setmbcp(949) == 0) CHECK(dec(k, k + 3) == k + 2, "_mbsdec in 949: %d", (int)(dec(k, k + 3) - k));
    if (setmbcp(932) == 0) {
        CHECK(chr(lone, 'a') == lone, "_mbschr finds before a lone lead byte");
        CHECK(!chr(lone, 'x') && !chr(lone, 0), "_mbschr stops at a lone lead byte");
        CHECK(rchr(lone, 'x') == lone + 2, "_mbsrchr: the terminator");
        CHECK(icmp((const unsigned char *)"\x81", (const unsigned char *)"") == 0, "a lone lead byte ends the string");
    }
    setmbcp(-3 /* _MB_CP_ANSI */);
}

/* ---- GDI fonts */
static void test_gdi(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HFONT raster = CreateFontA(-12, 0, 0, 0, FW_NORMAL, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, "Fixedsys");
    HFONT tt = CreateFontA(-12, 0, 0, 0, FW_NORMAL, 0, 0, 0, ANSI_CHARSET, OUT_TT_ONLY_PRECIS, 0, 0, 0, "Arial");
    GLYPHMETRICS gm;
    MAT2 ident = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } }, singular = { { 0, 1 }, { 0, 1 }, { 0, 1 }, { 0, 1 } };
    HGDIOBJ prev = SelectObject(dc, raster);
    CHECK(GetFontData(dc, 0, 0, NULL, 0) == GDI_ERROR, "GetFontData of a raster font");
    CHECK(GetGlyphOutlineW(dc, 'a', GGO_METRICS, &gm, 0, NULL, &ident) == GDI_ERROR, "GetGlyphOutlineW of a raster font");
    SelectObject(dc, tt);
    DWORD sz = GetFontData(dc, 0x64616568 /* 'head' */, 0, NULL, 0);
    if (sz != GDI_ERROR) CHECK(GetFontData(dc, 0x64616568, sz, NULL, 0) == GDI_ERROR, "GetFontData at the table's end");
    SetLastError(0);
    CHECK(GetGlyphOutlineW(dc, 'a', GGO_METRICS, &gm, 0, NULL, &singular) == GDI_ERROR && GetLastError() == ERROR_CAN_NOT_COMPLETE,
          "a singular matrix");
    CHECK(GetGlyphOutlineW(dc, 'a', GGO_METRICS, &gm, 0, NULL, &ident) != GDI_ERROR, "identity matrix");
    GCP_RESULTSW res = { sizeof res };
    SetLastError(0);
    CHECK(GetCharacterPlacementW(dc, L"a", 0, 0, &res, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetCharacterPlacementW of 0");
    SIZE ext = { 1, 1 };
    CHECK(GetTextExtentExPointW(dc, NULL, 5, 0, NULL, NULL, &ext) && ext.cx == 0, "no string measures empty");
    CHECK(!GetTextExtentExPointW(NULL, L"a", 1, 0, NULL, NULL, &ext), "no DC");
    SelectObject(dc, prev);
    DeleteObject(raster);
    DeleteObject(tt);
    DeleteDC(dc);
}

/* ---- wininet cookies and urlmon */
static void test_inet(void)
{
    const WCHAR *u = L"http://w1040.example/";
    WCHAR buf[256];
    DWORD len = 256;
    CHECK(InternetSetCookieW(u, NULL, L"a=1") && InternetSetCookieW(u, NULL, L"b=2"), "InternetSetCookieW");
    CHECK(InternetGetCookieExW(u, L"b", buf, &len, 0, NULL) && !wcscmp(buf, L"b=2"), "only the named cookie: %ls", buf);
    SetLastError(0);
    CHECK(!InternetSetCookieW(L"ftp://w1040.example/", NULL, L"a=1") && GetLastError() == ERROR_INVALID_PARAMETER, "ftp set");
    len = 256;
    SetLastError(0);
    CHECK(!InternetGetCookieExW(L"ftp://w1040.example/", NULL, buf, &len, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER
          && len == 0, "ftp get: len %lu", len);

    IUri *uri = NULL;
    BSTR host = NULL;
    DWORD cch = 77;
    CHECK(CreateUri(L"http://xn--bcher-kva.example/", 0, 0, &uri) == S_OK && uri, "CreateUri");
    if (!uri) return;
    CHECK(IUri_GetHost(uri, &host) == S_OK && host && !wcscmp(host, L"b\x00fc" L"cher.example"), "IDN host: %ls", host ? host : L"");
    SysFreeString(host);
    CHECK(CoInternetParseIUri(uri, PARSE_CANONICALIZE, 0, NULL, 0, &cch, 0) == E_INVALIDARG && cch == 0, "no buffer: cch %lu", cch);
    IUri_Release(uri);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_vm();
    test_dirwatch();
    test_crypt();
    test_exports();
    test_edit();
    test_msi();
    test_varmod();
    test_dshow();
    test_mbcs();
    test_gdi();
    test_inet();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1040 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1040 OK\n");
    return 0;
}

/*
 * Wave 934 regression test:
 * WinHTTP & WinINet option validation, handle-type applicability, buffer-length
 * precedence, and LastError/retlen parity against Windows 11 10.0.26100.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void test_winhttp_options(void)
{
    typedef void *(WINAPI *fn_Open)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef void *(WINAPI *fn_Conn)(void *, LPCWSTR, WORD, DWORD);
    typedef BOOL  (WINAPI *fn_Close)(void *);
    typedef BOOL  (WINAPI *fn_QOpt)(void *, DWORD, LPVOID, LPDWORD);
    typedef BOOL  (WINAPI *fn_SOpt)(void *, DWORD, LPVOID, DWORD);

    fn_Open  pOpen  = (fn_Open)gpa("winhttp.dll", "WinHttpOpen");
    fn_Conn  pConn  = (fn_Conn)gpa("winhttp.dll", "WinHttpConnect");
    fn_Close pClose = (fn_Close)gpa("winhttp.dll", "WinHttpCloseHandle");
    fn_QOpt  pQOpt  = (fn_QOpt)gpa("winhttp.dll", "WinHttpQueryOption");
    fn_SOpt  pSOpt  = (fn_SOpt)gpa("winhttp.dll", "WinHttpSetOption");
    CHECK(pOpen && pConn && pClose && pQOpt && pSOpt);
    if (!pOpen || !pConn || !pClose || !pQOpt || !pSOpt) return;

    void *s = pOpen(L"Wave934/1.0", 1 /* NO_PROXY */, NULL, NULL, 0);
    void *c = s ? pConn(s, L"localhost", 80, 0) : NULL;
    void *bad = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(s && c);
    if (!s || !c) return;

    BYTE buf[64];
    DWORD len;

    /* opt 0: NULL -> INVALID_OPTION (12009), valid handle -> INVALID_PARAMETER (87) */
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(NULL, 0, buf, &len) && GetLastError() == 12009 && len == 4);
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(s, 0, buf, &len) && GetLastError() == 87 && len == 4);

    /* global-only 85 (ENABLETRACING): NULL succeeds (4), handle -> 87 */
    len = 0; SetLastError(0x55AA);
    CHECK(!pQOpt(NULL, 85, NULL, &len) && GetLastError() == 122 && len == 4);
    len = 4; SetLastError(0x55AA);
    CHECK(pQOpt(NULL, 85, buf, &len) && GetLastError() == 0 && len == 4);
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(s, 85, buf, &len) && GetLastError() == 87);

    /* global+handle DWORDs: 24 (EXTENDED_ERROR), 80 (WORKER_THREAD_COUNT) */
    for (int i = 0; i < 2; i++) {
        DWORD opt = i == 0 ? 24u : 80u;
        len = 4; SetLastError(0x55AA);
        CHECK(pQOpt(NULL, opt, buf, &len) && GetLastError() == 0 && len == 4);
        len = 4; SetLastError(0x55AA);
        CHECK(pQOpt(s, opt, buf, &len) && GetLastError() == 0 && len == 4);
        len = 4; SetLastError(0x55AA);
        CHECK(pQOpt(c, opt, buf, &len) && GetLastError() == 0 && len == 4);
    }

    /* pointer-sized options 1, 21, 45 match sizeof(void*) on both x64 and x86 */
    static const DWORD ptr_opts[] = { 1, 21, 45 };
    for (size_t i = 0; i < 3; i++) {
        len = 0; SetLastError(0x55AA);
        CHECK(!pQOpt(s, ptr_opts[i], NULL, &len) && GetLastError() == 122 && len == sizeof(void *));
        len = 64; SetLastError(0x55AA);
        CHECK(pQOpt(s, ptr_opts[i], buf, &len) && GetLastError() == 0 && len == sizeof(void *));
        len = 64; SetLastError(0x55AA);
        CHECK(!pQOpt(NULL, ptr_opts[i], buf, &len) && GetLastError() == 12018);
    }

    /* opt 38 (PROXY): size check precedes handle-type check on conn */
    const DWORD proxy_sz = (DWORD)(sizeof(DWORD) + 2 * sizeof(void *) + (sizeof(void *) == 8 ? 4 : 0));
    len = 0; SetLastError(0x55AA);
    CHECK(!pQOpt(c, 38, NULL, &len) && GetLastError() == 122 && len == proxy_sz);
    len = 64; SetLastError(0x55AA);
    CHECK(!pQOpt(c, 38, buf, &len) && GetLastError() == 12018 && len == 64);
    len = 64; SetLastError(0x55AA);
    CHECK(pQOpt(s, 38, buf, &len) && GetLastError() == 0 && len == proxy_sz);
    len = 64; SetLastError(0x55AA);
    CHECK(pQOpt(NULL, 38, buf, &len) && GetLastError() == 0 && len == proxy_sz);

    /* session-only vs request-only vs write-only */
    len = 4; SetLastError(0x55AA);
    CHECK(pQOpt(s, 73, buf, &len) && GetLastError() == 0 && len == 4);
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(c, 73, buf, &len) && GetLastError() == 12018);
    len = 64; SetLastError(0x55AA);
    CHECK(!pQOpt(c, 41, buf, &len) && GetLastError() == 12018);
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(s, 31, buf, &len) && GetLastError() == 12018);
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(s, 84, buf, &len) && GetLastError() == 87);
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(NULL, 84, buf, &len) && GetLastError() == 12018);
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(NULL, 97, buf, &len) && GetLastError() == 87);
    len = 64; SetLastError(0x55AA);
    CHECK(pQOpt(s, 119, buf, &len) && GetLastError() == 0 && len == 0);

    /* WinHttpSetOption: bad handle -> 6 for everything except 85 (ENABLETRACING -> 87) */
    DWORD z = 0;
    SetLastError(0x55AA);
    CHECK(!pSOpt(bad, 0, &z, 4) && GetLastError() == 6);
    SetLastError(0x55AA);
    CHECK(!pSOpt(bad, 85, &z, 4) && GetLastError() == 87);
    SetLastError(0x55AA);
    CHECK(!pSOpt(s, 0, NULL, 0) && GetLastError() == 12009);
    SetLastError(0x55AA);
    CHECK(!pSOpt(s, 1, NULL, 0) && GetLastError() == 12011);
    SetLastError(0x55AA);
    CHECK(!pSOpt(s, 9, NULL, 0) && GetLastError() == 12011);
    SetLastError(0x55AA);
    CHECK(!pSOpt(s, 2, NULL, 0) && GetLastError() == 122);
    SetLastError(0x55AA);
    CHECK(!pSOpt(s, 84, NULL, 0) && GetLastError() == 122);
    SetLastError(0x55AA);
    CHECK(!pSOpt(s, 63, NULL, 0) && GetLastError() == 87);
    SetLastError(0x55AA);
    CHECK(!pSOpt(s, 114, NULL, 0) && GetLastError() == 12018);
    SetLastError(0x55AA);
    CHECK(!pSOpt(s, 102, NULL, 0) && GetLastError() == 50);
    SetLastError(0x55AA);
    CHECK(pSOpt(s, 86, NULL, 0) && GetLastError() == 0);
    /* Safe failure (no AV) on 83/121 with NULL/0 */
    SetLastError(0x55AA);
    CHECK(!pSOpt(s, 83, NULL, 0) && GetLastError() == 87);
    SetLastError(0x55AA);
    CHECK(!pSOpt(s, 121, NULL, 0) && GetLastError() == 87);

    /* Unwritable output buffer, unmapped PROXY_INFO fields, oversized WCHAR len, 0x1002/0x1003, 166..209, WS opts */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL);
    if (ro) {
        len = 64; SetLastError(0x55AA);
        CHECK(!pQOpt(s, 41, ro, &len) && GetLastError() == 87);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    struct { DWORD access; WCHAR *proxy; WCHAR *bypass; } bad_pi = { 3, (WCHAR *)(uintptr_t)0x1000u, NULL };
    SetLastError(0x55AA);
    CHECK(!pSOpt(s, 38, &bad_pi, sizeof bad_pi) && GetLastError() == 87);
    SetLastError(0x55AA);
    CHECK(!pSOpt(s, 41, (void *)L"UA", 0x80000001u) && GetLastError() == 87);
    SetLastError(0x55AA);
    CHECK(pSOpt(s, 0x1002, (void *)L"puser", 5) && GetLastError() == 0);
    SetLastError(0x55AA);
    CHECK(pSOpt(s, 0x1003, (void *)L"ppass", 5) && GetLastError() == 0);
    SetLastError(0x55AA);
    CHECK(pSOpt(s, 180, &z, 4) && GetLastError() == 0);
    SetLastError(0x55AA);
    CHECK(!pSOpt(c, 122, &z, 4) && GetLastError() == 12018);
    SetLastError(0x55AA);
    CHECK(!pSOpt(c, 115, &z, 4) && GetLastError() == 12018);

    pClose(c);
    pClose(s);
}

static void test_wininet_options(void)
{
    typedef void *(WINAPI *fn_OpenW)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL  (WINAPI *fn_Close)(void *);
    typedef BOOL  (WINAPI *fn_QOptW)(void *, DWORD, LPVOID, LPDWORD);

    fn_OpenW pOpen  = (fn_OpenW)gpa("wininet.dll", "InternetOpenW");
    fn_Close pClose = (fn_Close)gpa("wininet.dll", "InternetCloseHandle");
    fn_QOptW pQOpt  = (fn_QOptW)gpa("wininet.dll", "InternetQueryOptionW");
    CHECK(pOpen && pClose && pQOpt);
    if (!pOpen || !pClose || !pQOpt) return;

    void *h = pOpen(L"Wave934/1.0", 1 /* DIRECT */, NULL, NULL, 0);
    CHECK(h != NULL);
    if (!h) return;

    BYTE buf[64];
    DWORD len;

    /* opt 0: inet -> 87 + *len=0, null -> 12009 + *len=0 */
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(h, 0, buf, &len) && GetLastError() == 87 && len == 0);
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(NULL, 0, buf, &len) && GetLastError() == 12009 && len == 0);

    /* opt 50 (CONNECTED_STATE): 4-byte DWORD on inet and null */
    len = 0; SetLastError(0x55AA);
    CHECK(!pQOpt(NULL, 50, NULL, &len) && GetLastError() == 122 && len == 4);
    len = 4; SetLastError(0x55AA);
    CHECK(pQOpt(h, 50, buf, &len) && GetLastError() == 0 && len == 4);

    /* opt 48 (POLICY): inet -> 87 (*len=0), null -> 12018 (*len=0) */
    len = 64; SetLastError(0x55AA);
    CHECK(!pQOpt(h, 48, buf, &len) && GetLastError() == 87 && len == 0);
    len = 64; SetLastError(0x55AA);
    CHECK(!pQOpt(NULL, 48, buf, &len) && GetLastError() == 12018 && len == 0);

    /* opt 73/74/103: global-only DWORDs; 73/103 set *len=4 on handle, 74 sets *len=0 */
    len = 64; SetLastError(0x55AA);
    CHECK(!pQOpt(h, 73, buf, &len) && GetLastError() == 12016 && len == 4);
    len = 64; SetLastError(0x55AA);
    CHECK(!pQOpt(h, 74, buf, &len) && GetLastError() == 12016 && len == 0);
    len = 4; SetLastError(0x55AA);
    CHECK(pQOpt(NULL, 103, buf, &len) && GetLastError() == 0 && len == 4);

    /* opt 75 (PER_CONNECTION_OPTION): NULL -> 87, short -> 12010, zero-count -> OK */
    len = 0; SetLastError(0x55AA);
    CHECK(!pQOpt(h, 75, NULL, &len) && GetLastError() == 87 && len == 0);
    memset(buf, 0, sizeof buf);
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(h, 75, buf, &len) && GetLastError() == 12010 && len == 4);
    len = 64; SetLastError(0x55AA);
    CHECK(pQOpt(h, 75, buf, &len) && GetLastError() == 0 && len > 16);

    /* opt 83 (AUTODIAL_CONNECTION): empty WCHAR string */
    len = 0; SetLastError(0x55AA);
    CHECK(!pQOpt(NULL, 83, NULL, &len) && GetLastError() == 122 && len == 2);
    len = 4; SetLastError(0x55AA);
    CHECK(pQOpt(h, 83, buf, &len) && GetLastError() == 0 && len == 0);

    /* opt 34 / 41: string options leave *len unchanged on NULL handle 12018 */
    len = 64; SetLastError(0x55AA);
    CHECK(!pQOpt(NULL, 41, buf, &len) && GetLastError() == 12018 && len == 64);
    len = 64; SetLastError(0x55AA);
    CHECK(!pQOpt(h, 34, buf, &len) && GetLastError() == 12018 && len == 64);

    /* opt 94 / 153: size check (12010) before handle-type check (12018) */
    len = 0; SetLastError(0x55AA);
    CHECK(!pQOpt(h, 94, NULL, &len) && GetLastError() == 12010 && len == 4);
    len = 64; SetLastError(0x55AA);
    CHECK(!pQOpt(h, 94, buf, &len) && GetLastError() == 12018 && len == 4);
    len = 0; SetLastError(0x55AA);
    CHECK(!pQOpt(h, 153, NULL, &len) && GetLastError() == 12010 && len == sizeof(void *));
    len = 64; SetLastError(0x55AA);
    CHECK(!pQOpt(h, 153, buf, &len) && GetLastError() == 12018 && len == sizeof(void *));

    /* opt 70 (NOT_SUPPORTED), 15/78 (CALL_NOT_IMPLEMENTED) */
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(NULL, 70, buf, &len) && GetLastError() == 50 && len == 0);
    len = 4; SetLastError(0x55AA);
    CHECK(!pQOpt(NULL, 15, buf, &len) && GetLastError() == 120 && len == 0);

    /* Unwritable output buffer on PROXY (38) and USER_AGENT (41) */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL);
    if (ro) {
        len = 64; SetLastError(0x55AA);
        CHECK(!pQOpt(NULL, 38, ro, &len) && GetLastError() == 87 && len == 0);
        len = 64; SetLastError(0x55AA);
        CHECK(!pQOpt(h, 41, ro, &len) && GetLastError() == 87);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    pClose(h);
}

int main(void)
{
    test_winhttp_options();
    test_wininet_options();
    if (!fails) printf("WAVE_934 OK\n");
    return fails != 0;
}

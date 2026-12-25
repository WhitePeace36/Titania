/*
 * Regression tests for Hunt-13 Wave 3E (WinINet & WinHTTP P1/P2):
 *   H13C-7:  wininet CommitUrlCacheEntryBinaryBlob / UrlCacheUpdateEntryExtraData
 *            blob cap + off-lock fallible copy via tt_peek_copy, and off-lock
 *            *limit_out writes in UrlCacheGetGlobalCacheSize / UrlCacheGetGlobalLimit.
 *   H13C-9:  wininet InternetQueryOption / InternetSetOption (PER_CONNECTION_OPTION)
 *            dwOptionCount cap + fallible allocation.
 *   H13C-16: wininet & winhttp nothrow allocations and clean handle/worker lifecycle.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef BOOL  (WINAPI *pfn_CommitUrlCacheEntryBinaryBlob)(const WCHAR *, DWORD, FILETIME, FILETIME, const BYTE *, DWORD);
typedef BOOL  (WINAPI *pfn_GetUrlCacheEntryBinaryBlob)(const WCHAR *, DWORD *, FILETIME *, FILETIME *, FILETIME *, BYTE *, DWORD *);
typedef DWORD (WINAPI *pfn_UrlCacheUpdateEntryExtraData)(void *, const WCHAR *, const BYTE *, DWORD);
typedef DWORD (WINAPI *pfn_UrlCacheGetGlobalCacheSize)(DWORD, ULONGLONG *, ULONGLONG *);
typedef DWORD (WINAPI *pfn_UrlCacheGetGlobalLimit)(DWORD, ULONGLONG *);
typedef DWORD (WINAPI *pfn_UrlCacheSetGlobalLimit)(DWORD, ULONGLONG);

typedef void *(WINAPI *pfn_WinHttpOpen)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
typedef void *(WINAPI *pfn_WinHttpConnect)(void *, const WCHAR *, WORD, DWORD);
typedef void *(WINAPI *pfn_WinHttpOpenRequest)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
typedef DWORD (WINAPI *pfn_WinHttpCreateProxyResolver)(void *, void **);
typedef BOOL  (WINAPI *pfn_WinHttpCloseHandle)(void *);

typedef struct {
    void *page;
    size_t size;
    volatile LONG stop;
} ProtToggleCtx;

static DWORD WINAPI prot_toggle_thread(LPVOID arg)
{
    ProtToggleCtx *c = (ProtToggleCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, c->size, PAGE_NOACCESS, &oldp);
        VirtualProtect(c->page, c->size, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(c->page, c->size, PAGE_READWRITE, &oldp);
    return 0;
}

/* =========================================================================
 * H13C-7: UrlCache binary blob / extra data cap + off-lock fault-safe copy
 * ========================================================================= */
static void test_h13c7_uc2_blobs(HMODULE hInet)
{
    pfn_CommitUrlCacheEntryBinaryBlob pCommit =
        (pfn_CommitUrlCacheEntryBinaryBlob)GetProcAddress(hInet, "CommitUrlCacheEntryBinaryBlob");
    pfn_GetUrlCacheEntryBinaryBlob pGet =
        (pfn_GetUrlCacheEntryBinaryBlob)GetProcAddress(hInet, "GetUrlCacheEntryBinaryBlob");
    pfn_UrlCacheUpdateEntryExtraData pUpdate =
        (pfn_UrlCacheUpdateEntryExtraData)GetProcAddress(hInet, "UrlCacheUpdateEntryExtraData");
    pfn_UrlCacheGetGlobalCacheSize pGetSize =
        (pfn_UrlCacheGetGlobalCacheSize)GetProcAddress(hInet, "UrlCacheGetGlobalCacheSize");
    pfn_UrlCacheGetGlobalLimit pGetLim =
        (pfn_UrlCacheGetGlobalLimit)GetProcAddress(hInet, "UrlCacheGetGlobalLimit");
    pfn_UrlCacheSetGlobalLimit pSetLim =
        (pfn_UrlCacheSetGlobalLimit)GetProcAddress(hInet, "UrlCacheSetGlobalLimit");

    CHECK(pCommit && pGet && pUpdate && pGetSize && pGetLim && pSetLim,
          "UrlCache exports must resolve");
    if (!pCommit || !pGet || !pUpdate || !pGetSize || !pGetLim || !pSetLim) return;

    const WCHAR *url = L"http://h13c7.example.invalid/blob1";
    const WCHAR *url_missing = L"http://h13c7.example.invalid/missing";
    FILETIME ft = { 0, 0 };
    const BYTE payload1[12] = "hello-h13c7";
    const BYTE payload2[10] = "extra-upd";

    /* 1. Normal commit + get + update + erase roundtrip */
    SetLastError(0);
    BOOL ok = pCommit(url, 1, ft, ft, payload1, sizeof(payload1));
    CHECK(ok, "CommitUrlCacheEntryBinaryBlob valid failed gle=%lu", GetLastError());

    BYTE out[32];
    DWORD out_len = sizeof(out);
    DWORD type = 0;
    ok = pGet(url, &type, NULL, NULL, NULL, out, &out_len);
    CHECK(ok && out_len == sizeof(payload1) && memcmp(out, payload1, sizeof(payload1)) == 0,
          "GetUrlCacheEntryBinaryBlob roundtrip mismatch ok=%d len=%lu gle=%lu",
          ok, out_len, GetLastError());

    DWORD r = pUpdate(NULL, url, payload2, sizeof(payload2));
    CHECK(r == 0, "UrlCacheUpdateEntryExtraData valid failed r=%lu", r);

    out_len = sizeof(out);
    ok = pGet(url, NULL, NULL, NULL, NULL, out, &out_len);
    CHECK(ok && out_len == sizeof(payload2) && memcmp(out, payload2, sizeof(payload2)) == 0,
          "GetUrlCacheEntryBinaryBlob after update mismatch ok=%d len=%lu", ok, out_len);

    /* Nonexistent URL -> ERROR_FILE_NOT_FOUND */
    r = pUpdate(NULL, url_missing, payload2, sizeof(payload2));
    CHECK(r == ERROR_FILE_NOT_FOUND, "UrlCacheUpdateEntryExtraData missing expected 2 got %lu", r);

    /* NULL blob with non-zero len -> ERROR_INVALID_PARAMETER */
    SetLastError(0);
    ok = pCommit(url, 1, ft, ft, NULL, 16);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "CommitUrlCacheEntryBinaryBlob NULL blob expected 87 got ok=%d gle=%lu", ok, GetLastError());
    r = pUpdate(NULL, url, NULL, 16);
    CHECK(r == ERROR_INVALID_PARAMETER, "UrlCacheUpdateEntryExtraData NULL expected 87 got %lu", r);

    /* 2. Oversized blob (> 64 MiB cap) on sparse VirtualAlloc mapping -> ERROR_NOT_ENOUGH_MEMORY */
    const DWORD over_cap = (64u << 20) + 4096u;
    BYTE *big = (BYTE *)VirtualAlloc(NULL, over_cap, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc(64MiB+4K) failed gle=%lu", GetLastError());
    if (big) {
        SetLastError(0);
        ok = pCommit(L"http://h13c7.example.invalid/huge", 1, ft, ft, big, over_cap);
        CHECK(!ok && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
              "CommitUrlCacheEntryBinaryBlob >64MiB expected FALSE/8 got ok=%d gle=%lu",
              ok, GetLastError());

        r = pUpdate(NULL, url, big, over_cap);
        CHECK(r == ERROR_NOT_ENOUGH_MEMORY,
              "UrlCacheUpdateEntryExtraData >64MiB expected 8 got %lu", r);

        /* Verify existing blob was untouched after rejected update */
        out_len = sizeof(out);
        ok = pGet(url, NULL, NULL, NULL, NULL, out, &out_len);
        CHECK(ok && out_len == sizeof(payload2) && memcmp(out, payload2, sizeof(payload2)) == 0,
              "existing blob corrupted after rejected >64MiB update");

        VirtualFree(big, 0, MEM_RELEASE);
    }

    /* 3. Zero-length erase */
    r = pUpdate(NULL, url, NULL, 0);
    CHECK(r == 0, "UrlCacheUpdateEntryExtraData len=0 failed r=%lu", r);
    out_len = sizeof(out);
    ok = pGet(url, NULL, NULL, NULL, NULL, out, &out_len);
    CHECK(ok && out_len == 0, "erased blob expected len=0 got ok=%d len=%lu", ok, out_len);

    /* 4. Global cache size / limit roundtrip + concurrent PAGE_NOACCESS toggle safety */
    ULONGLONG orig_lim = 0, cur_sz = 0, cur_lim = 0;
    CHECK(pGetLim(0, &orig_lim) == 0, "UrlCacheGetGlobalLimit failed");
    CHECK(pSetLim(0, 128ull << 20) == 0, "UrlCacheSetGlobalLimit failed");
    CHECK(pGetSize(0, &cur_sz, &cur_lim) == 0 && cur_lim == (128ull << 20),
          "UrlCacheGetGlobalCacheSize limit mismatch %llu", (unsigned long long)cur_lim);

    /* Concurrent VirtualProtect(PAGE_NOACCESS) stress on blob & limit_out */
    const size_t race_sz = 64 * 1024;
    BYTE *race_buf = (BYTE *)VirtualAlloc(NULL, race_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(race_buf != NULL, "VirtualAlloc(64K) failed");
    if (race_buf) {
        memset(race_buf, 0x5A, race_sz);
        ProtToggleCtx ctx = { race_buf, race_sz, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_toggle_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread failed");
        if (th) {
            for (int i = 0; i < 400; i++) {
                SetLastError(0);
                BOOL cr = pCommit(url, 1, ft, ft, race_buf, (DWORD)race_sz);
                if (!cr) {
                    DWORD e = GetLastError();
                    CHECK(e == ERROR_INVALID_PARAMETER,
                          "race CommitUrlCacheEntryBinaryBlob unexpected gle=%lu", e);
                }
                DWORD ur = pUpdate(NULL, url, race_buf, (DWORD)race_sz);
                CHECK(ur == 0 || ur == ERROR_INVALID_PARAMETER,
                      "race UrlCacheUpdateEntryExtraData unexpected r=%lu", ur);
                DWORD sr = pGetSize(0, NULL, (ULONGLONG *)race_buf);
                CHECK(sr == 0 || sr == ERROR_INVALID_PARAMETER,
                      "race UrlCacheGetGlobalCacheSize unexpected r=%lu", sr);
                DWORD lr = pGetLim(0, (ULONGLONG *)race_buf);
                CHECK(lr == 0 || lr == ERROR_INVALID_PARAMETER,
                      "race UrlCacheGetGlobalLimit unexpected r=%lu", lr);
            }
            InterlockedExchange(&ctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        VirtualFree(race_buf, 0, MEM_RELEASE);
    }

    /* Restore limit and verify g_uc2_mu is healthy after race */
    CHECK(pSetLim(0, orig_lim) == 0, "UrlCacheSetGlobalLimit restore failed");
    cur_lim = 0;
    CHECK(pGetLim(0, &cur_lim) == 0 && cur_lim == orig_lim,
          "g_uc2_mu unhealthy after race: got %llu", (unsigned long long)cur_lim);
}

/* =========================================================================
 * H13C-9: PER_CONNECTION_OPTION dwOptionCount cap + fallible alloc
 * ========================================================================= */
static void test_h13c9_per_conn_option(void)
{
    HINTERNET ses = InternetOpenA("h13c9", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(ses != NULL, "InternetOpenA failed gle=%lu", GetLastError());
    if (!ses) return;

    /* 1. Exact boundary (4096) works cleanly on query */
    const DWORD at_cap = 4096;
    const DWORD over_cap = 4097;
    INTERNET_PER_CONN_OPTIONA *opts = (INTERNET_PER_CONN_OPTIONA *)VirtualAlloc(
        NULL, over_cap * sizeof(INTERNET_PER_CONN_OPTIONA), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(opts != NULL, "VirtualAlloc(opts) failed");
    if (opts) {
        for (DWORD i = 0; i < over_cap; i++) {
            opts[i].dwOption = INTERNET_PER_CONN_FLAGS;
            opts[i].Value.dwValue = PROXY_TYPE_DIRECT;
        }

        INTERNET_PER_CONN_OPTION_LISTA list;
        memset(&list, 0, sizeof(list));
        list.dwSize = sizeof(list);
        list.dwOptionCount = at_cap;
        list.pOptions = opts;

        DWORD sz = sizeof(list);
        SetLastError(0);
        BOOL ok = InternetQueryOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &sz);
        CHECK(ok && list.dwOptionError == 0 && opts[0].Value.dwValue == PROXY_TYPE_DIRECT &&
              opts[at_cap - 1].Value.dwValue == PROXY_TYPE_DIRECT,
              "QueryOptionA at cap=4096 failed ok=%d err=%lu gle=%lu",
              ok, list.dwOptionError, GetLastError());

        /* 2. Over cap (4097) MUST fail with ERROR_NOT_ENOUGH_MEMORY for both Query & Set (A & W) */
        list.dwOptionCount = over_cap;
        sz = sizeof(list);
        SetLastError(0);
        ok = InternetQueryOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &sz);
        CHECK(!ok && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
              "QueryOptionA over_cap expected FALSE/8 got ok=%d gle=%lu", ok, GetLastError());

        SetLastError(0);
        ok = InternetSetOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, sizeof(list));
        CHECK(!ok && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
              "SetOptionA over_cap expected FALSE/8 got ok=%d gle=%lu", ok, GetLastError());

        INTERNET_PER_CONN_OPTION_LISTW listw;
        memset(&listw, 0, sizeof(listw));
        listw.dwSize = sizeof(listw);
        listw.dwOptionCount = over_cap;
        listw.pOptions = (INTERNET_PER_CONN_OPTIONW *)opts;
        sz = sizeof(listw);
        SetLastError(0);
        ok = InternetQueryOptionW(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &listw, &sz);
        CHECK(!ok && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
              "QueryOptionW over_cap expected FALSE/8 got ok=%d gle=%lu", ok, GetLastError());

        SetLastError(0);
        ok = InternetSetOptionW(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &listw, sizeof(listw));
        CHECK(!ok && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
              "SetOptionW over_cap expected FALSE/8 got ok=%d gle=%lu", ok, GetLastError());

        /* 3. Integer overflow dwOptionCount -> ERROR_INVALID_PARAMETER */
        list.dwOptionCount = 0x40000000u;
        sz = sizeof(list);
        SetLastError(0);
        ok = InternetQueryOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &sz);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "QueryOptionA overflow count expected FALSE/87 got ok=%d gle=%lu", ok, GetLastError());

        /* 4. Normal Set + Query string roundtrip + invalid option index preserved */
        INTERNET_PER_CONN_OPTIONA small_opts[2];
        memset(small_opts, 0, sizeof(small_opts));
        small_opts[0].dwOption = INTERNET_PER_CONN_FLAGS;
        small_opts[0].Value.dwValue = PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY;
        small_opts[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
        small_opts[1].Value.pszValue = (LPSTR)"127.0.0.1:8080";
        list.dwOptionCount = 2;
        list.pOptions = small_opts;
        ok = InternetSetOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, sizeof(list));
        CHECK(ok, "SetOptionA small roundtrip failed gle=%lu", GetLastError());

        small_opts[1].Value.pszValue = NULL;
        sz = sizeof(list);
        ok = InternetQueryOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &sz);
        CHECK(ok && small_opts[1].Value.pszValue &&
              strcmp(small_opts[1].Value.pszValue, "127.0.0.1:8080") == 0,
              "QueryOptionA small roundtrip failed ok=%d val=%s",
              ok, small_opts[1].Value.pszValue ? small_opts[1].Value.pszValue : "(null)");
        if (small_opts[1].Value.pszValue) GlobalFree(small_opts[1].Value.pszValue);

        small_opts[1].dwOption = 9999;
        sz = sizeof(list);
        SetLastError(0);
        ok = InternetQueryOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &sz);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && list.dwOptionError == 1,
              "QueryOptionA invalid option expected err=1/87 got ok=%d err=%lu gle=%lu",
              ok, list.dwOptionError, GetLastError());

        VirtualFree(opts, 0, MEM_RELEASE);
    }

    CHECK(InternetCloseHandle(ses), "InternetCloseHandle(ses) failed");
}

/* =========================================================================
 * H13C-16: WinINet & WinHTTP handle/worker/map lifecycle smoke check
 * ========================================================================= */
static void test_h13c16_lifecycle(void)
{
    /* WinINet create/publish/early-fail/close + persite/dial maps */
    HINTERNET ses = InternetOpenW(L"h13c16-inet", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(ses != NULL, "InternetOpenW failed gle=%lu", GetLastError());
    if (ses) {
        /* Early failure path inside inet_connect (FTP CRLF) must cleanly unref without leaking */
        SetLastError(0);
        HINTERNET bad_ftp = InternetConnectA(ses, "bad\r\nhost", 21, NULL, NULL, INTERNET_SERVICE_FTP, 0, 0);
        CHECK(!bad_ftp && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetConnectA bad FTP expected NULL/87 got %p/%lu", bad_ftp, GetLastError());

        HINTERNET conn = InternetConnectW(ses, L"127.0.0.1", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        CHECK(conn != NULL, "InternetConnectW failed gle=%lu", GetLastError());
        if (conn) {
            HINTERNET req = HttpOpenRequestW(conn, L"GET", L"/", NULL, NULL, NULL, 0, 0);
            CHECK(req != NULL, "HttpOpenRequestW failed gle=%lu", GetLastError());
            if (req) CHECK(InternetCloseHandle(req), "InternetCloseHandle(req) failed");
            CHECK(InternetCloseHandle(conn), "InternetCloseHandle(conn) failed");
        }
        CHECK(InternetCloseHandle(ses), "InternetCloseHandle(ses) failed");
    }

    /* Per-site cookie decision map init + roundtrip + clear */
    CHECK(InternetSetPerSiteCookieDecisionA("h13c16.example.invalid", COOKIE_STATE_ACCEPT),
          "InternetSetPerSiteCookieDecisionA failed gle=%lu", GetLastError());
    DWORD dec = 0;
    CHECK(InternetGetPerSiteCookieDecisionA("h13c16.example.invalid", &dec) && dec == COOKIE_STATE_ACCEPT,
          "InternetGetPerSiteCookieDecisionA mismatch dec=%lu", dec);
    CHECK(InternetSetPerSiteCookieDecisionA("h13c16.example.invalid", COOKIE_STATE_UNKNOWN),
          "InternetSetPerSiteCookieDecisionA clear failed");

    /* WinHTTP create/publish/resolver/close */
    HMODULE hHttp = LoadLibraryA("winhttp.dll");
    CHECK(hHttp != NULL, "LoadLibraryA(winhttp.dll) failed gle=%lu", GetLastError());
    if (hHttp) {
        pfn_WinHttpOpen pOpen = (pfn_WinHttpOpen)GetProcAddress(hHttp, "WinHttpOpen");
        pfn_WinHttpConnect pConn = (pfn_WinHttpConnect)GetProcAddress(hHttp, "WinHttpConnect");
        pfn_WinHttpOpenRequest pReq = (pfn_WinHttpOpenRequest)GetProcAddress(hHttp, "WinHttpOpenRequest");
        pfn_WinHttpCreateProxyResolver pRes = (pfn_WinHttpCreateProxyResolver)GetProcAddress(hHttp, "WinHttpCreateProxyResolver");
        pfn_WinHttpCloseHandle pClose = (pfn_WinHttpCloseHandle)GetProcAddress(hHttp, "WinHttpCloseHandle");
        CHECK(pOpen && pConn && pReq && pRes && pClose, "WinHTTP exports must resolve");
        if (pOpen && pConn && pReq && pRes && pClose) {
            void *ws = pOpen(L"h13c16-http", 1 /* NO_PROXY */, NULL, NULL, 0x10000000 /* WINHTTP_FLAG_ASYNC */);
            CHECK(ws != NULL, "WinHttpOpen(ASYNC) failed gle=%lu", GetLastError());
            if (ws) {
                void *res = NULL;
                DWORD rr = pRes(ws, &res);
                CHECK(rr == 0 && res != NULL, "WinHttpCreateProxyResolver failed rr=%lu", rr);
                if (res) CHECK(pClose(res), "WinHttpCloseHandle(res) failed");

                void *wc = pConn(ws, L"127.0.0.1", 80, 0);
                CHECK(wc != NULL, "WinHttpConnect failed gle=%lu", GetLastError());
                if (wc) {
                    void *wr = pReq(wc, L"GET", L"/", NULL, NULL, NULL, 0);
                    CHECK(wr != NULL, "WinHttpOpenRequest failed gle=%lu", GetLastError());
                    if (wr) CHECK(pClose(wr), "WinHttpCloseHandle(wr) failed");
                    CHECK(pClose(wc), "WinHttpCloseHandle(wc) failed");
                }
                CHECK(pClose(ws), "WinHttpCloseHandle(ws) failed");
            }
        }
        FreeLibrary(hHttp);
    }
}

int main(void)
{
    HMODULE hInet = LoadLibraryA("wininet.dll");
    CHECK(hInet != NULL, "LoadLibraryA(wininet.dll) failed gle=%lu", GetLastError());
    if (hInet) {
        test_h13c7_uc2_blobs(hInet);
        test_h13c9_per_conn_option();
        test_h13c16_lifecycle();
        FreeLibrary(hInet);
    }

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W3E_WININET_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W3E_WININET_1440 OK\n");
    return 0;
}

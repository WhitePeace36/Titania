/*
 * Regression test for P2 src/util/*.h OOM-safety fixes (SIB-STRCONV-OOM / SIB-STR-RESERVE-2X):
 *   file_save.h, overread.h, url_pct.h, dos_wild.h, file_url.h,
 *   sid.h, regf.h, http_url.h, dir_sort.h, ascii.h.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <shlwapi.h>
#include <sddl.h>
#include <stdint.h>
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

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;

typedef BOOLEAN (WINAPI *pRtlIsNameInExpression)(
    const UNICODE_STRING_ *Expression,
    const UNICODE_STRING_ *Name,
    BOOLEAN IgnoreCase,
    PWCH UpcaseTable);

/* 1. url_pct.h + file_url.h + ascii.h via shlwapi */
static void test_url_pct_and_file_url(void)
{
    /* 3x expansion in tt_pct_encode_pred: 1024 spaces -> 3072 chars "%20..." */
    const DWORD n = 1024;
    WCHAR *src = (WCHAR *)malloc((n + 32) * sizeof(WCHAR));
    WCHAR *esc = (WCHAR *)malloc((n * 3 + 64) * sizeof(WCHAR));
    WCHAR *dec = (WCHAR *)malloc((n * 3 + 64) * sizeof(WCHAR));
    CHECK(src && esc && dec, "alloc url buffers");
    if (!src || !esc || !dec) { free(src); free(esc); free(dec); return; }

    for (DWORD i = 0; i < n; i++) src[i] = L' ';
    wcscpy(src + n, L"?keep a b#c d");

    DWORD esc_len = n * 3 + 64;
    HRESULT hr = UrlEscapeW(src, esc, &esc_len, URL_DONT_ESCAPE_EXTRA_INFO);
    CHECK(hr == S_OK, "UrlEscapeW hr=0x%08lx", (unsigned long)hr);
    CHECK(esc_len == n * 3 + 13, "UrlEscapeW len=%lu expected=%lu",
          (unsigned long)esc_len, (unsigned long)(n * 3 + 13));
    if (hr == S_OK && esc_len >= 13) {
        CHECK(wcsncmp(esc, L"%20%20%20", 9) == 0, "UrlEscapeW prefix");
        CHECK(wcscmp(esc + n * 3, L"?keep a b#c d") == 0, "UrlEscapeW stop_extra");
    }

    DWORD dec_len = n * 3 + 64;
    hr = UrlUnescapeW(esc, dec, &dec_len, URL_DONT_UNESCAPE_EXTRA_INFO);
    CHECK(hr == S_OK, "UrlUnescapeW hr=0x%08lx", (unsigned long)hr);
    CHECK(wcscmp(dec, src) == 0, "UrlUnescapeW roundtrip");

    /* file_url.h via UrlCreateFromPathW / PathCreateFromUrlW */
    WCHAR url_buf[1024], path_buf[1024];
    DWORD ulen = 1024, plen = 1024;
    const WCHAR *orig_path = L"C:\\Temp\\dir with spaces\\sub%25file.txt";
    hr = UrlCreateFromPathW(orig_path, url_buf, &ulen, 0);
    CHECK(hr == S_OK, "UrlCreateFromPathW hr=0x%08lx", (unsigned long)hr);
    hr = PathCreateFromUrlW(url_buf, path_buf, &plen, 0);
    CHECK(hr == S_OK, "PathCreateFromUrlW hr=0x%08lx", (unsigned long)hr);
    CHECK(wcscmp(path_buf, orig_path) == 0, "file URL roundtrip");

    free(src);
    free(esc);
    free(dec);
}

/* 2. sid.h via ConvertStringSidToSidW / ConvertSidToStringSidW */
static void test_sid(void)
{
    PSID sid1 = NULL, sid2 = NULL, sid_hi = NULL;
    LPWSTR s_out = NULL;

    CHECK(ConvertStringSidToSidW(L"S-1-5-18", &sid1) && sid1 != NULL, "parse S-1-5-18");

    /* >256-char SID with leading zeros exercises heap path in tt_sid_parse_w (no artificial 256 cap) */
    WCHAR long_sid[320];
    int pos = 0;
    long_sid[pos++] = L'S'; long_sid[pos++] = L'-'; long_sid[pos++] = L'1'; long_sid[pos++] = L'-';
    for (int i = 0; i < 150; i++) long_sid[pos++] = L'0';
    long_sid[pos++] = L'5'; long_sid[pos++] = L'-';
    for (int i = 0; i < 150; i++) long_sid[pos++] = L'0';
    long_sid[pos++] = L'1'; long_sid[pos++] = L'8'; long_sid[pos] = 0;
    CHECK(pos > 280, "long_sid len=%d", pos);
    CHECK(ConvertStringSidToSidW(long_sid, &sid2) && sid2 != NULL, "parse >256-char SID");
    if (sid1 && sid2) {
        CHECK(EqualSid(sid1, sid2), "long_sid equals S-1-5-18");
    }

    /* Authority >= 2^32 hex formatting round-trip */
    CHECK(ConvertStringSidToSidW(L"S-1-0x10203040506-1-2", &sid_hi) && sid_hi != NULL, "parse high-auth SID");
    if (sid_hi) {
        CHECK(ConvertSidToStringSidW(sid_hi, &s_out) && s_out != NULL, "format high-auth SID");
        if (s_out) {
            CHECK(wcscmp(s_out, L"S-1-0x10203040506-1-2") == 0, "high-auth SID mismatch");
            LocalFree(s_out);
        }
    }

    /* Non-ASCII rejection */
    PSID bad = NULL;
    CHECK(!ConvertStringSidToSidW(L"S-1-5-\x00E4", &bad) && bad == NULL, "reject non-ASCII SID");

    if (sid1) LocalFree(sid1);
    if (sid2) LocalFree(sid2);
    if (sid_hi) LocalFree(sid_hi);
}

/* 3. dos_wild.h via ntdll!RtlIsNameInExpression (stack <256 and heap >=256 paths) */
static void test_dos_wild(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlIsNameInExpression fn = nt ? (pRtlIsNameInExpression)(void *)GetProcAddress(nt, "RtlIsNameInExpression") : NULL;
    CHECK(fn != NULL, "RtlIsNameInExpression export");
    if (!fn) return;

    /* 400-char name (>= 256 -> heap_buf path in tt_dos_wild_match) */
    WCHAR name[420];
    for (int i = 0; i < 390; i++) name[i] = (WCHAR)(L'a' + (i % 26));
    wcscpy(name + 390, L".Report.TXT");
    USHORT nchars = (USHORT)wcslen(name);

    WCHAR expr1[] = L"*.TXT";
    WCHAR expr2[] = L"*.LOG";
    WCHAR expr3[] = L"ABC*<\"TXT";
    WCHAR expr_lo[] = L"*.txt";
    UNICODE_STRING_ us_name = { (USHORT)(nchars * 2), (USHORT)((nchars + 1) * 2), name };
    UNICODE_STRING_ us_e1   = { (USHORT)(wcslen(expr1) * 2), (USHORT)((wcslen(expr1) + 1) * 2), expr1 };
    UNICODE_STRING_ us_e2   = { (USHORT)(wcslen(expr2) * 2), (USHORT)((wcslen(expr2) + 1) * 2), expr2 };
    UNICODE_STRING_ us_e3   = { (USHORT)(wcslen(expr3) * 2), (USHORT)((wcslen(expr3) + 1) * 2), expr3 };
    UNICODE_STRING_ us_elo  = { (USHORT)(wcslen(expr_lo) * 2), (USHORT)((wcslen(expr_lo) + 1) * 2), expr_lo };

    CHECK(fn(&us_e1, &us_name, TRUE, NULL) == TRUE, "long name matches *.TXT ci");
    CHECK(fn(&us_elo, &us_name, FALSE, NULL) == FALSE, "long name rejects *.txt cs");
    CHECK(fn(&us_e2, &us_name, TRUE, NULL) == FALSE, "long name rejects *.LOG");
    CHECK(fn(&us_e3, &us_name, TRUE, NULL) == TRUE, "long name matches DOS_STAR+DOS_DOT");
    pRtlIsNameInExpression fn_un = (pRtlIsNameInExpression)(void *)GetProcAddress(nt, "RtlIsNameInUnUpcasedExpression");
    if (fn_un) {
        CHECK(fn_un(&us_elo, &us_name, TRUE, NULL) == TRUE, "long name matches *.txt via UnUpcased");
    }
}

/* 4. dir_sort.h + file_save.h via FindFirstFileW + WritePrivateProfileStringW */
static void test_dir_sort_and_file_save(void)
{
    WCHAR tmp[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmp);
    CHECK(tlen > 0 && tlen < MAX_PATH - 64, "GetTempPathW");
    if (!tlen) return;

    DWORD pid = GetCurrentProcessId();
    WCHAR dir_a[MAX_PATH], dir_u[MAX_PATH], ini_path[MAX_PATH];
    swprintf(dir_a, MAX_PATH, L"%ls\\tt_utilp2_a_%lu", tmp, (unsigned long)pid);
    swprintf(dir_u, MAX_PATH, L"%ls\\tt_utilp2_u_%lu", tmp, (unsigned long)pid);
    swprintf(ini_path, MAX_PATH, L"%ls\\tt_utilp2_%lu.ini", tmp, (unsigned long)pid);

    CreateDirectoryW(dir_a, NULL);
    CreateDirectoryW(dir_u, NULL);

    /* ASCII NTFS order: '0' < 'A' < 'B' < 'Z' < '[' < '_' */
    const WCHAR *a_names[] = { L"_under", L"z_low", L"A_up", L"[brack", L"0_zero", L"b_mid" };
    const WCHAR *a_want[]  = { L"0_zero", L"A_up", L"b_mid", L"z_low", L"[brack", L"_under" };
    for (int i = 0; i < 6; i++) {
        WCHAR p[MAX_PATH];
        swprintf(p, MAX_PATH, L"%ls\\%ls", dir_a, a_names[i]);
        HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "create ascii file %d", i);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }

    WCHAR mask[MAX_PATH];
    swprintf(mask, MAX_PATH, L"%ls\\*", dir_a);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(mask, &fd);
    CHECK(hf != INVALID_HANDLE_VALUE, "FindFirstFileW ascii");
    int idx = 0, seen_dots = 0;
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0) { CHECK(idx == 0 && seen_dots == 0, "'.' first"); seen_dots++; continue; }
            if (wcscmp(fd.cFileName, L"..") == 0) { CHECK(idx == 0 && seen_dots == 1, "'..' second"); seen_dots++; continue; }
            if (idx < 6) {
                CHECK(wcscmp(fd.cFileName, a_want[idx]) == 0, "ascii sort mismatch at %d", idx);
            }
            idx++;
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    CHECK(idx == 6, "ascii dir count=%d expected=6", idx);

    /* Non-ASCII NTFS order: upcased UTF-16 units ('A'=0x41 < '_'=0x5F < U+00C4('Ä') < U+00D6('Ö') < U+03A9('Ω')) */
    const WCHAR *u_names[] = { L"\x03C9_omega", L"_under", L"\x00F6_o", L"a_ascii", L"\x00E4_a" };
    const WCHAR *u_want[]  = { L"a_ascii", L"_under", L"\x00E4_a", L"\x00F6_o", L"\x03C9_omega" };
    for (int i = 0; i < 5; i++) {
        WCHAR p[MAX_PATH];
        swprintf(p, MAX_PATH, L"%ls\\%ls", dir_u, u_names[i]);
        HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "create unicode file %d", i);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    swprintf(mask, MAX_PATH, L"%ls\\*", dir_u);
    hf = FindFirstFileW(mask, &fd);
    CHECK(hf != INVALID_HANDLE_VALUE, "FindFirstFileW unicode");
    idx = 0;
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            if (idx < 5) {
                CHECK(wcscmp(fd.cFileName, u_want[idx]) == 0, "unicode sort mismatch at %d", idx);
            }
            idx++;
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    CHECK(idx == 5, "unicode dir count=%d expected=5", idx);

    /* file_save.h via WritePrivateProfileStringW (grow + shrink overwrite) */
    WCHAR big_val[512];
    for (int i = 0; i < 500; i++) big_val[i] = (WCHAR)(L'A' + (i % 26));
    big_val[500] = 0;
    CHECK(WritePrivateProfileStringW(L"Sec", L"Key", L"short", ini_path), "ini write 1");
    CHECK(WritePrivateProfileStringW(L"Sec", L"Key", big_val, ini_path), "ini write grow");
    WCHAR got[600] = {};
    DWORD glen = GetPrivateProfileStringW(L"Sec", L"Key", L"", got, 600, ini_path);
    CHECK(glen == 500 && wcscmp(got, big_val) == 0, "ini read grow len=%lu", (unsigned long)glen);
    CHECK(WritePrivateProfileStringW(L"Sec", L"Key", L"tiny", ini_path), "ini write shrink");
    glen = GetPrivateProfileStringW(L"Sec", L"Key", L"", got, 600, ini_path);
    CHECK(glen == 4 && wcscmp(got, L"tiny") == 0, "ini read shrink");

    /* Cleanup */
    DeleteFileW(ini_path);
    for (int i = 0; i < 6; i++) { WCHAR p[MAX_PATH]; swprintf(p, MAX_PATH, L"%ls\\%ls", dir_a, a_names[i]); DeleteFileW(p); }
    for (int i = 0; i < 5; i++) { WCHAR p[MAX_PATH]; swprintf(p, MAX_PATH, L"%ls\\%ls", dir_u, u_names[i]); DeleteFileW(p); }
    RemoveDirectoryW(dir_a);
    RemoveDirectoryW(dir_u);
}

/* 5. regf.h via RegSaveKeyExW + RegLoadAppKeyW (520 subkeys -> ri+lh, unicode names, >16344B big-data db) */
static void test_regf(void)
{
    WCHAR kname[128];
    swprintf(kname, 128, L"Software\\TitaniaTest_sib_util_p2_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, kname, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", (long)rc);
    if (rc != ERROR_SUCCESS || !hk) return;

    /* Big-data value (> 16344B TT_REGF_BIG_DATA_LIMIT) + Unicode value name + inline 4B DWORD */
    const DWORD big_sz = 24000;
    BYTE *big = (BYTE *)malloc(big_sz);
    CHECK(big != NULL, "alloc regf big");
    if (big) {
        for (DWORD i = 0; i < big_sz; i++) big[i] = (BYTE)((i * 37u + 13u) & 0xFFu);
        rc = RegSetValueExW(hk, L"BigVal_\x00C4\x03A9", 0, REG_BINARY, big, big_sz);
        CHECK(rc == ERROR_SUCCESS, "RegSetValueExW big rc=%ld", (long)rc);
    }
    DWORD dval = 0x12345678u;
    CHECK(RegSetValueExW(hk, L"Inline", 0, REG_DWORD, (const BYTE *)&dval, sizeof(dval)) == ERROR_SUCCESS, "RegSetValueExW inline");

    /* 520 subkeys (> TT_REGF_LEAF_CHUNK=500 -> exercises ri + lh + child_offs.reserve) */
    for (int i = 0; i < 520; i++) {
        WCHAR sub[32];
        swprintf(sub, 32, i == 0 ? L"Sub_\x00D6_%04d" : L"Sub_%04d", i);
        HKEY sk = NULL;
        rc = RegCreateKeyExW(hk, sub, 0, NULL, 0, KEY_WRITE, NULL, &sk, NULL);
        if (rc == ERROR_SUCCESS && sk) RegCloseKey(sk);
        else { CHECK(0, "create subkey %d rc=%ld", i, (long)rc); break; }
    }

    WCHAR tmp[MAX_PATH], hive_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(hive_path, MAX_PATH, L"%ls\\tt_regf_p2_%lu.hiv", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(hive_path);

    rc = RegSaveKeyExW(hk, hive_path, NULL, REG_LATEST_FORMAT);
    CHECK(rc == ERROR_SUCCESS, "RegSaveKeyExW rc=%ld", (long)rc);

    if (rc == ERROR_SUCCESS) {
        HKEY appk = NULL;
        rc = RegLoadAppKeyW(hive_path, &appk, KEY_READ, 0, 0);
        CHECK(rc == ERROR_SUCCESS && appk != NULL, "RegLoadAppKeyW rc=%ld", (long)rc);
        if (rc == ERROR_SUCCESS && appk) {
            DWORD nsubs = 0;
            CHECK(RegQueryInfoKeyW(appk, NULL, NULL, NULL, &nsubs, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_SUCCESS,
                  "RegQueryInfoKeyW");
            CHECK(nsubs == 520, "loaded subkeys=%lu expected=520", (unsigned long)nsubs);

            if (big) {
                BYTE *got = (BYTE *)malloc(big_sz);
                DWORD gsz = big_sz, gtype = 0;
                rc = RegQueryValueExW(appk, L"BigVal_\x00C4\x03A9", NULL, &gtype, got, &gsz);
                CHECK(rc == ERROR_SUCCESS && gtype == REG_BINARY && gsz == big_sz && memcmp(got, big, big_sz) == 0,
                      "loaded big-data mismatch rc=%ld sz=%lu", (long)rc, (unsigned long)gsz);
                free(got);
            }
            DWORD got_d = 0, dsz = sizeof(got_d), dtype = 0;
            rc = RegQueryValueExW(appk, L"Inline", NULL, &dtype, (BYTE *)&got_d, &dsz);
            CHECK(rc == ERROR_SUCCESS && dtype == REG_DWORD && got_d == 0x12345678u, "loaded inline dword");
            RegCloseKey(appk);
        }
    }

    DeleteFileW(hive_path);
    free(big);
    RegCloseKey(hk);
    RegDeleteTreeW(HKEY_CURRENT_USER, kname);
}

/* 6. http_url.h via WinHTTP redirect canonicalization against local loopback server */
typedef struct {
    SOCKET listen_sock;
    unsigned short port;
} HttpSrv;

static DWORD WINAPI http_srv_thread(void *arg)
{
    HttpSrv *s = (HttpSrv *)arg;
    for (int i = 0; i < 2; i++) {
        SOCKET c = accept(s->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[1024];
        int n = recv(c, req, sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = 0;
            char resp[512];
            if (strstr(req, "GET /start")) {
                int len = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 302 Found\r\n"
                    "Location: HTTP://127.0.0.1:%u/a/b/../final?ok=1#frag\r\n"
                    "Content-Length: 0\r\nConnection: close\r\n\r\n", s->port);
                send(c, resp, len, 0);
            } else {
                const char *body = "UTIL_P2_OK";
                int len = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
                    (unsigned)strlen(body), body);
                send(c, resp, len, 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

static void test_http_url(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { CHECK(0, "WSAStartup"); return; }

    HttpSrv srv = { INVALID_SOCKET, 0 };
    srv.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv.listen_sock != INVALID_SOCKET, "socket");
    if (srv.listen_sock == INVALID_SOCKET) { WSACleanup(); return; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(srv.listen_sock, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind");
    int alen = sizeof(addr);
    CHECK(getsockname(srv.listen_sock, (struct sockaddr *)&addr, &alen) == 0, "getsockname");
    srv.port = ntohs(addr.sin_port);
    CHECK(listen(srv.listen_sock, 4) == 0, "listen");

    HANDLE th = CreateThread(NULL, 0, http_srv_thread, &srv, 0, NULL);
    CHECK(th != NULL, "CreateThread http_srv");

    HINTERNET hSess = WinHttpOpen(L"TitaniaUtilP2/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET hConn = hSess ? WinHttpConnect(hSess, L"127.0.0.1", srv.port, 0) : NULL;
    HINTERNET hReq  = hConn ? WinHttpOpenRequest(hConn, L"GET", L"/start", NULL, NULL, NULL, 0) : NULL;
    CHECK(hSess && hConn && hReq, "WinHttp handles");

    if (hReq) {
        BOOL ok = WinHttpSendRequest(hReq, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(hReq, NULL);
        CHECK(ok, "WinHttp redirect request err=%lu", (unsigned long)GetLastError());
        if (ok) {
            DWORD status = 0, ssz = sizeof(status);
            WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &ssz, NULL);
            CHECK(status == 200, "WinHttp status=%lu expected=200", (unsigned long)status);
            char body[64] = {};
            DWORD rd = 0;
            CHECK(WinHttpReadData(hReq, body, sizeof(body) - 1, &rd) && rd == 10 && strcmp(body, "UTIL_P2_OK") == 0,
                  "WinHttp body='%s' rd=%lu", body, (unsigned long)rd);
        }
    }

    if (hReq) WinHttpCloseHandle(hReq);
    if (hConn) WinHttpCloseHandle(hConn);
    if (hSess) WinHttpCloseHandle(hSess);
    closesocket(srv.listen_sock);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    WSACleanup();
}

int main(void)
{
    test_url_pct_and_file_url();
    test_sid();
    test_dos_wild();
    test_dir_sort_and_file_save();
    test_regf();
    test_http_url();

    if (g_fails == 0) {
        printf("TEST_SIB_UTIL_P2_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_SIB_UTIL_P2_1440 FAILED (%d)\n", g_fails);
    return 1;
}

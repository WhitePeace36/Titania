/*
 * Regression test for Hunt 43 P1/P2 & Hunt 42 P1 fixes in wininet.cpp & httpapi.cpp:
 *   1. H43-CNS-11 (src/wininet.cpp): Zero RW->RO partial clobbers on multi-output APIs:
 *      - InternetCanonicalizeUrlA / InternetCanonicalizeUrlW
 *      - FtpGetCurrentDirectoryA / FtpGetCurrentDirectoryW (via loopback FTP server)
 *      - UrlCacheGetGlobalCacheSize
 *      - UrlCacheRetrieveEntryFile / UrlCacheRetrieveEntryStream (*out_h untouched on RO info)
 *   2. H42-NFI-12 (src/wininet.cpp): UrlCacheRetrieveEntryStream uses O_NOFOLLOW for owned
 *      cache files (refuses symlink replacement with ERROR_FILE_NOT_FOUND, succeeds on regular).
 *   3. H43-CNS-12 (src/wininet.cpp): tt::KeepErrno preserves host/CRT errno across internal
 *      Linux syscalls (cache create/commit/retrieve/read/delete, FTP, options) without
 *      clobbering errno modifications made inside guest status callbacks.
 *   4. H43-SNI-09 & H42-NFI-07 (src/wininet.cpp & src/httpapi.cpp): tt::ScopedLock prevents
 *      permanent mutex deadlock when a thread is killed via TerminateThread while exercising
 *      WinINet cache/options/handles and HTTP.SYS fragment cache / client-cert paths.
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <http.h>
#include <wininet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0;
static LONG g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* Allocate 2 adjacent 4 KiB pages: [RW page][RO page]. */
static char *alloc_rw_ro_pages(void)
{
    char *base = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!base) return NULL;
    memset(base, 0xA5, 8192);
    DWORD old = 0;
    if (!VirtualProtect(base + 4096, 4096, PAGE_READONLY, &old)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return NULL;
    }
    return base;
}

/* Win8+ WinINet UrlCache* ABI (matches src/wininet.cpp UrlCacheEntryInfo_) */
typedef struct {
    DWORD struct_size;
    WCHAR *source_url;
    WCHAR *local_file;
    DWORD entry_type;
    DWORD hit_rate;
    DWORD exempt_delta;
    DWORD reserved;
    FILETIME last_mod, expire, last_access, last_sync;
    BYTE *hdr_info;
    DWORD hdr_size;
    BYTE *extra_data;
    DWORD extra_size;
    DWORD file_size_lo, file_size_hi;
} Uc2EntryInfo;

typedef DWORD (WINAPI *pfn_UrlCacheGetGlobalCacheSize)(DWORD filter, ULONGLONG *size_out, ULONGLONG *limit_out);
typedef DWORD (WINAPI *pfn_UrlCacheRetrieveEntryFile)(void *h_appcache, const WCHAR *url, Uc2EntryInfo *info, HANDLE *out_h);
typedef DWORD (WINAPI *pfn_UrlCacheRetrieveEntryStream)(void *h_appcache, const WCHAR *url, DWORD flags, Uc2EntryInfo *info, HANDLE *out_h);
typedef DWORD (WINAPI *pfn_UrlCacheReadEntryStream)(HANDLE h, ULONGLONG loc, void *buf, DWORD len, DWORD *got_out);
typedef void  (WINAPI *pfn_UrlCacheCloseEntryHandle)(HANDLE h);
typedef void  (WINAPI *pfn_UrlCacheFreeEntryInfo)(Uc2EntryInfo *info);

/* ================================================================== 1. H43-CNS-11 CanonicalizeUrl */
static void test_canonicalize_url_rw_ro(char *rw_ro)
{
    char *rw = rw_ro;
    char *ro = rw_ro + 4096;

    /* Valid A & W */
    char out_a[128];
    DWORD len_a = sizeof(out_a);
    CHECK(InternetCanonicalizeUrlA("http://example.com/a b", out_a, &len_a, 0) &&
          strcmp(out_a, "http://example.com/a%20b") == 0 && len_a == strlen(out_a),
          "InternetCanonicalizeUrlA valid: len=%lu out=%s", (unsigned long)len_a, out_a);

    WCHAR out_w[128];
    DWORD len_w = 128;
    CHECK(InternetCanonicalizeUrlW(L"http://example.com/a b", out_w, &len_w, 0) &&
          wcscmp(out_w, L"http://example.com/a%20b") == 0 && len_w == wcslen(out_w),
          "InternetCanonicalizeUrlW valid: len=%lu", (unsigned long)len_w);

    /* A: RW->RO straddling out buffer + RW len => must fail without touching RW tail or *len */
    char *straddle_a = rw + 4096 - 4;
    memcpy(straddle_a, "ABCD", 4);
    len_a = 64;
    SetLastError(0);
    CHECK(!InternetCanonicalizeUrlA("http://example.com/a b", straddle_a, &len_a, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER &&
          memcmp(straddle_a, "ABCD", 4) == 0 && len_a == 64,
          "CanonicalizeUrlA RW->RO out: err=%lu len=%lu", (unsigned long)GetLastError(), (unsigned long)len_a);

    /* A: RW out + RO len => must fail without touching out */
    memset(out_a, 'Z', 32);
    SetLastError(0);
    CHECK(!InternetCanonicalizeUrlA("http://example.com/a b", out_a, (DWORD *)ro, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER &&
          out_a[0] == 'Z' && out_a[31] == 'Z',
          "CanonicalizeUrlA RO len: err=%lu out[0]=0x%02x", (unsigned long)GetLastError(), (unsigned char)out_a[0]);

    /* W: RW->RO straddling out buffer + RW len => must fail without touching RW tail or *len */
    WCHAR *straddle_w = (WCHAR *)(rw + 4096 - 4);
    straddle_w[0] = L'X';
    straddle_w[1] = L'Y';
    len_w = 64;
    SetLastError(0);
    CHECK(!InternetCanonicalizeUrlW(L"http://example.com/a b", straddle_w, &len_w, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER &&
          straddle_w[0] == L'X' && straddle_w[1] == L'Y' && len_w == 64,
          "CanonicalizeUrlW RW->RO out: err=%lu len=%lu", (unsigned long)GetLastError(), (unsigned long)len_w);

    /* W: RW out + RO len => must fail without touching out */
    for (int i = 0; i < 32; i++) out_w[i] = L'Q';
    SetLastError(0);
    CHECK(!InternetCanonicalizeUrlW(L"http://example.com/a b", out_w, (DWORD *)ro, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER &&
          out_w[0] == L'Q' && out_w[31] == L'Q',
          "CanonicalizeUrlW RO len: err=%lu", (unsigned long)GetLastError());
}

/* ================================================================== 2. H43-CNS-11 FtpGetCurrentDirectory */
typedef struct {
    SOCKET listen_sock;
    unsigned short port;
    volatile LONG stop;
} FtpStub;

static DWORD WINAPI ftp_stub_thread(void *arg)
{
    FtpStub *st = (FtpStub *)arg;
    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(st->listen_sock, &rfds);
    if (select(0, &rfds, NULL, NULL, &tv) <= 0) return 0;

    SOCKET cli = accept(st->listen_sock, NULL, NULL);
    if (cli == INVALID_SOCKET) return 0;
    setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, (const char *)&(DWORD){ 5000 }, sizeof(DWORD));
    const char *greet = "220 h43-ftp-ready\r\n";
    send(cli, greet, (int)strlen(greet), 0);

    char buf[512];
    int used = 0;
    while (!st->stop) {
        int r = recv(cli, buf + used, (int)sizeof(buf) - 1 - used, 0);
        if (r <= 0) break;
        used += r;
        buf[used] = '\0';
        char *nl;
        while ((nl = strchr(buf, '\n')) != NULL) {
            size_t line_len = (size_t)(nl - buf + 1);
            if (_strnicmp(buf, "USER", 4) == 0) {
                const char *rep = "331 ok\r\n";
                send(cli, rep, (int)strlen(rep), 0);
            } else if (_strnicmp(buf, "PASS", 4) == 0) {
                const char *rep = "230 logged in\r\n";
                send(cli, rep, (int)strlen(rep), 0);
            } else if (_strnicmp(buf, "PWD", 3) == 0) {
                const char *rep = "257 \"/h43/ftp/cwd\" is current\r\n";
                send(cli, rep, (int)strlen(rep), 0);
            } else if (_strnicmp(buf, "TYPE", 4) == 0 || _strnicmp(buf, "SYST", 4) == 0 || _strnicmp(buf, "FEAT", 4) == 0) {
                const char *rep = "200 ok\r\n";
                send(cli, rep, (int)strlen(rep), 0);
            } else if (_strnicmp(buf, "QUIT", 4) == 0) {
                const char *rep = "221 bye\r\n";
                send(cli, rep, (int)strlen(rep), 0);
                closesocket(cli);
                return 0;
            } else {
                const char *rep = "502 unknown\r\n";
                send(cli, rep, (int)strlen(rep), 0);
            }
            memmove(buf, buf + line_len, (size_t)used - line_len + 1);
            used -= (int)line_len;
        }
    }
    closesocket(cli);
    return 0;
}

static void test_ftp_get_cwd_rw_ro(char *rw_ro)
{
    char *rw = rw_ro;
    char *ro = rw_ro + 4096;

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "ftp listen socket");
    if (ls == INVALID_SOCKET) return;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int sa_len = sizeof sa;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 &&
          listen(ls, 2) == 0 &&
          getsockname(ls, (struct sockaddr *)&sa, &sa_len) == 0,
          "ftp bind/listen");

    FtpStub stub = { ls, ntohs(sa.sin_port), 0 };
    HANDLE th = CreateThread(NULL, 0, ftp_stub_thread, &stub, 0, NULL);
    CHECK(th != NULL, "ftp stub thread");

    HINTERNET hi = InternetOpenA("h43-test", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(hi != NULL, "InternetOpenA");
    HINTERNET hc = hi ? InternetConnectA(hi, "127.0.0.1", stub.port, "user", "pass",
                                         INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, 0) : NULL;
    CHECK(hc != NULL, "InternetConnectA FTP err=%lu", (unsigned long)GetLastError());

    if (hc) {
        /* Valid A & W */
        char cwd_a[64];
        DWORD len_a = sizeof(cwd_a);
        errno = EACCES;
        CHECK(FtpGetCurrentDirectoryA(hc, cwd_a, &len_a) &&
              strcmp(cwd_a, "/h43/ftp/cwd") == 0 && len_a == 12,
              "FtpGetCurrentDirectoryA valid: len=%lu cwd=%s", (unsigned long)len_a, cwd_a);
        CHECK(errno == EACCES, "FtpGetCurrentDirectoryA preserved errno=%d", errno);

        WCHAR cwd_w[64];
        DWORD len_w = 64;
        CHECK(FtpGetCurrentDirectoryW(hc, cwd_w, &len_w) &&
              wcscmp(cwd_w, L"/h43/ftp/cwd") == 0 && len_w == 12,
              "FtpGetCurrentDirectoryW valid: len=%lu", (unsigned long)len_w);

        /* A: RW->RO straddling buf + RW len => zero clobber */
        char *straddle_a = rw + 4096 - 4;
        memcpy(straddle_a, "EFGH", 4);
        len_a = 64;
        SetLastError(0);
        CHECK(!FtpGetCurrentDirectoryA(hc, straddle_a, &len_a) &&
              GetLastError() == ERROR_INVALID_PARAMETER &&
              memcmp(straddle_a, "EFGH", 4) == 0 && len_a == 64,
              "FtpGetCurrentDirectoryA RW->RO buf: err=%lu len=%lu", (unsigned long)GetLastError(), (unsigned long)len_a);

        /* A: RW buf + RO len => zero clobber */
        memset(cwd_a, 'M', 32);
        SetLastError(0);
        CHECK(!FtpGetCurrentDirectoryA(hc, cwd_a, (DWORD *)ro) &&
              GetLastError() == ERROR_INVALID_PARAMETER &&
              cwd_a[0] == 'M' && cwd_a[31] == 'M',
              "FtpGetCurrentDirectoryA RO len: err=%lu", (unsigned long)GetLastError());

        /* W: RW->RO straddling buf + RW len => zero clobber */
        WCHAR *straddle_w = (WCHAR *)(rw + 4096 - 4);
        straddle_w[0] = L'U';
        straddle_w[1] = L'V';
        len_w = 64;
        SetLastError(0);
        CHECK(!FtpGetCurrentDirectoryW(hc, straddle_w, &len_w) &&
              GetLastError() == ERROR_INVALID_PARAMETER &&
              straddle_w[0] == L'U' && straddle_w[1] == L'V' && len_w == 64,
              "FtpGetCurrentDirectoryW RW->RO buf: err=%lu len=%lu", (unsigned long)GetLastError(), (unsigned long)len_w);

        /* W: RW buf + RO len => zero clobber */
        for (int i = 0; i < 32; i++) cwd_w[i] = L'W';
        SetLastError(0);
        CHECK(!FtpGetCurrentDirectoryW(hc, cwd_w, (DWORD *)ro) &&
              GetLastError() == ERROR_INVALID_PARAMETER &&
              cwd_w[0] == L'W' && cwd_w[31] == L'W',
              "FtpGetCurrentDirectoryW RO len: err=%lu", (unsigned long)GetLastError());

        InternetCloseHandle(hc);
    }
    if (hi) InternetCloseHandle(hi);

    stub.stop = 1;
    closesocket(ls);
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
}

/* ================================================================== 3. UrlCache RW->RO, O_NOFOLLOW, KeepErrno */
static void test_urlcache_probes_symlink_and_errno(char *rw_ro)
{
    char *rw = rw_ro;
    char *ro = rw_ro + 4096;

    HMODULE hmod = GetModuleHandleW(L"wininet.dll");
    if (!hmod) hmod = LoadLibraryW(L"wininet.dll");
    CHECK(hmod != NULL, "wininet.dll loaded");
    if (!hmod) return;

    pfn_UrlCacheGetGlobalCacheSize  f_get_size = (pfn_UrlCacheGetGlobalCacheSize)(void *)GetProcAddress(hmod, "UrlCacheGetGlobalCacheSize");
    pfn_UrlCacheRetrieveEntryFile   f_ret_file = (pfn_UrlCacheRetrieveEntryFile)(void *)GetProcAddress(hmod, "UrlCacheRetrieveEntryFile");
    pfn_UrlCacheRetrieveEntryStream f_ret_stm  = (pfn_UrlCacheRetrieveEntryStream)(void *)GetProcAddress(hmod, "UrlCacheRetrieveEntryStream");
    pfn_UrlCacheReadEntryStream     f_read_stm = (pfn_UrlCacheReadEntryStream)(void *)GetProcAddress(hmod, "UrlCacheReadEntryStream");
    pfn_UrlCacheCloseEntryHandle    f_close_h  = (pfn_UrlCacheCloseEntryHandle)(void *)GetProcAddress(hmod, "UrlCacheCloseEntryHandle");
    pfn_UrlCacheFreeEntryInfo       f_free_inf = (pfn_UrlCacheFreeEntryInfo)(void *)GetProcAddress(hmod, "UrlCacheFreeEntryInfo");
    CHECK(f_get_size && f_ret_file && f_ret_stm && f_read_stm && f_close_h && f_free_inf,
          "resolve UrlCache* Win8 exports");
    if (!f_get_size || !f_ret_file || !f_ret_stm || !f_read_stm || !f_close_h || !f_free_inf) return;

    /* 3a. UrlCacheGetGlobalCacheSize RW->RO non-clobber */
    ULONGLONG sz = 0x1122334455667788ULL;
    ULONGLONG lim = 0x8877665544332211ULL;
    CHECK(f_get_size(0, &sz, (ULONGLONG *)ro) == ERROR_INVALID_PARAMETER &&
          sz == 0x1122334455667788ULL,
          "UrlCacheGetGlobalCacheSize RW size + RO limit non-clobber: sz=0x%llx", (unsigned long long)sz);

    CHECK(f_get_size(0, (ULONGLONG *)ro, &lim) == ERROR_INVALID_PARAMETER &&
          lim == 0x8877665544332211ULL,
          "UrlCacheGetGlobalCacheSize RO size + RW limit non-clobber: lim=0x%llx", (unsigned long long)lim);

    char *straddle_u64 = rw + 4096 - 4;
    memcpy(straddle_u64, "\x11\x22\x33\x44", 4);
    lim = 0xAABBCCDDEEFF0011ULL;
    CHECK(f_get_size(0, (ULONGLONG *)straddle_u64, &lim) == ERROR_INVALID_PARAMETER &&
          memcmp(straddle_u64, "\x11\x22\x33\x44", 4) == 0 && lim == 0xAABBCCDDEEFF0011ULL,
          "UrlCacheGetGlobalCacheSize straddling size + RW limit non-clobber");

    errno = EACCES;
    CHECK(f_get_size(0, &sz, &lim) == 0 && lim > 0, "UrlCacheGetGlobalCacheSize valid: sz=%llu lim=%llu",
          (unsigned long long)sz, (unsigned long long)lim);
    CHECK(errno == EACCES, "UrlCacheGetGlobalCacheSize preserved errno=%d", errno);

    /* 3b. Create & commit a regular owned cache entry, check KeepErrno + RetrieveEntryFile/Stream probes + read */
    const WCHAR *url_ok = L"http://h43-test.invalid/regular-cache-entry";
    WCHAR local_ok[MAX_PATH] = {0};
    errno = EACCES;
    CHECK(CreateUrlCacheEntryW(url_ok, 16, L"txt", local_ok, 0) && local_ok[0] != 0,
          "CreateUrlCacheEntryW regular err=%lu", (unsigned long)GetLastError());
    CHECK(errno == EACCES, "CreateUrlCacheEntryW preserved errno=%d", errno);

    const char payload[] = "H43-CACHE-BYTES!";
    HANDLE hf = CreateFileW(local_ok, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open cache file for write");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(hf, payload, (DWORD)(sizeof(payload) - 1), &wr, NULL) && wr == sizeof(payload) - 1, "write cache payload");
        CloseHandle(hf);
    }

    FILETIME ft0 = {0, 0};
    errno = EACCES;
    CHECK(CommitUrlCacheEntryW(url_ok, local_ok, ft0, ft0, NORMAL_CACHE_ENTRY, NULL, 0, L"txt", NULL),
          "CommitUrlCacheEntryW regular err=%lu", (unsigned long)GetLastError());
    CHECK(errno == EACCES, "CommitUrlCacheEntryW preserved errno=%d", errno);

    /* UrlCacheRetrieveEntryFile / Stream: RW out_h + RO info => must NOT zero *out_h */
    HANDLE sent_h = (HANDLE)(uintptr_t)0xDEADBEEFu;
    CHECK(f_ret_file(NULL, url_ok, (Uc2EntryInfo *)ro, &sent_h) == ERROR_INVALID_PARAMETER &&
          sent_h == (HANDLE)(uintptr_t)0xDEADBEEFu,
          "UrlCacheRetrieveEntryFile RO info non-clobber out_h=%p", (void *)sent_h);

    sent_h = (HANDLE)(uintptr_t)0xCAFEBABEu;
    CHECK(f_ret_stm(NULL, url_ok, 0, (Uc2EntryInfo *)ro, &sent_h) == ERROR_INVALID_PARAMETER &&
          sent_h == (HANDLE)(uintptr_t)0xCAFEBABEu,
          "UrlCacheRetrieveEntryStream RO info non-clobber out_h=%p", (void *)sent_h);

    /* Valid RetrieveEntryStream + ReadEntryStream + KeepErrno */
    Uc2EntryInfo info;
    memset(&info, 0, sizeof info);
    HANDLE h_stm = NULL;
    errno = EACCES;
    DWORD rc = f_ret_stm(NULL, url_ok, 0, &info, &h_stm);
    CHECK(rc == 0 && h_stm != NULL, "UrlCacheRetrieveEntryStream regular rc=%lu", (unsigned long)rc);
    CHECK(errno == EACCES, "UrlCacheRetrieveEntryStream preserved errno=%d", errno);
    if (rc == 0 && h_stm) {
        char rbuf[64] = {0};
        DWORD got = 0;
        errno = EACCES;
        CHECK(f_read_stm(h_stm, 0, rbuf, sizeof(rbuf), &got) == 0 &&
              got == sizeof(payload) - 1 && memcmp(rbuf, payload, got) == 0,
              "UrlCacheReadEntryStream regular got=%lu", (unsigned long)got);
        CHECK(errno == EACCES, "UrlCacheReadEntryStream preserved errno=%d", errno);
        f_close_h(h_stm);
        f_free_inf(&info);
    }

    /* 3c. H42-NFI-12: Replace owned cache file with a symlink -> UrlCacheRetrieveEntryStream must refuse (O_NOFOLLOW) */
    const WCHAR *url_sym = L"http://h43-test.invalid/symlink-cache-entry";
    WCHAR local_sym[MAX_PATH] = {0};
    WCHAR tmp_dir[MAX_PATH] = {0}, target_file[MAX_PATH] = {0};
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0 && GetTempFileNameW(tmp_dir, L"h43", 0, target_file) != 0,
          "create symlink target");
    HANDLE ht = CreateFileW(target_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (ht != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(ht, "SECRET", 6, &wr, NULL);
        CloseHandle(ht);
    }

    CHECK(CreateUrlCacheEntryW(url_sym, 6, L"txt", local_sym, 0) && local_sym[0] != 0,
          "CreateUrlCacheEntryW symlink entry");
    HANDLE hs = CreateFileW(local_sym, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hs != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hs, "ORIGIN", 6, &wr, NULL);
        CloseHandle(hs);
    }
    CHECK(CommitUrlCacheEntryW(url_sym, local_sym, ft0, ft0, NORMAL_CACHE_ENTRY, NULL, 0, L"txt", NULL),
          "CommitUrlCacheEntryW symlink entry");

    CHECK(DeleteFileW(local_sym), "delete original owned cache file before symlink swap");
    BOOL sym_ok = CreateSymbolicLinkW(local_sym, target_file, 0);
    if (!sym_ok) {
        /* Try unprivileged flag if needed */
        sym_ok = CreateSymbolicLinkW(local_sym, target_file, 0x2);
    }
    CHECK(sym_ok, "CreateSymbolicLinkW on owned cache file err=%lu", (unsigned long)GetLastError());
    if (sym_ok) {
        memset(&info, 0, sizeof info);
        h_stm = (HANDLE)(uintptr_t)0x12345678u;
        errno = EACCES;
        rc = f_ret_stm(NULL, url_sym, 0, &info, &h_stm);
        CHECK(rc == ERROR_FILE_NOT_FOUND && h_stm == NULL,
              "H42-NFI-12 UrlCacheRetrieveEntryStream rejects symlink rc=%lu h=%p", (unsigned long)rc, (void *)h_stm);
        CHECK(errno == EACCES, "UrlCacheRetrieveEntryStream symlink failure preserved errno=%d", errno);
    }

    errno = EACCES;
    CHECK(DeleteUrlCacheEntryW(url_ok), "DeleteUrlCacheEntryW ok");
    CHECK(errno == EACCES, "DeleteUrlCacheEntryW preserved errno=%d", errno);
    DeleteUrlCacheEntryW(url_sym);
    DeleteFileW(local_sym);
    DeleteFileW(target_file);
}

/* ================================================================== 4. H43-CNS-12 KeepErrno off guest callbacks */
static volatile LONG g_cb_hits = 0;

static void CALLBACK status_cb_sets_errno(HINTERNET hi, DWORD_PTR ctx, DWORD status, void *info, DWORD len)
{
    (void)hi; (void)ctx; (void)status; (void)info; (void)len;
    InterlockedIncrement(&g_cb_hits);
    errno = ENOENT;
}

static void test_keep_errno_not_spanning_callbacks(void)
{
    HINTERNET hi = InternetOpenA("h43-cb", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(hi != NULL, "InternetOpenA for cb");
    if (!hi) return;
    CHECK(InternetSetStatusCallbackA(hi, status_cb_sets_errno) != INTERNET_INVALID_STATUS_CALLBACK,
          "InternetSetStatusCallbackA");

    /* Use a non-zero context on a child handle so WinINet fires HANDLE_CREATED / HANDLE_CLOSING */
    g_cb_hits = 0;
    errno = EACCES;
    HINTERNET hc = InternetConnectA(hi, "127.0.0.1", 80, NULL, NULL,
                                    INTERNET_SERVICE_HTTP, 0, (DWORD_PTR)0x1234u);
    CHECK(hc != NULL, "InternetConnectA for cb");
    if (hc) {
        g_cb_hits = 0;
        errno = EACCES;
        /* Closing handle fires INTERNET_STATUS_HANDLE_CLOSING callback on the current thread;
           KeepErrno must NOT span the callback and undo the callback's errno = ENOENT. */
        CHECK(InternetCloseHandle(hc), "InternetCloseHandle(hc) fires cb");
        CHECK(g_cb_hits > 0, "status callback invoked (%ld)", (long)g_cb_hits);
        CHECK(errno == ENOENT, "KeepErrno did not overwrite callback errno (got %d, want ENOENT=%d)", errno, ENOENT);
    }
    InternetCloseHandle(hi);
}

/* ================================================================== 5. H43-SNI-09 & H42-NFI-07 TerminateThread lock safety */
static volatile LONG g_wininet_iters = 0;

static DWORD WINAPI wininet_hammer_thread(void *arg)
{
    (void)arg;
    HINTERNET hi = InternetOpenA("h43-thr", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    if (!hi) return 1;
    DWORD timeout_ms = 1234;
    for (;;) {
        InternetSetOptionA(hi, INTERNET_OPTION_CONNECT_TIMEOUT, &timeout_ms, sizeof timeout_ms);
        DWORD q = 0, qlen = sizeof q;
        InternetQueryOptionA(hi, INTERNET_OPTION_CONNECT_TIMEOUT, &q, &qlen);
        DWORD sz = 0;
        GetUrlCacheEntryInfoW(L"http://h43-nonexistent.invalid/x", NULL, &sz);
        InterlockedIncrement(&g_wininet_iters);
    }
    return 0;
}

static void test_wininet_terminate_thread_no_deadlock(void)
{
    for (int round = 0; round < 6; round++) {
        g_wininet_iters = 0;
        HANDLE th = CreateThread(NULL, 0, wininet_hammer_thread, NULL, 0, NULL);
        CHECK(th != NULL, "spawn wininet hammer[%d]", round);
        if (!th) break;
        DWORD t0 = GetTickCount();
        while (g_wininet_iters < 20 && GetTickCount() - t0 < 2000) Sleep(1);
        CHECK(TerminateThread(th, 1), "TerminateThread wininet[%d]", round);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "wait wininet[%d]", round);
        CloseHandle(th);

        /* Main thread must acquire g_mu / g_cache_mu without deadlock */
        HINTERNET hi = InternetOpenA("h43-after", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
        CHECK(hi != NULL, "InternetOpenA after TerminateThread[%d]", round);
        if (hi) {
            DWORD q = 0, qlen = sizeof q;
            CHECK(InternetQueryOptionA(hi, INTERNET_OPTION_CONNECT_TIMEOUT, &q, &qlen),
                  "InternetQueryOptionA after TerminateThread[%d]", round);
            InternetCloseHandle(hi);
        }
        DWORD sz = 0;
        GetUrlCacheEntryInfoW(L"http://h43-nonexistent.invalid/after", NULL, &sz);
    }
}

typedef struct {
    HANDLE hq;
    volatile LONG iters;
} HttpHammerArg;

static DWORD WINAPI httpapi_hammer_thread(void *arg)
{
    HttpHammerArg *a = (HttpHammerArg *)arg;
    char body[] = "H43-HTTP-FRAG";
    HTTP_DATA_CHUNK ch;
    memset(&ch, 0, sizeof ch);
    ch.DataChunkType = HttpDataChunkFromMemory;
    ch.FromMemory.pBuffer = body;
    ch.FromMemory.BufferLength = sizeof(body) - 1;
    HTTP_CACHE_POLICY cp = { HttpCachePolicyUserInvalidates, 0 };
    char rbuf[32];
    ULONG got = 0;
    for (;;) {
        HttpAddFragmentToCache(a->hq, L"http://127.0.0.1/h43-hammer", &ch, &cp, NULL);
        HttpReadFragmentFromCache(a->hq, L"http://127.0.0.1/h43-hammer", NULL, rbuf, sizeof rbuf, &got, NULL);
        HttpFlushResponseCache(a->hq, L"http://127.0.0.1/h43-hammer", 0, NULL);
        HTTP_SSL_CLIENT_CERT_INFO cert;
        ULONG cgot = 0;
        HttpReceiveClientCertificate(a->hq, 0x12345678ULL, 0, &cert, sizeof cert, &cgot, NULL);
        InterlockedIncrement(&a->iters);
    }
    return 0;
}

static void test_httpapi_terminate_thread_no_deadlock(void)
{
    HTTPAPI_VERSION ver = HTTPAPI_VERSION_2;
    CHECK(HttpInitialize(ver, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR, "HttpInitialize");
    HANDLE hq = NULL;
    CHECK(HttpCreateRequestQueue(ver, NULL, NULL, 0, &hq) == NO_ERROR && hq != NULL, "HttpCreateRequestQueue");
    if (!hq) {
        HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
        return;
    }

    for (int round = 0; round < 6; round++) {
        HttpHammerArg a = { hq, 0 };
        HANDLE th = CreateThread(NULL, 0, httpapi_hammer_thread, &a, 0, NULL);
        CHECK(th != NULL, "spawn httpapi hammer[%d]", round);
        if (!th) break;
        DWORD t0 = GetTickCount();
        while (a.iters < 20 && GetTickCount() - t0 < 2000) Sleep(1);
        CHECK(TerminateThread(th, 1), "TerminateThread httpapi[%d]", round);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "wait httpapi[%d]", round);
        CloseHandle(th);

        /* Main thread must still cleanly use all 4 H42-NFI-07 endpoints with zero deadlock */
        char body[] = "H43-HTTP-OK";
        HTTP_DATA_CHUNK ch;
        memset(&ch, 0, sizeof ch);
        ch.DataChunkType = HttpDataChunkFromMemory;
        ch.FromMemory.pBuffer = body;
        ch.FromMemory.BufferLength = sizeof(body) - 1;
        HTTP_CACHE_POLICY cp = { HttpCachePolicyUserInvalidates, 0 };
        CHECK(HttpAddFragmentToCache(hq, L"http://127.0.0.1/h43-main", &ch, &cp, NULL) == NO_ERROR,
              "HttpAddFragmentToCache after TerminateThread[%d]", round);
        char rbuf[32] = {0};
        ULONG got = 0;
        CHECK(HttpReadFragmentFromCache(hq, L"http://127.0.0.1/h43-main", NULL, rbuf, sizeof rbuf, &got, NULL) == NO_ERROR &&
              got == sizeof(body) - 1 && memcmp(rbuf, body, got) == 0,
              "HttpReadFragmentFromCache after TerminateThread[%d] got=%lu", round, (unsigned long)got);
        CHECK(HttpFlushResponseCache(hq, L"http://127.0.0.1/h43-main", 0, NULL) == NO_ERROR,
              "HttpFlushResponseCache after TerminateThread[%d]", round);
        HTTP_SSL_CLIENT_CERT_INFO cert;
        ULONG cgot = 0;
        ULONG crc = HttpReceiveClientCertificate(hq, 0x12345678ULL, 0, &cert, sizeof cert, &cgot, NULL);
        CHECK(crc == ERROR_CONNECTION_INVALID || crc == ERROR_INVALID_PARAMETER || crc == ERROR_NOT_FOUND,
              "HttpReceiveClientCertificate after TerminateThread[%d] rc=%lu", round, (unsigned long)crc);
    }

    HttpCloseRequestQueue(hq);
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
}

int main(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    char *rw_ro = alloc_rw_ro_pages();
    CHECK(rw_ro != NULL, "alloc_rw_ro_pages");
    if (rw_ro) {
        test_canonicalize_url_rw_ro(rw_ro);
        test_ftp_get_cwd_rw_ro(rw_ro);
        test_urlcache_probes_symlink_and_errno(rw_ro);
        VirtualFree(rw_ro, 0, MEM_RELEASE);
    }

    test_keep_errno_not_spanning_callbacks();
    test_wininet_terminate_thread_no_deadlock();
    test_httpapi_terminate_thread_no_deadlock();

    WSACleanup();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H43_P1_WININET_HTTP_1440 FAILED: %ld passed, %ld failed\n",
                (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("TEST_H43_P1_WININET_HTTP_1440 OK (%ld checks)\n", (long)g_pass);
    return 0;
}

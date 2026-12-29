/*
 * Regression test for Hunt 45 P1 fixes in unixlib.cpp, httpapi.cpp, and anticheat.cpp:
 *   1. H45-CS-03 (src/unixlib.cpp): tt___wine_dbg_strdup returns < 2 GiB tt_heap_alloc
 *      memory for both its PE-visible ring and "(null)" literal on non-LAA i386 (and frees
 *      per-thread rings cleanly on thread exit).
 *   2. H45-CS-07 (src/unixlib.cpp): tt___wine_dbg_get_channel_flags / tt___wine_dbg_strdup /
 *      tt___wine_dbg_header safely peek/poke live guest memory (no SIGSEGV on NOACCESS/RO),
 *      and NtQueryVirtualMemory Wine classes (1000/1002/1004) preserve guest CRT errno.
 *   3. H45-CS-07 (src/httpapi.cpp):
 *      - RO / RW->RO output handling & rollback in HttpCreateServerSession, HttpCreateUrlGroup,
 *        HttpQuery{ServerSession,UrlGroup,RequestQueue}Property, HttpFindUrlGroupId,
 *        HttpReceiveClientCertificate.
 *      - tt::KeepErrno preserves guest CRT errno across HttpAddUrlToUrlGroup (eventfd/socket/
 *        setsockopt/bind/listen/write), HttpAddFragmentToCache FromFileHandle (fstat/pread),
 *        HttpReceiveHttpRequest sync wait (eventfd/poll/close), and teardown.
 *   4. H45-CS-07 (src/anticheat.cpp): tt::KeepErrno preserves guest CRT errno across
 *      tt_anticheat_launcher (CreateProcessW) and tt_anticheat_bridge (LoadLibraryW).
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <http.h>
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

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING_;

typedef struct {
    unsigned char flags;
    char name[15];
} wine_debug_channel_;

typedef const char *(__cdecl *pfn_wine_dbg_strdup)(const char *);
typedef unsigned char (__cdecl *pfn_wine_dbg_get_channel_flags)(wine_debug_channel_ *);
typedef int (__cdecl *pfn_wine_dbg_header)(int, wine_debug_channel_ *, const char *);
typedef LONG (WINAPI *pfn_NtQueryVirtualMemory)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
typedef ULONG (WINAPI *pfn_HttpFindUrlGroupId)(PCWSTR, HANDLE, HTTP_URL_GROUP_ID *);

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

static DWORD WINAPI dbg_strdup_thread_proc(LPVOID arg)
{
    pfn_wine_dbg_strdup f_strdup = (pfn_wine_dbg_strdup)arg;
    const char *p = f_strdup("h45_worker_thread_ring_test");
    if (!p || strcmp(p, "h45_worker_thread_ring_test") != 0) return 1;
#if defined(_M_IX86) || defined(__i386__)
    if ((uintptr_t)p >= 0x80000000u) return 2;
#endif
    return 0;
}

/* ================================================================== 1. unixlib.cpp */
static void test_unixlib(char *rw_ro, char *noaccess)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandleA(ntdll)");
    if (!hnt) return;

    pfn_wine_dbg_strdup f_strdup = (pfn_wine_dbg_strdup)GetProcAddress(hnt, "__wine_dbg_strdup");
    pfn_wine_dbg_get_channel_flags f_flags = (pfn_wine_dbg_get_channel_flags)GetProcAddress(hnt, "__wine_dbg_get_channel_flags");
    pfn_wine_dbg_header f_header = (pfn_wine_dbg_header)GetProcAddress(hnt, "__wine_dbg_header");
    pfn_NtQueryVirtualMemory f_qvm = (pfn_NtQueryVirtualMemory)GetProcAddress(hnt, "NtQueryVirtualMemory");

    CHECK(f_strdup != NULL, "__wine_dbg_strdup exported");
    CHECK(f_flags != NULL, "__wine_dbg_get_channel_flags exported");
    CHECK(f_header != NULL, "__wine_dbg_header exported");
    CHECK(f_qvm != NULL, "NtQueryVirtualMemory exported");

    if (f_strdup) {
        errno = EACCES;
        const char *pn = f_strdup(NULL);
        CHECK(pn != NULL && strcmp(pn, "(null)") == 0, "__wine_dbg_strdup(NULL) -> %s", pn ? pn : "<NULL>");
        CHECK(errno == EACCES, "__wine_dbg_strdup(NULL) preserved errno=%d", errno);
#if defined(_M_IX86) || defined(__i386__)
        CHECK((uintptr_t)pn < 0x80000000u, "H45-CS-03 i386 (null) < 2 GiB: %p", (const void *)pn);
#endif

        const char *in = "h45_pe_ring_payload_check";
        errno = EACCES;
        const char *ps = f_strdup(in);
        CHECK(ps != NULL && ps != in && strcmp(ps, in) == 0, "__wine_dbg_strdup(str) copy ok");
        CHECK(errno == EACCES, "__wine_dbg_strdup(str) preserved errno=%d", errno);
#if defined(_M_IX86) || defined(__i386__)
        CHECK((uintptr_t)ps < 0x80000000u, "H45-CS-03 i386 ring < 2 GiB: %p", (const void *)ps);
#endif

        /* Faulting pointer must not crash; must return < 2 GiB "(null)" */
        const char *pbad = f_strdup(noaccess);
        CHECK(pbad != NULL && strcmp(pbad, "(null)") == 0, "__wine_dbg_strdup(NOACCESS) -> %s", pbad ? pbad : "<NULL>");
#if defined(_M_IX86) || defined(__i386__)
        CHECK((uintptr_t)pbad < 0x80000000u, "H45-CS-03 i386 bad ptr < 2 GiB: %p", (const void *)pbad);
#endif

        /* Thread exit cleans up per-thread tt_heap_alloc pe_ring via wine_dbg_dtor */
        HANDLE th = CreateThread(NULL, 0, dbg_strdup_thread_proc, (LPVOID)f_strdup, 0, NULL);
        CHECK(th != NULL, "CreateThread for __wine_dbg_strdup dtor");
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "worker thread exited");
            DWORD code = 99;
            GetExitCodeThread(th, &code);
            CHECK(code == 0, "worker thread __wine_dbg_strdup rc=%lu", (unsigned long)code);
            CloseHandle(th);
        }
    }

    if (f_flags) {
        /* RW channel */
        wine_debug_channel_ ch = { 0x80, "h45test" };
        unsigned char fl = f_flags(&ch);
        CHECK((fl & 0x80) == 0 && (ch.flags & 0x80) == 0, "RW channel initialized fl=0x%02x", fl);

        /* RO channel: must not crash trying to write ch->flags */
        wine_debug_channel_ *ch_ro = (wine_debug_channel_ *)(rw_ro + 4096);
        unsigned char fl_ro = f_flags(ch_ro);
        CHECK((fl_ro & 0x80) == 0, "RO channel safe fl=0x%02x", fl_ro);

        /* NOACCESS channel: returns 0 without crashing */
        CHECK(f_flags((wine_debug_channel_ *)noaccess) == 0, "NOACCESS channel returns 0");
    }

    if (f_header) {
        wine_debug_channel_ ch = { 0x02 /* ERR */, "h45hdr" };
        /* Invalid class returns -1 */
        CHECK(f_header(99, &ch, "fn") == -1, "__wine_dbg_header bad cls");
        /* NOACCESS function pointer & NOACCESS channel must not crash */
        int r1 = f_header(1, (wine_debug_channel_ *)noaccess, "fn");
        CHECK(r1 == -1, "__wine_dbg_header NOACCESS ch -> %d", r1);
        /* Disabled channel class (trace=3 when only ERR=1 enabled) -> -1 */
        int r2 = f_header(3, &ch, noaccess);
        CHECK(r2 == -1, "__wine_dbg_header disabled cls -> %d", r2);
    }

    if (f_qvm) {
        /* MemoryWineLoadUnixLib (1000), ByName (1002), Unload (1004) must preserve guest errno */
        UINT64 out[2] = { 0, 0 };
        SIZE_T ret = 0;
        errno = EACCES;
        (void)f_qvm(GetCurrentProcess(), (const void *)GetModuleHandleA(NULL), 1000, &out[0], sizeof(UINT64), &ret);
        CHECK(errno == EACCES, "NtQueryVirtualMemory(1000) preserved errno=%d", errno);

        WCHAR bogus[] = L"h45_nonexistent_unixlib_1440.so";
        UNICODE_STRING_ us;
        us.Length = (USHORT)(wcslen(bogus) * sizeof(WCHAR));
        us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
        us.Buffer = bogus;
        errno = EACCES;
        (void)f_qvm(GetCurrentProcess(), &us, 1002, out, sizeof(out), &ret);
        CHECK(errno == EACCES, "NtQueryVirtualMemory(1002) preserved errno=%d", errno);

        UINT64 fake_id = 0x12345678ULL;
        errno = EACCES;
        (void)f_qvm(GetCurrentProcess(), &fake_id, 1004, NULL, 0, NULL);
        CHECK(errno == EACCES, "NtQueryVirtualMemory(1004) preserved errno=%d", errno);
    }
}

typedef struct {
    HANDLE queue;
    DWORD delay_ms;
} shutdown_ctx_t;

static DWORD WINAPI delayed_shutdown_thread(LPVOID arg)
{
    shutdown_ctx_t *ctx = (shutdown_ctx_t *)arg;
    Sleep(ctx->delay_ms);
    HttpShutdownRequestQueue(ctx->queue);
    return 0;
}

/* ================================================================== 2. httpapi.cpp */
static void test_httpapi(char *rw_ro)
{
    char *rw = rw_ro;
    char *ro = rw_ro + 4096;
    HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;

    ULONG rc = HttpInitialize(v2, HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL);
    CHECK(rc == NO_ERROR, "HttpInitialize v2 rc=%lu", (unsigned long)rc);
    if (rc != NO_ERROR) return;

    /* 2a. HttpCreateServerSession RO & RW->RO straddling output */
    rc = HttpCreateServerSession(v2, (HTTP_SERVER_SESSION_ID *)ro, 0);
    CHECK(rc == ERROR_NOACCESS, "HttpCreateServerSession RO out rc=%lu", (unsigned long)rc);

    memset(rw + 4092, 0xA5, 4);
    rc = HttpCreateServerSession(v2, (HTTP_SERVER_SESSION_ID *)(rw + 4092), 0);
    CHECK(rc == ERROR_NOACCESS && memcmp(rw + 4092, "\xA5\xA5\xA5\xA5", 4) == 0,
          "HttpCreateServerSession RW->RO straddle rc=%lu", (unsigned long)rc);

    HTTP_SERVER_SESSION_ID sid = 0;
    rc = HttpCreateServerSession(v2, &sid, 0);
    CHECK(rc == NO_ERROR && sid != 0, "HttpCreateServerSession valid rc=%lu", (unsigned long)rc);

    /* 2b. HttpCreateUrlGroup RO & RW->RO straddling output */
    rc = HttpCreateUrlGroup(sid, (HTTP_URL_GROUP_ID *)ro, 0);
    CHECK(rc == ERROR_NOACCESS, "HttpCreateUrlGroup RO out rc=%lu", (unsigned long)rc);

    memset(rw + 4092, 0xA5, 4);
    rc = HttpCreateUrlGroup(sid, (HTTP_URL_GROUP_ID *)(rw + 4092), 0);
    CHECK(rc == ERROR_NOACCESS && memcmp(rw + 4092, "\xA5\xA5\xA5\xA5", 4) == 0,
          "HttpCreateUrlGroup RW->RO straddle rc=%lu", (unsigned long)rc);

    HTTP_URL_GROUP_ID gid = 0;
    rc = HttpCreateUrlGroup(sid, &gid, 0);
    CHECK(rc == NO_ERROR && gid != 0, "HttpCreateUrlGroup valid rc=%lu", (unsigned long)rc);

    HANDLE hq = NULL;
    rc = HttpCreateRequestQueue(v2, NULL, NULL, 0, &hq);
    CHECK(rc == NO_ERROR && hq != NULL, "HttpCreateRequestQueue valid rc=%lu", (unsigned long)rc);

    /* 2c. HttpQuery{ServerSession,UrlGroup,RequestQueue}Property RO & RW->RO multi-output checks */
    HTTP_STATE_INFO si;
    ULONG ret_len = 0;

    /* ServerSession */
    memset(&si, 0, sizeof si);
    rc = HttpQueryServerSessionProperty(sid, HttpServerStateProperty, &si, sizeof si, &ret_len);
    CHECK(rc == NO_ERROR && ret_len == sizeof si, "HttpQueryServerSessionProperty valid rc=%lu len=%lu", (unsigned long)rc, (unsigned long)ret_len);

    memset(&si, 0x5A, sizeof si);
    rc = HttpQueryServerSessionProperty(sid, HttpServerStateProperty, &si, sizeof si, (ULONG *)ro);
    CHECK(rc == ERROR_NOACCESS && ((unsigned char *)&si)[0] == 0x5A,
          "HttpQueryServerSessionProperty RO ret_len no-clobber rc=%lu", (unsigned long)rc);

    memset(rw + 4092, 0xA5, 4);
    ret_len = 0xDEADBEEFu;
    rc = HttpQueryServerSessionProperty(sid, HttpServerStateProperty, rw + 4092, sizeof si, &ret_len);
    CHECK(rc == ERROR_NOACCESS && ret_len == 0xDEADBEEFu && memcmp(rw + 4092, "\xA5\xA5\xA5\xA5", 4) == 0,
          "HttpQueryServerSessionProperty RW->RO info no-clobber rc=%lu ret=0x%lx", (unsigned long)rc, (unsigned long)ret_len);

    /* UrlGroup */
    memset(&si, 0, sizeof si);
    ret_len = 0;
    rc = HttpQueryUrlGroupProperty(gid, HttpServerStateProperty, &si, sizeof si, &ret_len);
    CHECK(rc == NO_ERROR && ret_len == sizeof si, "HttpQueryUrlGroupProperty valid rc=%lu len=%lu", (unsigned long)rc, (unsigned long)ret_len);

    memset(&si, 0x5A, sizeof si);
    rc = HttpQueryUrlGroupProperty(gid, HttpServerStateProperty, &si, sizeof si, (ULONG *)ro);
    CHECK(rc == ERROR_NOACCESS && ((unsigned char *)&si)[0] == 0x5A,
          "HttpQueryUrlGroupProperty RO ret_len no-clobber rc=%lu", (unsigned long)rc);

    memset(rw + 4092, 0xA5, 4);
    ret_len = 0xDEADBEEFu;
    rc = HttpQueryUrlGroupProperty(gid, HttpServerStateProperty, rw + 4092, sizeof si, &ret_len);
    CHECK(rc == ERROR_NOACCESS && ret_len == 0xDEADBEEFu && memcmp(rw + 4092, "\xA5\xA5\xA5\xA5", 4) == 0,
          "HttpQueryUrlGroupProperty RW->RO info no-clobber rc=%lu ret=0x%lx", (unsigned long)rc, (unsigned long)ret_len);

    /* RequestQueue */
    memset(&si, 0, sizeof si);
    ret_len = 0;
    rc = HttpQueryRequestQueueProperty(hq, HttpServerStateProperty, &si, sizeof si, 0, &ret_len, NULL);
    CHECK(rc == NO_ERROR && ret_len == sizeof si, "HttpQueryRequestQueueProperty valid rc=%lu len=%lu", (unsigned long)rc, (unsigned long)ret_len);

    memset(&si, 0x5A, sizeof si);
    rc = HttpQueryRequestQueueProperty(hq, HttpServerStateProperty, &si, sizeof si, 0, (ULONG *)ro, NULL);
    CHECK(rc == ERROR_NOACCESS && ((unsigned char *)&si)[0] == 0x5A,
          "HttpQueryRequestQueueProperty RO ret_len no-clobber rc=%lu", (unsigned long)rc);

    memset(rw + 4092, 0xA5, 4);
    ret_len = 0xDEADBEEFu;
    rc = HttpQueryRequestQueueProperty(hq, HttpServerStateProperty, rw + 4092, sizeof si, 0, &ret_len, NULL);
    CHECK(rc == ERROR_NOACCESS && ret_len == 0xDEADBEEFu && memcmp(rw + 4092, "\xA5\xA5\xA5\xA5", 4) == 0,
          "HttpQueryRequestQueueProperty RW->RO info no-clobber rc=%lu ret=0x%lx", (unsigned long)rc, (unsigned long)ret_len);

    /* 2d. HttpReceiveClientCertificate RO bytes_received */
    rc = HttpReceiveClientCertificate(hq, 1, 0, NULL, 0, (ULONG *)ro, NULL);
    CHECK(rc == ERROR_NOACCESS, "HttpReceiveClientCertificate RO bytes_received rc=%lu", (unsigned long)rc);

    /* 2e. Bind queue, add URL (exercises KeepErrno over eventfd/socket/setsockopt/bind/listen/write), test HttpFindUrlGroupId */
    HTTP_BINDING_INFO bi;
    memset(&bi, 0, sizeof bi);
    bi.Flags.Present = 1;
    bi.RequestQueueHandle = hq;
    rc = HttpSetUrlGroupProperty(gid, HttpServerBindingProperty, &bi, sizeof bi);
    CHECK(rc == NO_ERROR, "HttpSetUrlGroupProperty binding rc=%lu", (unsigned long)rc);

    WCHAR url[128];
    unsigned port = 0;
    for (unsigned p = 38100; p < 38200; ++p) {
        swprintf(url, 128, L"http://127.0.0.1:%u/h45test/", p);
        errno = EACCES;
        rc = HttpAddUrlToUrlGroup(gid, url, 0x1122ULL, 0);
        if (rc == NO_ERROR) {
            port = p;
            CHECK(errno == EACCES, "HttpAddUrlToUrlGroup preserved errno=%d", errno);
            break;
        }
        CHECK(errno == EACCES, "HttpAddUrlToUrlGroup retry preserved errno=%d", errno);
    }
    CHECK(port != 0, "bound localhost httpapi test port");

    HMODULE hhttp = GetModuleHandleA("httpapi.dll");
    pfn_HttpFindUrlGroupId f_find_gid = hhttp ? (pfn_HttpFindUrlGroupId)GetProcAddress(hhttp, "HttpFindUrlGroupId") : NULL;
    if (f_find_gid && port) {
        rc = f_find_gid(url, hq, (HTTP_URL_GROUP_ID *)ro);
        CHECK(rc == ERROR_NOACCESS, "HttpFindUrlGroupId RO out rc=%lu", (unsigned long)rc);

        memset(rw + 4092, 0xA5, 4);
        rc = f_find_gid(url, hq, (HTTP_URL_GROUP_ID *)(rw + 4092));
        CHECK(rc == ERROR_NOACCESS && memcmp(rw + 4092, "\xA5\xA5\xA5\xA5", 4) == 0,
              "HttpFindUrlGroupId RW->RO straddle rc=%lu", (unsigned long)rc);

        HTTP_URL_GROUP_ID found_gid = 0;
        rc = f_find_gid(url, hq, &found_gid);
        CHECK(rc == NO_ERROR && found_gid == gid, "HttpFindUrlGroupId valid rc=%lu gid=%llu", (unsigned long)rc, (unsigned long long)found_gid);
    }

    /* 2f. HttpAddFragmentToCache with HttpDataChunkFromFileHandle -> gather_data_chunks (fstat/pread) preserves errno */
    WCHAR tmp_dir[MAX_PATH] = { 0 }, tmp_file[MAX_PATH] = { 0 };
    if (GetTempPathW(MAX_PATH, tmp_dir) > 0 && GetTempFileNameW(tmp_dir, L"h45", 0, tmp_file) != 0) {
        HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW for fragment cache");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "H45_HTTP_FILE_CHUNK_DATA", 24, &wr, NULL);
            HTTP_DATA_CHUNK chunk;
            memset(&chunk, 0, sizeof chunk);
            chunk.DataChunkType = HttpDataChunkFromFileHandle;
            chunk.FromFileHandle.FileHandle = hf;
            chunk.FromFileHandle.ByteRange.StartingOffset.QuadPart = 0;
            chunk.FromFileHandle.ByteRange.Length.QuadPart = 24;
            HTTP_CACHE_POLICY cp = { HttpCachePolicyNocache, 0 };
            errno = EACCES;
            rc = HttpAddFragmentToCache(hq, url, &chunk, &cp, NULL);
            CHECK(rc == NO_ERROR, "HttpAddFragmentToCache FromFileHandle rc=%lu", (unsigned long)rc);
            CHECK(errno == EACCES, "HttpAddFragmentToCache preserved errno=%d", errno);
            CloseHandle(hf);
        }
        DeleteFileW(tmp_file);
    }

    /* 2f2. HttpReadFragmentFromCache RO & RW->RO multi-output no-clobber + valid read */
    {
        char fbuf[64];
        ULONG fread = 0;
        memset(fbuf, 0x5A, sizeof fbuf);
        rc = HttpReadFragmentFromCache(hq, url, NULL, fbuf, sizeof fbuf, (ULONG *)ro, NULL);
        CHECK(rc == ERROR_NOACCESS && (unsigned char)fbuf[0] == 0x5A,
              "HttpReadFragmentFromCache RO bytes_read no-clobber rc=%lu", (unsigned long)rc);

        memset(rw + 4092, 0xA5, 4);
        fread = 0xDEADBEEFu;
        rc = HttpReadFragmentFromCache(hq, url, NULL, rw + 4092, 24, &fread, NULL);
        CHECK(rc == ERROR_NOACCESS && fread == 0xDEADBEEFu && memcmp(rw + 4092, "\xA5\xA5\xA5\xA5", 4) == 0,
              "HttpReadFragmentFromCache RW->RO buf no-clobber rc=%lu fread=0x%lx", (unsigned long)rc, (unsigned long)fread);

        memset(fbuf, 0, sizeof fbuf);
        fread = 0;
        rc = HttpReadFragmentFromCache(hq, url, NULL, fbuf, sizeof fbuf, &fread, NULL);
        CHECK(rc == NO_ERROR && fread == 24 && memcmp(fbuf, "H45_HTTP_FILE_CHUNK_DATA", 24) == 0,
              "HttpReadFragmentFromCache valid rc=%lu fread=%lu", (unsigned long)rc, (unsigned long)fread);
    }

    /* 2f3. HttpQueryServiceConfiguration(UrlAclInfo -> pack_acl) RO & RW->RO no-clobber */
    {
        WCHAR acl_url[128];
        swprintf(acl_url, 128, L"http://127.0.0.1:%u/h45acl_%lu/", port ? port : 38199u, (unsigned long)GetCurrentProcessId());
        WCHAR sddl[] = L"D:(A;;GX;;;WD)";
        HTTP_SERVICE_CONFIG_URLACL_SET aset;
        memset(&aset, 0, sizeof aset);
        aset.KeyDesc.pUrlPrefix = acl_url;
        aset.ParamDesc.pStringSecurityDescriptor = sddl;
        (void)HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &aset, sizeof aset, NULL);
        rc = HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &aset, sizeof aset, NULL);
        CHECK(rc == NO_ERROR, "HttpSetServiceConfiguration UrlAcl rc=%lu", (unsigned long)rc);
        if (rc == NO_ERROR) {
            HTTP_SERVICE_CONFIG_URLACL_QUERY aq;
            memset(&aq, 0, sizeof aq);
            aq.QueryDesc = HttpServiceConfigQueryExact;
            aq.KeyDesc.pUrlPrefix = acl_url;
            BYTE abuf[512];
            ULONG aret = 0;

            memset(abuf, 0x5A, sizeof abuf);
            rc = HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &aq, sizeof aq, abuf, sizeof abuf, (ULONG *)ro, NULL);
            CHECK(rc == ERROR_NOACCESS && abuf[0] == 0x5A,
                  "pack_acl RO ret no-clobber rc=%lu", (unsigned long)rc);

            memset(rw + 4092, 0xA5, 4);
            aret = 0xDEADBEEFu;
            rc = HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &aq, sizeof aq, rw + 4092, 256, &aret, NULL);
            CHECK(rc == ERROR_NOACCESS && aret == 0xDEADBEEFu && memcmp(rw + 4092, "\xA5\xA5\xA5\xA5", 4) == 0,
                  "pack_acl RW->RO out no-clobber rc=%lu aret=0x%lx", (unsigned long)rc, (unsigned long)aret);

            memset(abuf, 0, sizeof abuf);
            aret = 0;
            rc = HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &aq, sizeof aq, abuf, sizeof abuf, &aret, NULL);
            CHECK(rc == NO_ERROR && aret > sizeof(HTTP_SERVICE_CONFIG_URLACL_SET),
                  "pack_acl valid rc=%lu aret=%lu", (unsigned long)rc, (unsigned long)aret);

            (void)HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &aset, sizeof aset, NULL);
        }
    }

    /* 2f4. Loopback chunked request + fast-path I/O + HttpCancelHttpRequest KeepErrno + invalid TE */
    if (port) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_port = htons((unsigned short)port);
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

            /* Valid chunked POST: exercises zero-alloc TE comma scan + fast-path Send/Recv + KeepErrno */
            SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (cs != INVALID_SOCKET && connect(cs, (struct sockaddr *)&sa, sizeof sa) == 0) {
                char req_wire[256];
                int rlen = snprintf(req_wire, sizeof req_wire,
                    "POST /h45test/ HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                    port);
                send(cs, req_wire, rlen, 0);
                BYTE req_buf[4096];
                ULONG got = 0;
                errno = EACCES;
                rc = HttpReceiveHttpRequest(hq, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof req_buf, &got, NULL);
                CHECK(rc == NO_ERROR && got > 0, "loopback chunked HttpReceiveHttpRequest rc=%lu", (unsigned long)rc);
                CHECK(errno == EACCES, "loopback HttpReceiveHttpRequest preserved errno=%d", errno);
                if (rc == NO_ERROR) {
                    PHTTP_REQUEST preq = (PHTTP_REQUEST)req_buf;
                    char bbuf[32] = { 0 };
                    ULONG bgot = 0;
                    errno = EACCES;
                    rc = HttpReceiveRequestEntityBody(hq, preq->RequestId, 0, bbuf, sizeof bbuf, &bgot, NULL);
                    CHECK(rc == NO_ERROR && bgot == 5 && memcmp(bbuf, "hello", 5) == 0,
                          "chunked body rc=%lu bgot=%lu", (unsigned long)rc, (unsigned long)bgot);
                    CHECK(errno == EACCES, "HttpReceiveRequestEntityBody preserved errno=%d", errno);

                    HTTP_RESPONSE resp;
                    memset(&resp, 0, sizeof resp);
                    resp.StatusCode = 200;
                    resp.pReason = "OK";
                    resp.ReasonLength = 2;
                    ULONG sent = 0;
                    errno = EACCES;
                    rc = HttpSendHttpResponse(hq, preq->RequestId, HTTP_SEND_RESPONSE_FLAG_MORE_DATA, &resp, NULL, &sent, NULL, 0, NULL, NULL);
                    CHECK(rc == NO_ERROR && sent > 0, "HttpSendHttpResponse MORE_DATA rc=%lu", (unsigned long)rc);
                    CHECK(errno == EACCES, "HttpSendHttpResponse preserved errno=%d", errno);

                    HTTP_DATA_CHUNK rchunk;
                    memset(&rchunk, 0, sizeof rchunk);
                    rchunk.DataChunkType = HttpDataChunkFromMemory;
                    rchunk.FromMemory.pBuffer = (void *)"world";
                    rchunk.FromMemory.BufferLength = 5;
                    sent = 0;
                    errno = EACCES;
                    rc = HttpSendResponseEntityBody(hq, preq->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, 1, &rchunk, &sent, NULL, 0, NULL, NULL);
                    CHECK(rc == NO_ERROR && sent == 5, "HttpSendResponseEntityBody rc=%lu sent=%lu", (unsigned long)rc, (unsigned long)sent);
                    CHECK(errno == EACCES, "HttpSendResponseEntityBody preserved errno=%d", errno);
                }
                closesocket(cs);
            } else if (cs != INVALID_SOCKET) {
                closesocket(cs);
            }

            /* Cancel active request -> finish_conn_teardown_locked + shutdown preserves errno */
            SOCKET cs2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (cs2 != INVALID_SOCKET && connect(cs2, (struct sockaddr *)&sa, sizeof sa) == 0) {
                char req_wire[256];
                int rlen = snprintf(req_wire, sizeof req_wire,
                    "GET /h45test/cancel HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n", port);
                send(cs2, req_wire, rlen, 0);
                BYTE req_buf[4096];
                ULONG got = 0;
                rc = HttpReceiveHttpRequest(hq, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof req_buf, &got, NULL);
                CHECK(rc == NO_ERROR, "cancel target recv rc=%lu", (unsigned long)rc);
                if (rc == NO_ERROR) {
                    PHTTP_REQUEST preq = (PHTTP_REQUEST)req_buf;
                    errno = EACCES;
                    rc = HttpCancelHttpRequest(hq, preq->RequestId, NULL);
                    CHECK(rc == NO_ERROR, "HttpCancelHttpRequest rc=%lu", (unsigned long)rc);
                    CHECK(errno == EACCES, "HttpCancelHttpRequest (finish_conn_teardown_locked) preserved errno=%d", errno);
                }
                closesocket(cs2);
            } else if (cs2 != INVALID_SOCKET) {
                closesocket(cs2);
            }

            /* Invalid non-final chunked TE ("chunked, gzip") -> 400 Bad Request (zero-alloc comma scan) */
            SOCKET cs3 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (cs3 != INVALID_SOCKET && connect(cs3, (struct sockaddr *)&sa, sizeof sa) == 0) {
                char req_wire[256];
                int rlen = snprintf(req_wire, sizeof req_wire,
                    "POST /h45test/ HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nTransfer-Encoding: chunked, gzip\r\n\r\n", port);
                send(cs3, req_wire, rlen, 0);
                char rbuf[128] = { 0 };
                int rn = recv(cs3, rbuf, sizeof(rbuf) - 1, 0);
                CHECK(rn > 0 && strstr(rbuf, "400") != NULL, "non-final chunked TE -> 400 (got: %.32s)", rbuf);
                closesocket(cs3);
            } else if (cs3 != INVALID_SOCKET) {
                closesocket(cs3);
            }

            WSACleanup();
        }
    }

    /* 2g. Sync HttpReceiveHttpRequest aborted by HttpShutdownRequestQueue -> wait_sync_op_unlock (eventfd/poll/close) preserves errno */
    shutdown_ctx_t sctx = { hq, 30 };
    HANDLE sth = CreateThread(NULL, 0, delayed_shutdown_thread, &sctx, 0, NULL);
    if (sth) {
        BYTE req_buf[4096];
        ULONG got = 0;
        errno = EACCES;
        rc = HttpReceiveHttpRequest(hq, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof req_buf, &got, NULL);
        CHECK(rc == ERROR_OPERATION_ABORTED, "sync HttpReceiveHttpRequest shutdown rc=%lu", (unsigned long)rc);
        CHECK(errno == EACCES, "wait_sync_op_unlock preserved errno=%d", errno);
        WaitForSingleObject(sth, 5000);
        CloseHandle(sth);
    }

    /* Teardown preserves errno */
    errno = EACCES;
    if (port) (void)HttpRemoveUrlFromUrlGroup(gid, url, 0);
    (void)HttpCloseRequestQueue(hq);
    (void)HttpCloseUrlGroup(gid);
    (void)HttpCloseServerSession(sid);
    (void)HttpTerminate(HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL);
    CHECK(errno == EACCES, "httpapi teardown preserved errno=%d", errno);
}

/* ================================================================== 3. anticheat.cpp */
static void test_anticheat_paths(void)
{
    /* Exercise tt_anticheat_launcher (CreateProcessW launching self with --child) */
    WCHAR exe[MAX_PATH] = { 0 };
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    if (n > 0 && n < MAX_PATH) {
        WCHAR cmd[MAX_PATH + 32];
        swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child", exe);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessW child err=%lu", (unsigned long)GetLastError());
        if (ok) {
            DWORD code = 99;
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child exited");
            CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0, "child rc=%lu", (unsigned long)code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* Exercise loader + tt_anticheat_bridge path on dummy EasyAntiCheat_*.dll */
    WCHAR tmp_dir[MAX_PATH] = { 0 }, ac_dir[MAX_PATH] = { 0 }, ac_dll[MAX_PATH] = { 0 };
    if (GetTempPathW(MAX_PATH, tmp_dir) > 0) {
        swprintf(ac_dir, MAX_PATH, L"%lsh45_ac_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(ac_dir, NULL);
#if defined(_M_IX86) || defined(__i386__)
        swprintf(ac_dll, MAX_PATH, L"%ls\\EasyAntiCheat_x86.dll", ac_dir);
#else
        swprintf(ac_dll, MAX_PATH, L"%ls\\EasyAntiCheat_x64.dll", ac_dir);
#endif
        HANDLE hf = CreateFileW(ac_dll, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "NOT_A_PE", 8, &wr, NULL);
            CloseHandle(hf);
            HMODULE hac = LoadLibraryW(ac_dll);
            CHECK(hac == NULL, "invalid PE EasyAntiCheat_*.dll returns NULL");
            if (hac) FreeLibrary(hac);
            DeleteFileW(ac_dll);
        }
        RemoveDirectoryW(ac_dir);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child") == 0)
        return 0;

    char *rw_ro = alloc_rw_ro_pages();
    char *noaccess = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(rw_ro != NULL && noaccess != NULL, "VirtualAlloc test pages");
    if (!rw_ro || !noaccess) return 1;

    test_unixlib(rw_ro, noaccess);
    test_httpapi(rw_ro);
    test_anticheat_paths();

    VirtualFree(rw_ro, 0, MEM_RELEASE);
    VirtualFree(noaccess, 0, MEM_RELEASE);

    if (g_fail == 0) {
        printf("TEST_H45_P1_UNIX_HTTP_AC_1440 OK (%ld checks)\n", (long)g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H45_P1_UNIX_HTTP_AC_1440 FAILED (%ld passed, %ld failed)\n", (long)g_pass, (long)g_fail);
    return 1;
}

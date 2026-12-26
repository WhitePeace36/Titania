/* Wave 962: Deep Audit #5 P0 SEH/C++EH & HTTP/WinHTTP/WinINet hardening. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* WinINet declarations (wininet.h conflicts with winhttp.h in MinGW) */
#define TT_INTERNET_OPEN_TYPE_DIRECT 1
#define TT_INTERNET_SERVICE_HTTP     3
typedef struct {
    DWORD dwStructSize;
    void *Next;
    LPCSTR lpcszHeader;
    DWORD dwHeadersLength, dwHeadersTotal;
    LPVOID lpvBuffer;
    DWORD dwBufferLength, dwBufferTotal, dwOffsetLow, dwOffsetHigh;
} TT_INET_BUFFERSA;
typedef HINTERNET (WINAPI *pfnInternetOpenA)(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
typedef HINTERNET (WINAPI *pfnInternetConnectA)(HINTERNET, LPCSTR, WORD, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
typedef HINTERNET (WINAPI *pfnHttpOpenRequestA)(HINTERNET, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR *, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pfnHttpSendRequestA)(HINTERNET, LPCSTR, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI *pfnHttpSendRequestExA)(HINTERNET, TT_INET_BUFFERSA *, void *, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pfnInternetWriteFile)(HINTERNET, LPCVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI *pfnHttpEndRequestA)(HINTERNET, void *, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pfnInternetReadFile)(HINTERNET, LPVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI *pfnInternetReadFileExA)(HINTERNET, TT_INET_BUFFERSA *, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pfnInternetCloseHandle)(HINTERNET);

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)

/* ================================================================== Finding 1: Growable function tables */
#ifdef _WIN64
typedef DWORD (WINAPI *pfnRtlAddGrowableFunctionTable)(void **, RUNTIME_FUNCTION *, DWORD, DWORD, ULONG_PTR, ULONG_PTR);
typedef void  (WINAPI *pfnRtlGrowFunctionTable)(void *, DWORD);
typedef void  (WINAPI *pfnRtlDeleteGrowableFunctionTable)(void *);

static pfnRtlAddGrowableFunctionTable    g_add_grow;
static pfnRtlGrowFunctionTable           g_grow;
static pfnRtlDeleteGrowableFunctionTable g_del_grow;

typedef struct {
    void *volatile shared_h;
    RUNTIME_FUNCTION rf[4];
    ULONG_PTR base;
    volatile LONG stop;
} GrowStress;

static DWORD WINAPI grow_stress_worker(LPVOID arg)
{
    GrowStress *s = (GrowStress *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        void *h = s->shared_h;
        if (h) {
            g_grow(h, 1);
            g_grow(h, 2);
            g_grow(h, 999); /* > max: must be rejected */
            DWORD64 fb = 0;
            RtlLookupFunctionEntry(s->base + 0x150, &fb, NULL);
            g_del_grow(h);
        }
        g_grow((void *)(ULONG_PTR)0x12345678ULL, 1);
    }
    return 0;
}

static void test_seh_growable(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    g_add_grow = (pfnRtlAddGrowableFunctionTable)(void *)GetProcAddress(nt, "RtlAddGrowableFunctionTable");
    g_grow     = (pfnRtlGrowFunctionTable)(void *)GetProcAddress(nt, "RtlGrowFunctionTable");
    g_del_grow = (pfnRtlDeleteGrowableFunctionTable)(void *)GetProcAddress(nt, "RtlDeleteGrowableFunctionTable");
    CHECK(g_add_grow && g_grow && g_del_grow, "growable exports present");
    if (!g_add_grow || !g_grow || !g_del_grow) return;

    void *noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");

    RUNTIME_FUNCTION rf[2] = { { 0x100, 0x200, 0x300 }, { 0x200, 0x300, 0x320 } };
    ULONG_PTR base = 0x0000012350000000ULL;
    void *gh = NULL;

    /* Bad parameters must fail cleanly */
    CHECK(g_add_grow(NULL, rf, 0, 2, base, base + 0x1000) == 0xC000000Du, "NULL h rejected");
    CHECK(g_add_grow((void **)noaccess, rf, 0, 2, base, base + 0x1000) == 0xC000000Du, "unmapped h rejected");
    CHECK(g_add_grow(&gh, rf, 3, 2, base, base + 0x1000) == 0xC000000Du, "n > max rejected");
    CHECK(g_add_grow(&gh, NULL, 0, 2, base, base + 0x1000) == 0xC000000Du, "NULL table with max > 0 rejected");
    CHECK(g_add_grow(&gh, rf, 0, 2, base + 0x1000, base) == 0xC000000Du, "start >= end rejected");

    /* Valid add, grow, reject n > max, delete, stale grow */
    CHECK(g_add_grow(&gh, rf, 0, 2, base, base + 0x1000) == 0 && gh != NULL, "valid add growable");
    DWORD64 fb = 0;
    CHECK(RtlLookupFunctionEntry(base + 0x150, &fb, NULL) == NULL, "count 0 finds nothing");
    g_grow(gh, 1);
    CHECK(RtlLookupFunctionEntry(base + 0x150, &fb, NULL) == &rf[0] && fb == base, "count 1 finds entry 0");
    CHECK(RtlLookupFunctionEntry(base + 0x250, &fb, NULL) == NULL, "count 1 does not find entry 1");
    g_grow(gh, 3);          /* > max (2): must be ignored */
    g_grow(gh, 0xFFFFFFFFu); /* > max & high bit set: must be ignored */
    CHECK(RtlLookupFunctionEntry(base + 0x250, &fb, NULL) == NULL, "n > max kept count at 1");
    g_grow(gh, 2);
    CHECK(RtlLookupFunctionEntry(base + 0x250, &fb, NULL) == &rf[1], "count 2 finds entry 1");

    /* Bogus & deleted handles must not crash or UAF */
    g_grow((void *)(ULONG_PTR)0xdeadbeefULL, 1);
    g_del_grow(gh);
    g_grow(gh, 1);
    g_del_grow(gh);
    CHECK(RtlLookupFunctionEntry(base + 0x150, &fb, NULL) == NULL, "deleted table not found");

    /* Concurrent add/grow/lookup/delete stress */
    GrowStress gs;
    memset(&gs, 0, sizeof gs);
    gs.base = 0x0000012360000000ULL;
    gs.rf[0].BeginAddress = 0x100; gs.rf[0].EndAddress = 0x200; gs.rf[0].UnwindData = 0;
    gs.rf[1].BeginAddress = 0x200; gs.rf[1].EndAddress = 0x300; gs.rf[1].UnwindData = 0;
    HANDLE ths[3];
    for (int i = 0; i < 3; i++) ths[i] = CreateThread(NULL, 0, grow_stress_worker, &gs, 0, NULL);
    for (int iter = 0; iter < 200; iter++) {
        void *h = NULL;
        if (g_add_grow(&h, gs.rf, 0, 2, gs.base, gs.base + 0x1000) == 0 && h) {
            gs.shared_h = h;
            g_grow(h, 1);
            g_grow(h, 2);
            g_del_grow(h);
            gs.shared_h = NULL;
        }
    }
    InterlockedExchange(&gs.stop, 1);
    WaitForMultipleObjects(3, ths, TRUE, 5000);
    for (int i = 0; i < 3; i++) CloseHandle(ths[i]);
    VirtualFree(noaccess, 0, MEM_RELEASE);
}

/* ================================================================== Finding 2: __CxxFrameHandler3/4 safety */
typedef struct {
    DWORD magic, unwind_count, unwind_table, tryblock_count, tryblock, ipmap_count, ipmap;
    int unwind_help;
    DWORD expect_list, flags;
} FH3Descr;
typedef struct { int prev; DWORD handler; } FH3Unwind;
typedef struct { DWORD ip; int state; } FH3IpMap;

typedef EXCEPTION_DISPOSITION (__cdecl *pfnCxxFH)(EXCEPTION_RECORD *, ULONG64, CONTEXT *, DISPATCHER_CONTEXT *);

static int run_fh3_cycle_child(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    pfnCxxFH fh3 = crt ? (pfnCxxFH)(void *)GetProcAddress(crt, "__CxxFrameHandler3") : NULL;
    if (!fh3) return 2;
    BYTE *img = (BYTE *)VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img) return 3;
    DWORD hdata_rva = 0x100;
    FH3Descr *d = (FH3Descr *)(img + 0x100);
    d->magic = 0x19930522;
    d->unwind_count = 2;
    d->unwind_table = 0x200;
    d->ipmap_count = 1;
    d->ipmap = 0x300;
    d->unwind_help = 0;
    FH3Unwind *uw = (FH3Unwind *)(img + 0x200);
    uw[0].prev = 1; uw[0].handler = 0; /* cycle: 0 -> 1 -> 0 */
    uw[1].prev = 0; uw[1].handler = 0;
    FH3IpMap *ipm = (FH3IpMap *)(img + 0x300);
    ipm[0].ip = 0x10; ipm[0].state = 1;

    int frame_buf[4] = { -2, -1, 0, 0 };
    EXCEPTION_RECORD rec;
    memset(&rec, 0, sizeof rec);
    rec.ExceptionCode = 0xE06D7363;
    rec.ExceptionFlags = 2 /* EXCEPTION_UNWINDING */;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    DISPATCHER_CONTEXT dc;
    memset(&dc, 0, sizeof dc);
    dc.ControlPc = (ULONG64)(img + 0x20);
    dc.ImageBase = (ULONG64)img;
    dc.HandlerData = &hdata_rva;
    fh3(&rec, (ULONG64)frame_buf, &ctx, &dc);
    return 0; /* should have terminated before returning */
}

static int run_fh4_cycle_child(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    pfnCxxFH fh4 = crt ? (pfnCxxFH)(void *)GetProcAddress(crt, "__CxxFrameHandler4") : NULL;
    if (!fh4) return 2;
    BYTE *img = (BYTE *)VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img) return 3;
    DWORD hdata_rva = 0x100;
    /* descr4 header: F4_UNWIND_MAP (0x08), unwind_map = 0x200, ip_map = 0x300 */
    img[0x100] = 0x08;
    *(DWORD *)(img + 0x101) = 0x200;
    *(DWORD *)(img + 0x105) = 0x300;
    /* unwind map at 0x200: count = 1 (encoded 1<<1 = 2), entry 0: raw = 0 (delta = 0 -> u.prev == cur!) */
    img[0x200] = 0x02;
    img[0x201] = 0x00;
    /* ip map at 0x300: count = 1 (encoded 2), entry 0: delta_ip = 0 (0), state+1 = 1 (encoded 2 -> state 0) */
    img[0x300] = 0x02;
    img[0x301] = 0x00;
    img[0x302] = 0x02;

    RUNTIME_FUNCTION fn = { 0x10, 0x80, 0 };
    EXCEPTION_RECORD rec;
    memset(&rec, 0, sizeof rec);
    rec.ExceptionCode = 0xE06D7363;
    rec.ExceptionFlags = 2 /* EXCEPTION_UNWINDING */;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    DISPATCHER_CONTEXT dc;
    memset(&dc, 0, sizeof dc);
    dc.ControlPc = (ULONG64)(img + 0x20);
    dc.ImageBase = (ULONG64)img;
    dc.FunctionEntry = &fn;
    dc.HandlerData = &hdata_rva;
    ULONG64 frame_buf[4] = { 0 };
    fh4(&rec, (ULONG64)frame_buf, &ctx, &dc);
    return 0; /* should have terminated before returning */
}

static void test_cxx_eh_hardening(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    pfnCxxFH fh3 = crt ? (pfnCxxFH)(void *)GetProcAddress(crt, "__CxxFrameHandler3") : NULL;
    pfnCxxFH fh4 = crt ? (pfnCxxFH)(void *)GetProcAddress(crt, "__CxxFrameHandler4") : NULL;
    CHECK(fh3 && fh4, "msvcrt __CxxFrameHandler3/4 present");
    if (!fh3 || !fh4) return;

    /* 2-page region: page 0 RW, page 1 PAGE_NOACCESS -> test truncated/OOB RVA probing */
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 2 pages");
    DWORD oldp = 0;
    CHECK(VirtualProtect(mem + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "protect guard page");

    EXCEPTION_RECORD rec;
    memset(&rec, 0, sizeof rec);
    int dummy_obj = 42;
    rec.ExceptionCode = 0xE06D7363;
    rec.NumberParameters = 4;
    rec.ExceptionInformation[0] = 0x19930520;
    rec.ExceptionInformation[1] = (ULONG_PTR)&dummy_obj;
    rec.ExceptionInformation[2] = (ULONG_PTR)(mem + 0x1000); /* unmapped cxx_exception_type */
    rec.ExceptionInformation[3] = (ULONG_PTR)mem;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    DISPATCHER_CONTEXT dc;
    memset(&dc, 0, sizeof dc);
    ULONG64 frame_buf[4] = { 0 };

    /* Corrupt HandlerData pointer -> must return ExceptionContinueSearch without SIGSEGV */
    dc.ImageBase = (ULONG64)mem;
    dc.ControlPc = (ULONG64)(mem + 0x20);
    dc.HandlerData = mem + 0x1000;
    CHECK(fh3(&rec, (ULONG64)frame_buf, &ctx, &dc) == ExceptionContinueSearch, "FH3 unmapped HandlerData");
    CHECK(fh4(&rec, (ULONG64)frame_buf, &ctx, &dc) == ExceptionContinueSearch, "FH4 unmapped HandlerData");

    /* FH3 descriptor pointing ipmap/tryblock into PAGE_NOACCESS */
    DWORD hdata_rva = 0x100;
    FH3Descr *d = (FH3Descr *)(mem + 0x100);
    memset(d, 0, sizeof *d);
    d->magic = 0x19930522;
    d->ipmap_count = 4;
    d->ipmap = 0x1000;
    d->tryblock_count = 2;
    d->tryblock = 0x1000;
    dc.HandlerData = &hdata_rva;
    CHECK(fh3(&rec, (ULONG64)frame_buf, &ctx, &dc) == ExceptionContinueSearch, "FH3 unmapped ipmap/tryblock");

    /* FH4 descriptor with unwind_map / ip_map pointing into PAGE_NOACCESS */
    mem[0x200] = 0x08 | 0x10;
    *(DWORD *)(mem + 0x201) = 0x1000;
    *(DWORD *)(mem + 0x205) = 0x1000;
    *(DWORD *)(mem + 0x209) = 0x1000;
    hdata_rva = 0x200;
    RUNTIME_FUNCTION fn = { 0x10, 0x80, 0 };
    dc.FunctionEntry = &fn;
    CHECK(fh4(&rec, (ULONG64)frame_buf, &ctx, &dc) == ExceptionContinueSearch, "FH4 unmapped sub-tables");

    VirtualFree(mem, 0, MEM_RELEASE);

    /* Spawn child processes to verify cyclic FH3 and zero-delta FH4 unwind maps terminate promptly (no infinite loop) */
    char exe[MAX_PATH];
    DWORD elen = GetModuleFileNameA(NULL, exe, sizeof exe);
    CHECK(elen > 0 && elen < sizeof exe, "GetModuleFileNameA");
    const char *modes[2] = { "--fh3-cycle", "--fh4-cycle" };
    for (int i = 0; i < 2; i++) {
        char cmd[MAX_PATH + 32];
        snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, modes[i]);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "spawn %s child", modes[i]);
        if (ok) {
            DWORD w = WaitForSingleObject(pi.hProcess, 3000);
            DWORD code = 0;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(w == WAIT_OBJECT_0 && code != 0, "%s terminated cleanly (wait=%lu code=%lu)", modes[i], w, code);
            if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}
#endif

/* ================================================================== Loopback HTTP test server */
typedef struct {
    SOCKET listen_fd;
    WORD port;
    volatile LONG stop;
} HttpSrv;

static void send_all(SOCKET s, const char *p, size_t n)
{
    while (n > 0) {
        int w = send(s, p, (int)(n > 65536 ? 65536 : n), 0);
        if (w <= 0) break;
        p += w; n -= (size_t)w;
    }
}

static DWORD WINAPI http_srv_thread(LPVOID arg)
{
    HttpSrv *srv = (HttpSrv *)arg;
    while (!InterlockedCompareExchange(&srv->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(srv->listen_fd, &rfds);
        struct timeval tv = { 0, 100000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(srv->listen_fd, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        DWORD rto = 1000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
        char req[4096];
        int n = recv(c, req, sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = 0;
            if (strstr(req, "GET /ok ")) {
                const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world";
                send_all(c, resp, strlen(resp));
            } else if (strstr(req, "POST /post ")) {
                const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                send_all(c, resp, strlen(resp));
            } else if (strstr(req, "GET /pac-bomb ")) {
                /* Exponential .replace bomb: 16x expansion per line, 12 lines -> 16^12 bytes without cap */
                const char *pac =
                    "function FindProxyForURL(url, host) {\n"
                    "  host = host.replace(/a/g, 'aaaaaaaaaaaaaaaa');\n"
                    "  host = host.replace(/a/g, 'aaaaaaaaaaaaaaaa');\n"
                    "  host = host.replace(/a/g, 'aaaaaaaaaaaaaaaa');\n"
                    "  host = host.replace(/a/g, 'aaaaaaaaaaaaaaaa');\n"
                    "  host = host.replace(/a/g, 'aaaaaaaaaaaaaaaa');\n"
                    "  host = host.replace(/a/g, 'aaaaaaaaaaaaaaaa');\n"
                    "  host = host.replace(/a/g, 'aaaaaaaaaaaaaaaa');\n"
                    "  host = host.replace(/a/g, 'aaaaaaaaaaaaaaaa');\n"
                    "  return 'PROXY ' + host + ':8080';\n"
                    "}\n";
                char hdr[256];
                int hl = snprintf(hdr, sizeof hdr,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
                    (unsigned)strlen(pac));
                send_all(c, hdr, (size_t)hl);
                send_all(c, pac, strlen(pac));
            } else if (strstr(req, "GET /hdr-bomb ")) {
                const char *st = "HTTP/1.1 200 OK\r\n";
                send_all(c, st, strlen(st));
                char line[256];
                for (int i = 0; i < 4500; i++) {
                    int ll = snprintf(line, sizeof line, "X-H-%04d: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n", i);
                    send_all(c, line, (size_t)ll);
                }
                const char *end = "Content-Length: 2\r\nConnection: close\r\n\r\nok";
                send_all(c, end, strlen(end));
            } else if (strstr(req, "GET /hdr-medium ")) {
                const char *st = "HTTP/1.1 200 OK\r\n";
                send_all(c, st, strlen(st));
                char line[128];
                for (int i = 0; i < 32; i++) {
                    int ll = snprintf(line, sizeof line, "X-M-%02d: 0123456789abcdef0123456789abcdef0123456789abcdef\r\n", i);
                    send_all(c, line, (size_t)ll);
                }
                const char *end = "Content-Length: 2\r\nConnection: close\r\n\r\nok";
                send_all(c, end, strlen(end));
            } else {
                const char *resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send_all(c, resp, strlen(resp));
            }
        }
        closesocket(c);
    }
    return 0;
}

typedef struct { HINTERNET req; } SendRace;
static DWORD WINAPI send_race_worker(LPVOID arg)
{
    SendRace *sr = (SendRace *)arg;
    for (int i = 0; i < 10; i++) {
        WinHttpSendRequest(sr->req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, (LPVOID)"abc", 3, 3, 0);
    }
    return 0;
}

static void test_http_hardening(WORD port)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    void *readonly = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(noaccess && readonly, "guard pages allocated");

    /* ---- Finding 3a: WinHTTP bad pointers, NULL+n>0, upload cap, no deadlock on close ---- */
    HINTERNET ses = WinHttpOpen(L"Wave962/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen");
    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", port, 0);
    CHECK(con != NULL, "WinHttpConnect");

    /* Bad pointers on WinHttpSendRequest */
    HINTERNET req = WinHttpOpenRequest(con, L"POST", L"/post", NULL, NULL, NULL, 0);
    CHECK(req != NULL, "WinHttpOpenRequest POST");
    CHECK(!WinHttpSendRequest(req, NULL, 0, NULL, 16, 16, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpSendRequest NULL opt with optlen>0 -> %lu", GetLastError());
    CHECK(!WinHttpSendRequest(req, NULL, 0, noaccess, 16, 16, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpSendRequest unmapped opt -> %lu", GetLastError());
    CHECK(!WinHttpSendRequest(req, (LPCWSTR)noaccess, 8, NULL, 0, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpSendRequest unmapped headers -> %lu", GetLastError());
    CHECK(!WinHttpSendRequest(req, NULL, 0, readonly, 300u * 1024u * 1024u, 300u * 1024u * 1024u, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpSendRequest 300MiB unmapped tail -> %lu", GetLastError());

    /* Valid send followed by bad WinHttpWriteData calls */
    CHECK(WinHttpSendRequest(req, NULL, 0, (LPVOID)"hi", 2, 4, 0), "WinHttpSendRequest valid POST");
    DWORD written = 0;
    CHECK(!WinHttpWriteData(req, NULL, 2, &written) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpWriteData NULL buf n>0 -> %lu", GetLastError());
    CHECK(!WinHttpWriteData(req, noaccess, 2, &written) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpWriteData unmapped buf -> %lu", GetLastError());
    CHECK(!WinHttpWriteData(req, "ok", 2, (DWORD *)noaccess) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpWriteData unmapped written -> %lu", GetLastError());
    CHECK(!WinHttpWriteData(req, readonly, 300u * 1024u * 1024u, &written) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpWriteData 300MiB unmapped tail -> %lu", GetLastError());
    CHECK(WinHttpWriteData(req, "!!", 2, &written) && written == 2, "WinHttpWriteData valid finish");
    CHECK(WinHttpReceiveResponse(req, NULL), "WinHttpReceiveResponse POST");
    WinHttpCloseHandle(req);

    /* Bad pointers on WinHttpReadData, then valid read on SAME handle (proves r->mu not deadlocked!) */
    req = WinHttpOpenRequest(con, L"GET", L"/ok", NULL, NULL, NULL, 0);
    CHECK(req && WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(req, NULL), "WinHTTP GET /ok");
    DWORD got = 0;
    CHECK(!WinHttpReadData(req, NULL, 16, &got) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpReadData NULL buf n>0 -> %lu", GetLastError());
    CHECK(!WinHttpReadData(req, noaccess, 16, &got) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpReadData unmapped buf -> %lu", GetLastError());
    CHECK(!WinHttpReadData(req, readonly, 16, &got) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpReadData readonly buf -> %lu", GetLastError());
    CHECK(!WinHttpReadData(req, &got, 4, (DWORD *)noaccess) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpReadData unmapped got -> %lu", GetLastError());
    char buf[32];
    memset(buf, 0, sizeof buf);
    CHECK(WinHttpReadData(req, buf, sizeof(buf) - 1, &got) && got == 11 && strcmp(buf, "hello world") == 0,
          "WinHttpReadData valid after bad calls (got=%lu '%s')", got, buf);
    WinHttpCloseHandle(req);

    /* Concurrent WinHttpSendRequest serialization on the same handle */
    req = WinHttpOpenRequest(con, L"POST", L"/post", NULL, NULL, NULL, 0);
    if (req) {
        SendRace sr = { req };
        HANDLE t1 = CreateThread(NULL, 0, send_race_worker, &sr, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, send_race_worker, &sr, 0, NULL);
        WaitForSingleObject(t1, 10000);
        WaitForSingleObject(t2, 10000);
        CloseHandle(t1);
        CloseHandle(t2);
        WinHttpCloseHandle(req);
    }

    /* ---- Finding 4: PAC exponential .replace() memory bomb ---- */
    {
        WCHAR pac_url[128];
        swprintf(pac_url, 128, L"http://127.0.0.1:%u/pac-bomb", (unsigned)port);
        WINHTTP_AUTOPROXY_OPTIONS ao;
        memset(&ao, 0, sizeof ao);
        ao.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL;
        ao.lpszAutoConfigUrl = pac_url;
        WINHTTP_PROXY_INFO pi;
        memset(&pi, 0, sizeof pi);
        BOOL ok = WinHttpGetProxyForUrl(ses, L"http://aaaaaaaa.example.com/path", &ao, &pi);
        CHECK(!ok, "PAC exponential replace bomb returned FALSE cleanly (no OOM/abort)");
        if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
        if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);
    }

    /* ---- Finding 5: on_header unbounded header accumulation + max_resp_hdr wiring ---- */
    {
        HINTERNET rb = WinHttpOpenRequest(con, L"GET", L"/hdr-bomb", NULL, NULL, NULL, 0);
        CHECK(rb && WinHttpSendRequest(rb, NULL, 0, NULL, 0, 0, 0), "hdr-bomb send");
        CHECK(!WinHttpReceiveResponse(rb, NULL), "hdr-bomb aborted cleanly by on_header cap");
        WinHttpCloseHandle(rb);

        /* Wire WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE (91): 512 rejects /hdr-medium (~2 KiB), 65536 accepts */
        HINTERNET rm1 = WinHttpOpenRequest(con, L"GET", L"/hdr-medium", NULL, NULL, NULL, 0);
        DWORD small_cap = 512;
        CHECK(WinHttpSetOption(rm1, WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, &small_cap, sizeof small_cap), "set small max_resp_hdr");
        CHECK(WinHttpSendRequest(rm1, NULL, 0, NULL, 0, 0, 0), "hdr-medium small cap send");
        CHECK(!WinHttpReceiveResponse(rm1, NULL), "hdr-medium rejected with 512-byte max_resp_hdr");
        WinHttpCloseHandle(rm1);

        HINTERNET rm2 = WinHttpOpenRequest(con, L"GET", L"/hdr-medium", NULL, NULL, NULL, 0);
        DWORD big_cap = 65536;
        CHECK(WinHttpSetOption(rm2, WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, &big_cap, sizeof big_cap), "set 64KiB max_resp_hdr");
        CHECK(WinHttpSendRequest(rm2, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(rm2, NULL), "hdr-medium accepted with 64KiB max_resp_hdr");
        WinHttpCloseHandle(rm2);
    }

    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);

    /* ---- Finding 3b: WinINet bad pointers, NULL+n>0, upload cap, no deadlock on close ---- */
    HMODULE wi = LoadLibraryA("wininet.dll");
    CHECK(wi != NULL, "LoadLibraryA wininet.dll");
    if (wi) {
        pfnInternetOpenA       pInternetOpenA       = (pfnInternetOpenA)(void *)GetProcAddress(wi, "InternetOpenA");
        pfnInternetConnectA    pInternetConnectA    = (pfnInternetConnectA)(void *)GetProcAddress(wi, "InternetConnectA");
        pfnHttpOpenRequestA    pHttpOpenRequestA    = (pfnHttpOpenRequestA)(void *)GetProcAddress(wi, "HttpOpenRequestA");
        pfnHttpSendRequestA    pHttpSendRequestA    = (pfnHttpSendRequestA)(void *)GetProcAddress(wi, "HttpSendRequestA");
        pfnHttpSendRequestExA  pHttpSendRequestExA  = (pfnHttpSendRequestExA)(void *)GetProcAddress(wi, "HttpSendRequestExA");
        pfnInternetWriteFile   pInternetWriteFile   = (pfnInternetWriteFile)(void *)GetProcAddress(wi, "InternetWriteFile");
        pfnHttpEndRequestA     pHttpEndRequestA     = (pfnHttpEndRequestA)(void *)GetProcAddress(wi, "HttpEndRequestA");
        pfnInternetReadFile    pInternetReadFile    = (pfnInternetReadFile)(void *)GetProcAddress(wi, "InternetReadFile");
        pfnInternetReadFileExA pInternetReadFileExA = (pfnInternetReadFileExA)(void *)GetProcAddress(wi, "InternetReadFileExA");
        pfnInternetCloseHandle pInternetCloseHandle = (pfnInternetCloseHandle)(void *)GetProcAddress(wi, "InternetCloseHandle");
        CHECK(pInternetOpenA && pInternetConnectA && pHttpOpenRequestA && pHttpSendRequestA &&
              pHttpSendRequestExA && pInternetWriteFile && pHttpEndRequestA &&
              pInternetReadFile && pInternetReadFileExA && pInternetCloseHandle, "wininet exports");

        HINTERNET ises = pInternetOpenA("Wave962/1.0", TT_INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
        CHECK(ises != NULL, "InternetOpenA");
        HINTERNET icon = pInternetConnectA(ises, "127.0.0.1", port, NULL, NULL, TT_INTERNET_SERVICE_HTTP, 0, 0);
        CHECK(icon != NULL, "InternetConnectA");

        HINTERNET ireq = pHttpOpenRequestA(icon, "POST", "/post", NULL, NULL, NULL, 0, 0);
        CHECK(ireq != NULL, "HttpOpenRequestA POST");
        CHECK(!pHttpSendRequestA(ireq, NULL, 0, NULL, 16) && GetLastError() == ERROR_INVALID_PARAMETER,
              "HttpSendRequestA NULL opt n>0 -> %lu", GetLastError());
        CHECK(!pHttpSendRequestA(ireq, NULL, 0, noaccess, 16) && GetLastError() == ERROR_INVALID_PARAMETER,
              "HttpSendRequestA unmapped opt -> %lu", GetLastError());
        CHECK(!pHttpSendRequestExA(ireq, (TT_INET_BUFFERSA *)noaccess, NULL, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "HttpSendRequestExA unmapped in -> %lu", GetLastError());

        TT_INET_BUFFERSA ib;
        memset(&ib, 0, sizeof ib);
        ib.dwStructSize = sizeof ib;
        ib.lpvBuffer = NULL; ib.dwBufferLength = 16; ib.dwBufferTotal = 16;
        CHECK(!pHttpSendRequestExA(ireq, &ib, NULL, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "HttpSendRequestExA NULL lpvBuffer len>0 -> %lu", GetLastError());
        ib.lpvBuffer = noaccess; ib.dwBufferLength = 16; ib.dwBufferTotal = 16;
        CHECK(!pHttpSendRequestExA(ireq, &ib, NULL, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "HttpSendRequestExA unmapped lpvBuffer -> %lu", GetLastError());
        ib.lpvBuffer = NULL; ib.dwBufferLength = 0; ib.dwBufferTotal = 0;
        ib.lpcszHeader = (LPCSTR)noaccess; ib.dwHeadersLength = 8;
        CHECK(!pHttpSendRequestExA(ireq, &ib, NULL, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "HttpSendRequestExA unmapped header -> %lu", GetLastError());

        /* InternetWriteFile upload cap */
        memset(&ib, 0, sizeof ib);
        ib.dwStructSize = sizeof ib;
        ib.dwBufferTotal = 4;
        CHECK(pHttpSendRequestExA(ireq, &ib, NULL, 0, 0), "HttpSendRequestExA valid");
        CHECK(!pInternetWriteFile(ireq, readonly, 300u * 1024u * 1024u, &written) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetWriteFile 300MiB unmapped tail -> %lu", GetLastError());
        CHECK(pInternetWriteFile(ireq, "test", 4, &written) && written == 4, "InternetWriteFile valid");
        CHECK(pHttpEndRequestA(ireq, NULL, 0, 0), "HttpEndRequestA valid");
        pInternetCloseHandle(ireq);

        /* InternetReadFileExA/W & InternetReadFile bad buffers, then valid read on SAME handle */
        ireq = pHttpOpenRequestA(icon, "GET", "/ok", NULL, NULL, NULL, 0, 0);
        CHECK(ireq && pHttpSendRequestA(ireq, NULL, 0, NULL, 0), "WinINet GET /ok");

        memset(&ib, 0, sizeof ib);
        ib.dwStructSize = sizeof ib;
        ib.lpvBuffer = NULL; ib.dwBufferLength = 16;
        CHECK(!pInternetReadFileExA(ireq, &ib, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetReadFileExA NULL lpvBuffer len>0 -> %lu", GetLastError());
        ib.lpvBuffer = noaccess; ib.dwBufferLength = 16;
        CHECK(!pInternetReadFileExA(ireq, &ib, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetReadFileExA unmapped lpvBuffer -> %lu", GetLastError());
        ib.lpvBuffer = readonly; ib.dwBufferLength = 16;
        CHECK(!pInternetReadFileExA(ireq, &ib, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetReadFileExA readonly lpvBuffer -> %lu", GetLastError());
        CHECK(!pInternetReadFile(ireq, readonly, 16, &got) && GetLastError() == ERROR_INVALID_PARAMETER,
              "InternetReadFile readonly buf -> %lu", GetLastError());

        memset(buf, 0, sizeof buf);
        ib.lpvBuffer = buf; ib.dwBufferLength = sizeof(buf) - 1;
        CHECK(pInternetReadFileExA(ireq, &ib, 0, 0) && ib.dwBufferLength == 11 && strcmp(buf, "hello world") == 0,
              "InternetReadFileExA valid after bad calls (len=%lu '%s')", ib.dwBufferLength, buf);
        pInternetCloseHandle(ireq);
        pInternetCloseHandle(icon);
        pInternetCloseHandle(ises);
    }

    VirtualFree(noaccess, 0, MEM_RELEASE);
    VirtualFree(readonly, 0, MEM_RELEASE);
}

int main(int argc, char **argv)
{
#ifdef _WIN64
    if (argc > 1 && strcmp(argv[1], "--fh3-cycle") == 0) return run_fh3_cycle_child();
    if (argc > 1 && strcmp(argv[1], "--fh4-cycle") == 0) return run_fh4_cycle_child();
    test_seh_growable();
    test_cxx_eh_hardening();
#else
    (void)argc; (void)argv;
#endif

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
    HttpSrv srv;
    memset(&srv, 0, sizeof srv);
    srv.listen_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv.listen_fd != INVALID_SOCKET, "socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(srv.listen_fd, (struct sockaddr *)&sa, sizeof sa) == 0, "bind");
    int slen = sizeof sa;
    CHECK(getsockname(srv.listen_fd, (struct sockaddr *)&sa, &slen) == 0, "getsockname");
    srv.port = ntohs(sa.sin_port);
    CHECK(listen(srv.listen_fd, 16) == 0, "listen");

    HANDLE sthr = CreateThread(NULL, 0, http_srv_thread, &srv, 0, NULL);
    test_http_hardening(srv.port);
    InterlockedExchange(&srv.stop, 1);
    closesocket(srv.listen_fd);
    WaitForSingleObject(sthr, 5000);
    CloseHandle(sthr);
    WSACleanup();

    if (fails) {
        fprintf(stderr, "WAVE_962 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_962 OK\n");
    return 0;
}

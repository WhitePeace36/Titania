/*
 * Regression tests for Hunt-10 Wave 2C (Winsock / HTTP / MF Sinks):
 *   H10W-4:  ws2_32_sock select() & WSAPoll() cap huge fd_count/nfds -> WSAENOBUFS (no bad_alloc terminate)
 *   H10W-5:  http.cpp tt_ws_send_all() & tt_ws_recv_some() bounce caller buffers off c->io
 *   H10W-9:  ws2_32_ws1 & ws2_32_sock probe guest pointers in __WSAFDIsSet, WSALookupServiceBeginW/A,
 *            rnr_begin, WSANSPIoctl, WSAEnumNameSpaceProvidersW/A, NSPStartup/nsp_*, class_name/class_info
 *   H10W-10: ws2_32_ws1 WSApSetPostRoutine post_thread_main wraps guest callback in tt::AppCall
 *   H10W-12: http.cpp transfer_one() snapshots trace/websocket fields before r->done=true & unlock
 *   H10M-3:  mfsinks.cpp Sink::presenter() UnwindUndo (ExitThread & TerminateThread) prevents Shutdown() deadlock
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <ole2.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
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

/* =========================================================================
 * H10W-4: select() & WSAPoll() cap huge fd_count / nfds -> WSAENOBUFS
 * ========================================================================= */
static void test_h10w4_select_poll_caps(void)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(s != INVALID_SOCKET, "H10W-4 socket() failed: %d", WSAGetLastError());
    if (s == INVALID_SOCKET) return;

    const unsigned huge_n = (1u << 20) + 1u;

    /* select(): 4727faac4 removed artificial MAX_POLL_FDS cap; zeroed fd_array[1..] -> WSAENOTSOCK */
    size_t sel_bytes = offsetof(fd_set, fd_array) + (size_t)huge_n * sizeof(SOCKET);
    fd_set *big_set = (fd_set *)VirtualAlloc(NULL, sel_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big_set != NULL, "H10W-4 VirtualAlloc big_set failed");
    if (big_set) {
        big_set->fd_count = huge_n;
        big_set->fd_array[0] = s;
        struct timeval tv = { 0, 0 };
        WSASetLastError(0);
        int rc = select(0, big_set, NULL, NULL, &tv);
        int err = WSAGetLastError();
        /* 4727faac4 removed artificial MAX_POLL_FDS cap; zeroed fd_array[1..] -> WSAENOTSOCK */
        CHECK(rc == SOCKET_ERROR && err == WSAENOTSOCK,
              "H10W-4 select(fd_count=%u, zeroed fd_array[1..]) expected SOCKET_ERROR/WSAENOTSOCK, got rc=%d err=%d",
              huge_n, rc, err);

        /* Split across rs/ws/es with zeroed fd_array[1..] -> WSAENOTSOCK */
        big_set->fd_count = 400000u;
        WSASetLastError(0);
        rc = select(0, big_set, big_set, big_set, &tv);
        err = WSAGetLastError();
        CHECK(rc == SOCKET_ERROR && err == WSAENOTSOCK,
              "H10W-4 select(3x400k, zeroed fd_array[1..]) expected SOCKET_ERROR/WSAENOTSOCK, got rc=%d err=%d", rc, err);

        /* Normal >64 entries (exercises hash table + heap sref_array) still works */
        big_set->fd_count = 80;
        for (unsigned i = 0; i < 80; i++) big_set->fd_array[i] = s;
        WSASetLastError(0);
        rc = select(0, NULL, big_set, NULL, &tv);
        CHECK(rc == 1 && big_set->fd_count == 1 && big_set->fd_array[0] == s,
              "H10W-4 select(80 dupes) expected 1, got rc=%d cnt=%u err=%d",
              rc, big_set->fd_count, WSAGetLastError());

        VirtualFree(big_set, 0, MEM_RELEASE);
    }

    /* WSAPoll(): 4727faac4 removed artificial MAX_POLL_FDS cap; nfds > RLIMIT_NOFILE -> WSAEINVAL (or >= 1 on high-RLIMIT_NOFILE hosts) */
    size_t poll_bytes = (size_t)huge_n * sizeof(WSAPOLLFD);
    WSAPOLLFD *big_pfds = (WSAPOLLFD *)VirtualAlloc(NULL, poll_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big_pfds != NULL, "H10W-4 VirtualAlloc big_pfds failed");
    if (big_pfds) {
        big_pfds[0].fd = s;
        big_pfds[0].events = POLLWRNORM;
        big_pfds[0].revents = 0;
        WSASetLastError(0);
        int rc = WSAPoll(big_pfds, huge_n, 0);
        int err = WSAGetLastError();
        /* 4727faac4 removed artificial MAX_POLL_FDS cap; nfds > RLIMIT_NOFILE -> WSAEINVAL, or >=1 on high-RLIMIT_NOFILE hosts */
        CHECK((rc == SOCKET_ERROR && err == WSAEINVAL) || (rc >= 1 && (big_pfds[0].revents & POLLWRNORM)),
              "H10W-4 WSAPoll(nfds=%u) expected WSAEINVAL or POLLWRNORM, got rc=%d err=%d revents=0x%x",
              huge_n, rc, err, (unsigned)big_pfds[0].revents);

        /* Normal >32 entries (exercises heap sref_array in WSAPoll) still works */
        for (unsigned i = 0; i < 40; i++) {
            big_pfds[i].fd = s;
            big_pfds[i].events = POLLWRNORM;
            big_pfds[i].revents = 0;
        }
        WSASetLastError(0);
        rc = WSAPoll(big_pfds, 40, 0);
        CHECK(rc == 40 && (big_pfds[39].revents & POLLWRNORM),
              "H10W-4 WSAPoll(40) expected 40, got rc=%d err=%d", rc, WSAGetLastError());

        VirtualFree(big_pfds, 0, MEM_RELEASE);
    }

    /* Unmapped pointer with huge count must still return WSAEFAULT */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    if (noacc) {
        WSASetLastError(0);
        int rc = WSAPoll((WSAPOLLFD *)noacc, huge_n, 0);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
              "H10W-4 WSAPoll(noacc, huge) expected WSAEFAULT, got rc=%d err=%d", rc, WSAGetLastError());
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    closesocket(s);
}

/* =========================================================================
 * H10W-9: Unprobed guest pointers in __WSAFDIsSet, RNR, NSP, class_name/info
 * ========================================================================= */
typedef struct {
    DWORD cbSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    int (WINAPI *NSPCleanup)(GUID *);
    int (WINAPI *NSPLookupServiceBegin)(GUID *, WSAQUERYSETW *, void *, DWORD, HANDLE *);
    int (WINAPI *NSPLookupServiceNext)(HANDLE, DWORD, DWORD *, WSAQUERYSETW *);
    int (WINAPI *NSPLookupServiceEnd)(HANDLE);
    int (WINAPI *NSPSetService)(GUID *, void *, WSAQUERYSETW *, int, DWORD);
    int (WINAPI *NSPInstallServiceClass)(GUID *, void *);
    int (WINAPI *NSPRemoveServiceClass)(GUID *, GUID *);
    int (WINAPI *NSPGetServiceClassInfo)(GUID *, DWORD *, void *);
    int (WINAPI *NSPIoctl)(HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *, WSACOMPLETION *, void *);
} TEST_NSP_ROUTINE;

static const GUID TEST_NS_DNS_GUID = { 0x22059D40, 0x7E9E, 0x11CF, { 0xAE, 0x5A, 0x00, 0xAA, 0x00, 0xA7, 0x11, 0x2B } };
static const GUID TEST_SVCID_HOSTNAME = { 0x0002A800, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void test_h10w9_ws_pointer_probes(void)
{
    /* Two adjacent pages: page 0 RW, page 1 NOACCESS */
    char *region = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(region != NULL, "H10W-9 VirtualAlloc 2 pages failed");
    if (!region) return;
    DWORD oldp = 0;
    char *noacc = region + 4096;
    CHECK(VirtualProtect(noacc, 4096, PAGE_NOACCESS, &oldp), "H10W-9 VirtualProtect NOACCESS failed");

    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(s != INVALID_SOCKET, "H10W-9 socket failed");

    /* 1. __WSAFDIsSet on PAGE_NOACCESS and truncated fd_set extending into NOACCESS */
    CHECK(__WSAFDIsSet(s, (fd_set *)noacc) == 0, "H10W-9 __WSAFDIsSet(noacc) must return 0");
    fd_set *edge_set = (fd_set *)(noacc - 16);
    edge_set->fd_count = 1024;
    CHECK(__WSAFDIsSet(s, edge_set) == 0, "H10W-9 __WSAFDIsSet(partial across guard) must return 0");

    /* Valid __WSAFDIsSet still works */
    fd_set ok_set;
    FD_ZERO(&ok_set);
    FD_SET(s, &ok_set);
    CHECK(__WSAFDIsSet(s, &ok_set) == 1, "H10W-9 valid __WSAFDIsSet must return 1");

    /* 2. WSALookupServiceBeginW / BeginA bad pointers */
    HANDLE lh = NULL;
    WSAQUERYSETW qw;
    memset(&qw, 0, sizeof(qw));
    qw.dwSize = sizeof(qw);
    qw.dwNameSpace = NS_DNS;
    GUID cls = TEST_SVCID_HOSTNAME;
    qw.lpServiceClassId = &cls;
    WCHAR host_w[] = L"localhost";
    qw.lpszServiceInstanceName = host_w;

    WSASetLastError(0);
    CHECK(WSALookupServiceBeginW((WSAQUERYSETW *)noacc, 0, &lh) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H10W-9 WSALookupServiceBeginW(bad q) err=%d", WSAGetLastError());
    WSASetLastError(0);
    CHECK(WSALookupServiceBeginW(&qw, 0, (HANDLE *)noacc) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H10W-9 WSALookupServiceBeginW(bad h) err=%d", WSAGetLastError());

    WSAQUERYSETW qw_bad_name = qw;
    qw_bad_name.lpszServiceInstanceName = (LPWSTR)noacc;
    WSASetLastError(0);
    CHECK(WSALookupServiceBeginW(&qw_bad_name, 0, &lh) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H10W-9 WSALookupServiceBeginW(bad name) err=%d", WSAGetLastError());

    WSAQUERYSETW qw_bad_cls = qw;
    qw_bad_cls.lpServiceClassId = (LPGUID)noacc;
    WSASetLastError(0);
    CHECK(WSALookupServiceBeginW(&qw_bad_cls, 0, &lh) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H10W-9 WSALookupServiceBeginW(bad lpServiceClassId) err=%d", WSAGetLastError());

    WSAQUERYSETA qa;
    memset(&qa, 0, sizeof(qa));
    qa.dwSize = sizeof(qa);
    qa.dwNameSpace = NS_DNS;
    qa.lpServiceClassId = &cls;
    char host_a[] = "localhost";
    qa.lpszServiceInstanceName = host_a;

    WSASetLastError(0);
    CHECK(WSALookupServiceBeginA(&qa, 0, (HANDLE *)noacc) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H10W-9 WSALookupServiceBeginA(bad h) err=%d", WSAGetLastError());

    WSAQUERYSETA qa_bad_name = qa;
    qa_bad_name.lpszServiceInstanceName = (LPSTR)noacc;
    WSASetLastError(0);
    CHECK(WSALookupServiceBeginA(&qa_bad_name, 0, &lh) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H10W-9 WSALookupServiceBeginA(bad name) err=%d", WSAGetLastError());

    /* 3. WSAEnumNameSpaceProvidersW/A bad len and bad buf */
    DWORD big_len = 4096;
    WSASetLastError(0);
    CHECK(WSAEnumNameSpaceProvidersW((DWORD *)noacc, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H10W-9 WSAEnumNameSpaceProvidersW(bad len) err=%d", WSAGetLastError());
    WSASetLastError(0);
    CHECK(WSAEnumNameSpaceProvidersW(&big_len, (LPWSANAMESPACE_INFOW)noacc) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H10W-9 WSAEnumNameSpaceProvidersW(bad buf) err=%d", WSAGetLastError());
    WSASetLastError(0);
    CHECK(WSAEnumNameSpaceProvidersA((DWORD *)noacc, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H10W-9 WSAEnumNameSpaceProvidersA(bad len) err=%d", WSAGetLastError());
    WSASetLastError(0);
    CHECK(WSAEnumNameSpaceProvidersA(&big_len, (LPWSANAMESPACE_INFOA)noacc) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H10W-9 WSAEnumNameSpaceProvidersA(bad buf) err=%d", WSAGetLastError());

    /* 4. WSANSPIoctl bad ret and bad completion */
    lh = NULL;
    int brc = WSALookupServiceBeginW(&qw, LUP_RETURN_NAME, &lh);
    CHECK(brc == 0 && lh != NULL, "H10W-9 valid WSALookupServiceBeginW failed err=%d", WSAGetLastError());
    if (brc == 0 && lh) {
        DWORD ret_b = 0;
        WSASetLastError(0);
        CHECK(WSANSPIoctl(lh, 0x88000019u /* SIO_NSP_NOTIFY_CHANGE */, NULL, 0, NULL, 0,
                          (DWORD *)noacc, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
              "H10W-9 WSANSPIoctl(bad ret) err=%d", WSAGetLastError());
        WSASetLastError(0);
        CHECK(WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0,
                          &ret_b, (LPWSACOMPLETION)noacc) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
              "H10W-9 WSANSPIoctl(bad comp) err=%d", WSAGetLastError());
        WSALookupServiceEnd(lh);
    }

    /* 5. NSPStartup & nsp_lookup_begin / nsp_get_class_info bad pointers */
    HMODULE msw = LoadLibraryA("mswsock.dll");
    CHECK(msw != NULL, "H10W-9 LoadLibrary(mswsock.dll) failed");
    if (msw) {
        int (WINAPI *pNSPStartup)(GUID *, TEST_NSP_ROUTINE *) =
            (int (WINAPI *)(GUID *, TEST_NSP_ROUTINE *))GetProcAddress(msw, "NSPStartup");
        CHECK(pNSPStartup != NULL, "H10W-9 GetProcAddress(NSPStartup) failed");
        if (pNSPStartup) {
            TEST_NSP_ROUTINE nr;
            memset(&nr, 0, sizeof(nr));
            GUID dns = TEST_NS_DNS_GUID;
            WSASetLastError(0);
            CHECK(pNSPStartup((GUID *)noacc, &nr) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                  "H10W-9 NSPStartup(bad prov) err=%d", WSAGetLastError());
            WSASetLastError(0);
            CHECK(pNSPStartup(&dns, (TEST_NSP_ROUTINE *)noacc) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                  "H10W-9 NSPStartup(bad routine) err=%d", WSAGetLastError());
            CHECK(pNSPStartup(&dns, &nr) == 0 && nr.NSPLookupServiceBegin && nr.NSPGetServiceClassInfo,
                  "H10W-9 valid NSPStartup failed err=%d", WSAGetLastError());
            if (nr.NSPLookupServiceBegin) {
                HANDLE nh = NULL;
                WSASetLastError(0);
                CHECK(nr.NSPLookupServiceBegin((GUID *)noacc, &qw, NULL, 0, &nh) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                      "H10W-9 nsp_lookup_begin(bad prov) err=%d", WSAGetLastError());
                WSASetLastError(0);
                CHECK(nr.NSPLookupServiceBegin(&dns, (WSAQUERYSETW *)noacc, NULL, 0, &nh) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                      "H10W-9 nsp_lookup_begin(bad q) err=%d", WSAGetLastError());
                WSASetLastError(0);
                CHECK(nr.NSPLookupServiceBegin(&dns, &qw, NULL, 0, (HANDLE *)noacc) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                      "H10W-9 nsp_lookup_begin(bad h) err=%d", WSAGetLastError());
                WSASetLastError(0);
                CHECK(nr.NSPLookupServiceBegin(&dns, &qw_bad_name, NULL, 0, &nh) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                      "H10W-9 nsp_lookup_begin(bad name) err=%d", WSAGetLastError());
            }
            if (nr.NSPGetServiceClassInfo) {
                DWORD cl = 4096;
                WSASetLastError(0);
                CHECK(nr.NSPGetServiceClassInfo(&dns, &cl, noacc) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                      "H10W-9 nsp_get_class_info(bad info) err=%d", WSAGetLastError());
                void *bad_inner[2] = { noacc, NULL };
                WSASetLastError(0);
                CHECK(nr.NSPGetServiceClassInfo(&dns, &cl, bad_inner) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                      "H10W-9 nsp_get_class_info(bad *info) err=%d", WSAGetLastError());
            }
        }
        FreeLibrary(msw);
    }

    /* 6. Siblings: WSAGetServiceClassNameByClassIdW & WSAGetServiceClassInfoW bad output buffer */
    GUID svc_cls = TEST_SVCID_HOSTNAME;
    GUID dns_prov = TEST_NS_DNS_GUID;
    DWORD cn_len = 4096;
    WSASetLastError(0);
    CHECK(WSAGetServiceClassNameByClassIdW(&svc_cls, (LPWSTR)noacc, &cn_len) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H10W-9 WSAGetServiceClassNameByClassIdW(bad name) err=%d", WSAGetLastError());
    cn_len = 4096;
    WSASetLastError(0);
    CHECK(WSAGetServiceClassInfoW(&dns_prov, &svc_cls, &cn_len, (LPWSASERVICECLASSINFOW)noacc) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H10W-9 WSAGetServiceClassInfoW(bad buf) err=%d", WSAGetLastError());

    if (s != INVALID_SOCKET) closesocket(s);
    VirtualFree(region, 0, MEM_RELEASE);
}

/* =========================================================================
 * H10W-10: WSApSetPostRoutine post_thread_main runs guest callback under tt::AppCall
 * ========================================================================= */
static HANDLE g_post_ev = NULL;
static volatile LONG g_post_calls = 0;
static volatile DWORD g_post_tid = 0;
static volatile UINT g_post_msg = 0;

static BOOL WINAPI test_post_routine(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    g_post_tid = GetCurrentThreadId();
    g_post_msg = msg;
    InterlockedIncrement(&g_post_calls);
    if (g_post_ev) SetEvent(g_post_ev);
    return TRUE;
}

static void test_h10w10_ws_post_routine(void)
{
    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    int (WINAPI *pSetPost)(void *) = ws2 ? (int (WINAPI *)(void *))GetProcAddress(ws2, "WSApSetPostRoutine") : NULL;
    CHECK(pSetPost != NULL, "H10W-10 GetProcAddress(WSApSetPostRoutine) failed");
    if (!pSetPost) return;

    g_post_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_post_calls = 0;
    g_post_tid = 0;
    g_post_msg = 0;

    CHECK(pSetPost((void *)test_post_routine) == 0, "H10W-10 WSApSetPostRoutine(cb) failed");

    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    SOCKET cs = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int sl = sizeof(sa);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 2) == 0 &&
          getsockname(ls, (struct sockaddr *)&sa, &sl) == 0 &&
          connect(cs, (struct sockaddr *)&sa, sizeof(sa)) == 0,
          "H10W-10 loopback TCP setup failed");
    SOCKET as = accept(ls, NULL, NULL);
    CHECK(as != INVALID_SOCKET, "H10W-10 accept failed");

    /* Trigger WSAAsyncSelect FD_READ -> reactor posts via post_thread_main -> test_post_routine */
    HWND hw = CreateWindowA("STATIC", "", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(hw != NULL, "H10W-10 CreateWindowA(HWND_MESSAGE) failed");
    CHECK(hw && WSAAsyncSelect(as, hw, WM_USER + 77, FD_READ) == 0,
          "H10W-10 WSAAsyncSelect failed err=%d", WSAGetLastError());
    const char ping[4] = "hi!";
    send(cs, ping, 3, 0);

    DWORD wr = WaitForSingleObject(g_post_ev, 2000);
    CHECK(wr == WAIT_OBJECT_0 && g_post_calls >= 1 && g_post_msg == WM_USER + 77 && g_post_tid != 0,
          "H10W-10 post_routine not invoked: wr=%lu calls=%ld msg=%u tid=%lu",
          (unsigned long)wr, (long)g_post_calls, g_post_msg, (unsigned long)g_post_tid);

    /* Reset post routine to NULL before closing */
    CHECK(pSetPost(NULL) == 0, "H10W-10 WSApSetPostRoutine(NULL) failed");
    if (hw) DestroyWindow(hw);
    if (as != INVALID_SOCKET) closesocket(as);
    if (cs != INVALID_SOCKET) closesocket(cs);
    if (ls != INVALID_SOCKET) closesocket(ls);
    CloseHandle(g_post_ev);
    g_post_ev = NULL;
}

/* =========================================================================
 * H10W-5 (http half) & H10W-12: WebSocket bounce + HTTP transfer_one completion
 * ========================================================================= */
static void mini_sha1(const unsigned char *m, size_t n, unsigned char out[20])
{
    unsigned h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    size_t total = ((n + 9 + 63) / 64) * 64;
    unsigned char *b = (unsigned char *)calloc(1, total);
    memcpy(b, m, n); b[n] = 0x80;
    unsigned long long bits = (unsigned long long)n * 8ULL;
    for (int i = 0; i < 8; i++) b[total - 1 - i] = (unsigned char)(bits >> (8 * i));
    for (size_t off = 0; off < total; off += 64) {
        unsigned w[80];
        for (int i = 0; i < 16; i++)
            w[i] = ((unsigned)b[off + 4*i] << 24) | ((unsigned)b[off + 4*i + 1] << 16) |
                   ((unsigned)b[off + 4*i + 2] << 8) | b[off + 4*i + 3];
        for (int i = 16; i < 80; i++) { unsigned x = w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]; w[i] = (x << 1) | (x >> 31); }
        unsigned a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            unsigned f, k;
            if (i < 20)      { f = (bb & c) | (~bb & d); k = 0x5A827999u; }
            else if (i < 40) { f = bb ^ c ^ d;           k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (bb & c) | (bb & d) | (c & d); k = 0x8F1BBCDCu; }
            else             { f = bb ^ c ^ d;           k = 0xCA62C1D6u; }
            unsigned t = ((a << 5) | (a >> 27)) + f + e + k + w[i];
            e = d; d = c; c = (bb << 30) | (bb >> 2); bb = a; a = t;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e;
    }
    for (int i = 0; i < 5; i++) for (int j = 0; j < 4; j++) out[4*i + j] = (unsigned char)(h[i] >> (24 - 8*j));
    free(b);
}

static void mini_b64(const unsigned char *p, size_t n, char *out)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = ((unsigned)p[i] << 16) | (i + 1 < n ? (unsigned)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        out[o++] = t[v >> 18]; out[o++] = t[(v >> 12) & 63];
        out[o++] = i + 1 < n ? t[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? t[v & 63] : '=';
    }
    out[o] = '\0';
}

static int sock_recv_all(SOCKET s, void *p, int n)
{
    char *b = (char *)p;
    while (n > 0) {
        int r = recv(s, b, n, 0);
        if (r <= 0) return 0;
        b += r; n -= r;
    }
    return 1;
}

typedef struct {
    SOCKET ls;
    int mode; /* 0 = HTTP 200/err burst, 1 = RFC 6455 WS echo */
    int count;
} HttpSrvCtx;

static DWORD WINAPI http_srv_thread(LPVOID arg)
{
    HttpSrvCtx *ctx = (HttpSrvCtx *)arg;
    for (int i = 0; i < ctx->count; i++) {
        SOCKET cs = accept(ctx->ls, NULL, NULL);
        if (cs == INVALID_SOCKET) break;
        char req[2048];
        int got = 0;
        while (got < (int)sizeof(req) - 1) {
            int r = recv(cs, req + got, (int)sizeof(req) - 1 - got, 0);
            if (r <= 0) break;
            got += r;
            req[got] = '\0';
            if (strstr(req, "\r\n\r\n")) break;
        }
        if (ctx->mode == 0) {
            if (i & 1) {
                closesocket(cs);
                continue;
            }
            const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
            send(cs, resp, (int)strlen(resp), 0);
            closesocket(cs);
        } else {
            /* Compute Sec-WebSocket-Accept from client's Sec-WebSocket-Key */
            char key[128] = { 0 };
            char *kp = strstr(req, "Sec-WebSocket-Key:");
            if (!kp) kp = strstr(req, "sec-websocket-key:");
            if (kp) {
                kp += 18;
                while (*kp == ' ') kp++;
                char *ke = strstr(kp, "\r\n");
                if (ke && (ke - kp) < 96) memcpy(key, kp, (size_t)(ke - kp));
            }
            char concat[256];
            snprintf(concat, sizeof(concat), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
            unsigned char sha[20];
            char acc[64];
            mini_sha1((const unsigned char *)concat, strlen(concat), sha);
            mini_b64(sha, 20, acc);
            char resp[512];
            snprintf(resp, sizeof(resp),
                     "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: %s\r\n\r\n", acc);
            send(cs, resp, (int)strlen(resp), 0);

            /* Echo RFC 6455 frames until Close (opcode 8) or EOF */
            unsigned char *fbuf = (unsigned char *)malloc(65536);
            if (fbuf) {
                for (;;) {
                    unsigned char h[2], m[4];
                    if (!sock_recv_all(cs, h, 2)) break;
                    int op = h[0] & 0x0F;
                    int masked = (h[1] & 0x80) != 0;
                    int plen = h[1] & 0x7F;
                    if (plen == 126) {
                        unsigned char e[2];
                        if (!sock_recv_all(cs, e, 2)) break;
                        plen = (e[0] << 8) | e[1];
                    } else if (plen == 127) {
                        break;
                    }
                    if (masked && !sock_recv_all(cs, m, 4)) break;
                    if (plen > 65536 || (plen > 0 && !sock_recv_all(cs, fbuf, plen))) break;
                    if (masked) for (int k = 0; k < plen; k++) fbuf[k] ^= m[k & 3];
                    unsigned char out_h[4];
                    int out_hl = 2;
                    out_h[0] = (unsigned char)(0x80 | op);
                    if (plen < 126) out_h[1] = (unsigned char)plen;
                    else { out_h[1] = 126; out_h[2] = (unsigned char)(plen >> 8); out_h[3] = (unsigned char)plen; out_hl = 4; }
                    send(cs, (const char *)out_h, out_hl, 0);
                    if (plen > 0) send(cs, (const char *)fbuf, plen, 0);
                    if (op == 8) break;
                }
                free(fbuf);
            }
            closesocket(cs);
        }
    }
    return 0;
}

static void test_h10w5_h10w12_http_ws(void)
{
    /* 1. H10W-12: Rapid HTTP requests (both 200 OK and connection-reset errors) */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int sl = sizeof(sa);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 8) == 0 &&
          getsockname(ls, (struct sockaddr *)&sa, &sl) == 0, "H10W-12 listen failed");
    unsigned short port = ntohs(sa.sin_port);

    HttpSrvCtx hctx = { ls, 0, 8 };
    HANDLE sth = CreateThread(NULL, 0, http_srv_thread, &hctx, 0, NULL);

    HINTERNET ses = WinHttpOpen(L"h10w2c", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    HINTERNET con = ses ? WinHttpConnect(ses, L"127.0.0.1", port, 0) : NULL;
    CHECK(ses && con, "H10W-12 WinHttpOpen/Connect failed");
    if (con) {
        for (int i = 0; i < 8; i++) {
            HINTERNET req = WinHttpOpenRequest(con, L"GET", L"/test", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
            if (!req) { g_fails++; continue; }
            BOOL ok = WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                      WinHttpReceiveResponse(req, NULL);
            if ((i & 1) == 0) {
                char body[16] = { 0 };
                DWORD got = 0;
                CHECK(ok && WinHttpReadData(req, body, sizeof(body) - 1, &got) && got == 5 && memcmp(body, "hello", 5) == 0,
                      "H10W-12 GET #%d failed ok=%d got=%lu", i, (int)ok, (unsigned long)got);
            } else {
                CHECK(!ok, "H10W-12 closed GET #%d unexpectedly succeeded", i);
            }
            WinHttpCloseHandle(req);
        }
    }
    if (con) WinHttpCloseHandle(con);
    if (ses) WinHttpCloseHandle(ses);
    closesocket(ls);
    if (sth) { WaitForSingleObject(sth, 2000); CloseHandle(sth); }

    /* 2. H10W-5 (http.cpp tt_ws_send_all / tt_ws_recv_some bounce path: small <=4KiB and large >4KiB) */
    SOCKET wls = socket(AF_INET, SOCK_STREAM, 0);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    sl = sizeof(sa);
    CHECK(bind(wls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(wls, 2) == 0 &&
          getsockname(wls, (struct sockaddr *)&sa, &sl) == 0, "H10W-5 ws listen failed");
    unsigned short wport = ntohs(sa.sin_port);
    HttpSrvCtx wctx = { wls, 1, 1 };
    HANDLE wth = CreateThread(NULL, 0, http_srv_thread, &wctx, 0, NULL);

    HINTERNET wses = WinHttpOpen(L"h10w5", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    HINTERNET wcon = wses ? WinHttpConnect(wses, L"127.0.0.1", wport, 0) : NULL;
    HINTERNET wreq = wcon ? WinHttpOpenRequest(wcon, L"GET", L"/ws", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0) : NULL;
    if (wreq) {
        CHECK(WinHttpSetOption(wreq, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "H10W-5 SetOption WS failed");
        CHECK(WinHttpSendRequest(wreq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
              WinHttpReceiveResponse(wreq, NULL), "H10W-5 WS handshake failed err=%lu", (unsigned long)GetLastError());
        HINTERNET ws = WinHttpWebSocketCompleteUpgrade(wreq, 0);
        WinHttpCloseHandle(wreq);
        wreq = NULL;
        CHECK(ws != NULL, "H10W-5 WinHttpWebSocketCompleteUpgrade failed err=%lu", (unsigned long)GetLastError());
        if (ws) {
            /* Small (64B stack bounce) round-trip */
            char small_tx[64], small_rx[64];
            for (int i = 0; i < 64; i++) small_tx[i] = (char)('A' + (i % 26));
            CHECK(WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, small_tx, 64) == ERROR_SUCCESS,
                  "H10W-5 WsSend(64) failed");
            DWORD got_total = 0;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE btype = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
            while (got_total < 64) {
                DWORD got = 0;
                DWORD rc = WinHttpWebSocketReceive(ws, small_rx + got_total, 64 - got_total, &got, &btype);
                if (rc != ERROR_SUCCESS || got == 0) break;
                got_total += got;
            }
            CHECK(got_total == 64 && memcmp(small_tx, small_rx, 64) == 0,
                  "H10W-5 WsRecv(64) mismatch got=%lu", (unsigned long)got_total);

            /* Large (12 KiB heap bounce) round-trip */
            const DWORD big_len = 12288;
            char *big_tx = (char *)malloc(big_len);
            char *big_rx = (char *)malloc(big_len);
            for (DWORD i = 0; i < big_len; i++) big_tx[i] = (char)((i * 31u + 7u) & 0xFFu);
            CHECK(WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, big_tx, big_len) == ERROR_SUCCESS,
                  "H10W-5 WsSend(12KiB) failed");
            got_total = 0;
            while (got_total < big_len) {
                DWORD got = 0;
                DWORD rc = WinHttpWebSocketReceive(ws, big_rx + got_total, big_len - got_total, &got, &btype);
                if (rc != ERROR_SUCCESS || got == 0) break;
                got_total += got;
            }
            CHECK(got_total == big_len && memcmp(big_tx, big_rx, big_len) == 0,
                  "H10W-5 WsRecv(12KiB) mismatch got=%lu", (unsigned long)got_total);
            free(big_tx);
            free(big_rx);

            WinHttpWebSocketClose(ws, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, NULL, 0);
            WinHttpCloseHandle(ws);
        }
    }
    if (wreq) WinHttpCloseHandle(wreq);
    if (wcon) WinHttpCloseHandle(wcon);
    if (wses) WinHttpCloseHandle(wses);
    closesocket(wls);
    if (wth) { WaitForSingleObject(wth, 2000); CloseHandle(wth); }
}

/* =========================================================================
 * H10M-3: Sink::presenter() UnwindUndo prevents Shutdown() deadlock on ExitThread / TerminateThread
 * ========================================================================= */
typedef struct {
    IMFSampleGrabberSinkCallback iface;
    LONG ref;
    int mode; /* 0 = normal, 1 = ExitThread(0), 2 = block for external TerminateThread */
    HANDLE entered_ev;
    HANDLE block_ev;
    volatile DWORD presenter_tid;
    volatile LONG samples;
} UnwindGrabberCb;

static UnwindGrabberCb *ug_of(IMFSampleGrabberSinkCallback *i) { return (UnwindGrabberCb *)i; }

static HRESULT WINAPI ug_qi(IMFSampleGrabberSinkCallback *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFClockStateSink) ||
        IsEqualGUID(iid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = i;
        IMFSampleGrabberSinkCallback_AddRef(i);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ug_addref(IMFSampleGrabberSinkCallback *i) { return (ULONG)InterlockedIncrement(&ug_of(i)->ref); }
static ULONG WINAPI ug_release(IMFSampleGrabberSinkCallback *i) { return (ULONG)InterlockedDecrement(&ug_of(i)->ref); }
static HRESULT WINAPI ug_start(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)i; (void)s; (void)o; return S_OK; }
static HRESULT WINAPI ug_stop(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI ug_pause(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI ug_restart(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI ug_rate(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)i; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI ug_setclock(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI ug_shutdown(IMFSampleGrabberSinkCallback *i) { (void)i; return S_OK; }

static HRESULT WINAPI ug_sample(IMFSampleGrabberSinkCallback *i, REFGUID major, DWORD flags,
                                LONGLONG t, LONGLONG d, const BYTE *buf, DWORD size)
{
    (void)major; (void)flags; (void)t; (void)d; (void)buf; (void)size;
    UnwindGrabberCb *g = ug_of(i);
    g->presenter_tid = GetCurrentThreadId();
    InterlockedIncrement(&g->samples);
    if (g->entered_ev) SetEvent(g->entered_ev);
    if (g->mode == 1) {
        ExitThread(0);
    } else if (g->mode == 2 && g->block_ev) {
        WaitForSingleObject(g->block_ev, 5000);
    }
    return S_OK;
}

static IMFSampleGrabberSinkCallbackVtbl ug_vtbl = {
    ug_qi, ug_addref, ug_release, ug_start, ug_stop, ug_pause, ug_restart, ug_rate,
    ug_setclock, ug_sample, ug_shutdown
};

static volatile LONG g_watchdog_armed = 0;

static DWORD WINAPI shutdown_watchdog(LPVOID arg)
{
    HANDLE cancel_ev = (HANDLE)arg;
    if (WaitForSingleObject(cancel_ev, 2500) == WAIT_TIMEOUT && InterlockedCompareExchange(&g_watchdog_armed, 0, 0)) {
        fprintf(stderr, "FAIL H10M-3: Sink::Shutdown() deadlocked (>2500 ms)!\n");
        fflush(stderr);
        ExitProcess(99);
    }
    return 0;
}

/* Minimal custom IMFPresentationClock that does NOT implement IMFTimer so Sink::timer_ == NULL
 * and Sink::presenter() thread runs GetTime() and r_->render(smp) -> OnProcessSample(). */
typedef struct {
    IMFPresentationClock iface;
    LONG ref;
    IMFClockStateSink *state_sink;
    LONGLONG now;
    int exit_in_gettime;
    HANDLE gettime_ev;
    volatile DWORD presenter_tid;
} NoTimerClock;

static NoTimerClock *ntc_of(IMFPresentationClock *i) { return (NoTimerClock *)i; }

static HRESULT WINAPI ntc_qi(IMFPresentationClock *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFClock) ||
        IsEqualGUID(iid, &IID_IMFPresentationClock)) {
        *out = i;
        IMFPresentationClock_AddRef(i);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ntc_addref(IMFPresentationClock *i) { return (ULONG)InterlockedIncrement(&ntc_of(i)->ref); }
static ULONG WINAPI ntc_release(IMFPresentationClock *i) { return (ULONG)InterlockedDecrement(&ntc_of(i)->ref); }
static HRESULT WINAPI ntc_get_chars(IMFPresentationClock *i, DWORD *c) { (void)i; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI ntc_get_corr(IMFPresentationClock *i, DWORD r, LONGLONG *t, MFTIME *s)
{ (void)r; if (t) *t = ntc_of(i)->now; if (s) *s = 0; return S_OK; }
static HRESULT WINAPI ntc_get_key(IMFPresentationClock *i, DWORD *k) { (void)i; if (k) *k = 0; return S_OK; }
static HRESULT WINAPI ntc_get_state(IMFPresentationClock *i, DWORD r, MFCLOCK_STATE *st)
{ (void)i; (void)r; if (st) *st = MFCLOCK_STATE_RUNNING; return S_OK; }
static HRESULT WINAPI ntc_get_props(IMFPresentationClock *i, MFCLOCK_PROPERTIES *p)
{ (void)i; if (p) memset(p, 0, sizeof(*p)); return S_OK; }
static HRESULT WINAPI ntc_set_ts(IMFPresentationClock *i, IMFPresentationTimeSource *ts) { (void)i; (void)ts; return S_OK; }
static HRESULT WINAPI ntc_get_ts(IMFPresentationClock *i, IMFPresentationTimeSource **ts)
{ (void)i; if (ts) *ts = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ntc_get_time(IMFPresentationClock *i, MFTIME *t)
{
    NoTimerClock *c = ntc_of(i);
    if (t) *t = c->now;
    c->presenter_tid = GetCurrentThreadId();
    if (c->gettime_ev) SetEvent(c->gettime_ev);
    if (c->exit_in_gettime) {
        ExitThread(0);
    }
    return S_OK;
}
static HRESULT WINAPI ntc_add_sink(IMFPresentationClock *i, IMFClockStateSink *s)
{
    NoTimerClock *c = ntc_of(i);
    c->state_sink = s;
    return S_OK;
}
static HRESULT WINAPI ntc_rem_sink(IMFPresentationClock *i, IMFClockStateSink *s)
{
    NoTimerClock *c = ntc_of(i);
    if (c->state_sink == s) c->state_sink = NULL;
    return S_OK;
}
static HRESULT WINAPI ntc_start(IMFPresentationClock *i, LONGLONG off)
{
    NoTimerClock *c = ntc_of(i);
    c->now = off + 100000LL;
    if (c->state_sink) IMFClockStateSink_OnClockStart(c->state_sink, 0, off);
    return S_OK;
}
static HRESULT WINAPI ntc_stop(IMFPresentationClock *i)
{
    NoTimerClock *c = ntc_of(i);
    if (c->state_sink) IMFClockStateSink_OnClockStop(c->state_sink, 0);
    return S_OK;
}
static HRESULT WINAPI ntc_pause(IMFPresentationClock *i)
{
    NoTimerClock *c = ntc_of(i);
    if (c->state_sink) IMFClockStateSink_OnClockPause(c->state_sink, 0);
    return S_OK;
}

static IMFPresentationClockVtbl ntc_vtbl = {
    ntc_qi, ntc_addref, ntc_release,
    ntc_get_chars, ntc_get_corr, ntc_get_key, ntc_get_state, ntc_get_props,
    ntc_set_ts, ntc_get_ts, ntc_get_time, ntc_add_sink, ntc_rem_sink,
    ntc_start, ntc_stop, ntc_pause
};

static void run_mfsink_presenter_case(int mode, const char *label)
{
    IMFMediaType *mt = NULL;
    CHECK(MFCreateMediaType(&mt) == S_OK && mt, "H10M-3 %s MFCreateMediaType", label);
    if (!mt) return;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);

    UnwindGrabberCb cb;
    memset(&cb, 0, sizeof(cb));
    cb.iface.lpVtbl = &ug_vtbl;
    cb.ref = 1;
    cb.mode = mode;
    cb.entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    cb.block_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

    NoTimerClock clk;
    memset(&clk, 0, sizeof(clk));
    clk.iface.lpVtbl = &ntc_vtbl;
    clk.ref = 1;
    clk.now = 100000LL;
    clk.exit_in_gettime = (mode == 3);
    clk.gettime_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

    IMFActivate *act = NULL;
    HRESULT hr = MFCreateSampleGrabberSinkActivate(mt, &cb.iface, &act);
    CHECK(hr == S_OK && act, "H10M-3 %s MFCreateSampleGrabberSinkActivate hr=0x%08lx", label, (unsigned long)hr);
    if (act) {
        /* IGNORE_CLOCK = 0 + NoTimerClock (no IMFTimer) -> Sink::presenter() thread runs GetTime & OnProcessSample */
        IMFActivate_SetUINT32(act, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, 0);
        IMFMediaSink *sink = NULL;
        hr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink);
        CHECK(hr == S_OK && sink, "H10M-3 %s ActivateObject hr=0x%08lx", label, (unsigned long)hr);
        if (sink) {
            IMFStreamSink *stream = NULL;
            CHECK(IMFMediaSink_SetPresentationClock(sink, &clk.iface) == S_OK, "H10M-3 %s SetPresentationClock", label);
            CHECK(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &stream) == S_OK && stream, "H10M-3 %s GetStreamSink", label);
            CHECK(IMFPresentationClock_Start(&clk.iface, 0) == S_OK, "H10M-3 %s clock Start", label);

            /* Feed a sample: due immediately (ts=0) for modes 0..3, or 5s in the future (mode 4: wait_cond_ms) */
            IMFSample *smp = NULL;
            IMFMediaBuffer *buf = NULL;
            if (MFCreateSample(&smp) == S_OK && MFCreateMemoryBuffer(64, &buf) == S_OK) {
                BYTE *p = NULL;
                if (IMFMediaBuffer_Lock(buf, &p, NULL, NULL) == S_OK && p) {
                    memset(p, 0x5A, 64);
                    IMFMediaBuffer_Unlock(buf);
                }
                IMFMediaBuffer_SetCurrentLength(buf, 64);
                IMFSample_AddBuffer(smp, buf);
                IMFSample_SetSampleTime(smp, mode == 4 ? (clk.now + 50000000LL) : 0);
                IMFSample_SetSampleDuration(smp, 10000);
                CHECK(IMFStreamSink_ProcessSample(stream, smp) == S_OK, "H10M-3 %s ProcessSample", label);
                IMFMediaBuffer_Release(buf);
                IMFSample_Release(smp);
            }

            if (mode == 3) {
                DWORD wr = WaitForSingleObject(clk.gettime_ev, 2000);
                CHECK(wr == WAIT_OBJECT_0, "H10M-3 %s GetTime on presenter not reached wr=%lu", label, (unsigned long)wr);
                Sleep(30);
            } else if (mode == 4) {
                /* Wait until presenter ran GetTime(), then entered wait_cond_ms() on the future sample,
                 * then externally TerminateThread(presenter_tid) to verify wait_cond_ms does not leave
                 * &lock_ on tt_unwind_locks (no spurious unlock out from under Shutdown()). */
                DWORD wr = WaitForSingleObject(clk.gettime_ev, 2000);
                CHECK(wr == WAIT_OBJECT_0 && clk.presenter_tid != 0 && clk.presenter_tid != GetCurrentThreadId(),
                      "H10M-3 %s GetTime on presenter failed wr=%lu tid=%lu", label, (unsigned long)wr, (unsigned long)clk.presenter_tid);
                Sleep(40);
                if (clk.presenter_tid != 0) {
                    HANDLE pt = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, clk.presenter_tid);
                    CHECK(pt != NULL, "H10M-3 %s OpenThread(%lu) failed", label, (unsigned long)clk.presenter_tid);
                    if (pt) {
                        CHECK(TerminateThread(pt, 0), "H10M-3 %s TerminateThread failed err=%lu", label, (unsigned long)GetLastError());
                        WaitForSingleObject(pt, 2000);
                        CloseHandle(pt);
                    }
                }
            } else {
                DWORD wr = WaitForSingleObject(cb.entered_ev, 2000);
                CHECK(wr == WAIT_OBJECT_0 && cb.samples == 1 && cb.presenter_tid != GetCurrentThreadId(),
                      "H10M-3 %s OnProcessSample on presenter failed: wr=%lu samples=%ld same_tid=%d",
                      label, (unsigned long)wr, (long)cb.samples, cb.presenter_tid == GetCurrentThreadId());

                if (mode == 2 && cb.presenter_tid != 0) {
                    /* Externally terminate the presenter thread while blocked inside OnProcessSample */
                    HANDLE pt = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, cb.presenter_tid);
                    CHECK(pt != NULL, "H10M-3 %s OpenThread(%lu) failed", label, (unsigned long)cb.presenter_tid);
                    if (pt) {
                        CHECK(TerminateThread(pt, 0), "H10M-3 %s TerminateThread failed err=%lu", label, (unsigned long)GetLastError());
                        WaitForSingleObject(pt, 2000);
                        CloseHandle(pt);
                    }
                } else if (mode == 1) {
                    Sleep(30);
                }
            }

            /* Watchdog: Shutdown() MUST NOT deadlock! */
            HANDLE wd_cancel = CreateEventA(NULL, TRUE, FALSE, NULL);
            InterlockedExchange(&g_watchdog_armed, 1);
            HANDLE wd = CreateThread(NULL, 0, shutdown_watchdog, wd_cancel, 0, NULL);

            HRESULT shr = IMFMediaSink_Shutdown(sink);
            InterlockedExchange(&g_watchdog_armed, 0);
            SetEvent(wd_cancel);
            if (wd) { WaitForSingleObject(wd, 2000); CloseHandle(wd); }
            CloseHandle(wd_cancel);

            CHECK(shr == S_OK, "H10M-3 %s Sink::Shutdown hr=0x%08lx", label, (unsigned long)shr);

            if (stream) IMFStreamSink_Release(stream);
            IMFActivate_Release(act);
            act = NULL;
            ULONG rem = IMFMediaSink_Release(sink);
            CHECK(rem == 0, "H10M-3 %s final Sink::Release returned %lu (want 0)", label, (unsigned long)rem);
        }
        if (act) IMFActivate_Release(act);
    }

    SetEvent(cb.block_ev);
    CloseHandle(clk.gettime_ev);
    CloseHandle(cb.entered_ev);
    CloseHandle(cb.block_ev);
    IMFMediaType_Release(mt);
}

static void test_h10m3_mfsinks_presenter_unwind(void)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "H10M-3 MFStartup hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    run_mfsink_presenter_case(0, "normal");
    run_mfsink_presenter_case(1, "ExitThread-render");
    run_mfsink_presenter_case(2, "TerminateThread-render");
    run_mfsink_presenter_case(3, "ExitThread-GetTime");
    run_mfsink_presenter_case(4, "TerminateThread-wait_cond_ms");

    MFShutdown();
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    if (argc > 1 && strcmp(argv[1], "--h10m3") == 0) {
        test_h10m3_mfsinks_presenter_unwind();
    } else {
        test_h10w4_select_poll_caps();
        test_h10w9_ws_pointer_probes();
        test_h10w10_ws_post_routine();
        test_h10w5_h10w12_http_ws();
        test_h10m3_mfsinks_presenter_unwind();
    }

    WSACleanup();

    if (g_fails) {
        fprintf(stderr, "TEST_H10_W2C_NET_MF_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H10_W2C_NET_MF_1440 OK\n");
    return 0;
}

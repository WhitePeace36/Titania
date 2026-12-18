/* Wave 1136: Win11 26100 upstream parity for LLVM 20.1.8 SupportTests and curl 8.24.0:
 *   1. LLVM FileSystemTest.TempFiles (Path.cpp:949): extended-length \\?\ paths with any component > 255
 *      UTF-16 code units fail with ERROR_INVALID_NAME (STATUS_OBJECT_NAME_INVALID), not
 *      ERROR_FILENAME_EXCED_RANGE (206), while 255-WCHAR components and multi-component >260 paths work
 *      and non-\\?\ ANSI CreateDirectoryA keeps ERROR_FILENAME_EXCED_RANGE.
 *   2. curl 8.24.0 curl19/curl1698: send/recv/WSASend/WSARecv on a non-blocking TCP socket in
 *      ST_CONNECTING settle the connect first and return WSAENOTCONN without consuming kernel sk_err
 *      (SO_ERROR) or falsely transitioning to ST_CONNECTED, so WSAEventSelect/WSAEnumNetworkEvents,
 *      select(exceptfds), and getsockopt(SO_ERROR) report WSAECONNREFUSED.
 *   3. curl 8.24.0 curl763: IdnToAscii/IdnToUnicode/RtlIdnToAscii/RtlIdnToUnicode enforce UTS #46
 *      ContextJ (rejecting U+200B/U+200C -> xn--0ug, lone U+200C/U+200D, Latin+ZWNJ with
 *      ERROR_INVALID_NAME / STATUS_ILLEGAL_CHARACTER while accepting valid Persian ZWNJ joiners).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef INT (WINAPI *idn_fn)(DWORD, LPCWSTR, INT, LPWSTR, INT);
typedef LONG (WINAPI *rtl_idn_fn)(DWORD, LPCWSTR, INT, LPWSTR, INT *);

static void test_llvm_long_component(void)
{
    WCHAR tmp[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW failed (%lu)", GetLastError());
    if (!tn || tn >= MAX_PATH) return;

    WCHAR base[MAX_PATH + 64];
    swprintf(base, MAX_PATH + 64, L"%ls\\tt_w1136_%lu", tmp, (unsigned long)GetCurrentProcessId());
    /* Strip double backslash if tmp ended with '\' */
    if (tn > 0 && tmp[tn - 1] == L'\\')
        swprintf(base, MAX_PATH + 64, L"%lstt_w1136_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(base, NULL) || GetLastError() == ERROR_ALREADY_EXISTS,
          "CreateDirectoryW base failed (%lu)", GetLastError());

    /* 1a. Exact 255-WCHAR component with \\?\ succeeds */
    WCHAR p255[1024];
    int pos = swprintf(p255, 1024, L"\\\\?\\%ls\\", base);
    for (int i = 0; i < 255; i++) p255[pos + i] = (WCHAR)(L'a' + (i % 26));
    p255[pos + 255] = 0;
    SetLastError(0);
    HANDLE h255 = CreateFileW(p255, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h255 != INVALID_HANDLE_VALUE, "255-WCHAR \\\\?\\ CreateFileW failed (%lu)", GetLastError());
    if (h255 != INVALID_HANDLE_VALUE) {
        CloseHandle(h255);
        CHECK(DeleteFileW(p255), "255-WCHAR DeleteFileW failed (%lu)", GetLastError());
    }

    /* 1b. 256-WCHAR and 270-WCHAR (LLVM Path270) components with \\?\ fail with ERROR_INVALID_NAME (123) */
    WCHAR p256[1024], p270[1024];
    pos = swprintf(p256, 1024, L"\\\\?\\%ls\\", base);
    for (int i = 0; i < 256; i++) p256[pos + i] = (WCHAR)(L'a' + (i % 26));
    p256[pos + 256] = 0;

    pos = swprintf(p270, 1024, L"\\\\?\\%ls\\", base);
    for (int i = 0; i < 270; i++) p270[pos + i] = (WCHAR)(L'a' + (i % 26));
    p270[pos + 270] = 0;

    SetLastError(0);
    HANDLE h256 = CreateFileW(p256, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h256 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "256-WCHAR CreateFileW: h=%p err=%lu (want 123)", (void *)h256, GetLastError());
    if (h256 != INVALID_HANDLE_VALUE) CloseHandle(h256);

    SetLastError(0);
    HANDLE h270 = CreateFileW(p270, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h270 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "270-WCHAR CreateFileW: h=%p err=%lu (want 123)", (void *)h270, GetLastError());
    if (h270 != INVALID_HANDLE_VALUE) CloseHandle(h270);

    /* 1c. Siblings on \\?\ Path270 all report ERROR_INVALID_NAME (123) */
    SetLastError(0);
    CHECK(!CreateDirectoryW(p270, NULL) && GetLastError() == ERROR_INVALID_NAME,
          "270-WCHAR CreateDirectoryW err=%lu (want 123)", GetLastError());
    SetLastError(0);
    CHECK(GetFileAttributesW(p270) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_INVALID_NAME,
          "270-WCHAR GetFileAttributesW err=%lu (want 123)", GetLastError());
    WIN32_FILE_ATTRIBUTE_DATA fad;
    SetLastError(0);
    CHECK(!GetFileAttributesExW(p270, GetFileExInfoStandard, &fad) && GetLastError() == ERROR_INVALID_NAME,
          "270-WCHAR GetFileAttributesExW err=%lu (want 123)", GetLastError());
    SetLastError(0);
    CHECK(!DeleteFileW(p270) && GetLastError() == ERROR_INVALID_NAME,
          "270-WCHAR DeleteFileW err=%lu (want 123)", GetLastError());
    SetLastError(0);
    CHECK(!RemoveDirectoryW(p270) && GetLastError() == ERROR_INVALID_NAME,
          "270-WCHAR RemoveDirectoryW err=%lu (want 123)", GetLastError());
    SetLastError(0);
    CHECK(!SetFileAttributesW(p270, FILE_ATTRIBUTE_NORMAL) && GetLastError() == ERROR_INVALID_NAME,
          "270-WCHAR SetFileAttributesW err=%lu (want 123)", GetLastError());
    SetLastError(0);
    CHECK(!MoveFileExW(p270, p255, 0) && GetLastError() == ERROR_INVALID_NAME,
          "270-WCHAR MoveFileExW err=%lu (want 123)", GetLastError());
    SetLastError(0);
    CHECK(!SetCurrentDirectoryW(p270) && GetLastError() == ERROR_INVALID_NAME,
          "270-WCHAR SetCurrentDirectoryW err=%lu (want 123)", GetLastError());

    /* 1d. Multi-component \\?\ path > 260 total chars with components <= 255 succeeds */
    WCHAR d1[1024], d2[1024], df[1024];
    pos = swprintf(d1, 1024, L"\\\\?\\%ls\\", base);
    for (int i = 0; i < 120; i++) d1[pos + i] = L'x';
    d1[pos + 120] = 0;
    pos = swprintf(d2, 1024, L"%ls\\", d1);
    for (int i = 0; i < 120; i++) d2[pos + i] = L'y';
    d2[pos + 120] = 0;
    swprintf(df, 1024, L"%ls\\ok.txt", d2);
    CHECK(CreateDirectoryW(d1, NULL), "long multi-comp d1 failed (%lu)", GetLastError());
    CHECK(CreateDirectoryW(d2, NULL), "long multi-comp d2 failed (%lu)", GetLastError());
    HANDLE hf = CreateFileW(df, GENERIC_WRITE, 7, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "long multi-comp file failed (%lu)", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        DeleteFileW(df);
    }
    RemoveDirectoryW(d2);
    RemoveDirectoryW(d1);

    /* 1e. Non-\\?\ ANSI CreateDirectoryA > 260 keeps ERROR_FILENAME_EXCED_RANGE (tests/files.c:2158) */
    char long_a[300];
    memset(long_a, 'n', 299);
    long_a[299] = 0;
    SetLastError(0);
    CHECK(!CreateDirectoryA(long_a, NULL) && GetLastError() == ERROR_FILENAME_EXCED_RANGE,
          "non-ext ANSI CreateDirectoryA err=%lu (want 206)", GetLastError());

    RemoveDirectoryW(base);
}

static unsigned short pick_unused_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) != 0) { closesocket(s); return 0; }
    int sl = sizeof sa;
    if (getsockname(s, (struct sockaddr *)&sa, &sl) != 0) { closesocket(s); return 0; }
    unsigned short port = sa.sin_port;
    closesocket(s);
    return port;
}

static void test_curl_nonblock_connect_refused(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");

    unsigned short port = pick_unused_port();
    CHECK(port != 0, "pick_unused_port failed");
    if (!port) { WSACleanup(); return; }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = port;

    /* 3a. Exact curl19/curl1698 sequence: non-blocking connect -> 0-byte send -> WSAEventSelect -> WSAEnumNetworkEvents -> SO_ERROR */
    {
        SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(c != INVALID_SOCKET, "socket failed");
        u_long nb = 1;
        CHECK(ioctlsocket(c, FIONBIO, &nb) == 0, "FIONBIO failed");
        int rc = connect(c, (struct sockaddr *)&dst, sizeof dst);
        int ce = WSAGetLastError();
        CHECK(rc == SOCKET_ERROR && (ce == WSAEWOULDBLOCK || ce == WSAECONNREFUSED),
              "connect refused: rc=%d err=%d", rc, ce);

        /* Give loopback RST a moment to arrive (and also run a second immediate case below) */
        Sleep(10);
        int sr = send(c, NULL, 0, 0);
        int se = WSAGetLastError();
        CHECK(sr == SOCKET_ERROR && se == WSAENOTCONN,
              "0-byte send on refused ST_CONNECTING: sr=%d err=%d (want -1 / WSAENOTCONN)", sr, se);

        WSAEVENT ev = WSACreateEvent();
        CHECK(ev != WSA_INVALID_EVENT, "WSACreateEvent failed");
        CHECK(WSAEventSelect(c, ev, FD_WRITE | FD_CONNECT | FD_CLOSE) == 0,
              "WSAEventSelect failed (%d)", WSAGetLastError());
        DWORD wr = WSAWaitForMultipleEvents(1, &ev, FALSE, 5000, FALSE);
        CHECK(wr == WSA_WAIT_EVENT_0, "WSAWaitForMultipleEvents returned %lu", (unsigned long)wr);
        WSANETWORKEVENTS ne;
        memset(&ne, 0, sizeof ne);
        CHECK(WSAEnumNetworkEvents(c, ev, &ne) == 0, "WSAEnumNetworkEvents failed");
        CHECK((ne.lNetworkEvents & FD_CONNECT) != 0, "FD_CONNECT missing (events=%#lx)", (unsigned long)ne.lNetworkEvents);
        CHECK((ne.lNetworkEvents & FD_WRITE) == 0, "unexpected FD_WRITE on refused connect (events=%#lx)", (unsigned long)ne.lNetworkEvents);
        CHECK(ne.iErrorCode[FD_CONNECT_BIT] == WSAECONNREFUSED,
              "FD_CONNECT error=%d (want WSAECONNREFUSED=%d)", ne.iErrorCode[FD_CONNECT_BIT], WSAECONNREFUSED);

        int so_err = -1, sl = sizeof so_err;
        CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&so_err, &sl) == 0 && so_err == WSAECONNREFUSED,
              "SO_ERROR after 0-byte send: %d (want %d)", so_err, WSAECONNREFUSED);

        WSACloseEvent(ev);
        closesocket(c);
    }

    /* 3b. Immediate (no sleep) curl sequence: non-blocking connect -> immediate send(NULL,0) -> SO_ERROR */
    {
        SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        u_long nb = 1;
        ioctlsocket(c, FIONBIO, &nb);
        connect(c, (struct sockaddr *)&dst, sizeof dst);
        int sr = send(c, NULL, 0, 0);
        int se = WSAGetLastError();
        CHECK(sr == SOCKET_ERROR && se == WSAENOTCONN,
              "immediate 0-byte send on connecting: sr=%d err=%d", sr, se);
        fd_set wf, ef;
        FD_ZERO(&wf); FD_ZERO(&ef);
        FD_SET(c, &wf); FD_SET(c, &ef);
        struct timeval tv = { 5, 0 };
        int sel = select(0, NULL, &wf, &ef, &tv);
        CHECK(sel == 1 && FD_ISSET(c, &ef) && !FD_ISSET(c, &wf),
              "select after immediate 0-byte send: sel=%d wf=%d ef=%d", sel, FD_ISSET(c, &wf), FD_ISSET(c, &ef));
        int so_err = -1, sl = sizeof so_err;
        CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&so_err, &sl) == 0 && so_err == WSAECONNREFUSED,
              "SO_ERROR after immediate 0-byte send + select: %d", so_err);
        closesocket(c);
    }

    /* 3c. Siblings: recv, overlapped WSASend, overlapped WSARecv on refused connecting socket preserve SO_ERROR */
    {
        SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        u_long nb = 1;
        ioctlsocket(c, FIONBIO, &nb);
        connect(c, (struct sockaddr *)&dst, sizeof dst);
        Sleep(10);
        char buf[8] = {0};
        int rr = recv(c, buf, sizeof buf, 0);
        CHECK(rr == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN,
              "recv on refused connecting: rr=%d err=%d", rr, WSAGetLastError());
        int so_err = -1, sl = sizeof so_err;
        CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&so_err, &sl) == 0 && so_err == WSAECONNREFUSED,
              "SO_ERROR after recv on refused connecting: %d", so_err);
        closesocket(c);
    }
    {
        SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        u_long nb = 1;
        ioctlsocket(c, FIONBIO, &nb);
        connect(c, (struct sockaddr *)&dst, sizeof dst);
        Sleep(10);
        char b[4] = "abc";
        WSABUF wb = { 3, b };
        DWORD n = 0, fl = 0;
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        int sr = WSASend(c, &wb, 1, &n, 0, &ov, NULL);
        CHECK(sr == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN,
              "overlapped WSASend on refused connecting: sr=%d err=%d", sr, WSAGetLastError());
        memset(&ov, 0, sizeof ov);
        int rr = WSARecv(c, &wb, 1, &n, &fl, &ov, NULL);
        CHECK(rr == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN,
              "overlapped WSARecv on refused connecting: rr=%d err=%d", rr, WSAGetLastError());
        int so_err = -1, sl = sizeof so_err;
        CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&so_err, &sl) == 0 && so_err == WSAECONNREFUSED,
              "SO_ERROR after overlapped WSASend/WSARecv on refused connecting: %d", so_err);
        closesocket(c);
    }

    /* 3d. Positive control: successful non-blocking connect settles cleanly on direct send() without select() */
    {
        SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in la;
        memset(&la, 0, sizeof la);
        la.sin_family = AF_INET;
        la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        la.sin_port = 0;
        int sl = sizeof la;
        CHECK(bind(srv, (struct sockaddr *)&la, sizeof la) == 0 &&
              getsockname(srv, (struct sockaddr *)&la, &sl) == 0 &&
              listen(srv, 4) == 0, "listen server failed");

        SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        u_long nb = 1;
        ioctlsocket(cli, FIONBIO, &nb);
        int rc = connect(cli, (struct sockaddr *)&la, sizeof la);
        CHECK(rc == 0 || (rc == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK),
              "connect to listener: rc=%d err=%d", rc, WSAGetLastError());
        SOCKET acc = accept(srv, NULL, NULL);
        CHECK(acc != INVALID_SOCKET, "accept failed");
        int sr = SOCKET_ERROR;
        for (int tries = 0; tries < 50; tries++) {
            sr = send(cli, "OK", 2, 0);
            if (sr == 2) break;
            Sleep(5);
        }
        CHECK(sr == 2, "direct send after nonblock connect failed: sr=%d err=%d", sr, WSAGetLastError());
        char got[4] = {0};
        CHECK(recv(acc, got, 2, 0) == 2 && memcmp(got, "OK", 2) == 0, "server recv mismatch");
        closesocket(acc);
        closesocket(cli);
        closesocket(srv);
    }

    WSACleanup();
}

static void test_curl_idn_contextj(void)
{
    HMODULE norm = LoadLibraryA("normaliz.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(norm != NULL && nt != NULL, "LoadLibrary normaliz/ntdll failed");
    if (!norm || !nt) return;

    idn_fn pToAscii = (idn_fn)(void *)GetProcAddress(norm, "IdnToAscii");
    idn_fn pToUni = (idn_fn)(void *)GetProcAddress(norm, "IdnToUnicode");
    idn_fn pToPrep = (idn_fn)(void *)GetProcAddress(norm, "IdnToNameprepUnicode");
    rtl_idn_fn pRtlToAscii = (rtl_idn_fn)(void *)GetProcAddress(nt, "RtlIdnToAscii");
    rtl_idn_fn pRtlToUni = (rtl_idn_fn)(void *)GetProcAddress(nt, "RtlIdnToUnicode");
    CHECK(pToAscii && pToUni && pToPrep && pRtlToAscii && pRtlToUni, "missing IDN exports");
    if (!pToAscii || !pToUni || !pToPrep || !pRtlToAscii || !pRtlToUni) return;

    WCHAR out[256];
    /* 4a. Exact curl763 input: U+200B U+200C (NUL-terminated and explicit length 3) */
    static const WCHAR zwsp_zwnj[] = { 0x200B, 0x200C, 0 };
    SetLastError(0);
    CHECK(pToAscii(0, zwsp_zwnj, -1, out, 255) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToAscii(U+200B U+200C, -1) should fail ERROR_INVALID_NAME (err=%lu)", GetLastError());
    SetLastError(0);
    CHECK(pToAscii(0, zwsp_zwnj, 3, out, 255) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToAscii(U+200B U+200C, 3) should fail ERROR_INVALID_NAME (err=%lu)", GetLastError());

    /* 4b. ContextJ invalid joiners: lone ZWNJ, lone ZWJ, Latin+ZWNJ, lone ZWSP */
    static const WCHAR lone_zwnj[] = { 0x200C, 0 };
    static const WCHAR lone_zwj[]  = { 0x200D, 0 };
    static const WCHAR lone_zwsp[] = { 0x200B, 0 };
    static const WCHAR lat_zwnj[]  = { 'a', 0x200C, 'b', '.', 'c', 'o', 'm', 0 };
    SetLastError(0);
    CHECK(pToAscii(0, lone_zwnj, -1, out, 255) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToAscii(U+200C) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(pToAscii(0, lone_zwj, -1, out, 255) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToAscii(U+200D) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(pToAscii(0, lone_zwsp, -1, out, 255) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToAscii(U+200B) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(pToAscii(0, lat_zwnj, -1, out, 255) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToAscii(a+ZWNJ+b.com) err=%lu", GetLastError());

    /* 4c. Siblings: IdnToUnicode, IdnToNameprepUnicode, RtlIdnToAscii, RtlIdnToUnicode */
    SetLastError(0);
    CHECK(pToUni(0, L"xn--0ug", -1, out, 255) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToUnicode(xn--0ug) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(pToUni(0, L"xn--1ug", -1, out, 255) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToUnicode(xn--1ug) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(pToPrep(0, zwsp_zwnj, -1, out, 255) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToNameprepUnicode(U+200B U+200C) err=%lu", GetLastError());

    INT cap = 255;
    LONG st = pRtlToAscii(0, zwsp_zwnj, -1, out, &cap);
    CHECK(st == (LONG)0xC0000161u, "RtlIdnToAscii(U+200B U+200C) st=%#lx", (unsigned long)st);
    cap = 255;
    st = pRtlToUni(0, L"xn--0ug", -1, out, &cap);
    CHECK(st == (LONG)0xC0000161u, "RtlIdnToUnicode(xn--0ug) st=%#lx", (unsigned long)st);

    /* 4d. Positive controls: valid Persian ZWNJ joiner + regular German IDN round-trip */
    static const WCHAR persian[] = { 0x0646, 0x0627, 0x0645, 0x0647, 0x200C, 0x0627, 0x06CC, '.', 'i', 'r', 0 };
    WCHAR uni[256];
    int alen = pToAscii(0, persian, -1, out, 255);
    CHECK(alen > 0, "valid Persian ZWNJ IdnToAscii failed (%lu)", GetLastError());
    if (alen > 0) {
        int ulen = pToUni(0, out, -1, uni, 255);
        CHECK(ulen > 0 && wcscmp(uni, persian) == 0, "valid Persian ZWNJ round-trip failed (%lu)", GetLastError());
    }
    static const WCHAR munich[] = { 'm', 0x00FC, 'n', 'c', 'h', 'e', 'n', '.', 'd', 'e', 0 };
    alen = pToAscii(0, munich, -1, out, 255);
    CHECK(alen > 0 && wcscmp(out, L"xn--mnchen-3ya.de") == 0, "munchen.de IdnToAscii failed (%lu)", GetLastError());
}

int main(void)
{
    test_llvm_long_component();
    test_curl_nonblock_connect_refused();
    test_curl_idn_contextj();
    if (fails) {
        fprintf(stderr, "WAVE_1136 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1136 OK\n");
    return 0;
}

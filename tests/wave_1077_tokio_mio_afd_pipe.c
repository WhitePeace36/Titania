/* Wave 1077: Rust mio + tokio (Win11 26100 oracle)
 *   accept: the accepted socket inherits the listener's FIONBIO mode (bug: it was blocking, so mio/tokio's first
 *   read on it, which must fail with WSAEWOULDBLOCK, hung: 9 TCP timeouts).
 *   CreateNamedPipe(FILE_FLAG_FIRST_PIPE_INSTANCE) while another thread closes the pipe's last instance is
 *   ERROR_ACCESS_DENIED or a new pipe (bug: ERROR_NO_SYSTEM_RESOURCES, the namespace file was removed in between).
 *   PIPE_NOWAIT write: a message larger than the free buffer is not written and the write succeeds with 0 bytes, also
 *   through an OVERLAPPED; a byte-mode one writes what fits; a write after the reader closed is ERROR_NO_DATA.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } } while (0)

/* accept on a listener in mode `nb`: the accepted socket has the same mode */
static void accept_inherits(u_long nb)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a; int len = sizeof a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 4) && !getsockname(l, (struct sockaddr *)&a, &len), "listener: %d", WSAGetLastError());
    CHECK(!ioctlsocket(l, FIONBIO, &nb), "FIONBIO %lu: %d", nb, WSAGetLastError());
    if (nb) CHECK(accept(l, NULL, NULL) == INVALID_SOCKET && WSAGetLastError() == WSAEWOULDBLOCK, "accept with nothing queued: %d", WSAGetLastError());
    CHECK(!connect(c, (struct sockaddr *)&a, sizeof a), "connect: %d", WSAGetLastError());
    fd_set rs; FD_ZERO(&rs); FD_SET(l, &rs);
    struct timeval tv = { 5, 0 };
    CHECK(select(0, &rs, NULL, NULL, &tv) == 1, "listener readable");
    SOCKET s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET, "accept: %d", WSAGetLastError());
    char b[20];
    if (nb) {
        CHECK(recv(s, b, sizeof b, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "recv on the accepted socket: %d", WSAGetLastError());
    } else {   /* blocking: waits until SO_RCVTIMEO instead of failing at once */
        DWORD ms = 200;
        CHECK(!setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms), "SO_RCVTIMEO");
        DWORD t0 = GetTickCount();
        CHECK(recv(s, b, sizeof b, 0) == SOCKET_ERROR && WSAGetLastError() == WSAETIMEDOUT && GetTickCount() - t0 >= 100, "blocking recv: %d", WSAGetLastError());
    }
    CHECK(send(c, "x", 1, 0) == 1, "send");
    Sleep(50);
    CHECK(recv(s, b, sizeof b, 0) == 1 && b[0] == 'x', "data after it: %d", WSAGetLastError());
    closesocket(s); closesocket(c); closesocket(l);
}

static HANDLE g_close;
static DWORD WINAPI closer(void *arg) { (void)arg; Sleep(rand() % 2); CloseHandle(g_close); return 0; }

static HANDLE first_instance(const char *name, DWORD mode, DWORD out_size, DWORD flags)
{
    return CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | flags, mode, PIPE_UNLIMITED_INSTANCES, out_size, out_size, 0, NULL);
}

/* the last instance closes on another thread while a client end still holds the pipe's name */
static void recreate_race(void)
{
    int odd = 0;
    for (int i = 0; i < 200; i++) {
        char name[64];
        snprintf(name, sizeof name, "\\\\.\\pipe\\wave1077-%lu-%d", GetCurrentProcessId(), i);
        g_close = first_instance(name, PIPE_TYPE_BYTE, 4096, FILE_FLAG_OVERLAPPED);
        HANDLE c = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(g_close != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "round %d: pipe: %lu", i, GetLastError());
        HANDLE t = CreateThread(NULL, 0, closer, NULL, 0, NULL);
        HANDLE h;
        DWORD start = GetTickCount();
        while ((h = first_instance(name, PIPE_TYPE_BYTE, 4096, FILE_FLAG_OVERLAPPED)) == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            if (e != ERROR_ACCESS_DENIED) { odd++; CHECK(0, "round %d: CreateNamedPipe while the last instance closes: %lu", i, e); break; }
            if (GetTickCount() - start > 5000) { CHECK(0, "round %d: the closed instance stayed", i); break; }
        }
        WaitForSingleObject(t, INFINITE); CloseHandle(t);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        CloseHandle(c);
        if (odd) break;
    }
}

/* a PIPE_NOWAIT server of buffer size `out`, connected to a blocking client */
static HANDLE nowait_pair(const char *name, DWORD type, DWORD out, DWORD flags, HANDLE *client)
{
    HANDLE s = first_instance(name, type | (type ? PIPE_READMODE_MESSAGE : 0), out, flags);
    *client = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD mode = PIPE_NOWAIT | (type ? PIPE_READMODE_MESSAGE : 0);
    CHECK(s != INVALID_HANDLE_VALUE && *client != INVALID_HANDLE_VALUE && SetNamedPipeHandleState(s, &mode, NULL, NULL), "nowait pipe %s: %lu", name, GetLastError());
    return s;
}

static void nowait_writes(void)
{
    static char big[128 * 1024], rd[128 * 1024];
    char name[64]; HANDLE c; DWORD n;
    memset(big, 1, sizeof big);

    /* message mode, overlapped handle (mio's write): nothing of a message that does not fit, and success */
    snprintf(name, sizeof name, "\\\\.\\pipe\\wave1077-msg-%lu", GetCurrentProcessId());
    HANDLE s = nowait_pair(name, PIPE_TYPE_MESSAGE, 65536, FILE_FLAG_OVERLAPPED, &c);
    OVERLAPPED ov; memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    n = 77;
    BOOL ok = WriteFile(s, big, sizeof big, &n, &ov);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING, "nowait big message: %lu", GetLastError());
    CHECK(GetOverlappedResult(s, &ov, &n, TRUE) && n == 0, "big message written: %lu (err %lu)", n, GetLastError());
    CHECK(WriteFile(s, big, 100, &n, &ov) || GetLastError() == ERROR_IO_PENDING, "small message: %lu", GetLastError());
    CHECK(GetOverlappedResult(s, &ov, &n, TRUE) && n == 100, "small message written: %lu", n);
    CHECK(ReadFile(c, rd, sizeof rd, &n, NULL) && n == 100, "client reads the small message only: %lu", n);
    /* misuse: the reader went away, the write fails instead of claiming no room */
    CloseHandle(c);
    CHECK(!WriteFile(s, big, sizeof big, &n, &ov) && GetLastError() == ERROR_NO_DATA, "write after the client closed: %lu", GetLastError());
    CloseHandle(ov.hEvent); CloseHandle(s);

    /* byte mode, synchronous handle: no partial writes (Windows npfs): a write larger than the room takes nothing,
     * one that fits takes all, then nothing in a full pipe, then room again after a read */
    snprintf(name, sizeof name, "\\\\.\\pipe\\wave1077-byte-%lu", GetCurrentProcessId());
    s = nowait_pair(name, PIPE_TYPE_BYTE, 4096, 0, &c);
    DWORD w1 = 77, w2 = 0, w3 = 77, w4 = 0, got = 0;
    CHECK(WriteFile(s, big, 10000, &w1, NULL) && w1 == 0, "byte write larger than the buffer: %lu (err %lu)", w1, GetLastError());
    CHECK(WriteFile(s, big, 4096, &w2, NULL) && w2 == 4096, "byte write of the buffer size: %lu (err %lu)", w2, GetLastError());
    CHECK(WriteFile(s, big, 10, &w3, NULL) && w3 == 0, "byte write into a full pipe: %lu", w3);
    while (got < 4096 && ReadFile(c, rd, 4096 - got, &n, NULL) && n) got += n;
    CHECK(got == 4096, "client reads %lu of 4096", got);
    CHECK(WriteFile(s, big, 10, &w4, NULL) && w4 == 10, "byte write after the read: %lu", w4);
    CloseHandle(c); CloseHandle(s);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    accept_inherits(1);
    accept_inherits(0);
    recreate_race();
    nowait_writes();
    WSACleanup();
    if (g_fail) { printf("WAVE_1077 FAIL (%d)\n", g_fail); return 1; }
    printf("WAVE_1077 OK\n");
    return 0;
}

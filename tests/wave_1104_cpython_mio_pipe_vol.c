/* Wave 1104: mio read_more_data_race (x86) + CPython 3.13 pipe names (Win11 26100 oracle)
 *   A message the client writes and closes right as the server's overlapped read starts is read (ERROR_MORE_DATA
 *   with the first 4096 bytes, then the rest, then ERROR_BROKEN_PIPE) (bug: the kernel's SOCK_SEQPACKET peek can
 *   report the end before a message queued in the same instant; the read failed with ERROR_BROKEN_PIPE and the
 *   message was lost: mio's "got 0 of 6000 bytes"). The same "closed and empty" check in PeekNamedPipe (named and
 *   anonymous pipes) and in a zero-byte byte-mode read looks at the queue again once the close is seen.
 *   CreateNamedPipeW/WaitNamedPipeW take '/' for '\' in the "\\.\pipe\" prefix (CPython's "//./PIPE/name").
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } } while (0)

#define MSG_LEN 6000
static unsigned char g_msg[MSG_LEN];

static HANDLE message_server(const WCHAR *name)
{
    return CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, NULL);
}
static HANDLE sync_client(const WCHAR *name)
{
    return CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
}
/* one read on a port-bound handle: the bytes it got, its error (0, ERROR_MORE_DATA, or the failure at once) */
static DWORD port_read(HANDLE h, HANDLE port, unsigned char *buf, DWORD n, DWORD *err)
{
    OVERLAPPED ov; memset(&ov, 0, sizeof ov);
    if (!ReadFile(h, buf, n, NULL, &ov)) {
        *err = GetLastError();
        if (*err != ERROR_IO_PENDING && *err != ERROR_MORE_DATA) return 0;   /* nothing queued */
    }
    DWORD got = 0; ULONG_PTR key; OVERLAPPED *o = NULL;
    BOOL ok = GetQueuedCompletionStatus(port, &got, &key, &o, 5000);
    *err = ok ? 0 : GetLastError();
    CHECK(o == &ov, "the read's packet (err %lu)", *err);
    return got;
}

/* ---- the race: the client writes and closes while the server submits its first read (mio read_more_data_race) */
struct peer { HANDLE go, done, client; };
static DWORD WINAPI peer_thread(void *a)
{
    struct peer *p = a;
    for (;;) {
        WaitForSingleObject(p->go, INFINITE);
        if (!p->client) return 0;
        DWORD w = 0;
        CHECK(WriteFile(p->client, g_msg, MSG_LEN, &w, NULL) && w == MSG_LEN, "client write: %lu", GetLastError());
        CloseHandle(p->client);
        SetEvent(p->done);
    }
}
static volatile LONG g_rounds;
static int g_race_base;   /* failures before the race: it stops at its own first one */
static DWORD WINAPI race_thread(void *arg)
{
    struct peer p = { CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL), NULL };
    HANDLE pt = CreateThread(NULL, 0, peer_thread, &p, 0, NULL);
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    static unsigned char bufs[3][8192];
    unsigned char *buf = bufs[(INT_PTR)arg];
    DWORD end = GetTickCount() + 1500;
    for (DWORD i = 0; GetTickCount() < end && g_fail == g_race_base; i++) {
        WCHAR name[96];
        wsprintfW(name, L"\\\\.\\pipe\\wave1104-race-%lu-%lu-%lu", GetCurrentProcessId(), GetCurrentThreadId(), i);
        HANDLE s = message_server(name);
        CHECK(s != INVALID_HANDLE_VALUE, "server: %lu", GetLastError());
        if (s == INVALID_HANDLE_VALUE) break;
        p.client = sync_client(name);
        CHECK(p.client != INVALID_HANDLE_VALUE, "client: %lu", GetLastError());
        if (p.client == INVALID_HANDLE_VALUE) { CloseHandle(s); break; }
        SetEvent(p.go);   /* the message and the close race the read below */
        CHECK(CreateIoCompletionPort(s, port, 1, 0) == port, "bind: %lu", GetLastError());
        DWORD err, got = port_read(s, port, buf, 4096, &err), total = 0;
        CHECK(got == 4096 && err == ERROR_MORE_DATA, "round %lu: first read got %lu err %lu (the message was lost)", i, got, err);
        if (got == 4096) {
            CHECK(!memcmp(buf, g_msg, 4096), "first part");
            total = got;
            got = port_read(s, port, buf, 8192, &err);
            CHECK(got == MSG_LEN - 4096 && !err && !memcmp(buf, g_msg + 4096, got), "rest: got %lu err %lu", got, err);
            total += got;
            got = port_read(s, port, buf, 8192, &err);
            CHECK(!got && err == ERROR_BROKEN_PIPE, "after the message: got %lu err %lu", got, err);
        }
        WaitForSingleObject(p.done, 5000);
        CloseHandle(s);
        InterlockedIncrement(&g_rounds);
        if (total != MSG_LEN && total) break;
    }
    p.client = NULL;
    SetEvent(p.go);
    WaitForSingleObject(pt, 5000);
    CloseHandle(pt); CloseHandle(port); CloseHandle(p.go); CloseHandle(p.done);
    return 0;
}
static void read_more_data_race(void)
{
    HANDLE t[3];
    g_race_base = g_fail;
    for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, race_thread, (void *)(INT_PTR)i, 0, NULL);
    WaitForMultipleObjects(3, t, TRUE, INFINITE);
    for (int i = 0; i < 3; i++) CloseHandle(t[i]);
    CHECK(g_rounds > 30, "only %ld rounds", g_rounds);
}

/* ---- written and closed before the reader looks: the data first, then the end */
static void written_then_closed(void)
{
    WCHAR name[96]; unsigned char buf[8192];
    wsprintfW(name, L"\\\\.\\pipe\\wave1104-closed-%lu", GetCurrentProcessId());
    HANDLE s = message_server(name), c = sync_client(name);
    CHECK(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "pipe: %lu", GetLastError());
    DWORD w = 0, avail = 0, left = 0, got = 0;
    CHECK(WriteFile(c, g_msg, MSG_LEN, &w, NULL) && w == MSG_LEN, "write: %lu", GetLastError());
    CloseHandle(c);
    CHECK(PeekNamedPipe(s, NULL, 0, NULL, &avail, &left) && avail == MSG_LEN && left == MSG_LEN, "peek: avail %lu left %lu err %lu", avail, left, GetLastError());
    HANDLE port = CreateIoCompletionPort(s, NULL, 1, 0);
    DWORD err;
    got = port_read(s, port, buf, 4096, &err);
    CHECK(got == 4096 && err == ERROR_MORE_DATA, "first part: %lu err %lu", got, err);
    got = port_read(s, port, buf, 8192, &err);
    CHECK(got == MSG_LEN - 4096 && !err, "rest: %lu err %lu", got, err);
    SetLastError(0);
    CHECK(!PeekNamedPipe(s, NULL, 0, NULL, &avail, NULL) && GetLastError() == ERROR_BROKEN_PIPE, "peek at the end: %lu", GetLastError());
    got = port_read(s, port, buf, 8192, &err);
    CHECK(!got && err == ERROR_BROKEN_PIPE, "read at the end: %lu err %lu", got, err);
    CloseHandle(s); CloseHandle(port);

    /* byte mode: a zero-byte read with data there succeeds, at the end it is ERROR_BROKEN_PIPE */
    wsprintfW(name, L"\\\\.\\pipe\\wave1104-bytes-%lu", GetCurrentProcessId());
    s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL);
    c = sync_client(name);
    CHECK(s != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "byte pipe: %lu", GetLastError());
    CHECK(WriteFile(c, "0123456789", 10, &w, NULL) && w == 10, "byte write: %lu", GetLastError());
    CloseHandle(c);
    got = 99;
    CHECK(ReadFile(s, buf, 0, &got, NULL) && !got, "zero-byte read with data: got %lu err %lu", got, GetLastError());
    CHECK(ReadFile(s, buf, sizeof buf, &got, NULL) && got == 10 && !memcmp(buf, "0123456789", 10), "byte read: %lu err %lu", got, GetLastError());
    SetLastError(0);
    CHECK(!ReadFile(s, buf, 0, &got, NULL) && GetLastError() == ERROR_BROKEN_PIPE, "zero-byte read at the end: %lu", GetLastError());
    CloseHandle(s);

    /* anonymous pipe: PeekNamedPipe sees what the closed writer left, then ERROR_BROKEN_PIPE */
    HANDLE r, wr;
    CHECK(CreatePipe(&r, &wr, NULL, 0), "CreatePipe: %lu", GetLastError());
    CHECK(WriteFile(wr, "abc", 3, &w, NULL) && w == 3, "anon write: %lu", GetLastError());
    CloseHandle(wr);
    avail = 0;
    CHECK(PeekNamedPipe(r, NULL, 0, NULL, &avail, NULL) && avail == 3, "anon peek: avail %lu err %lu", avail, GetLastError());
    CHECK(ReadFile(r, buf, sizeof buf, &got, NULL) && got == 3, "anon read: %lu err %lu", got, GetLastError());
    SetLastError(0);
    CHECK(!PeekNamedPipe(r, NULL, 0, NULL, &avail, NULL) && GetLastError() == ERROR_BROKEN_PIPE, "anon peek at the end: %lu", GetLastError());
    CloseHandle(r);
}

/* ---- "//./PIPE/name" is "\\.\pipe\name" (CPython test_ntpath.test_isfile_named_pipe) */
static void slash_prefix(void)
{
    WCHAR slash[96], back[96], mixed[96];
    DWORD pid = GetCurrentProcessId();
    wsprintfW(slash, L"//./PIPE/wave1104_slash_%lu", pid);
    wsprintfW(back, L"\\\\.\\pipe\\wave1104_slash_%lu", pid);
    wsprintfW(mixed, L"\\\\./pipe/wave1104_slash_%lu", pid);
    HANDLE s = CreateNamedPipeW(slash, PIPE_ACCESS_INBOUND, 0, 1, 0, 0, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE, "CreateNamedPipeW(//./PIPE/...): %lu", GetLastError());
    CHECK(WaitNamedPipeW(mixed, 0), "WaitNamedPipeW(mixed separators): %lu", GetLastError());
    HANDLE c = CreateFileW(back, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c != INVALID_HANDLE_VALUE, "the same pipe by its backslash name: %lu", GetLastError());
    if (c != INVALID_HANDLE_VALUE) CloseHandle(c);
    SetLastError(0);
    HANDLE s2 = CreateNamedPipeW(back, PIPE_ACCESS_INBOUND, 0, 1, 0, 0, 0, NULL);
    CHECK(s2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY, "a second instance over the limit: %lu", GetLastError());
    if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
    /* misuse: the separators make no difference to the errors */
    SetLastError(0);
    CHECK(CreateNamedPipeW(L"//./pipe/", PIPE_ACCESS_INBOUND, 0, 1, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE, "empty name");
    DWORD e1 = GetLastError();
    SetLastError(0);
    CHECK(CreateNamedPipeW(L"\\\\.\\pipe\\", PIPE_ACCESS_INBOUND, 0, 1, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE, "empty name (backslashes)");
    CHECK(GetLastError() == e1 && e1, "empty name: %lu vs %lu", e1, GetLastError());
    SetLastError(0);
    CHECK(CreateNamedPipeW(L"//./nopipe/x", PIPE_ACCESS_INBOUND, 0, 1, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE, "not a pipe path");
    e1 = GetLastError();
    SetLastError(0);
    CHECK(CreateNamedPipeW(L"\\\\.\\nopipe\\x", PIPE_ACCESS_INBOUND, 0, 1, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE, "not a pipe path (backslashes)");
    CHECK(GetLastError() == e1 && e1, "not a pipe path: %lu vs %lu", e1, GetLastError());
    SetLastError(0);
    CHECK(!WaitNamedPipeW(L"//./pipe/wave1104_no_such_pipe", 0) && GetLastError() == ERROR_FILE_NOT_FOUND, "WaitNamedPipeW, no pipe: %lu", GetLastError());
}

int main(void)
{
    for (int i = 0; i < MSG_LEN; i++) g_msg[i] = (unsigned char)i;
    written_then_closed();
    slash_prefix();
    read_more_data_race();
    if (g_fail) { printf("WAVE_1104 FAIL (%d)\n", g_fail); return 1; }
    printf("WAVE_1104 OK (%ld race rounds)\n", g_rounds);
    return 0;
}

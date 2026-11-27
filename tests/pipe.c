/* Named pipes: overlapped server with a completion port, message boundaries, pending and cancelled
 * reads, broken pipes, byte pipes, and a client in another process. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#define PIPE_A L"\\\\.\\pipe\\titania_test_msg"
#define PIPE_B L"\\\\.\\pipe\\Titania_Test_Bytes"

static HANDLE go;   /* the client thread writes its second message when this is set */
static DWORD WINAPI client(void *arg)
{
    (void)arg;
    if (!WaitNamedPipeW(PIPE_A, 5000)) return 1;
    HANDLE c = CreateFileW(PIPE_A, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (c == INVALID_HANDLE_VALUE) return 2;
    DWORD mode = PIPE_READMODE_MESSAGE, n;
    SetNamedPipeHandleState(c, &mode, NULL, NULL);
    WriteFile(c, "hello", 5, &n, NULL);
    WriteFile(c, "world", 5, &n, NULL);
    WaitForSingleObject(go, 5000);
    WriteFile(c, "late", 4, &n, NULL);
    WaitForSingleObject(go, 5000);   /* reset by the server, set again when it wants the client gone */
    Sleep(100);
    CloseHandle(c);
    return 0;
}
static DWORD WINAPI byte_client(void *arg)
{
    (void)arg;
    Sleep(50);
    HANDLE c = CreateFileW(L"\\\\.\\PIPE\\titania_test_bytes", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);   /* names ignore case */
    if (c == INVALID_HANDLE_VALUE) return 1;
    DWORD n;
    WriteFile(c, "ab", 2, &n, NULL); WriteFile(c, "cd", 2, &n, NULL);
    CloseHandle(c);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) {   /* the other process: say hello with our pid */
        HANDLE c = CreateFileW(PIPE_B, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (c == INVALID_HANDLE_VALUE) return 10;
        char msg[32]; DWORD n; snprintf(msg, sizeof msg, "pid %lu", GetCurrentProcessId());
        WriteFile(c, msg, (DWORD)strlen(msg), &n, NULL);
        char reply[16] = { 0 };
        BOOL ok = ReadFile(c, reply, sizeof reply - 1, &n, NULL);
        CloseHandle(c);
        return ok && !strcmp(reply, "bye") ? 0 : 11;
    }

    /* ---- overlapped message pipe on a completion port ---- */
    HANDLE s = CreateNamedPipeW(PIPE_A, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE);
    CHECK(CreateNamedPipeW(PIPE_A, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_MESSAGE, 1, 0, 0, 0, NULL) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_ACCESS_DENIED);
    DWORD flags = 0, n;
    CHECK(GetNamedPipeInfo(s, &flags, NULL, NULL, NULL) && flags == (PIPE_SERVER_END | PIPE_TYPE_MESSAGE));
    char tmp[8];
    CHECK(!ReadFile(s, tmp, sizeof tmp, &n, NULL) && GetLastError() == ERROR_PIPE_LISTENING);
    HANDLE port = CreateIoCompletionPort(s, NULL, 0xAB, 0);
    CHECK(port != NULL);
    OVERLAPPED cov = { 0 };
    BOOL r = ConnectNamedPipe(s, &cov);
    CHECK(!r && GetLastError() == ERROR_IO_PENDING);
    go = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, client, NULL, 0, NULL);
    DWORD bytes; ULONG_PTR key; OVERLAPPED *ov;
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 5000) && key == 0xAB && ov == &cov);   /* the connect completed */
    ULONG cpid = 0;
    CHECK(GetNamedPipeClientProcessId(s, &cpid) && cpid == GetCurrentProcessId());

    /* two messages arrive as two reads */
    char buf[64]; OVERLAPPED ro = { 0 };
    for (int i = 0; i < 2; i++) {
        memset(buf, 0, sizeof buf); memset(&ro, 0, sizeof ro);
        r = ReadFile(s, buf, sizeof buf, &n, &ro);
        CHECK(r || GetLastError() == ERROR_IO_PENDING);
        CHECK(GetOverlappedResult(s, &ro, &n, TRUE) && n == 5 && !memcmp(buf, i ? "world" : "hello", 5));
        CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) && ov == &ro && bytes == 5);
    }
    /* a read with nothing to read pends until the client writes */
    memset(buf, 0, sizeof buf); memset(&ro, 0, sizeof ro);
    CHECK(!ReadFile(s, buf, sizeof buf, &n, &ro) && GetLastError() == ERROR_IO_PENDING);
    CHECK(!HasOverlappedIoCompleted(&ro));
    CHECK(!GetOverlappedResult(s, &ro, &n, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE);
    SetEvent(go);
    CHECK(GetOverlappedResult(s, &ro, &n, TRUE) && n == 4 && !memcmp(buf, "late", 4));
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) && ov == &ro);
    /* cancel a pending read */
    memset(&ro, 0, sizeof ro);
    CHECK(!ReadFile(s, buf, sizeof buf, &n, &ro) && GetLastError() == ERROR_IO_PENDING);
    CHECK(CancelIoEx(s, &ro));
    CHECK(!GetOverlappedResult(s, &ro, &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) && ov == &ro && GetLastError() == ERROR_OPERATION_ABORTED);
    /* the client goes away: a pending read ends with ERROR_BROKEN_PIPE */
    memset(&ro, 0, sizeof ro);
    CHECK(!ReadFile(s, buf, sizeof buf, &n, &ro) && GetLastError() == ERROR_IO_PENDING);
    SetEvent(go);
    CHECK(!GetOverlappedResult(s, &ro, &n, TRUE) && GetLastError() == ERROR_BROKEN_PIPE);
    WaitForSingleObject(th, 5000); CloseHandle(th);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) || GetLastError() == ERROR_BROKEN_PIPE);
    CHECK(DisconnectNamedPipe(s));
    CloseHandle(s); CloseHandle(port); CloseHandle(go);
    CHECK(CreateFileW(PIPE_A, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!WaitNamedPipeW(PIPE_A, 0) && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* ---- synchronous byte pipe ---- */
    HANDLE b = CreateNamedPipeW(PIPE_B, PIPE_ACCESS_INBOUND, PIPE_TYPE_BYTE | PIPE_WAIT, PIPE_UNLIMITED_INSTANCES, 0, 0, 0, NULL);
    CHECK(b != INVALID_HANDLE_VALUE);
    th = CreateThread(NULL, 0, byte_client, NULL, 0, NULL);
    r = ConnectNamedPipe(b, NULL);
    CHECK(r || GetLastError() == ERROR_PIPE_CONNECTED);
    WaitForSingleObject(th, 5000); CloseHandle(th);
    char all[8] = { 0 }; DWORD got = 0;
    while (got < 4 && ReadFile(b, all + got, sizeof all - 1 - got, &n, NULL) && n) got += n;
    CHECK(got == 4 && !memcmp(all, "abcd", 4));
    CHECK(!ReadFile(b, all, 4, &n, NULL) && GetLastError() == ERROR_BROKEN_PIPE);
    CHECK(DisconnectNamedPipe(b));
    CloseHandle(b);

    /* ---- a client in another process ---- */
    b = CreateNamedPipeW(PIPE_B, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 0, 0, 0, NULL);
    CHECK(b != INVALID_HANDLE_VALUE);
    char self[MAX_PATH], cmd[MAX_PATH + 16]; GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child", self);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    r = ConnectNamedPipe(b, NULL);
    CHECK(r || GetLastError() == ERROR_PIPE_CONNECTED);
    memset(buf, 0, sizeof buf);
    CHECK(ReadFile(b, buf, sizeof buf - 1, &n, NULL));
    char expect[32]; snprintf(expect, sizeof expect, "pid %lu", pi.dwProcessId);
    CHECK(!strcmp(buf, expect));
    CHECK(GetNamedPipeClientProcessId(b, &cpid) && cpid == pi.dwProcessId);
    CHECK(WriteFile(b, "bye", 3, &n, NULL));
    DWORD code = 99;
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CloseHandle(b);

    if (!fails) printf("PIPE OK\n");
    return fails;
}

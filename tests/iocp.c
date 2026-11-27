/* I/O completion ports: posting, overlapped file I/O packets, notification modes, job messages. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static HANDLE port;
static DWORD WINAPI poster(void *arg) { Sleep(100); PostQueuedCompletionStatus(port, 42, (ULONG_PTR)arg, NULL); return 0; }

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return 3;
    DWORD bytes; ULONG_PTR key; OVERLAPPED *ov;

    /* posting and waiting */
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port != NULL);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 0) && GetLastError() == WAIT_TIMEOUT && ov == NULL);
    CHECK(PostQueuedCompletionStatus(port, 7, 0x1234, (OVERLAPPED *)0x5678));
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 0) && bytes == 7 && key == 0x1234 && ov == (OVERLAPPED *)0x5678);
    HANDLE th = CreateThread(NULL, 0, poster, (void *)99, 0, NULL);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 5000) && bytes == 42 && key == 99);   /* wakes on a post from another thread */
    WaitForSingleObject(th, INFINITE); CloseHandle(th);
    for (int i = 0; i < 3; i++) PostQueuedCompletionStatus(port, i, i, NULL);
    OVERLAPPED_ENTRY e[8]; ULONG n = 0;
    CHECK(GetQueuedCompletionStatusEx(port, e, 8, &n, 0, FALSE) && n == 3 && e[0].lpCompletionKey == 0 && e[2].dwNumberOfBytesTransferred == 2);
    CHECK(!GetQueuedCompletionStatusEx(port, e, 8, &n, 10, FALSE) && GetLastError() == WAIT_TIMEOUT && n == 0);

    /* overlapped file I/O completes synchronously and still queues a packet */
    HANDLE f = CreateFileA("iocp_test.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    CHECK(CreateIoCompletionPort(f, port, 0xF11E, 0) == port);
    CHECK(CreateIoCompletionPort(f, port, 0xF11E, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);   /* one port per handle */
    OVERLAPPED wo = { 0 }; wo.Offset = 10;
    DWORD done = 0;
    CHECK(WriteFile(f, "completion", 10, &done, &wo) && done == 10);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) && key == 0xF11E && ov == &wo && bytes == 10);
    CHECK(GetOverlappedResult(f, &wo, &done, FALSE) && done == 10 && HasOverlappedIoCompleted(&wo));
    char buf[32] = { 0 }; OVERLAPPED ro = { 0 }; ro.Offset = 10;
    CHECK(ReadFile(f, buf, 10, &done, &ro) && !memcmp(buf, "completion", 10));
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) && ov == &ro && bytes == 10);
    /* reading past the end: ERROR_HANDLE_EOF, the packet carries the failure */
    OVERLAPPED eo = { 0 }; eo.Offset = 100;
    CHECK(!ReadFile(f, buf, 4, &done, &eo) && GetLastError() == ERROR_HANDLE_EOF);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1000) && ov == &eo && GetLastError() == ERROR_HANDLE_EOF);
    CHECK(!GetOverlappedResult(f, &eo, &done, TRUE) && GetLastError() == ERROR_HANDLE_EOF);
    /* the low bit of hEvent keeps an operation off the port; the event itself is still set */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    OVERLAPPED qo = { 0 }; qo.hEvent = (HANDLE)((ULONG_PTR)ev | 1);
    CHECK(WriteFile(f, "x", 1, &done, &qo));
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 50) && GetLastError() == WAIT_TIMEOUT);
    /* FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: synchronous successes queue nothing */
    CHECK(SetFileCompletionNotificationModes(f, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS));
    OVERLAPPED so = { 0 };
    CHECK(WriteFile(f, "y", 1, &done, &so));
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 50) && GetLastError() == WAIT_TIMEOUT);
    CHECK(!CancelIoEx(f, NULL) && GetLastError() == ERROR_NOT_FOUND);   /* nothing pending */
    CloseHandle(ev); CloseHandle(f);

    /* a job reports its processes to its port */
    HANDLE job = CreateJobObjectA(NULL, NULL);
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT acp = { (void *)0xBEEF, port };
    CHECK(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &acp, sizeof acp));
    char self[MAX_PATH], cmd[MAX_PATH + 16]; GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child", self);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi));
    CHECK(AssignProcessToJobObject(job, pi.hProcess));
    ResumeThread(pi.hThread);
    int seen_new = 0, seen_exit = 0, seen_zero = 0;
    for (int i = 0; i < 3; i++) {
        if (!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 10000)) break;
        CHECK(key == 0xBEEF);
        if (bytes == JOB_OBJECT_MSG_NEW_PROCESS && (DWORD)(ULONG_PTR)ov == pi.dwProcessId) seen_new++;
        if (bytes == JOB_OBJECT_MSG_EXIT_PROCESS && (DWORD)(ULONG_PTR)ov == pi.dwProcessId) seen_exit++;
        if (bytes == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) seen_zero++;
    }
    CHECK(seen_new == 1 && seen_exit == 1 && seen_zero == 1);
    DWORD code = 0;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 3);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(job);
    CloseHandle(port);

    if (!fails) printf("IOCP OK\n");
    return fails;
}

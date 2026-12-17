/* Wave 1092 (Deep Audit #45): the last unchecked tt_object_new callers. file.cpp's file_obj returns NULL when out of
 * memory (its fd closed, as the object's destroy would) and every caller fails with ERROR_NOT_ENOUGH_MEMORY;
 * services.cpp's SCM and service handles fail the same way (a service handle's g_open_refs dropped); sync.cpp's
 * tt_thread_object_new returns NULL instead of aborting (CreateThread fails). Out of memory can't be forced from a PE
 * program, so this pins the success and failure paths of every changed creator and checks that the handle count
 * stays flat over repeated create/close cycles (nothing leaks on these paths). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static DWORD handles(void) { DWORD n = 0; GetProcessHandleCount(GetCurrentProcess(), &n); return n; }
static DWORD WINAPI nop_thread(void *p) { return (DWORD)(ULONG_PTR)p; }

static void test_pipe(void)
{
    HANDLE r = NULL, w = NULL;
    SetLastError(0xdeadbeef);
    CHECK(!CreatePipe(NULL, &w, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CreatePipe(NULL) %lu", GetLastError());
    DWORD before = handles();
    for (int i = 0; i < 200; i++) {
        if (!CreatePipe(&r, &w, NULL, i & 1 ? 0 : 65536)) { CHECK(0, "CreatePipe %d: %lu", i, GetLastError()); return; }
        DWORD n = 0; char buf[4] = {0};
        if (!WriteFile(w, "abc", 3, &n, NULL) || n != 3 || !ReadFile(r, buf, 3, &n, NULL) || n != 3 || memcmp(buf, "abc", 3)) {
            CHECK(0, "pipe %d data: %lu", i, GetLastError()); CloseHandle(r); CloseHandle(w); return;
        }
        CloseHandle(r); CloseHandle(w);
    }
    CHECK(handles() == before, "handles %lu -> %lu after pipes", before, handles());
}

static void test_files(const char *dir)
{
    char path[MAX_PATH + 16], link[MAX_PATH + 16];
    snprintf(path, sizeof path, "%s\\w1092.txt", dir);
    snprintf(link, sizeof link, "%s\\w1092.lnk", dir);
    DeleteFileA(link); DeleteFileA(path);
    DWORD before = handles();
    for (int i = 0; i < 100; i++) {
        HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, i ? OPEN_EXISTING : CREATE_NEW, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) { CHECK(0, "create/open %d: %lu", i, GetLastError()); return; }
        HANDLE busy = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);   /* the share check releases the object */
        CHECK(busy == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION, "share %d: %p %lu", i, busy, GetLastError());
        CloseHandle(h);
        HANDLE d = CreateFileA(dir, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(d != INVALID_HANDLE_VALUE, "dir %d: %lu", i, GetLastError());
        CloseHandle(d);
        HANDLE nul = CreateFileA("NUL", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(nul != INVALID_HANDLE_VALUE, "NUL %d: %lu", i, GetLastError());
        CloseHandle(nul);
    }
    CHECK(handles() == before, "handles %lu -> %lu after file opens", before, handles());
    SetLastError(0xdeadbeef);
    HANDLE dir_no_bs = CreateFileA(dir, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(dir_no_bs == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED, "dir without BACKUP_SEMANTICS %p %lu", dir_no_bs, GetLastError());
    SetLastError(0xdeadbeef);
    HANDLE again = CreateFileA(path, GENERIC_READ, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(again == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS, "CREATE_NEW existing %p %lu", again, GetLastError());
    /* a link opened as itself (open_link) */
    if (CreateSymbolicLinkA(link, "w1092.txt", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        before = handles();
        for (int i = 0; i < 50; i++) {
            HANDLE l = CreateFileA(link, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
            if (l == INVALID_HANDLE_VALUE) { CHECK(0, "link %d: %lu", i, GetLastError()); break; }
            CloseHandle(l);
        }
        CHECK(handles() == before, "handles %lu -> %lu after link opens", before, handles());
        DeleteFileA(link);
    } else printf("note: no symlink (%lu), link opens skipped\n", GetLastError());
    HANDLE std = GetStdHandle(STD_ERROR_HANDLE);
    CHECK(std != INVALID_HANDLE_VALUE, "GetStdHandle %lu", GetLastError());
    CHECK(DeleteFileA(path), "delete %lu", GetLastError());
}

static void test_services(void)
{
    DWORD before = handles();
    for (int i = 0; i < 100; i++) {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        if (!scm) { CHECK(0, "OpenSCManager %d: %lu", i, GetLastError()); return; }
        SC_HANDLE s = OpenServiceW(scm, L"Winmgmt", SERVICE_QUERY_STATUS);
        CHECK(s != NULL, "OpenService Winmgmt %d: %lu", i, GetLastError());
        if (s) CloseServiceHandle(s);
        SetLastError(0xdeadbeef);
        SC_HANDLE none = OpenServiceW(scm, L"wave1092-no-such-service", SERVICE_QUERY_STATUS);
        CHECK(!none && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST, "no such service %d: %p %lu", i, (void *)none, GetLastError());
        CloseServiceHandle(scm);
    }
    CHECK(handles() == before, "handles %lu -> %lu after SCM handles", before, handles());
    SetLastError(0xdeadbeef);
    CHECK(!OpenServiceW(NULL, L"Winmgmt", SERVICE_QUERY_STATUS) && GetLastError() == ERROR_INVALID_HANDLE, "OpenService(NULL scm) %lu", GetLastError());
}

static void test_threads(void)
{
    DWORD before = handles();
    for (int i = 0; i < 100; i++) {
        HANDLE t = CreateThread(NULL, 0, nop_thread, (void *)(ULONG_PTR)(i + 1), 0, NULL);
        if (!t) { CHECK(0, "CreateThread %d: %lu", i, GetLastError()); return; }
        DWORD code = 0;
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == (DWORD)i + 1, "thread %d exit %lu", i, code);
        CloseHandle(t);
    }
    CHECK(handles() == before, "handles %lu -> %lu after threads", before, handles());
}

int main(void)
{
    char dir[MAX_PATH];
    DWORD n = GetTempPathA(sizeof dir, dir);
    if (!n || n >= sizeof dir) { printf("FAIL GetTempPath %lu\n", GetLastError()); return 1; }
    if (dir[n - 1] == '\\') dir[n - 1] = 0;
    test_pipe();
    test_files(dir);
    test_services();
    test_threads();
    if (fails) { printf("WAVE_1092 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1092 OK\n");
    return 0;
}

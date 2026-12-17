/* Wave 1076 (Deep Audit #41): every tt_object_new caller checks for NULL (out of memory) and cleans up what it
 * already holds. Out of memory can't be forced from a PE program, so this covers the paths whose order changed:
 * the object is now allocated before the resource it would own (pipe client slot, child process, xusb/hid/comm
 * state, private namespace), plus the success, failure and repeated-failure paths of the other changed creators.
 * Handle counts must stay flat across repeated failures (nothing leaks on the error paths). */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static DWORD handles(void) { DWORD n = 0; GetProcessHandleCount(GetCurrentProcess(), &n); return n; }
static DWORD WINAPI nop_thread(void *p) { return (DWORD)(ULONG_PTR)p; }

static void test_pipe(void)
{
    const WCHAR *name = L"\\\\.\\pipe\\wave1076_objnew";
    HANDLE c = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "no server: %p %lu", c, GetLastError());
    HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 512, 512, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE, "CreateNamedPipeW %lu", GetLastError());
    HANDLE c1 = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c1 != INVALID_HANDLE_VALUE, "client %lu", GetLastError());
    DWORD before = handles();
    for (int i = 0; i < 300; i++) {   /* the only instance is taken: the client's object is released on this path */
        HANDLE b = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (b != INVALID_HANDLE_VALUE || GetLastError() != ERROR_PIPE_BUSY) { CHECK(0, "busy %d: %p %lu", i, b, GetLastError()); break; }
    }
    CHECK(handles() == before, "handles %lu -> %lu after busy opens", before, handles());
    DWORD n = 0; char buf[8] = {0};
    CHECK(WriteFile(c1, "ping", 4, &n, NULL) && n == 4, "write %lu", GetLastError());
    CHECK(ReadFile(s, buf, sizeof buf, &n, NULL) && n == 4 && !memcmp(buf, "ping", 4), "read %lu", GetLastError());
    CloseHandle(c1); CloseHandle(s);
}

static void test_threads(void)
{
    DWORD before = handles();
    for (int i = 0; i < 100; i++) {
        HANDLE t = CreateThread(NULL, 0, nop_thread, (void *)(ULONG_PTR)i, 0, NULL);
        if (!t) { CHECK(0, "CreateThread %d: %lu", i, GetLastError()); break; }
        WaitForSingleObject(t, INFINITE);
        DWORD code = 0; GetExitCodeThread(t, &code);
        CHECK(code == (DWORD)i, "exit code %lu != %d", code, i);
        CloseHandle(t);
    }
    CHECK(handles() == before, "handles %lu -> %lu after threads", before, handles());
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "thread snapshot %lu", GetLastError());
    THREADENTRY32 te = { sizeof te };
    CHECK(Thread32First(snap, &te), "Thread32First %lu", GetLastError());
    CloseHandle(snap);
}

static void test_sections(const WCHAR *file)
{
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"wave1076_section");
    CHECK(m && GetLastError() == 0, "named section %p %lu", m, GetLastError());
    char *v = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    if (v) strcpy(v, "shared");
    HANDLE o = OpenFileMappingW(FILE_MAP_READ, FALSE, L"wave1076_section");
    CHECK(o != NULL, "OpenFileMappingW %lu", GetLastError());
    char *r = o ? MapViewOfFile(o, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(r && !strcmp(r, "shared"), "shared data");
    if (r) UnmapViewOfFile(r);
    if (v) UnmapViewOfFile(v);
    if (o) CloseHandle(o);
    if (m) CloseHandle(m);
    SetLastError(0xdead);
    CHECK(!OpenFileMappingW(FILE_MAP_READ, FALSE, L"wave1076_section") && GetLastError() == ERROR_FILE_NOT_FOUND, "gone: %lu", GetLastError());
    HANDLE f = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "open file %lu", GetLastError());
    HANDLE fm = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL);
    CHECK(fm != NULL, "file section %lu", GetLastError());
    HANDLE fn = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, L"wave1076_filesection");
    CHECK(fn != NULL, "named file section %lu", GetLastError());
    HANDLE fo = OpenFileMappingW(FILE_MAP_READ, FALSE, L"wave1076_filesection");
    CHECK(fo != NULL, "open named file section %lu", GetLastError());
    CHECK(!CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READONLY | SEC_IMAGE, 0, 4096, NULL) && GetLastError() == ERROR_BAD_EXE_FORMAT,
          "SEC_IMAGE without a file: %lu", GetLastError());
    HANDLE ro = ReOpenFile(f, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    CHECK(ro != INVALID_HANDLE_VALUE, "ReOpenFile %lu", GetLastError());
    CHECK(ReOpenFile(f, GENERIC_READ, FILE_SHARE_READ, 1) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "ReOpenFile flags %lu", GetLastError());
    if (ro != INVALID_HANDLE_VALUE) CloseHandle(ro);
    if (fo) CloseHandle(fo);
    if (fn) CloseHandle(fn);
    if (fm) CloseHandle(fm);
    CloseHandle(f);
}

static void test_find(const WCHAR *dir, const WCHAR *file)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(file, &fd);
    CHECK(h != INVALID_HANDLE_VALUE && !wcscmp(fd.cFileName, L"wave1076.tmp"), "FindFirstFileW %lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
    WCHAR bad[MAX_PATH]; swprintf(bad, MAX_PATH, L"%ls\\no_such_dir_1076\\*", dir);
    CHECK(FindFirstFileW(bad, &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "missing dir %lu", GetLastError());
    WIN32_FIND_STREAM_DATA sd;
    h = FindFirstStreamW(file, FindStreamInfoStandard, &sd, 0);
    CHECK(h != INVALID_HANDLE_VALUE && !wcscmp(sd.cStreamName, L"::$DATA"), "FindFirstStreamW %lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
    WCHAR link[MAX_PATH]; DWORD len = MAX_PATH;
    h = FindFirstFileNameW(file, 0, &len, link);
    CHECK(h != INVALID_HANDLE_VALUE && wcsstr(link, L"wave1076.tmp"), "FindFirstFileNameW %lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
    HANDLE w = FindFirstChangeNotificationW(dir, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    CHECK(w != INVALID_HANDLE_VALUE, "FindFirstChangeNotificationW %lu", GetLastError());
    if (w != INVALID_HANDLE_VALUE) FindCloseChangeNotification(w);
    CHECK(FindFirstChangeNotificationW(file, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_DIRECTORY,
          "change notification on a file %lu", GetLastError());
}

static void test_named_objects(void)
{
    HANDLE e1 = CreateEventW(NULL, TRUE, FALSE, L"wave1076_event");
    CHECK(e1 && GetLastError() == 0, "named event %lu", GetLastError());
    HANDLE e2 = CreateEventW(NULL, TRUE, FALSE, L"wave1076_event");
    CHECK(e2 && GetLastError() == ERROR_ALREADY_EXISTS, "second event %lu", GetLastError());
    SetEvent(e1);
    CHECK(e2 && WaitForSingleObject(e2, 0) == WAIT_OBJECT_0, "same event");
    CloseHandle(e2); CloseHandle(e1);
    HANDLE bd = CreateBoundaryDescriptorW(L"wave1076", 0);
    CHECK(bd != NULL, "CreateBoundaryDescriptorW %lu", GetLastError());
    HANDLE ns = bd ? CreatePrivateNamespaceW(NULL, bd, L"wave1076ns") : NULL;
    CHECK(ns != NULL, "CreatePrivateNamespaceW %lu", GetLastError());
    CHECK(!CreatePrivateNamespaceW(NULL, bd, L"wave1076ns") && GetLastError() == ERROR_ALREADY_EXISTS, "second namespace %lu", GetLastError());
    if (ns) ClosePrivateNamespace(ns, 0);
    if (bd) DeleteBoundaryDescriptor(bd);
    HANDLE j1 = CreateJobObjectW(NULL, L"wave1076_job");
    CHECK(j1 != NULL, "job %lu", GetLastError());
    HANDLE j2 = CreateJobObjectW(NULL, L"wave1076_job");
    CHECK(j2 && GetLastError() == ERROR_ALREADY_EXISTS, "second job %lu", GetLastError());
    if (j2) CloseHandle(j2);
    if (j1) CloseHandle(j1);
    HKEY k;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k) == ERROR_SUCCESS, "RegOpenKeyExW");
    RegCloseKey(k);
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\NoSuchKey1076", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "missing key");
    REASON_CONTEXT rc = { POWER_REQUEST_CONTEXT_VERSION, POWER_REQUEST_CONTEXT_SIMPLE_STRING };
    rc.Reason.SimpleReasonString = L"wave1076";
    HANDLE pr = PowerCreateRequest(&rc);
    CHECK(pr != INVALID_HANDLE_VALUE, "PowerCreateRequest %lu", GetLastError());
    if (pr != INVALID_HANDLE_VALUE) CloseHandle(pr);
    rc.Version = 1;
    CHECK(PowerCreateRequest(&rc) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "bad version %lu", GetLastError());
}

static void test_process(void)
{
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(p && GetProcessId(p) == GetCurrentProcessId(), "OpenProcess self %lu", GetLastError());
    if (p) CloseHandle(p);
    CHECK(!OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "pid 0 %lu", GetLastError());
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 16];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 16, L"\"%ls\" child", exe);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW %lu", GetLastError());
    if (!ok) return;
    CHECK(pi.dwThreadId && GetThreadId(pi.hThread) == pi.dwThreadId, "child thread id %lu", pi.dwThreadId);
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 76, "child exit code %lu", code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}

static void test_sockets(void)
{
    WSADATA wd;
    CHECK(!WSAStartup(MAKEWORD(2, 2), &wd), "WSAStartup");
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(l != INVALID_SOCKET, "socket %d", WSAGetLastError());
    struct sockaddr_in a = { AF_INET }; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int al = sizeof a;
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 1) && !getsockname(l, (struct sockaddr *)&a, &al), "listen %d", WSAGetLastError());
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(!connect(c, (struct sockaddr *)&a, sizeof a), "connect %d", WSAGetLastError());
    SOCKET s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET, "accept %d", WSAGetLastError());
    char b[4] = {0};
    CHECK(send(c, "abc", 3, 0) == 3 && recv(s, b, sizeof b, 0) == 3 && !memcmp(b, "abc", 3), "data");
    closesocket(s); closesocket(c); closesocket(l);
    WSACleanup();
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return 76;
    WCHAR dir[MAX_PATH], file[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    size_t n = wcslen(dir); if (n && dir[n - 1] == L'\\') dir[n - 1] = 0;
    swprintf(file, MAX_PATH, L"%ls\\wave1076.tmp", dir);
    HANDLE f = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w; WriteFile(f, "wave1076", 8, &w, NULL); CloseHandle(f);
    test_pipe();
    test_threads();
    test_sections(file);
    test_find(dir, file);
    test_named_objects();
    test_process();
    test_sockets();
    DeleteFileW(file);
    if (!fails) printf("WAVE_1076 OK\n");
    return fails;
}

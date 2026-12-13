#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

static void test_normal_io(void)
{
    HANDLE h = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && h != NULL, "NUL open failed err=%lu", (unsigned long)GetLastError());
    if (h != INVALID_HANDLE_VALUE && h != NULL) {
        DWORD wr = 0;
        CHECK(WriteFile(h, "abc", 3, &wr, NULL) && wr == 3, "NUL write failed err=%lu", (unsigned long)GetLastError());
        CloseHandle(h);
    }

    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, NULL, 0), "CreatePipe failed err=%lu", (unsigned long)GetLastError());
    if (pr && pw) {
        DWORD wr = 0, rd = 0;
        char buf[16] = {0};
        CHECK(WriteFile(pw, "w882", 4, &wr, NULL) && wr == 4, "pipe write failed");
        CHECK(ReadFile(pr, buf, 4, &rd, NULL) && rd == 4 && memcmp(buf, "w882", 4) == 0, "pipe read mismatch");
        CloseHandle(pr);
        CloseHandle(pw);
    }

    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\titania_w882_norm_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && srv != NULL, "CreateNamedPipeW failed err=%lu", (unsigned long)GetLastError());
    if (srv != INVALID_HANDLE_VALUE && srv != NULL) {
        HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE && cli != NULL, "pipe client open failed err=%lu", (unsigned long)GetLastError());
        if (cli != INVALID_HANDLE_VALUE && cli != NULL) {
            DWORD wr = 0, rd = 0;
            char buf[16] = {0};
            CHECK(WriteFile(cli, "ping", 4, &wr, NULL) && wr == 4, "named pipe cli write failed");
            CHECK(ReadFile(srv, buf, 4, &rd, NULL) && rd == 4 && memcmp(buf, "ping", 4) == 0, "named pipe srv read failed");
            CloseHandle(cli);
        }
        CloseHandle(srv);
    }
}

static void test_handle_exhaustion(void)
{
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH], dpath[MAX_PATH], pname[128], pname2[128];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed");
    wsprintfW(fpath, L"%sw882_f_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    wsprintfW(dpath, L"%sw882_d_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    wsprintfW(pname, L"\\\\.\\pipe\\titania_w882_exh_%lu", (unsigned long)GetCurrentProcessId());
    wsprintfW(pname2, L"\\\\.\\pipe\\titania_w882_exh2_%lu", (unsigned long)GetCurrentProcessId());

    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "seed file create failed");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    CreateDirectoryW(dpath, NULL);

    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "seed named pipe failed");

    const size_t cap = 70000;
    HANDLE *fill = (HANDLE *)calloc(cap, sizeof(HANDLE));
    CHECK(fill != NULL, "calloc failed");
    size_t count = 0;
    if (fill) {
        while (count < cap) {
            HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
            if (!e) break;
            fill[count++] = e;
        }
    }
    CHECK(count > 1000 && count < cap, "expected handle table exhaustion, got count=%zu", count);

    /* 0 free slots: verify clean failure, INVALID_HANDLE_VALUE (not NULL), and no delete_on_close side effects */
    SetLastError(0);
    HANDLE h = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE, "NUL under exhaustion returned %p", h);
    CHECK(GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "NUL exhaustion err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    h = CreateFileW(fpath, GENERIC_READ | DELETE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(h == INVALID_HANDLE_VALUE, "file open under exhaustion returned %p", h);
    CHECK(GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "file exhaustion err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    h = CreateFileW(dpath, GENERIC_READ | DELETE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(h == INVALID_HANDLE_VALUE, "dir open under exhaustion returned %p", h);
    CHECK(GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "dir exhaustion err=%lu", (unsigned long)GetLastError());

    HANDLE pr = (HANDLE)(ULONG_PTR)0x1234, pw = (HANDLE)(ULONG_PTR)0x5678;
    SetLastError(0);
    CHECK(!CreatePipe(&pr, &pw, NULL, 0), "CreatePipe under 0-slot exhaustion succeeded");
    CHECK(GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "CreatePipe 0-slot err=%lu", (unsigned long)GetLastError());
    CHECK(pr == (HANDLE)(ULONG_PTR)0x1234 && pw == (HANDLE)(ULONG_PTR)0x5678, "CreatePipe clobbered out handles");

    SetLastError(0);
    h = CreateNamedPipeW(pname2, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 1000, NULL);
    CHECK(h == INVALID_HANDLE_VALUE, "CreateNamedPipeW under exhaustion returned %p", h);
    CHECK(GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "CreateNamedPipeW exhaustion err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    h = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE, "pipe client under exhaustion returned %p", h);
    CHECK(GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "pipe client exhaustion err=%lu", (unsigned long)GetLastError());

    /* Free exactly 1 slot: CreatePipe must roll back the 1st handle cleanly so the slot stays reusable */
    if (count > 0) {
        CloseHandle(fill[--count]);
        SetLastError(0);
        CHECK(!CreatePipe(&pr, &pw, NULL, 0), "CreatePipe under 1-slot exhaustion succeeded");
        CHECK(GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "CreatePipe 1-slot err=%lu", (unsigned long)GetLastError());
        h = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE && h != NULL, "1 free slot was leaked by failed CreatePipe, err=%lu", (unsigned long)GetLastError());
        if (h != INVALID_HANDLE_VALUE && h != NULL) CloseHandle(h);
    }

    for (size_t i = 0; i < count; i++) CloseHandle(fill[i]);
    free(fill);
    if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);

    /* Ensure failed DELETE_ON_CLOSE opens did not delete the file or directory */
    CHECK(GetFileAttributesW(fpath) != INVALID_FILE_ATTRIBUTES, "exhausted DELETE_ON_CLOSE deleted file!");
    CHECK(GetFileAttributesW(dpath) != INVALID_FILE_ATTRIBUTES, "exhausted DELETE_ON_CLOSE deleted dir!");
    DeleteFileW(fpath);
    RemoveDirectoryW(dpath);
}

static void *g_guard_page = NULL;
static volatile LONG g_data_av_seen = 0;
static volatile LONG g_null_exec_seen = 0;

static LONG CALLBACK w882_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        ULONG_PTR addr = ep->ExceptionRecord->ExceptionInformation[1];
        if (g_guard_page && addr == (ULONG_PTR)g_guard_page) {
            DWORD oldp = 0;
            VirtualProtect(g_guard_page, 4096, PAGE_READWRITE, &oldp);
            InterlockedIncrement(&g_data_av_seen);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (ep->ExceptionRecord->ExceptionAddress == NULL) {
            InterlockedIncrement(&g_null_exec_seen);
#ifdef _WIN64
            ep->ContextRecord->Rip = *(DWORD64 *)ep->ContextRecord->Rsp;
            ep->ContextRecord->Rsp += 8;
#else
            ep->ContextRecord->Eip = *(DWORD *)ep->ContextRecord->Esp;
            ep->ContextRecord->Esp += 4;
#endif
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_seh_faults(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, w882_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");

    g_guard_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_guard_page != NULL, "VirtualAlloc failed");
    if (g_guard_page) {
        volatile DWORD *p = (volatile DWORD *)g_guard_page;
        *p = 0x57383832u;
        CHECK(*p == 0x57383832u && g_data_av_seen == 1, "data AV recovery failed (%ld)", (long)g_data_av_seen);
        VirtualFree(g_guard_page, 0, MEM_RELEASE);
        g_guard_page = NULL;
    }

    /* Call through NULL pointer to exercise execute-fault pc < 0x10000 and debug fault logging */
    void (*volatile null_fn)(void) = NULL;
    null_fn();
    CHECK(g_null_exec_seen == 1, "NULL exec AV recovery failed (%ld)", (long)g_null_exec_seen);

    if (vh) RemoveVectoredExceptionHandler(vh);
}

static void test_env_growth(void)
{
    WCHAR name[32], val[64], out[64];
    for (int i = 0; i < 300; i++) {
        wsprintfW(name, L"TITANIA_W882_ENV_%d", i);
        wsprintfW(val, L"value_%d_payload", i);
        CHECK(SetEnvironmentVariableW(name, val), "SetEnvironmentVariableW(%d) failed", i);
    }
    for (int i = 0; i < 300; i += 10) {
        wsprintfW(name, L"TITANIA_W882_ENV_%d", i);
        wsprintfW(val, L"updated_%d", i);
        CHECK(SetEnvironmentVariableW(name, val), "SetEnvironmentVariableW update(%d) failed", i);
    }
    for (int i = 0; i < 300; i++) {
        wsprintfW(name, L"TITANIA_W882_ENV_%d", i);
        if (i % 10 == 0) wsprintfW(val, L"updated_%d", i);
        else wsprintfW(val, L"value_%d_payload", i);
        DWORD n = GetEnvironmentVariableW(name, out, 64);
        CHECK(n > 0 && lstrcmpW(out, val) == 0, "GetEnvironmentVariableW(%d) mismatch", i);
    }
    for (int i = 0; i < 300; i++) {
        wsprintfW(name, L"TITANIA_W882_ENV_%d", i);
        CHECK(SetEnvironmentVariableW(name, NULL), "unset env(%d) failed", i);
    }
    SetLastError(0);
    CHECK(GetEnvironmentVariableW(L"TITANIA_W882_ENV_0", out, 64) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "unset env still present");
}

int main(void)
{
    test_normal_io();
    test_handle_exhaustion();
    test_seh_faults();
    test_env_growth();
    if (failures) {
        fprintf(stderr, "WAVE_882 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("WAVE_882 OK\n");
    return 0;
}

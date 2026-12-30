#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef struct _IO_STATUS_BLOCK {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK;

typedef NTSTATUS (WINAPI *pNtReadFile)(
    HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (WINAPI *pNtWriteFile)(
    HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK *, const void *, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (WINAPI *pNtLockFile)(
    HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK *, PLARGE_INTEGER, PLARGE_INTEGER, ULONG, BOOLEAN, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtNotifyChangeDirectoryFile)(
    HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK *, PVOID, ULONG, ULONG, BOOLEAN);

static pNtReadFile fnNtReadFile;
static pNtWriteFile fnNtWriteFile;
static pNtLockFile fnNtLockFile;
static pNtNotifyChangeDirectoryFile fnNtNotifyChangeDirectoryFile;

static int g_failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

/* ---- 1. TerminateThread during blocking ConnectNamedPipe & CallNamedPipeW ---- */
struct pipe_ctx {
    HANDLE hPipe;
    HANDLE hReady;
    const WCHAR *name;
};

static DWORD WINAPI connect_pipe_thread(void *arg)
{
    struct pipe_ctx *c = (struct pipe_ctx *)arg;
    SetEvent(c->hReady);
    ConnectNamedPipe(c->hPipe, NULL);
    return 0;
}

static DWORD WINAPI call_pipe_thread(void *arg)
{
    struct pipe_ctx *c = (struct pipe_ctx *)arg;
    char req[8] = "ping", rep[16];
    DWORD got = 0;
    SetEvent(c->hReady);
    CallNamedPipeW(c->name, req, 4, rep, sizeof(rep), &got, 5000);
    return 0;
}

static void test_pipe_terminate(void)
{
    WCHAR pname[128];
    DWORD pid = GetCurrentProcessId();

    for (int i = 0; i < 6; i++) {
        wsprintfW(pname, L"\\\\.\\pipe\\tt_h48_ter08_conn_%lu_%d", (unsigned long)pid, i);
        HANDLE hp = CreateNamedPipeW(
            pname, PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1, 4096, 4096, 1000, NULL);
        CHECK(hp != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed err=%lu", (unsigned long)GetLastError());
        if (hp == INVALID_HANDLE_VALUE) continue;

        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct pipe_ctx ctx = { hp, ev, pname };
        HANDLE th = CreateThread(NULL, 0, connect_pipe_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread connect_pipe failed");
        WaitForSingleObject(ev, 5000);
        Sleep(25);
        BOOL tok = TerminateThread(th, 0x4801);
        CHECK(tok, "TerminateThread ConnectNamedPipe failed err=%lu", (unsigned long)GetLastError());
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated ConnectNamedPipe thread hung");
        CloseHandle(th);
        CloseHandle(ev);

        /* Pipe handle must close cleanly without hanging on stuck sync_connects or leaked ref */
        CHECK(CloseHandle(hp), "CloseHandle pipe failed err=%lu", (unsigned long)GetLastError());

        /* Re-creating the exact same 1-instance pipe name must succeed immediately */
        HANDLE hp2 = CreateNamedPipeW(
            pname, PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1, 4096, 4096, 1000, NULL);
        CHECK(hp2 != INVALID_HANDLE_VALUE, "re-CreateNamedPipeW after TerminateThread failed err=%lu", (unsigned long)GetLastError());
        if (hp2 != INVALID_HANDLE_VALUE) CloseHandle(hp2);
    }

    /* Also exercise TerminateThread during blocking CallNamedPipeW */
    for (int i = 0; i < 4; i++) {
        wsprintfW(pname, L"\\\\.\\pipe\\tt_h48_ter08_call_%lu_%d", (unsigned long)pid, i);
        HANDLE srv = CreateNamedPipeW(
            pname, PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1, 4096, 4096, 1000, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW(call) failed");
        if (srv == INVALID_HANDLE_VALUE) continue;

        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct pipe_ctx ctx = { srv, ev, pname };
        HANDLE th = CreateThread(NULL, 0, call_pipe_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread call_pipe failed");
        WaitForSingleObject(ev, 5000);
        BOOL cok = ConnectNamedPipe(srv, NULL) || GetLastError() == ERROR_PIPE_CONNECTED;
        CHECK(cok, "server ConnectNamedPipe failed err=%lu", (unsigned long)GetLastError());
        /* Client is now blocked inside TransactNamedPipe waiting for server reply; terminate it. */
        Sleep(25);
        CHECK(TerminateThread(th, 0x4802), "TerminateThread CallNamedPipeW failed");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated CallNamedPipeW thread hung");
        CloseHandle(th);
        CloseHandle(ev);

        /* Drain request and verify peer handle was truly closed (next read must see broken pipe) */
        char tmp[16];
        DWORD rd = 0;
        if (ReadFile(srv, tmp, sizeof(tmp), &rd, NULL)) {
            BOOL ok2 = ReadFile(srv, tmp, sizeof(tmp), &rd, NULL);
            DWORD e2 = GetLastError();
            CHECK(!ok2 && (e2 == ERROR_BROKEN_PIPE || e2 == ERROR_PIPE_NOT_CONNECTED),
                  "CallNamedPipeW client handle leaked after TerminateThread (ok=%d err=%lu)", ok2, (unsigned long)e2);
        }
        DisconnectNamedPipe(srv);
        CloseHandle(srv);
    }
}

/* ---- 2. TerminateThread during blocking LockFileEx & NtLockFile ---- */
struct lock_ctx {
    HANDLE hFile;
    HANDLE hEv;
    HANDLE hReady;
    int use_nt;
};

static DWORD WINAPI lock_wait_thread(void *arg)
{
    struct lock_ctx *c = (struct lock_ctx *)arg;
    SetEvent(c->hReady);
    if (!c->use_nt) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        LockFileEx(c->hFile, LOCKFILE_EXCLUSIVE_LOCK, 0, 64, 0, &ov);
    } else {
        IO_STATUS_BLOCK iosb = { { 0 }, 0 };
        LARGE_INTEGER off, len;
        off.QuadPart = 0;
        len.QuadPart = 64;
        fnNtLockFile(c->hFile, c->hEv, NULL, NULL, &iosb, &off, &len, 0, FALSE, TRUE);
    }
    return 0;
}

static void test_file_lock_terminate(void)
{
    WCHAR tdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    DWORD pid = GetCurrentProcessId();

    for (int mode = 0; mode < 2; mode++) {
        for (int i = 0; i < 4; i++) {
            wsprintfW(path, L"%stt_h48_ter08_lk_%lu_%d_%d.bin", tdir, (unsigned long)pid, mode, i);
            HANDLE h1 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h1 != INVALID_HANDLE_VALUE, "CreateFileW h1 failed err=%lu", (unsigned long)GetLastError());
            if (h1 == INVALID_HANDLE_VALUE) continue;
            DWORD wr = 0;
            char data[128];
            memset(data, 'A', sizeof(data));
            WriteFile(h1, data, sizeof(data), &wr, NULL);

            HANDLE h2 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h2 != INVALID_HANDLE_VALUE, "CreateFileW h2 failed err=%lu", (unsigned long)GetLastError());

            OVERLAPPED ov1;
            memset(&ov1, 0, sizeof(ov1));
            CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 64, 0, &ov1),
                  "initial LockFileEx failed err=%lu", (unsigned long)GetLastError());

            HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE nt_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct lock_ctx ctx = { h2, nt_ev, ready, mode };
            HANDLE th = CreateThread(NULL, 0, lock_wait_thread, &ctx, 0, NULL);
            CHECK(th != NULL, "CreateThread lock_wait failed");
            WaitForSingleObject(ready, 5000);
            Sleep(25);
            CHECK(TerminateThread(th, 0x4803), "TerminateThread lock_wait failed");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated lock_wait thread hung");
            CloseHandle(th);
            CloseHandle(ready);
            CloseHandle(nt_ev);

            /* Release h1's lock; h2 must immediately acquire exclusive lock (proving no leaked lock/waiter) */
            CHECK(UnlockFileEx(h1, 0, 64, 0, &ov1), "UnlockFileEx h1 failed");
            OVERLAPPED ov2;
            memset(&ov2, 0, sizeof(ov2));
            CHECK(LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 64, 0, &ov2),
                  "LockFileEx h2 after TerminateThread failed (mode=%d err=%lu)", mode, (unsigned long)GetLastError());
            UnlockFileEx(h2, 0, 64, 0, &ov2);

            CloseHandle(h2);
            CloseHandle(h1);
            CHECK(DeleteFileW(path), "DeleteFileW after lock TerminateThread failed (mode=%d err=%lu)", mode, (unsigned long)GetLastError());
        }
    }
}

/* ---- 3. TerminateThread during blocking ReadDirectoryChangesW & NtNotifyChangeDirectoryFile ---- */
struct dir_ctx {
    HANDLE hDir;
    HANDLE hEv;
    HANDLE hReady;
    int use_nt;
};

static DWORD WINAPI dirwatch_thread(void *arg)
{
    struct dir_ctx *c = (struct dir_ctx *)arg;
    BYTE buf[1024];
    DWORD ret = 0;
    SetEvent(c->hReady);
    if (!c->use_nt) {
        ReadDirectoryChangesW(c->hDir, buf, sizeof(buf), FALSE,
                              FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
                              &ret, NULL, NULL);
    } else {
        IO_STATUS_BLOCK iosb = { { 0 }, 0 };
        fnNtNotifyChangeDirectoryFile(c->hDir, c->hEv, NULL, NULL, &iosb,
                                      buf, sizeof(buf), FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
    }
    return 0;
}

static void test_dirwatch_terminate(void)
{
    WCHAR tdir[MAX_PATH], dpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    DWORD pid = GetCurrentProcessId();

    for (int mode = 0; mode < 2; mode++) {
        for (int i = 0; i < 4; i++) {
            wsprintfW(dpath, L"%stt_h48_ter08_dw_%lu_%d_%d", tdir, (unsigned long)pid, mode, i);
            RemoveDirectoryW(dpath);
            CHECK(CreateDirectoryW(dpath, NULL), "CreateDirectoryW failed err=%lu", (unsigned long)GetLastError());
            HANDLE hd = CreateFileW(dpath, FILE_LIST_DIRECTORY,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            CHECK(hd != INVALID_HANDLE_VALUE, "CreateFileW dir failed err=%lu", (unsigned long)GetLastError());
            if (hd == INVALID_HANDLE_VALUE) { RemoveDirectoryW(dpath); continue; }

            HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE nt_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct dir_ctx ctx = { hd, nt_ev, ready, mode };
            HANDLE th = CreateThread(NULL, 0, dirwatch_thread, &ctx, 0, NULL);
            CHECK(th != NULL, "CreateThread dirwatch failed");
            WaitForSingleObject(ready, 5000);
            Sleep(25);
            CHECK(TerminateThread(th, 0x4804), "TerminateThread dirwatch failed");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated dirwatch thread hung");
            CloseHandle(th);
            CloseHandle(ready);
            CloseHandle(nt_ev);

            /* CloseHandle must not hang on stranded sio_on, and RemoveDirectoryW must succeed (zero leaked dir ref) */
            CHECK(CloseHandle(hd), "CloseHandle dir failed");
            CHECK(RemoveDirectoryW(dpath), "RemoveDirectoryW after dirwatch TerminateThread failed (mode=%d err=%lu)",
                  mode, (unsigned long)GetLastError());
        }
    }
}

/* ---- 4. TerminateThread during blocking Winsock recv ---- */
struct sock_ctx {
    SOCKET s;
    HANDLE hReady;
};

static DWORD WINAPI sock_recv_thread(void *arg)
{
    struct sock_ctx *c = (struct sock_ctx *)arg;
    char buf[64];
    SetEvent(c->hReady);
    recv(c->s, buf, sizeof(buf), 0);
    return 0;
}

static void test_winsock_terminate(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup failed");

    for (int i = 0; i < 6; i++) {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(ls != INVALID_SOCKET, "listen socket failed");
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind failed");
        CHECK(listen(ls, 4) == 0, "listen failed");
        int salen = sizeof(sa);
        CHECK(getsockname(ls, (struct sockaddr *)&sa, &salen) == 0, "getsockname failed");

        SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(connect(cs, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect failed");
        SOCKET ss = accept(ls, NULL, NULL);
        CHECK(ss != INVALID_SOCKET, "accept failed");
        closesocket(ls);

        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct sock_ctx ctx = { ss, ready };
        HANDLE th = CreateThread(NULL, 0, sock_recv_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread sock_recv failed");
        WaitForSingleObject(ready, 5000);
        Sleep(25);
        CHECK(TerminateThread(th, 0x4805), "TerminateThread sock_recv failed");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated sock_recv thread hung");
        CloseHandle(th);
        CloseHandle(ready);

        /* Closing ss must release the underlying fd and deliver FIN to cs immediately */
        CHECK(closesocket(ss) == 0, "closesocket(ss) failed");
        DWORD rcv_to = 2000;
        setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rcv_to, sizeof(rcv_to));
        char buf[16];
        int r = recv(cs, buf, sizeof(buf), 0);
        CHECK(r == 0, "peer recv did not see FIN after TerminateThread+closesocket (r=%d wsa=%d)", r, WSAGetLastError());
        closesocket(cs);
    }

    WSACleanup();
}

/* ---- 5. TerminateThread during blocking NtReadFile + reg file NtWriteFile/NtReadFile ---- */
struct ntread_ctx {
    HANDLE hr;
    HANDLE hEv;
    HANDLE hReady;
};

static DWORD WINAPI ntread_pipe_thread(void *arg)
{
    struct ntread_ctx *c = (struct ntread_ctx *)arg;
    IO_STATUS_BLOCK iosb = { { 0 }, 0 };
    char buf[32];
    SetEvent(c->hReady);
    fnNtReadFile(c->hr, c->hEv, NULL, NULL, &iosb, buf, sizeof(buf), NULL, NULL);
    return 0;
}

static void test_nt_read_write_terminate(void)
{
    for (int i = 0; i < 6; i++) {
        HANDLE hr = NULL, hw = NULL;
        CHECK(CreatePipe(&hr, &hw, NULL, 0), "CreatePipe failed");
        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE nt_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct ntread_ctx ctx = { hr, nt_ev, ready };
        HANDLE th = CreateThread(NULL, 0, ntread_pipe_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread ntread failed");
        WaitForSingleObject(ready, 5000);
        Sleep(25);
        CHECK(TerminateThread(th, 0x4806), "TerminateThread NtReadFile failed");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated NtReadFile thread hung");
        CloseHandle(th);
        CloseHandle(ready);
        CloseHandle(nt_ev);

        /* Close read end: if fobj ref leaked in nt_read_slow_ms, WriteFile would still succeed */
        CHECK(CloseHandle(hr), "CloseHandle(hr) failed");
        DWORD wr = 0;
        BOOL wok = WriteFile(hw, "z", 1, &wr, NULL);
        DWORD we = GetLastError();
        CHECK(!wok && (we == ERROR_BROKEN_PIPE || we == ERROR_NO_DATA),
              "NtReadFile pipe read-end ref leaked after TerminateThread (wok=%d err=%lu)", wok, (unsigned long)we);
        CloseHandle(hw);
    }

    /* Regular-file fast path (nt_write_reg_ms / nt_read_reg_ms) sanity + DeleteFileW */
    WCHAR tdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    wsprintfW(path, L"%stt_h48_ter08_reg_%lu.bin", tdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW reg failed");
    if (hf != INVALID_HANDLE_VALUE) {
        IO_STATUS_BLOCK iosb = { { 0 }, 0 };
        const char msg[] = "H48-TER-08-OK";
        NTSTATUS st = fnNtWriteFile(hf, NULL, NULL, NULL, &iosb, msg, (ULONG)sizeof(msg), NULL, NULL);
        CHECK(st == 0 && iosb.Information == sizeof(msg), "NtWriteFile reg failed st=0x%lx", (unsigned long)st);
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        char rbuf[32] = { 0 };
        st = fnNtReadFile(hf, NULL, NULL, NULL, &iosb, rbuf, (ULONG)sizeof(msg), NULL, NULL);
        CHECK(st == 0 && iosb.Information == sizeof(msg) && memcmp(rbuf, msg, sizeof(msg)) == 0,
              "NtReadFile reg failed st=0x%lx", (unsigned long)st);
        CloseHandle(hf);
        CHECK(DeleteFileW(path), "DeleteFileW reg failed err=%lu", (unsigned long)GetLastError());
    }
}

/* ---- 6. User32 hook invoke/reap & TerminateThread inside hook callback ---- */
static volatile LONG g_hook_hits = 0;
static HANDLE g_in_hook_ev = NULL;
static LRESULT CALLBACK test_cwp_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0) InterlockedIncrement(&g_hook_hits);
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK test_term_in_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && lp) {
        const CWPSTRUCT *c = (const CWPSTRUCT *)lp;
        if (c->message == WM_APP + 0x48 && g_in_hook_ev) {
            SetEvent(g_in_hook_ev);
            Sleep(60000);
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static DWORD WINAPI hook_term_thread(void *arg)
{
    (void)arg;
    HHOOK hh = SetWindowsHookExW(WH_CALLWNDPROC, test_term_in_hook, NULL, GetCurrentThreadId());
    if (!hh) return 1;
    HWND hw = CreateWindowExW(0, L"STATIC", L"h48_ht", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (hw) SendMessageW(hw, WM_APP + 0x48, 0, 0);
    UnhookWindowsHookEx(hh);
    return 0;
}

static void test_user32_hooks_sanity(void)
{
    HHOOK hh = SetWindowsHookExW(WH_CALLWNDPROC, test_cwp_hook, NULL, GetCurrentThreadId());
    CHECK(hh != NULL, "SetWindowsHookExW failed err=%lu", (unsigned long)GetLastError());
    if (hh) {
        HWND hw = CreateWindowExW(0, L"STATIC", L"h48", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (hw) {
            SendMessageW(hw, WM_NULL, 0, 0);
            DestroyWindow(hw);
        }
        CHECK(g_hook_hits > 0, "WH_CALLWNDPROC hook did not fire");
        CHECK(UnhookWindowsHookEx(hh), "UnhookWindowsHookEx failed");
    }

    /* TerminateThread while victim is inside WH_CALLWNDPROC callback: h_undo must drop h->state */
    g_in_hook_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, hook_term_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread hook_term failed");
    if (th) {
        CHECK(WaitForSingleObject(g_in_hook_ev, 5000) == WAIT_OBJECT_0, "victim did not enter WH_CALLWNDPROC");
        Sleep(15);
        CHECK(TerminateThread(th, 0x4807), "TerminateThread in hook failed");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated hook thread hung");
        CloseHandle(th);
    }
    CloseHandle(g_in_hook_ev);
    g_in_hook_ev = NULL;
    /* Trigger hooks_reap via another install/unhook cycle */
    HHOOK hh2 = SetWindowsHookExW(WH_CALLWNDPROC, test_cwp_hook, NULL, GetCurrentThreadId());
    CHECK(hh2 != NULL, "post-terminate SetWindowsHookExW failed");
    if (hh2) CHECK(UnhookWindowsHookEx(hh2), "post-terminate UnhookWindowsHookEx failed");
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    fnNtReadFile = (pNtReadFile)GetProcAddress(nt, "NtReadFile");
    fnNtWriteFile = (pNtWriteFile)GetProcAddress(nt, "NtWriteFile");
    fnNtLockFile = (pNtLockFile)GetProcAddress(nt, "NtLockFile");
    fnNtNotifyChangeDirectoryFile = (pNtNotifyChangeDirectoryFile)GetProcAddress(nt, "NtNotifyChangeDirectoryFile");
    CHECK(fnNtReadFile && fnNtWriteFile && fnNtLockFile && fnNtNotifyChangeDirectoryFile, "missing ntdll exports");

    test_pipe_terminate();
    test_file_lock_terminate();
    test_dirwatch_terminate();
    test_winsock_terminate();
    test_nt_read_write_terminate();
    test_user32_hooks_sanity();

    if (g_failures == 0) {
        printf("TEST_H48_P1_TER08_IO_W1_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    fprintf(stderr, "TEST_H48_P1_TER08_IO_W1_1440 FAILED (%d failures)\n", g_failures);
    return 1;
}

/* Regression test for Bug Hunt 40 P1 (file.cpp, ws2_32_dns.cpp, process.cpp):
 *  - H40-NFR-07 (src/file.cpp): WriteFileGather / ReadFileScatter / WriteFile error paths complete
 *    OVERLAPPED::Internal + InternalHigh=0 and wake GetOverlappedResult(..., TRUE) waiters cleanly.
 *  - H40-NFR-08 (src/ws2_32_dns.cpp): WSAAsyncGet* safe under TerminateThread + try_vec_grow, and
 *    GetAddrInfoExW uses tt_handle_close_if (no handle-slot ABA closing unrelated guest handles).
 *  - H40-CORE-02 (src/process.cpp): tt_thread_create_nt with sa!=NULL (hold_for_sd) guards SD/handle
 *    setup with at_end=true UnwindUndo so creator TerminateThread neither strands child in
 *    START_SUSPENDED nor leaks live_threads / object refs.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

#ifndef STATUS_PENDING
#define STATUS_PENDING 0x00000103UL
#endif

typedef BOOL (WINAPI *pReadFileScatter)(HANDLE, FILE_SEGMENT_ELEMENT *, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *pWriteFileGather)(HANDLE, FILE_SEGMENT_ELEMENT *, DWORD, LPDWORD, LPOVERLAPPED);
typedef INT (WINAPI *pGetAddrInfoExW)(PCWSTR, PCWSTR, DWORD, LPGUID, const void *, void **, void *, LPOVERLAPPED, void *, LPHANDLE);
typedef INT (WINAPI *pGetAddrInfoExCancel)(LPHANDLE);
typedef INT (WINAPI *pGetAddrInfoExOverlappedResult)(LPOVERLAPPED);
typedef void (WINAPI *pFreeAddrInfoExW)(void *);

/* ------------------------------------------------------------------ H40-NFR-07 */

struct ov_wait_ctx {
    HANDLE f;
    OVERLAPPED *ov;
    volatile LONG started;
    BOOL ok;
    DWORD bytes;
    DWORD err;
};

static DWORD WINAPI ov_waiter_fn(void *p)
{
    struct ov_wait_ctx *c = (struct ov_wait_ctx *)p;
    InterlockedExchange(&c->started, 1);
    c->bytes = 0x5555;
    SetLastError(0);
    c->ok = GetOverlappedResult(c->f, c->ov, &c->bytes, TRUE);
    c->err = GetLastError();
    return 0;
}

static void test_h40_nfr_07_scatter_gather(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pReadFileScatter fnReadScatter = (pReadFileScatter)GetProcAddress(k32, "ReadFileScatter");
    pWriteFileGather fnWriteGather = (pWriteFileGather)GetProcAddress(k32, "WriteFileGather");
    CHECK(fnReadScatter && fnWriteGather, "ReadFileScatter/WriteFileGather exports");
    if (!fnReadScatter || !fnWriteGather) return;

    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof dir, dir);
    snprintf(path, sizeof path, "%sh40_nfr07_%lu.bin", dir, (unsigned long)GetCurrentProcessId());
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS,
                           FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "open unbuffered overlapped temp file err=%lu", (unsigned long)GetLastError());
    if (f == INVALID_HANDLE_VALUE) return;

    unsigned char *buf = (unsigned char *)VirtualAlloc(NULL, 2 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc");
    if (!buf) { CloseHandle(f); return; }
    for (int i = 0; i < 4096; i++) buf[i] = (unsigned char)(i * 13 + 5);

    FILE_SEGMENT_ELEMENT seg[2];
    memset(seg, 0, sizeof seg);
    seg[0].Alignment = (ULONGLONG)(uintptr_t)buf;

    /* 1. Normal WriteFileGather + ReadFileScatter round-trip */
    OVERLAPPED ov;
    DWORD n = 0;
    memset(&ov, 0, sizeof ov);
    BOOL ok = fnWriteGather(f, seg, 4096, NULL, &ov);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING, "normal WriteFileGather err=%lu", (unsigned long)GetLastError());
    CHECK(GetOverlappedResult(f, &ov, &n, TRUE) && n == 4096, "normal WriteFileGather result n=%lu", (unsigned long)n);

    memset(buf + 4096, 0, 4096);
    seg[0].Alignment = (ULONGLONG)(uintptr_t)(buf + 4096);
    memset(&ov, 0, sizeof ov);
    ok = fnReadScatter(f, seg, 4096, NULL, &ov);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING, "normal ReadFileScatter err=%lu", (unsigned long)GetLastError());
    CHECK(GetOverlappedResult(f, &ov, &n, TRUE) && n == 4096 && memcmp(buf, buf + 4096, 4096) == 0,
          "normal ReadFileScatter round-trip");

    /* 2. H40-NFR-07: WriteFileGather failing after tt_overlapped_start (huge positive sector-aligned offset -> EFBIG/EINVAL)
     *    MUST clear ov.Internal from STATUS_PENDING, zero ov.InternalHigh, and wake GetOverlappedResult(..., TRUE)! */
    seg[0].Alignment = (ULONGLONG)(uintptr_t)buf;
    memset(&ov, 0, sizeof ov);
    ov.InternalHigh = 0x1234;
    ov.Offset = 0xFFFFF000u;
    ov.OffsetHigh = 0x7FFFFFFFu;
    SetLastError(0);
    ok = fnWriteGather(f, seg, 4096, NULL, &ov);
    DWORD werr = GetLastError();
    CHECK(!ok && werr != ERROR_IO_PENDING && werr != 0,
          "WriteFileGather huge positive offset failed ok=%d err=%lu", ok, (unsigned long)werr);
    CHECK((DWORD)ov.Internal != STATUS_PENDING && (LONG)(DWORD)ov.Internal < 0,
          "WriteFileGather error must complete ov.Internal (got 0x%lx)", (unsigned long)ov.Internal);
    CHECK(ov.InternalHigh == 0, "WriteFileGather error must zero ov.InternalHigh (got 0x%lx)", (unsigned long)ov.InternalHigh);

    /* Confirm GetOverlappedResult(..., TRUE) returns promptly without hanging */
    n = 0x7777;
    SetLastError(0);
    BOOL gor = GetOverlappedResult(f, &ov, &n, TRUE);
    CHECK(!gor && n == 0 && GetLastError() != ERROR_IO_INCOMPLETE,
          "GetOverlappedResult after WriteFileGather error: gor=%d n=%lu err=%lu", gor, (unsigned long)n, (unsigned long)GetLastError());

    /* 3. Concurrent waiter thread parked on GetOverlappedResult(..., TRUE) wakes when WriteFileGather fails */
    memset(&ov, 0, sizeof ov);
    ov.Internal = STATUS_PENDING;
    ov.InternalHigh = 0x9999;
    ov.Offset = 0xFFFFF000u;
    ov.OffsetHigh = 0x7FFFFFFFu;
    struct ov_wait_ctx wctx = { f, &ov, 0, TRUE, 0, 0 };
    HANDLE wt = CreateThread(NULL, 0, ov_waiter_fn, &wctx, 0, NULL);
    CHECK(wt != NULL, "create ov waiter thread");
    if (wt) {
        while (!InterlockedCompareExchange(&wctx.started, 0, 0)) Sleep(1);
        Sleep(15);   /* let waiter enter GetOverlappedResult(..., TRUE) futex wait */
        ok = fnWriteGather(f, seg, 4096, NULL, &ov);
        CHECK(!ok, "WriteFileGather with concurrent waiter");
        DWORD wr = WaitForSingleObject(wt, 3000);
        CHECK(wr == WAIT_OBJECT_0, "GetOverlappedResult waiter must wake on WriteFileGather error (wait=%lu)", (unsigned long)wr);
        if (wr == WAIT_OBJECT_0) {
            CHECK(!wctx.ok && wctx.bytes == 0, "waiter saw failure ok=%d bytes=%lu err=%lu",
                  wctx.ok, (unsigned long)wctx.bytes, (unsigned long)wctx.err);
        } else {
            TerminateThread(wt, 1);
        }
        CloseHandle(wt);
    }

    /* 4. ReadFileScatter at huge positive offset also completes ov.Internal cleanly (EOF or error, never stuck PENDING) */
    memset(&ov, 0, sizeof ov);
    ov.InternalHigh = 0x4321;
    ov.Offset = 0xFFFFF000u;
    ov.OffsetHigh = 0x7FFFFFFFu;
    ok = fnReadScatter(f, seg, 4096, NULL, &ov);
    CHECK(!ok, "ReadFileScatter huge positive offset");
    CHECK((DWORD)ov.Internal != STATUS_PENDING, "ReadFileScatter huge offset must not leave STATUS_PENDING (0x%lx)", (unsigned long)ov.Internal);
    CHECK(ov.InternalHigh == 0, "ReadFileScatter huge offset InternalHigh=0 (got 0x%lx)", (unsigned long)ov.InternalHigh);
    n = 0x8888;
    CHECK(!GetOverlappedResult(f, &ov, &n, TRUE) && n == 0, "GetOverlappedResult after ReadFileScatter huge offset");

    /* 5. Win11 parity: negative offset (OffsetHigh bit 31 set) still leaves STATUS_PENDING */
    memset(&ov, 0, sizeof ov);
    ov.Offset = 0;
    ov.OffsetHigh = 0x80000000u;
    SetLastError(0);
    ok = fnWriteGather(f, seg, 4096, NULL, &ov);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && (DWORD)ov.Internal == STATUS_PENDING,
          "negative-offset WriteFileGather parity ok=%d err=%lu int=0x%lx", ok, (unsigned long)GetLastError(), (unsigned long)ov.Internal);

    /* 6. Sibling: WriteFile with OVERLAPPED on sync handle failing at huge positive offset clears STATUS_PENDING */
    HANDLE fw = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH, NULL);
    CHECK(fw != INVALID_HANDLE_VALUE, "open sync write-through handle");
    if (fw != INVALID_HANDLE_VALUE) {
        memset(&ov, 0, sizeof ov);
        ov.InternalHigh = 0x5678;
        ov.Offset = 0xFFFFF000u;
        ov.OffsetHigh = 0x7FFFFFFFu;
        n = 0x99;
        ok = WriteFile(fw, buf, 4096, &n, &ov);
        CHECK(!ok && n == 0, "WriteFile huge positive offset ok=%d n=%lu", ok, (unsigned long)n);
        CHECK((DWORD)ov.Internal != STATUS_PENDING && ov.InternalHigh == 0,
              "WriteFile error completes ov.Internal=0x%lx InternalHigh=0x%lx",
              (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh);
        CloseHandle(fw);
    }

    VirtualFree(buf, 0, MEM_RELEASE);
    CloseHandle(f);
}

/* ------------------------------------------------------------------ H40-NFR-08 */

static volatile LONG g_async_stop = 0;
static volatile LONG g_aba_stop = 0;
static volatile LONG g_aba_bad = 0;

static DWORD WINAPI async_dns_spammer(void *p)
{
    (void)p;
    char buf[MAXGETHOSTSTRUCT];
    for (;;) {
        HANDLE h = WSAAsyncGetHostByName((HWND)(uintptr_t)0x1234, WM_USER + 1, "127.0.0.1", buf, sizeof buf);
        if (h) WSACancelAsyncRequest(h);
        HANDLE h2 = WSAAsyncGetServByName((HWND)(uintptr_t)0x1234, WM_USER + 2, "http", "tcp", buf, sizeof buf);
        if (h2) WSACancelAsyncRequest(h2);
        if (InterlockedCompareExchange(&g_async_stop, 0, 0)) break;
    }
    return 0;
}

static DWORD WINAPI handle_churn_worker(void *p)
{
    (void)p;
    while (!InterlockedCompareExchange(&g_aba_stop, 0, 0)) {
        HANDLE evs[16];
        for (int i = 0; i < 16; i++) {
            evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
            if (!evs[i]) InterlockedIncrement(&g_aba_bad);
        }
        for (int i = 0; i < 16; i++) {
            if (evs[i]) {
                if (!SetEvent(evs[i])) InterlockedIncrement(&g_aba_bad);
                if (!CloseHandle(evs[i])) InterlockedIncrement(&g_aba_bad);
            }
        }
    }
    return 0;
}

static void test_h40_nfr_08_dns(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* 1. WSAAsyncGet* + TerminateThread stress: must not leak lock or corrupt async_pending */
    InterlockedExchange(&g_async_stop, 0);
    for (int i = 0; i < 20; i++) {
        HANDLE th = CreateThread(NULL, 0, async_dns_spammer, NULL, 0, NULL);
        CHECK(th != NULL, "spawn async_dns_spammer %d", i);
        if (!th) break;
        Sleep((DWORD)(i % 4));
        TerminateThread(th, 0x55);
        DWORD wr = WaitForSingleObject(th, 3000);
        CHECK(wr == WAIT_OBJECT_0, "terminated async_dns_spammer %d exited (wr=%lu)", i, (unsigned long)wr);
        CloseHandle(th);
    }
    /* Verify WSAAsyncGetHostByName + WSACancelAsyncRequest remain completely healthy afterwards */
    {
        char buf[MAXGETHOSTSTRUCT];
        HANDLE h = WSAAsyncGetHostByName((HWND)(uintptr_t)0x1234, WM_USER + 3, "127.0.0.1", buf, sizeof buf);
        CHECK(h != NULL, "post-stress WSAAsyncGetHostByName err=%d", WSAGetLastError());
        if (h) {
            int cr = WSACancelAsyncRequest(h);
            CHECK(cr == 0 || WSAGetLastError() == WSAEALREADY, "post-stress WSACancelAsyncRequest cr=%d err=%d", cr, WSAGetLastError());
        }
        Sleep(50);
    }

    /* 2. GetAddrInfoExW async + handle-slot ABA churn stress */
    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    pGetAddrInfoExW fnGaiExW = (pGetAddrInfoExW)GetProcAddress(ws2, "GetAddrInfoExW");
    pGetAddrInfoExCancel fnGaiCancel = (pGetAddrInfoExCancel)GetProcAddress(ws2, "GetAddrInfoExCancel");
    pGetAddrInfoExOverlappedResult fnGaiOvRes = (pGetAddrInfoExOverlappedResult)GetProcAddress(ws2, "GetAddrInfoExOverlappedResult");
    pFreeAddrInfoExW fnFreeExW = (pFreeAddrInfoExW)GetProcAddress(ws2, "FreeAddrInfoExW");
    CHECK(fnGaiExW && fnGaiCancel && fnGaiOvRes && fnFreeExW, "GetAddrInfoExW exports");
    if (fnGaiExW && fnGaiCancel && fnGaiOvRes && fnFreeExW) {
        InterlockedExchange(&g_aba_stop, 0);
        InterlockedExchange(&g_aba_bad, 0);
        HANDLE churn[2];
        for (int i = 0; i < 2; i++) churn[i] = CreateThread(NULL, 0, handle_churn_worker, NULL, 0, NULL);

        for (int i = 0; i < 24; i++) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            void *res = NULL;
            HANDLE cancel = NULL;
            int rc = fnGaiExW(L"127.0.0.1", L"80", 12 /* NS_DNS */, NULL, NULL, &res, NULL, &ov, NULL, &cancel);
            CHECK(rc == WSA_IO_PENDING || rc == 0, "GetAddrInfoExW iter %d rc=%d", i, rc);
            if (rc == WSA_IO_PENDING) {
                DWORD wr = WaitForSingleObject(ov.hEvent, 5000);
                CHECK(wr == WAIT_OBJECT_0, "GetAddrInfoExW iter %d wait=%lu", i, (unsigned long)wr);
                int ovr = fnGaiOvRes(&ov);
                CHECK(ovr == 0, "GetAddrInfoExW iter %d ovr=%d", i, ovr);
            }
            if (res) fnFreeExW(res);
            CloseHandle(ov.hEvent);
        }

        InterlockedExchange(&g_aba_stop, 1);
        for (int i = 0; i < 2; i++) {
            if (churn[i]) { WaitForSingleObject(churn[i], 3000); CloseHandle(churn[i]); }
        }
        CHECK(InterlockedCompareExchange(&g_aba_bad, 0, 0) == 0,
              "handle churn saw %ld invalid handles (ABA close)", (long)g_aba_bad);
    }

    WSACleanup();
}

/* ------------------------------------------------------------------ H40-CORE-02 */

static DWORD WINAPI sd_child_noop(void *p)
{
    if (p) InterlockedIncrement((volatile LONG *)p);
    return 0;
}

static SECURITY_DESCRIPTOR g_sd;
static SECURITY_ATTRIBUTES g_sa;

static DWORD WINAPI sd_creator_spammer(void *p)
{
    (void)p;
    for (;;) {
        DWORD tid = 0;
        HANDLE h = CreateThread(&g_sa, 0, sd_child_noop, NULL, 0, &tid);
        if (h) {
            WaitForSingleObject(h, 2000);
            CloseHandle(h);
        }
    }
    return 0;
}

static int run_child_sd_term(void)
{
    if (!InitializeSecurityDescriptor(&g_sd, SECURITY_DESCRIPTOR_REVISION)) return 2;
    if (!SetSecurityDescriptorDacl(&g_sd, TRUE, NULL, FALSE)) return 3;
    g_sa.nLength = sizeof g_sa;
    g_sa.lpSecurityDescriptor = &g_sd;
    g_sa.bInheritHandle = FALSE;

    for (int i = 0; i < 32; i++) {
        HANDLE cr = CreateThread(NULL, 0, sd_creator_spammer, NULL, 0, NULL);
        if (!cr) return 4;
        Sleep((DWORD)(1 + (i % 4)));
        TerminateThread(cr, 0x77);
        if (WaitForSingleObject(cr, 5000) != WAIT_OBJECT_0) return 5;
        CloseHandle(cr);
    }
    /* ExitThread(0) on the main thread waits until live_threads == 0.
     * If H40-CORE-02 stranded any sa!=NULL (hold_for_sd) child in START_SUSPENDED or leaked live_threads,
     * this subprocess will hang until the parent's timeout triggers! */
    ExitThread(0);
    return 0;
}

static void test_h40_core_02_thread_sd_unwind(void)
{
    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitializeSecurityDescriptor");
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE), "SetSecurityDescriptorDacl");
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };

    /* 1. Normal CreateThread with sa!=NULL (both hold_for_sd=true and CREATE_SUSPENDED) */
    volatile LONG ran = 0;
    DWORD tid = 0;
    HANDLE t1 = CreateThread(&sa, 0, sd_child_noop, (void *)&ran, 0, &tid);
    CHECK(t1 != NULL && tid != 0, "CreateThread(&sa, 0) h=%p tid=%lu", t1, (unsigned long)tid);
    if (t1) {
        CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0 && InterlockedCompareExchange(&ran, 0, 0) == 1,
              "CreateThread(&sa, 0) child ran=%ld", (long)ran);
        CloseHandle(t1);
    }

    ran = 0; tid = 0;
    HANDLE t2 = CreateThread(&sa, 0, sd_child_noop, (void *)&ran, CREATE_SUSPENDED, &tid);
    CHECK(t2 != NULL && tid != 0, "CreateThread(&sa, CREATE_SUSPENDED) h=%p tid=%lu", t2, (unsigned long)tid);
    if (t2) {
        Sleep(20);
        CHECK(InterlockedCompareExchange(&ran, 0, 0) == 0, "CREATE_SUSPENDED child must not run before ResumeThread");
        CHECK(ResumeThread(t2) == 1, "ResumeThread(&sa, CREATE_SUSPENDED)");
        CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0 && InterlockedCompareExchange(&ran, 0, 0) == 1,
              "CREATE_SUSPENDED child ran=%ld after resume", (long)ran);
        CloseHandle(t2);
    }

    /* 2. Subprocess TerminateThread race on sa!=NULL creators + ExitThread(0) live_threads check */
    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    DWORD n = GetModuleFileNameA(NULL, exe, sizeof exe);
    CHECK(n > 0 && n < sizeof exe, "GetModuleFileNameA");
    snprintf(cmd, sizeof cmd, "\"%s\" --child-sd-term", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "spawn --child-sd-term err=%lu", (unsigned long)GetLastError());
    if (spawned) {
        DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
        CHECK(wr == WAIT_OBJECT_0,
              "subprocess --child-sd-term must exit cleanly via ExitThread(0) (wr=%lu: stranded child or leaked live_threads!)",
              (unsigned long)wr);
        DWORD code = 999;
        if (wr == WAIT_OBJECT_0) {
            CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0,
                  "subprocess --child-sd-term exit code=%lu", (unsigned long)code);
        } else {
            TerminateProcess(pi.hProcess, 1);
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-sd-term") == 0)
        return run_child_sd_term();

    test_h40_nfr_07_scatter_gather();
    test_h40_nfr_08_dns();
    test_h40_core_02_thread_sd_unwind();

    if (fails) {
        printf("TEST_H40_P1_FILE_DNS_PROC_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H40_P1_FILE_DNS_PROC_1440 OK\n");
    return 0;
}

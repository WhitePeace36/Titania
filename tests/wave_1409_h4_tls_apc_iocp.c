/*
 * Wave 1409 regression test (Hunt-4 Finale: local-exec TLS, APC payload drop,
 * lock-free CloseHandle/ExitThread async_io_inflight & g_http_queue_count,
 * 0-XMM TT_NOSP wmemcpy_s / wmemmove_s).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <http.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>

static int g_fails = 0;
#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "FAIL %s:%d: %s (gle=%lu)\n", __FILE__, __LINE__, #expr, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    union { LONG Status; void *Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

static volatile LONG g_ip_hits = 0;
static void __cdecl test_ip_handler(const wchar_t *e, const wchar_t *f, const wchar_t *fl, unsigned l, uintptr_t r)
{
    (void)e; (void)f; (void)fl; (void)l; (void)r;
    InterlockedIncrement(&g_ip_hits);
}

/* ---- 1. APC payload teardown & normal delivery across subsystems ---- */

static volatile LONG g_file_apc_hits = 0;
static volatile DWORD g_file_apc_bytes = 0;
static void WINAPI file_apc_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    if (err == 0) {
        g_file_apc_bytes = bytes;
        InterlockedIncrement(&g_file_apc_hits);
    }
}

static volatile LONG g_timer_apc_hits = 0;
static void WINAPI timer_apc_cb(LPVOID arg, DWORD lo, DWORD hi)
{
    (void)arg; (void)lo; (void)hi;
    InterlockedIncrement(&g_timer_apc_hits);
}

static volatile LONG g_sock_apc_hits = 0;
static void CALLBACK sock_apc_cb(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags)
{
    (void)err; (void)bytes; (void)ov; (void)flags;
    InterlockedIncrement(&g_sock_apc_hits);
}

static volatile LONG g_nt_apc_hits = 0;
static void WINAPI nt_io_apc_cb(void *ctx, IO_STATUS_BLOCK_ *iosb, ULONG reserved)
{
    (void)ctx; (void)iosb; (void)reserved;
    InterlockedIncrement(&g_nt_apc_hits);
}

static volatile LONG g_res_apc_hits = 0;
static void WINAPI res_apc_cb(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    (void)a2; (void)a3;
    InterlockedAdd(&g_res_apc_hits, (LONG)a1);
}

struct apc_exit_ctx {
    WCHAR file_path[MAX_PATH];
    WCHAR dir_path[MAX_PATH];
    HKEY hkey;
    HANDLE start_ev;
    HANDLE armed_ev;
};

static DWORD WINAPI apc_abandon_thread(void *p)
{
    struct apc_exit_ctx *ctx = (struct apc_exit_ctx *)p;
    HANDLE f = CreateFileW(ctx->file_path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        char buf[64] = "hello-apc-drop";
        OVERLAPPED ovw = {0}, ovr = {0};
        WriteFileEx(f, buf, 14, &ovw, file_apc_cb);
        ReadFileEx(f, buf, 14, &ovr, file_apc_cb);
        CloseHandle(f);
    }

    /* Named pipe ReadFileEx/WriteFileEx APCs abandoned on exit */
    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\tt_w1409_apc_%lu_%lu", (unsigned long)GetCurrentProcessId(), (unsigned long)GetCurrentThreadId());
    HANDLE ps = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    if (ps != INVALID_HANDLE_VALUE) {
        HANDLE pc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (pc != INVALID_HANDLE_VALUE) {
            char pbuf[16] = "pipe-apc";
            OVERLAPPED ovp1 = {0}, ovp2 = {0};
            WriteFileEx(pc, pbuf, 8, &ovp1, file_apc_cb);
            ReadFileEx(ps, pbuf, 8, &ovp2, file_apc_cb);
            CloseHandle(pc);
        }
        CloseHandle(ps);
    }

    /* Winsock WSAIoctl completion-routine APC abandoned on exit */
    SOCKET s = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (s != INVALID_SOCKET) {
        WSAOVERLAPPED sov = {0};
        DWORD br = 0;
        ULONG nb = 1;
        WSAIoctl(s, FIONBIO, &nb, sizeof(nb), NULL, 0, &br, &sov, sock_apc_cb);
        closesocket(s);
    }

    /* Waitable timer APC fires, thread exits without alertable wait */
    HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
    if (tm) {
        LARGE_INTEGER due;
        due.QuadPart = -10000LL; /* 1 ms */
        SetWaitableTimer(tm, &due, 0, timer_apc_cb, NULL, FALSE);
        WaitForSingleObject(tm, 2000); /* non-alertable wait: APC stays queued! */
        CloseHandle(tm);
    }

    /* Dirwatch APC abandoned on exit */
    HANDLE dh = CreateFileW(ctx->dir_path, FILE_LIST_DIRECTORY,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    if (dh != INVALID_HANDLE_VALUE) {
        char dwbuf[256];
        OVERLAPPED ovd = {0};
        ReadDirectoryChangesW(dh, dwbuf, sizeof(dwbuf), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ovd, file_apc_cb);
        /* Trigger a change then exit without alertable wait */
        WCHAR trig[MAX_PATH];
        wsprintfW(trig, L"%s\\t_%lu.tmp", ctx->dir_path, (unsigned long)GetCurrentThreadId());
        HANDLE tf = CreateFileW(trig, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (tf != INVALID_HANDLE_VALUE) CloseHandle(tf);
        DeleteFileW(trig);
        Sleep(10); /* non-alertable */
        CloseHandle(dh);
    }

    /* Registry NtNotifyChangeKey APC abandoned on exit */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *pNtNotifyChangeKey)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN) =
        (LONG (WINAPI *)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN))
            GetProcAddress(ntdll, "NtNotifyChangeKey");
    if (pNtNotifyChangeKey && ctx->hkey) {
        IO_STATUS_BLOCK_ iosb = {0};
        pNtNotifyChangeKey(ctx->hkey, NULL, (void *)nt_io_apc_cb, NULL, &iosb, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, TRUE);
        DWORD v = GetCurrentThreadId();
        RegSetValueExW(ctx->hkey, L"k", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
    }

    /* ICMP async echo APC abandoned on exit */
    HANDLE ih = IcmpCreateFile();
    if (ih != INVALID_HANDLE_VALUE) {
        char req[8] = "ping123";
        char rep[sizeof(ICMP_ECHO_REPLY) + 32];
        IcmpSendEcho2(ih, NULL, (FARPROC)(void *)nt_io_apc_cb, NULL,
                      htonl(INADDR_LOOPBACK), req, sizeof(req), NULL, rep, sizeof(rep), 50);
        Sleep(20); /* non-alertable: if echo completed, APC sits queued */
        IcmpCloseHandle(ih);
    }

    /* Exit WITHOUT entering any alertable wait -> all queued APCs must be dropped via a->drop! */
    return 0;
}

struct res_target_ctx { HANDLE ready_ev; HANDLE go_ev; };

static DWORD WINAPI reserve_target_no_alert(void *p)
{
    struct res_target_ctx *c = (struct res_target_ctx *)p;
    HANDLE go = c->go_ev; /* before ready_ev: the caller reuses the structure from then on */
    SetEvent(c->ready_ev);
    Sleep(1);
    WaitForSingleObject(go, 5000); /* non-alertable wait: queued APC stays undelivered on exit */
    return 0;
}

static DWORD WINAPI reserve_target_alert(void *p)
{
    struct res_target_ctx *c = (struct res_target_ctx *)p;
    HANDLE go = c->go_ev;
    SetEvent(c->ready_ev);
    Sleep(1);
    WaitForSingleObject(go, 5000);
    SleepEx(1000, TRUE); /* alertable wait: delivers queued APC */
    return 0;
}

static DWORD WINAPI reserve_target_busy_churn(void *p)
{
    HANDLE ready_ev = (HANDLE)p;
    SetEvent(ready_ev);
    /* Tight handle-table/mutex churn inside no-suspend regions to exercise TerminateThread + term_deferred_entry */
    for (;;) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev) CloseHandle(ev);
    }
    return 0;
}

static void test_apc_drop_and_delivery(void)
{
    WCHAR tmp[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0);
    struct apc_exit_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    wsprintfW(ctx.dir_path, L"%stt_w1409_dir_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(ctx.dir_path, NULL);
    wsprintfW(ctx.file_path, L"%s\\apc.dat", ctx.dir_path);

    HANDLE f = CreateFileW(ctx.file_path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS,
                           FILE_FLAG_OVERLAPPED, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        /* 1a. Normal delivered path: WriteFileEx + ReadFileEx + SleepEx(TRUE) */
        g_file_apc_hits = 0;
        g_file_apc_bytes = 0;
        char wbuf[32] = "wave1409-delivered-ok";
        char rbuf[32] = {0};
        OVERLAPPED ovw = {0}, ovr = {0};
        CHECK(WriteFileEx(f, wbuf, 21, &ovw, file_apc_cb));
        while (g_file_apc_hits < 1) {
            DWORD sr = SleepEx(1000, TRUE);
            if (sr != WAIT_IO_COMPLETION) break;
        }
        CHECK(g_file_apc_hits == 1 && g_file_apc_bytes == 21);

        CHECK(ReadFileEx(f, rbuf, 21, &ovr, file_apc_cb));
        while (g_file_apc_hits < 2) {
            DWORD sr = SleepEx(1000, TRUE);
            if (sr != WAIT_IO_COMPLETION) break;
        }
        CHECK(g_file_apc_hits == 2 && memcmp(rbuf, wbuf, 21) == 0);
        CloseHandle(f);
    }

    /* 1b. Normal delivered timer APC */
    g_timer_apc_hits = 0;
    HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
    CHECK(tm != NULL);
    if (tm) {
        LARGE_INTEGER due;
        due.QuadPart = -10000LL;
        CHECK(SetWaitableTimer(tm, &due, 0, timer_apc_cb, NULL, FALSE));
        DWORD wr = WaitForSingleObjectEx(tm, 2000, TRUE);
        if (wr == WAIT_OBJECT_0) SleepEx(50, TRUE);
        CHECK(g_timer_apc_hits == 1);
        CloseHandle(tm);
    }

    /* 1c. Normal delivered Winsock WSAIoctl APC */
    g_sock_apc_hits = 0;
    SOCKET s = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(s != INVALID_SOCKET);
    if (s != INVALID_SOCKET) {
        WSAOVERLAPPED sov = {0};
        DWORD br = 0;
        ULONG nb = 1;
        CHECK(WSAIoctl(s, FIONBIO, &nb, sizeof(nb), NULL, 0, &br, &sov, sock_apc_cb) == 0);
        CHECK(SleepEx(500, TRUE) == WAIT_IO_COMPLETION);
        CHECK(g_sock_apc_hits == 1);
        closesocket(s);
    }

    /* 1d. Undelivered APC churn across 16 exiting threads (exercises drop callbacks on every subsystem) */
    WCHAR regpath[128];
    wsprintfW(regpath, L"Software\\TitaniaTest_W1409_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, regpath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &ctx.hkey, NULL) == ERROR_SUCCESS);

    for (int i = 0; i < 16; i++) {
        HANDLE th = CreateThread(NULL, 0, apc_abandon_thread, &ctx, 0, NULL);
        CHECK(th != NULL);
        if (th) {
            CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
            CloseHandle(th);
        }
    }

    if (ctx.hkey) {
        RegCloseKey(ctx.hkey);
        RegDeleteKeyW(HKEY_CURRENT_USER, regpath);
    }
    DeleteFileW(ctx.file_path);
    RemoveDirectoryW(ctx.dir_path);

    /* 1e. NtQueueApcThreadEx with UserApc reserve object:
     * Verify apc3_drop releases reserve->nt_busy when target thread exits without running APCs! */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *pNtAllocRes)(HANDLE *, void *, ULONG) =
        (LONG (WINAPI *)(HANDLE *, void *, ULONG))GetProcAddress(ntdll, "NtAllocateReserveObject");
    LONG (WINAPI *pNtQueueApcEx)(HANDLE, HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR) =
        (LONG (WINAPI *)(HANDLE, HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR))GetProcAddress(ntdll, "NtQueueApcThreadEx");
    if (pNtAllocRes && pNtQueueApcEx) {
        HANDLE res = NULL;
        LONG st = pNtAllocRes(&res, NULL, 0 /* MemoryReserveObjectTypeUserApc */);
        CHECK(st == 0 && res != NULL);
        if (st == 0 && res) {
            struct res_target_ctx c1 = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
            HANDLE t1 = CreateThread(NULL, 0, reserve_target_no_alert, &c1, 0, NULL);
            CHECK(t1 != NULL);
            if (t1) {
                CHECK(WaitForSingleObject(c1.ready_ev, 5000) == WAIT_OBJECT_0);
                g_res_apc_hits = 0;
                st = pNtQueueApcEx(t1, res, (void *)res_apc_cb, 7, 0, 0);
                CHECK(st == 0);
                /* While still queued, reusing the same reserve must return STATUS_INVALID_PARAMETER_2 (0xC00000F0) */
                CHECK((ULONG)pNtQueueApcEx(t1, res, (void *)res_apc_cb, 1, 0, 0) == 0xC00000F0u);
                SetEvent(c1.go_ev);
                CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0);
                CloseHandle(t1);
                CHECK(g_res_apc_hits == 0); /* never ran */

                /* After t1 exited, apc3_drop MUST have cleared reserve->nt_busy so res is reusable! */
                struct res_target_ctx c2 = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
                HANDLE t2 = CreateThread(NULL, 0, reserve_target_alert, &c2, 0, NULL);
                CHECK(t2 != NULL);
                if (t2) {
                    CHECK(WaitForSingleObject(c2.ready_ev, 5000) == WAIT_OBJECT_0);
                    st = pNtQueueApcEx(t2, res, (void *)res_apc_cb, 42, 0, 0);
                    CHECK(st == 0);
                    SetEvent(c2.go_ev);
                    CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0);
                    CloseHandle(t2);
                    CHECK(g_res_apc_hits == 42);
                }
                CloseHandle(c2.ready_ev);
                CloseHandle(c2.go_ev);
            }
            CloseHandle(c1.ready_ev);
            CloseHandle(c1.go_ev);

            /* 1f. Tight-loop immediate reserve reuse right after WaitForSingleObject(hThread)
             * with pre-created t_next so reuse happens nanoseconds after handle wake (zero CreateThread delay):
             * (a) normal exit, (b) TerminateThread on CREATE_SUSPENDED, (c) TerminateThread on running thread */
            {
                struct res_target_ctx cur_c = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
                HANDLE cur_t = CreateThread(NULL, 0, reserve_target_no_alert, &cur_c, 0, NULL);
                CHECK(cur_t != NULL && WaitForSingleObject(cur_c.ready_ev, 5000) == WAIT_OBJECT_0);
                CHECK(pNtQueueApcEx(cur_t, res, (void *)res_apc_cb, 1, 0, 0) == 0);
                for (int iter = 0; iter < 24; iter++) {
                    struct res_target_ctx nxt_c = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
                    HANDLE nxt_t = CreateThread(NULL, 0, reserve_target_no_alert, &nxt_c, 0, NULL);
                    CHECK(nxt_t != NULL && WaitForSingleObject(nxt_c.ready_ev, 5000) == WAIT_OBJECT_0);
                    SetEvent(cur_c.go_ev);
                    CHECK(WaitForSingleObject(cur_t, 5000) == WAIT_OBJECT_0);
                    /* Immediate reuse onto live pre-created nxt_t: reserve->nt_busy MUST already be 0! */
                    CHECK(pNtQueueApcEx(nxt_t, res, (void *)res_apc_cb, 1, 0, 0) == 0);
                    CloseHandle(cur_t);
                    CloseHandle(cur_c.ready_ev);
                    CloseHandle(cur_c.go_ev);
                    cur_t = nxt_t;
                    cur_c = nxt_c;
                }
                SetEvent(cur_c.go_ev);
                CHECK(WaitForSingleObject(cur_t, 5000) == WAIT_OBJECT_0);
                CloseHandle(cur_t);
                CloseHandle(cur_c.ready_ev);
                CloseHandle(cur_c.go_ev);
            }
            {
                HANDLE cur_s = CreateThread(NULL, 0, reserve_target_no_alert, NULL, CREATE_SUSPENDED, NULL);
                CHECK(cur_s != NULL && pNtQueueApcEx(cur_s, res, (void *)res_apc_cb, 1, 0, 0) == 0);
                for (int iter = 0; iter < 24; iter++) {
                    HANDLE nxt_s = CreateThread(NULL, 0, reserve_target_no_alert, NULL, CREATE_SUSPENDED, NULL);
                    CHECK(nxt_s != NULL);
                    CHECK(TerminateThread(cur_s, 77));
                    CHECK(WaitForSingleObject(cur_s, 5000) == WAIT_OBJECT_0);
                    /* Immediate reuse right after WaitForSingleObject on killed-before-start thread */
                    CHECK(pNtQueueApcEx(nxt_s, res, (void *)res_apc_cb, 1, 0, 0) == 0);
                    CloseHandle(cur_s);
                    cur_s = nxt_s;
                }
                CHECK(TerminateThread(cur_s, 77));
                CHECK(WaitForSingleObject(cur_s, 5000) == WAIT_OBJECT_0);
                CloseHandle(cur_s);
            }
            {
                struct res_target_ctx cur_c = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
                HANDLE cur_r = CreateThread(NULL, 0, reserve_target_no_alert, &cur_c, 0, NULL);
                CHECK(cur_r != NULL && WaitForSingleObject(cur_c.ready_ev, 5000) == WAIT_OBJECT_0);
                CHECK(pNtQueueApcEx(cur_r, res, (void *)res_apc_cb, 1, 0, 0) == 0);
                for (int iter = 0; iter < 16; iter++) {
                    struct res_target_ctx nxt_c = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
                    HANDLE nxt_r = CreateThread(NULL, 0, reserve_target_no_alert, &nxt_c, 0, NULL);
                    CHECK(nxt_r != NULL && WaitForSingleObject(nxt_c.ready_ev, 5000) == WAIT_OBJECT_0);
                    CHECK(TerminateThread(cur_r, 88));
                    CHECK(WaitForSingleObject(cur_r, 5000) == WAIT_OBJECT_0);
                    /* Immediate reuse right after WaitForSingleObject on terminated running thread */
                    CHECK(pNtQueueApcEx(nxt_r, res, (void *)res_apc_cb, 1, 0, 0) == 0);
                    CloseHandle(cur_r);
                    CloseHandle(cur_c.ready_ev);
                    CloseHandle(cur_c.go_ev);
                    cur_r = nxt_r;
                    cur_c = nxt_c;
                }
                CHECK(TerminateThread(cur_r, 88));
                CHECK(WaitForSingleObject(cur_r, 5000) == WAIT_OBJECT_0);
                CloseHandle(cur_r);
                CloseHandle(cur_c.ready_ev);
                CloseHandle(cur_c.go_ev);
            }
            /* Busy no-suspend-region churn thread terminated with queued reserve APC (exercises term_deferred_entry) */
            for (int iter = 0; iter < 8; iter++) {
                HANDLE rdy = CreateEventW(NULL, TRUE, FALSE, NULL);
                HANDLE tb = CreateThread(NULL, 0, reserve_target_busy_churn, rdy, 0, NULL);
                CHECK(tb != NULL);
                if (tb) {
                    CHECK(WaitForSingleObject(rdy, 5000) == WAIT_OBJECT_0);
                    CHECK(pNtQueueApcEx(tb, res, (void *)res_apc_cb, 1, 0, 0) == 0);
                    CHECK(TerminateThread(tb, 99));
                    CHECK(WaitForSingleObject(tb, 5000) == WAIT_OBJECT_0);
                    CloseHandle(tb);
                    /* Verify reserve is usable again (give deferred trampoline a tiny window if term_deferred hit) */
                    struct res_target_ctx cv = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
                    HANDLE tv = CreateThread(NULL, 0, reserve_target_alert, &cv, 0, NULL);
                    CHECK(tv != NULL);
                    if (tv) {
                        CHECK(WaitForSingleObject(cv.ready_ev, 5000) == WAIT_OBJECT_0);
                        g_res_apc_hits = 0;
                        LONG qst = 0;
                        for (int retry = 0; retry < 100; retry++) {
                            qst = pNtQueueApcEx(tv, res, (void *)res_apc_cb, 5, 0, 0);
                            if ((ULONG)qst != 0xC00000F0u) break;
                            Sleep(5);
                        }
                        CHECK(qst == 0);
                        SetEvent(cv.go_ev);
                        CHECK(WaitForSingleObject(tv, 5000) == WAIT_OBJECT_0);
                        CloseHandle(tv);
                        CHECK(g_res_apc_hits == 5);
                    }
                    CloseHandle(cv.ready_ev);
                    CloseHandle(cv.go_ev);
                }
                CloseHandle(rdy);
            }
            /* Final verification: reserve object still delivers cleanly after all 72 tight-loop teardown cycles */
            {
                struct res_target_ctx cf = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
                HANDLE tf = CreateThread(NULL, 0, reserve_target_alert, &cf, 0, NULL);
                CHECK(tf != NULL);
                if (tf) {
                    CHECK(WaitForSingleObject(cf.ready_ev, 5000) == WAIT_OBJECT_0);
                    g_res_apc_hits = 0;
                    CHECK(pNtQueueApcEx(tf, res, (void *)res_apc_cb, 99, 0, 0) == 0);
                    SetEvent(cf.go_ev);
                    CHECK(WaitForSingleObject(tf, 5000) == WAIT_OBJECT_0);
                    CloseHandle(tf);
                    CHECK(g_res_apc_hits == 99);
                }
                CloseHandle(cf.ready_ev);
                CloseHandle(cf.go_ev);
            }
            CloseHandle(res);
        }
    }
}

/* ---- 2. Lock-free CloseHandle & ExitThread fast paths + concurrent in-flight cancel ---- */

static DWORD WINAPI noop_thread(void *p) { (void)p; return 0; }

struct exit_io_ctx {
    HANDLE pipe_r;
    HANDLE pipe_srv;
    HANDLE armed_ev;
    OVERLAPPED ov_read;
    OVERLAPPED ov_conn;
    char buf[64];
};

static DWORD WINAPI exit_with_inflight_io(void *p)
{
    struct exit_io_ctx *c = (struct exit_io_ctx *)p;
    DWORD nr = 0;
    BOOL ok = ReadFile(c->pipe_r, c->buf, sizeof(c->buf), &nr, &c->ov_read);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING);
    BOOL cok = ConnectNamedPipe(c->pipe_srv, &c->ov_conn);
    CHECK(!cok && GetLastError() == ERROR_IO_PENDING);
    SetEvent(c->armed_ev);
    /* Exit immediately while both overlapped ops are pending -> tt_io_thread_exit must cancel them! */
    return 0;
}

struct race_close_ctx {
    HANDLE h;
    HANDLE go_ev;
};

static DWORD WINAPI race_submit_thread(void *p)
{
    struct race_close_ctx *c = (struct race_close_ctx *)p;
    char buf[32];
    OVERLAPPED ov = {0};
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    WaitForSingleObject(c->go_ev, 5000);
    DWORD nr = 0;
    if (!ReadFile(c->h, buf, sizeof(buf), &nr, &ov) && GetLastError() == ERROR_IO_PENDING) {
        WaitForSingleObject(ov.hEvent, 5000);
    }
    CloseHandle(ov.hEvent);
    return 0;
}

struct http_exit_ctx {
    HANDLE q;
    HANDLE armed_ev;
    OVERLAPPED ov;
    BYTE req_buf[1024];
};

static DWORD WINAPI exit_with_inflight_http(void *p)
{
    struct http_exit_ctx *c = (struct http_exit_ctx *)p;
    ULONG st = HttpReceiveHttpRequest(c->q, HTTP_NULL_ID, 0, (PHTTP_REQUEST)c->req_buf,
                                      sizeof(c->req_buf), NULL, &c->ov);
    CHECK(st == ERROR_IO_PENDING);
    SetEvent(c->armed_ev);
    return 0;
}

static void test_closehandle_exitthread_inflight(void)
{
    /* 2a. Idle fast path churn: CloseHandle & ExitThread with async_io_inflight == 0 & g_http_queue_count == 0 */
    WCHAR tmp[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(fpath, L"%stt_w1409_idle_%lu.tmp", tmp, (unsigned long)GetCurrentProcessId());
    for (int i = 0; i < 200; i++) {
        HANDLE f = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }
    DeleteFileW(fpath);

    for (int i = 0; i < 64; i++) {
        HANDLE th = CreateThread(NULL, 0, noop_thread, NULL, 0, NULL);
        CHECK(th != NULL);
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
            CloseHandle(th);
        }
    }

    /* 2b. CloseHandle cancelling active in-flight overlapped ConnectNamedPipe + ReadFile on pipe */
    WCHAR pn1[128], pn2[128];
    wsprintfW(pn1, L"\\\\.\\pipe\\tt_w1409_close1_%lu", (unsigned long)GetCurrentProcessId());
    wsprintfW(pn2, L"\\\\.\\pipe\\tt_w1409_close2_%lu", (unsigned long)GetCurrentProcessId());

    HANDLE ps1 = CreateNamedPipeW(pn1, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(ps1 != INVALID_HANDLE_VALUE);
    if (ps1 != INVALID_HANDLE_VALUE) {
        OVERLAPPED ovc = {0};
        ovc.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        BOOL ok = ConnectNamedPipe(ps1, &ovc);
        CHECK(!ok && GetLastError() == ERROR_IO_PENDING);
        CloseHandle(ps1);
        CHECK(WaitForSingleObject(ovc.hEvent, 5000) == WAIT_OBJECT_0);
        DWORD br = 99;
        CHECK(!GetOverlappedResult(NULL, &ovc, &br, FALSE));
        DWORD e = GetLastError();
        CHECK(e == ERROR_BROKEN_PIPE || e == ERROR_OPERATION_ABORTED);
        CloseHandle(ovc.hEvent);
    }

    /* 2c. ExitThread cancelling active in-flight overlapped pipe ReadFile & ConnectNamedPipe */
    HANDLE ps2 = CreateNamedPipeW(pn2, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_WAIT, 2, 4096, 4096, 0, NULL);
    HANDLE pc2 = CreateFileW(pn2, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    HANDLE ps2_listen = CreateNamedPipeW(pn2, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                         PIPE_TYPE_BYTE | PIPE_WAIT, 2, 4096, 4096, 0, NULL);
    CHECK(ps2 != INVALID_HANDLE_VALUE && pc2 != INVALID_HANDLE_VALUE && ps2_listen != INVALID_HANDLE_VALUE);
    if (ps2 != INVALID_HANDLE_VALUE && pc2 != INVALID_HANDLE_VALUE && ps2_listen != INVALID_HANDLE_VALUE) {
        struct exit_io_ctx *ec = (struct exit_io_ctx *)calloc(1, sizeof(*ec));
        ec->pipe_r = ps2;
        ec->pipe_srv = ps2_listen;
        ec->armed_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ec->ov_read.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ec->ov_conn.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);

        HANDLE th = CreateThread(NULL, 0, exit_with_inflight_io, ec, 0, NULL);
        CHECK(th != NULL);
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
            /* By the time thread handle is signaled, IoCancelThreadIo MUST have completed both ops! */
            CHECK(WaitForSingleObject(ec->ov_read.hEvent, 2000) == WAIT_OBJECT_0);
            CHECK(WaitForSingleObject(ec->ov_conn.hEvent, 2000) == WAIT_OBJECT_0);
            DWORD br = 0;
            CHECK(!GetOverlappedResult(ps2, &ec->ov_read, &br, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED);
            CHECK(!GetOverlappedResult(ps2_listen, &ec->ov_conn, &br, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED);
            CloseHandle(th);
        }
        CloseHandle(ec->ov_read.hEvent);
        CloseHandle(ec->ov_conn.hEvent);
        CloseHandle(ec->armed_ev);
        free(ec);
    }
    if (ps2 != INVALID_HANDLE_VALUE) CloseHandle(ps2);
    if (pc2 != INVALID_HANDLE_VALUE) CloseHandle(pc2);
    if (ps2_listen != INVALID_HANDLE_VALUE) CloseHandle(ps2_listen);

    /* 2d. Racing submit vs CloseHandle (tests Dekker ordering between async_io_inflight++ and TT_PORT_IO_CLOSED) */
    for (int i = 0; i < 24; i++) {
        WCHAR rpn[128];
        wsprintfW(rpn, L"\\\\.\\pipe\\tt_w1409_race_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
        HANDLE rps = CreateNamedPipeW(rpn, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        HANDLE rpc = CreateFileW(rpn, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (rps != INVALID_HANDLE_VALUE && rpc != INVALID_HANDLE_VALUE) {
            struct race_close_ctx rc = { rps, CreateEventW(NULL, TRUE, FALSE, NULL) };
            HANDLE rt = CreateThread(NULL, 0, race_submit_thread, &rc, 0, NULL);
            SetEvent(rc.go_ev);
            if (i & 1) SwitchToThread();
            CloseHandle(rps);
            CHECK(WaitForSingleObject(rt, 5000) == WAIT_OBJECT_0);
            CloseHandle(rt);
            CloseHandle(rc.go_ev);
        } else if (rps != INVALID_HANDLE_VALUE) {
            CloseHandle(rps);
        }
        if (rpc != INVALID_HANDLE_VALUE) CloseHandle(rpc);
    }

    /* 2e. HTTPAPI queue count fast path + ExitThread cancellation while queue is open */
    HTTPAPI_VERSION ver = HTTPAPI_VERSION_2;
    ULONG hrc = HttpInitialize(ver, HTTP_INITIALIZE_SERVER, NULL);
    CHECK(hrc == NO_ERROR);
    if (hrc == NO_ERROR) {
        HANDLE hq = NULL;
        hrc = HttpCreateRequestQueue(ver, NULL, NULL, 0, &hq);
        CHECK(hrc == NO_ERROR && hq != NULL);
        if (hrc == NO_ERROR && hq) {
            struct http_exit_ctx *hc = (struct http_exit_ctx *)calloc(1, sizeof(*hc));
            hc->q = hq;
            hc->armed_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            hc->ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE ht = CreateThread(NULL, 0, exit_with_inflight_http, hc, 0, NULL);
            CHECK(ht != NULL);
            if (ht) {
                CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0);
                CHECK(WaitForSingleObject(hc->ov.hEvent, 2000) == WAIT_OBJECT_0);
                DWORD br = 0;
                CHECK(!GetOverlappedResult(hq, &hc->ov, &br, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED);
                CloseHandle(ht);
            }
            CloseHandle(hc->ov.hEvent);
            CloseHandle(hc->armed_ev);
            free(hc);
            CHECK(HttpCloseRequestQueue(hq) == NO_ERROR);
        }
        /* After closing queue, g_http_queue_count is back to 0: verify subsequent thread exit stays clean */
        HANDLE post = CreateThread(NULL, 0, noop_thread, NULL, 0, NULL);
        CHECK(post != NULL && WaitForSingleObject(post, 5000) == WAIT_OBJECT_0);
        if (post) CloseHandle(post);
        CHECK(HttpTerminate(HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR);
    }
}

/* ---- 3. wmemcpy_s & wmemmove_s 0-XMM TT_NOSP parity & edge cases ---- */

static void test_wmem_s(void)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    CHECK(ucrt != NULL && msvcrt != NULL);
    typedef int (__cdecl *wmem_s_fn)(WCHAR *, size_t, const WCHAR *, size_t);
    typedef void (__cdecl *iph_fn)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t);
    typedef iph_fn (__cdecl *set_iph_fn)(iph_fn);

    wmem_s_fn p_wmemcpy_s = ucrt ? (wmem_s_fn)GetProcAddress(ucrt, "wmemcpy_s") : NULL;
    wmem_s_fn p_wmemmove_s = msvcrt ? (wmem_s_fn)GetProcAddress(msvcrt, "wmemmove_s") : NULL;
    set_iph_fn p_set_iph = msvcrt ? (set_iph_fn)GetProcAddress(msvcrt, "_set_invalid_parameter_handler") : NULL;
    CHECK(p_wmemcpy_s != NULL && p_wmemmove_s != NULL);
    if (!p_wmemcpy_s || !p_wmemmove_s) return;

    iph_fn old_iph = p_set_iph ? p_set_iph(test_ip_handler) : NULL;

    WCHAR src[128], dst[128];
    for (int i = 0; i < 128; i++) src[i] = (WCHAR)(0x1000 + i);

    /* Small sizes (1..32 WCHARs -> 2..64 bytes inline fast path) and large sizes (33, 64, 128) */
    const size_t lens[] = { 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 128 };
    for (size_t k = 0; k < sizeof(lens) / sizeof(lens[0]); k++) {
        size_t n = lens[k];
        memset(dst, 0xCC, sizeof(dst));
        CHECK(p_wmemcpy_s(dst, 128, src, n) == 0);
        CHECK(memcmp(dst, src, n * sizeof(WCHAR)) == 0);
        if (n < 128) CHECK(dst[n] == 0xCCCC);

        memset(dst, 0xDD, sizeof(dst));
        CHECK(p_wmemmove_s(dst, 128, src, n) == 0);
        CHECK(memcmp(dst, src, n * sizeof(WCHAR)) == 0);
        if (n < 128) CHECK(dst[n] == 0xDDDD);
    }

    /* Overlapping forward & backward moves for BOTH wmemmove_s and wmemcpy_s */
    memcpy(dst, src, sizeof(dst));
    CHECK(p_wmemmove_s(dst + 3, 125, dst, 20) == 0);
    CHECK(memcmp(dst + 3, src, 20 * sizeof(WCHAR)) == 0);
    CHECK(p_wmemmove_s(dst, 128, dst + 3, 20) == 0);
    CHECK(memcmp(dst, src, 20 * sizeof(WCHAR)) == 0);

    memcpy(dst, src, sizeof(dst));
    CHECK(p_wmemcpy_s(dst + 1, 127, dst, 40) == 0);
    CHECK(memcmp(dst + 1, src, 40 * sizeof(WCHAR)) == 0);
    CHECK(p_wmemcpy_s(dst, 128, dst + 1, 40) == 0);
    CHECK(memcmp(dst, src, 40 * sizeof(WCHAR)) == 0);

    /* Zero count: always returns 0 even with NULL pointers */
    CHECK(p_wmemcpy_s(NULL, 0, NULL, 0) == 0);
    CHECK(p_wmemmove_s(NULL, 0, NULL, 0) == 0);

    /* Invalid parameters: d == NULL */
    LONG hits_before = g_ip_hits;
    CHECK(p_wmemcpy_s(NULL, 8, src, 4) == EINVAL);
    CHECK(p_wmemmove_s(NULL, 8, src, 4) == EINVAL);
    if (p_set_iph) CHECK(g_ip_hits >= hits_before + 2);

    /* s == NULL: wmemcpy_s zeroes destination, wmemmove_s preserves destination */
    for (int i = 0; i < 8; i++) dst[i] = (WCHAR)(0x5500 + i);
    CHECK(p_wmemcpy_s(dst, 8, NULL, 4) == EINVAL);
    for (int i = 0; i < 8; i++) CHECK(dst[i] == 0);

    for (int i = 0; i < 8; i++) dst[i] = (WCHAR)(0x6600 + i);
    CHECK(p_wmemmove_s(dst, 8, NULL, 4) == EINVAL);
    for (int i = 0; i < 8; i++) CHECK(dst[i] == (WCHAR)(0x6600 + i));

    /* n > dn: ERANGE; wmemcpy_s zeroes dst[0..dn-1], wmemmove_s preserves dst */
    for (int i = 0; i < 8; i++) dst[i] = (WCHAR)(0x7700 + i);
    CHECK(p_wmemcpy_s(dst, 4, src, 6) == ERANGE);
    for (int i = 0; i < 4; i++) CHECK(dst[i] == 0);
    CHECK(dst[4] == 0x7704);

    for (int i = 0; i < 8; i++) dst[i] = (WCHAR)(0x8800 + i);
    CHECK(p_wmemmove_s(dst, 4, src, 6) == ERANGE);
    for (int i = 0; i < 8; i++) CHECK(dst[i] == (WCHAR)(0x8800 + i));

    /* Overflow edge cases: (dn | n) > SIZE_MAX / sizeof(WCHAR) */
    memset(dst, 0xAA, sizeof(dst));
    CHECK(p_wmemcpy_s(dst, (size_t)-1, src, 6) == 0);
    CHECK(memcmp(dst, src, 6 * sizeof(WCHAR)) == 0);
    memset(dst, 0xBB, sizeof(dst));
    CHECK(p_wmemmove_s(dst, (size_t)-1, src, 6) == 0);
    CHECK(memcmp(dst, src, 6 * sizeof(WCHAR)) == 0);

    for (int i = 0; i < 8; i++) dst[i] = (WCHAR)(0x9900 + i);
    CHECK(p_wmemcpy_s(dst, 4, src, (size_t)-1) == ERANGE);
    for (int i = 0; i < 4; i++) CHECK(dst[i] == 0);
    CHECK(dst[4] == 0x9904);

    for (int i = 0; i < 8; i++) dst[i] = (WCHAR)(0xAA00 + i);
    CHECK(p_wmemmove_s(dst, 4, src, (size_t)-1) == ERANGE);
    for (int i = 0; i < 8; i++) CHECK(dst[i] == (WCHAR)(0xAA00 + i));

    CHECK(p_wmemcpy_s(dst, (size_t)-1, NULL, 4) == EINVAL);
    CHECK(p_wmemmove_s(dst, (size_t)-1, NULL, 4) == EINVAL);

    if (p_set_iph) p_set_iph(old_iph);
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);

    test_apc_drop_and_delivery();
    test_closehandle_exitthread_inflight();
    test_wmem_s();

    WSACleanup();
    if (g_fails) {
        fprintf(stderr, "WAVE_1409_H4_TLS_APC_IOCP FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1409_H4_TLS_APC_IOCP OK\n");
    return 0;
}

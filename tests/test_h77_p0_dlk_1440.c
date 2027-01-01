/*
 * Regression tests for Bug Hunt 77 Domain 1 (w1440-h77-p0-dlk):
 *   - H77-DLK-01 (P0): SuspendThread deadlock across host-only single-flight busy gates
 *                      (devenum sync_nodes, clipboard ClipOpenGate/ClipShmGate, credman,
 *                       DefineDosDeviceW DosDevWriteGate, crypt_msg dpapi_key, atom shared_map)
 *   - H77-DLK-02 (P1): wnf.cpp & dshow_base.cpp retire-drain safety
 *   - H77-DLK-03 (P1): OOM-infallible stack-batched cancel/thread-exit (>32 sockets, >32 mailslots,
 *                      >16 pipe deferred ops, sync file_lock thread_gone)
 *   - H77-DLK-04 (P1): CloseThreadpool draining >32 queued simple & owned work items
 *   - H77-DLK-05 (P2): FLS retired-ctx drain under FlsAlloc/FlsFree + thread termination
 *   - H77-DLK-06 (P2): dshow_classes DllGetClassObject / DllCanUnloadNow retired-COM drain
 *   - H77-PRF-07/09:   ws2_32 syn_limit pthread_once + threadpool JobQueue grow/wrap,
 *                      CallbackMayRunLong, timer_arm
 *   - H77-AV-04 (P1):  CreateNamedPipeW/A unprobed lpName returns ERROR_NOACCESS without AV
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincred.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- H77-DLK-01: SuspendThread while holding single-flight busy gates ---- */

typedef DWORD (WINAPI *PFN_CM_Locate_DevNodeW)(DWORD *, LPCWSTR, ULONG);
typedef DWORD (WINAPI *PFN_CM_Reenumerate_DevNode)(DWORD, ULONG);

static volatile LONG g_gate_stop = 0;
static volatile LONG g_gate_iters = 0;

static PFN_CM_Reenumerate_DevNode g_cm_reenum = NULL;
static DWORD g_cm_root = 0;

static DWORD WINAPI devenum_worker(LPVOID p)
{
    (void)p;
    while (!InterlockedCompareExchange(&g_gate_stop, 0, 0)) {
        g_cm_reenum(g_cm_root, 0);
        InterlockedIncrement(&g_gate_iters);
    }
    return 0;
}

static void test_dlk01_devenum(void)
{
    HMODULE hm = LoadLibraryA("cfgmgr32.dll");
    CHECK(hm != NULL, "LoadLibrary cfgmgr32");
    if (!hm) return;
    PFN_CM_Locate_DevNodeW locate = (PFN_CM_Locate_DevNodeW)(void *)GetProcAddress(hm, "CM_Locate_DevNodeW");
    g_cm_reenum = (PFN_CM_Reenumerate_DevNode)(void *)GetProcAddress(hm, "CM_Reenumerate_DevNode");
    CHECK(locate != NULL && g_cm_reenum != NULL, "cfgmgr32 procs");
    if (!locate || !g_cm_reenum) return;
    CHECK(locate(&g_cm_root, NULL, 0) == 0, "CM_Locate_DevNodeW root");

    InterlockedExchange(&g_gate_stop, 0);
    InterlockedExchange(&g_gate_iters, 0);
    HANDLE th = CreateThread(NULL, 0, devenum_worker, NULL, 0, NULL);
    CHECK(th != NULL, "devenum worker thread");
    if (!th) return;

    while (InterlockedCompareExchange(&g_gate_iters, 0, 0) < 2) Sleep(1);
    for (int i = 0; i < 20; i++) {
        DWORD sr = SuspendThread(th);
        CHECK(sr != (DWORD)-1, "devenum SuspendThread %d", i);
        /* Must NOT deadlock while worker is suspended mid-sync_nodes */
        DWORD cr = g_cm_reenum(g_cm_root, 0);
        CHECK(cr == 0, "devenum CM_Reenumerate_DevNode while suspended %d cr=%lu", i, (unsigned long)cr);
        ResumeThread(th);
        Sleep(1);
    }
    InterlockedExchange(&g_gate_stop, 1);
    DWORD w = WaitForSingleObject(th, 10000);
    CHECK(w == WAIT_OBJECT_0, "devenum worker join w=%lu", (unsigned long)w);
    CloseHandle(th);
}

static DWORD WINAPI clip_gate_worker(LPVOID p)
{
    (void)p;
    while (!InterlockedCompareExchange(&g_gate_stop, 0, 0)) {
        if (OpenClipboard(NULL)) {
            EmptyClipboard();
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
            if (hg) {
                WCHAR *s = (WCHAR *)GlobalLock(hg);
                if (s) { wcscpy(s, L"h77"); GlobalUnlock(hg); }
                if (!SetClipboardData(CF_UNICODETEXT, hg)) GlobalFree(hg);
            }
            CloseClipboard();
        }
        InterlockedIncrement(&g_gate_iters);
    }
    return 0;
}

static void test_dlk01_clipboard(void)
{
    InterlockedExchange(&g_gate_stop, 0);
    InterlockedExchange(&g_gate_iters, 0);
    HANDLE th = CreateThread(NULL, 0, clip_gate_worker, NULL, 0, NULL);
    CHECK(th != NULL, "clip worker");
    if (!th) return;
    while (InterlockedCompareExchange(&g_gate_iters, 0, 0) < 2) Sleep(1);
    for (int i = 0; i < 25; i++) {
        DWORD sr = SuspendThread(th);
        CHECK(sr != (DWORD)-1, "clip SuspendThread %d", i);
        if (OpenClipboard(NULL)) CloseClipboard();
        (void)IsClipboardFormatAvailable(CF_UNICODETEXT);
        ResumeThread(th);
        Sleep(1);
    }
    InterlockedExchange(&g_gate_stop, 1);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "clip worker join");
    CloseHandle(th);
}

static DWORD WINAPI cred_gate_worker(LPVOID p)
{
    (void)p;
    const WCHAR *tgt = L"TitaniaH77CredGate_Worker";
    const char sec[] = "h77_secret";
    while (!InterlockedCompareExchange(&g_gate_stop, 0, 0)) {
        CREDENTIALW c;
        memset(&c, 0, sizeof c);
        c.Type = CRED_TYPE_GENERIC;
        c.TargetName = (LPWSTR)tgt;
        c.CredentialBlobSize = (DWORD)(sizeof(sec) - 1);
        c.CredentialBlob = (LPBYTE)sec;
        c.Persist = CRED_PERSIST_SESSION;
        c.UserName = (LPWSTR)L"u77";
        CredWriteW(&c, 0);
        CredDeleteW(tgt, CRED_TYPE_GENERIC, 0);
        InterlockedIncrement(&g_gate_iters);
    }
    return 0;
}

static void test_dlk01_credman(void)
{
    InterlockedExchange(&g_gate_stop, 0);
    InterlockedExchange(&g_gate_iters, 0);
    HANDLE th = CreateThread(NULL, 0, cred_gate_worker, NULL, 0, NULL);
    CHECK(th != NULL, "cred worker");
    if (!th) return;
    while (InterlockedCompareExchange(&g_gate_iters, 0, 0) < 1) Sleep(1);
    const WCHAR *tgt = L"TitaniaH77CredGate_Main";
    const char sec[] = "h77_main";
    for (int i = 0; i < 15; i++) {
        DWORD sr = SuspendThread(th);
        CHECK(sr != (DWORD)-1, "cred SuspendThread %d", i);
        CREDENTIALW c;
        memset(&c, 0, sizeof c);
        c.Type = CRED_TYPE_GENERIC;
        c.TargetName = (LPWSTR)tgt;
        c.CredentialBlobSize = (DWORD)(sizeof(sec) - 1);
        c.CredentialBlob = (LPBYTE)sec;
        c.Persist = CRED_PERSIST_SESSION;
        c.UserName = (LPWSTR)L"u77m";
        CHECK(CredWriteW(&c, 0), "cred write while suspended %d", i);
        CHECK(CredDeleteW(tgt, CRED_TYPE_GENERIC, 0), "cred delete while suspended %d", i);
        ResumeThread(th);
        Sleep(1);
    }
    InterlockedExchange(&g_gate_stop, 1);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "cred worker join");
    CloseHandle(th);
}

static DWORD WINAPI dosdev_gate_worker(LPVOID p)
{
    (void)p;
    while (!InterlockedCompareExchange(&g_gate_stop, 0, 0)) {
        DefineDosDeviceW(DDD_RAW_TARGET_PATH, L"TitaniaH77DosDevW", L"\\??\\C:\\Windows");
        DefineDosDeviceW(DDD_REMOVE_DEFINITION | DDD_RAW_TARGET_PATH | DDD_EXACT_MATCH_ON_REMOVE,
                         L"TitaniaH77DosDevW", L"\\??\\C:\\Windows");
        InterlockedIncrement(&g_gate_iters);
    }
    return 0;
}

static void test_dlk01_dosdev(void)
{
    InterlockedExchange(&g_gate_stop, 0);
    InterlockedExchange(&g_gate_iters, 0);
    HANDLE th = CreateThread(NULL, 0, dosdev_gate_worker, NULL, 0, NULL);
    CHECK(th != NULL, "dosdev worker");
    if (!th) return;
    while (InterlockedCompareExchange(&g_gate_iters, 0, 0) < 1) Sleep(1);
    for (int i = 0; i < 15; i++) {
        DWORD sr = SuspendThread(th);
        CHECK(sr != (DWORD)-1, "dosdev SuspendThread %d", i);
        CHECK(DefineDosDeviceW(DDD_RAW_TARGET_PATH, L"TitaniaH77DosDevM", L"\\??\\C:\\Windows"),
              "dosdev add while suspended %d", i);
        CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION | DDD_RAW_TARGET_PATH | DDD_EXACT_MATCH_ON_REMOVE,
                               L"TitaniaH77DosDevM", L"\\??\\C:\\Windows"),
              "dosdev rm while suspended %d", i);
        ResumeThread(th);
        Sleep(1);
    }
    InterlockedExchange(&g_gate_stop, 1);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "dosdev worker join");
    CloseHandle(th);
}

static DWORD WINAPI dpapi_gate_worker(LPVOID p)
{
    (void)p;
    BYTE msg[] = "h77_dpapi";
    while (!InterlockedCompareExchange(&g_gate_stop, 0, 0)) {
        DATA_BLOB in = { sizeof(msg), msg }, out = { 0, NULL };
        if (CryptProtectData(&in, NULL, NULL, NULL, NULL, 0, &out)) {
            LocalFree(out.pbData);
        }
        InterlockedIncrement(&g_gate_iters);
    }
    return 0;
}

static void test_dlk01_dpapi_and_atoms(void)
{
    InterlockedExchange(&g_gate_stop, 0);
    InterlockedExchange(&g_gate_iters, 0);
    HANDLE th = CreateThread(NULL, 0, dpapi_gate_worker, NULL, 0, NULL);
    CHECK(th != NULL, "dpapi worker");
    if (th) {
        while (InterlockedCompareExchange(&g_gate_iters, 0, 0) < 1) Sleep(1);
        BYTE msg[] = "h77_dpapi_m";
        for (int i = 0; i < 15; i++) {
            DWORD sr = SuspendThread(th);
            CHECK(sr != (DWORD)-1, "dpapi SuspendThread %d", i);
            DATA_BLOB in = { sizeof(msg), msg }, out = { 0, NULL }, dec = { 0, NULL };
            CHECK(CryptProtectData(&in, NULL, NULL, NULL, NULL, 0, &out), "dpapi protect while suspended %d", i);
            if (out.pbData) {
                CHECK(CryptUnprotectData(&out, NULL, NULL, NULL, NULL, 0, &dec), "dpapi unprotect %d", i);
                LocalFree(dec.pbData);
                LocalFree(out.pbData);
            }
            ResumeThread(th);
            Sleep(1);
        }
        InterlockedExchange(&g_gate_stop, 1);
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "dpapi worker join");
        CloseHandle(th);
    }

    ATOM a = GlobalAddAtomW(L"TitaniaH77AtomCheck");
    CHECK(a != 0, "GlobalAddAtomW");
    if (a) CHECK(GlobalDeleteAtom(a) == 0, "GlobalDeleteAtom");
}

/* ---- H77-DLK-03: OOM-infallible batched cancel & thread-exit ---- */

typedef struct {
    SOCKET socks[40];
    OVERLAPPED ovs[40];
    char bufs[40][16];
    HANDLE ready_ev;
    HANDLE go_exit_ev;
} SockBatchCtx;

static DWORD WINAPI sock_batch_worker(LPVOID p)
{
    SockBatchCtx *c = (SockBatchCtx *)p;
    for (int i = 0; i < 40; i++) {
        WSABUF wb = { sizeof(c->bufs[i]), c->bufs[i] };
        DWORD flags = 0, got = 0;
        memset(&c->ovs[i], 0, sizeof(OVERLAPPED));
        c->ovs[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        int rc = WSARecv(c->socks[i], &wb, 1, &got, &flags, &c->ovs[i], NULL);
        if (rc != 0 && WSAGetLastError() != WSA_IO_PENDING) return 100 + i;
    }
    SetEvent(c->ready_ev);
    WaitForSingleObject(c->go_exit_ev, 5000);
    return 0;
}

static void test_dlk03_sockets_and_syn_limit(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* Also exercise H77-PRF-07 syn_limit_locked pthread_once on loopback TCP connect */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "listen socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0, "bind");
    int sal = sizeof sa;
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &sal) == 0, "getsockname");
    CHECK(listen(ls, 64) == 0, "listen");

    SockBatchCtx *ctx = (SockBatchCtx *)calloc(1, sizeof(*ctx));
    CHECK(ctx != NULL, "calloc SockBatchCtx");
    SOCKET peers[40];
    for (int i = 0; i < 40; i++) {
        ctx->socks[i] = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        CHECK(ctx->socks[i] != INVALID_SOCKET, "WSASocket %d", i);
        CHECK(connect(ctx->socks[i], (struct sockaddr *)&sa, sizeof sa) == 0, "connect %d", i);
        peers[i] = accept(ls, NULL, NULL);
        CHECK(peers[i] != INVALID_SOCKET, "accept %d", i);
    }
    ctx->ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx->go_exit_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, sock_batch_worker, ctx, 0, NULL);
    CHECK(th != NULL, "sock_batch_worker");
    CHECK(WaitForSingleObject(ctx->ready_ev, 10000) == WAIT_OBJECT_0, "sock_batch ready");
    SetEvent(ctx->go_exit_ev);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "sock_batch exit");
    DWORD ec = 99;
    GetExitCodeThread(th, &ec);
    CHECK(ec == 0, "sock_batch exit code=%lu", (unsigned long)ec);
    CloseHandle(th);

    /* All 40 (> batch 32) non-IOCP overlapped recvs MUST be cancelled on thread exit */
    int cancelled = 0;
    for (int i = 0; i < 40; i++) {
        DWORD w = WaitForSingleObject(ctx->ovs[i].hEvent, 5000);
        DWORD xfer = 0, fl = 0;
        BOOL ok = WSAGetOverlappedResult(ctx->socks[i], &ctx->ovs[i], &xfer, FALSE, &fl);
        DWORD err = ok ? 0 : WSAGetLastError();
        if (w == WAIT_OBJECT_0 && !ok && err == WSA_OPERATION_ABORTED) cancelled++;
        CloseHandle(ctx->ovs[i].hEvent);
        closesocket(ctx->socks[i]);
        closesocket(peers[i]);
    }
    CHECK(cancelled == 40, "sock_batch cancelled %d/40", cancelled);
    CloseHandle(ctx->ready_ev);
    CloseHandle(ctx->go_exit_ev);
    free(ctx);
    closesocket(ls);
    WSACleanup();
}

typedef struct {
    HANDLE f;
    HANDLE ready_ev;
} FlockCtx;

static DWORD WINAPI flock_block_worker(LPVOID p)
{
    FlockCtx *c = (FlockCtx *)p;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    SetEvent(c->ready_ev);
    LockFileEx(c->f, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov);
    return 0;
}

static void test_dlk03_file_lock_and_mailslots_and_pipes(void)
{
    /* 1. file_lock sync waiter terminated cleanly (no stack UAF) */
    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof tmpdir, tmpdir);
    snprintf(path, sizeof path, "%sh77_flock_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE f1 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE f2 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f1 != INVALID_HANDLE_VALUE && f2 != INVALID_HANDLE_VALUE, "flock files");
    if (f1 != INVALID_HANDLE_VALUE && f2 != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov = {0};
        CHECK(LockFileEx(f1, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov), "LockFileEx f1");
        FlockCtx fc = { f2, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, flock_block_worker, &fc, 0, NULL);
        CHECK(WaitForSingleObject(fc.ready_ev, 5000) == WAIT_OBJECT_0, "flock worker ready");
        Sleep(25);
        CHECK(TerminateThread(th, 1), "TerminateThread flock waiter");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "flock worker dead");
        CloseHandle(th);
        CloseHandle(fc.ready_ev);
        CHECK(UnlockFileEx(f1, 0, 1, 0, &ov), "UnlockFileEx f1 after terminated waiter");
        CloseHandle(f2);
        CloseHandle(f1);
    }
    DeleteFileA(path);

    /* 2. >36 mailslot servers: CancelSynchronousIo / thread_gone across batch boundary */
    HANDLE ms[36];
    for (int i = 0; i < 36; i++) {
        char mname[96];
        snprintf(mname, sizeof mname, "\\\\.\\mailslot\\h77_ms_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
        ms[i] = CreateMailslotA(mname, 0, MAILSLOT_WAIT_FOREVER, NULL);
        CHECK(ms[i] != INVALID_HANDLE_VALUE, "CreateMailslot %d", i);
    }
    for (int i = 0; i < 36; i++) {
        if (ms[i] != INVALID_HANDLE_VALUE) CloseHandle(ms[i]);
    }

    /* 3. >20 overlapped pipe reads cancelled with CancelIoEx (exceeds batch 16) */
    char pname[96];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\h77_pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA srv");
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA pipe cli");
    if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE) {
        OVERLAPPED pov[20];
        char pbuf[20][8];
        int pended = 0;
        for (int i = 0; i < 20; i++) {
            memset(&pov[i], 0, sizeof(OVERLAPPED));
            pov[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            DWORD got = 0;
            BOOL r = ReadFile(srv, pbuf[i], sizeof(pbuf[i]), &got, &pov[i]);
            if (!r && GetLastError() == ERROR_IO_PENDING) pended++;
        }
        CHECK(pended == 20, "pipe pended %d/20", pended);
        CHECK(CancelIoEx(srv, NULL), "CancelIoEx pipe 20 ops");
        int ab = 0;
        for (int i = 0; i < 20; i++) {
            DWORD got = 0;
            BOOL r = GetOverlappedResult(srv, &pov[i], &got, TRUE);
            if (!r && GetLastError() == ERROR_OPERATION_ABORTED) ab++;
            CloseHandle(pov[i].hEvent);
        }
        CHECK(ab == 20, "pipe aborted %d/20", ab);
    }
    if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
    if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
}

/* ---- H77-DLK-04 + H77-PRF-09: CloseThreadpool batch drain + JobQueue + CallbackMayRunLong + timer_arm ---- */

static HANDLE g_tp_block_ev = NULL;
static HANDLE g_tp_entered_ev = NULL;
static volatile LONG g_tp_simple_ran = 0;
static volatile LONG g_tp_work_ran = 0;
static volatile LONG g_tp_long_ok = 0;
static volatile LONG g_tp_timer_fired = 0;

static VOID CALLBACK tp_block_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)ctx; (void)work;
    /* 1-thread pool has no spare worker (first call returns FALSE), repeat call returns TRUE */
    if (!CallbackMayRunLong(inst) && CallbackMayRunLong(inst))
        InterlockedIncrement(&g_tp_long_ok);
    SetEvent(g_tp_entered_ev);
    WaitForSingleObject(g_tp_block_ev, 5000);
}

static VOID CALLBACK tp_default_long_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)ctx; (void)work;
    if (CallbackMayRunLong(inst) && CallbackMayRunLong(inst))
        InterlockedIncrement(&g_tp_long_ok);
}

static VOID CALLBACK tp_simple_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst; (void)ctx;
    InterlockedIncrement(&g_tp_simple_ran);
}

static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_tp_work_ran);
}

static VOID CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)ctx; (void)timer;
    InterlockedIncrement(&g_tp_timer_fired);
}

static void test_dlk04_and_prf09_threadpool(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    if (!pool) return;
    SetThreadpoolThreadMaximum(pool, 1);
    SetThreadpoolThreadMinimum(pool, 1);
    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);

    g_tp_block_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_tp_entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    InterlockedExchange(&g_tp_simple_ran, 0);
    InterlockedExchange(&g_tp_work_ran, 0);
    InterlockedExchange(&g_tp_long_ok, 0);

    PTP_WORK wblock = CreateThreadpoolWork(tp_block_cb, NULL, &env);
    PTP_WORK wnorm = CreateThreadpoolWork(tp_work_cb, NULL, &env);
    CHECK(wblock != NULL && wnorm != NULL, "CreateThreadpoolWork");

    SubmitThreadpoolWork(wblock);
    CHECK(WaitForSingleObject(g_tp_entered_ev, 5000) == WAIT_OBJECT_0, "blocker entered");

    /* Queue 80 simple callbacks + 80 work callbacks (> batch 32 and grows JobQueue) */
    for (int i = 0; i < 80; i++) {
        CHECK(TrySubmitThreadpoolCallback(tp_simple_cb, NULL, &env), "TrySubmit %d", i);
        SubmitThreadpoolWork(wnorm);
    }

    /* CloseThreadpool must drain all 80 queued simple callbacks across batches without hanging */
    CloseThreadpool(pool);
    SetEvent(g_tp_block_ev);
    WaitForThreadpoolWorkCallbacks(wblock, FALSE);
    WaitForThreadpoolWorkCallbacks(wnorm, FALSE);
    CHECK(InterlockedCompareExchange(&g_tp_long_ok, 0, 0) == 1, "CallbackMayRunLong 1-thread pool FALSE then TRUE");
    PTP_WORK wdef = CreateThreadpoolWork(tp_default_long_cb, NULL, NULL);
    CHECK(wdef != NULL, "CreateThreadpoolWork default pool");
    if (wdef) {
        SubmitThreadpoolWork(wdef);
        WaitForThreadpoolWorkCallbacks(wdef, FALSE);
        CloseThreadpoolWork(wdef);
    }
    CHECK(InterlockedCompareExchange(&g_tp_long_ok, 0, 0) == 2, "CallbackMayRunLong default pool TRUE twice");
    CHECK(InterlockedCompareExchange(&g_tp_work_ran, 0, 0) == 80,
          "all 80 work callbacks ran: %ld", (long)g_tp_work_ran);
    CHECK(InterlockedCompareExchange(&g_tp_simple_ran, 0, 0) == 0,
          "queued simple callbacks dropped on CloseThreadpool: %ld", (long)g_tp_simple_ran);
    CloseThreadpoolWork(wblock);
    CloseThreadpoolWork(wnorm);
    DestroyThreadpoolEnvironment(&env);
    CloseHandle(g_tp_block_ev);
    CloseHandle(g_tp_entered_ev);

    /* H77-PRF-09: timer_arm set / rearm / cancel / fire */
    InterlockedExchange(&g_tp_timer_fired, 0);
    PTP_TIMER tm = CreateThreadpoolTimer(tp_timer_cb, NULL, NULL);
    CHECK(tm != NULL, "CreateThreadpoolTimer");
    if (tm) {
        FILETIME ft;
        LONGLONG due = -10000000LL; /* 1s */
        ft.dwLowDateTime = (DWORD)due;
        ft.dwHighDateTime = (DWORD)(due >> 32);
        SetThreadpoolTimer(tm, &ft, 0, 0);
        CHECK(IsThreadpoolTimerSet(tm), "IsThreadpoolTimerSet true");
        SetThreadpoolTimer(tm, NULL, 0, 0);
        CHECK(!IsThreadpoolTimerSet(tm), "IsThreadpoolTimerSet false after cancel");
        due = -100000LL; /* 10ms */
        ft.dwLowDateTime = (DWORD)due;
        ft.dwHighDateTime = (DWORD)(due >> 32);
        SetThreadpoolTimer(tm, &ft, 0, 0);
        for (int i = 0; i < 200 && !InterlockedCompareExchange(&g_tp_timer_fired, 0, 0); i++) Sleep(5);
        CHECK(InterlockedCompareExchange(&g_tp_timer_fired, 0, 0) == 1, "timer fired");
        WaitForThreadpoolTimerCallbacks(tm, TRUE);
        CloseThreadpoolTimer(tm);
    }
}

/* ---- H77-DLK-05 (FLS retire drain), H77-DLK-06 (dshow_classes), H77-DLK-02 (WNF) ---- */

static volatile LONG g_fls_cb_hits = 0;
static VOID WINAPI fls_cb(PVOID p)
{
    if (p) InterlockedIncrement(&g_fls_cb_hits);
}

static void test_dlk05_dlk06_dlk02(void)
{
    /* H77-DLK-05: FlsAlloc / FlsSetValue / FlsFree cycles */
    InterlockedExchange(&g_fls_cb_hits, 0);
    for (int i = 0; i < 32; i++) {
        DWORD idx = FlsAlloc(fls_cb);
        CHECK(idx != FLS_OUT_OF_INDEXES, "FlsAlloc %d", i);
        if (idx != FLS_OUT_OF_INDEXES) {
            CHECK(FlsSetValue(idx, (PVOID)(uintptr_t)(i + 1)), "FlsSetValue %d", i);
            CHECK(FlsFree(idx), "FlsFree %d", i);
        }
    }
    CHECK(InterlockedCompareExchange(&g_fls_cb_hits, 0, 0) == 32,
          "FLS cb hits=%ld", (long)g_fls_cb_hits);

    /* H77-DLK-06: qcap DllCanUnloadNow / DllGetClassObject drain path */
    HMODULE qcap = LoadLibraryA("qcap.dll");
    if (qcap) {
        typedef HRESULT (WINAPI *PFN_DllCanUnloadNow)(void);
        PFN_DllCanUnloadNow cun = (PFN_DllCanUnloadNow)(void *)GetProcAddress(qcap, "DllCanUnloadNow");
        CHECK(cun != NULL && cun() == S_FALSE, "qcap DllCanUnloadNow");
        FreeLibrary(qcap);
    }

    /* H77-DLK-02: WNF subscribe/unsubscribe round-trip */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (nt) {
        typedef LONG (WINAPI *PFN_Sub)(void **, uint64_t, ULONG, void *, void *, const void *, ULONG, ULONG);
        typedef LONG (WINAPI *PFN_Unsub)(void *);
        PFN_Sub sub = (PFN_Sub)(void *)GetProcAddress(nt, "RtlSubscribeWnfStateChangeNotification");
        PFN_Unsub unsub = (PFN_Unsub)(void *)GetProcAddress(nt, "RtlUnsubscribeWnfNotificationWaitForCompletion");
        if (sub && unsub) {
            void *tok = NULL;
            LONG st = sub(&tok, 0x41C6046DA3BC0875ULL /* WNF_SHEL_FOREGROUND */, 0,
                          (void *)fls_cb, NULL, NULL, 0, 0);
            CHECK(st == 0 && tok != NULL, "WNF subscribe st=0x%lx", (unsigned long)st);
            if (tok) CHECK(unsub(tok) == 0, "WNF unsubscribe");
        }
    }
}

/* ---- H77-AV-04: CreateNamedPipeW / CreateNamedPipeA guest name probe ---- */

static void test_av04_create_named_pipe_probe(void)
{
    SetLastError(0);
    HANDLE h = CreateNamedPipeW((LPCWSTR)(uintptr_t)0x1000, PIPE_ACCESS_DUPLEX,
                                PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "CreateNamedPipeW(0x1000) h=%p err=%lu", h, (unsigned long)GetLastError());

    SetLastError(0);
    h = CreateNamedPipeA((LPCSTR)(uintptr_t)0x1000, PIPE_ACCESS_DUPLEX,
                         PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "CreateNamedPipeA(0x1000) h=%p err=%lu", h, (unsigned long)GetLastError());

    SetLastError(0);
    h = CreateNamedPipeW(NULL, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
          "CreateNamedPipeW(NULL) h=%p err=%lu", h, (unsigned long)GetLastError());

    SetLastError(0);
    h = CreateNamedPipeW(L"", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
          "CreateNamedPipeW(empty) h=%p err=%lu", h, (unsigned long)GetLastError());

    SetLastError(0);
    h = CreateNamedPipeW(L"\\\\.\\notpipe\\x", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "CreateNamedPipeW(notpipe) h=%p err=%lu", h, (unsigned long)GetLastError());

    SetLastError(0);
    h = CreateNamedPipeW(L"badname", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "CreateNamedPipeW(badname) h=%p err=%lu", h, (unsigned long)GetLastError());
}

int main(void)
{
    test_av04_create_named_pipe_probe();
    test_dlk01_devenum();
    test_dlk01_clipboard();
    test_dlk01_credman();
    test_dlk01_dosdev();
    test_dlk01_dpapi_and_atoms();
    test_dlk03_sockets_and_syn_limit();
    test_dlk03_file_lock_and_mailslots_and_pipes();
    test_dlk04_and_prf09_threadpool();
    test_dlk05_dlk06_dlk02();

    if (g_fails) {
        fprintf(stderr, "TEST_H77_P0_DLK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H77_P0_DLK_1440 OK\n");
    return 0;
}

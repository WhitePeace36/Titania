/*
 * Focused regression tests for Hunt 53 P1 Perf + IOCP/TP/D3DKMT/DSound/User32 fixes:
 *   H53-PRF-01 + H53-DLK-09 (src/file.cpp): NtReadFile / NtWriteFile sync & async parity
 *   H53-PRF-02 (src/iocp.cpp): EPOLLONESHOT persistent EpollSlot reuse, CancelIoEx, FD close/reopen reuse
 *   H53-PRF-04 + H53-DLK-07 (src/threadpool.cpp): SubmitThreadpoolWork + TerminateThread waiter cleanup
 *   H53-PRF-05 + H53-PRF-06 (src/d3dkmt.cpp): per-sync async fence waiters, unrelated fence skip, O(1) removal
 *   H53-PRF-05 + H53-AV-04 (user32_msg, user32_window, ws2_32_sock, loader_api, gdi_text):
 *     SendMessageTimeout/Notify/Callback, NotifyWinEvent, CreateWindowEx/FindWindow(Ex),
 *     getsockopt/setsockopt, GetModuleFileNameW/A, DrawText(Ex)W
 *   H53-PRF-07 (src/dsound_fx.cpp): CompressorCore fast exp2/log2 accuracy < 1e-4 dB vs powf
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef NTSTATUS_ (WINAPI *pNtWriteFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtReadFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, void *, ULONG, LARGE_INTEGER *, ULONG *);

/* ---- 1. H53-PRF-01 + H53-DLK-09: NtWriteFile / NtReadFile ---- */
static void test_nt_file_rw(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtWriteFile pW = (pNtWriteFile)(void *)GetProcAddress(nt, "NtWriteFile");
    pNtReadFile  pR = (pNtReadFile)(void *)GetProcAddress(nt, "NtReadFile");
    CHECK(pW && pR, "NtReadFile/NtWriteFile exports missing");
    if (!pW || !pR) return;

    IO_STATUS_BLOCK_ iosb;
    char tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD dl = GetTempPathA(MAX_PATH, tmpdir);
    CHECK(dl > 0 && dl < MAX_PATH, "GetTempPathA failed");
    snprintf(path, sizeof path, "%sh53_prf01_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());

    /* Pseudo-handle must return STATUS_OBJECT_TYPE_MISMATCH (0xC0000024) */
    memset(&iosb, 0, sizeof iosb);
    NTSTATUS_ st = pW((HANDLE)(LONG_PTR)-1, NULL, NULL, NULL, &iosb, "x", 1, NULL, NULL);
    CHECK(st == (NTSTATUS_)0xC0000024, "NtWriteFile(-1) st=0x%08lx", (unsigned long)st);
    st = pR((HANDLE)(LONG_PTR)-1, NULL, NULL, NULL, &iosb, tmpdir, 1, NULL, NULL);
    CHECK(st == (NTSTATUS_)0xC0000024, "NtReadFile(-1) st=0x%08lx", (unsigned long)st);

    /* Synchronous regular-file fast path */
    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA sync failed");
    if (hf != INVALID_HANDLE_VALUE) {
        const char msg[] = "H53-PRF-01-NtReadWrite-Payload!";
        ULONG len = (ULONG)sizeof(msg);
        memset(&iosb, 0, sizeof iosb);
        st = pW(hf, NULL, NULL, NULL, &iosb, msg, len, NULL, NULL);
        CHECK(st == 0 && iosb.Status == 0 && iosb.Information == len,
              "NtWriteFile sync st=0x%08lx info=%lu", (unsigned long)st, (unsigned long)iosb.Information);
        /* Zero-length write fast path */
        st = pW(hf, NULL, NULL, NULL, &iosb, msg, 0, NULL, NULL);
        CHECK(st == 0 && iosb.Information == 0, "NtWriteFile zero st=0x%08lx", (unsigned long)st);

        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        char rbuf[64];
        memset(rbuf, 0, sizeof rbuf);
        memset(&iosb, 0, sizeof iosb);
        st = pR(hf, NULL, NULL, NULL, &iosb, rbuf, len, NULL, NULL);
        CHECK(st == 0 && iosb.Information == len && memcmp(rbuf, msg, len) == 0,
              "NtReadFile sync st=0x%08lx info=%lu", (unsigned long)st, (unsigned long)iosb.Information);
        CloseHandle(hf);
    }

    /* Asynchronous buffered regular file (exercises H53-DLK-09 nt_file_async sync-wait path) */
    HANDLE ha = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(ha != INVALID_HANDLE_VALUE, "CreateFileA overlapped failed");
    if (ha != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER off;
        off.QuadPart = 0;
        char rbuf[64];
        memset(rbuf, 0, sizeof rbuf);
        memset(&iosb, 0, sizeof iosb);
        st = pR(ha, NULL, NULL, NULL, &iosb, rbuf, 16, &off, NULL);
        CHECK(st == 0 || st == 0x103, "NtReadFile async st=0x%08lx", (unsigned long)st);
        CloseHandle(ha);
    }
    DeleteFileA(path);
}

/* ---- 2. H53-PRF-02: IOCP reactor persistent EpollSlot + FD close/reopen reuse ---- */
static void test_iocp_reactor_reuse(void)
{
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort failed");
    if (!iocp) return;

    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\h53_iocp_%lu", (unsigned long)GetCurrentProcessId());

    /* Repeated 1-in-flight overlapped named pipe I/O + CancelIoEx + close/reopen FD reuse */
    for (int cycle = 0; cycle < 20; cycle++) {
        HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                      1, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA cycle=%d", cycle);
        if (srv == INVALID_HANDLE_VALUE) break;
        CHECK(CreateIoCompletionPort(srv, iocp, (ULONG_PTR)(0x1000 + cycle), 0) == iocp, "bind pipe cycle=%d", cycle);

        OVERLAPPED cov;
        memset(&cov, 0, sizeof cov);
        BOOL cok = ConnectNamedPipe(srv, &cov);
        DWORD cerr = cok ? 0 : GetLastError();
        CHECK(cok || cerr == ERROR_IO_PENDING || cerr == ERROR_PIPE_CONNECTED, "ConnectNamedPipe err=%lu", (unsigned long)cerr);

        HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA pipe client cycle=%d", cycle);
        if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); break; }

        if (!cok && cerr == ERROR_IO_PENDING) {
            DWORD nb = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
            BOOL gq = GetQueuedCompletionStatus(iocp, &nb, &key, &pov, 5000);
            CHECK(gq && pov == &cov && key == (ULONG_PTR)(0x1000 + cycle), "GQCS connect cycle=%d", cycle);
        }

        /* 10 sequential 1-in-flight overlapped reads per cycle (hits persistent EpollSlot + EPOLL_CTL_MOD!) */
        int iters = (cycle == 0) ? 100 : 5;
        for (int i = 0; i < iters; i++) {
            OVERLAPPED rov;
            memset(&rov, 0, sizeof rov);
            uint32_t rval = 0, wval = (uint32_t)((cycle << 16) | i);
            DWORD rd = 0;
            BOOL rok = ReadFile(srv, &rval, sizeof rval, &rd, &rov);
            DWORD rerr = rok ? 0 : GetLastError();
            CHECK(rok || rerr == ERROR_IO_PENDING, "ReadFile cycle=%d i=%d err=%lu", cycle, i, (unsigned long)rerr);

            DWORD wd = 0;
            OVERLAPPED wov;
            memset(&wov, 0, sizeof wov);
            wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            BOOL wok = WriteFile(cli, &wval, sizeof wval, &wd, &wov);
            if (!wok && GetLastError() == ERROR_IO_PENDING) {
                CHECK(GetOverlappedResult(cli, &wov, &wd, TRUE), "WriteFile GOR");
            }
            CloseHandle(wov.hEvent);
            CHECK(wd == sizeof wval, "WriteFile bytes=%lu", (unsigned long)wd);

            DWORD nb = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
            BOOL gq = GetQueuedCompletionStatus(iocp, &nb, &key, &pov, 5000);
            CHECK(gq && pov == &rov && nb == sizeof rval && rval == wval,
                  "GQCS read cycle=%d i=%d got=0x%x want=0x%x nb=%lu", cycle, i, rval, wval, (unsigned long)nb);
        }

        /* Arm one read and cancel it via CancelIoEx (verifies cancel path cleans armed EPOLLONESHOT slot) */
        OVERLAPPED can_ov;
        memset(&can_ov, 0, sizeof can_ov);
        uint32_t dummy = 0;
        DWORD rd = 0;
        BOOL cok2 = ReadFile(srv, &dummy, sizeof dummy, &rd, &can_ov);
        if (!cok2 && GetLastError() == ERROR_IO_PENDING) {
            CHECK(CancelIoEx(srv, &can_ov), "CancelIoEx failed cycle=%d", cycle);
            DWORD nb = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
            BOOL gq = GetQueuedCompletionStatus(iocp, &nb, &key, &pov, 5000);
            CHECK(!gq && pov == &can_ov && GetLastError() == ERROR_OPERATION_ABORTED,
                  "GQCS cancel cycle=%d gq=%d gle=%lu", cycle, gq, (unsigned long)GetLastError());
        }

        CloseHandle(cli);
        CloseHandle(srv);
    }

    /* Repeated 1-in-flight overlapped TCP loopback socket I/O + closesocket/reopen */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        for (int cycle = 0; cycle < 6; cycle++) {
            SOCKET ls = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
            CHECK(ls != INVALID_SOCKET, "WSASocketW listen failed");
            int one = 1;
            WSASetLastError(WSAEINVAL);
            CHECK(setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one) == 0, "setsockopt SO_REUSEADDR");
            CHECK(WSAGetLastError() == 0, "setsockopt must clear WSA last error");
            int gval = 0, glen = sizeof gval;
            WSASetLastError(WSAEINVAL);
            CHECK(getsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (char *)&gval, &glen) == 0 && gval != 0, "getsockopt SO_REUSEADDR");
            CHECK(WSAGetLastError() == 0, "getsockopt must clear WSA last error");

            struct sockaddr_in addr;
            memset(&addr, 0, sizeof addr);
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            CHECK(bind(ls, (struct sockaddr *)&addr, sizeof addr) == 0, "bind");
            int alen = sizeof addr;
            CHECK(getsockname(ls, (struct sockaddr *)&addr, &alen) == 0, "getsockname");
            CHECK(listen(ls, 4) == 0, "listen");

            SOCKET cs = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
            CHECK(cs != INVALID_SOCKET && connect(cs, (struct sockaddr *)&addr, sizeof addr) == 0, "connect");
            SOCKET as = accept(ls, NULL, NULL);
            CHECK(as != INVALID_SOCKET, "accept");
            CHECK(CreateIoCompletionPort((HANDLE)as, iocp, (ULONG_PTR)(0x2000 + cycle), 0) == iocp, "bind sock");

            int iters = (cycle == 0) ? 30 : 4;
            for (int i = 0; i < iters; i++) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof ov);
                uint32_t rval = 0, wval = (uint32_t)(0xA5000000u | (cycle << 8) | i);
                WSABUF wb = { sizeof rval, (char *)&rval };
                DWORD recvd = 0, flags = 0;
                int rc = WSARecv(as, &wb, 1, &recvd, &flags, &ov, NULL);
                CHECK(rc == 0 || WSAGetLastError() == WSA_IO_PENDING, "WSARecv err=%d", WSAGetLastError());
                CHECK(send(cs, (const char *)&wval, sizeof wval, 0) == sizeof wval, "send");
                DWORD nb = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
                BOOL gq = GetQueuedCompletionStatus(iocp, &nb, &key, &pov, 5000);
                CHECK(gq && pov == &ov && nb == sizeof rval && rval == wval, "GQCS sock cycle=%d i=%d", cycle, i);
            }
            closesocket(as);
            closesocket(cs);
            closesocket(ls);
        }
        WSACleanup();
    }
    CloseHandle(iocp);
}

/* ---- 3. H53-PRF-04 + H53-DLK-07: SubmitThreadpoolWork + TerminateThread waiter cleanup ---- */
static volatile LONG g_tp_work_count = 0;
static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    InterlockedIncrement(&g_tp_work_count);
    if (ctx) {
        HANDLE ev = (HANDLE)ctx;
        WaitForSingleObject(ev, 5000);
    }
}

typedef struct {
    PTP_WORK work;
    HANDLE entered;
} TpWaitKillCtx;

static DWORD WINAPI tp_wait_kill_thread(LPVOID p)
{
    TpWaitKillCtx *c = (TpWaitKillCtx *)p;
    SetEvent(c->entered);
    WaitForThreadpoolWorkCallbacks(c->work, FALSE);
    return 0;
}

typedef struct {
    HANDLE q;
    HANDLE timer;
    HANDLE block_ev;
    HANDLE first_in;
    HANDLE second_in;
    volatile LONG calls;
} TqKillCtx;

static VOID CALLBACK tq_cb(PVOID param, BOOLEAN fired)
{
    (void)fired;
    TqKillCtx *c = (TqKillCtx *)param;
    LONG n = InterlockedIncrement(&c->calls);
    if (n == 1) {
        SetEvent(c->first_in);
        WaitForSingleObject(c->block_ev, 5000);
    } else if (n == 2) {
        SetEvent(c->second_in);
        /* Blocking delete from own callback while callback #1 is still running -> enters idle_waiters++ loop */
        DeleteTimerQueueTimer(c->q, c->timer, INVALID_HANDLE_VALUE);
    }
}

static void test_threadpool_submit_and_waiter_cleanup(void)
{
    /* Fast SubmitThreadpoolWork burst */
    g_tp_work_count = 0;
    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, NULL, NULL);
    CHECK(w != NULL, "CreateThreadpoolWork failed");
    if (w) {
        for (int i = 0; i < 400; i++) SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CHECK(g_tp_work_count == 400, "SubmitThreadpoolWork count=%ld", (long)g_tp_work_count);
        CloseThreadpoolWork(w);
    }

    /* H53-DLK-07: TerminateThread on waiter blocked in WaitForThreadpoolWorkCallbacks must clean up idle_waiters/ST_WAITERS */
    HANDLE gate = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    PTP_WORK w2 = CreateThreadpoolWork(tp_work_cb, gate, NULL);
    CHECK(w2 && gate && entered, "create w2/events failed");
    if (w2 && gate && entered) {
        SubmitThreadpoolWork(w2);
        TpWaitKillCtx ctx = { w2, entered };
        HANDLE th = CreateThread(NULL, 0, tp_wait_kill_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread tp_wait_kill failed");
        if (th) {
            WaitForSingleObject(entered, 5000);
            Sleep(30);
            CHECK(TerminateThread(th, 1), "TerminateThread waiter failed");
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        /* Now release the callback and verify work completes and closes cleanly */
        SetEvent(gate);
        WaitForThreadpoolWorkCallbacks(w2, FALSE);
        CloseThreadpoolWork(w2);
    }
    if (gate) CloseHandle(gate);
    if (entered) CloseHandle(entered);

    /* H53-DLK-07: DeleteTimerQueueTimer(INVALID_HANDLE_VALUE) from own callback path */
    HANDLE tq = CreateTimerQueue();
    CHECK(tq != NULL, "CreateTimerQueue failed");
    if (tq) {
        TqKillCtx tc;
        memset(&tc, 0, sizeof tc);
        tc.q = tq;
        tc.block_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        tc.first_in = CreateEventA(NULL, TRUE, FALSE, NULL);
        tc.second_in = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL ok = CreateTimerQueueTimer(&tc.timer, tq, tq_cb, &tc, 5, 10, WT_EXECUTEDEFAULT);
        CHECK(ok && tc.timer != NULL, "CreateTimerQueueTimer failed");
        if (ok && tc.timer) {
            CHECK(WaitForSingleObject(tc.first_in, 5000) == WAIT_OBJECT_0, "first timer cb");
            CHECK(WaitForSingleObject(tc.second_in, 5000) == WAIT_OBJECT_0, "second timer cb");
            Sleep(20);
            SetEvent(tc.block_ev);
        }
        CHECK(DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE), "DeleteTimerQueueEx failed");
        CloseHandle(tc.block_ev);
        CloseHandle(tc.first_in);
        CloseHandle(tc.second_in);
    }
}

/* ---- 4. H53-PRF-06: D3DKMT per-sync async fence waiters ---- */
typedef NTSTATUS_ (WINAPI *kmt_fn)(void *);
typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID_;
typedef struct { UINT hAdapter; KMT_LUID_ AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ *pAdapters; } KMT_ENUMADAPTERS2_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        struct { UINT64 Reserved[8]; } Reserved;
    };
    UINT SharedHandle;
} KMT_SYNC_INFO2_;
typedef struct { UINT hDevice; KMT_SYNC_INFO2_ Info; UINT hSyncObject; } KMT_CREATE_SYNC2_;
typedef struct { UINT hSyncObject; } KMT_DESTROY_SYNC_;
typedef struct {
    UINT hDevice; UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNAL_CPU_;
typedef struct {
    UINT hDevice; UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAIT_CPU_;

static void test_d3dkmt_async_waiters(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    if (!g) return;
    kmt_fn pEnum = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTEnumAdapters2");
    kmt_fn pClose = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn pCDev = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTCreateDevice");
    kmt_fn pDDev = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTDestroyDevice");
    kmt_fn pCSync = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDSync = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTDestroySynchronizationObject");
    kmt_fn pSig = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTSignalSynchronizationObjectFromCpu");
    kmt_fn pWait = (kmt_fn)(void *)GetProcAddress(g, "D3DKMTWaitForSynchronizationObjectFromCpu");
    CHECK(pEnum && pClose && pCDev && pDDev && pCSync && pDSync && pSig && pWait, "D3DKMT exports missing");
    if (!pEnum || !pCDev || !pCSync || !pSig || !pWait) return;

    KMT_ENUMADAPTERS2_ e = { 0, NULL };
    if (pEnum(&e) != 0 || !e.NumAdapters) return;
    KMT_ADAPTERINFO_ *arr = (KMT_ADAPTERINFO_ *)calloc(e.NumAdapters, sizeof(*arr));
    e.pAdapters = arr;
    UINT hAdapter = 0;
    if (pEnum(&e) == 0 && e.NumAdapters) {
        hAdapter = arr[0].hAdapter;
        for (ULONG i = 1; i < e.NumAdapters; i++) { KMT_CLOSEADAPTER_ ca = { arr[i].hAdapter }; pClose(&ca); }
    }
    free(arr);
    if (!hAdapter) return;

    KMT_CREATEDEVICE_ cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAdapter;
    CHECK(pCDev(&cd) == 0 && cd.hDevice != 0, "D3DKMTCreateDevice");
    UINT hDev = cd.hDevice;

    KMT_CREATE_SYNC2_ cs;
    memset(&cs, 0, sizeof cs);
    cs.hDevice = hDev;
    cs.Info.Type = 5u; /* KMT_SYNC_MONITORED_FENCE */
    CHECK(pCSync(&cs) == 0, "create fence busy");
    UINT f_busy = cs.hSyncObject;

    memset(&cs, 0, sizeof cs);
    cs.hDevice = hDev;
    cs.Info.Type = 5u;
    CHECK(pCSync(&cs) == 0, "create fence other");
    UINT f_other = cs.hSyncObject;

    memset(&cs, 0, sizeof cs);
    cs.hDevice = hDev;
    cs.Info.Type = 5u;
    CHECK(pCSync(&cs) == 0, "create fence dead");
    UINT f_dead = cs.hSyncObject;

    enum { NW = 128 };
    HANDLE evs[NW];
    for (int i = 0; i < NW; i++) {
        evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        UINT64 tgt = (UINT64)(i + 1);
        KMT_WAIT_CPU_ w = { hDev, 1, &f_busy, &tgt, evs[i], 0 };
        CHECK(pWait(&w) == 0, "async wait[%d]", i);
    }

    /* Multi-fence WAIT_ALL, WAIT_ANY, and duplicate-handle async waiters */
    HANDLE ev_all = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev_any = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev_dup = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev_dead = CreateEventA(NULL, TRUE, FALSE, NULL);
    {
        UINT pair[2] = { f_busy, f_other };
        UINT64 tgts_all[2] = { 10, 50 };
        KMT_WAIT_CPU_ w1 = { hDev, 2, pair, tgts_all, ev_all, 0 };
        CHECK(pWait(&w1) == 0, "async WAIT_ALL");

        UINT64 tgts_any[2] = { 200, 100 };
        KMT_WAIT_CPU_ w2 = { hDev, 2, pair, tgts_any, ev_any, 1u /* WAIT_ANY */ };
        CHECK(pWait(&w2) == 0, "async WAIT_ANY");

        UINT dup[2] = { f_busy, f_busy };
        UINT64 tgts_dup[2] = { 5, 12 };
        KMT_WAIT_CPU_ w3 = { hDev, 2, dup, tgts_dup, ev_dup, 0 };
        CHECK(pWait(&w3) == 0, "async dup");

        UINT64 tgt_d = 99;
        KMT_WAIT_CPU_ w4 = { hDev, 1, &f_dead, &tgt_d, ev_dead, 0 };
        CHECK(pWait(&w4) == 0, "async dead");
    }

    /* Signal unrelated fence f_other 100 times -> triggers ev_any at 100, NOT ev_all or f_busy waiters */
    for (UINT64 v = 1; v <= 100; v++) {
        KMT_SIGNAL_CPU_ s = { hDev, 1, &f_other, &v, 0 };
        CHECK(pSig(&s) == 0, "signal other %llu", (unsigned long long)v);
    }
    CHECK(WaitForSingleObject(ev_any, 0) == WAIT_OBJECT_0, "ev_any should be signaled by f_other=100");
    CHECK(WaitForSingleObject(ev_all, 0) == WAIT_TIMEOUT, "ev_all must wait for f_busy=10");
    CHECK(WaitForSingleObject(evs[0], 0) == WAIT_TIMEOUT, "evs[0] must not be signaled by f_other");

    /* Signal f_busy to 10 -> evs[0..9] + ev_all signaled, evs[10..127] + ev_dup still unsignaled */
    {
        UINT64 v = 10;
        KMT_SIGNAL_CPU_ s = { hDev, 1, &f_busy, &v, 0 };
        CHECK(pSig(&s) == 0, "signal busy=10");
        for (int i = 0; i < 10; i++) CHECK(WaitForSingleObject(evs[i], 0) == WAIT_OBJECT_0, "evs[%d] at 10", i);
        for (int i = 10; i < NW; i++) CHECK(WaitForSingleObject(evs[i], 0) == WAIT_TIMEOUT, "evs[%d] timeout at 10", i);
        CHECK(WaitForSingleObject(ev_all, 0) == WAIT_OBJECT_0, "ev_all at busy=10");
        CHECK(WaitForSingleObject(ev_dup, 0) == WAIT_TIMEOUT, "ev_dup waits for 12");
    }

    /* Signal f_busy to 128 -> all remaining waiters + ev_dup signaled */
    {
        UINT64 v = 128;
        KMT_SIGNAL_CPU_ s = { hDev, 1, &f_busy, &v, 0 };
        CHECK(pSig(&s) == 0, "signal busy=128");
        for (int i = 0; i < NW; i++) CHECK(WaitForSingleObject(evs[i], 0) == WAIT_OBJECT_0, "evs[%d] at 128", i);
        CHECK(WaitForSingleObject(ev_dup, 0) == WAIT_OBJECT_0, "ev_dup at 128");
    }

    /* Destroy f_dead -> dead waiter cleaned up without signaling ev_dead */
    {
        KMT_DESTROY_SYNC_ ds = { f_dead };
        CHECK(pDSync(&ds) == 0, "destroy f_dead");
        CHECK(WaitForSingleObject(ev_dead, 0) == WAIT_TIMEOUT, "ev_dead must remain unsignaled");
    }

    for (int i = 0; i < NW; i++) CloseHandle(evs[i]);
    CloseHandle(ev_all); CloseHandle(ev_any); CloseHandle(ev_dup); CloseHandle(ev_dead);
    { KMT_DESTROY_SYNC_ ds = { f_busy }; pDSync(&ds); }
    { KMT_DESTROY_SYNC_ ds = { f_other }; pDSync(&ds); }
    { KMT_DESTROYDEVICE_ dd = { hDev }; pDDev(&dd); }
    { KMT_CLOSEADAPTER_ ca = { hAdapter }; pClose(&ca); }
}

/* ---- 5. H53-PRF-07: DSound CompressorCore accuracy (< 1e-4 dB vs powf) ---- */
static const GUID CLSID_DSFX_COMP = { 0xef011f79, 0x4000, 0x406d, { 0x87, 0xaf, 0xbf, 0xfb, 0x3f, 0xc3, 0x9d, 0x57 } };
static const GUID IID_IMO         = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const GUID IID_IMO_INPLACE = { 0x651b9ad0, 0x0fc7, 0x4aa9, { 0x95, 0x38, 0xd8, 0x99, 0x31, 0x01, 0x07, 0x41 } };
static const GUID IID_DSFX_COMP   = { 0x4bbd1154, 0x62f6, 0x4e2c, { 0xa1, 0x5c, 0xd3, 0xb6, 0xc4, 0x17, 0xf7, 0xa0 } };
static const GUID MT_AUDIO        = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID ST_IEEE_FLOAT   = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID FMT_WAVEFORMAT  = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT_;

typedef struct {
    float fGain, fAttack, fRelease, fThreshold, fRatio, fPredelay;
} DSFX_COMP_;

typedef struct {
    WORD wFormatTag, nChannels;
    DWORD nSamplesPerSec, nAvgBytesPerSec;
    WORD nBlockAlign, wBitsPerSample, cbSize;
} WFEX_;

typedef struct IMOVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetStreamCount)(void *, DWORD *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetInputStreamInfo)(void *, DWORD, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetOutputStreamInfo)(void *, DWORD, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetInputType)(void *, DWORD, DWORD, DMO_MT_ *);
    HRESULT (STDMETHODCALLTYPE *GetOutputType)(void *, DWORD, DWORD, DMO_MT_ *);
    HRESULT (STDMETHODCALLTYPE *SetInputType)(void *, DWORD, const DMO_MT_ *, DWORD);
    HRESULT (STDMETHODCALLTYPE *SetOutputType)(void *, DWORD, const DMO_MT_ *, DWORD);
} IMOVtbl;

typedef struct IMOIPVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *Process)(void *, ULONG, BYTE *, int64_t, DWORD);
} IMOIPVtbl;

typedef struct DsfxCompVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *SetAllParameters)(void *, const DSFX_COMP_ *);
    HRESULT (STDMETHODCALLTYPE *GetAllParameters)(void *, DSFX_COMP_ *);
} DsfxCompVtbl;

static void test_dsound_compressor_accuracy(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    void *mo = NULL, *ip = NULL, *co = NULL;
    hr = CoCreateInstance(&CLSID_DSFX_COMP, NULL, CLSCTX_INPROC_SERVER, &IID_IMO, &mo);
    CHECK(SUCCEEDED(hr) && mo != NULL, "CoCreateInstance DSFXCompressor hr=0x%08lx", (unsigned long)hr);
    if (!mo) { CoUninitialize(); return; }

    IMOVtbl *mov = *(IMOVtbl **)mo;
    CHECK(SUCCEEDED(mov->QueryInterface(mo, &IID_IMO_INPLACE, &ip)) && ip, "QI IMediaObjectInPlace");
    CHECK(SUCCEEDED(mov->QueryInterface(mo, &IID_DSFX_COMP, &co)) && co, "QI IDirectSoundFXCompressor");
    if (ip && co) {
        WFEX_ wf;
        memset(&wf, 0, sizeof wf);
        wf.wFormatTag = 3; /* WAVE_FORMAT_IEEE_FLOAT */
        wf.nChannels = 1;
        wf.nSamplesPerSec = 48000;
        wf.wBitsPerSample = 32;
        wf.nBlockAlign = 4;
        wf.nAvgBytesPerSec = 48000 * 4;
        DMO_MT_ mt;
        memset(&mt, 0, sizeof mt);
        mt.majortype = MT_AUDIO;
        mt.subtype = ST_IEEE_FLOAT;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = 4;
        mt.formattype = FMT_WAVEFORMAT;
        mt.cbFormat = sizeof wf;
        mt.pbFormat = (BYTE *)&wf;

        CHECK(mov->SetInputType(mo, 0, &mt, 0) == S_OK, "SetInputType");
        CHECK(mov->SetOutputType(mo, 0, &mt, 0) == S_OK, "SetOutputType");

        DSFX_COMP_ p = { 3.0f, 1.0f, 50.0f, -24.0f, 4.0f, 0.0f };
        DsfxCompVtbl *cov = *(DsfxCompVtbl **)co;
        CHECK(cov->SetAllParameters(co, &p) == S_OK, "SetAllParameters");

        enum { N = 2048 };
        float in_buf[N], got[N], ref[N];
        for (int i = 0; i < N; i++) {
            float amp = 0.01f + 0.99f * ((float)i / (float)(N - 1));
            in_buf[i] = (i & 1) ? -amp : amp;
            got[i] = in_buf[i];
        }
        IMOIPVtbl *ipv = *(IMOIPVtbl **)ip;
        CHECK(ipv->Process(ip, (ULONG)sizeof(got), (BYTE *)got, 0, 0) == S_OK, "Process");

        /* Exact reference calculation matching CompressorCore::update/process with libm powf */
        float att = expf(-1000.0f / (p.fAttack * 48000.0f));
        float rel = expf(-1000.0f / (p.fRelease * 48000.0f));
        float makeup = powf(10.0f, p.fGain / 20.0f);
        float thresh_lin = powf(10.0f, p.fThreshold / 20.0f);
        float inv_thresh = 1.0f / thresh_lin;
        float slope = (1.0f / p.fRatio) - 1.0f;
        float env = 0.0f;
        double max_db_err = 0.0;
        int compressed_samples = 0;
        for (int i = 0; i < N; i++) {
            float a = fabsf(in_buf[i]);
            env = a > env ? att * env + (1.0f - att) * a : rel * env + (1.0f - rel) * a;
            float e = env + 1e-9f;
            float k = (e > thresh_lin && slope != 0.0f) ? powf(e * inv_thresh, slope) * makeup : makeup;
            ref[i] = in_buf[i] * k;
            if (e > thresh_lin && fabsf(ref[i]) > 1e-5f) {
                compressed_samples++;
                double ratio = fabs((double)got[i] / (double)ref[i]);
                double db_err = fabs(20.0 * log10(ratio));
                if (db_err > max_db_err) max_db_err = db_err;
            }
        }
        CHECK(compressed_samples > 1500, "expected >1500 compressed samples, got %d", compressed_samples);
        CHECK(max_db_err < 1e-4, "compressor max_db_err=%.3e dB (>= 1e-4 dB)", max_db_err);
    }
    if (co) (*(DsfxCompVtbl **)co)->Release(co);
    if (ip) (*(IMOIPVtbl **)ip)->Release(ip);
    mov->Release(mo);
    CoUninitialize();
}

/* ---- 6. H53-PRF-05 + H53-AV-04: Loader, GDI DrawText, User32 Window/Msg ---- */
static volatile LONG g_async_cb_hit = 0;
static VOID CALLBACK msg_cb_fn(HWND h, UINT m, ULONG_PTR data, LRESULT res)
{
    (void)h; (void)m;
    if (data == 0x1234 && res == 42) InterlockedIncrement(&g_async_cb_hit);
}

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 1) return 42;
    return DefWindowProcW(h, m, w, l);
}

static void test_loader_gdi_user32(void)
{
    /* GetModuleFileNameW / A */
    WCHAR wpath[MAX_PATH];
    char apath[MAX_PATH];
    DWORD wn = GetModuleFileNameW(NULL, wpath, MAX_PATH);
    CHECK(wn > 0 && wn < MAX_PATH, "GetModuleFileNameW(NULL) n=%lu", (unsigned long)wn);
    DWORD an = GetModuleFileNameA(NULL, apath, MAX_PATH);
    CHECK(an > 0 && an < MAX_PATH, "GetModuleFileNameA(NULL) n=%lu", (unsigned long)an);
    SetLastError(0);
    CHECK(GetModuleFileNameW(NULL, wpath, 4) == 4 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetModuleFileNameW truncation");
    SetLastError(0);
    CHECK(GetModuleFileNameA(NULL, apath, 4) == 4 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetModuleFileNameA truncation");
    SetLastError(0);
    CHECK(GetModuleFileNameW((HMODULE)(uintptr_t)0x12345000u, wpath, MAX_PATH) == 0 && GetLastError() == ERROR_MOD_NOT_FOUND,
          "GetModuleFileNameW invalid");

    /* DrawTextW / DrawTextExW */
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");
    if (hdc) {
        RECT rc = { 0, 0, 0, 0 };
        int h1 = DrawTextW(hdc, L"Hello H53", -1, &rc, DT_CALCRECT);
        CHECK(h1 > 0 && rc.right > 0 && rc.bottom > 0, "DrawTextW h=%d r=%ld b=%ld", h1, (long)rc.right, (long)rc.bottom);
        RECT rc_tab = { 0, 0, 200, 100 };
        int ht = DrawTextW(hdc, L"Hello\tH53", -1, &rc_tab, DT_EXPANDTABS | DT_TABSTOP | (4 << 8));
        CHECK(ht > 0, "DrawTextW DT_TABSTOP h=%d", ht);
        RECT rc2 = { 0, 0, 0, 0 };
        WCHAR buf[] = L"DrawTextExW\tTab";
        DRAWTEXTPARAMS dtp;
        memset(&dtp, 0, sizeof dtp);
        dtp.cbSize = sizeof dtp;
        dtp.iTabLength = 4;
        int h2 = DrawTextExW(hdc, buf, -1, &rc2, DT_CALCRECT | DT_EXPANDTABS | DT_TABSTOP, &dtp);
        CHECK(h2 > 0 && rc2.right > 0 && rc2.bottom > 0, "DrawTextExW h=%d r=%ld b=%ld", h2, (long)rc2.right, (long)rc2.bottom);
        DeleteDC(hdc);
    }

    /* CreateWindowExW / FindWindow(Ex)W/A / SendMessageTimeout/Notify/Callback / NotifyWinEvent */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H53Prf05Cls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    HWND hw = CreateWindowExW(0, L"H53Prf05Cls", L"H53Prf05Title", WS_OVERLAPPEDWINDOW,
                              0, 0, 100, 100, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW parent");
    HWND hc = CreateWindowExW(0, L"H53Prf05Cls", L"H53Child", WS_CHILD,
                              0, 0, 50, 50, hw, NULL, wc.hInstance, NULL);
    CHECK(hc != NULL, "CreateWindowExW child");
    if (hw) {
        CHECK(FindWindowExW(HWND_MESSAGE, NULL, L"H53Prf05Cls", L"H53Prf05Title") == hw, "FindWindowExW");
        CHECK(FindWindowExA(HWND_MESSAGE, NULL, "H53Prf05Cls", "H53Prf05Title") == hw, "FindWindowExA");
        CHECK(FindWindowExW(hw, NULL, L"H53Prf05Cls", L"H53Child") == hc, "FindWindowExW child");

        DWORD_PTR res = 0;
        CHECK(SendMessageTimeoutW(hw, WM_APP + 1, 0, 0, SMTO_NORMAL, 1000, &res) != 0 && res == 42, "SendMessageTimeoutW");
        res = 0;
        CHECK(SendMessageTimeoutA(hw, WM_APP + 1, 0, 0, SMTO_NORMAL, 1000, &res) != 0 && res == 42, "SendMessageTimeoutA");
        CHECK(SendNotifyMessageW(hw, WM_APP + 1, 0, 0) != 0, "SendNotifyMessageW");
        CHECK(SendNotifyMessageA(hw, WM_APP + 1, 0, 0) != 0, "SendNotifyMessageA");
        g_async_cb_hit = 0;
        CHECK(SendMessageCallbackW(hw, WM_APP + 1, 0, 0, msg_cb_fn, 0x1234) != 0, "SendMessageCallbackW");
        CHECK(SendMessageCallbackA(hw, WM_APP + 1, 0, 0, msg_cb_fn, 0x1234) != 0, "SendMessageCallbackA");
        CHECK(g_async_cb_hit == 2, "SendMessageCallback hits=%ld", (long)g_async_cb_hit);

        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, hw, OBJID_WINDOW, CHILDID_SELF);
        CHECK(DestroyWindow(hw), "DestroyWindow");
    }
    UnregisterClassW(L"H53Prf05Cls", wc.hInstance);
}

int main(void)
{
    test_nt_file_rw();
    test_iocp_reactor_reuse();
    test_threadpool_submit_and_waiter_cleanup();
    test_d3dkmt_async_waiters();
    test_dsound_compressor_accuracy();
    test_loader_gdi_user32();

    if (g_fail) {
        fprintf(stderr, "TEST_H53_P1_PERF_IOCP_TP_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H53_P1_PERF_IOCP_TP_1440 OK\n");
    return 0;
}

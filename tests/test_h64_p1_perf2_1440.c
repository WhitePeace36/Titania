/*
 * Hunt 64 P1/P2 performance & XMM6-15 spill-elimination regression test (perf2):
 *   1. H64-PRF-02: Overlapped Winsock WSARecv/WSASend + multi-buf (>4 WSABUF) + completion-routine
 *                  bursts exceeding sock_op (128) and apc_args (64) pool caps, WSAIoctl overlapped
 *                  completion routine, WSACleanup pool drain + fresh WSAStartup cycle, and 0-spill
 *                  XMM6-15 preservation across apc_tramp.
 *   2. H64-PRF-05: MFPutWorkItem/MFPutWorkItemEx/RtwqPutWorkItem bursts (>160 items, exceeding 128
 *                  pool caps) on system and multithreaded queues, MFInvokeCallback, MFLock/UnlockWorkQueue,
 *                  MFScheduleWorkItemEx + MFCancelWorkItem, MFShutdown/RtwqShutdown pool drain +
 *                  restart cycle, and XMM6-15 preservation across WINAPI tt_rtwq_* bridges.
 *   3. H64-PRF-06:
 *      - oleaut32: SysFreeString (NULL + non-NULL), SysReAllocStringLen, Var{I4,UI4,I8,R8,Bool}FromStr,
 *                  CreateErrorInfo + XMM6-15 preservation.
 *      - d2d1_target: ID2D1HwndRenderTarget::CheckWindowState + BeginDraw/EndDraw + XMM6-15 preservation.
 *      - seh: RtlCaptureStackBackTrace / RtlWalkFrameChain / RtlGetCallersAddress + XMM6-15 preservation.
 *      - SWAR popcount (7 leaf exports): RtlNumberOfSetBitsUlongPtr, RtlNumberOfSetBitsEx,
 *                  RtlNumberOfClearBitsEx, RtlCountSetBitsAffinityEx, RtlIsEmptyAffinityEx,
 *                  RtlIsMultipleProcessorAffinityEx, ConvertIpv4MaskToLength + XMM6-15 preservation.
 *      - loader: LdrLockLoaderLock / LdrUnlockLoaderLock (normal, nested, TRY_ONLY, error paths) +
 *                  XMM6-15 preservation.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* ============================================================================
 * 1. H64-PRF-02: Overlapped Winsock sock_op & apc_args pools + apc_tramp
 * ============================================================================ */

typedef int (WINAPI *pfn_WSAStartup)(WORD, LPWSADATA);
typedef int (WINAPI *pfn_WSACleanup)(void);
typedef int (WINAPI *pfn_WSAGetLastError)(void);
typedef SOCKET (WINAPI *pfn_WSASocketA)(int, int, int, void *, DWORD, DWORD);
typedef int (WINAPI *pfn_closesocket)(SOCKET);
typedef int (WINAPI *pfn_bind)(SOCKET, const struct sockaddr *, int);
typedef int (WINAPI *pfn_listen)(SOCKET, int);
typedef int (WINAPI *pfn_getsockname)(SOCKET, struct sockaddr *, int *);
typedef SOCKET (WINAPI *pfn_accept)(SOCKET, struct sockaddr *, int *);
typedef int (WINAPI *pfn_connect)(SOCKET, const struct sockaddr *, int);
typedef int (WINAPI *pfn_WSASend)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int (WINAPI *pfn_WSARecv)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int (WINAPI *pfn_WSAIoctl)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef BOOL (WINAPI *pfn_WSAGetOverlappedResult)(SOCKET, LPWSAOVERLAPPED, LPDWORD, BOOL, LPDWORD);

static volatile LONG g_ws_apc_calls;
static volatile LONG g_ws_apc_bytes;
static volatile LONG g_ws_apc_errs;

static void CALLBACK ws_comp_routine(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags)
{
    (void)ov; (void)flags;
    InterlockedIncrement(&g_ws_apc_calls);
    InterlockedExchangeAdd(&g_ws_apc_bytes, (LONG)bytes);
    if (err != 0) InterlockedIncrement(&g_ws_apc_errs);
}

static void sleepex_thunk(void *ctx)
{
    DWORD ms = *(DWORD *)ctx;
    SleepEx(ms, TRUE);
}

static int make_tcp_pair(
    pfn_WSASocketA pWSASocketA, pfn_bind pbind, pfn_listen plisten,
    pfn_getsockname pgetsockname, pfn_connect pconnect, pfn_accept paccept,
    pfn_closesocket pclosesocket, SOCKET *sa, SOCKET *sb)
{
    SOCKET ls = pWSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (ls == INVALID_SOCKET) return 0;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (pbind(ls, (struct sockaddr *)&addr, sizeof addr) != 0) { pclosesocket(ls); return 0; }
    int alen = sizeof addr;
    if (pgetsockname(ls, (struct sockaddr *)&addr, &alen) != 0) { pclosesocket(ls); return 0; }
    if (plisten(ls, 4) != 0) { pclosesocket(ls); return 0; }

    SOCKET c = pWSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (c == INVALID_SOCKET) { pclosesocket(ls); return 0; }
    if (pconnect(c, (struct sockaddr *)&addr, sizeof addr) != 0) { pclosesocket(c); pclosesocket(ls); return 0; }
    SOCKET s = paccept(ls, NULL, NULL);
    pclosesocket(ls);
    if (s == INVALID_SOCKET) { pclosesocket(c); return 0; }
    *sa = c;
    *sb = s;
    return 1;
}

static void test_h64_prf_02(void)
{
    HMODULE ws = LoadLibraryA("ws2_32.dll");
    CHECK(ws != NULL, "LoadLibraryA(ws2_32.dll) failed");
    if (!ws) return;
    pfn_WSAStartup pWSAStartup = (pfn_WSAStartup)GetProcAddress(ws, "WSAStartup");
    pfn_WSACleanup pWSACleanup = (pfn_WSACleanup)GetProcAddress(ws, "WSACleanup");
    pfn_WSAGetLastError pWSAGetLastError = (pfn_WSAGetLastError)GetProcAddress(ws, "WSAGetLastError");
    pfn_WSASocketA pWSASocketA = (pfn_WSASocketA)GetProcAddress(ws, "WSASocketA");
    pfn_closesocket pclosesocket = (pfn_closesocket)GetProcAddress(ws, "closesocket");
    pfn_bind pbind = (pfn_bind)GetProcAddress(ws, "bind");
    pfn_listen plisten = (pfn_listen)GetProcAddress(ws, "listen");
    pfn_getsockname pgetsockname = (pfn_getsockname)GetProcAddress(ws, "getsockname");
    pfn_accept paccept = (pfn_accept)GetProcAddress(ws, "accept");
    pfn_connect pconnect = (pfn_connect)GetProcAddress(ws, "connect");
    pfn_WSASend pWSASend = (pfn_WSASend)GetProcAddress(ws, "WSASend");
    pfn_WSARecv pWSARecv = (pfn_WSARecv)GetProcAddress(ws, "WSARecv");
    pfn_WSAIoctl pWSAIoctl = (pfn_WSAIoctl)GetProcAddress(ws, "WSAIoctl");
    pfn_WSAGetOverlappedResult pWSAGetOverlappedResult = (pfn_WSAGetOverlappedResult)GetProcAddress(ws, "WSAGetOverlappedResult");
    CHECK(pWSAStartup && pWSACleanup && pWSASocketA && pWSASend && pWSARecv && pWSAIoctl, "ws2_32 exports missing");
    if (!pWSAStartup || !pWSACleanup) return;

    /* Run two WSAStartup/WSACleanup cycles to verify drain_sock_op_pool + drain_apc_args_pool */
    for (int cycle = 0; cycle < 2; cycle++) {
        WSADATA wd;
        CHECK(pWSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup cycle %d failed", cycle);
        SOCKET c = INVALID_SOCKET, s = INVALID_SOCKET;
        CHECK(make_tcp_pair(pWSASocketA, pbind, plisten, pgetsockname, pconnect, paccept, pclosesocket, &c, &s),
              "make_tcp_pair cycle %d failed", cycle);
        if (c == INVALID_SOCKET) { pWSACleanup(); continue; }

        /* A. Burst 150 pending overlapped WSARecv (exceeding sock_op pool cap 128) + multi-buf (>4 WSABUF) */
        const int N_OV = (cycle == 0) ? 150 : 20;
        WSAOVERLAPPED *ovs = (WSAOVERLAPPED *)calloc((size_t)N_OV, sizeof(WSAOVERLAPPED));
        char (*rbufs)[8] = (char (*)[8])calloc((size_t)N_OV, 8);
        HANDLE evs[150];
        memset(evs, 0, sizeof evs);
        for (int i = 0; i < N_OV; i++) {
            evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
            ovs[i].hEvent = evs[i];
            if (i == 0 || i == 70 || i == 140) {
                /* 6 WSABUFs -> exercises iov_heap allocation and release_heap() on recycle */
                WSABUF vb[6];
                for (int k = 0; k < 6; k++) { vb[k].buf = &rbufs[i][k]; vb[k].len = 1; }
                DWORD flags = 0, got = 0;
                int rc = pWSARecv(s, vb, 6, &got, &flags, &ovs[i], NULL);
                CHECK(rc == SOCKET_ERROR && pWSAGetLastError() == WSA_IO_PENDING, "multi-buf WSARecv[%d] rc=%d err=%d", i, rc, pWSAGetLastError());
            } else {
                WSABUF vb = { 6, rbufs[i] };
                DWORD flags = 0, got = 0;
                int rc = pWSARecv(s, &vb, 1, &got, &flags, &ovs[i], NULL);
                CHECK(rc == SOCKET_ERROR && pWSAGetLastError() == WSA_IO_PENDING, "WSARecv[%d] rc=%d err=%d", i, rc, pWSAGetLastError());
            }
        }
        /* Satisfy all queued WSARecvs in chunks */
        char sdata[6] = { 'A', 'B', 'C', 'D', 'E', 'F' };
        for (int i = 0; i < N_OV; i++) {
            WSABUF sb = { 6, sdata };
            DWORD sent = 0;
            int rc = pWSASend(c, &sb, 1, &sent, 0, NULL, NULL);
            CHECK(rc == 0 && sent == 6, "WSASend[%d] rc=%d sent=%lu", i, rc, (unsigned long)sent);
        }
        int total_bytes = 0;
        for (int i = 0; i < N_OV; i++) {
            DWORD w = WaitForSingleObject(evs[i], 5000);
            CHECK(w == WAIT_OBJECT_0, "WaitForSingleObject ov[%d] w=%lu", i, (unsigned long)w);
            DWORD tr = 0, fl = 0;
            BOOL ok = pWSAGetOverlappedResult(s, &ovs[i], &tr, FALSE, &fl);
            CHECK(ok && tr > 0, "WSAGetOverlappedResult[%d] ok=%d tr=%lu", i, ok, (unsigned long)tr);
            total_bytes += (int)tr;
            CloseHandle(evs[i]);
        }
        CHECK(total_bytes == N_OV * 6, "total_bytes=%d want=%d", total_bytes, N_OV * 6);
        free(ovs);
        free(rbufs);

        /* B. Burst 80 completion-routine ops (exceeding apc_args pool cap 64) + WSAIoctl APC + XMM check */
        const int N_APC = (cycle == 0) ? 80 : 16;
        g_ws_apc_calls = 0;
        g_ws_apc_bytes = 0;
        g_ws_apc_errs = 0;
        WSAOVERLAPPED *aovs = (WSAOVERLAPPED *)calloc((size_t)N_APC, sizeof(WSAOVERLAPPED));
        char (*abufs)[4] = (char (*)[4])calloc((size_t)N_APC, 4);
        for (int i = 0; i < N_APC; i++) {
            WSABUF vb = { 4, abufs[i] };
            DWORD flags = 0, got = 0;
            int rc = pWSARecv(s, &vb, 1, &got, &flags, &aovs[i], ws_comp_routine);
            CHECK(rc == SOCKET_ERROR && pWSAGetLastError() == WSA_IO_PENDING, "apc WSARecv[%d] rc=%d err=%d", i, rc, pWSAGetLastError());
        }
        char p4[4] = { '1', '2', '3', '4' };
        for (int i = 0; i < N_APC; i++) {
            WSABUF sb = { 4, p4 };
            DWORD sent = 0;
            WSAOVERLAPPED sov;
            memset(&sov, 0, sizeof sov);
            int rc = pWSASend(c, &sb, 1, &sent, 0, &sov, ws_comp_routine);
            CHECK(rc == 0 || (rc == SOCKET_ERROR && pWSAGetLastError() == WSA_IO_PENDING), "apc WSASend[%d] rc=%d err=%d", i, rc, pWSAGetLastError());
        }
        /* WSAIoctl(FIONREAD) with completion routine -> ws2_32_ext.cpp queue_apc_args */
        WSAOVERLAPPED iov;
        memset(&iov, 0, sizeof iov);
        ULONG avail = 0;
        DWORD retb = 0;
        int irc = pWSAIoctl(s, FIONREAD, NULL, 0, &avail, sizeof avail, &retb, &iov, ws_comp_routine);
        CHECK(irc == 0, "WSAIoctl(FIONREAD) with APC failed rc=%d err=%d", irc, pWSAGetLastError());

        const LONG expect_apcs = (LONG)(2 * N_APC + 1);
        int xmm_ok = 1;
        for (int tries = 0; tries < 200 && g_ws_apc_calls < expect_apcs; tries++) {
            DWORD ms = (tries < 5) ? 0 : 10;
            if (!run_check_xmm(sleepex_thunk, &ms, 0x1122334455660000ULL + (uint64_t)tries))
                xmm_ok = 0;
        }
        CHECK(xmm_ok, "XMM6-15 clobbered across ws2_32 apc_tramp (cycle %d)", cycle);
        CHECK(g_ws_apc_calls == expect_apcs, "ws_apc_calls=%ld want=%ld (cycle %d)", (long)g_ws_apc_calls, (long)expect_apcs, cycle);
        CHECK(g_ws_apc_errs == 0, "ws_apc_errs=%ld (cycle %d)", (long)g_ws_apc_errs, cycle);
        CHECK(g_ws_apc_bytes >= N_APC * 4, "ws_apc_bytes=%ld want>=%d", (long)g_ws_apc_bytes, N_APC * 4);
        free(aovs);
        free(abufs);

        pclosesocket(c);
        pclosesocket(s);
        CHECK(pWSACleanup() == 0, "WSACleanup cycle %d failed", cycle);
    }
}

/* ============================================================================
 * 2. H64-PRF-05: RTWorkQ / MFPlat pools + WINAPI tt_rtwq_* bridges
 * ============================================================================ */

typedef struct MFAsyncCbVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetParameters)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(void *, void *);
} MFAsyncCbVtbl;

typedef struct TestMFCallback {
    const MFAsyncCbVtbl *vtbl;
    LONG refs;
    volatile LONG *count;
    LONG target;
    HANDLE done_ev;
} TestMFCallback;

static HRESULT WINAPI mfcb_qi(void *self, const GUID *riid, void **out)
{
    (void)riid;
    TestMFCallback *c = (TestMFCallback *)self;
    InterlockedIncrement(&c->refs);
    *out = c;
    return S_OK;
}
static ULONG WINAPI mfcb_addref(void *self) { return (ULONG)InterlockedIncrement(&((TestMFCallback *)self)->refs); }
static ULONG WINAPI mfcb_rel(void *self) { return (ULONG)InterlockedDecrement(&((TestMFCallback *)self)->refs); }
static HRESULT WINAPI mfcb_getparams(void *self, DWORD *fl, DWORD *q)
{
    (void)self;
    if (fl) *fl = 0;
    if (q) *q = 1;
    return S_OK;
}
static HRESULT WINAPI mfcb_invoke(void *self, void *res)
{
    (void)res;
    TestMFCallback *c = (TestMFCallback *)self;
    LONG n = InterlockedIncrement(c->count);
    if (n == c->target && c->done_ev) SetEvent(c->done_ev);
    return S_OK;
}
static const MFAsyncCbVtbl g_mfcb_vtbl = { mfcb_qi, mfcb_addref, mfcb_rel, mfcb_getparams, mfcb_invoke };

typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateAsyncResult)(void *, void *, void *, void **);
typedef HRESULT (WINAPI *pfn_MFPutWorkItemEx)(DWORD, void *);
typedef HRESULT (WINAPI *pfn_MFPutWorkItem)(DWORD, void *, void *);
typedef HRESULT (WINAPI *pfn_MFInvokeCallback)(void *);
typedef HRESULT (WINAPI *pfn_MFAllocateWorkQueueEx)(int, DWORD *);
typedef HRESULT (WINAPI *pfn_MFLockWorkQueue)(DWORD);
typedef HRESULT (WINAPI *pfn_MFUnlockWorkQueue)(DWORD);
typedef HRESULT (WINAPI *pfn_MFScheduleWorkItemEx)(void *, LONGLONG, ULONGLONG *);
typedef HRESULT (WINAPI *pfn_MFCancelWorkItem)(ULONGLONG);
typedef HRESULT (WINAPI *pfn_RtwqStartup)(void);
typedef HRESULT (WINAPI *pfn_RtwqShutdown)(void);
typedef HRESULT (WINAPI *pfn_RtwqPutWorkItem)(DWORD, LONG, void *);
typedef HRESULT (WINAPI *pfn_RtwqLockWorkQueue)(DWORD);
typedef HRESULT (WINAPI *pfn_RtwqUnlockWorkQueue)(DWORD);

typedef struct MFXmmCtx {
    pfn_MFPutWorkItemEx put_ex;
    pfn_RtwqPutWorkItem rtwq_put;
    pfn_MFLockWorkQueue lock_q;
    pfn_MFUnlockWorkQueue unlock_q;
    DWORD q;
    void *ar;
    HRESULT hr1, hr2, hr3, hr4;
} MFXmmCtx;

static void mf_xmm_thunk(void *p)
{
    MFXmmCtx *c = (MFXmmCtx *)p;
    c->hr1 = c->lock_q(c->q);
    c->hr2 = c->put_ex(c->q, c->ar);
    c->hr3 = c->rtwq_put(c->q, 0, c->ar);
    c->hr4 = c->unlock_q(c->q);
}

static void test_h64_prf_05(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    HMODULE rq = LoadLibraryA("rtworkq.dll");
    CHECK(mf != NULL && rq != NULL, "LoadLibrary mfplat/rtworkq failed");
    if (!mf || !rq) return;

    pfn_MFStartup pMFStartup = (pfn_MFStartup)GetProcAddress(mf, "MFStartup");
    pfn_MFShutdown pMFShutdown = (pfn_MFShutdown)GetProcAddress(mf, "MFShutdown");
    pfn_MFCreateAsyncResult pMFCreateAsyncResult = (pfn_MFCreateAsyncResult)GetProcAddress(mf, "MFCreateAsyncResult");
    pfn_MFPutWorkItemEx pMFPutWorkItemEx = (pfn_MFPutWorkItemEx)GetProcAddress(mf, "MFPutWorkItemEx");
    pfn_MFPutWorkItem pMFPutWorkItem = (pfn_MFPutWorkItem)GetProcAddress(mf, "MFPutWorkItem");
    pfn_MFInvokeCallback pMFInvokeCallback = (pfn_MFInvokeCallback)GetProcAddress(mf, "MFInvokeCallback");
    pfn_MFAllocateWorkQueueEx pMFAllocateWorkQueueEx = (pfn_MFAllocateWorkQueueEx)GetProcAddress(mf, "MFAllocateWorkQueueEx");
    pfn_MFLockWorkQueue pMFLockWorkQueue = (pfn_MFLockWorkQueue)GetProcAddress(mf, "MFLockWorkQueue");
    pfn_MFUnlockWorkQueue pMFUnlockWorkQueue = (pfn_MFUnlockWorkQueue)GetProcAddress(mf, "MFUnlockWorkQueue");
    pfn_MFScheduleWorkItemEx pMFScheduleWorkItemEx = (pfn_MFScheduleWorkItemEx)GetProcAddress(mf, "MFScheduleWorkItemEx");
    pfn_MFCancelWorkItem pMFCancelWorkItem = (pfn_MFCancelWorkItem)GetProcAddress(mf, "MFCancelWorkItem");
    pfn_RtwqStartup pRtwqStartup = (pfn_RtwqStartup)GetProcAddress(rq, "RtwqStartup");
    pfn_RtwqShutdown pRtwqShutdown = (pfn_RtwqShutdown)GetProcAddress(rq, "RtwqShutdown");
    pfn_RtwqPutWorkItem pRtwqPutWorkItem = (pfn_RtwqPutWorkItem)GetProcAddress(rq, "RtwqPutWorkItem");
    pfn_RtwqLockWorkQueue pRtwqLockWorkQueue = (pfn_RtwqLockWorkQueue)GetProcAddress(rq, "RtwqLockWorkQueue");
    pfn_RtwqUnlockWorkQueue pRtwqUnlockWorkQueue = (pfn_RtwqUnlockWorkQueue)GetProcAddress(rq, "RtwqUnlockWorkQueue");
    CHECK(pMFStartup && pMFShutdown && pMFCreateAsyncResult && pMFPutWorkItemEx && pRtwqPutWorkItem, "mfplat/rtworkq exports missing");
    if (!pMFStartup || !pMFShutdown) return;

    /* Two startup/shutdown cycles to verify pool drain on shutdown and clean post-drain reuse */
    for (int cycle = 0; cycle < 2; cycle++) {
        CHECK(pMFStartup(0x00020070, 0) == S_OK, "MFStartup cycle %d failed", cycle);
        CHECK(pRtwqStartup() == S_OK, "RtwqStartup cycle %d failed", cycle);

        DWORD mt_q = 0;
        CHECK(pMFAllocateWorkQueueEx(2 /* MULTITHREADED */, &mt_q) == S_OK && mt_q >= 0x10000,
              "MFAllocateWorkQueueEx(MT) failed q=%#lx", (unsigned long)mt_q);

        const LONG N_SYS = (cycle == 0) ? 160 : 20;
        const LONG N_MT  = (cycle == 0) ? 160 : 20;
        const LONG TOTAL = N_SYS + N_MT + 4;
        volatile LONG hits = 0;
        HANDLE done = CreateEventA(NULL, TRUE, FALSE, NULL);
        TestMFCallback cb = { &g_mfcb_vtbl, 1, &hits, TOTAL, done };

        void *ar = NULL;
        CHECK(pMFCreateAsyncResult(NULL, &cb, NULL, &ar) == S_OK && ar != NULL, "MFCreateAsyncResult failed");

        /* Check XMM6-15 preservation across thin WINAPI forwarders */
        MFXmmCtx mctx = { pMFPutWorkItemEx, pRtwqPutWorkItem, pMFLockWorkQueue, pMFUnlockWorkQueue, 1, ar, 0, 0, 0, 0 };
        CHECK(run_check_xmm(mf_xmm_thunk, &mctx, 0x2233445566778800ULL + (uint64_t)cycle), "XMM6-15 clobbered in mfplat/rtworkq forwarders");
        CHECK(mctx.hr1 == S_OK && mctx.hr2 == S_OK && mctx.hr3 == S_OK && mctx.hr4 == S_OK,
              "mf forwarders failed: %#lx %#lx %#lx %#lx",
              (unsigned long)mctx.hr1, (unsigned long)mctx.hr2, (unsigned long)mctx.hr3, (unsigned long)mctx.hr4);

        CHECK(pRtwqLockWorkQueue(1) == S_OK && pRtwqUnlockWorkQueue(1) == S_OK, "RtwqLock/UnlockWorkQueue failed");
        CHECK(pMFInvokeCallback(ar) == S_OK, "MFInvokeCallback failed");
        CHECK(pMFPutWorkItem(1, &cb, NULL) == S_OK, "MFPutWorkItem failed");

        /* Burst >128 items on system queue (SysItem pool) and MT queue (MtItem pool) */
        for (LONG i = 0; i < N_SYS; i++)
            CHECK(pMFPutWorkItemEx(1, ar) == S_OK, "MFPutWorkItemEx(sys)[%ld] failed", (long)i);
        for (LONG i = 0; i < N_MT; i++)
            CHECK(pRtwqPutWorkItem(mt_q, 0, ar) == S_OK, "RtwqPutWorkItem(mt)[%ld] failed", (long)i);

        /* Schedule + cancel test */
        ULONGLONG key = 0;
        CHECK(pMFScheduleWorkItemEx(ar, -60000, &key) == S_OK && key != 0, "MFScheduleWorkItemEx failed");
        CHECK(pMFCancelWorkItem(key) == S_OK, "MFCancelWorkItem failed");

        DWORD w = WaitForSingleObject(done, 10000);
        CHECK(w == WAIT_OBJECT_0 && hits == TOTAL, "MF burst cycle %d: wait=%lu hits=%ld want=%ld",
              cycle, (unsigned long)w, (long)hits, (long)TOTAL);

        com_rel(ar);
        CloseHandle(done);
        CHECK(pMFUnlockWorkQueue(mt_q) == S_OK, "MFUnlockWorkQueue(mt_q) failed");
        CHECK(pRtwqShutdown() == S_OK, "RtwqShutdown cycle %d failed", cycle);
        CHECK(pMFShutdown() == S_OK, "MFShutdown cycle %d failed", cycle);
    }
}

/* ============================================================================
 * 3. H64-PRF-06: oleaut32, d2d1_target, seh, SWAR popcount, loader
 * ============================================================================ */

/* --- Cluster 1: oleaut32 --- */
typedef WCHAR *(WINAPI *pfn_SysAllocString)(const WCHAR *);
typedef void (WINAPI *pfn_SysFreeString)(WCHAR *);
typedef INT (WINAPI *pfn_SysReAllocStringLen)(WCHAR **, const WCHAR *, UINT);
typedef HRESULT (WINAPI *pfn_VarI4FromStr)(const WCHAR *, LCID, ULONG, LONG *);
typedef HRESULT (WINAPI *pfn_VarUI4FromStr)(const WCHAR *, LCID, ULONG, ULONG *);
typedef HRESULT (WINAPI *pfn_VarI8FromStr)(const WCHAR *, LCID, ULONG, LONGLONG *);
typedef HRESULT (WINAPI *pfn_VarR8FromStr)(const WCHAR *, LCID, ULONG, double *);
typedef HRESULT (WINAPI *pfn_VarBoolFromStr)(const WCHAR *, LCID, ULONG, SHORT *);
typedef HRESULT (WINAPI *pfn_CreateErrorInfo)(void **);

typedef struct OleCtx {
    pfn_SysAllocString alloc;
    pfn_SysFreeString free_s;
    pfn_SysReAllocStringLen realloc_len;
    pfn_VarI4FromStr vi4;
    pfn_VarUI4FromStr vui4;
    pfn_VarI8FromStr vi8;
    pfn_VarR8FromStr vr8;
    pfn_VarBoolFromStr vbool;
    pfn_CreateErrorInfo cerri;
    int ok;
} OleCtx;

static void ole_xmm_thunk(void *p)
{
    OleCtx *c = (OleCtx *)p;
    c->free_s(NULL);
    WCHAR *b = c->alloc(L"hello");
    int ok = (b != NULL);
    if (b) {
        ok &= (c->realloc_len(&b, L"world123", 8) != 0);
        c->free_s(b);
    }
    LONG i4 = 0; ULONG ui4 = 0; LONGLONG i8 = 0; double r8 = 0.0; SHORT vb = 0;
    ok &= (c->vi4(L"-42", 0x409, 0, &i4) == S_OK && i4 == -42);
    ok &= (c->vui4(L"12345", 0x409, 0, &ui4) == S_OK && ui4 == 12345u);
    ok &= (c->vi8(L"9876543210", 0x409, 0, &i8) == S_OK && i8 == 9876543210LL);
    ok &= (c->vr8(L"3.5", 0x409, 0, &r8) == S_OK && r8 == 3.5);
    ok &= (c->vbool(L"true", 0x409, 0, &vb) == S_OK && vb == -1);
    void *cei = NULL;
    if (c->cerri(&cei) == S_OK && cei) {
        com_rel(cei);
    } else {
        ok = 0;
    }
    c->ok = ok;
}

static void test_h64_prf_06_oleaut32(void)
{
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    CHECK(oa != NULL, "LoadLibraryA(oleaut32.dll) failed");
    if (!oa) return;
    OleCtx ctx = {
        (pfn_SysAllocString)GetProcAddress(oa, "SysAllocString"),
        (pfn_SysFreeString)GetProcAddress(oa, "SysFreeString"),
        (pfn_SysReAllocStringLen)GetProcAddress(oa, "SysReAllocStringLen"),
        (pfn_VarI4FromStr)GetProcAddress(oa, "VarI4FromStr"),
        (pfn_VarUI4FromStr)GetProcAddress(oa, "VarUI4FromStr"),
        (pfn_VarI8FromStr)GetProcAddress(oa, "VarI8FromStr"),
        (pfn_VarR8FromStr)GetProcAddress(oa, "VarR8FromStr"),
        (pfn_VarBoolFromStr)GetProcAddress(oa, "VarBoolFromStr"),
        (pfn_CreateErrorInfo)GetProcAddress(oa, "CreateErrorInfo"),
        0
    };
    CHECK(ctx.alloc && ctx.free_s && ctx.realloc_len && ctx.vi4 && ctx.vui4 && ctx.vi8 && ctx.vr8 && ctx.vbool && ctx.cerri,
          "oleaut32 exports missing");
    if (!ctx.alloc) return;
    CHECK(run_check_xmm(ole_xmm_thunk, &ctx, 0x3344556677889900ULL), "XMM6-15 clobbered in oleaut32");
    CHECK(ctx.ok == 1, "oleaut32 SysFreeString/Var*FromStr/CreateErrorInfo checks failed");
}

/* --- Cluster 2: d2d1_target (CheckWindowState + BeginDraw/EndDraw) --- */
static const GUID IID_ID2D1Factory_ = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(UINT32, const GUID *, const void *, void **);
typedef struct D2D1_RT_PROPS_ {
    UINT32 type;
    UINT32 pixelFormat_format;
    UINT32 pixelFormat_alphaMode;
    float dpiX, dpiY;
    UINT32 usage;
    UINT32 minLevel;
} D2D1_RT_PROPS_;
typedef struct D2D1_HWND_RT_PROPS_ {
    HWND hwnd;
    UINT32 width, height;
    UINT32 presentOptions;
} D2D1_HWND_RT_PROPS_;

typedef struct D2DCtx {
    void *rt;
    UINT32 state;
    HRESULT end_hr;
} D2DCtx;

static void d2d_xmm_thunk(void *p)
{
    D2DCtx *c = (D2DCtx *)p;
    UINT32 (WINAPI *check_ws)(void *) = (UINT32 (WINAPI *)(void *))vt_slot(c->rt, 57);
    void (WINAPI *begin_draw)(void *) = (void (WINAPI *)(void *))vt_slot(c->rt, 48);
    HRESULT (WINAPI *end_draw)(void *, uint64_t *, uint64_t *) = (HRESULT (WINAPI *)(void *, uint64_t *, uint64_t *))vt_slot(c->rt, 49);
    c->state = check_ws(c->rt);
    begin_draw(c->rt);
    c->end_hr = end_draw(c->rt, NULL, NULL);
}

static void test_h64_prf_06_d2d1(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "LoadLibraryA(d2d1.dll) failed");
    if (!d2d) return;
    pfn_D2D1CreateFactory pCreate = (pfn_D2D1CreateFactory)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory missing");
    if (!pCreate) return;

    void *fac = NULL;
    HRESULT hr = pCreate(0 /* SINGLE_THREADED */, &IID_ID2D1Factory_, NULL, &fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    HWND hwnd = CreateWindowExA(0, "STATIC", "h64_d2d", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExA failed");
    if (hwnd) {
        HRESULT (WINAPI *create_hwnd_rt)(void *, const D2D1_RT_PROPS_ *, const D2D1_HWND_RT_PROPS_ *, void **) =
            (HRESULT (WINAPI *)(void *, const D2D1_RT_PROPS_ *, const D2D1_HWND_RT_PROPS_ *, void **))vt_slot(fac, 14);
        D2D1_RT_PROPS_ rtp = { 0, 0, 0, 0.0f, 0.0f, 0, 0 };
        /* Invalid HWND exercises gdi_user().IsWindow init + hot path even without DXVK */
        D2D1_HWND_RT_PROPS_ bad_hrtp = { (HWND)(ULONG_PTR)0xdead0, 64, 64, 0 };
        void *rt = NULL;
        hr = create_hwnd_rt(fac, &rtp, &bad_hrtp, &rt);
        CHECK(FAILED(hr) && rt == NULL, "invalid HWND CreateHwndRenderTarget hr=%#lx", (unsigned long)hr);
        D2D1_HWND_RT_PROPS_ hrtp = { hwnd, 64, 64, 0 };
        hr = create_hwnd_rt(fac, &rtp, &hrtp, &rt);
        if (hr == S_OK && rt != NULL) {
            /* Call twice: exercises gdi_user_init cold path and atomic-cached hot path */
            for (int iter = 0; iter < 2; iter++) {
                D2DCtx dctx = { rt, 99u, E_FAIL };
                CHECK(run_check_xmm(d2d_xmm_thunk, &dctx, 0x4455667788990000ULL + (uint64_t)iter),
                      "XMM6-15 clobbered in D2D1 CheckWindowState/BeginDraw (iter %d)", iter);
                CHECK(dctx.state <= 1u && dctx.end_hr == S_OK,
                      "D2D1 CheckWindowState=%u EndDraw=%#lx (iter %d)", dctx.state, (unsigned long)dctx.end_hr, iter);
            }
            com_rel(rt);
        } else {
            /* Headless runs without DXVK d3d11.dll return D2DERR_NO_HARDWARE_DEVICE (0x8899000b) */
            CHECK(hr == (HRESULT)0x8899000b && rt == NULL, "CreateHwndRenderTarget unexpected hr=%#lx", (unsigned long)hr);
        }
        DestroyWindow(hwnd);
    }
    com_rel(fac);
}

/* --- Cluster 3: seh (RtlCaptureStackBackTrace / RtlWalkFrameChain / RtlGetCallersAddress) --- */
typedef USHORT (WINAPI *pfn_RtlCaptureStackBackTrace)(ULONG, ULONG, PVOID *, PULONG);
typedef ULONG (WINAPI *pfn_RtlWalkFrameChain)(PVOID *, ULONG, ULONG);
typedef void (WINAPI *pfn_RtlGetCallersAddress)(PVOID *, PVOID *);

typedef struct SehCtx {
    pfn_RtlCaptureStackBackTrace cap;
    pfn_RtlWalkFrameChain walk;
    pfn_RtlGetCallersAddress gca;
    USHORT ncap;
    ULONG nwalk;
    void *caller, *callers_caller;
} SehCtx;

static __attribute__((noinline)) void seh_inner(SehCtx *c)
{
    void *frames[16];
    ULONG hash = 0;
    c->ncap = c->cap(0, 16, frames, &hash);
    c->nwalk = c->walk(frames, 16, 0);
    c->caller = NULL;
    c->callers_caller = NULL;
    c->gca(&c->caller, &c->callers_caller);
}

static __attribute__((noinline)) void seh_xmm_thunk(void *p)
{
    seh_inner((SehCtx *)p);
}

static void test_h64_prf_06_seh(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll) failed");
    if (!nt) return;
    SehCtx sc = {
        (pfn_RtlCaptureStackBackTrace)GetProcAddress(nt, "RtlCaptureStackBackTrace"),
        (pfn_RtlWalkFrameChain)GetProcAddress(nt, "RtlWalkFrameChain"),
        (pfn_RtlGetCallersAddress)GetProcAddress(nt, "RtlGetCallersAddress"),
        0, 0, NULL, NULL
    };
    CHECK(sc.cap && sc.walk && sc.gca, "ntdll stack walk exports missing");
    if (!sc.cap || !sc.walk || !sc.gca) return;
    CHECK(run_check_xmm(seh_xmm_thunk, &sc, 0x5566778899AABB00ULL), "XMM6-15 clobbered in SEH stack walk");
    CHECK(sc.ncap >= 2, "RtlCaptureStackBackTrace returned %u", sc.ncap);
    CHECK(sc.nwalk >= 2, "RtlWalkFrameChain returned %lu", (unsigned long)sc.nwalk);
    CHECK(sc.caller != NULL, "RtlGetCallersAddress returned NULL caller");
}

/* --- Cluster 4: SWAR popcount (7 pure WINAPI leaf exports) --- */
typedef struct RTL_BITMAP_EX_ {
    ULONG64 SizeOfBitMap;
    ULONG64 *Buffer;
} RTL_BITMAP_EX_;

typedef struct KAFFINITY_EX_ {
    USHORT Count;
    USHORT Size;
    ULONG Reserved;
    ULONG_PTR Bitmap[20];
} KAFFINITY_EX_;

typedef SIZE_T (WINAPI *pfn_RtlNumberOfSetBitsUlongPtr)(ULONG_PTR);
typedef void (WINAPI *pfn_RtlInitializeBitMapEx)(RTL_BITMAP_EX_ *, ULONG64 *, ULONG64);
typedef void (WINAPI *pfn_RtlSetBitEx)(RTL_BITMAP_EX_ *, ULONG64);
typedef ULONG64 (WINAPI *pfn_RtlNumberOfSetBitsEx)(const RTL_BITMAP_EX_ *);
typedef ULONG64 (WINAPI *pfn_RtlNumberOfClearBitsEx)(const RTL_BITMAP_EX_ *);
typedef ULONG (WINAPI *pfn_RtlCountSetBitsAffinityEx)(const KAFFINITY_EX_ *);
typedef BOOLEAN (WINAPI *pfn_RtlIsEmptyAffinityEx)(const KAFFINITY_EX_ *);
typedef BOOLEAN (WINAPI *pfn_RtlIsMultipleProcessorAffinityEx)(const KAFFINITY_EX_ *);
typedef DWORD (WINAPI *pfn_ConvertIpv4MaskToLength)(ULONG, BYTE *);

typedef struct PopCtx {
    pfn_RtlNumberOfSetBitsUlongPtr set_uptr;
    pfn_RtlInitializeBitMapEx init_ex;
    pfn_RtlSetBitEx set_ex;
    pfn_RtlNumberOfSetBitsEx num_set_ex;
    pfn_RtlNumberOfClearBitsEx num_clr_ex;
    pfn_RtlCountSetBitsAffinityEx cnt_aff;
    pfn_RtlIsEmptyAffinityEx empty_aff;
    pfn_RtlIsMultipleProcessorAffinityEx multi_aff;
    pfn_ConvertIpv4MaskToLength mask_to_len;
    int ok;
} PopCtx;

static void pop_xmm_thunk(void *p)
{
    PopCtx *c = (PopCtx *)p;
    int ok = 1;
    ok &= (c->set_uptr(0) == 0);
    ok &= (c->set_uptr(1) == 1);
    ok &= (c->set_uptr(~(ULONG_PTR)0) == sizeof(ULONG_PTR) * 8);
    ok &= (c->set_uptr((ULONG_PTR)0x55555555u) == 16);
#ifdef _WIN64
    ok &= (c->set_uptr(0xAAAAAAAAAAAAAAAAULL) == 32);
    ok &= (c->set_uptr(0x8000000000000001ULL) == 2);
#endif

    ULONG64 buf[3] = { 0, 0, 0 };
    RTL_BITMAP_EX_ bm;
    c->init_ex(&bm, buf, 130);
    ok &= (c->num_set_ex(&bm) == 0 && c->num_clr_ex(&bm) == 130);
    c->set_ex(&bm, 0);
    c->set_ex(&bm, 63);
    c->set_ex(&bm, 64);
    c->set_ex(&bm, 129);
    /* Set garbage high bits beyond SizeOfBitMap=130 to verify tail masking */
    buf[2] |= ~((1ULL << 2) - 1ULL);
    ok &= (c->num_set_ex(&bm) == 4 && c->num_clr_ex(&bm) == 126);

    KAFFINITY_EX_ aff;
    memset(&aff, 0, sizeof aff);
    aff.Count = 2; aff.Size = 20;
    ok &= (c->cnt_aff(&aff) == 0 && c->empty_aff(&aff) == TRUE && c->multi_aff(&aff) == FALSE);
    aff.Bitmap[0] = (ULONG_PTR)1 << 3;
    ok &= (c->cnt_aff(&aff) == 1 && c->empty_aff(&aff) == FALSE && c->multi_aff(&aff) == FALSE);
    aff.Bitmap[1] = (ULONG_PTR)0x15; /* 3 bits */
    ok &= (c->cnt_aff(&aff) == 4 && c->empty_aff(&aff) == FALSE && c->multi_aff(&aff) == TRUE);
    ok &= (c->cnt_aff(NULL) == 0 && c->empty_aff(NULL) == TRUE && c->multi_aff(NULL) == FALSE);

    BYTE len = 0x77;
    ok &= (c->mask_to_len(0x00000000u, &len) == NO_ERROR && len == 0);
    ok &= (c->mask_to_len(0xFFFFFFFFu, &len) == NO_ERROR && len == 32);
    ok &= (c->mask_to_len(0x00FFFFFFu, &len) == NO_ERROR && len == 24);
    ok &= (c->mask_to_len(0x0000FFFFu, &len) == NO_ERROR && len == 16);
    ok &= (c->mask_to_len(0x00000080u, &len) == NO_ERROR && len == 1);
    len = 0x5A;
    /* Non-contiguous mask -> ERROR_INVALID_PARAMETER, *len untouched */
    ok &= (c->mask_to_len(0x00FF00FFu, &len) == ERROR_INVALID_PARAMETER && len == 0x5A);
    ok &= (c->mask_to_len(0xFFFFFFFFu, NULL) == ERROR_INVALID_PARAMETER);
    c->ok = ok;
}

static void test_h64_prf_06_popcount(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE ip = LoadLibraryA("iphlpapi.dll");
    CHECK(nt && ip, "LoadLibrary ntdll/iphlpapi failed");
    if (!nt || !ip) return;
    PopCtx pc = {
        (pfn_RtlNumberOfSetBitsUlongPtr)GetProcAddress(nt, "RtlNumberOfSetBitsUlongPtr"),
        (pfn_RtlInitializeBitMapEx)GetProcAddress(nt, "RtlInitializeBitMapEx"),
        (pfn_RtlSetBitEx)GetProcAddress(nt, "RtlSetBitEx"),
        (pfn_RtlNumberOfSetBitsEx)GetProcAddress(nt, "RtlNumberOfSetBitsEx"),
        (pfn_RtlNumberOfClearBitsEx)GetProcAddress(nt, "RtlNumberOfClearBitsEx"),
        (pfn_RtlCountSetBitsAffinityEx)GetProcAddress(nt, "RtlCountSetBitsAffinityEx"),
        (pfn_RtlIsEmptyAffinityEx)GetProcAddress(nt, "RtlIsEmptyAffinityEx"),
        (pfn_RtlIsMultipleProcessorAffinityEx)GetProcAddress(nt, "RtlIsMultipleProcessorAffinityEx"),
        (pfn_ConvertIpv4MaskToLength)GetProcAddress(ip, "ConvertIpv4MaskToLength"),
        0
    };
    CHECK(pc.set_uptr && pc.init_ex && pc.set_ex && pc.num_set_ex && pc.num_clr_ex &&
          pc.cnt_aff && pc.empty_aff && pc.multi_aff && pc.mask_to_len, "popcount exports missing");
    if (!pc.set_uptr || !pc.mask_to_len) return;
    CHECK(run_check_xmm(pop_xmm_thunk, &pc, 0x66778899AABBCC00ULL), "XMM6-15 clobbered in SWAR popcount exports");
    CHECK(pc.ok == 1, "SWAR popcount export parity check failed");
}

/* --- Cluster 5: loader (LdrLockLoaderLock / LdrUnlockLoaderLock) --- */
typedef LONG (WINAPI *pfn_LdrLockLoaderLock)(ULONG, ULONG *, ULONG_PTR *);
typedef LONG (WINAPI *pfn_LdrUnlockLoaderLock)(ULONG, ULONG_PTR);

typedef struct LdrCtx {
    pfn_LdrLockLoaderLock lock_fn;
    pfn_LdrUnlockLoaderLock unlock_fn;
    int ok;
} LdrCtx;

static void ldr_xmm_thunk(void *p)
{
    LdrCtx *c = (LdrCtx *)p;
    int ok = 1;
    ULONG disp1 = 0, disp2 = 0;
    ULONG_PTR ck1 = 0, ck2 = 0;
    ok &= (c->lock_fn(0, &disp1, &ck1) == 0 && disp1 == 1 && ck1 != 0);
    ok &= (c->lock_fn(2 /* TRY_ONLY */, &disp2, &ck2) == 0 && disp2 == 1 && ck2 != 0 && ck2 != ck1);
    /* Wrong cookie & bad flags while held */
    ok &= (c->unlock_fn(0, ck1) == (LONG)0xC00000F0);
    ok &= (c->unlock_fn(4, ck2) == (LONG)0xC00000EF);
    ok &= (c->unlock_fn(0, 0) == 0);
    /* Proper LIFO unlock */
    ok &= (c->unlock_fn(0, ck2) == 0);
    ok &= (c->unlock_fn(0, ck1) == 0);
    /* Unlock when not held */
    ok &= (c->unlock_fn(0, ck1) == (LONG)0xC00000F0);
    c->ok = ok;
}

static void test_h64_prf_06_loader(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll) failed");
    if (!nt) return;
    LdrCtx lc = {
        (pfn_LdrLockLoaderLock)GetProcAddress(nt, "LdrLockLoaderLock"),
        (pfn_LdrUnlockLoaderLock)GetProcAddress(nt, "LdrUnlockLoaderLock"),
        0
    };
    CHECK(lc.lock_fn && lc.unlock_fn, "LdrLock/UnlockLoaderLock missing");
    if (!lc.lock_fn || !lc.unlock_fn) return;
    for (int iter = 0; iter < 2; iter++) {
        lc.ok = 0;
        CHECK(run_check_xmm(ldr_xmm_thunk, &lc, 0x778899AABBCCDD00ULL + (uint64_t)iter),
              "XMM6-15 clobbered in LdrLockLoaderLock/LdrUnlockLoaderLock (iter %d)", iter);
        CHECK(lc.ok == 1, "LdrLockLoaderLock/LdrUnlockLoaderLock checks failed (iter %d)", iter);
    }
}

int main(void)
{
    test_h64_prf_02();
    test_h64_prf_05();
    test_h64_prf_06_oleaut32();
    test_h64_prf_06_d2d1();
    test_h64_prf_06_seh();
    test_h64_prf_06_popcount();
    test_h64_prf_06_loader();

    if (g_fails != 0) {
        printf("TEST_H64_P1_PERF2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H64_P1_PERF2_1440 OK\n");
    return 0;
}

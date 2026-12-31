/*
 * Strafe-judder P1/P2 clock, TSC calibration, KUSER_SHARED_DATA, IOCP/WorkerFactory,
 * and AFD/threadpool timer-precision regression test:
 *   1. T-1: NtSetTimerResolution(5000, TRUE, &cur) honors 0.5 ms in tt-kuser (KUSER_SHARED_DATA
 *           InterruptTime & SystemTime step smoothly at ~0.5 ms without 0 ms / 2 ms beat jitter,
 *           and NtQueryTimerResolution reports actual period); file-stamp invariant holds.
 *   2. T-2: Invariant-TSC QPC calibration convergence, multi-thread monotonicity, accurate 1.0x
 *           rate vs GetSystemTimePreciseAsFileTime (no 0.5x half-speed lockout), XMM6-15 safety.
 *   3. T-3 + T-7: Sub-ms NtRemoveIoCompletion{,Ex} (unlimited & limited port), INT64_MIN timeout,
 *           absolute FILETIME timeout, and NtWaitForWorkViaWorkerFactory sub-ms precision via
 *           absolute FUTEX_WAIT_BITSET + QPC re-arm spin (no whole-ms ceiling rounding).
 *   4. T-8: AFD reactor IOCTL_AFD_POLL sub-ms timeout via epoll_pwait2 (no integer-ms ceiling),
 *           plus threadpool sub-ms timer firing.
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

static volatile LONG g_fails;
#define CHECK(c, ...) do { if (!(c)) { InterlockedIncrement(&g_fails); printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#define PAGE ((const volatile BYTE *)0x7FFE0000)
static ULONGLONG ksystem_time(size_t off)
{
    const volatile ULONG *p = (const volatile ULONG *)(PAGE + off);
    ULONG hi, lo;
    do { hi = p[1]; lo = p[0]; } while (hi != p[2]);
    return ((ULONGLONG)hi << 32) | lo;
}
static ULONGLONG ft64(FILETIME f) { return ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static ULONGLONG qpc_now(void) { LARGE_INTEGER q; QueryPerformanceCounter(&q); return (ULONGLONG)q.QuadPart; }
static int cmp_u64(const void *a, const void *b)
{
    ULONGLONG x = *(const ULONGLONG *)a, y = *(const ULONGLONG *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

#ifdef __x86_64__
static __attribute__((noinline)) int check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0x5A5AA5A5F00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"  "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"  "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t" "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t" "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t" "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t" "mov %1, %%rcx\n\t" "call *%0\n\t" "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t" "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t" "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t" "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t" "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t" "movdqu %%xmm15, 144(%3)\n\t"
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
static int check_xmm(void (*fn)(void *), void *ctx, uint64_t tag) { (void)tag; fn(ctx); return 1; }
#endif

typedef NTSTATUS (NTAPI *fn_NtQueryTimerResolution)(ULONG *, ULONG *, ULONG *);
typedef NTSTATUS (NTAPI *fn_NtSetTimerResolution)(ULONG, BOOLEAN, ULONG *);
typedef NTSTATUS (NTAPI *fn_NtQueryPerformanceCounter)(LARGE_INTEGER *, LARGE_INTEGER *);
typedef NTSTATUS (NTAPI *fn_NtRemoveIoCompletion)(HANDLE, PVOID *, PVOID *, IO_STATUS_BLOCK *, LARGE_INTEGER *);
typedef NTSTATUS (NTAPI *fn_NtRemoveIoCompletionEx)(HANDLE, PVOID, ULONG, ULONG *, LARGE_INTEGER *, BOOLEAN);
typedef NTSTATUS (NTAPI *fn_NtCreateWorkerFactory)(HANDLE *, ACCESS_MASK, PVOID, HANDLE, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T);
typedef NTSTATUS (NTAPI *fn_NtSetInformationWorkerFactory)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *fn_NtWaitForWorkViaWorkerFactory)(HANDLE, PVOID, ULONG, ULONG *, PVOID);
typedef NTSTATUS (NTAPI *fn_NtOpenFile)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *fn_NtDeviceIoControlFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef void (WINAPI *fn_GetSystemTimePreciseAsFileTime)(FILETIME *);

static fn_NtQueryTimerResolution pNtQTR;
static fn_NtSetTimerResolution pNtSTR;
static fn_NtQueryPerformanceCounter pNtQPC;
static fn_NtRemoveIoCompletion pNtRem;
static fn_NtRemoveIoCompletionEx pNtRemEx;
static fn_NtCreateWorkerFactory pNtCreateWF;
static fn_NtSetInformationWorkerFactory pNtSetWF;
static fn_NtWaitForWorkViaWorkerFactory pNtWaitWF;
static fn_NtOpenFile pNtOpenFile;
static fn_NtDeviceIoControlFile pNtIoctl;
static fn_GetSystemTimePreciseAsFileTime pStPrecise;

/* ---------------- 1. T-1: 0.5 ms tt-kuser + smooth SystemTime ---------------- */
static void test_t1_kuser(void)
{
    ULONG mn = 0, mx = 0, cur = 0;
    CHECK(pNtQTR(&mn, &mx, &cur) == 0, "NtQueryTimerResolution");
    CHECK(mn == 156250 && mx == 5000 && cur == 10000, "initial min=%lu max=%lu cur=%lu", mn, mx, cur);

    /* Request 0.5 ms (5000) */
    CHECK(pNtSTR(5000, TRUE, &cur) == 0 && cur == 5000, "set 5000 -> cur=%lu", cur);
    CHECK(pNtQTR(&mn, &mx, &cur) == 0 && cur == 5000, "query after set 5000 -> cur=%lu", cur);

    /* Poll KUSER_SHARED_DATA InterruptTime & SystemTime for 35 ms: verify ~0.5 ms cadence */
    ULONGLONG it_steps[256], st_steps[256];
    int it_n = 0, st_n = 0;
    ULONGLONG prev_it = ksystem_time(0x008), prev_st = ksystem_time(0x014);
    ULONGLONG t_end = qpc_now() + 350000;   /* 35 ms */
    while (qpc_now() < t_end) {
        ULONGLONG it = ksystem_time(0x008);
        ULONGLONG st = ksystem_time(0x014);
        if (it > prev_it) {
            if (it_n < 256) it_steps[it_n++] = it - prev_it;
            prev_it = it;
        }
        if (st > prev_st) {
            if (st_n < 256) st_steps[st_n++] = st - prev_st;
            prev_st = st;
        }
        YieldProcessor();
    }
    CHECK(it_n >= 40, "0.5ms InterruptTime steps in 35ms: %d (expected >=40)", it_n);
    CHECK(st_n >= 40, "0.5ms SystemTime steps in 35ms: %d (expected >=40)", st_n);
    if (it_n > 0) {
        qsort(it_steps, (size_t)it_n, sizeof(ULONGLONG), cmp_u64);
        CHECK(it_steps[it_n / 2] < 8000, "0.5ms InterruptTime median step=%llu (expected <8000)", it_steps[it_n / 2]);
    }
    if (st_n > 0) {
        qsort(st_steps, (size_t)st_n, sizeof(ULONGLONG), cmp_u64);
        CHECK(st_steps[st_n / 2] < 8000, "0.5ms SystemTime median step=%llu (expected <8000)", st_steps[st_n / 2]);
    }
    /* Edge cases: clamp to 5000, intermediate 7500, release back to 10000 */
    CHECK(pNtSTR(1, TRUE, &cur) == 0 && cur == 5000, "clamp 1 -> %lu", cur);
    CHECK(pNtSTR(7500, TRUE, &cur) == 0 && cur == 7500, "set 7500 -> %lu", cur);
    CHECK(pNtSTR(0, FALSE, &cur) == 0 && cur == 10000, "release -> %lu", cur);
    CHECK(pNtSTR(0, FALSE, &cur) == (NTSTATUS)0xC0000245 && cur == 10000, "double release -> %lu", cur);

    /* At default 1.0 ms: verify SystemTime advances cleanly on ticks without 0 ms / 2 ms beat */
    Sleep(2);
    st_n = 0; it_n = 0;
    prev_it = ksystem_time(0x008); prev_st = ksystem_time(0x014);
    t_end = qpc_now() + 400000;   /* 40 ms */
    while (qpc_now() < t_end) {
        ULONGLONG it = ksystem_time(0x008);
        ULONGLONG st = ksystem_time(0x014);
        if (it > prev_it) {
            if (it_n < 256) it_steps[it_n++] = it - prev_it;
            prev_it = it;
        }
        if (st > prev_st) {
            if (st_n < 256) st_steps[st_n++] = st - prev_st;
            prev_st = st;
        }
        YieldProcessor();
    }
    CHECK(st_n >= 25 && st_n + 2 >= it_n, "1ms SystemTime steps=%d vs InterruptTime steps=%d (0/2ms beat)", st_n, it_n);
    if (st_n > 0) {
        int two_ms = 0;
        for (int i = 0; i < st_n; i++) if (st_steps[i] >= 18000) two_ms++;
        CHECK(two_ms <= st_n / 4, "1ms SystemTime had %d/%d >=1.8ms steps (0/2ms beat)", two_ms, st_n);
        qsort(st_steps, (size_t)st_n, sizeof(ULONGLONG), cmp_u64);
        CHECK(st_steps[st_n / 2] >= 8000 && st_steps[st_n / 2] <= 13000, "1ms SystemTime median=%llu", st_steps[st_n / 2]);
    }

    /* File-stamp invariant: newly created file must not be older than SystemTime read before */
    char dir[MAX_PATH], path[MAX_PATH + 48];
    GetTempPathA(sizeof dir, dir);
    int older = 0;
    for (int i = 0; i < 40; i++) {
        snprintf(path, sizeof path, "%ssj_p1_kuser_%lu_%d.tmp", dir, GetCurrentProcessId(), i);
        ULONGLONG before = ksystem_time(0x014);
        HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        DWORD wr = 0; FILETIME c = {0}, a = {0}, w = {0};
        if (f != INVALID_HANDLE_VALUE) {
            WriteFile(f, "z", 1, &wr, NULL);
            GetFileTime(f, &c, &a, &w);
            CloseHandle(f);
            if (ft64(c) < before || ft64(w) < before) older++;
        } else {
            CHECK(0, "CreateFileA failed %lu", GetLastError());
            break;
        }
    }
    CHECK(older == 0, "%d/40 new files older than KUSER SystemTime", older);
}

/* ---------------- 2. T-2: QPC calibration, monotonicity & XMM ---------------- */
struct qpc_thr_ctx { ULONGLONG stop_at; volatile LONG back; volatile LONG reads; };
static DWORD WINAPI qpc_monotone_thread(void *arg)
{
    struct qpc_thr_ctx *c = (struct qpc_thr_ctx *)arg;
    ULONGLONG prev = qpc_now();
    LONG n = 0;
    while (prev < c->stop_at) {
        LARGE_INTEGER q;
        if (n & 1) QueryPerformanceCounter(&q);
        else pNtQPC(&q, NULL);
        ULONGLONG cur = (ULONGLONG)q.QuadPart;
        if (cur < prev) InterlockedIncrement(&c->back);
        prev = cur;
        n++;
    }
    InterlockedExchangeAdd(&c->reads, n);
    return 0;
}
static void xmm_qpc_cb(void *ctx)
{
    (void)ctx;
    LARGE_INTEGER q, f;
    QueryPerformanceCounter(&q);
    pNtQPC(&q, &f);
}
static void test_t2_qpc(void)
{
    /* Wait past stage 0 (5 ms) and stage 1 (50 ms) calibration */
    Sleep(65);
    FILETIME f0, f1;
    pStPrecise(&f0);
    ULONGLONG q0 = qpc_now();
    Sleep(60);
    pStPrecise(&f1);
    ULONGLONG q1 = qpc_now();
    LONGLONG dq = (LONGLONG)(q1 - q0);
    LONGLONG df = (LONGLONG)(ft64(f1) - ft64(f0));
    /* Must track wall clock within 10% (proves no 0.5x half-speed QPC lockout) */
    CHECK(dq > df * 9 / 10 && dq < df * 11 / 10, "QPC rate mismatch dq=%lld df=%lld", dq, df);

    struct qpc_thr_ctx ctx = { .stop_at = qpc_now() + 500000, .back = 0, .reads = 0 };
    HANDLE th[2];
    for (int i = 0; i < 2; i++) th[i] = CreateThread(NULL, 0, qpc_monotone_thread, &ctx, 0, NULL);
    WaitForMultipleObjects(2, th, TRUE, 10000);
    for (int i = 0; i < 2; i++) CloseHandle(th[i]);
    CHECK(ctx.back == 0 && ctx.reads > 1000, "QPC back=%ld reads=%ld", ctx.back, ctx.reads);
    CHECK(check_xmm(xmm_qpc_cb, NULL, 0x1122334455667788ULL), "QPC XMM6-15 clobbered");
}

/* ---------------- 3. T-3 (iocp) + T-7: IOCP & WorkerFactory sub-ms ---------------- */
struct post_ctx { HANDLE port; ULONG_PTR key; };
static DWORD WINAPI delayed_post_thread(void *arg)
{
    struct post_ctx *c = (struct post_ctx *)arg;
    Sleep(3);
    PostQueuedCompletionStatus(c->port, 42, c->key, NULL);
    return 0;
}
struct xmm_iocp_ctx { HANDLE port; };
static void xmm_iocp_cb(void *arg)
{
    struct xmm_iocp_ctx *c = (struct xmm_iocp_ctx *)arg;
    PVOID key = NULL, ctx = NULL;
    IO_STATUS_BLOCK iosb;
    LARGE_INTEGER to; to.QuadPart = -1000;   /* 0.1 ms */
    pNtRem(c->port, &key, &ctx, &iosb, &to);
    BYTE fioci[64]; ULONG wr = 0;
    pNtRemEx(c->port, fioci, 1, &wr, &to, FALSE);
}
static void test_t3_t7_iocp_wf(void)
{
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port != NULL, "CreateIoCompletionPort");
    if (!port) return;

    /* NtRemoveIoCompletion: 250 us (-2500) relative x 20 */
    ULONGLONG durs[20];
    int early = 0;
    for (int i = 0; i < 20; i++) {
        PVOID key = NULL, ctx = NULL; IO_STATUS_BLOCK iosb;
        LARGE_INTEGER to; to.QuadPart = -2500;   /* 250 us */
        ULONGLONG t0 = qpc_now();
        NTSTATUS st = pNtRem(port, &key, &ctx, &iosb, &to);
        ULONGLONG dt = qpc_now() - t0;
        CHECK(st == 0x102, "NtRemoveIoCompletion st=%#lx", st);
        if (dt < 2500) early++;
        durs[i] = dt;
    }
    qsort(durs, 20, sizeof(ULONGLONG), cmp_u64);
    CHECK(early == 0, "NtRemoveIoCompletion returned early %d/20 times (min=%llu)", early, durs[0]);
    CHECK(durs[10] < 7500, "NtRemoveIoCompletion(-2500) median=%llu 100ns (expected <7500, no 1ms ceiling)", durs[10]);

    /* NtRemoveIoCompletionEx: 300 us (-3000) relative x 20 */
    early = 0;
    for (int i = 0; i < 20; i++) {
        BYTE fioci[64]; ULONG wr = 99;
        LARGE_INTEGER to; to.QuadPart = -3000;   /* 300 us */
        ULONGLONG t0 = qpc_now();
        NTSTATUS st = pNtRemEx(port, fioci, 1, &wr, &to, FALSE);
        ULONGLONG dt = qpc_now() - t0;
        CHECK(st == 0x102 && wr == 0, "NtRemoveIoCompletionEx st=%#lx wr=%lu", st, wr);
        if (dt < 3000) early++;
        durs[i] = dt;
    }
    qsort(durs, 20, sizeof(ULONGLONG), cmp_u64);
    CHECK(early == 0, "NtRemoveIoCompletionEx returned early %d/20 times (min=%llu)", early, durs[0]);
    CHECK(durs[10] < 8000, "NtRemoveIoCompletionEx(-3000) median=%llu 100ns (expected <8000)", durs[10]);

    /* Edge cases: 0 timeout, INT64_MIN (forever) with wakeup, absolute FILETIME */
    {
        PVOID key = NULL, ctx = NULL; IO_STATUS_BLOCK iosb;
        LARGE_INTEGER zero = { .QuadPart = 0 };
        CHECK(pNtRem(port, &key, &ctx, &iosb, &zero) == 0x102, "timeout=0");

        struct post_ctx pc = { port, 0xCAFE };
        HANDLE th = CreateThread(NULL, 0, delayed_post_thread, &pc, 0, NULL);
        LARGE_INTEGER forever; forever.QuadPart = (LONGLONG)0x8000000000000000ULL;
        NTSTATUS st = pNtRem(port, &key, &ctx, &iosb, &forever);
        WaitForSingleObject(th, 5000); CloseHandle(th);
        CHECK(st == 0 && (ULONG_PTR)key == 0xCAFE && iosb.Information == 42, "INT64_MIN wait st=%#lx", st);

        FILETIME ft; pStPrecise(&ft);
        LARGE_INTEGER abs_due; abs_due.QuadPart = (LONGLONG)(ft64(ft) + 4000);   /* +0.4 ms */
        st = pNtRem(port, &key, &ctx, &iosb, &abs_due);
        FILETIME after; GetSystemTimeAsFileTime(&after);
        CHECK(st == 0x102 && ft64(after) >= (ULONGLONG)abs_due.QuadPart, "abs timeout st=%#lx", st);
    }

    /* Limited port (concurrency=1): sub-ms timeout */
    HANDLE lport = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(lport != NULL, "limited CreateIoCompletionPort");
    if (lport) {
        ULONGLONG ldurs[10];
        int learly = 0;
        for (int i = 0; i < 10; i++) {
            PVOID key = NULL, ctx = NULL; IO_STATUS_BLOCK iosb;
            LARGE_INTEGER to; to.QuadPart = -3000;
            ULONGLONG t0 = qpc_now();
            NTSTATUS st = pNtRem(lport, &key, &ctx, &iosb, &to);
            ULONGLONG dt = qpc_now() - t0;
            CHECK(st == 0x102, "limited NtRemoveIoCompletion st=%#lx", st);
            if (dt < 3000) learly++;
            ldurs[i] = dt;
        }
        qsort(ldurs, 10, sizeof(ULONGLONG), cmp_u64);
        CHECK(learly == 0, "limited port early %d/10", learly);
        CHECK(ldurs[5] < 8000, "limited port(-3000) median=%llu", ldurs[5]);
        CloseHandle(lport);
    }

    /* WorkerFactory sub-ms timeout via NtSetInformationWorkerFactory(WorkerFactoryTimeout=0) */
    if (pNtCreateWF && pNtSetWF && pNtWaitWF) {
        HANDLE wf = NULL;
        NTSTATUS st = pNtCreateWF(&wf, 0xF00FF, NULL, port, GetCurrentProcess(), NULL, NULL, 2, 0, 0);
        CHECK(st == 0 && wf != NULL, "NtCreateWorkerFactory st=%#lx", st);
        if (st == 0 && wf) {
            LONGLONG wf_to = -3000;   /* 300 us relative */
            CHECK(pNtSetWF(wf, 0 /* WorkerFactoryTimeout */, &wf_to, sizeof wf_to) == 0, "SetWF Timeout");
            early = 0;
            for (int i = 0; i < 20; i++) {
                BYTE pkts[64]; ULONG ret = 99;
                ULONGLONG t0 = qpc_now();
                NTSTATUS wst = pNtWaitWF(wf, pkts, 1, &ret, NULL);
                ULONGLONG dt = qpc_now() - t0;
                CHECK(wst == 0x102 && ret == 0, "NtWaitForWorkViaWorkerFactory st=%#lx ret=%lu", wst, ret);
                if (dt < 3000) early++;
                durs[i] = dt;
            }
            qsort(durs, 20, sizeof(ULONGLONG), cmp_u64);
            CHECK(early == 0, "WorkerFactory early %d/20", early);
            CHECK(durs[10] < 8000, "WorkerFactory(-3000) median=%llu 100ns (expected <8000)", durs[10]);

            /* Delivery through WorkerFactory */
            PostQueuedCompletionStatus(port, 77, 0xBEEF, NULL);
            BYTE pkts[64]; ULONG ret = 0;
            CHECK(pNtWaitWF(wf, pkts, 1, &ret, NULL) == 0 && ret == 1, "WorkerFactory packet delivery");
            CloseHandle(wf);
        }
    }

    struct xmm_iocp_ctx xc = { port };
    CHECK(check_xmm(xmm_iocp_cb, &xc, 0x9988776655443322ULL), "IOCP XMM6-15 clobbered");
    CloseHandle(port);
}

/* ---------------- 4. T-8: AFD epoll_pwait2 sub-ms & threadpool timer ---------------- */
#pragma pack(push, 4)
typedef struct { LONGLONG timeout; ULONG count; BOOLEAN exclusive; struct { SOCKET s; int flags, status; } e[1]; } AFD_POLL1_;
#pragma pack(pop)

static HANDLE tp_ev;
static volatile LONG tp_fired;
static void CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER t)
{
    (void)inst; (void)ctx; (void)t;
    InterlockedIncrement(&tp_fired);
    SetEvent(tp_ev);
}

static void test_t8_afd_threadpool(void)
{
    WSADATA wd;
    CHECK(WSAStartup(0x202, &wd) == 0, "WSAStartup");
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    CHECK(s != INVALID_SOCKET && bind(s, (struct sockaddr *)&sa, sizeof sa) == 0, "udp bind");

    UNICODE_STRING u; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io; HANDLE afd = NULL;
    WCHAR name[] = L"\\Device\\Afd\\TitaniaSjP1";
    u.Buffer = name; u.Length = (USHORT)(lstrlenW(name) * 2); u.MaximumLength = u.Length + 2;
    InitializeObjectAttributes(&oa, &u, 0, NULL, NULL);
    NTSTATUS ost = pNtOpenFile(&afd, SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    CHECK(ost == 0 && afd != NULL, "NtOpenFile AFD st=%#lx", ost);
    if (ost == 0 && afd) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ULONGLONG durs[15];
        for (int i = 0; i < 15; i++) {
            AFD_POLL1_ in = { .timeout = -3000, .count = 1, .exclusive = FALSE };
            in.e[0].s = s; in.e[0].flags = 1 /* POLL_READ */;
            AFD_POLL1_ out;
            memset(&out, 0, sizeof out);
            ResetEvent(ev);
            ULONGLONG t0 = qpc_now();
            NTSTATUS st = pNtIoctl(afd, ev, NULL, NULL, &io, 0x12024 /* IOCTL_AFD_POLL */, &in, sizeof in, &out, sizeof out);
            if (st == 0x103 /* STATUS_PENDING */) {
                CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "AFD wait");
                st = io.Status;
            }
            ULONGLONG dt = qpc_now() - t0;
            CHECK(st == 0x102 || (st == 0 && out.count == 0), "AFD poll st=%#lx count=%lu", st, out.count);
            durs[i] = dt;
        }
        qsort(durs, 15, sizeof(ULONGLONG), cmp_u64);
        CHECK(durs[7] < 8500, "AFD sub-ms poll(-3000) median=%llu 100ns (expected <8500 via epoll_pwait2)", durs[7]);
        CloseHandle(ev);
        CloseHandle(afd);
    }
    closesocket(s);
    WSACleanup();

    /* Threadpool sub-ms timer sanity check */
    tp_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    PTP_TIMER t = CreateThreadpoolTimer(tp_timer_cb, NULL, NULL);
    CHECK(tp_ev != NULL && t != NULL, "CreateThreadpoolTimer");
    if (tp_ev && t) {
        for (int i = 0; i < 10; i++) {
            LARGE_INTEGER due; due.QuadPart = -5000;   /* 0.5 ms */
            FILETIME ft = { (DWORD)due.LowPart, (DWORD)due.HighPart };
            SetThreadpoolTimer(t, &ft, 0, 0);
            CHECK(WaitForSingleObject(tp_ev, 5000) == WAIT_OBJECT_0, "tp timer %d", i);
        }
        CHECK(tp_fired == 10, "tp_fired=%ld", tp_fired);
        WaitForThreadpoolTimerCallbacks(t, TRUE);
        CloseThreadpoolTimer(t);
    }
    if (tp_ev) CloseHandle(tp_ev);
}

static long self_voluntary_switches(void)
{
    char buf[4096];
    DWORD got = 0;
    HANDLE f = CreateFileA("Z:\\proc\\thread-self\\status", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    ReadFile(f, buf, sizeof buf - 1, &got, NULL);
    buf[got] = 0;
    CloseHandle(f);
    const char *p = strstr(buf, "\nvoluntary_ctxt_switches:");
    return p ? atol(p + 25) : -1;
}

static int run_no_updater_child(void)
{
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port != NULL, "no-updater IOCP");
    if (!port) return 1;
    long sw0 = self_voluntary_switches();
    for (int i = 0; i < 15; i++) {
        FILETIME ft; pStPrecise(&ft);
        LARGE_INTEGER due; due.QuadPart = (LONGLONG)(ft64(ft) + 5000);   /* +0.5 ms absolute */
        PVOID key = NULL, ctx = NULL; IO_STATUS_BLOCK iosb;
        NTSTATUS st = pNtRem(port, &key, &ctx, &iosb, &due);
        FILETIME after; GetSystemTimeAsFileTime(&after);
        CHECK(st == 0x102, "no-updater abs NtRemoveIoCompletion st=%#lx", st);
        CHECK(ft64(after) >= (ULONGLONG)due.QuadPart, "no-updater SystemTime < due");
    }
    long sw1 = self_voluntary_switches();
    CloseHandle(port);
    CHECK(sw0 >= 0 && sw1 >= sw0 && (sw1 - sw0) <= 90,
          "no-updater 15 abs waits caused %ld voluntary switches (expected <=90, no 100ns spin)", sw1 - sw0);
    return g_fails != 0;
}

static void test_t1_no_updater_abs(void)
{
    char me[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, me, sizeof me);
    snprintf(cmd, sizeof cmd, "\"%s\" no-updater", me);
    SetEnvironmentVariableA("TITANIA_TEST_NO_TICK_UPDATER", "1");
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    SetEnvironmentVariableA("TITANIA_TEST_NO_TICK_UPDATER", NULL);
    CHECK(ok, "CreateProcess no-updater err=%lu", GetLastError());
    if (!ok) return;
    DWORD code = 99;
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 &&
          GetExitCodeProcess(pi.hProcess, &code) && code == 0,
          "no-updater child failed code=%lu", code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pNtQTR      = (fn_NtQueryTimerResolution)(void *)GetProcAddress(nt, "NtQueryTimerResolution");
    pNtSTR      = (fn_NtSetTimerResolution)(void *)GetProcAddress(nt, "NtSetTimerResolution");
    pNtQPC      = (fn_NtQueryPerformanceCounter)(void *)GetProcAddress(nt, "NtQueryPerformanceCounter");
    pNtRem      = (fn_NtRemoveIoCompletion)(void *)GetProcAddress(nt, "NtRemoveIoCompletion");
    pNtRemEx    = (fn_NtRemoveIoCompletionEx)(void *)GetProcAddress(nt, "NtRemoveIoCompletionEx");
    pNtCreateWF = (fn_NtCreateWorkerFactory)(void *)GetProcAddress(nt, "NtCreateWorkerFactory");
    pNtSetWF    = (fn_NtSetInformationWorkerFactory)(void *)GetProcAddress(nt, "NtSetInformationWorkerFactory");
    pNtWaitWF   = (fn_NtWaitForWorkViaWorkerFactory)(void *)GetProcAddress(nt, "NtWaitForWorkViaWorkerFactory");
    pNtOpenFile = (fn_NtOpenFile)(void *)GetProcAddress(nt, "NtOpenFile");
    pNtIoctl    = (fn_NtDeviceIoControlFile)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    pStPrecise  = (fn_GetSystemTimePreciseAsFileTime)(void *)GetProcAddress(k32, "GetSystemTimePreciseAsFileTime");

    CHECK(pNtQTR && pNtSTR && pNtQPC && pNtRem && pNtRemEx && pNtOpenFile && pNtIoctl && pStPrecise, "missing ntdll/k32 exports");
    if (g_fails) return 1;
    if (argc > 1 && !strcmp(argv[1], "no-updater")) return run_no_updater_child();

    test_t1_kuser();
    test_t1_no_updater_abs();
    test_t2_qpc();
    test_t3_t7_iocp_wf();
    test_t8_afd_threadpool();

    if (g_fails) {
        printf("TEST_SJ_P1_TIME_KUSER_1440 FAILED (%ld failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SJ_P1_TIME_KUSER_1440 OK\n");
    return 0;
}

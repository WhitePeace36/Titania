/* Regression test for PH1-ABI-03 (iocp.cpp concurrency-limited fast path)
 * and PH1-ABI-10 (ntdll_obj.cpp NtSetTimer/Ex/2, NtCancelTimer/2, NtSetIRTimer,
 * NtOpen{Event,Mutant,Semaphore,Timer}): functional parity, error/probe/rights
 * edge cases, multi-thread limited-IOCP handoff, and x64 XMM6-15 ABI preservation. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKX(v, want) do { ULONG_PTR v_ = (ULONG_PTR)(v), w_ = (ULONG_PTR)(want); if (v_ != w_) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #v, (unsigned long)v_, (unsigned long)w_); fails++; } } while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS                ((NTSTATUS)0x00000000)
#define ST_TIMEOUT                ((NTSTATUS)0x00000102)
#define ST_TIMER_RESUME_IGNORED   ((NTSTATUS)0x40000025)
#define ST_INVALID_INFO_CLASS     ((NTSTATUS)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH   ((NTSTATUS)0xC0000004)
#define ST_ACCESS_VIOLATION       ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE         ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER      ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED          ((NTSTATUS)0xC0000022)
#define ST_OBJECT_TYPE_MISMATCH   ((NTSTATUS)0xC0000024)
#define ST_OBJECT_NAME_NOT_FOUND  ((NTSTATUS)0xC0000034)
#define ST_INVALID_PARAMETER_3    ((NTSTATUS)0xC00000F1)

#define OBJ_INHERIT_              0x00000002u
#define OBJ_CASE_INSENSITIVE_     0x00000040u

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
typedef struct { ULONG Version; ULONG Reserved; LONGLONG NoWakeTolerance; } T2_SET_PARAMETERS_;
typedef struct { ULONG Version; ULONG Reserved; } T2_CANCEL_PARAMETERS_;
typedef struct {
    LONGLONG DueTime;
    void *TimerApcRoutine;
    void *TimerContext;
    void *WakeContext;
    ULONG Period;
    ULONG TolerableDelay;
    BOOLEAN *PreviousState;
} TIMER_SET_COALESCABLE_TIMER_INFO_;

typedef NTSTATUS (WINAPI *pNtOpenEvent)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (WINAPI *pNtOpenMutant)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (WINAPI *pNtOpenSemaphore)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (WINAPI *pNtOpenTimer)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (WINAPI *pNtCreateTimer)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
typedef NTSTATUS (WINAPI *pNtSetTimer)(HANDLE, const LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
typedef NTSTATUS (WINAPI *pNtSetTimerEx)(HANDLE, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pNtCancelTimer)(HANDLE, BOOLEAN *);
typedef NTSTATUS (WINAPI *pNtCreateTimer2)(HANDLE *, void *, OA_ *, ULONG, ACCESS_MASK);
typedef NTSTATUS (WINAPI *pNtCreateIRTimer)(HANDLE *, void *, ACCESS_MASK);
typedef NTSTATUS (WINAPI *pNtSetTimer2)(HANDLE, const LARGE_INTEGER *, const LARGE_INTEGER *, const T2_SET_PARAMETERS_ *);
typedef NTSTATUS (WINAPI *pNtCancelTimer2)(HANDLE, const T2_CANCEL_PARAMETERS_ *);
typedef NTSTATUS (WINAPI *pNtSetIRTimer)(HANDLE, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtRemoveIoCompletion)(HANDLE, ULONG_PTR *, void **, IOSB_ *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pBaseGetNamedObjectDirectory)(HANDLE *);

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t g_xmm_canary[10] __attribute__((aligned(16))) = {
    { 0x1111222233334444ULL, 0x5555666677778888ULL },
    { 0x2222333344445555ULL, 0x6666777788889999ULL },
    { 0x3333444455556666ULL, 0x777788889999aaaaULL },
    { 0x4444555566667777ULL, 0x88889999aaaabbbbULL },
    { 0x5555666677778888ULL, 0x9999aaaabbbbccccULL },
    { 0x6666777788889999ULL, 0xaaaabbbbccccddddULL },
    { 0x777788889999aaaaULL, 0xbbbbccccddddeeeeULL },
    { 0x88889999aaaabbbbULL, 0xccccddddeeeeffffULL },
    { 0x9999aaaabbbbccccULL, 0xddddeeeeffff0000ULL },
    { 0xaaaabbbbccccddddULL, 0xeeeeffff00001111ULL },
};

static __attribute__((noinline)) uintptr_t call5_check_xmm(
    void *fn, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, int *ok_out)
{
    xmm128_t after[10] __attribute__((aligned(16)));
    register uintptr_t r_a1 __asm__("rcx") = a1;
    register uintptr_t r_a2 __asm__("rdx") = a2;
    register uintptr_t r_a3 __asm__("r8")  = a3;
    register uintptr_t r_a4 __asm__("r9")  = a4;
    register uintptr_t r_a5 __asm__("rax") = a5;
    register void *r_fn     __asm__("r10") = fn;
    register const void *r_can __asm__("r11") = g_xmm_canary;
    register void *r_out    __asm__("rdi") = after;
    __asm__ __volatile__(
        "push %%rsi\n\t"
        "mov %%rsp, %%rsi\n\t"
        "and $-16, %%rsp\n\t"
        "sub $208, %%rsp\n\t"
        "mov %%rax, 32(%%rsp)\n\t"
        "movdqu %%xmm6,   48(%%rsp)\n\t"
        "movdqu %%xmm7,   64(%%rsp)\n\t"
        "movdqu %%xmm8,   80(%%rsp)\n\t"
        "movdqu %%xmm9,   96(%%rsp)\n\t"
        "movdqu %%xmm10, 112(%%rsp)\n\t"
        "movdqu %%xmm11, 128(%%rsp)\n\t"
        "movdqu %%xmm12, 144(%%rsp)\n\t"
        "movdqu %%xmm13, 160(%%rsp)\n\t"
        "movdqu %%xmm14, 176(%%rsp)\n\t"
        "movdqu %%xmm15, 192(%%rsp)\n\t"
        "movdqu   0(%%r11), %%xmm6\n\t"
        "movdqu  16(%%r11), %%xmm7\n\t"
        "movdqu  32(%%r11), %%xmm8\n\t"
        "movdqu  48(%%r11), %%xmm9\n\t"
        "movdqu  64(%%r11), %%xmm10\n\t"
        "movdqu  80(%%r11), %%xmm11\n\t"
        "movdqu  96(%%r11), %%xmm12\n\t"
        "movdqu 112(%%r11), %%xmm13\n\t"
        "movdqu 128(%%r11), %%xmm14\n\t"
        "movdqu 144(%%r11), %%xmm15\n\t"
        "call *%%r10\n\t"
        "movdqu %%xmm6,    0(%%rdi)\n\t"
        "movdqu %%xmm7,   16(%%rdi)\n\t"
        "movdqu %%xmm8,   32(%%rdi)\n\t"
        "movdqu %%xmm9,   48(%%rdi)\n\t"
        "movdqu %%xmm10,  64(%%rdi)\n\t"
        "movdqu %%xmm11,  80(%%rdi)\n\t"
        "movdqu %%xmm12,  96(%%rdi)\n\t"
        "movdqu %%xmm13, 112(%%rdi)\n\t"
        "movdqu %%xmm14, 128(%%rdi)\n\t"
        "movdqu %%xmm15, 144(%%rdi)\n\t"
        "movdqu  48(%%rsp), %%xmm6\n\t"
        "movdqu  64(%%rsp), %%xmm7\n\t"
        "movdqu  80(%%rsp), %%xmm8\n\t"
        "movdqu  96(%%rsp), %%xmm9\n\t"
        "movdqu 112(%%rsp), %%xmm10\n\t"
        "movdqu 128(%%rsp), %%xmm11\n\t"
        "movdqu 144(%%rsp), %%xmm12\n\t"
        "movdqu 160(%%rsp), %%xmm13\n\t"
        "movdqu 176(%%rsp), %%xmm14\n\t"
        "movdqu 192(%%rsp), %%xmm15\n\t"
        "mov %%rsi, %%rsp\n\t"
        "pop %%rsi\n\t"
        : "+a"(r_a5), "+c"(r_a1), "+d"(r_a2), "+r"(r_a3), "+r"(r_a4), "+r"(r_fn), "+r"(r_can)
        : "r"(r_out)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory"
    );
    uintptr_t ret = r_a5;
    *ok_out = (memcmp(after, g_xmm_canary, sizeof after) == 0);
    return ret;
}
#endif

static void init_us(US_ *us, WCHAR *buf)
{
    size_t n = wcslen(buf);
    us->Length = (USHORT)(n * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    us->Buffer = buf;
}

static void init_oa(OA_ *oa, HANDLE root, US_ *us, ULONG attrs)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->RootDirectory = root;
    oa->ObjectName = us;
    oa->Attributes = attrs;
}

struct lim_worker_ctx {
    HANDLE port;
    LONG *got_count;
    LONG *sum_keys;
};

static DWORD WINAPI lim_worker_proc(void *arg)
{
    struct lim_worker_ctx *ctx = (struct lim_worker_ctx *)arg;
    for (;;) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        OVERLAPPED *ov = NULL;
        if (!GetQueuedCompletionStatus(ctx->port, &bytes, &key, &ov, 5000))
            break;
        if (key == 0xDEAD)
            break;
        InterlockedAdd(ctx->sum_keys, (LONG)key);
        InterlockedIncrement(ctx->got_count);
    }
    return 0;
}

struct abandon_ctx {
    HANDLE port;
    HANDLE ready;
    DWORD err;
    BOOL ok;
};

static DWORD WINAPI abandon_waiter_proc(void *arg)
{
    struct abandon_ctx *c = (struct abandon_ctx *)arg;
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    OVERLAPPED *ov = NULL;
    SetEvent(c->ready);
    c->ok = GetQueuedCompletionStatus(c->port, &bytes, &key, &ov, 5000);
    c->err = GetLastError();
    return 0;
}

static LONG g_apc_ran;
static void CALLBACK dummy_apc(ULONG_PTR p) { InterlockedAdd(&g_apc_ran, (LONG)p); }

static void test_limited_iocp(pNtRemoveIoCompletion pNtRemove)
{
    /* 1. Immediate dequeue fast path on concurrency-limited port (limit = 1) */
    HANDLE p1 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    HANDLE p2 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 2);
    HANDLE pu = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(p1 && p2 && pu);

    for (int i = 1; i <= 16; i++)
        CHECK(PostQueuedCompletionStatus(p1, (DWORD)(i * 10), (ULONG_PTR)i, (OVERLAPPED *)(uintptr_t)(i * 4)));

    for (int i = 1; i <= 16; i++) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        OVERLAPPED *ov = NULL;
#ifdef __x86_64__
        int xmm_ok = 0;
        BOOL ok = (BOOL)call5_check_xmm((void *)GetQueuedCompletionStatus,
            (uintptr_t)p1, (uintptr_t)&bytes, (uintptr_t)&key, (uintptr_t)&ov, 0, &xmm_ok);
        CHECK(xmm_ok);
#else
        BOOL ok = GetQueuedCompletionStatus(p1, &bytes, &key, &ov, 0);
#endif
        CHECK(ok);
        CHECKX(bytes, (ULONG_PTR)(i * 10));
        CHECKX(key, (ULONG_PTR)i);
        CHECKX((uintptr_t)ov, (uintptr_t)(i * 4));
    }

    /* 2. Empty immediate poll (timeout=0) restores running state */
    {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        OVERLAPPED *ov = NULL;
        SetLastError(0);
        CHECK(!GetQueuedCompletionStatus(p1, &bytes, &key, &ov, 0));
        CHECKX(GetLastError(), WAIT_TIMEOUT);
    }

    /* 3. NtRemoveIoCompletion on limited port + XMM6-15 preservation */
    CHECK(PostQueuedCompletionStatus(p1, 77, 0x1234, (OVERLAPPED *)(uintptr_t)0x5678));
    {
        ULONG_PTR key = 0;
        void *ctx = NULL;
        IOSB_ iosb = {0};
        LARGE_INTEGER to;
        to.QuadPart = 0;
#ifdef __x86_64__
        int xmm_ok = 0;
        NTSTATUS st = (NTSTATUS)call5_check_xmm((void *)pNtRemove,
            (uintptr_t)p1, (uintptr_t)&key, (uintptr_t)&ctx, (uintptr_t)&iosb, (uintptr_t)&to, &xmm_ok);
        CHECK(xmm_ok);
#else
        NTSTATUS st = pNtRemove(p1, &key, &ctx, &iosb, &to);
#endif
        CHECKX(st, ST_SUCCESS);
        CHECKX(key, 0x1234);
        CHECKX((uintptr_t)ctx, 0x5678);
        CHECKX(iosb.Information, 77);
    }

    /* 4. Batch GetQueuedCompletionStatusEx on limited port */
    for (int i = 0; i < 4; i++)
        CHECK(PostQueuedCompletionStatus(p1, (DWORD)(100 + i), (ULONG_PTR)(200 + i), NULL));
    {
        OVERLAPPED_ENTRY entries[4];
        ULONG got = 0;
        CHECK(GetQueuedCompletionStatusEx(p1, entries, 4, &got, 0, FALSE));
        CHECKX(got, 4);
        for (int i = 0; i < 4; i++) {
            CHECKX(entries[i].dwNumberOfBytesTransferred, (ULONG_PTR)(100 + i));
            CHECKX(entries[i].lpCompletionKey, (ULONG_PTR)(200 + i));
        }
    }

    /* 5. Thread switching between limited port p1 -> limited port p2 -> unlimited port pu -> p1 */
    CHECK(PostQueuedCompletionStatus(p2, 11, 22, NULL));
    CHECK(PostQueuedCompletionStatus(pu, 33, 44, NULL));
    CHECK(PostQueuedCompletionStatus(p1, 55, 66, NULL));
    {
        DWORD b = 0; ULONG_PTR k = 0; OVERLAPPED *ov = NULL;
        CHECK(GetQueuedCompletionStatus(p2, &b, &k, &ov, 0));
        CHECKX(b, 11); CHECKX(k, 22);
        CHECK(GetQueuedCompletionStatus(pu, &b, &k, &ov, 0));
        CHECKX(b, 33); CHECKX(k, 44);
        CHECK(GetQueuedCompletionStatus(p1, &b, &k, &ov, 0));
        CHECKX(b, 55); CHECKX(k, 66);
    }

    /* 6. Alertable APC delivery on limited port */
    g_apc_ran = 0;
    CHECK(QueueUserAPC(dummy_apc, GetCurrentThread(), 42) != 0);
    {
        OVERLAPPED_ENTRY e;
        ULONG got = 0;
        SetLastError(0);
        BOOL ok = GetQueuedCompletionStatusEx(p1, &e, 1, &got, 50, TRUE);
        CHECK(!ok);
        CHECKX(GetLastError(), WAIT_IO_COMPLETION);
        CHECKX(g_apc_ran, 42);
    }

    /* 7. Multi-thread blocking wait & looker handoff on limited port (limit = 1) */
    {
        HANDLE pm = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(pm != NULL);
        LONG got_count = 0, sum_keys = 0;
        struct lim_worker_ctx wctx = { pm, &got_count, &sum_keys };
        HANDLE th[2];
        th[0] = CreateThread(NULL, 0, lim_worker_proc, &wctx, 0, NULL);
        th[1] = CreateThread(NULL, 0, lim_worker_proc, &wctx, 0, NULL);
        CHECK(th[0] && th[1]);
        Sleep(10);
        LONG want_sum = 0;
        for (int i = 1; i <= 12; i++) {
            want_sum += i;
            CHECK(PostQueuedCompletionStatus(pm, 0, (ULONG_PTR)i, NULL));
        }
        CHECK(PostQueuedCompletionStatus(pm, 0, 0xDEAD, NULL));
        CHECK(PostQueuedCompletionStatus(pm, 0, 0xDEAD, NULL));
        CHECKX(WaitForMultipleObjects(2, th, TRUE, 5000), WAIT_OBJECT_0);
        CHECKX(got_count, 12);
        CHECKX(sum_keys, want_sum);
        CloseHandle(th[0]);
        CloseHandle(th[1]);
        CloseHandle(pm);
    }

    /* 8. Closing limited port abandons blocked waiter cleanly */
    {
        HANDLE pa = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct abandon_ctx actx = { pa, ev, 0, TRUE };
        HANDLE th = CreateThread(NULL, 0, abandon_waiter_proc, &actx, 0, NULL);
        CHECK(th != NULL);
        CHECKX(WaitForSingleObject(ev, 2000), WAIT_OBJECT_0);
        Sleep(15);
        CloseHandle(pa);
        CHECKX(WaitForSingleObject(th, 5000), WAIT_OBJECT_0);
        CHECK(!actx.ok);
        CHECKX(actx.err, ERROR_ABANDONED_WAIT_0);
        CloseHandle(th);
        CloseHandle(ev);
    }

    CloseHandle(p1);
    CloseHandle(p2);
    CloseHandle(pu);
}

static void test_nt_open_sync(HMODULE ntdll, HMODULE k32)
{
    pNtOpenEvent pOpenEv = (pNtOpenEvent)GetProcAddress(ntdll, "NtOpenEvent");
    pNtOpenMutant pOpenMu = (pNtOpenMutant)GetProcAddress(ntdll, "NtOpenMutant");
    pNtOpenSemaphore pOpenSm = (pNtOpenSemaphore)GetProcAddress(ntdll, "NtOpenSemaphore");
    pNtOpenTimer pOpenTm = (pNtOpenTimer)GetProcAddress(ntdll, "NtOpenTimer");
    pBaseGetNamedObjectDirectory pGetDir = (pBaseGetNamedObjectDirectory)GetProcAddress(k32, "BaseGetNamedObjectDirectory");
    CHECK(pOpenEv && pOpenMu && pOpenSm && pOpenTm && pGetDir);

    HANDLE dir = NULL;
    CHECKX(pGetDir(&dir), ST_SUCCESS);
    CHECK(dir != NULL);

    DWORD pid = GetCurrentProcessId();
    WCHAR ev_name[64], mu_name[64], sm_name[64], tm_name[64], miss_name[64];
    swprintf(ev_name, 64, L"ph1_abi_ev_%lu", (unsigned long)pid);
    swprintf(mu_name, 64, L"ph1_abi_mu_%lu", (unsigned long)pid);
    swprintf(sm_name, 64, L"ph1_abi_sm_%lu", (unsigned long)pid);
    swprintf(tm_name, 64, L"ph1_abi_tm_%lu", (unsigned long)pid);
    swprintf(miss_name, 64, L"ph1_abi_missing_%lu", (unsigned long)pid);

    HANDLE he = CreateEventW(NULL, TRUE, TRUE, ev_name);
    HANDLE hm = CreateMutexW(NULL, FALSE, mu_name);
    HANDLE hs = CreateSemaphoreW(NULL, 1, 2, sm_name);
    HANDLE ht = CreateWaitableTimerW(NULL, TRUE, tm_name);
    CHECK(he && hm && hs && ht);

    US_ us_ev, us_mu, us_sm, us_tm, us_miss;
    init_us(&us_ev, ev_name);
    init_us(&us_mu, mu_name);
    init_us(&us_sm, sm_name);
    init_us(&us_tm, tm_name);
    init_us(&us_miss, miss_name);
    OA_ oa_ev, oa_mu, oa_sm, oa_tm, oa_miss;
    init_oa(&oa_ev, dir, &us_ev, OBJ_CASE_INSENSITIVE_ | OBJ_INHERIT_);
    init_oa(&oa_mu, dir, &us_mu, OBJ_CASE_INSENSITIVE_);
    init_oa(&oa_sm, dir, &us_sm, OBJ_CASE_INSENSITIVE_);
    init_oa(&oa_tm, dir, &us_tm, OBJ_CASE_INSENSITIVE_);
    init_oa(&oa_miss, dir, &us_miss, OBJ_CASE_INSENSITIVE_);

    SetLastError(0x13579u);
    HANDLE out = NULL;
    DWORD flags = 0;

    /* NtOpenEvent: success + OBJ_INHERIT + LastError preservation + XMM6-15 */
#ifdef __x86_64__
    int xmm_ok = 0;
    CHECKX(call5_check_xmm((void *)pOpenEv, (uintptr_t)&out, EVENT_ALL_ACCESS, (uintptr_t)&oa_ev, 0, 0, &xmm_ok), ST_SUCCESS);
    CHECK(xmm_ok);
#else
    CHECKX(pOpenEv(&out, EVENT_ALL_ACCESS, &oa_ev), ST_SUCCESS);
#endif
    CHECK(out != NULL);
    CHECKX(GetLastError(), 0x13579u);
    CHECK(GetHandleInformation(out, &flags) && (flags & HANDLE_FLAG_INHERIT) != 0);
    CHECKX(WaitForSingleObject(out, 0), WAIT_OBJECT_0);
    CloseHandle(out);

    /* NtOpenMutant */
    out = NULL;
#ifdef __x86_64__
    xmm_ok = 0;
    CHECKX(call5_check_xmm((void *)pOpenMu, (uintptr_t)&out, MUTEX_ALL_ACCESS, (uintptr_t)&oa_mu, 0, 0, &xmm_ok), ST_SUCCESS);
    CHECK(xmm_ok);
#else
    CHECKX(pOpenMu(&out, MUTEX_ALL_ACCESS, &oa_mu), ST_SUCCESS);
#endif
    CHECK(out != NULL);
    CHECKX(WaitForSingleObject(out, 0), WAIT_OBJECT_0);
    CHECK(ReleaseMutex(out));
    CloseHandle(out);

    /* NtOpenSemaphore */
    out = NULL;
#ifdef __x86_64__
    xmm_ok = 0;
    CHECKX(call5_check_xmm((void *)pOpenSm, (uintptr_t)&out, SEMAPHORE_ALL_ACCESS, (uintptr_t)&oa_sm, 0, 0, &xmm_ok), ST_SUCCESS);
    CHECK(xmm_ok);
#else
    CHECKX(pOpenSm(&out, SEMAPHORE_ALL_ACCESS, &oa_sm), ST_SUCCESS);
#endif
    CHECK(out != NULL);
    CHECKX(WaitForSingleObject(out, 0), WAIT_OBJECT_0);
    CHECK(ReleaseSemaphore(out, 1, NULL));
    CloseHandle(out);

    /* NtOpenTimer */
    out = NULL;
#ifdef __x86_64__
    xmm_ok = 0;
    CHECKX(call5_check_xmm((void *)pOpenTm, (uintptr_t)&out, TIMER_ALL_ACCESS, (uintptr_t)&oa_tm, 0, 0, &xmm_ok), ST_SUCCESS);
    CHECK(xmm_ok);
#else
    CHECKX(pOpenTm(&out, TIMER_ALL_ACCESS, &oa_tm), ST_SUCCESS);
#endif
    CHECK(out != NULL);
    CloseHandle(out);

    /* Error paths: bad out, missing name, wrong type, access=0, WoW64 out-zeroing */
    CHECKX(pOpenEv(NULL, EVENT_ALL_ACCESS, &oa_ev), ST_ACCESS_VIOLATION);
    out = (HANDLE)(uintptr_t)0xCAFE;
    CHECKX(pOpenEv(&out, EVENT_ALL_ACCESS, &oa_miss), ST_OBJECT_NAME_NOT_FOUND);
#ifdef __x86_64__
    CHECKX((uintptr_t)out, 0xCAFE);
#else
    CHECKX((uintptr_t)out, 0);
#endif
    out = (HANDLE)(uintptr_t)0xBEEF;
    CHECKX(pOpenMu(&out, MUTEX_ALL_ACCESS, &oa_ev), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pOpenSm(&out, 0, &oa_sm), ST_ACCESS_DENIED);
    CHECKX(pOpenTm(&out, TIMER_ALL_ACCESS, &oa_miss), ST_OBJECT_NAME_NOT_FOUND);
    CHECKX(GetLastError(), 0x13579u);

    CloseHandle(he);
    CloseHandle(hm);
    CloseHandle(hs);
    CloseHandle(ht);
}

static void test_nt_timers(HMODULE ntdll)
{
    pNtCreateTimer pCreateTimer = (pNtCreateTimer)GetProcAddress(ntdll, "NtCreateTimer");
    pNtSetTimer pSetTimer = (pNtSetTimer)GetProcAddress(ntdll, "NtSetTimer");
    pNtSetTimerEx pSetTimerEx = (pNtSetTimerEx)GetProcAddress(ntdll, "NtSetTimerEx");
    pNtCancelTimer pCancelTimer = (pNtCancelTimer)GetProcAddress(ntdll, "NtCancelTimer");
    pNtCreateTimer2 pCreateTimer2 = (pNtCreateTimer2)GetProcAddress(ntdll, "NtCreateTimer2");
    pNtCreateIRTimer pCreateIRTimer = (pNtCreateIRTimer)GetProcAddress(ntdll, "NtCreateIRTimer");
    pNtSetTimer2 pSetTimer2 = (pNtSetTimer2)GetProcAddress(ntdll, "NtSetTimer2");
    pNtCancelTimer2 pCancelTimer2 = (pNtCancelTimer2)GetProcAddress(ntdll, "NtCancelTimer2");
    pNtSetIRTimer pSetIRTimer = (pNtSetIRTimer)GetProcAddress(ntdll, "NtSetIRTimer");
    CHECK(pCreateTimer && pSetTimer && pSetTimerEx && pCancelTimer &&
          pCreateTimer2 && pCreateIRTimer && pSetTimer2 && pCancelTimer2 && pSetIRTimer);

    HANDLE tm = NULL, tm_ro = NULL, ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);
    CHECKX(pCreateTimer(&tm, TIMER_ALL_ACCESS, NULL, 0 /* NotificationTimer */), ST_SUCCESS);
    CHECK(DuplicateHandle(GetCurrentProcess(), tm, GetCurrentProcess(), &tm_ro, TIMER_QUERY_STATE, FALSE, 0));

    SetLastError(0x24680u);

    /* NtSetTimer + NtCancelTimer */
    LARGE_INTEGER due;
    due.QuadPart = -100000000LL; /* 10 s */
    BOOLEAN prev = 0x7F;
    CHECKX(pSetTimer(tm, &due, NULL, NULL, FALSE, 0, &prev), ST_SUCCESS);
    CHECKX(prev, 0);
    CHECKX(GetLastError(), 0x24680u);

    prev = 0x7F;
#ifdef __x86_64__
    int xmm_ok = 0;
    CHECKX(call5_check_xmm((void *)pCancelTimer, (uintptr_t)tm, (uintptr_t)&prev, 0, 0, 0, &xmm_ok), ST_SUCCESS);
    CHECK(xmm_ok);
#else
    CHECKX(pCancelTimer(tm, &prev), ST_SUCCESS);
#endif
    CHECKX(prev, 0);
    CHECKX(GetLastError(), 0x24680u);

    /* Immediate fire -> NtCancelTimer observes PreviousState == 1 */
    due.QuadPart = -1LL;
    CHECKX(pSetTimer(tm, &due, NULL, NULL, TRUE, 0, NULL), ST_TIMER_RESUME_IGNORED);
    CHECKX(WaitForSingleObject(tm, 2000), WAIT_OBJECT_0);
    prev = 0x7F;
    CHECKX(pCancelTimer(tm, &prev), ST_SUCCESS);
    CHECKX(prev, 1);

    /* NtSetTimerEx valid + WakeContext + error paths + XMM6-15 */
    TIMER_SET_COALESCABLE_TIMER_INFO_ ti;
    memset(&ti, 0, sizeof ti);
    ti.DueTime = -100000000LL;
    ti.PreviousState = &prev;
    prev = 0x7F;
#ifdef __x86_64__
    xmm_ok = 0;
    CHECKX(call5_check_xmm((void *)pSetTimerEx, (uintptr_t)tm, 0, (uintptr_t)&ti, sizeof ti, 0, &xmm_ok), ST_SUCCESS);
    CHECK(xmm_ok);
#else
    CHECKX(pSetTimerEx(tm, 0, &ti, sizeof ti), ST_SUCCESS);
#endif
    CHECKX(prev, 1);
    CHECKX(pCancelTimer(tm, NULL), ST_SUCCESS);

    DWORD wake_ctx[2] = { 0, 0 };
    ti.DueTime = -100000000LL;
    ti.WakeContext = wake_ctx;
    ti.PreviousState = NULL;
    CHECKX(pSetTimerEx(tm, 0, &ti, sizeof ti), ST_TIMER_RESUME_IGNORED);
    CHECKX(pCancelTimer(tm, NULL), ST_SUCCESS);

    /* Error paths for NtSetTimerEx & NtCancelTimer */
    CHECKX(pSetTimerEx(tm, 1, &ti, sizeof ti), ST_INVALID_INFO_CLASS);
    CHECKX(pSetTimerEx(tm, 0, &ti, sizeof ti - 4), ST_INFO_LENGTH_MISMATCH);
    CHECKX(pSetTimerEx(tm, 0, NULL, sizeof ti), ST_ACCESS_VIOLATION);
    ti.WakeContext = NULL;
    ti.Period = 0x80000000u;
    CHECKX(pSetTimerEx(tm, 0, &ti, sizeof ti), ST_INVALID_PARAMETER);
    ti.Period = 0;
    CHECKX(pSetTimerEx((HANDLE)(LONG_PTR)-1, 0, &ti, sizeof ti), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pSetTimerEx(ev, 0, &ti, sizeof ti), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pSetTimerEx(tm_ro, 0, &ti, sizeof ti), ST_ACCESS_DENIED);
    CHECKX(pCancelTimer((HANDLE)(LONG_PTR)-1, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pCancelTimer(ev, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pCancelTimer(tm_ro, NULL), ST_ACCESS_DENIED);
    CHECKX(pCancelTimer(NULL, NULL), ST_INVALID_HANDLE);
    CHECKX(pCancelTimer(tm, (BOOLEAN *)(uintptr_t)0x10), ST_ACCESS_VIOLATION);
    CHECKX(GetLastError(), 0x24680u);

    /* Timer2 & IRTimer: NtSetTimer2, NtCancelTimer2, NtSetIRTimer */
    HANDLE t2 = NULL, t2_ro = NULL, ir = NULL;
    ULONG ir_id = 1;
    CHECKX(pCreateTimer2(&t2, NULL, NULL, 0x80000000u /* EX_TIMER_NOTIFICATION */, TIMER_ALL_ACCESS), ST_SUCCESS);
    CHECK(DuplicateHandle(GetCurrentProcess(), t2, GetCurrentProcess(), &t2_ro, TIMER_QUERY_STATE, FALSE, 0));
    CHECKX(pCreateIRTimer(&ir, &ir_id, TIMER_ALL_ACCESS), ST_SUCCESS);

    /* Regular NtCancelTimer / NtSetTimerEx reject Timer2/IRTimer */
    CHECKX(pCancelTimer(t2, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pSetTimerEx(t2, 0, &ti, sizeof ti), ST_OBJECT_TYPE_MISMATCH);

    /* NtSetTimer2 valid + XMM6-15 + fire + NtCancelTimer2 */
    T2_SET_PARAMETERS_ sp = { 0, 0, 0 };
    T2_CANCEL_PARAMETERS_ cp = { 0, 0 };
    LARGE_INTEGER per;
    due.QuadPart = -1LL;
    per.QuadPart = 0;
#ifdef __x86_64__
    xmm_ok = 0;
    CHECKX(call5_check_xmm((void *)pSetTimer2, (uintptr_t)t2, (uintptr_t)&due, (uintptr_t)&per, (uintptr_t)&sp, 0, &xmm_ok), ST_SUCCESS);
    CHECK(xmm_ok);
#else
    CHECKX(pSetTimer2(t2, &due, &per, &sp), ST_SUCCESS);
#endif
    CHECKX(WaitForSingleObject(t2, 2000), WAIT_OBJECT_0);

#ifdef __x86_64__
    xmm_ok = 0;
    CHECKX(call5_check_xmm((void *)pCancelTimer2, (uintptr_t)t2, (uintptr_t)&cp, 0, 0, 0, &xmm_ok), ST_SUCCESS);
    CHECK(xmm_ok);
#else
    CHECKX(pCancelTimer2(t2, &cp), ST_SUCCESS);
#endif

    /* NtSetTimer2 / NtCancelTimer2 validation & handle errors */
    sp.Version = 1;
    CHECKX(pSetTimer2(t2, &due, NULL, &sp), ST_INVALID_PARAMETER_3);
    sp.Version = 0; sp.NoWakeTolerance = -2;
    CHECKX(pSetTimer2(t2, &due, NULL, &sp), ST_INVALID_PARAMETER_3);
    sp.NoWakeTolerance = -1;
    per.QuadPart = -5;
    CHECKX(pSetTimer2(t2, &due, &per, &sp), ST_INVALID_PARAMETER);
    CHECKX(pSetTimer2(t2, NULL, NULL, NULL), ST_ACCESS_VIOLATION);
    CHECKX(pSetTimer2(tm, &due, NULL, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pSetTimer2((HANDLE)(LONG_PTR)-1, &due, NULL, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pSetTimer2(t2_ro, &due, NULL, NULL), ST_ACCESS_DENIED);
    cp.Version = 1;
    CHECKX(pCancelTimer2(t2, &cp), ST_INVALID_PARAMETER);
    cp.Version = 0; cp.Reserved = 1;
    CHECKX(pCancelTimer2(t2, &cp), ST_INVALID_PARAMETER);
    CHECKX(pCancelTimer2(tm, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pCancelTimer2((HANDLE)(LONG_PTR)-1, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pCancelTimer2(t2_ro, NULL), ST_ACCESS_DENIED);

    /* NtSetIRTimer: arm + wait + cancel (due=NULL) + errors + XMM6-15 */
    due.QuadPart = -1LL;
#ifdef __x86_64__
    xmm_ok = 0;
    CHECKX(call5_check_xmm((void *)pSetIRTimer, (uintptr_t)ir, (uintptr_t)&due, 0, 0, 0, &xmm_ok), ST_SUCCESS);
    CHECK(xmm_ok);
#else
    CHECKX(pSetIRTimer(ir, &due), ST_SUCCESS);
#endif
    CHECKX(WaitForSingleObject(ir, 2000), WAIT_OBJECT_0);

    due.QuadPart = -100000000LL;
    CHECKX(pSetIRTimer(ir, &due), ST_SUCCESS);
#ifdef __x86_64__
    xmm_ok = 0;
    CHECKX(call5_check_xmm((void *)pSetIRTimer, (uintptr_t)ir, 0, 0, 0, 0, &xmm_ok), ST_SUCCESS);
    CHECK(xmm_ok);
#else
    CHECKX(pSetIRTimer(ir, NULL), ST_SUCCESS);
#endif
    CHECKX(pSetIRTimer(ir, (const LARGE_INTEGER *)(uintptr_t)0x10), ST_ACCESS_VIOLATION);
    CHECKX(pSetIRTimer(tm, &due), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pSetIRTimer((HANDLE)(LONG_PTR)-1, &due), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pSetIRTimer(t2_ro, &due), ST_ACCESS_DENIED);

    CloseHandle(ir);
    CloseHandle(t2_ro);
    CloseHandle(t2);
    CloseHandle(tm_ro);
    CloseHandle(tm);
    CloseHandle(ev);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(ntdll && k32);
    pNtRemoveIoCompletion pNtRemove = (pNtRemoveIoCompletion)GetProcAddress(ntdll, "NtRemoveIoCompletion");
    CHECK(pNtRemove != NULL);

    test_limited_iocp(pNtRemove);
    test_nt_open_sync(ntdll, k32);
    test_nt_timers(ntdll);

    if (fails) {
        printf("TEST_PH1_ABI_IOCP_OBJ_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_PH1_ABI_IOCP_OBJ_1440 OK\n");
    return 0;
}

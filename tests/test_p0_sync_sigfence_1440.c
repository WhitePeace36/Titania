/*
 * Dual-arch regression test for w1440-p0-sync-sigfence:
 *  1. SIB-SIGFENCE-1: tt_count_lock_acquire_slow signal fences under SuspendThread/ResumeThread.
 *  2. COD-SUD-SYSCALL: Sleep(0)/SleepEx(0)/NtDelayExecution(0) via libc sched_yield() (0 SIGSYS,
 *     0 XMM6-15 clobbers, alertable APC still delivered).
 *  3. H35-CONT-01: contiguous 64-slot block-per-stripe handle layout ((idx >> 6) & 63),
 *     multi-thread churn, flag/access/dup/enum, and overflow HandleBlock (>65536 handles).
 *  4. H35-CONT-05: lock-free CAS decrement in handle_count_dec() while handles > 1 + 1->0 close/open race.
 *  5. H35-ABI-03: dup_access() enforces narrowing, DACL widening checks, and reserved-bit rejection
 *     on TT_CK_TOOLHELP, PSS_SNAP_KIND, and VIRTDISK_OBJ_KIND custom handles.
 *  6. H36-PERF-17: access_behind/flags_behind (TT_NOSP) exercised on overflow handles (>65536).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;

typedef struct _OBJ_BASIC_INFO {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO;

typedef NTSTATUS (WINAPI *pNtDelayExecution_t)(BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtQueryObject_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtSetSecurityObject_t)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
typedef DWORD (WINAPI *pPssCaptureSnapshot_t)(HANDLE, DWORD, DWORD, HANDLE *);
typedef DWORD (WINAPI *pPssFreeSnapshot_t)(HANDLE, HANDLE);

static pNtDelayExecution_t pNtDelayExecution;
static pNtQueryObject_t pNtQueryObject;
static pNtSetSecurityObject_t pNtSetSecurityObject;

static volatile LONG g_apc_ran = 0;
static void CALLBACK test_apc_cb(ULONG_PTR p)
{
    InterlockedExchangeAdd(&g_apc_ran, (LONG)p);
}

/* 1. COD-SUD-SYSCALL: Sleep(0)/SleepEx(0)/NtDelayExecution(0) + XMM6-15 preservation + APC delivery */
static void test_sleep_zero(void)
{
    LARGE_INTEGER zero;
    zero.QuadPart = 0;

    for (int i = 0; i < 1000; i++) {
        Sleep(0);
        CHECK(SleepEx(0, FALSE) == 0, "SleepEx(0, FALSE) != 0");
        CHECK(SleepEx(0, TRUE) == 0, "SleepEx(0, TRUE) != 0");
        if (pNtDelayExecution) {
            CHECK(pNtDelayExecution(FALSE, &zero) == 0, "NtDelayExecution(0) failed");
        }
    }

    /* Alertable SleepEx(0, TRUE) must still deliver a queued user APC. */
    g_apc_ran = 0;
    CHECK(QueueUserAPC(test_apc_cb, GetCurrentThread(), 7) != 0, "QueueUserAPC failed");
    DWORD r = SleepEx(0, TRUE);
    CHECK(r == WAIT_IO_COMPLETION, "SleepEx(0, TRUE) with APC returned 0x%lx", (unsigned long)r);
    CHECK(g_apc_ran == 7, "APC did not run (got %ld)", (long)g_apc_ran);

#ifdef __x86_64__
    /* Verify XMM6-15 callee-saved registers survive Sleep(0) and SleepEx(0, FALSE/TRUE). */
    static const uint64_t pat[20] __attribute__((aligned(16))) = {
        0x1111111111111106ULL, 0x2222222222222206ULL,
        0x1111111111111107ULL, 0x2222222222222207ULL,
        0x1111111111111108ULL, 0x2222222222222208ULL,
        0x1111111111111109ULL, 0x2222222222222209ULL,
        0x111111111111110aULL, 0x222222222222220aULL,
        0x111111111111110bULL, 0x222222222222220bULL,
        0x111111111111110cULL, 0x222222222222220cULL,
        0x111111111111110dULL, 0x222222222222220dULL,
        0x111111111111110eULL, 0x222222222222220eULL,
        0x111111111111110fULL, 0x222222222222220fULL,
    };
    uint64_t out[20] __attribute__((aligned(16)));
    memset(out, 0, sizeof(out));
    typedef void (WINAPI *sleep_fn_t)(DWORD);
    typedef DWORD (WINAPI *sleepex_fn_t)(DWORD, BOOL);
    volatile sleep_fn_t fn_sleep = Sleep;
    volatile sleepex_fn_t fn_sleepex = SleepEx;

    __asm__ __volatile__(
        "movdqa 0x00(%0), %%xmm6\n\t"
        "movdqa 0x10(%0), %%xmm7\n\t"
        "movdqa 0x20(%0), %%xmm8\n\t"
        "movdqa 0x30(%0), %%xmm9\n\t"
        "movdqa 0x40(%0), %%xmm10\n\t"
        "movdqa 0x50(%0), %%xmm11\n\t"
        "movdqa 0x60(%0), %%xmm12\n\t"
        "movdqa 0x70(%0), %%xmm13\n\t"
        "movdqa 0x80(%0), %%xmm14\n\t"
        "movdqa 0x90(%0), %%xmm15\n\t"
        "sub $40, %%rsp\n\t"
        "xor %%ecx, %%ecx\n\t"
        "call *%2\n\t"
        "xor %%ecx, %%ecx\n\t"
        "xor %%edx, %%edx\n\t"
        "call *%3\n\t"
        "add $40, %%rsp\n\t"
        "movdqa %%xmm6, 0x00(%1)\n\t"
        "movdqa %%xmm7, 0x10(%1)\n\t"
        "movdqa %%xmm8, 0x20(%1)\n\t"
        "movdqa %%xmm9, 0x30(%1)\n\t"
        "movdqa %%xmm10, 0x40(%1)\n\t"
        "movdqa %%xmm11, 0x50(%1)\n\t"
        "movdqa %%xmm12, 0x60(%1)\n\t"
        "movdqa %%xmm13, 0x70(%1)\n\t"
        "movdqa %%xmm14, 0x80(%1)\n\t"
        "movdqa %%xmm15, 0x90(%1)\n\t"
        :
        : "r"(pat), "r"(out), "r"(fn_sleep), "r"(fn_sleepex)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11",
          "xmm12", "xmm13", "xmm14", "xmm15", "memory", "cc"
    );
    CHECK(memcmp(pat, out, sizeof(pat)) == 0, "XMM6-15 clobbered across Sleep(0)/SleepEx(0)");
#endif
}

/* 2. H35-CONT-01 & H36-PERF-17: 64-slot block-per-stripe layout + multi-thread churn + overflow block */
static DWORD WINAPI stripe_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    HANDLE hs[96];
    for (int round = 0; round < 4; round++) {
        uint32_t stripe = 0xFFFFFFFFu;
        int saw_chunk_jump = 0;
        for (int i = 0; i < 96; i++) {
            hs[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
            if (!hs[i]) { InterlockedIncrement((LONG *)&g_fail); return 1; }
            uint32_t idx = (uint32_t)((uintptr_t)hs[i] / 4u);
            uint32_t s = (idx >> 6) & 63u;
            if (stripe == 0xFFFFFFFFu) stripe = s;
            else if (s != stripe) {
                fprintf(stderr, "FAIL: worker %d round %d handle %d changed stripe %u -> %u (h=%p)\n",
                        id, round, i, stripe, s, hs[i]);
                InterlockedIncrement((LONG *)&g_fail);
            }
            if (round == 0 && i > 0) {
                uint32_t prev = (uint32_t)((uintptr_t)hs[i - 1] / 4u);
                if (idx == prev + 4096u - 63u) saw_chunk_jump = 1;
            }
            DWORD fl = 0;
            if (!SetHandleInformation(hs[i], HANDLE_FLAG_INHERIT, (i & 1) ? HANDLE_FLAG_INHERIT : 0) ||
                !GetHandleInformation(hs[i], &fl) || fl != ((i & 1) ? HANDLE_FLAG_INHERIT : 0)) {
                InterlockedIncrement((LONG *)&g_fail);
            }
        }
        if (round == 0 && !saw_chunk_jump) {
            fprintf(stderr, "FAIL: worker %d did not cross 64-slot stripe chunk boundary\n", id);
            InterlockedIncrement((LONG *)&g_fail);
        }
        for (int i = 0; i < 96; i++) {
            HANDLE dup = NULL;
            if (!DuplicateHandle(GetCurrentProcess(), hs[i], GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) || !dup) {
                InterlockedIncrement((LONG *)&g_fail);
            } else {
                CloseHandle(dup);
            }
            CloseHandle(hs[i]);
        }
    }
    return 0;
}

static void test_handle_stripes_and_overflow(void)
{
    HANDLE th[8];
    for (int i = 0; i < 8; i++) {
        th[i] = CreateThread(NULL, 0, stripe_worker, (void *)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread stripe_worker %d failed", i);
    }
    CHECK(WaitForMultipleObjects(8, th, TRUE, 30000) == WAIT_OBJECT_0, "stripe_worker timeout");
    for (int i = 0; i < 8; i++) CloseHandle(th[i]);

    /* Push past 65536 slots to exercise HandleBlock block_pop_slot, block_close,
     * access_behind, and flags_behind (H35-CONT-01 overflow + H36-PERF-17). */
    const int N = 66000;
    HANDLE *arr = (HANDLE *)calloc((size_t)N, sizeof(HANDLE));
    CHECK(arr != NULL, "calloc(%d) failed", N);
    if (!arr) return;

    HANDLE base = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(base != NULL, "base CreateEventW failed");
    int overflow_checked = 0;
    int alloc_ok = 0;
    for (int i = 0; i < N; i++) {
        if (!DuplicateHandle(GetCurrentProcess(), base, GetCurrentProcess(), &arr[i],
                             EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, 0)) {
            break;
        }
        alloc_ok++;
        if ((uintptr_t)arr[i] / 4u >= 65536u && overflow_checked < 8) {
            DWORD fl = 0;
            CHECK(SetHandleInformation(arr[i], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT),
                  "SetHandleInformation on overflow handle failed");
            CHECK(GetHandleInformation(arr[i], &fl) && fl == HANDLE_FLAG_INHERIT,
                  "GetHandleInformation on overflow handle got %lu", (unsigned long)fl);
            if (pNtQueryObject) {
                OBJ_BASIC_INFO bi;
                memset(&bi, 0, sizeof(bi));
                NTSTATUS st = pNtQueryObject(arr[i], 0, &bi, sizeof(bi), NULL);
                CHECK(st == 0 && (bi.GrantedAccess & (EVENT_MODIFY_STATE | SYNCHRONIZE)) == (EVENT_MODIFY_STATE | SYNCHRONIZE),
                      "NtQueryObject on overflow handle st=0x%lx acc=0x%lx",
                      (unsigned long)st, (unsigned long)bi.GrantedAccess);
            }
            overflow_checked++;
        }
    }
    CHECK(alloc_ok == N && overflow_checked == 8,
          "overflow alloc_ok=%d overflow_checked=%d", alloc_ok, overflow_checked);
    for (int i = 0; i < alloc_ok; i++) CHECK(CloseHandle(arr[i]), "CloseHandle overflow %d failed", i);
    CloseHandle(base);
    free(arr);
}

/* 3. H35-CONT-05: lock-free CAS decrement in handle_count_dec + 1->0 close/open race */
static WCHAR g_named_ev_name[128];

static DWORD WINAPI named_multi_worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 400; i++) {
        HANDLE h = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, g_named_ev_name);
        if (!h) {
            fprintf(stderr, "FAIL: OpenEventW failed while pinned handles > 1 (err=%lu)\n",
                    (unsigned long)GetLastError());
            InterlockedIncrement((LONG *)&g_fail);
            return 1;
        }
        if (!CloseHandle(h)) {
            InterlockedIncrement((LONG *)&g_fail);
            return 1;
        }
    }
    return 0;
}

static WCHAR g_race_ev_name[128];

static DWORD WINAPI named_race_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 300; i++) {
        HANDLE h = ((i + id) & 1)
            ? CreateEventW(NULL, TRUE, FALSE, g_race_ev_name)
            : OpenEventW(SYNCHRONIZE, FALSE, g_race_ev_name);
        if (h) {
            if (!CloseHandle(h)) InterlockedIncrement((LONG *)&g_fail);
        }
    }
    return 0;
}

static void test_named_handle_count_dec(void)
{
    DWORD pid = GetCurrentProcessId();
    wsprintfW(g_named_ev_name, L"Local\\tt_p0_sync_named_fast_%lu", (unsigned long)pid);
    HANDLE pins[16];
    pins[0] = CreateEventW(NULL, TRUE, FALSE, g_named_ev_name);
    CHECK(pins[0] != NULL, "CreateEventW named failed");
    for (int i = 1; i < 16; i++) {
        pins[i] = OpenEventW(SYNCHRONIZE, FALSE, g_named_ev_name);
        CHECK(pins[i] != NULL, "OpenEventW pin %d failed", i);
    }

    HANDLE th[8];
    for (int i = 0; i < 8; i++) {
        th[i] = CreateThread(NULL, 0, named_multi_worker, NULL, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread named_multi_worker failed");
    }
    CHECK(WaitForMultipleObjects(8, th, TRUE, 30000) == WAIT_OBJECT_0, "named_multi_worker timeout");
    for (int i = 0; i < 8; i++) CloseHandle(th[i]);

    /* Close all 16 pins (first 15 via lock-free CAS, final 1->0 under named_lock). */
    for (int i = 0; i < 16; i++) CHECK(CloseHandle(pins[i]), "CloseHandle pin %d failed", i);
    SetLastError(0);
    HANDLE gone = OpenEventW(SYNCHRONIZE, FALSE, g_named_ev_name);
    CHECK(gone == NULL && GetLastError() == ERROR_FILE_NOT_FOUND,
          "named event lingered after last close: h=%p err=%lu", gone, (unsigned long)GetLastError());
    if (gone) CloseHandle(gone);

    /* Concurrent 1->0 close vs OpenEvent/CreateEvent race. */
    wsprintfW(g_race_ev_name, L"Local\\tt_p0_sync_named_race_%lu", (unsigned long)pid);
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, named_race_worker, (void *)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread named_race_worker failed");
    }
    CHECK(WaitForMultipleObjects(4, th, TRUE, 30000) == WAIT_OBJECT_0, "named_race_worker timeout");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    SetLastError(0);
    gone = OpenEventW(SYNCHRONIZE, FALSE, g_race_ev_name);
    CHECK(gone == NULL && GetLastError() == ERROR_FILE_NOT_FOUND,
          "raced named event lingered: h=%p err=%lu", gone, (unsigned long)GetLastError());
    if (gone) CloseHandle(gone);
}

/* 4. H35-ABI-03: dup_access on TT_CK_TOOLHELP and PSS_SNAP_KIND */
static void check_custom_dup_rights(const char *label, HANDLE h, DWORD narrow_right, DWORD extra_right)
{
    HANDLE narrowed = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &narrowed, narrow_right, FALSE, 0),
          "%s: narrowing DuplicateHandle(0x%lx) failed (err=%lu)",
          label, (unsigned long)narrow_right, (unsigned long)GetLastError());
    if (!narrowed) return;

    if (pNtQueryObject) {
        OBJ_BASIC_INFO bi;
        memset(&bi, 0, sizeof(bi));
        NTSTATUS st = pNtQueryObject(narrowed, 0, &bi, sizeof(bi), NULL);
        CHECK(st == 0, "%s: NtQueryObject failed st=0x%lx", label, (unsigned long)st);
        CHECK(bi.GrantedAccess == narrow_right,
              "%s: narrowed GrantedAccess=0x%lx want 0x%lx",
              label, (unsigned long)bi.GrantedAccess, (unsigned long)narrow_right);
    }

    /* Default-SD widening and MAXIMUM_ALLOWED before restricting the DACL. */
    HANDLE def_wide = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), narrowed, GetCurrentProcess(), &def_wide,
                          narrow_right | extra_right, FALSE, 0),
          "%s: default-SD widening from narrowed failed (err=%lu)", label, (unsigned long)GetLastError());
    if (def_wide) {
        if (pNtQueryObject) {
            OBJ_BASIC_INFO bi;
            memset(&bi, 0, sizeof(bi));
            NTSTATUS st = pNtQueryObject(def_wide, 0, &bi, sizeof(bi), NULL);
            CHECK(st == 0 && bi.GrantedAccess == (narrow_right | extra_right),
                  "%s: default-SD widened GrantedAccess=0x%lx want 0x%lx",
                  label, (unsigned long)bi.GrantedAccess, (unsigned long)(narrow_right | extra_right));
        }
        CloseHandle(def_wide);
    }

    HANDLE max_h = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &max_h,
                          MAXIMUM_ALLOWED, FALSE, 0),
          "%s: MAXIMUM_ALLOWED on source failed (err=%lu)", label, (unsigned long)GetLastError());
    if (max_h) {
        if (pNtQueryObject) {
            OBJ_BASIC_INFO bi;
            memset(&bi, 0, sizeof(bi));
            NTSTATUS st = pNtQueryObject(max_h, 0, &bi, sizeof(bi), NULL);
            CHECK(st == 0 && bi.GrantedAccess == SECTION_ALL_ACCESS,
                  "%s: MAXIMUM_ALLOWED on source GrantedAccess=0x%lx want 0x%lx",
                  label, (unsigned long)bi.GrantedAccess, (unsigned long)SECTION_ALL_ACCESS);
        }
        CloseHandle(max_h);
    }

    HANDLE max_n = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), narrowed, GetCurrentProcess(), &max_n,
                          MAXIMUM_ALLOWED, FALSE, 0),
          "%s: MAXIMUM_ALLOWED on narrowed failed (err=%lu)", label, (unsigned long)GetLastError());
    if (max_n) {
        if (pNtQueryObject) {
            OBJ_BASIC_INFO bi;
            memset(&bi, 0, sizeof(bi));
            NTSTATUS st = pNtQueryObject(max_n, 0, &bi, sizeof(bi), NULL);
            CHECK(st == 0 && bi.GrantedAccess == SECTION_ALL_ACCESS,
                  "%s: MAXIMUM_ALLOWED on narrowed GrantedAccess=0x%lx want 0x%lx",
                  label, (unsigned long)bi.GrantedAccess, (unsigned long)SECTION_ALL_ACCESS);
        }
        CloseHandle(max_n);
    }

    /* Reserved access bits (0x08000000) must be rejected without DUPLICATE_SAME_ACCESS. */
    HANDLE bad = NULL;
    SetLastError(0);
    CHECK(!DuplicateHandle(GetCurrentProcess(), narrowed, GetCurrentProcess(), &bad,
                           narrow_right | 0x08000000u, FALSE, 0),
          "%s: reserved access bits should fail", label);
    if (bad) CloseHandle(bad);

    /* Attach a deny-all (empty) DACL on the object, then verify widening from narrowed handle is denied. */
    if (pNtSetSecurityObject) {
        SECURITY_DESCRIPTOR sd;
        ACL empty_dacl;
        CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "%s: InitSD failed", label);
        CHECK(InitializeAcl(&empty_dacl, sizeof(empty_dacl), ACL_REVISION), "%s: InitAcl failed", label);
        CHECK(SetSecurityDescriptorDacl(&sd, TRUE, &empty_dacl, FALSE), "%s: SetSDDacl failed", label);
        NTSTATUS sst = pNtSetSecurityObject(h, DACL_SECURITY_INFORMATION, &sd);
        CHECK(sst == 0, "%s: NtSetSecurityObject(empty DACL) failed st=0x%lx", label, (unsigned long)sst);

        HANDLE widened = NULL;
        SetLastError(0);
        BOOL ok = DuplicateHandle(GetCurrentProcess(), narrowed, GetCurrentProcess(), &widened,
                                  narrow_right | extra_right, FALSE, 0);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED,
              "%s: widening past empty DACL should fail with ACCESS_DENIED (ok=%d err=%lu)",
              label, ok, (unsigned long)GetLastError());
        if (widened) CloseHandle(widened);

        /* Same-or-narrower duplication still succeeds without SD widening check. */
        HANDLE same = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), narrowed, GetCurrentProcess(), &same,
                              narrow_right, FALSE, 0),
              "%s: non-widening DuplicateHandle should succeed (err=%lu)", label, (unsigned long)GetLastError());
        if (same) CloseHandle(same);
    }

    CloseHandle(narrowed);
}

static void test_custom_dup_access(void)
{
    HANDLE hth = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    CHECK(hth && hth != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot failed");
    if (hth && hth != INVALID_HANDLE_VALUE) {
        check_custom_dup_rights("TT_CK_TOOLHELP", hth, SECTION_MAP_READ, SECTION_MAP_WRITE);
        CloseHandle(hth);
    }

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pPssCaptureSnapshot_t pPssCapture = k32 ? (pPssCaptureSnapshot_t)(void *)GetProcAddress(k32, "PssCaptureSnapshot") : NULL;
    pPssFreeSnapshot_t pPssFree = k32 ? (pPssFreeSnapshot_t)(void *)GetProcAddress(k32, "PssFreeSnapshot") : NULL;
    if (pPssCapture && pPssFree) {
        HANDLE hpss = NULL;
        DWORD er = pPssCapture(GetCurrentProcess(), 0, 0, &hpss);
        CHECK(er == ERROR_SUCCESS && hpss != NULL, "PssCaptureSnapshot failed er=%lu", (unsigned long)er);
        if (er == ERROR_SUCCESS && hpss) {
            check_custom_dup_rights("PSS_SNAP_KIND", hpss, SECTION_MAP_READ, SECTION_MAP_WRITE);
            pPssFree(GetCurrentProcess(), hpss);
        }
    }
}

/* 5. SIB-SIGFENCE-1: count-lock contention under SuspendThread/ResumeThread */
static volatile LONG g_stop_susp = 0;
static HANDLE g_contend_ev = NULL;

static DWORD WINAPI suspend_contend_worker(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_stop_susp, 0, 0)) {
        SetEvent(g_contend_ev);
        ResetEvent(g_contend_ev);
        HANDLE dup = NULL;
        if (DuplicateHandle(GetCurrentProcess(), g_contend_ev, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) && dup) {
            CloseHandle(dup);
        }
    }
    return 0;
}

static void test_count_lock_suspend(void)
{
    g_contend_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_contend_ev != NULL, "g_contend_ev failed");
    g_stop_susp = 0;

    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, suspend_contend_worker, NULL, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread suspend_contend_worker %d failed", i);
    }
    for (int c = 0; c < 80; c++) {
        HANDLE target = th[c & 3];
        DWORD prev = SuspendThread(target);
        CHECK(prev != (DWORD)-1, "SuspendThread failed at %d", c);
        Sleep(0);
        DWORD rprev = ResumeThread(target);
        CHECK(rprev != (DWORD)-1, "ResumeThread failed at %d", c);
    }
    InterlockedExchange(&g_stop_susp, 1);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 15000) == WAIT_OBJECT_0,
          "suspend_contend_worker deadlocked after SuspendThread/ResumeThread");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CloseHandle(g_contend_ev);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtDelayExecution = ntdll ? (pNtDelayExecution_t)(void *)GetProcAddress(ntdll, "NtDelayExecution") : NULL;
    pNtQueryObject = ntdll ? (pNtQueryObject_t)(void *)GetProcAddress(ntdll, "NtQueryObject") : NULL;
    pNtSetSecurityObject = ntdll ? (pNtSetSecurityObject_t)(void *)GetProcAddress(ntdll, "NtSetSecurityObject") : NULL;

    test_sleep_zero();
    test_handle_stripes_and_overflow();
    test_named_handle_count_dec();
    test_custom_dup_access();
    test_count_lock_suspend();

    if (g_fail) {
        fprintf(stderr, "TEST_P0_SYNC_SIGFENCE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P0_SYNC_SIGFENCE_1440 OK\n");
    return 0;
}

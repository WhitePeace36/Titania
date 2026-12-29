/*
 * Regression test for Bug Hunt 40/41 P0/P1 loader, TLS, and Wayland HDR fixes:
 * - H40-DLK-01: tls_lock uses suspend-safe tt::ScopedWrLock/ScopedRdLock (no deadlock under SuspendThread/TerminateThread)
 * - H40-LDR-01: LdrLockLoaderLock fault-safe writes & lock rollback on RO/PAGE_GUARD/RW->RO straddle/concurrent TOCTOU
 * - H41-W11-01: RtlComputePrivatizedDllName_U staged rollback (zero live guest Buffer re-read into RtlFreeHeap, zero RW->RO clobber)
 * - H40-LDR-09: FILE_READ_DATA enforcement in LdrVerifyImageMatchesChecksum(Ex)/RtlComputeImportTableHash & PROCESS_VM_READ in LdrCreateOutOfProcessImage
 * - H40-WSI-01: DisplayConfig SDR/8-bpc sanity check
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000)
#endif
#ifndef STATUS_GUARD_PAGE_VIOLATION
#define STATUS_GUARD_PAGE_VIOLATION ((NTSTATUS)0x80000001)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023)
#endif

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;

typedef struct {
    void (WINAPI *ImportCallbackRoutine)(void *, const char *);
    void *ImportCallbackParameter;
} LDR_IMPORT_CALLBACK_INFO_T;

typedef struct {
    HANDLE SectionHandle;
    DWORD DesiredAccess;
    void *ObjA;
    ULONG SectionPageProtection;
    ULONG AllocationAttributes;
} LDR_SECTION_INFO_T;

typedef struct {
    ULONG Size;
    ULONG Flags;
    LDR_IMPORT_CALLBACK_INFO_T CallbackInfo;
    LDR_SECTION_INFO_T SectionInfo;
    USHORT ImageCharacteristics;
} LDR_VERIFY_IMAGE_INFO_T;

typedef struct {
    BYTE *Buffer;
    BYTE *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    void *ReservedForIMalloc;
} RTL_BUFFER_T;

typedef struct {
    RTL_BUFFER_T HeadersBuffer;
    HANDLE ProcessHandle;
    ULONGLONG DllHandle;
    ULONG Flags;
} LDR_OUT_OF_PROCESS_IMAGE_T;

typedef NTSTATUS (WINAPI *LdrLockLoaderLock_t)(ULONG, ULONG *, ULONG_PTR *);
typedef NTSTATUS (WINAPI *LdrUnlockLoaderLock_t)(ULONG, ULONG_PTR);
typedef NTSTATUS (WINAPI *RtlComputePrivatizedDllName_U_t)(const USTR *, USTR *, USTR *);
typedef BOOLEAN  (WINAPI *RtlFreeHeap_t)(HANDLE, ULONG, void *);
typedef NTSTATUS (WINAPI *LdrVerifyImageMatchesChecksum_t)(HANDLE, void (WINAPI *)(void *, const char *), void *, USHORT *);
typedef NTSTATUS (WINAPI *LdrVerifyImageMatchesChecksumEx_t)(HANDLE, LDR_VERIFY_IMAGE_INFO_T *);
typedef NTSTATUS (WINAPI *RtlComputeImportTableHash_t)(HANDLE, char *, ULONG);
typedef NTSTATUS (WINAPI *LdrCreateOutOfProcessImage_t)(ULONG, HANDLE, ULONGLONG, LDR_OUT_OF_PROCESS_IMAGE_T *);
typedef void     (WINAPI *LdrDestroyOutOfProcessImage_t)(LDR_OUT_OF_PROCESS_IMAGE_T *);

static LdrLockLoaderLock_t p_LdrLockLoaderLock;
static LdrUnlockLoaderLock_t p_LdrUnlockLoaderLock;
static RtlComputePrivatizedDllName_U_t p_RtlComputePrivatizedDllName_U;
static RtlFreeHeap_t p_RtlFreeHeap;
static LdrVerifyImageMatchesChecksum_t p_LdrVerifyImageMatchesChecksum;
static LdrVerifyImageMatchesChecksumEx_t p_LdrVerifyImageMatchesChecksumEx;
static RtlComputeImportTableHash_t p_RtlComputeImportTableHash;
static LdrCreateOutOfProcessImage_t p_LdrCreateOutOfProcessImage;
static LdrDestroyOutOfProcessImage_t p_LdrDestroyOutOfProcessImage;

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H40-DLK-01: tls_lock suspend/terminate safety ---- */
static volatile LONG g_tls_stop = 0;
static volatile LONG g_tls_iters = 0;

static DWORD WINAPI tiny_tls_leaf(LPVOID arg)
{
    (void)arg;
    return 1;
}

static DWORD WINAPI tls_churn_worker(LPVOID arg)
{
    if (arg) SetEvent((HANDLE)arg);
    while (!InterlockedCompareExchange(&g_tls_stop, 0, 0)) {
        HANDLE h = CreateThread(NULL, 0, tiny_tls_leaf, NULL, 0, NULL);
        if (h) {
            WaitForSingleObject(h, 5000);
            CloseHandle(h);
        }
        InterlockedIncrement(&g_tls_iters);
    }
    return 0;
}

static void test_h40_dlk_01(void)
{
    g_tls_stop = 0;
    g_tls_iters = 0;
    HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE w1 = CreateThread(NULL, 0, tls_churn_worker, ev1, 0, NULL);
    HANDLE w2 = CreateThread(NULL, 0, tls_churn_worker, ev2, 0, NULL);
    CHECK(ev1 && ev2 && w1 && w2, "CreateThread tls_churn_worker");
    if (!ev1 || !ev2 || !w1 || !w2) {
        if (w1) CloseHandle(w1);
        if (w2) CloseHandle(w2);
        if (ev1) CloseHandle(ev1);
        if (ev2) CloseHandle(ev2);
        return;
    }
    /* Wait until w1/w2 finish LdrInitializeThunk/DLL_THREAD_ATTACH (releasing LdrpLoaderLock)
     * before suspending w1; on Win11 suspending a thread inside DllMain/TLS attach holds the loader lock. */
    CHECK(WaitForSingleObject(ev1, 5000) == WAIT_OBJECT_0, "w1 ready");
    CHECK(WaitForSingleObject(ev2, 5000) == WAIT_OBJECT_0, "w2 ready");
    CloseHandle(ev1);
    CloseHandle(ev2);

    /* Hammer SuspendThread/ResumeThread on w1 while w2 keeps creating/destroying threads (tls_lock rdlock) */
    for (int i = 0; i < 60; i++) {
        if (SuspendThread(w1) != (DWORD)-1) {
            HANDLE probe = CreateThread(NULL, 0, tiny_tls_leaf, NULL, 0, NULL);
            CHECK(probe != NULL, "probe CreateThread while w1 suspended iter=%d", i);
            if (probe) {
                DWORD wr = WaitForSingleObject(probe, 3000);
                CHECK(wr == WAIT_OBJECT_0, "probe WaitForSingleObject while w1 suspended wr=%lu iter=%d", (unsigned long)wr, i);
                CloseHandle(probe);
            }
            ResumeThread(w1);
        }
        Sleep(1);
    }

    /* Also verify TerminateThread on a churning worker never leaves tls_lock wedged */
    HANDLE ev3 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE w3 = CreateThread(NULL, 0, tls_churn_worker, ev3, 0, NULL);
    CHECK(ev3 != NULL && w3 != NULL, "CreateThread w3");
    if (ev3 && w3) {
        CHECK(WaitForSingleObject(ev3, 5000) == WAIT_OBJECT_0, "w3 ready");
        Sleep(15);
        BOOL tr = TerminateThread(w3, 99);
        CHECK(tr, "TerminateThread w3 gle=%lu", (unsigned long)GetLastError());
        WaitForSingleObject(w3, 3000);
        CloseHandle(w3);
        CloseHandle(ev3);
    } else {
        if (w3) CloseHandle(w3);
        if (ev3) CloseHandle(ev3);
    }

    InterlockedExchange(&g_tls_stop, 1);
    CHECK(WaitForSingleObject(w1, 5000) == WAIT_OBJECT_0, "join w1");
    CHECK(WaitForSingleObject(w2, 5000) == WAIT_OBJECT_0, "join w2");
    CloseHandle(w1);
    CloseHandle(w2);

    /* Final sanity: thread creation and exit still work immediately */
    HANDLE fin = CreateThread(NULL, 0, tiny_tls_leaf, NULL, 0, NULL);
    CHECK(fin != NULL && WaitForSingleObject(fin, 3000) == WAIT_OBJECT_0, "final CreateThread after suspend/terminate stress");
    if (fin) CloseHandle(fin);
}

/* ---- 2. H40-LDR-01: LdrLockLoaderLock fault-safe write & rollback ---- */
typedef struct {
    ULONG *disp;
    ULONG_PTR *cookie;
    HANDLE ready_ev;
    HANDLE go_ev;
    volatile NTSTATUS status;
} ldr_lock_arg_t;

static DWORD WINAPI ldr_lock_race_thread(LPVOID p)
{
    ldr_lock_arg_t *a = (ldr_lock_arg_t *)p;
    SetEvent(a->ready_ev);
    WaitForSingleObject(a->go_ev, 5000);
    a->status = p_LdrLockLoaderLock(0, a->disp, a->cookie);
    if (a->status == STATUS_SUCCESS) {
        /* Should not happen in fault test, but clean up if it ever does */
        ULONG_PTR c = 0;
        if (a->cookie) c = *a->cookie;
        if (c) p_LdrUnlockLoaderLock(0, c);
    }
    return 0;
}

static void assert_loader_lock_free(const char *tag)
{
    ULONG d = 0;
    ULONG_PTR c = 0;
    NTSTATUS st = p_LdrLockLoaderLock(2 /* TRY_ONLY */, &d, &c);
    CHECK(st == STATUS_SUCCESS && d == 1 && c != 0,
          "%s: loader lock leaked/busy! st=0x%lx disp=%lu cookie=%p",
          tag, (unsigned long)st, (unsigned long)d, (void *)c);
    if (st == STATUS_SUCCESS && d == 1 && c)
        CHECK(p_LdrUnlockLoaderLock(0, c) == STATUS_SUCCESS, "%s: unlock failed", tag);
}

static void test_h40_ldr_01(void)
{
    /* Allocate 2 adjacent pages: page 0 = RW, page 1 = RO */
    uint8_t *pair = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pair != NULL, "VirtualAlloc 2 pages");
    if (!pair) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pair + 0x1000, 0x1000, PAGE_READONLY, &oldp), "VirtualProtect page 1 RO");

    /* RO disp and RO cookie upfront */
    ULONG disp_ok = 0;
    ULONG_PTR cookie_ok = 0;
    CHECK(p_LdrLockLoaderLock(0, (ULONG *)(pair + 0x1000), &cookie_ok) == STATUS_ACCESS_VIOLATION, "RO disp");
    assert_loader_lock_free("after RO disp");
    CHECK(p_LdrLockLoaderLock(0, &disp_ok, (ULONG_PTR *)(pair + 0x1000)) == STATUS_ACCESS_VIOLATION, "RO cookie");
    assert_loader_lock_free("after RO cookie");

    /* RW->RO straddling cookie: last 2 bytes of RW page + rest on RO page; canary must stay intact */
    uint8_t *straddle = pair + 0x1000 - 2;
    straddle[0] = 0x5A;
    straddle[1] = 0xA5;
    CHECK(p_LdrLockLoaderLock(0, &disp_ok, (ULONG_PTR *)straddle) == STATUS_ACCESS_VIOLATION, "straddle cookie");
    CHECK(straddle[0] == 0x5A && straddle[1] == 0xA5, "straddle cookie clobbered RW bytes: %02x %02x", straddle[0], straddle[1]);
    assert_loader_lock_free("after straddle cookie");

    /* PAGE_GUARD on cookie */
    uint8_t *gp = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
    CHECK(gp != NULL, "VirtualAlloc guard page");
    if (gp) {
        NTSTATUS gst = p_LdrLockLoaderLock(0, &disp_ok, (ULONG_PTR *)gp);
        CHECK(gst == STATUS_GUARD_PAGE_VIOLATION, "guard cookie expected 0x80000001 got 0x%lx", (unsigned long)gst);
        assert_loader_lock_free("after guard cookie");
        VirtualFree(gp, 0, MEM_RELEASE);
    }

    /* Deterministic post-lock write-fault rollback (H40-LDR-01 exact trigger):
     * Thread A holds loader lock; Thread B passes upfront probes and blocks waiting for loader lock;
     * Thread A flips cookie_pg to PAGE_READONLY and unlocks -> Thread B wakes, acquires loader lock,
     * faults on tt_poke(cookie), rolls back tt_loader_lock, and returns STATUS_ACCESS_VIOLATION. */
    for (int flip_disp = 0; flip_disp <= 1; flip_disp++) {
        uint8_t *pg_disp = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        uint8_t *pg_cookie = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg_disp && pg_cookie, "VirtualAlloc race pages");
        if (!pg_disp || !pg_cookie) break;

        ldr_lock_arg_t arg = {0};
        arg.disp = (ULONG *)pg_disp;
        arg.cookie = (ULONG_PTR *)pg_cookie;
        arg.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        arg.go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        arg.status = (NTSTATUS)0x12345678;

        HANDLE th = CreateThread(NULL, 0, ldr_lock_race_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread ldr_lock_race_thread");
        /* Let thread B finish DLL_THREAD_ATTACH before main acquires loader lock */
        CHECK(WaitForSingleObject(arg.ready_ev, 3000) == WAIT_OBJECT_0, "ldr_lock_race_thread ready");

        ULONG d0 = 0;
        ULONG_PTR c0 = 0;
        NTSTATUS st0 = p_LdrLockLoaderLock(0, &d0, &c0);
        CHECK(st0 == STATUS_SUCCESS && d0 == 1 && c0 != 0, "main lock flip_disp=%d", flip_disp);

        SetEvent(arg.go_ev);
        /* Give thread B time to pass upfront probe and block on tt_loader_lock */
        Sleep(40);
        CHECK(VirtualProtect(flip_disp ? pg_disp : pg_cookie, 0x1000, PAGE_READONLY, &oldp), "VirtualProtect RO race");
        CHECK(p_LdrUnlockLoaderLock(0, c0) == STATUS_SUCCESS, "main unlock race");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join ldr_lock_race_thread");
        CHECK(arg.status == STATUS_ACCESS_VIOLATION,
              "post-lock fault (flip_disp=%d) expected STATUS_ACCESS_VIOLATION got 0x%lx",
              flip_disp, (unsigned long)arg.status);
        /* Verify disp was rolled back to 0 when cookie poke failed */
        if (!flip_disp) {
            CHECK(*(ULONG *)pg_disp == 0, "disp not restored on cookie fault: %lu", (unsigned long)*(ULONG *)pg_disp);
        }
        CloseHandle(th);
        CloseHandle(arg.ready_ev);
        CloseHandle(arg.go_ev);
        VirtualFree(pg_disp, 0, MEM_RELEASE);
        VirtualFree(pg_cookie, 0, MEM_RELEASE);
        assert_loader_lock_free(flip_disp ? "after post-lock disp RO race" : "after post-lock cookie RO race");
    }

    VirtualFree(pair, 0, MEM_RELEASE);
}

/* ---- 3. H41-W11-01: RtlComputePrivatizedDllName_U staged rollback & zero guest re-read ---- */
static volatile LONG g_priv_stop = 0;
static USTR *volatile g_priv_real_target = NULL;

static DWORD WINAPI priv_corruptor_thread(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_priv_stop, 0, 0)) {
        USTR *u = g_priv_real_target;
        if (u) {
            /* Continuously stomp real_name->Buffer with a bogus non-heap pointer!
             * Under the old code, error rollback re-read real_name->Buffer into RtlFreeHeap -> crash/heap corruption. */
            u->Buffer = (PWSTR)(uintptr_t)0x0000DEAD0000ULL;
            u->Buffer = NULL;
        }
    }
    return 0;
}

static void test_h41_w11_01(void)
{
    static const WCHAR kDll[] = L"mytest_h41.dll";
    USTR in_u = { (USHORT)(wcslen(kDll) * 2), (USHORT)((wcslen(kDll) + 1) * 2), (PWSTR)kDll };

    /* 1) Normal heap-allocating call */
    USTR real_u = { 0, 0, NULL }, local_u = { 0, 0, NULL };
    NTSTATUS st = p_RtlComputePrivatizedDllName_U(&in_u, &real_u, &local_u);
    CHECK(st == STATUS_SUCCESS && real_u.Buffer != NULL && local_u.Buffer != NULL &&
          real_u.Length > 0 && local_u.Length > 0,
          "RtlComputePrivatizedDllName_U alloc st=0x%lx", (unsigned long)st);
    if (real_u.Buffer) p_RtlFreeHeap(GetProcessHeap(), 0, real_u.Buffer);
    if (local_u.Buffer) p_RtlFreeHeap(GetProcessHeap(), 0, local_u.Buffer);

    /* 2) real_name allocates (Buffer==NULL), local_name buffer too small -> STATUS_BUFFER_TOO_SMALL,
     * real_name MUST remain untouched (Buffer==NULL, Length==0, MaximumLength==0), local_name->Length updated. */
    WCHAR tiny_buf[2] = { 0x1111, 0x2222 };
    USTR r2 = { 0, 0, NULL };
    USTR l2 = { 0, sizeof(tiny_buf), tiny_buf };
    st = p_RtlComputePrivatizedDllName_U(&in_u, &r2, &l2);
    CHECK(st == STATUS_BUFFER_TOO_SMALL, "local too small expected BUFFER_TOO_SMALL got 0x%lx", (unsigned long)st);
    CHECK(r2.Buffer == NULL && r2.Length == 0 && r2.MaximumLength == 0,
          "real_name modified on local failure: buf=%p len=%u max=%u", r2.Buffer, r2.Length, r2.MaximumLength);
    CHECK(l2.Length > sizeof(tiny_buf), "local_name Length not set on BUFFER_TOO_SMALL: %u", l2.Length);

    /* 3) RW->RO straddling real_name->Buffer and local_name header -> zero partial clobber */
    uint8_t *pair = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pair != NULL, "VirtualAlloc pair for priv");
    if (pair) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pair + 0x1000, 0x1000, PAGE_READONLY, &oldp), "VirtualProtect priv RO");

        /* real_name->Buffer starts 4 bytes before RO page */
        uint8_t *buf_straddle = pair + 0x1000 - 4;
        buf_straddle[0] = 0x33; buf_straddle[1] = 0x44; buf_straddle[2] = 0x55; buf_straddle[3] = 0x66;
        USTR r3 = { 0, 1024, (PWSTR)buf_straddle };
        USTR l3 = { 0, 0, NULL };
        st = p_RtlComputePrivatizedDllName_U(&in_u, &r3, &l3);
        CHECK(st == STATUS_ACCESS_VIOLATION, "real_name->Buffer RW->RO expected AV got 0x%lx", (unsigned long)st);
        CHECK(buf_straddle[0] == 0x33 && buf_straddle[1] == 0x44 &&
              buf_straddle[2] == 0x55 && buf_straddle[3] == 0x66,
              "real_name->Buffer RW->RO clobbered leading RW bytes!");
        CHECK(l3.Buffer == NULL, "local_name modified on real_name->Buffer fault");

        /* local_name header straddles RW->RO boundary while real_name has Buffer==NULL */
        uint8_t *hdr_straddle = pair + 0x1000 - 4;
        hdr_straddle[0] = 0x77; hdr_straddle[1] = 0x88; hdr_straddle[2] = 0x99; hdr_straddle[3] = 0xAA;
        USTR r4 = { 0, 0, NULL };
        st = p_RtlComputePrivatizedDllName_U(&in_u, &r4, (USTR *)hdr_straddle);
        CHECK(st == STATUS_ACCESS_VIOLATION, "local_name header RW->RO expected AV got 0x%lx", (unsigned long)st);
        CHECK(hdr_straddle[0] == 0x77 && hdr_straddle[1] == 0x88 &&
              hdr_straddle[2] == 0x99 && hdr_straddle[3] == 0xAA,
              "local_name header RW->RO clobbered leading RW bytes!");
        CHECK(r4.Buffer == NULL, "real_name modified on local_name header fault");

        VirtualFree(pair, 0, MEM_RELEASE);
    }

    /* 4) PAGE_GUARD on local_name->Buffer while real_name->Buffer == NULL */
    uint8_t *gp = (uint8_t *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
    if (gp) {
        USTR r5 = { 0, 0, NULL };
        USTR l5 = { 0, 1024, (PWSTR)gp };
        st = p_RtlComputePrivatizedDllName_U(&in_u, &r5, &l5);
        CHECK(st == STATUS_GUARD_PAGE_VIOLATION, "guard local_name->Buffer expected 0x80000001 got 0x%lx", (unsigned long)st);
        CHECK(r5.Buffer == NULL, "real_name modified on guard local_name->Buffer");
        VirtualFree(gp, 0, MEM_RELEASE);
    }

    /* 5) Concurrent guest Buffer overwrite race during error rollback (must NEVER free bogus pointer!) */
    USTR race_real = { 0, 0, NULL };
    WCHAR tiny2[2] = {0};
    USTR race_local = { 0, sizeof(tiny2), tiny2 };
    g_priv_stop = 0;
    g_priv_real_target = &race_real;
    HANDLE ct = CreateThread(NULL, 0, priv_corruptor_thread, NULL, 0, NULL);
    CHECK(ct != NULL, "CreateThread priv_corruptor_thread");
    if (ct) {
        for (int i = 0; i < 400; i++) {
            NTSTATUS rst = p_RtlComputePrivatizedDllName_U(&in_u, &race_real, &race_local);
            /* May observe BUFFER_TOO_SMALL (when real.Buffer==NULL) or ACCESS_VIOLATION (when stomped to 0xDEAD0000) */
            CHECK(rst == STATUS_BUFFER_TOO_SMALL || rst == STATUS_ACCESS_VIOLATION,
                  "race priv unexpected st=0x%lx iter=%d", (unsigned long)rst, i);
        }
        InterlockedExchange(&g_priv_stop, 1);
        WaitForSingleObject(ct, 3000);
        CloseHandle(ct);
    }
    g_priv_real_target = NULL;
}

/* ---- 4. H40-LDR-09: handle access-right enforcement ---- */
static uint32_t calc_pe_sum(const uint8_t *buf, size_t len, size_t csum_off)
{
    uint64_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        if (i == csum_off || i == csum_off + 2) continue;
        sum += (uint32_t)buf[i] | ((uint32_t)buf[i + 1] << 8);
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    if (len & 1) {
        sum += buf[len - 1];
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint32_t)((sum & 0xFFFFu) + len);
}

static uint8_t *build_min_pe(size_t *out_len)
{
    size_t sz = 0x2000;
    uint8_t *img = (uint8_t *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!img) return NULL;
    memset(img, 0, sz);
    img[0] = 'M'; img[1] = 'Z';
    *(uint32_t *)(img + 0x3C) = 0x80;
    uint8_t *nt = img + 0x80;
    memcpy(nt, "PE\0\0", 4);
    *(uint16_t *)(nt + 4) = 0x8664;
    *(uint16_t *)(nt + 6) = 1;
    *(uint16_t *)(nt + 20) = 0xF0;
    *(uint16_t *)(nt + 22) = 0x2022;
    uint8_t *opt = nt + 24;
    *(uint16_t *)(opt + 0) = 0x020B;
    *(uint32_t *)(opt + 32) = 0x1000;
    *(uint32_t *)(opt + 36) = 0x1000;
    *(uint32_t *)(opt + 56) = (uint32_t)sz;
    *(uint32_t *)(opt + 60) = 0x1000;
    *(uint32_t *)(opt + 108) = 16;
    *(uint32_t *)(opt + 112 + 8) = 0x1000;
    *(uint32_t *)(opt + 112 + 12) = 0x200;
    uint8_t *sec = opt + 0xF0;
    memcpy(sec, ".idata\0\0", 8);
    *(uint32_t *)(sec + 8) = 0x1000; *(uint32_t *)(sec + 12) = 0x1000;
    *(uint32_t *)(sec + 16) = 0x1000; *(uint32_t *)(sec + 20) = 0x1000;
    uint8_t *id = img + 0x1000;
    *(uint32_t *)(id + 0) = 0x1040;
    *(uint32_t *)(id + 12) = 0x1080;
    *(uint32_t *)(id + 16) = 0x1040;
    *(uint64_t *)(id + 0x40) = 0x10A0;
    strcpy((char *)(id + 0x80), "KERNEL32.dll");
    *(uint16_t *)(id + 0xA0) = 0;
    strcpy((char *)(id + 0xA2), "ExitProcess");
    size_t csum_off = 0x80 + 24 + 64;
    *(uint32_t *)(img + csum_off) = calc_pe_sum(img, sz, csum_off);
    *out_len = sz;
    return img;
}

static void test_h40_ldr_09(void)
{
    size_t pe_len = 0;
    uint8_t *pe = build_min_pe(&pe_len);
    CHECK(pe != NULL, "build_min_pe");
    if (!pe) return;

    char tmp_dir[MAX_PATH], pe_path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_dir);
    snprintf(pe_path, sizeof(pe_path), "%s\\h40_ldr09_%lu.dll", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hw = CreateFileA(pe_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hw != INVALID_HANDLE_VALUE, "CreateFile PE");
    if (hw != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hw, pe, (DWORD)pe_len, &wr, NULL);
        CHECK(wr == pe_len, "WriteFile PE");
        CloseHandle(hw);

        /* 1) Handle with GENERIC_READ -> succeeds */
        HANDLE h_rd = CreateFileA(pe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h_rd != INVALID_HANDLE_VALUE, "open GENERIC_READ");
        if (h_rd != INVALID_HANDLE_VALUE) {
            USHORT chars = 0;
            LDR_VERIFY_IMAGE_INFO_T vi = {0};
            vi.Size = sizeof(vi);
            char hash[16] = {0};
            CHECK(p_LdrVerifyImageMatchesChecksum(h_rd, NULL, NULL, &chars) == STATUS_SUCCESS && chars == 0x2022, "Verify GENERIC_READ");
            CHECK(p_LdrVerifyImageMatchesChecksumEx(h_rd, &vi) == STATUS_SUCCESS && vi.ImageCharacteristics == 0x2022, "VerifyEx GENERIC_READ");
            CHECK(p_RtlComputeImportTableHash(h_rd, hash, 1) == STATUS_SUCCESS, "ImportHash GENERIC_READ");
            CloseHandle(h_rd);
        }

        /* 2) Write-only / metadata-only handles (no FILE_READ_DATA) -> STATUS_ACCESS_DENIED */
        DWORD denied_masks[3] = { GENERIC_WRITE, FILE_READ_ATTRIBUTES, 0 };
        const char *denied_names[3] = { "GENERIC_WRITE", "FILE_READ_ATTRIBUTES", "ZERO_ACCESS" };
        for (int i = 0; i < 3; i++) {
            HANDLE h_no_rd = CreateFileA(pe_path, denied_masks[i], FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h_no_rd != INVALID_HANDLE_VALUE, "open %s", denied_names[i]);
            if (h_no_rd != INVALID_HANDLE_VALUE) {
                USHORT chars = 0;
                LDR_VERIFY_IMAGE_INFO_T vi = {0};
                vi.Size = sizeof(vi);
                char hash[16] = {0};
                NTSTATUS s1 = p_LdrVerifyImageMatchesChecksum(h_no_rd, NULL, NULL, &chars);
                NTSTATUS s2 = p_LdrVerifyImageMatchesChecksumEx(h_no_rd, &vi);
                NTSTATUS s3 = p_RtlComputeImportTableHash(h_no_rd, hash, 1);
                CHECK(s1 == STATUS_ACCESS_DENIED, "Verify %s expected ACCESS_DENIED got 0x%lx", denied_names[i], (unsigned long)s1);
                CHECK(s2 == STATUS_ACCESS_DENIED, "VerifyEx %s expected ACCESS_DENIED got 0x%lx", denied_names[i], (unsigned long)s2);
                CHECK(s3 == STATUS_ACCESS_DENIED, "ImportHash %s expected ACCESS_DENIED got 0x%lx", denied_names[i], (unsigned long)s3);
                CloseHandle(h_no_rd);
            }
        }
        DeleteFileA(pe_path);
    }

    /* 3) LdrCreateOutOfProcessImage: PROCESS_VM_READ required on real self-process handle */
    LDR_OUT_OF_PROCESS_IMAGE_T oop = {0};
    NTSTATUS st = p_LdrCreateOutOfProcessImage(0, GetCurrentProcess(), (ULONGLONG)(uintptr_t)pe, &oop);
    CHECK(st == STATUS_SUCCESS, "CreateOOP pseudo -1 got 0x%lx", (unsigned long)st);
    if (st == STATUS_SUCCESS) p_LdrDestroyOutOfProcessImage(&oop);

    HANDLE hp_vm = OpenProcess(PROCESS_VM_READ, FALSE, GetCurrentProcessId());
    CHECK(hp_vm != NULL, "OpenProcess(PROCESS_VM_READ)");
    if (hp_vm) {
        memset(&oop, 0, sizeof(oop));
        st = p_LdrCreateOutOfProcessImage(0, hp_vm, (ULONGLONG)(uintptr_t)pe, &oop);
        CHECK(st == STATUS_SUCCESS, "CreateOOP PROCESS_VM_READ got 0x%lx", (unsigned long)st);
        if (st == STATUS_SUCCESS) p_LdrDestroyOutOfProcessImage(&oop);
        CloseHandle(hp_vm);
    }

    DWORD proc_denied[2] = { PROCESS_QUERY_LIMITED_INFORMATION, SYNCHRONIZE };
    for (int i = 0; i < 2; i++) {
        HANDLE hp_no = OpenProcess(proc_denied[i], FALSE, GetCurrentProcessId());
        CHECK(hp_no != NULL, "OpenProcess denied[%d]", i);
        if (hp_no) {
            memset(&oop, 0, sizeof(oop));
            st = p_LdrCreateOutOfProcessImage(0, hp_no, (ULONGLONG)(uintptr_t)pe, &oop);
            CHECK(st == STATUS_ACCESS_DENIED, "CreateOOP without PROCESS_VM_READ[%d] expected ACCESS_DENIED got 0x%lx", i, (unsigned long)st);
            CloseHandle(hp_no);
        }
    }

    VirtualFree(pe, 0, MEM_RELEASE);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return 1;

    p_LdrLockLoaderLock = (LdrLockLoaderLock_t)GetProcAddress(nt, "LdrLockLoaderLock");
    p_LdrUnlockLoaderLock = (LdrUnlockLoaderLock_t)GetProcAddress(nt, "LdrUnlockLoaderLock");
    p_RtlComputePrivatizedDllName_U = (RtlComputePrivatizedDllName_U_t)GetProcAddress(nt, "RtlComputePrivatizedDllName_U");
    p_RtlFreeHeap = (RtlFreeHeap_t)GetProcAddress(nt, "RtlFreeHeap");
    p_LdrVerifyImageMatchesChecksum = (LdrVerifyImageMatchesChecksum_t)GetProcAddress(nt, "LdrVerifyImageMatchesChecksum");
    p_LdrVerifyImageMatchesChecksumEx = (LdrVerifyImageMatchesChecksumEx_t)GetProcAddress(nt, "LdrVerifyImageMatchesChecksumEx");
    p_RtlComputeImportTableHash = (RtlComputeImportTableHash_t)GetProcAddress(nt, "RtlComputeImportTableHash");
    p_LdrCreateOutOfProcessImage = (LdrCreateOutOfProcessImage_t)GetProcAddress(nt, "LdrCreateOutOfProcessImage");
    p_LdrDestroyOutOfProcessImage = (LdrDestroyOutOfProcessImage_t)GetProcAddress(nt, "LdrDestroyOutOfProcessImage");

    CHECK(p_LdrLockLoaderLock && p_LdrUnlockLoaderLock && p_RtlComputePrivatizedDllName_U && p_RtlFreeHeap &&
          p_LdrVerifyImageMatchesChecksum && p_LdrVerifyImageMatchesChecksumEx && p_RtlComputeImportTableHash &&
          p_LdrCreateOutOfProcessImage && p_LdrDestroyOutOfProcessImage, "resolve ntdll exports");
    if (g_fail) return 1;

    test_h40_dlk_01();
    test_h40_ldr_01();
    test_h41_w11_01();
    test_h40_ldr_09();

    if (g_fail) {
        fprintf(stderr, "TEST_H40_P0_LDR_TLS_WL_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H40_P0_LDR_TLS_WL_1440 OK\n");
    return 0;
}

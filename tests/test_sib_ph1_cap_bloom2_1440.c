/*
 * Regression test for:
 *  - SIB-PH1-CAP-02 (remaining 3 files): CountingBloom migration in
 *    src/sync.cpp (g_cs_sem_shards), src/pipe.cpp (g_anon_sz_shards),
 *    and src/ntdll_vm.cpp (known_secs_bloom, image_views_meta_bloom).
 *  - SIB-PH1-ALC-07: shared epoll xpw reactor for cross-process named-pipe
 *    oversized/deferred writes (multi-burst FIFO, concurrent multi-pipe,
 *    CancelIoEx on Phase-1a & Phase-2, peer disconnect, long message mode).
 *  - PH1-ABI-10 (VM): NtMapViewOfSection / NtUnmapViewOfSection(Ex)
 *    TT_NOSP + WINAPI inner helpers (functionality + XMM6-15 preservation).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } USTR;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJ_ATTR;

typedef NTSTATUS (WINAPI *pNtCreateSection)(HANDLE *, ACCESS_MASK, OBJ_ATTR *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *pNtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtUnmapViewOfSection)(HANDLE, PVOID);
typedef NTSTATUS (WINAPI *pNtUnmapViewOfSectionEx)(HANDLE, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pNtAreMappedFilesTheSame)(PVOID, PVOID);
typedef NTSTATUS (WINAPI *pNtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef PVOID (WINAPI *pVirtualAlloc2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, void *, ULONG);

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm_val;
static __attribute__((noinline)) int xmm_verify_call(void *fn, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t *ret_out)
{
    xmm_val pat[10], out[10], saved[10];
    for (int i = 0; i < 10; i++) {
        pat[i].lo = 0x1122334455667700ULL + (uint64_t)i;
        pat[i].hi = 0xAABBCCDDEEFF0000ULL + (uint64_t)(i * 17);
    }
    uintptr_t args[4] = { (uintptr_t)fn, a1, a2, a3 };
    uintptr_t r = 0;
    __asm__ __volatile__(
        "movups %%xmm6,  0x00(%[sv])\n\t"
        "movups %%xmm7,  0x10(%[sv])\n\t"
        "movups %%xmm8,  0x20(%[sv])\n\t"
        "movups %%xmm9,  0x30(%[sv])\n\t"
        "movups %%xmm10, 0x40(%[sv])\n\t"
        "movups %%xmm11, 0x50(%[sv])\n\t"
        "movups %%xmm12, 0x60(%[sv])\n\t"
        "movups %%xmm13, 0x70(%[sv])\n\t"
        "movups %%xmm14, 0x80(%[sv])\n\t"
        "movups %%xmm15, 0x90(%[sv])\n\t"
        "movups 0x00(%[pt]), %%xmm6\n\t"
        "movups 0x10(%[pt]), %%xmm7\n\t"
        "movups 0x20(%[pt]), %%xmm8\n\t"
        "movups 0x30(%[pt]), %%xmm9\n\t"
        "movups 0x40(%[pt]), %%xmm10\n\t"
        "movups 0x50(%[pt]), %%xmm11\n\t"
        "movups 0x60(%[pt]), %%xmm12\n\t"
        "movups 0x70(%[pt]), %%xmm13\n\t"
        "movups 0x80(%[pt]), %%xmm14\n\t"
        "movups 0x90(%[pt]), %%xmm15\n\t"
        "mov 0x08(%[ag]), %%rcx\n\t"
        "mov 0x10(%[ag]), %%rdx\n\t"
        "mov 0x18(%[ag]), %%r8\n\t"
        "mov 0x00(%[ag]), %%rax\n\t"
        "mov %%rsp, %%r12\n\t"
        "and $-16, %%rsp\n\t"
        "sub $32, %%rsp\n\t"
        "call *%%rax\n\t"
        "mov %%r12, %%rsp\n\t"
        "movups %%xmm6,  0x00(%[ou])\n\t"
        "movups %%xmm7,  0x10(%[ou])\n\t"
        "movups %%xmm8,  0x20(%[ou])\n\t"
        "movups %%xmm9,  0x30(%[ou])\n\t"
        "movups %%xmm10, 0x40(%[ou])\n\t"
        "movups %%xmm11, 0x50(%[ou])\n\t"
        "movups %%xmm12, 0x60(%[ou])\n\t"
        "movups %%xmm13, 0x70(%[ou])\n\t"
        "movups %%xmm14, 0x80(%[ou])\n\t"
        "movups %%xmm15, 0x90(%[ou])\n\t"
        "movups 0x00(%[sv]), %%xmm6\n\t"
        "movups 0x10(%[sv]), %%xmm7\n\t"
        "movups 0x20(%[sv]), %%xmm8\n\t"
        "movups 0x30(%[sv]), %%xmm9\n\t"
        "movups 0x40(%[sv]), %%xmm10\n\t"
        "movups 0x50(%[sv]), %%xmm11\n\t"
        "movups 0x60(%[sv]), %%xmm12\n\t"
        "movups 0x70(%[sv]), %%xmm13\n\t"
        "movups 0x80(%[sv]), %%xmm14\n\t"
        "movups 0x90(%[sv]), %%xmm15\n\t"
        : "=&a"(r)
        : [ag]"r"(args), [sv]"r"(saved), [pt]"r"(pat), [ou]"r"(out)
        : "rcx","rdx","r8","r9","r10","r11","r12","memory","cc"
    );
    if (ret_out) *ret_out = r;
    return memcmp(pat, out, sizeof(pat)) == 0;
}
#endif

/* ---- Test 1: sync.cpp g_cs_sem_shards CountingBloom churn ---- */
typedef struct {
    CRITICAL_SECTION *cs;
    HANDLE go_ev;
    HANDLE held_ev;
    HANDLE done_ev;
} cs_contend_arg;

static DWORD WINAPI cs_contender(void *arg)
{
    cs_contend_arg *a = (cs_contend_arg *)arg;
    WaitForSingleObject(a->go_ev, 5000);
    EnterCriticalSection(a->cs);
    LeaveCriticalSection(a->cs);
    SetEvent(a->done_ev);
    return 0;
}

static void test_sync_cs_bloom(void)
{
    enum { N_CS = 96, N_UNCONT = 256 };
    CRITICAL_SECTION *pool = (CRITICAL_SECTION *)calloc(N_CS, sizeof(CRITICAL_SECTION));
    CHECK(pool != NULL, "calloc cs pool");
    if (!pool) return;

    /* Force contention on a batch of CSs so g_cs_sem_shards populates entries,
     * then delete half, re-create on same addresses, and delete all. */
    HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE done_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < N_CS; i++) {
        InitializeCriticalSectionAndSpinCount(&pool[i], 0);
        if (i < 48) {
            EnterCriticalSection(&pool[i]);
            ResetEvent(go_ev);
            cs_contend_arg a = { &pool[i], go_ev, NULL, done_ev };
            HANDLE th = CreateThread(NULL, 65536, cs_contender, &a, 0, NULL);
            CHECK(th != NULL, "CreateThread cs_contender %d", i);
            SetEvent(go_ev);
            Sleep(1);
            LeaveCriticalSection(&pool[i]);
            if (th) {
                CHECK(WaitForSingleObject(done_ev, 5000) == WAIT_OBJECT_0, "cs contend done %d", i);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
        }
    }
    /* Delete even entries, then re-init & delete all, plus uncontended churn. */
    for (int i = 0; i < N_CS; i += 2)
        DeleteCriticalSection(&pool[i]);
    for (int i = 0; i < N_CS; i += 2) {
        InitializeCriticalSectionAndSpinCount(&pool[i], 0);
        EnterCriticalSection(&pool[i]);
        LeaveCriticalSection(&pool[i]);
    }
    for (int i = 0; i < N_CS; i++)
        DeleteCriticalSection(&pool[i]);

    CRITICAL_SECTION tmp;
    for (int i = 0; i < N_UNCONT; i++) {
        InitializeCriticalSection(&tmp);
        EnterCriticalSection(&tmp);
        LeaveCriticalSection(&tmp);
#ifdef __x86_64__
        if (i == 0) {
            CHECK(xmm_verify_call((void *)DeleteCriticalSection, (uintptr_t)&tmp, 0, 0, NULL),
                  "DeleteCriticalSection preserved XMM6-15");
            continue;
        }
#endif
        DeleteCriticalSection(&tmp);
    }
    CloseHandle(go_ev);
    CloseHandle(done_ev);
    free(pool);
}

/* ---- Test 2: pipe.cpp g_anon_sz_shards CountingBloom churn ---- */
static void test_pipe_anon_sz_bloom(void)
{
    enum { N_PIPES = 160 };
    HANDLE rd[N_PIPES], wr[N_PIPES];
    for (int i = 0; i < N_PIPES; i++) {
        rd[i] = wr[i] = NULL;
        DWORD sz = 8192u + (DWORD)(i % 16) * 1024u;
        BOOL ok = CreatePipe(&rd[i], &wr[i], NULL, sz);
        CHECK(ok && rd[i] && wr[i], "CreatePipe %d err=%lu", i, GetLastError());
    }
    /* Close first 150 pipes (> 32/shard threshold that used to latch ~0ull) while keeping 10 alive. */
    for (int i = 0; i < 150; i++) {
        if (rd[i]) CloseHandle(rd[i]);
        if (wr[i]) CloseHandle(wr[i]);
        rd[i] = wr[i] = NULL;
    }
    /* Verify remaining pipes still enforce PIPE_NOWAIT buffer size accurately. */
    for (int i = 150; i < N_PIPES; i++) {
        DWORD mode = PIPE_NOWAIT;
        CHECK(SetNamedPipeHandleState(wr[i], &mode, NULL, NULL), "SetNamedPipeHandleState anon %d", i);
        DWORD sz = 8192u + (DWORD)(i % 16) * 1024u;
        char *buf = (char *)malloc(sz + 1024);
        CHECK(buf != NULL, "malloc anon buf");
        if (buf) {
            memset(buf, 0x5A, sz + 1024);
            DWORD wrote = 0;
            /* Oversized write > sz in PIPE_NOWAIT succeeds with 0 bytes */
            CHECK(WriteFile(wr[i], buf, sz + 512, &wrote, NULL) && wrote == 0,
                  "anon PIPE_NOWAIT oversized wrote=%lu (sz=%lu)", wrote, sz);
            /* Fitting write <= sz succeeds with full bytes */
            CHECK(WriteFile(wr[i], buf, 4096, &wrote, NULL) && wrote == 4096,
                  "anon PIPE_NOWAIT fitting wrote=%lu", wrote);
            DWORD got = 0;
            CHECK(ReadFile(rd[i], buf, 4096, &got, NULL) && got == 4096,
                  "anon ReadFile got=%lu", got);
            free(buf);
        }
        CloseHandle(rd[i]);
        CloseHandle(wr[i]);
    }
}

/* ---- Test 3: ntdll_vm.cpp CountingBloom + PH1-ABI-10 NtMap/UnmapViewOfSection(Ex) ---- */
static void test_ntdll_vm_bloom_and_abi(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE kbase = GetModuleHandleA("kernelbase.dll");
    pNtCreateSection fnCreateSec = (pNtCreateSection)GetProcAddress(ntdll, "NtCreateSection");
    pNtMapViewOfSection fnMap = (pNtMapViewOfSection)GetProcAddress(ntdll, "NtMapViewOfSection");
    pNtUnmapViewOfSection fnUnmap = (pNtUnmapViewOfSection)GetProcAddress(ntdll, "NtUnmapViewOfSection");
    pNtUnmapViewOfSectionEx fnUnmapEx = (pNtUnmapViewOfSectionEx)GetProcAddress(ntdll, "NtUnmapViewOfSectionEx");
    pNtAreMappedFilesTheSame fnSame = (pNtAreMappedFilesTheSame)GetProcAddress(ntdll, "NtAreMappedFilesTheSame");
    pNtQueryVirtualMemory fnQvm = (pNtQueryVirtualMemory)GetProcAddress(ntdll, "NtQueryVirtualMemory");
    pVirtualAlloc2 fnVA2 = kbase ? (pVirtualAlloc2)GetProcAddress(kbase, "VirtualAlloc2") : NULL;
    CHECK(fnCreateSec && fnMap && fnUnmap && fnUnmapEx && fnSame && fnQvm, "resolve ntdll vm exports");
    if (!fnCreateSec || !fnMap || !fnUnmap || !fnUnmapEx || !fnSame || !fnQvm) return;

    /* Invalid flags on NtUnmapViewOfSectionEx must return STATUS_INVALID_PARAMETER (0xC000000D). */
    NTSTATUS bad_st = fnUnmapEx((HANDLE)(LONG_PTR)-1, NULL, 0x4u);
    CHECK(bad_st == (NTSTATUS)0xC000000Du, "NtUnmapViewOfSectionEx(flags=4) = %#lx", (unsigned long)bad_st);

    /* Open our own EXE file and map/unmap >100 SEC_IMAGE views to exceed old 64-bit bloom capacity. */
    WCHAR exe_path[MAX_PATH];
    DWORD plen = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    CHECK(plen > 0 && plen < MAX_PATH, "GetModuleFileNameW");
    HANDLE f = CreateFileW(exe_path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "open self exe err=%lu", GetLastError());
    if (f != INVALID_HANDLE_VALUE) {
        HANDLE sec = NULL;
        NTSTATUS st = fnCreateSec(&sec, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_IMAGE, f);
        CHECK(st == 0 && sec != NULL, "NtCreateSection(SEC_IMAGE) st=%#lx", (unsigned long)st);
        if (st == 0 && sec) {
            enum { N_VIEWS = 80 };
            PVOID views[N_VIEWS];
            memset(views, 0, sizeof(views));
            for (int i = 0; i < N_VIEWS; i++) {
                SIZE_T vsz = 0;
                st = fnMap(sec, (HANDLE)(LONG_PTR)-1, &views[i], 0, 0, NULL, &vsz, 2 /* ViewUnmap */, 0, PAGE_READONLY);
                CHECK((st == 0 || st == 0x40000003) && views[i] != NULL, "map image view %d st=%#lx", i, (unsigned long)st);
            }
            /* Verify metadata query & NtAreMappedFilesTheSame on first & last live views. */
            if (views[0] && views[N_VIEWS - 1]) {
                CHECK(fnSame(views[0], views[N_VIEWS - 1]) == 0, "NtAreMappedFilesTheSame on live image views");
                char qbuf[1024];
                SIZE_T ret_len = 0;
                NTSTATUS qst = fnQvm((HANDLE)(LONG_PTR)-1, views[N_VIEWS - 1], 2 /* MemoryMappedFilenameInformation */,
                                     qbuf, sizeof(qbuf), &ret_len);
                CHECK(qst == 0 && ret_len > sizeof(USTR), "MemoryMappedFilenameInformation qst=%#lx", (unsigned long)qst);
            }
            /* Unmap all views alternating NtUnmapViewOfSection and NtUnmapViewOfSectionEx(flags=0/1). */
            for (int i = 0; i < N_VIEWS; i++) {
                if (!views[i]) continue;
                NTSTATUS ust = 0;
#ifdef __x86_64__
                if (i == 0 || i == 1) {
                    uintptr_t rv = 0;
                    int ok_xmm = (i & 1)
                        ? xmm_verify_call((void *)fnUnmapEx, (uintptr_t)(LONG_PTR)-1, (uintptr_t)views[i], 0, &rv)
                        : xmm_verify_call((void *)fnUnmap, (uintptr_t)(LONG_PTR)-1, (uintptr_t)views[i], 0, &rv);
                    ust = (NTSTATUS)(uint32_t)rv;
                    CHECK(ok_xmm, "NtUnmapViewOfSection%s preserved XMM6-15", (i & 1) ? "Ex" : "");
                } else
#endif
                ust = (i & 1) ? fnUnmapEx((HANDLE)(LONG_PTR)-1, views[i], (i & 2) ? 1u : 0u)
                              : fnUnmap((HANDLE)(LONG_PTR)-1, views[i]);
                CHECK(ust == 0, "unmap image view %d ust=%#lx", i, (unsigned long)ust);
            }
            /* Unmapping already-unmapped view fails cleanly. */
            CHECK(fnUnmap((HANDLE)(LONG_PTR)-1, views[0]) != 0, "double unmap must fail");
            CloseHandle(sec);
        }
        CloseHandle(f);
    }

    /* Test NtMapViewOfSection XMM preservation + MEM_PRESERVE_PLACEHOLDER via NtUnmapViewOfSectionEx(flags=2). */
    LARGE_INTEGER sz_li;
    sz_li.QuadPart = 65536;
    HANDLE psec = NULL;
    NTSTATUS pst = fnCreateSec(&psec, SECTION_ALL_ACCESS, NULL, &sz_li, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(pst == 0 && psec != NULL, "NtCreateSection pagefile st=%#lx", (unsigned long)pst);
    if (pst == 0 && psec) {
        PVOID base = NULL;
        SIZE_T vsz = 65536;
        NTSTATUS mst = fnMap(psec, (HANDLE)(LONG_PTR)-1, &base, 0, 0, NULL, &vsz, 2, 0, PAGE_READWRITE);
        CHECK(mst == 0 && base != NULL && vsz == 65536, "NtMapViewOfSection pagefile mst=%#lx", (unsigned long)mst);
        if (base) {
            *(volatile DWORD *)base = 0x12345678u;
            CHECK(*(volatile DWORD *)base == 0x12345678u, "pagefile view rw");
            CHECK(fnUnmap((HANDLE)(LONG_PTR)-1, base) == 0, "NtUnmapViewOfSection pagefile");
        }
        if (fnVA2) {
            PVOID ph = fnVA2((HANDLE)(LONG_PTR)-1, NULL, 65536, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
            if (ph) {
                PVOID vb = ph;
                SIZE_T vs = 65536;
                NTSTATUS pm = fnMap(psec, (HANDLE)(LONG_PTR)-1, &vb, 0, 0, NULL, &vs, 2, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE);
                CHECK(pm == 0 && vb == ph, "map replace placeholder pm=%#lx", (unsigned long)pm);
                if (pm == 0) {
                    NTSTATUS pu = fnUnmapEx((HANDLE)(LONG_PTR)-1, ph, 2u /* MEM_PRESERVE_PLACEHOLDER */);
                    CHECK(pu == 0, "NtUnmapViewOfSectionEx(MEM_PRESERVE_PLACEHOLDER) pu=%#lx", (unsigned long)pu);
                    VirtualFree(ph, 0, MEM_RELEASE);
                } else {
                    VirtualFree(ph, 0, MEM_RELEASE);
                }
            }
        }
        CloseHandle(psec);
    }
}

/* ---- Test 4: SIB-PH1-ALC-07 cross-process named-pipe shared epoll xpw reactor ---- */
static BOOL read_exact(HANDLE h, void *buf, DWORD n)
{
    DWORD got = 0;
    while (got < n) {
        DWORD r = 0;
        if (!ReadFile(h, (char *)buf + got, n - got, &r, NULL) || r == 0) return FALSE;
        got += r;
    }
    return TRUE;
}

static int run_child(const char *mode, const char *base_name)
{
    char pname[128];
    if (strcmp(mode, "burst") == 0) {
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\%s_burst", base_name);
        HANDLE h = INVALID_HANDLE_VALUE;
        for (int tries = 0; tries < 200 && h == INVALID_HANDLE_VALUE; tries++) {
            h = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (h == INVALID_HANDLE_VALUE) Sleep(10);
        }
        if (h == INVALID_HANDLE_VALUE) return 10;
        /* Delay slightly so parent definitely queues sidecar + deferred writes before we drain. */
        Sleep(40);
        char *buf = (char *)malloc(20000);
        if (!buf) { CloseHandle(h); return 11; }
        for (int b = 0; b < 6; b++) {
            if (b > 0) Sleep(15); /* separate bursts so xpw_op completes and re-enters reactor */
            for (int w = 0; w < 4; w++) {
                DWORD sz = (w == 0) ? 16384u : 2048u;
                if (!read_exact(h, buf, sz)) { free(buf); CloseHandle(h); return 12 + b; }
                unsigned char expect = (unsigned char)(0x20 + b * 8 + w);
                for (DWORD k = 0; k < sz; k++) {
                    if ((unsigned char)buf[k] != expect) { free(buf); CloseHandle(h); return 40 + b; }
                }
            }
        }
        free(buf);
        CloseHandle(h);
        return 0;
    }
    if (strcmp(mode, "multi") == 0) {
        enum { N = 6 };
        HANDLE hs[N];
        for (int i = 0; i < N; i++) {
            snprintf(pname, sizeof(pname), "\\\\.\\pipe\\%s_m%d", base_name, i);
            hs[i] = INVALID_HANDLE_VALUE;
            for (int tries = 0; tries < 200 && hs[i] == INVALID_HANDLE_VALUE; tries++) {
                hs[i] = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
                if (hs[i] == INVALID_HANDLE_VALUE) Sleep(10);
            }
            if (hs[i] == INVALID_HANDLE_VALUE) return 20 + i;
        }
        Sleep(40);
        char *buf = (char *)malloc(16384);
        if (!buf) return 29;
        /* Read in REVERSE order to prove no head-of-line blocking across concurrent ops in reactor. */
        for (int i = N - 1; i >= 0; i--) {
            if (!read_exact(hs[i], buf, 16384)) { free(buf); return 30 + i; }
            if ((unsigned char)buf[0] != (unsigned char)(0xA0 + i) ||
                (unsigned char)buf[16383] != (unsigned char)(0xA0 + i)) { free(buf); return 40 + i; }
            if (!read_exact(hs[i], buf, 1024)) { free(buf); return 50 + i; }
            if ((unsigned char)buf[0] != (unsigned char)(0xB0 + i)) { free(buf); return 60 + i; }
        }
        for (int i = 0; i < N; i++) CloseHandle(hs[i]);
        free(buf);
        return 0;
    }
    if (strcmp(mode, "cancel") == 0) {
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\%s_cancel", base_name);
        HANDLE h = INVALID_HANDLE_VALUE;
        for (int tries = 0; tries < 200 && h == INVALID_HANDLE_VALUE; tries++) {
            h = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (h == INVALID_HANDLE_VALUE) Sleep(10);
        }
        if (h == INVALID_HANDLE_VALUE) return 70;
        /* Wait for parent to cancel its oversized+deferred writes, then read the follow-up sentinel write. */
        char sig_ev_name[128];
        snprintf(sig_ev_name, sizeof(sig_ev_name), "Global\\%s_cancel_go", base_name);
        HANDLE ev = NULL;
        for (int tries = 0; tries < 200 && !ev; tries++) {
            ev = OpenEventA(SYNCHRONIZE, FALSE, sig_ev_name);
            if (!ev) Sleep(10);
        }
        if (ev) {
            WaitForSingleObject(ev, 5000);
            CloseHandle(ev);
        }
        char buf[64] = {0};
        if (!read_exact(h, buf, 16)) { CloseHandle(h); return 71; }
        int ok = (memcmp(buf, "AFTER_CANCEL_OK!", 16) == 0);
        CloseHandle(h);
        return ok ? 0 : 72;
    }
    if (strcmp(mode, "disc") == 0) {
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\%s_disc", base_name);
        HANDLE h = INVALID_HANDLE_VALUE;
        for (int tries = 0; tries < 200 && h == INVALID_HANDLE_VALUE; tries++) {
            h = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (h == INVALID_HANDLE_VALUE) Sleep(10);
        }
        if (h == INVALID_HANDLE_VALUE) return 80;
        /* Let parent pend oversized + deferred writes, then abruptly close peer handle. */
        Sleep(80);
        CloseHandle(h);
        return 0;
    }
    if (strcmp(mode, "longmsg") == 0) {
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\%s_longmsg", base_name);
        HANDLE h = INVALID_HANDLE_VALUE;
        for (int tries = 0; tries < 200 && h == INVALID_HANDLE_VALUE; tries++) {
            h = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (h == INVALID_HANDLE_VALUE) Sleep(10);
        }
        if (h == INVALID_HANDLE_VALUE) return 90;
        DWORD mode_msg = PIPE_READMODE_MESSAGE;
        SetNamedPipeHandleState(h, &mode_msg, NULL, NULL);
        Sleep(40);
        /* First read 16 KiB oversized sidecar message, then 96 KiB deferred long_msg message. */
        char *buf = (char *)malloc(100000);
        if (!buf) { CloseHandle(h); return 91; }
        DWORD got = 0;
        if (!ReadFile(h, buf, 16384, &got, NULL) || got != 16384 || (unsigned char)buf[0] != 0xC1) {
            free(buf); CloseHandle(h); return 92;
        }
        got = 0;
        if (!ReadFile(h, buf, 98304, &got, NULL) || got != 98304 ||
            (unsigned char)buf[0] != 0xD2 || (unsigned char)buf[98303] != 0xD2) {
            free(buf); CloseHandle(h); return 93;
        }
        /* Follow-up short message queued right after long_msg in same xpw_q (regression: drain_m.sent reset). */
        got = 0;
        if (!ReadFile(h, buf, 64, &got, NULL) || got != 12 || memcmp(buf, "AFTER_LONG!!", 12) != 0) {
            free(buf); CloseHandle(h); return 94;
        }
        free(buf);
        CloseHandle(h);
        return 0;
    }
    if (strcmp(mode, "exit_pending") == 0) {
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\%s_exitpend", base_name);
        HANDLE h = INVALID_HANDLE_VALUE;
        for (int tries = 0; tries < 200 && h == INVALID_HANDLE_VALUE; tries++) {
            h = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
            if (h == INVALID_HANDLE_VALUE) Sleep(10);
        }
        if (h == INVALID_HANDLE_VALUE) return 95;
        char *big = (char *)malloc(16384);
        if (!big) { CloseHandle(h); return 96; }
        memset(big, 0xEE, 16384);
        OVERLAPPED ov1, ov2;
        memset(&ov1, 0, sizeof(ov1)); ov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        memset(&ov2, 0, sizeof(ov2)); ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD nw = 0;
        /* Pend an oversized sidecar write + deferred write in this child's xpw reactor, then exit immediately. */
        BOOL w1 = WriteFile(h, big, 16384, &nw, &ov1);
        if (w1 || GetLastError() != ERROR_IO_PENDING) { free(big); CloseHandle(h); return 97; }
        BOOL w2 = WriteFile(h, big, 1024, &nw, &ov2);
        if (w2 || GetLastError() != ERROR_IO_PENDING) { free(big); CloseHandle(h); return 98; }
        ExitProcess(0);
    }
    return 99;
}

static HANDLE spawn_child(const char *mode, const char *base_name)
{
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child %s %s", exe, mode, base_name);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

static void test_xpw_reactor_xproc(void)
{
    char base_name[64];
    snprintf(base_name, sizeof(base_name), "tt_xpw_1440_%lu", GetCurrentProcessId());
    char pname[128];

    /* 4a: Multi-burst oversized + deferred FIFO writes across processes. */
    {
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\%s_burst", base_name);
        HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                      1, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe burst err=%lu", GetLastError());
        HANDLE ch = spawn_child("burst", base_name);
        CHECK(ch != NULL, "spawn burst child");
        OVERLAPPED cov;
        memset(&cov, 0, sizeof(cov));
        cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL cr = ConnectNamedPipe(srv, &cov);
        if (!cr && GetLastError() == ERROR_IO_PENDING) {
            CHECK(WaitForSingleObject(cov.hEvent, 5000) == WAIT_OBJECT_0, "connect burst");
        }
        CloseHandle(cov.hEvent);

        char *wbuf[4];
        for (int w = 0; w < 4; w++) wbuf[w] = (char *)malloc(16384);
        for (int b = 0; b < 6; b++) {
            OVERLAPPED ov[4];
            for (int w = 0; w < 4; w++) {
                memset(&ov[w], 0, sizeof(ov[w]));
                ov[w].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                DWORD sz = (w == 0) ? 16384u : 2048u;
                memset(wbuf[w], (unsigned char)(0x20 + b * 8 + w), sz);
                DWORD nw = 0;
                BOOL ok = WriteFile(srv, wbuf[w], sz, &nw, &ov[w]);
                CHECK(ok || GetLastError() == ERROR_IO_PENDING, "burst %d write %d err=%lu", b, w, GetLastError());
            }
            for (int w = 0; w < 4; w++) {
                DWORD sz = (w == 0) ? 16384u : 2048u;
                DWORD done = 0;
                CHECK(WaitForSingleObject(ov[w].hEvent, 5000) == WAIT_OBJECT_0, "burst %d wait %d", b, w);
                CHECK(GetOverlappedResult(srv, &ov[w], &done, FALSE) && done == sz,
                      "burst %d result %d done=%lu expect=%lu err=%lu", b, w, done, sz, GetLastError());
                CloseHandle(ov[w].hEvent);
            }
        }
        for (int w = 0; w < 4; w++) free(wbuf[w]);
        if (ch) {
            CHECK(WaitForSingleObject(ch, 5000) == WAIT_OBJECT_0, "burst child exit");
            DWORD code = 999;
            GetExitCodeProcess(ch, &code);
            CHECK(code == 0, "burst child code=%lu", code);
            CloseHandle(ch);
        }
        CloseHandle(srv);
    }

    /* 4b: 6 concurrent pending cross-process pipes read in reverse order (proves shared epoll multiplexing). */
    {
        enum { N = 6 };
        HANDLE srvs[N];
        OVERLAPPED covs[N];
        for (int i = 0; i < N; i++) {
            snprintf(pname, sizeof(pname), "\\\\.\\pipe\\%s_m%d", base_name, i);
            srvs[i] = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                       PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                       1, 4096, 4096, 0, NULL);
            CHECK(srvs[i] != INVALID_HANDLE_VALUE, "CreateNamedPipe m%d", i);
            memset(&covs[i], 0, sizeof(covs[i]));
            covs[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            ConnectNamedPipe(srvs[i], &covs[i]);
        }
        HANDLE ch = spawn_child("multi", base_name);
        CHECK(ch != NULL, "spawn multi child");
        for (int i = 0; i < N; i++) {
            CHECK(WaitForSingleObject(covs[i].hEvent, 5000) == WAIT_OBJECT_0, "connect m%d", i);
            CloseHandle(covs[i].hEvent);
        }
        OVERLAPPED ov1[N], ov2[N];
        char *b1[N], *b2[N];
        for (int i = 0; i < N; i++) {
            b1[i] = (char *)malloc(16384);
            b2[i] = (char *)malloc(1024);
            memset(b1[i], (unsigned char)(0xA0 + i), 16384);
            memset(b2[i], (unsigned char)(0xB0 + i), 1024);
            memset(&ov1[i], 0, sizeof(ov1[i]));
            memset(&ov2[i], 0, sizeof(ov2[i]));
            ov1[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            ov2[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            DWORD nw = 0;
            BOOL r1 = WriteFile(srvs[i], b1[i], 16384, &nw, &ov1[i]);
            CHECK(r1 || GetLastError() == ERROR_IO_PENDING, "multi m%d w1 err=%lu", i, GetLastError());
            BOOL r2 = WriteFile(srvs[i], b2[i], 1024, &nw, &ov2[i]);
            CHECK(r2 || GetLastError() == ERROR_IO_PENDING, "multi m%d w2 err=%lu", i, GetLastError());
        }
        for (int i = N - 1; i >= 0; i--) {
            DWORD done = 0;
            CHECK(WaitForSingleObject(ov1[i].hEvent, 5000) == WAIT_OBJECT_0, "multi m%d wait1", i);
            CHECK(GetOverlappedResult(srvs[i], &ov1[i], &done, FALSE) && done == 16384, "multi m%d res1=%lu", i, done);
            CHECK(WaitForSingleObject(ov2[i].hEvent, 5000) == WAIT_OBJECT_0, "multi m%d wait2", i);
            CHECK(GetOverlappedResult(srvs[i], &ov2[i], &done, FALSE) && done == 1024, "multi m%d res2=%lu", i, done);
            CloseHandle(ov1[i].hEvent);
            CloseHandle(ov2[i].hEvent);
            free(b1[i]);
            free(b2[i]);
            CloseHandle(srvs[i]);
        }
        if (ch) {
            CHECK(WaitForSingleObject(ch, 5000) == WAIT_OBJECT_0, "multi child exit");
            DWORD code = 999;
            GetExitCodeProcess(ch, &code);
            CHECK(code == 0, "multi child code=%lu", code);
            CloseHandle(ch);
        }
    }

    /* 4c: CancelIoEx on both active Phase-1a sidecar write and queued Phase-2 deferred write. */
    {
        char ev_name[128];
        snprintf(ev_name, sizeof(ev_name), "Global\\%s_cancel_go", base_name);
        HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\%s_cancel", base_name);
        HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                      1, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe cancel");
        HANDLE ch = spawn_child("cancel", base_name);
        CHECK(ch != NULL, "spawn cancel child");
        OVERLAPPED cov;
        memset(&cov, 0, sizeof(cov));
        cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (!ConnectNamedPipe(srv, &cov) && GetLastError() == ERROR_IO_PENDING)
            CHECK(WaitForSingleObject(cov.hEvent, 5000) == WAIT_OBJECT_0, "connect cancel");
        CloseHandle(cov.hEvent);

        char *big = (char *)malloc(16384);
        memset(big, 0x77, 16384);
        OVERLAPPED ov1, ov2, ov3;
        memset(&ov1, 0, sizeof(ov1)); ov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        memset(&ov2, 0, sizeof(ov2)); ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD nw = 0;
        BOOL w1 = WriteFile(srv, big, 16384, &nw, &ov1);
        CHECK(!w1 && GetLastError() == ERROR_IO_PENDING, "cancel w1 pending err=%lu", GetLastError());
        BOOL w2 = WriteFile(srv, big, 1024, &nw, &ov2);
        CHECK(!w2 && GetLastError() == ERROR_IO_PENDING, "cancel w2 pending err=%lu", GetLastError());
        /* Cancel queued deferred write first, then active sidecar write. */
        CHECK(CancelIoEx(srv, &ov2), "CancelIoEx ov2 err=%lu", GetLastError());
        DWORD done = 999;
        CHECK(!GetOverlappedResult(srv, &ov2, &done, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED,
              "ov2 aborted err=%lu", GetLastError());
        CHECK(CancelIoEx(srv, &ov1), "CancelIoEx ov1 err=%lu", GetLastError());
        CHECK(!GetOverlappedResult(srv, &ov1, &done, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED,
              "ov1 aborted err=%lu", GetLastError());
        CloseHandle(ov1.hEvent);
        CloseHandle(ov2.hEvent);
        free(big);

        /* Follow-up write must still succeed cleanly after cancellations. */
        memset(&ov3, 0, sizeof(ov3)); ov3.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        const char msg[16] = "AFTER_CANCEL_OK!";
        BOOL w3 = WriteFile(srv, msg, 16, &nw, &ov3);
        SetEvent(go_ev);
        if (!w3 && GetLastError() == ERROR_IO_PENDING) {
            CHECK(WaitForSingleObject(ov3.hEvent, 5000) == WAIT_OBJECT_0, "w3 wait");
            CHECK(GetOverlappedResult(srv, &ov3, &nw, FALSE) && nw == 16, "w3 result nw=%lu", nw);
        } else {
            CHECK(w3 && nw == 16, "w3 sync nw=%lu err=%lu", nw, GetLastError());
        }
        CloseHandle(ov3.hEvent);
        if (ch) {
            CHECK(WaitForSingleObject(ch, 5000) == WAIT_OBJECT_0, "cancel child exit");
            DWORD code = 999;
            GetExitCodeProcess(ch, &code);
            CHECK(code == 0, "cancel child code=%lu", code);
            CloseHandle(ch);
        }
        CloseHandle(go_ev);
        CloseHandle(srv);
    }

    /* 4d: Peer disconnect wakes pending sidecar + deferred writes with ERROR_BROKEN_PIPE. */
    {
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\%s_disc", base_name);
        HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                      1, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe disc");
        HANDLE ch = spawn_child("disc", base_name);
        CHECK(ch != NULL, "spawn disc child");
        OVERLAPPED cov;
        memset(&cov, 0, sizeof(cov)); cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (!ConnectNamedPipe(srv, &cov) && GetLastError() == ERROR_IO_PENDING)
            CHECK(WaitForSingleObject(cov.hEvent, 5000) == WAIT_OBJECT_0, "connect disc");
        CloseHandle(cov.hEvent);

        char *big = (char *)malloc(16384);
        memset(big, 0x55, 16384);
        OVERLAPPED ov1, ov2;
        memset(&ov1, 0, sizeof(ov1)); ov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        memset(&ov2, 0, sizeof(ov2)); ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD nw = 0;
        BOOL w1 = WriteFile(srv, big, 16384, &nw, &ov1);
        CHECK(!w1 && GetLastError() == ERROR_IO_PENDING, "disc w1 pending err=%lu", GetLastError());
        BOOL w2 = WriteFile(srv, big, 1024, &nw, &ov2);
        CHECK(!w2 && GetLastError() == ERROR_IO_PENDING, "disc w2 pending err=%lu", GetLastError());

        DWORD done = 0;
        CHECK(WaitForSingleObject(ov1.hEvent, 5000) == WAIT_OBJECT_0, "disc ov1 woke");
        CHECK(!GetOverlappedResult(srv, &ov1, &done, FALSE) && GetLastError() == ERROR_BROKEN_PIPE,
              "disc ov1 broken pipe err=%lu", GetLastError());
        CHECK(WaitForSingleObject(ov2.hEvent, 5000) == WAIT_OBJECT_0, "disc ov2 woke");
        CHECK(!GetOverlappedResult(srv, &ov2, &done, FALSE) && GetLastError() == ERROR_BROKEN_PIPE,
              "disc ov2 broken pipe err=%lu", GetLastError());
        CloseHandle(ov1.hEvent);
        CloseHandle(ov2.hEvent);
        free(big);
        if (ch) {
            WaitForSingleObject(ch, 5000);
            CloseHandle(ch);
        }
        CloseHandle(srv);
    }

    /* 4e: Message-mode deferred long_msg (96 KiB) queued behind oversized sidecar write. */
    {
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\%s_longmsg", base_name);
        HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                      1, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe longmsg");
        HANDLE ch = spawn_child("longmsg", base_name);
        CHECK(ch != NULL, "spawn longmsg child");
        OVERLAPPED cov;
        memset(&cov, 0, sizeof(cov)); cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (!ConnectNamedPipe(srv, &cov) && GetLastError() == ERROR_IO_PENDING)
            CHECK(WaitForSingleObject(cov.hEvent, 5000) == WAIT_OBJECT_0, "connect longmsg");
        CloseHandle(cov.hEvent);

        char *b1 = (char *)malloc(16384);
        char *b2 = (char *)malloc(98304);
        memset(b1, 0xC1, 16384);
        memset(b2, 0xD2, 98304);
        OVERLAPPED ov1, ov2, ov3;
        memset(&ov1, 0, sizeof(ov1)); ov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        memset(&ov2, 0, sizeof(ov2)); ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        memset(&ov3, 0, sizeof(ov3)); ov3.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD nw = 0;
        BOOL w1 = WriteFile(srv, b1, 16384, &nw, &ov1);
        CHECK(w1 || GetLastError() == ERROR_IO_PENDING, "longmsg w1 err=%lu", GetLastError());
        BOOL w2 = WriteFile(srv, b2, 98304, &nw, &ov2);
        CHECK(w2 || GetLastError() == ERROR_IO_PENDING, "longmsg w2 err=%lu", GetLastError());
        BOOL w3 = WriteFile(srv, "AFTER_LONG!!", 12, &nw, &ov3);
        CHECK(w3 || GetLastError() == ERROR_IO_PENDING, "longmsg w3 err=%lu", GetLastError());
        DWORD done = 0;
        CHECK(WaitForSingleObject(ov1.hEvent, 5000) == WAIT_OBJECT_0, "longmsg ov1 wait");
        CHECK(GetOverlappedResult(srv, &ov1, &done, FALSE) && done == 16384, "longmsg ov1 done=%lu", done);
        CHECK(WaitForSingleObject(ov2.hEvent, 5000) == WAIT_OBJECT_0, "longmsg ov2 wait");
        CHECK(GetOverlappedResult(srv, &ov2, &done, FALSE) && done == 98304, "longmsg ov2 done=%lu err=%lu", done, GetLastError());
        CHECK(WaitForSingleObject(ov3.hEvent, 5000) == WAIT_OBJECT_0, "longmsg ov3 wait");
        CHECK(GetOverlappedResult(srv, &ov3, &done, FALSE) && done == 12, "longmsg ov3 done=%lu err=%lu", done, GetLastError());
        CloseHandle(ov1.hEvent);
        CloseHandle(ov2.hEvent);
        CloseHandle(ov3.hEvent);
        free(b1);
        free(b2);
        if (ch) {
            CHECK(WaitForSingleObject(ch, 5000) == WAIT_OBJECT_0, "longmsg child exit");
            DWORD code = 999;
            GetExitCodeProcess(ch, &code);
            CHECK(code == 0, "longmsg child code=%lu", code);
            CloseHandle(ch);
        }
        CloseHandle(srv);
    }

    /* 4f: Clean child ExitProcess(0) while oversized + deferred xpw writes are pending in child's reactor. */
    {
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\%s_exitpend", base_name);
        HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                      1, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe exitpend");
        HANDLE ch = spawn_child("exit_pending", base_name);
        CHECK(ch != NULL, "spawn exit_pending child");
        OVERLAPPED cov;
        memset(&cov, 0, sizeof(cov)); cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (!ConnectNamedPipe(srv, &cov) && GetLastError() == ERROR_IO_PENDING)
            CHECK(WaitForSingleObject(cov.hEvent, 5000) == WAIT_OBJECT_0, "connect exitpend");
        CloseHandle(cov.hEvent);
        if (ch) {
            CHECK(WaitForSingleObject(ch, 5000) == WAIT_OBJECT_0, "exit_pending child exited cleanly");
            DWORD code = 999;
            GetExitCodeProcess(ch, &code);
            CHECK(code == 0, "exit_pending child code=%lu", code);
            CloseHandle(ch);
        }
        /* After writer process exits, server ReadFile must not hang and must see ERROR_BROKEN_PIPE. */
        char tmp[64];
        DWORD got = 0;
        OVERLAPPED rov;
        memset(&rov, 0, sizeof(rov)); rov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL rok = ReadFile(srv, tmp, sizeof(tmp), &got, &rov);
        DWORD rerr = rok ? 0 : GetLastError();
        if (!rok && rerr == ERROR_IO_PENDING) {
            CHECK(WaitForSingleObject(rov.hEvent, 5000) == WAIT_OBJECT_0, "exitpend server read woke");
            rok = GetOverlappedResult(srv, &rov, &got, FALSE);
            rerr = rok ? 0 : GetLastError();
        }
        CHECK(!rok && rerr == ERROR_BROKEN_PIPE, "exitpend server sees ERROR_BROKEN_PIPE rok=%d err=%lu", rok, rerr);
        CloseHandle(rov.hEvent);
        CloseHandle(srv);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "--child") == 0)
        return run_child(argv[2], argv[3]);

    test_sync_cs_bloom();
    test_pipe_anon_sz_bloom();
    test_ntdll_vm_bloom_and_abi();
    test_xpw_reactor_xproc();

    if (g_fails == 0) {
        printf("TEST_SIB_PH1_CAP_BLOOM2_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_SIB_PH1_CAP_BLOOM2_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}

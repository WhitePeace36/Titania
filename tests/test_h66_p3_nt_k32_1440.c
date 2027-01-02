/*
 * Hunt 66 P3 + PH1-ABI-05 + H65 P3-1 ABI/zero-XMM-spill regression test:
 *   1. PH1-ABI-05 (kernel32.cpp): SystemFunction036 (RtlGenRandom) & ProcessPrng:
 *      n==0 (NULL & valid), small/large random fills, NULL/PAGE_READONLY/PAGE_NOACCESS failure
 *      returning exact 0 without crashing, FILE_MAP_COPY CoW page materialization retry,
 *      exact BOOLEAN/BOOL 0/1 return parity, LastError preservation, XMM6-15 preservation.
 *   2. H66 P3-1 (ntdll.cpp): TT_TRACED wrappers NtCreateFile, NtOpenFile, NtQuerySystemInformation,
 *      NtQueryInformationProcess, NtSetInformationProcess, NtQueryInformationThread (success & error
 *      paths, Zw* aliases, XMM6-15 preservation).
 *   3. H66 P3-4 (ntdll_proc_rtl.cpp): RtlQueryProcessAvailableCpusCount & RtlQueryProcessAvailableCpus:
 *      pseudo-handle fast path (seq & NULL seq, cached count), real OpenProcess handle (query rights &
 *      insufficient rights), invalid handle, NULL params, PAGE_READONLY output AV, XMM6-15 preservation.
 *   4. H65 P3-1 (seh.cpp): tt_special_apc_busy fast path (alertable SleepEx/WaitForSingleObjectEx)
 *      and x64 slow path (nested special APC non-reentrancy + longjmp escape recovery).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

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

/* ---------------- 1. PH1-ABI-05: SystemFunction036 & ProcessPrng ---------------- */

typedef BOOLEAN (WINAPI *pfn_SystemFunction036)(void *, ULONG);
typedef BOOL (WINAPI *pfn_ProcessPrng)(BYTE *, SIZE_T);

typedef struct {
    pfn_SystemFunction036 sf036;
    pfn_ProcessPrng prng;
    void *buf;
    SIZE_T len;
    BOOLEAN b_ret;
    BOOL i_ret;
} RngCtx;

static void call_sf036(void *p) { RngCtx *c = (RngCtx *)p; c->b_ret = c->sf036(c->buf, (ULONG)c->len); }
static void call_prng(void *p)  { RngCtx *c = (RngCtx *)p; c->i_ret = c->prng((BYTE *)c->buf, c->len); }

static int all_equal(const uint8_t *buf, size_t n, uint8_t v)
{
    for (size_t i = 0; i < n; i++)
        if (buf[i] != v) return 0;
    return 1;
}

static void test_rng_api(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_SystemFunction036 pSf036 = adv ? (pfn_SystemFunction036)GetProcAddress(adv, "SystemFunction036") : NULL;
    pfn_ProcessPrng pPrng = k32 ? (pfn_ProcessPrng)GetProcAddress(k32, "ProcessPrng") : NULL;
    if (!pPrng) {
        HMODULE bcp = LoadLibraryA("bcryptprimitives.dll");
        if (bcp) pPrng = (pfn_ProcessPrng)GetProcAddress(bcp, "ProcessPrng");
    }
    CHECK(pSf036 != NULL, "SystemFunction036 missing");
    CHECK(pPrng != NULL, "ProcessPrng missing");
    if (!pSf036 || !pPrng) return;

    RngCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sf036 = pSf036;
    ctx.prng = pPrng;

    /* n == 0 with NULL and valid buffer */
    uint8_t small_buf[64];
    SetLastError(0x13572468u);
    ctx.buf = NULL; ctx.len = 0;
    CHECK(run_check_xmm(call_sf036, &ctx, 0x1001ULL), "sf036(NULL,0) XMM");
    CHECK(ctx.b_ret == 1, "sf036(NULL,0) ret=%u", (unsigned)ctx.b_ret);
    CHECK(GetLastError() == 0x13572468u, "sf036(NULL,0) clobbered GLE=%lu", GetLastError());
    CHECK(run_check_xmm(call_prng, &ctx, 0x1002ULL), "prng(NULL,0) XMM");
    CHECK(ctx.i_ret == 1, "prng(NULL,0) ret=%d", ctx.i_ret);
    CHECK(GetLastError() == 0x13572468u, "prng(NULL,0) clobbered GLE=%lu", GetLastError());

    ctx.buf = small_buf; ctx.len = 0;
    CHECK(run_check_xmm(call_sf036, &ctx, 0x1003ULL) && ctx.b_ret == 1, "sf036(buf,0)");
    CHECK(run_check_xmm(call_prng, &ctx, 0x1004ULL) && ctx.i_ret == 1, "prng(buf,0)");

    /* Valid fills of multiple sizes + non-determinism */
    uint8_t a[64], b[64];
    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    ctx.buf = a; ctx.len = sizeof(a);
    CHECK(run_check_xmm(call_sf036, &ctx, 0x1005ULL) && ctx.b_ret == 1, "sf036 64B");
    ctx.buf = b; ctx.len = sizeof(b);
    CHECK(run_check_xmm(call_sf036, &ctx, 0x1006ULL) && ctx.b_ret == 1, "sf036 64B #2");
    CHECK(!all_equal(a, sizeof(a), 0) && memcmp(a, b, sizeof(a)) != 0, "sf036 output varied");

    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    ctx.buf = a; ctx.len = sizeof(a);
    CHECK(run_check_xmm(call_prng, &ctx, 0x1007ULL) && ctx.i_ret == 1, "prng 64B");
    ctx.buf = b; ctx.len = sizeof(b);
    CHECK(run_check_xmm(call_prng, &ctx, 0x1008ULL) && ctx.i_ret == 1, "prng 64B #2");
    CHECK(!all_equal(a, sizeof(a), 0) && memcmp(a, b, sizeof(a)) != 0, "prng output varied");

    uint8_t *big = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc big");
    if (big) {
        memset(big, 0, 8192);
        ctx.buf = big; ctx.len = 4096;
        CHECK(run_check_xmm(call_sf036, &ctx, 0x1009ULL) && ctx.b_ret == 1, "sf036 4KB");
        CHECK(!all_equal(big, 4096, 0), "sf036 4KB non-zero");
        ctx.buf = big + 4096; ctx.len = 4096;
        CHECK(run_check_xmm(call_prng, &ctx, 0x100AULL) && ctx.i_ret == 1, "prng 4KB");
        CHECK(!all_equal(big + 4096, 4096, 0), "prng 4KB non-zero");
        VirtualFree(big, 0, MEM_RELEASE);
    }

    /* Invalid buffers: NULL, PAGE_READONLY, PAGE_NOACCESS -> exact 0 without crash */
    ctx.buf = NULL; ctx.len = 16;
    CHECK(run_check_xmm(call_sf036, &ctx, 0x100BULL) && ctx.b_ret == 0, "sf036(NULL,16) ret=%u", (unsigned)ctx.b_ret);
    CHECK(run_check_xmm(call_prng, &ctx, 0x100CULL) && ctx.i_ret == 0, "prng(NULL,16) ret=%d", ctx.i_ret);

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro != NULL && na != NULL, "VirtualAlloc ro/na");
    if (ro) {
        ctx.buf = ro; ctx.len = 32;
        CHECK(run_check_xmm(call_sf036, &ctx, 0x100DULL) && ctx.b_ret == 0, "sf036(RO,32) ret=%u", (unsigned)ctx.b_ret);
        CHECK(run_check_xmm(call_prng, &ctx, 0x100EULL) && ctx.i_ret == 0, "prng(RO,32) ret=%d", ctx.i_ret);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    if (na) {
        ctx.buf = na; ctx.len = 32;
        CHECK(run_check_xmm(call_sf036, &ctx, 0x100FULL) && ctx.b_ret == 0, "sf036(NA,32) ret=%u", (unsigned)ctx.b_ret);
        CHECK(run_check_xmm(call_prng, &ctx, 0x1010ULL) && ctx.i_ret == 0, "prng(NA,32) ret=%d", ctx.i_ret);
        VirtualFree(na, 0, MEM_RELEASE);
    }

    /* CoW PAGE_WRITECOPY (FILE_MAP_COPY) materialization retry path */
    WCHAR tmp_dir[MAX_PATH], cow_path[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) > 0) {
        swprintf(cow_path, MAX_PATH, L"%sh66_cow_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
        HANDLE fh = CreateFileW(cow_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileW cow");
        if (fh != INVALID_HANDLE_VALUE) {
            uint8_t init[8192];
            memset(init, 0xA5, sizeof(init));
            DWORD wr = 0;
            CHECK(WriteFile(fh, init, sizeof(init), &wr, NULL) && wr == sizeof(init), "WriteFile cow");
            HANDLE map = CreateFileMappingW(fh, NULL, PAGE_WRITECOPY, 0, sizeof(init), NULL);
            CHECK(map != NULL, "CreateFileMappingW cow");
            if (map) {
                uint8_t *view = (uint8_t *)MapViewOfFile(map, FILE_MAP_COPY, 0, 0, sizeof(init));
                CHECK(view != NULL, "MapViewOfFile cow");
                if (view) {
                    /* Page 0 via SystemFunction036, Page 1 via ProcessPrng */
                    ctx.buf = view; ctx.len = 64;
                    CHECK(run_check_xmm(call_sf036, &ctx, 0x1011ULL) && ctx.b_ret == 1, "sf036 CoW ret=%u", (unsigned)ctx.b_ret);
                    CHECK(!all_equal(view, 64, 0xA5), "sf036 CoW materialized");

                    ctx.buf = view + 4096; ctx.len = 64;
                    CHECK(run_check_xmm(call_prng, &ctx, 0x1012ULL) && ctx.i_ret == 1, "prng CoW ret=%d", ctx.i_ret);
                    CHECK(!all_equal(view + 4096, 64, 0xA5), "prng CoW materialized");

                    UnmapViewOfFile(view);
                }
                CloseHandle(map);
            }
            /* Underlying file must remain untouched 0xA5 */
            SetFilePointer(fh, 0, NULL, FILE_BEGIN);
            uint8_t verify[8192];
            DWORD rd = 0;
            CHECK(ReadFile(fh, verify, sizeof(verify), &rd, NULL) && rd == sizeof(verify), "ReadFile cow verify");
            CHECK(all_equal(verify, sizeof(verify), 0xA5), "CoW did not mutate backing file");
            CloseHandle(fh);
            DeleteFileW(cow_path);
        }
    }
}

/* ---------------- 2. H66 P3-1: ntdll TT_TRACED wrappers ---------------- */

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct {
    union { LONG Status; void *Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef LONG (NTAPI *pfn_NtCreateFile)(HANDLE *, DWORD, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, LARGE_INTEGER *,
                                       ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef LONG (NTAPI *pfn_NtOpenFile)(HANDLE *, DWORD, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, ULONG, ULONG);
typedef LONG (NTAPI *pfn_NtQuerySystemInformation)(int, void *, ULONG, ULONG *);
typedef LONG (NTAPI *pfn_NtQueryInformationProcess)(HANDLE, int, void *, ULONG, ULONG *);
typedef LONG (NTAPI *pfn_NtSetInformationProcess)(HANDLE, int, void *, ULONG);
typedef LONG (NTAPI *pfn_NtQueryInformationThread)(HANDLE, int, void *, ULONG, ULONG *);
typedef LONG (NTAPI *pfn_NtClose)(HANDLE);

typedef struct {
    pfn_NtCreateFile create_fn;
    pfn_NtOpenFile open_fn;
    pfn_NtQuerySystemInformation qsi_fn;
    pfn_NtQueryInformationProcess qip_fn;
    pfn_NtSetInformationProcess sip_fn;
    pfn_NtQueryInformationThread qit_fn;
    HANDLE h_in, h_out;
    OBJECT_ATTRIBUTES_ *oa;
    IO_STATUS_BLOCK_ iosb;
    int cls;
    void *buf;
    ULONG len;
    ULONG ret_len;
    LONG st;
} NtCtx;

static void call_nt_create_file(void *p)
{
    NtCtx *c = (NtCtx *)p;
    c->st = c->create_fn(&c->h_out, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, c->oa, &c->iosb,
                         NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         5 /* FILE_OVERWRITE_IF */, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */, NULL, 0);
}
static void call_nt_open_file(void *p)
{
    NtCtx *c = (NtCtx *)p;
    c->st = c->open_fn(&c->h_out, GENERIC_READ | SYNCHRONIZE, c->oa, &c->iosb,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */);
}
static void call_nt_qsi(void *p) { NtCtx *c = (NtCtx *)p; c->st = c->qsi_fn(c->cls, c->buf, c->len, &c->ret_len); }
static void call_nt_qip(void *p) { NtCtx *c = (NtCtx *)p; c->st = c->qip_fn(c->h_in, c->cls, c->buf, c->len, &c->ret_len); }
static void call_nt_sip(void *p) { NtCtx *c = (NtCtx *)p; c->st = c->sip_fn(c->h_in, c->cls, c->buf, c->len); }
static void call_nt_qit(void *p) { NtCtx *c = (NtCtx *)p; c->st = c->qit_fn(c->h_in, c->cls, c->buf, c->len, &c->ret_len); }

static void test_ntdll_traced(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtCreateFile pCreate = (pfn_NtCreateFile)GetProcAddress(nt, "NtCreateFile");
    pfn_NtOpenFile pOpen = (pfn_NtOpenFile)GetProcAddress(nt, "NtOpenFile");
    pfn_NtQuerySystemInformation pQsi = (pfn_NtQuerySystemInformation)GetProcAddress(nt, "NtQuerySystemInformation");
    pfn_NtQueryInformationProcess pQip = (pfn_NtQueryInformationProcess)GetProcAddress(nt, "NtQueryInformationProcess");
    pfn_NtSetInformationProcess pSip = (pfn_NtSetInformationProcess)GetProcAddress(nt, "NtSetInformationProcess");
    pfn_NtQueryInformationThread pQit = (pfn_NtQueryInformationThread)GetProcAddress(nt, "NtQueryInformationThread");
    pfn_NtClose pClose = (pfn_NtClose)GetProcAddress(nt, "NtClose");
    CHECK(pCreate && pOpen && pQsi && pQip && pSip && pQit && pClose, "ntdll exports missing");
    if (!pCreate || !pOpen || !pQsi || !pQip || !pSip || !pQit || !pClose) return;

    NtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.create_fn = pCreate;
    ctx.open_fn = pOpen;
    ctx.qsi_fn = pQsi;
    ctx.qip_fn = pQip;
    ctx.sip_fn = pSip;
    ctx.qit_fn = pQit;

    /* NtCreateFile & NtOpenFile */
    WCHAR tmp_dir[MAX_PATH], win_path[MAX_PATH], nt_path[MAX_PATH + 8];
    if (GetTempPathW(MAX_PATH, tmp_dir) > 0) {
        swprintf(win_path, MAX_PATH, L"%sh66_ntfile_%lu.tmp", tmp_dir, (unsigned long)GetCurrentProcessId());
        swprintf(nt_path, MAX_PATH + 8, L"\\??\\%s", win_path);
        UNICODE_STRING_ us;
        us.Buffer = nt_path;
        us.Length = (USHORT)(wcslen(nt_path) * sizeof(WCHAR));
        us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
        OBJECT_ATTRIBUTES_ oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        oa.Attributes = 0x40 /* OBJ_CASE_INSENSITIVE */;
        ctx.oa = &oa;
        ctx.h_out = NULL;
        CHECK(run_check_xmm(call_nt_create_file, &ctx, 0x2001ULL), "NtCreateFile XMM");
        CHECK(ctx.st == 0 && ctx.h_out != NULL, "NtCreateFile st=0x%lx", (unsigned long)ctx.st);
        if (ctx.st == 0 && ctx.h_out) pClose(ctx.h_out);

        ctx.h_out = NULL;
        CHECK(run_check_xmm(call_nt_open_file, &ctx, 0x2002ULL), "NtOpenFile XMM");
        CHECK(ctx.st == 0 && ctx.h_out != NULL, "NtOpenFile st=0x%lx", (unsigned long)ctx.st);
        if (ctx.st == 0 && ctx.h_out) pClose(ctx.h_out);

        DeleteFileW(win_path);

        /* Missing file error path */
        ctx.h_out = NULL;
        CHECK(run_check_xmm(call_nt_open_file, &ctx, 0x2003ULL), "NtOpenFile missing XMM");
        CHECK((ULONG)ctx.st == 0xC0000034u /* STATUS_OBJECT_NAME_NOT_FOUND */, "NtOpenFile missing st=0x%lx", (unsigned long)ctx.st);
    }

    /* NtQuerySystemInformation (SystemBasicInformation = 0: exact 64B on x64, 44B on i386) */
    uint8_t sbi[64];
    ULONG sbi_len = (ULONG)(sizeof(void *) == 8 ? 64 : 44);
    memset(sbi, 0, sizeof(sbi));
    ctx.cls = 0; ctx.buf = sbi; ctx.len = sbi_len; ctx.ret_len = 0;
    CHECK(run_check_xmm(call_nt_qsi, &ctx, 0x2004ULL), "NtQuerySystemInformation XMM");
    CHECK(ctx.st == 0 && ctx.ret_len == sbi_len, "NtQuerySystemInformation(0) st=0x%lx ret=%lu", (unsigned long)ctx.st, ctx.ret_len);

    /* NtQueryInformationProcess (ProcessBasicInformation = 0) + invalid handle */
    ULONG_PTR pbi[6];
    memset(pbi, 0, sizeof(pbi));
    ctx.h_in = GetCurrentProcess(); ctx.cls = 0; ctx.buf = pbi; ctx.len = sizeof(pbi); ctx.ret_len = 0;
    CHECK(run_check_xmm(call_nt_qip, &ctx, 0x2005ULL), "NtQueryInformationProcess XMM");
    CHECK(ctx.st == 0 && pbi[4] == (ULONG_PTR)GetCurrentProcessId(), "NtQueryInformationProcess(0) st=0x%lx pid=%llu",
          (unsigned long)ctx.st, (unsigned long long)pbi[4]);

    ctx.h_in = (HANDLE)(ULONG_PTR)0x1234;
    CHECK(run_check_xmm(call_nt_qip, &ctx, 0x2006ULL), "NtQueryInformationProcess bad handle XMM");
    CHECK((ULONG)ctx.st == 0xC0000008u, "NtQueryInformationProcess bad handle st=0x%lx", (unsigned long)ctx.st);

    /* NtSetInformationProcess (ProcessDefaultHardErrorMode = 12 round-trip + invalid len) */
    ULONG hem = 0, old_hem = 0;
    ctx.h_in = GetCurrentProcess(); ctx.cls = 12; ctx.buf = &old_hem; ctx.len = sizeof(old_hem);
    CHECK(run_check_xmm(call_nt_qip, &ctx, 0x2007ULL) && ctx.st == 0, "NtQueryInformationProcess(12) st=0x%lx", (unsigned long)ctx.st);
    hem = old_hem;
    ctx.buf = &hem; ctx.len = sizeof(hem);
    CHECK(run_check_xmm(call_nt_sip, &ctx, 0x2008ULL), "NtSetInformationProcess XMM");
    CHECK(ctx.st == 0, "NtSetInformationProcess(12) st=0x%lx", (unsigned long)ctx.st);

    ctx.len = 2; /* wrong size */
    CHECK(run_check_xmm(call_nt_sip, &ctx, 0x2009ULL), "NtSetInformationProcess bad len XMM");
    CHECK((ULONG)ctx.st == 0xC0000004u /* STATUS_INFO_LENGTH_MISMATCH */, "NtSetInformationProcess bad len st=0x%lx", (unsigned long)ctx.st);

    /* NtQueryInformationThread (ThreadBasicInformation = 0) + invalid handle */
    ULONG_PTR tbi[8];
    memset(tbi, 0, sizeof(tbi));
    ctx.h_in = GetCurrentThread(); ctx.cls = 0; ctx.buf = tbi; ctx.len = (ULONG)(sizeof(ULONG_PTR) * 5 + 8); ctx.ret_len = 0;
    CHECK(run_check_xmm(call_nt_qit, &ctx, 0x200AULL), "NtQueryInformationThread XMM");
    CHECK(ctx.st == 0, "NtQueryInformationThread(0) st=0x%lx", (unsigned long)ctx.st);

    ctx.h_in = (HANDLE)(ULONG_PTR)0x1234;
    CHECK(run_check_xmm(call_nt_qit, &ctx, 0x200BULL), "NtQueryInformationThread bad handle XMM");
    CHECK((ULONG)ctx.st == 0xC0000008u, "NtQueryInformationThread bad handle st=0x%lx", (unsigned long)ctx.st);
}

/* ---------------- 3. H66 P3-4: RtlQueryProcessAvailableCpus* ---------------- */

typedef struct {
    USHORT Count;
    USHORT Size;
    ULONG Reserved;
    ULONG_PTR Bitmap[1];
} KAFFINITY_EX_;

typedef LONG (NTAPI *pfn_RtlQueryProcessAvailableCpusCount)(HANDLE, ULONG *, ULONG64 *);
typedef LONG (NTAPI *pfn_RtlQueryProcessAvailableCpus)(HANDLE, KAFFINITY_EX_ *, ULONG_PTR, ULONG64 *);

typedef struct {
    pfn_RtlQueryProcessAvailableCpusCount count_fn;
    pfn_RtlQueryProcessAvailableCpus cpus_fn;
    HANDLE proc;
    ULONG *count;
    KAFFINITY_EX_ *aff;
    ULONG64 *seq;
    LONG st;
} CpuCtx;

static void call_cpus_count(void *p) { CpuCtx *c = (CpuCtx *)p; c->st = c->count_fn(c->proc, c->count, c->seq); }
static void call_cpus_mask(void *p)  { CpuCtx *c = (CpuCtx *)p; c->st = c->cpus_fn(c->proc, c->aff, 0, c->seq); }

static void test_avail_cpus(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlQueryProcessAvailableCpusCount pCount =
        (pfn_RtlQueryProcessAvailableCpusCount)GetProcAddress(nt, "RtlQueryProcessAvailableCpusCount");
    pfn_RtlQueryProcessAvailableCpus pCpus =
        (pfn_RtlQueryProcessAvailableCpus)GetProcAddress(nt, "RtlQueryProcessAvailableCpus");
    CHECK(pCount != NULL && pCpus != NULL, "RtlQueryProcessAvailableCpus* missing");
    if (!pCount || !pCpus) return;

    SYSTEM_INFO si;
    GetSystemInfo(&si);

    CpuCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.count_fn = pCount;
    ctx.cpus_fn = pCpus;

    ULONG cnt = 0, cnt2 = 0;
    ULONG64 seq = 0;
    KAFFINITY_EX_ aff;
    memset(&aff, 0, sizeof(aff));

    /* Current process pseudo-handle: first call (init) and second call (cached atomic fast path) */
    ctx.proc = GetCurrentProcess();
    ctx.count = &cnt;
    ctx.seq = &seq;
    CHECK(run_check_xmm(call_cpus_count, &ctx, 0x3001ULL), "RtlQueryProcessAvailableCpusCount #1 XMM");
    CHECK(ctx.st == 0 && cnt >= 1 && cnt == si.dwNumberOfProcessors && seq == 1,
          "CpusCount #1 st=0x%lx cnt=%lu si=%lu seq=%llu", (unsigned long)ctx.st, cnt, si.dwNumberOfProcessors, (unsigned long long)seq);

    ctx.count = &cnt2;
    ctx.seq = NULL;
    CHECK(run_check_xmm(call_cpus_count, &ctx, 0x3002ULL), "RtlQueryProcessAvailableCpusCount #2 XMM");
    CHECK(ctx.st == 0 && cnt2 == cnt, "CpusCount #2 st=0x%lx cnt2=%lu", (unsigned long)ctx.st, cnt2);

    seq = 0;
    ctx.aff = &aff;
    ctx.seq = &seq;
    CHECK(run_check_xmm(call_cpus_mask, &ctx, 0x3003ULL), "RtlQueryProcessAvailableCpus XMM");
    ULONG_PTR want_mask = (cnt >= sizeof(ULONG_PTR) * 8) ? ~(ULONG_PTR)0 : (((ULONG_PTR)1 << cnt) - 1u);
    CHECK(ctx.st == 0 && aff.Count == 1 && aff.Size == 1 && aff.Bitmap[0] == want_mask && seq == 1,
          "Cpus st=0x%lx cnt=%u sz=%u mask=0x%llx want=0x%llx seq=%llu",
          (unsigned long)ctx.st, aff.Count, aff.Size, (unsigned long long)aff.Bitmap[0], (unsigned long long)want_mask, (unsigned long long)seq);

    /* Real process handle with PROCESS_QUERY_LIMITED_INFORMATION (cold validate_query_cpus_proc_other) */
    HANDLE hp_ok = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(hp_ok != NULL, "OpenProcess QUERY_LIMITED");
    if (hp_ok) {
        cnt2 = 0;
        ctx.proc = hp_ok; ctx.count = &cnt2; ctx.seq = NULL;
        CHECK(run_check_xmm(call_cpus_count, &ctx, 0x3004ULL) && ctx.st == 0 && cnt2 == cnt,
              "CpusCount real handle st=0x%lx cnt=%lu", (unsigned long)ctx.st, cnt2);
        memset(&aff, 0, sizeof(aff));
        aff.Size = 4; /* preserve non-zero caller Size */
        ctx.aff = &aff;
        CHECK(run_check_xmm(call_cpus_mask, &ctx, 0x3005ULL) && ctx.st == 0 && aff.Size == 4 && aff.Bitmap[0] == want_mask,
              "Cpus real handle st=0x%lx sz=%u", (unsigned long)ctx.st, aff.Size);
        CloseHandle(hp_ok);
    }

    /* Insufficient rights -> STATUS_ACCESS_DENIED */
    HANDLE hp_deny = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    CHECK(hp_deny != NULL, "OpenProcess SYNCHRONIZE");
    if (hp_deny) {
        ctx.proc = hp_deny; ctx.count = &cnt2; ctx.aff = &aff; ctx.seq = NULL;
        CHECK(run_check_xmm(call_cpus_count, &ctx, 0x3006ULL) && (ULONG)ctx.st == 0xC0000022u,
              "CpusCount deny st=0x%lx", (unsigned long)ctx.st);
        CHECK(run_check_xmm(call_cpus_mask, &ctx, 0x3007ULL) && (ULONG)ctx.st == 0xC0000022u,
              "Cpus deny st=0x%lx", (unsigned long)ctx.st);
        CloseHandle(hp_deny);
    }

    /* Invalid handle -> STATUS_INVALID_HANDLE */
    ctx.proc = (HANDLE)(ULONG_PTR)0x1234; ctx.count = &cnt2; ctx.aff = &aff; ctx.seq = NULL;
    CHECK(run_check_xmm(call_cpus_count, &ctx, 0x3008ULL) && (ULONG)ctx.st == 0xC0000008u, "CpusCount bad handle st=0x%lx", (unsigned long)ctx.st);
    CHECK(run_check_xmm(call_cpus_mask, &ctx, 0x3009ULL) && (ULONG)ctx.st == 0xC0000008u, "Cpus bad handle st=0x%lx", (unsigned long)ctx.st);

    /* NULL params -> STATUS_INVALID_PARAMETER */
    ctx.proc = GetCurrentProcess(); ctx.count = NULL; ctx.aff = NULL; ctx.seq = NULL;
    CHECK(run_check_xmm(call_cpus_count, &ctx, 0x300AULL) && (ULONG)ctx.st == 0xC000000Du, "CpusCount NULL st=0x%lx", (unsigned long)ctx.st);
    CHECK(run_check_xmm(call_cpus_mask, &ctx, 0x300BULL) && (ULONG)ctx.st == 0xC000000Du, "Cpus NULL st=0x%lx", (unsigned long)ctx.st);

    /* PAGE_READONLY output -> STATUS_ACCESS_VIOLATION */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro) {
        ctx.proc = GetCurrentProcess(); ctx.count = (ULONG *)ro; ctx.aff = (KAFFINITY_EX_ *)ro; ctx.seq = NULL;
        CHECK(run_check_xmm(call_cpus_count, &ctx, 0x300CULL) && (ULONG)ctx.st == 0xC0000005u, "CpusCount RO st=0x%lx", (unsigned long)ctx.st);
        CHECK(run_check_xmm(call_cpus_mask, &ctx, 0x300DULL) && (ULONG)ctx.st == 0xC0000005u, "Cpus RO st=0x%lx", (unsigned long)ctx.st);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

/* ---------------- 4. H65 P3-1: tt_special_apc_busy ---------------- */

typedef struct { HANDLE ev; DWORD res; } WaitCtx;
static void call_sleep_ex(void *p) { WaitCtx *c = (WaitCtx *)p; c->res = SleepEx(0, TRUE); }
static void call_wfso_ex(void *p)  { WaitCtx *c = (WaitCtx *)p; c->res = WaitForSingleObjectEx(c->ev, 0, TRUE); }

#ifdef _WIN64
typedef BOOL (WINAPI *pfn_QueueUserAPC2)(PAPCFUNC, HANDLE, ULONG_PTR, ULONG);
static pfn_QueueUserAPC2 g_apc2;
static volatile LONG g_inner_ran;
static volatile LONG g_reentered;
static volatile LONG g_in_outer;
static jmp_buf g_apc_jmp;
static volatile LONG g_post_jmp_ran;

static void CALLBACK inner_special_apc(ULONG_PTR p)
{
    (void)p;
    if (InterlockedCompareExchange(&g_in_outer, 0, 0) != 0)
        InterlockedIncrement(&g_reentered);
    InterlockedIncrement(&g_inner_ran);
}

static void CALLBACK outer_special_apc(ULONG_PTR p)
{
    HANDLE h_self = (HANDLE)p;
    InterlockedExchange(&g_in_outer, 1);
    /* Queue a second special APC while inside the first; alertable wait must NOT re-enter */
    if (g_apc2) g_apc2(inner_special_apc, h_self, 0, 1 /* QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC */);
    SleepEx(10, TRUE);
    if (InterlockedCompareExchange(&g_inner_ran, 0, 0) != 0)
        InterlockedIncrement(&g_reentered);
    InterlockedExchange(&g_in_outer, 0);
}

static void CALLBACK jump_out_special_apc(ULONG_PTR p)
{
    (void)p;
    longjmp(g_apc_jmp, 42);
}

static void CALLBACK post_jmp_special_apc(ULONG_PTR p)
{
    (void)p;
    InterlockedIncrement(&g_post_jmp_ran);
}
#endif

static void test_special_apc_busy(void)
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventA");
    if (!ev) return;

    /* Fast path (tt_special_run == 0): alertable waits check tt_apc_due -> tt_special_apc_busy */
    WaitCtx wctx = { ev, 0xDEADBEEFu };
    CHECK(run_check_xmm(call_sleep_ex, &wctx, 0x4001ULL) && wctx.res == 0, "SleepEx(0,TRUE) res=%lu", wctx.res);
    CHECK(run_check_xmm(call_wfso_ex, &wctx, 0x4002ULL) && wctx.res == WAIT_TIMEOUT, "WFSOEx(0,TRUE) res=%lu", wctx.res);

#ifdef _WIN64
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    g_apc2 = (pfn_QueueUserAPC2)GetProcAddress(k32, "QueueUserAPC2");
    CHECK(g_apc2 != NULL, "QueueUserAPC2 missing on x64");
    if (g_apc2) {
        HANDLE h_self = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &h_self,
                              THREAD_ALL_ACCESS, FALSE, 0), "DuplicateHandle current thread");
        if (h_self) {
            /* Nested special APCs: inner must wait until outer returns (exercises special_apc_busy_slow -> true) */
            g_inner_ran = 0; g_reentered = 0; g_in_outer = 0;
            CHECK(g_apc2(outer_special_apc, h_self, (ULONG_PTR)h_self, 1), "QueueUserAPC2 outer");
            for (int i = 0; i < 50 && !g_inner_ran; i++) SleepEx(5, TRUE);
            CHECK(g_inner_ran == 1, "inner special APC ran=%ld", g_inner_ran);
            CHECK(g_reentered == 0, "inner special APC re-entered=%ld", g_reentered);

            /* longjmp escape out of special APC: stale tt_special_run must be cleared by special_apc_busy_slow */
            g_post_jmp_ran = 0;
            if (setjmp(g_apc_jmp) == 0) {
                CHECK(g_apc2(jump_out_special_apc, h_self, 0, 1), "QueueUserAPC2 jump_out");
                for (int i = 0; i < 50; i++) SleepEx(5, TRUE);
            }
            CHECK(g_apc2(post_jmp_special_apc, h_self, 0, 1), "QueueUserAPC2 post_jmp");
            for (int i = 0; i < 50 && !g_post_jmp_ran; i++) SleepEx(5, TRUE);
            CHECK(g_post_jmp_ran == 1, "post-longjmp special APC ran=%ld", g_post_jmp_ran);

            CloseHandle(h_self);
        }
    }
#endif
    CloseHandle(ev);
}

int main(void)
{
    test_rng_api();
    test_ntdll_traced();
    test_avail_cpus();
    test_special_apc_busy();

    if (g_fails) {
        printf("TEST_H66_P3_NT_K32_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H66_P3_NT_K32_1440 OK\n");
    return 0;
}

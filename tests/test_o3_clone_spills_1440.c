/*
 * Dual-arch regression test for -O3 SysV clone / missing-TT_NOSP / cold-helper
 * BB0 XMM6-15 spill elimination across core WINAPI exports:
 *   - ntdll: RtlCheckProcessParameters, RtlGetUmsCompletionListEvent,
 *            RtlReportException, RtlIsPartialPlaceholderFileHandle,
 *            RtlSetHeapInformation, NtQueryTimerResolution
 *   - kernel32: SetThreadStackGuarantee, InitializeProcThreadAttributeList,
 *               IsWow64GuestMachineSupported, GetMachineTypeAttributes,
 *               GetActiveProcessorCount, GetMaximumProcessorCount,
 *               HeapSetInformation
 *   - user32: SetUserObjectInformationW, SetUserObjectInformationA,
 *             PackTouchHitTestingProximityEvaluation
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
    } \
} while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS              ((NTSTATUS)0x00000000L)
#define ST_UNSUCCESSFUL         ((NTSTATUS)0xC0000001L)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005L)
#define ST_INVALID_HANDLE       ((NTSTATUS)0xC0000008L)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000DL)
#define ST_BUFFER_TOO_SMALL     ((NTSTATUS)0xC0000023L)

typedef struct {
    UINT32 pointerId;
    POINT point;
    RECT boundingBox;
    RECT nonOccludedBoundingBox;
    UINT32 orientation;
} THT_INPUT_;

typedef struct {
    UINT16 score;
    POINT adjustedPoint;
} THT_EVAL_;

typedef struct {
    BOOL fInherit;
    BOOL fReserved;
    DWORD dwFlags;
} UOI_FLAGS_;

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static __attribute__((noinline)) void xmm_seed(xmm128_t out[10])
{
    static const xmm128_t k[10] = {
        { 0x1010101000000006ULL, 0xaaaa000612345678ULL },
        { 0x2020202000000007ULL, 0xbbbb000712345678ULL },
        { 0x3030303000000008ULL, 0xcccc000812345678ULL },
        { 0x4040404000000009ULL, 0xdddd000912345678ULL },
        { 0x505050500000000aULL, 0xeeee000a12345678ULL },
        { 0x606060600000000bULL, 0xffff000b12345678ULL },
        { 0x707070700000000cULL, 0x1111000c12345678ULL },
        { 0x808080800000000dULL, 0x2222000d12345678ULL },
        { 0x909090900000000eULL, 0x3333000e12345678ULL },
        { 0xa0a0a0a00000000fULL, 0x4444000f12345678ULL },
    };
    memcpy(out, k, sizeof k);
}
static __attribute__((noinline)) int xmm_call_check(void (*fn)(void *), void *ctx)
{
    xmm128_t want[10], got[10];
    xmm_seed(want);
    memset(got, 0, sizeof got);
    register void *r_ctx __asm__("rcx") = ctx;
    __asm__ __volatile__(
        "movdqu 0x00(%%rsi), %%xmm6\n\t"
        "movdqu 0x10(%%rsi), %%xmm7\n\t"
        "movdqu 0x20(%%rsi), %%xmm8\n\t"
        "movdqu 0x30(%%rsi), %%xmm9\n\t"
        "movdqu 0x40(%%rsi), %%xmm10\n\t"
        "movdqu 0x50(%%rsi), %%xmm11\n\t"
        "movdqu 0x60(%%rsi), %%xmm12\n\t"
        "movdqu 0x70(%%rsi), %%xmm13\n\t"
        "movdqu 0x80(%%rsi), %%xmm14\n\t"
        "movdqu 0x90(%%rsi), %%xmm15\n\t"
        "subq $0x20, %%rsp\n\t"
        "call *%%rbx\n\t"
        "addq $0x20, %%rsp\n\t"
        "movdqu %%xmm6,  0x00(%%rdi)\n\t"
        "movdqu %%xmm7,  0x10(%%rdi)\n\t"
        "movdqu %%xmm8,  0x20(%%rdi)\n\t"
        "movdqu %%xmm9,  0x30(%%rdi)\n\t"
        "movdqu %%xmm10, 0x40(%%rdi)\n\t"
        "movdqu %%xmm11, 0x50(%%rdi)\n\t"
        "movdqu %%xmm12, 0x60(%%rdi)\n\t"
        "movdqu %%xmm13, 0x70(%%rdi)\n\t"
        "movdqu %%xmm14, 0x80(%%rdi)\n\t"
        "movdqu %%xmm15, 0x90(%%rdi)\n\t"
        : "+r"(r_ctx)
        : "S"(want), "D"(got), "b"(fn)
        : "rax", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory");
    return memcmp(want, got, sizeof want) == 0;
}
#else
static int xmm_call_check(void (*fn)(void *), void *ctx) { fn(ctx); return 1; }
#endif

typedef NTSTATUS (WINAPI *pRtlCheckProcessParameters)(void *, const WCHAR *, ULONG *, ULONG);
typedef NTSTATUS (WINAPI *pRtlCreateUmsCompletionList)(void **);
typedef NTSTATUS (WINAPI *pRtlDeleteUmsCompletionList)(void *);
typedef NTSTATUS (WINAPI *pRtlGetUmsCompletionListEvent)(void *, HANDLE *);
typedef NTSTATUS (WINAPI *pRtlReportException)(const void *, const void *, ULONG);
typedef NTSTATUS (WINAPI *pRtlIsPartialPlaceholderFileHandle)(HANDLE, BOOLEAN *);
typedef NTSTATUS (WINAPI *pRtlSetHeapInformation)(HANDLE, ULONG, void *, SIZE_T);
typedef NTSTATUS (WINAPI *pNtQueryTimerResolution)(ULONG *, ULONG *, ULONG *);

typedef BOOL    (WINAPI *pSetThreadStackGuarantee)(ULONG *);
typedef BOOL    (WINAPI *pInitializeProcThreadAttributeList)(void *, DWORD, DWORD, SIZE_T *);
typedef void    (WINAPI *pDeleteProcThreadAttributeList)(void *);
typedef HRESULT (WINAPI *pIsWow64GuestMachineSupported)(USHORT, BOOL *);
typedef HRESULT (WINAPI *pGetMachineTypeAttributes)(USHORT, int *);
typedef DWORD   (WINAPI *pGetActiveProcessorCount)(WORD);
typedef DWORD   (WINAPI *pGetMaximumProcessorCount)(WORD);

typedef HANDLE  (WINAPI *pGetThreadDesktop)(DWORD);
typedef BOOL    (WINAPI *pGetUserObjectInformationW)(HANDLE, int, void *, DWORD, DWORD *);
typedef BOOL    (WINAPI *pSetUserObjectInformationW)(HANDLE, int, void *, DWORD);
typedef BOOL    (WINAPI *pSetUserObjectInformationA)(HANDLE, int, void *, DWORD);
typedef LRESULT (WINAPI *pPackTouchHitTestingProximityEvaluation)(const THT_INPUT_ *, const THT_EVAL_ *);

struct ctx_nt_chk_pp {
    pRtlCheckProcessParameters fn;
    ULONG hdr[4];
    ULONG out;
    NTSTATUS st;
};
static void call_nt_chk_pp(void *p)
{
    struct ctx_nt_chk_pp *c = (struct ctx_nt_chk_pp *)p;
    c->st = c->fn(c->hdr, NULL, &c->out, 0);
}

struct ctx_nt_ums_ev {
    pRtlGetUmsCompletionListEvent fn;
    void *list;
    HANDLE ev;
    NTSTATUS st;
};
static void call_nt_ums_ev(void *p)
{
    struct ctx_nt_ums_ev *c = (struct ctx_nt_ums_ev *)p;
    c->st = c->fn(c->list, &c->ev);
}

struct ctx_nt_rep_ex {
    pRtlReportException fn;
    EXCEPTION_RECORD rec;
    NTSTATUS st;
};
static void call_nt_rep_ex(void *p)
{
    struct ctx_nt_rep_ex *c = (struct ctx_nt_rep_ex *)p;
    c->st = c->fn(&c->rec, NULL, 0);
}

struct ctx_nt_ph {
    pRtlIsPartialPlaceholderFileHandle fn;
    HANDLE h;
    BOOLEAN partial;
    NTSTATUS st;
};
static void call_nt_ph(void *p)
{
    struct ctx_nt_ph *c = (struct ctx_nt_ph *)p;
    c->st = c->fn(c->h, &c->partial);
}

struct ctx_nt_qtr {
    pNtQueryTimerResolution fn;
    ULONG mn, mx, cur;
    NTSTATUS st;
};
static void call_nt_qtr(void *p)
{
    struct ctx_nt_qtr *c = (struct ctx_nt_qtr *)p;
    c->st = c->fn(&c->mn, &c->mx, &c->cur);
}

struct ctx_k32_ssg {
    pSetThreadStackGuarantee fn;
    ULONG sz;
    BOOL ok;
};
static void call_k32_ssg(void *p)
{
    struct ctx_k32_ssg *c = (struct ctx_k32_ssg *)p;
    c->ok = c->fn(&c->sz);
}

struct ctx_k32_iptal {
    pInitializeProcThreadAttributeList fn;
    void *buf;
    DWORD count;
    SIZE_T sz;
    BOOL ok;
};
static void call_k32_iptal(void *p)
{
    struct ctx_k32_iptal *c = (struct ctx_k32_iptal *)p;
    c->ok = c->fn(c->buf, c->count, 0, &c->sz);
}

struct ctx_k32_wow {
    pIsWow64GuestMachineSupported fn;
    USHORT mach;
    BOOL sup;
    HRESULT hr;
};
static void call_k32_wow(void *p)
{
    struct ctx_k32_wow *c = (struct ctx_k32_wow *)p;
    c->hr = c->fn(c->mach, &c->sup);
}

struct ctx_k32_mta {
    pGetMachineTypeAttributes fn;
    USHORT mach;
    int attrs;
    HRESULT hr;
};
static void call_k32_mta(void *p)
{
    struct ctx_k32_mta *c = (struct ctx_k32_mta *)p;
    c->hr = c->fn(c->mach, &c->attrs);
}

struct ctx_k32_pc {
    DWORD (WINAPI *fn)(WORD);
    WORD grp;
    DWORD res;
};
static void call_k32_pc(void *p)
{
    struct ctx_k32_pc *c = (struct ctx_k32_pc *)p;
    c->res = c->fn(c->grp);
}

struct ctx_heap_si {
    HANDLE h;
    int cls;
    void *info;
    SIZE_T len;
    BOOL ok;
};
static void call_heap_si(void *p)
{
    struct ctx_heap_si *c = (struct ctx_heap_si *)p;
    c->ok = HeapSetInformation(c->h, (HEAP_INFORMATION_CLASS)c->cls, c->info, c->len);
}

struct ctx_rtl_hsi {
    pRtlSetHeapInformation fn;
    HANDLE h;
    ULONG cls;
    void *info;
    SIZE_T len;
    NTSTATUS st;
};
static void call_rtl_hsi(void *p)
{
    struct ctx_rtl_hsi *c = (struct ctx_rtl_hsi *)p;
    c->st = c->fn(c->h, c->cls, c->info, c->len);
}

struct ctx_uoi {
    BOOL (WINAPI *fn)(HANDLE, int, void *, DWORD);
    HANDLE h;
    int idx;
    void *buf;
    DWORD len;
    BOOL ok;
};
static void call_uoi(void *p)
{
    struct ctx_uoi *c = (struct ctx_uoi *)p;
    c->ok = c->fn(c->h, c->idx, c->buf, c->len);
}

struct ctx_pack_tht {
    pPackTouchHitTestingProximityEvaluation fn;
    THT_INPUT_ inp;
    THT_EVAL_ ev;
    LRESULT res;
};
static void call_pack_tht(void *p)
{
    struct ctx_pack_tht *c = (struct ctx_pack_tht *)p;
    c->res = c->fn(&c->inp, &c->ev);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(ntdll && k32 && u32, "module handles");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");

    /* 1. RtlCheckProcessParameters */
    pRtlCheckProcessParameters p_chk_pp = (pRtlCheckProcessParameters)GetProcAddress(ntdll, "RtlCheckProcessParameters");
    CHECK(p_chk_pp != NULL, "GetProcAddress RtlCheckProcessParameters");
    if (p_chk_pp) {
        struct ctx_nt_chk_pp c = { p_chk_pp, { 64, 32, 0x00002001u, 0 }, 0, -1 };
        CHECK(xmm_call_check(call_nt_chk_pp, &c), "RtlCheckProcessParameters XMM6-15");
        CHECK(c.st == ST_SUCCESS && c.out == 0x00002001u, "RtlCheckProcessParameters valid st=0x%lx out=0x%lx", (unsigned long)c.st, (unsigned long)c.out);
        CHECK(p_chk_pp(NULL, NULL, &c.out, 0) == ST_INVALID_PARAMETER, "RtlCheckProcessParameters NULL");
        ULONG bad_hdr[4] = { 8, 4, 0, 0 };
        CHECK(p_chk_pp(bad_hdr, NULL, &c.out, 0) == ST_INVALID_PARAMETER, "RtlCheckProcessParameters short");
        if (ro_page)
            CHECK(p_chk_pp(c.hdr, NULL, (ULONG *)ro_page, 0) == ST_ACCESS_VIOLATION, "RtlCheckProcessParameters RO out");
    }

    /* 2. RtlGetUmsCompletionListEvent */
    pRtlGetUmsCompletionListEvent p_ums_ev = (pRtlGetUmsCompletionListEvent)GetProcAddress(ntdll, "RtlGetUmsCompletionListEvent");
    pRtlCreateUmsCompletionList p_ums_mk = (pRtlCreateUmsCompletionList)GetProcAddress(ntdll, "RtlCreateUmsCompletionList");
    pRtlDeleteUmsCompletionList p_ums_rm = (pRtlDeleteUmsCompletionList)GetProcAddress(ntdll, "RtlDeleteUmsCompletionList");
    CHECK(p_ums_ev != NULL, "GetProcAddress RtlGetUmsCompletionListEvent");
    if (p_ums_ev) {
        CHECK(p_ums_ev(NULL, NULL) == ST_INVALID_PARAMETER, "RtlGetUmsCompletionListEvent NULL out");
        if (ro_page)
            CHECK(p_ums_ev(NULL, (HANDLE *)ro_page) == ST_ACCESS_VIOLATION, "RtlGetUmsCompletionListEvent RO out");
        struct ctx_nt_ums_ev c = { p_ums_ev, (void *)(ULONG_PTR)0x1234, (HANDLE)(ULONG_PTR)0xBEEF, 0 };
        CHECK(xmm_call_check(call_nt_ums_ev, &c), "RtlGetUmsCompletionListEvent unknown XMM6-15");
        CHECK(c.st == ST_INVALID_PARAMETER && c.ev == NULL, "RtlGetUmsCompletionListEvent unknown st=0x%lx", (unsigned long)c.st);
        if (p_ums_mk && p_ums_rm) {
            void *lst = NULL;
            if (p_ums_mk(&lst) == ST_SUCCESS && lst) {
                c.list = lst;
                c.ev = NULL;
                c.st = -1;
                CHECK(xmm_call_check(call_nt_ums_ev, &c), "RtlGetUmsCompletionListEvent valid XMM6-15");
                CHECK(c.st == ST_SUCCESS && c.ev != NULL, "RtlGetUmsCompletionListEvent valid st=0x%lx ev=%p", (unsigned long)c.st, c.ev);
                p_ums_rm(lst);
            }
        }
    }

    /* 3. RtlReportException */
    pRtlReportException p_rep_ex = (pRtlReportException)GetProcAddress(ntdll, "RtlReportException");
    CHECK(p_rep_ex != NULL, "GetProcAddress RtlReportException");
    if (p_rep_ex) {
        struct ctx_nt_rep_ex c;
        memset(&c, 0, sizeof c);
        c.fn = p_rep_ex;
        c.rec.ExceptionCode = 0xC0000005u;
        c.st = -1;
        CHECK(xmm_call_check(call_nt_rep_ex, &c), "RtlReportException XMM6-15");
        CHECK(c.st == ST_SUCCESS, "RtlReportException valid st=0x%lx", (unsigned long)c.st);
    }

    /* 4. RtlIsPartialPlaceholderFileHandle */
    pRtlIsPartialPlaceholderFileHandle p_ph = (pRtlIsPartialPlaceholderFileHandle)GetProcAddress(ntdll, "RtlIsPartialPlaceholderFileHandle");
    CHECK(p_ph != NULL, "GetProcAddress RtlIsPartialPlaceholderFileHandle");
    if (p_ph) {
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"o3s", 0, tmpfile);
        HANDLE fh = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileW temp");
        if (fh != INVALID_HANDLE_VALUE) {
            struct ctx_nt_ph c = { p_ph, fh, TRUE, -1 };
            CHECK(xmm_call_check(call_nt_ph, &c), "RtlIsPartialPlaceholderFileHandle XMM6-15");
            CHECK(c.st == ST_SUCCESS && c.partial == FALSE, "RtlIsPartialPlaceholderFileHandle valid st=0x%lx p=%u", (unsigned long)c.st, (unsigned)c.partial);
            CloseHandle(fh);
        }
        BOOLEAN b = TRUE;
        CHECK(p_ph((HANDLE)(ULONG_PTR)0xDEAD, &b) == ST_INVALID_HANDLE, "RtlIsPartialPlaceholderFileHandle bad handle");
    }

    /* 5. SetThreadStackGuarantee */
    pSetThreadStackGuarantee p_ssg = (pSetThreadStackGuarantee)GetProcAddress(k32, "SetThreadStackGuarantee");
    CHECK(p_ssg != NULL, "GetProcAddress SetThreadStackGuarantee");
    if (p_ssg) {
        struct ctx_k32_ssg c = { p_ssg, 0, FALSE };
        CHECK(xmm_call_check(call_k32_ssg, &c), "SetThreadStackGuarantee query XMM6-15");
        CHECK(c.ok, "SetThreadStackGuarantee query ok");
        ULONG grow = c.sz < 0x4000u ? 0x4000u : c.sz;
        c.sz = grow;
        c.ok = FALSE;
        CHECK(xmm_call_check(call_k32_ssg, &c), "SetThreadStackGuarantee grow XMM6-15");
        CHECK(c.ok, "SetThreadStackGuarantee grow ok");
        ULONG q = 0;
        CHECK(p_ssg(&q) && q >= grow, "SetThreadStackGuarantee grew q=0x%lx want>=0x%lx", (unsigned long)q, (unsigned long)grow);
        ULONG huge = 0x7FFFF000u;
        SetLastError(0);
        CHECK(!p_ssg(&huge) && GetLastError() == ERROR_INVALID_PARAMETER, "SetThreadStackGuarantee huge");
    }

    /* 6. InitializeProcThreadAttributeList */
    pInitializeProcThreadAttributeList p_iptal = (pInitializeProcThreadAttributeList)GetProcAddress(k32, "InitializeProcThreadAttributeList");
    pDeleteProcThreadAttributeList p_dptal = (pDeleteProcThreadAttributeList)GetProcAddress(k32, "DeleteProcThreadAttributeList");
    CHECK(p_iptal != NULL && p_dptal != NULL, "GetProcAddress ProcThreadAttributeList");
    if (p_iptal && p_dptal) {
        struct ctx_k32_iptal c = { p_iptal, NULL, 2, 0, TRUE };
        SetLastError(0);
        CHECK(xmm_call_check(call_k32_iptal, &c), "InitializeProcThreadAttributeList query XMM6-15");
        CHECK(!c.ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && c.sz > 0, "InitializeProcThreadAttributeList query sz=%lu", (unsigned long)c.sz);
        void *abuf = calloc(1, c.sz);
        CHECK(abuf != NULL, "calloc attr_list");
        if (abuf) {
            c.buf = abuf;
            c.ok = FALSE;
            CHECK(xmm_call_check(call_k32_iptal, &c), "InitializeProcThreadAttributeList init XMM6-15");
            CHECK(c.ok, "InitializeProcThreadAttributeList init ok");
            p_dptal(abuf);
            free(abuf);
        }
        SetLastError(0);
        SIZE_T s = 0;
        CHECK(!p_iptal(NULL, 1, 1, &s) && GetLastError() == ERROR_INVALID_PARAMETER, "InitializeProcThreadAttributeList bad flags");
    }

    /* 7. IsWow64GuestMachineSupported */
    pIsWow64GuestMachineSupported p_wow = (pIsWow64GuestMachineSupported)GetProcAddress(k32, "IsWow64GuestMachineSupported");
    CHECK(p_wow != NULL, "GetProcAddress IsWow64GuestMachineSupported");
    if (p_wow) {
        struct ctx_k32_wow c = { p_wow, 0x8664, TRUE, -1 };
        CHECK(xmm_call_check(call_k32_wow, &c), "IsWow64GuestMachineSupported XMM6-15");
        CHECK(c.hr == S_OK && c.sup == FALSE, "IsWow64GuestMachineSupported 0x8664 hr=0x%lx sup=%d", (unsigned long)c.hr, (int)c.sup);
        CHECK(p_wow(0x014C, NULL) == (HRESULT)0x80070057L, "IsWow64GuestMachineSupported NULL");
        if (ro_page)
            CHECK(p_wow(0x014C, (BOOL *)ro_page) == (HRESULT)0x80004003L, "IsWow64GuestMachineSupported RO");
    }

    /* 8. GetMachineTypeAttributes */
    pGetMachineTypeAttributes p_mta = (pGetMachineTypeAttributes)GetProcAddress(k32, "GetMachineTypeAttributes");
    CHECK(p_mta != NULL, "GetProcAddress GetMachineTypeAttributes");
    if (p_mta) {
        struct ctx_k32_mta c = { p_mta, 0x8664, 0, -1 };
        CHECK(xmm_call_check(call_k32_mta, &c), "GetMachineTypeAttributes XMM6-15");
        CHECK(c.hr == S_OK && c.attrs == 3, "GetMachineTypeAttributes 0x8664 hr=0x%lx attrs=%d", (unsigned long)c.hr, c.attrs);
        int zero_a = 99;
        CHECK(p_mta(0xFFFF, &zero_a) == S_OK && zero_a == 0, "GetMachineTypeAttributes unknown");
        CHECK(p_mta(0x8664, NULL) == (HRESULT)0x80070057L, "GetMachineTypeAttributes NULL");
        if (ro_page)
            CHECK(p_mta(0x8664, (int *)ro_page) == (HRESULT)0x80004003L, "GetMachineTypeAttributes RO");
    }

    /* 9 & 10. GetActiveProcessorCount & GetMaximumProcessorCount */
    pGetActiveProcessorCount p_apc = (pGetActiveProcessorCount)GetProcAddress(k32, "GetActiveProcessorCount");
    pGetMaximumProcessorCount p_mpc = (pGetMaximumProcessorCount)GetProcAddress(k32, "GetMaximumProcessorCount");
    CHECK(p_apc != NULL && p_mpc != NULL, "GetProcAddress ProcessorCount");
    if (p_apc && p_mpc) {
        struct ctx_k32_pc c1 = { p_apc, 0, 0 }, c2 = { p_mpc, 0, 0 };
        CHECK(xmm_call_check(call_k32_pc, &c1), "GetActiveProcessorCount XMM6-15");
        CHECK(xmm_call_check(call_k32_pc, &c2), "GetMaximumProcessorCount XMM6-15");
        CHECK(c1.res >= 1 && c1.res == c2.res, "ProcessorCount g0 active=%lu max=%lu", (unsigned long)c1.res, (unsigned long)c2.res);
        CHECK(p_apc(0xFFFF) == c1.res && p_mpc(0xFFFF) == c2.res, "ProcessorCount ALL_PROCESSOR_GROUPS");
        SetLastError(0);
        CHECK(p_apc(1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetActiveProcessorCount invalid group");
        SetLastError(0);
        CHECK(p_mpc(1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetMaximumProcessorCount invalid group");
    }

    /* 11 & 12. HeapSetInformation & RtlSetHeapInformation */
    HANDLE h1 = HeapCreate(0, 0, 0);
    HANDLE h2 = HeapCreate(0, 0, 0);
    CHECK(h1 && h2, "HeapCreate");
    if (h1) {
        ULONG lfh = 2;
        struct ctx_heap_si c = { h1, 0, &lfh, sizeof lfh, FALSE };
        CHECK(xmm_call_check(call_heap_si, &c), "HeapSetInformation LFH XMM6-15");
        CHECK(c.ok, "HeapSetInformation LFH ok");
        ULONG bad = 0;
        SetLastError(0);
        CHECK(!HeapSetInformation(h1, HeapCompatibilityInformation, &bad, sizeof bad) && GetLastError() == ERROR_GEN_FAILURE,
              "HeapSetInformation bad val");
        ULONG opt[2] = { 1, 0 };
        struct ctx_heap_si copt = { NULL, 3, opt, sizeof opt, FALSE };
        CHECK(xmm_call_check(call_heap_si, &copt), "HeapSetInformation optimize XMM6-15");
        CHECK(copt.ok, "HeapSetInformation optimize ok");
        HeapDestroy(h1);
    }
    pRtlSetHeapInformation p_rhsi = (pRtlSetHeapInformation)GetProcAddress(ntdll, "RtlSetHeapInformation");
    CHECK(p_rhsi != NULL, "GetProcAddress RtlSetHeapInformation");
    if (p_rhsi && h2) {
        ULONG lfh = 2;
        struct ctx_rtl_hsi c = { p_rhsi, h2, 0, &lfh, sizeof lfh, -1 };
        CHECK(xmm_call_check(call_rtl_hsi, &c), "RtlSetHeapInformation LFH XMM6-15");
        CHECK(c.st == ST_SUCCESS, "RtlSetHeapInformation LFH st=0x%lx", (unsigned long)c.st);
        CHECK(p_rhsi(h2, 0, &lfh, 2) == ST_BUFFER_TOO_SMALL, "RtlSetHeapInformation short");
        ULONG bad = 0;
        CHECK(p_rhsi(h2, 0, &bad, sizeof bad) == ST_UNSUCCESSFUL, "RtlSetHeapInformation bad val");
        HeapDestroy(h2);
    }

    /* 13. NtQueryTimerResolution */
    pNtQueryTimerResolution p_qtr = (pNtQueryTimerResolution)GetProcAddress(ntdll, "NtQueryTimerResolution");
    CHECK(p_qtr != NULL, "GetProcAddress NtQueryTimerResolution");
    if (p_qtr) {
        struct ctx_nt_qtr c = { p_qtr, 0, 0, 0, -1 };
        CHECK(xmm_call_check(call_nt_qtr, &c), "NtQueryTimerResolution XMM6-15");
        CHECK(c.st == ST_SUCCESS && c.mn == 156250u && c.mx == 5000u && c.cur >= c.mx && c.cur <= c.mn,
              "NtQueryTimerResolution st=0x%lx min=%lu max=%lu cur=%lu",
              (unsigned long)c.st, (unsigned long)c.mn, (unsigned long)c.mx, (unsigned long)c.cur);
        ULONG tmp = 0;
        CHECK(p_qtr(NULL, &tmp, &tmp) == ST_ACCESS_VIOLATION, "NtQueryTimerResolution NULL");
    }

    /* 14 & 15. SetUserObjectInformationW & SetUserObjectInformationA */
    pGetThreadDesktop p_gtd = (pGetThreadDesktop)GetProcAddress(u32, "GetThreadDesktop");
    pGetUserObjectInformationW p_guoi = (pGetUserObjectInformationW)GetProcAddress(u32, "GetUserObjectInformationW");
    pSetUserObjectInformationW p_suoiw = (pSetUserObjectInformationW)GetProcAddress(u32, "SetUserObjectInformationW");
    pSetUserObjectInformationA p_suoia = (pSetUserObjectInformationA)GetProcAddress(u32, "SetUserObjectInformationA");
    CHECK(p_gtd && p_guoi && p_suoiw && p_suoia, "GetProcAddress UserObjectInformation");
    if (p_gtd && p_guoi && p_suoiw && p_suoia) {
        HANDLE desk = p_gtd(GetCurrentThreadId());
        CHECK(desk != NULL, "GetThreadDesktop");
        if (desk) {
            UOI_FLAGS_ uf = { 0, 0, 0 };
            DWORD need = 0;
            CHECK(p_guoi(desk, 1 /* UOI_FLAGS */, &uf, sizeof uf, &need), "GetUserObjectInformationW");
            struct ctx_uoi cw = { p_suoiw, desk, 1, &uf, sizeof uf, FALSE };
            struct ctx_uoi ca = { p_suoia, desk, 1, &uf, sizeof uf, FALSE };
            CHECK(xmm_call_check(call_uoi, &cw), "SetUserObjectInformationW XMM6-15");
            CHECK(cw.ok, "SetUserObjectInformationW ok");
            CHECK(xmm_call_check(call_uoi, &ca), "SetUserObjectInformationA XMM6-15");
            CHECK(ca.ok, "SetUserObjectInformationA ok");
            SetLastError(0);
            CHECK(!p_suoiw((HANDLE)(ULONG_PTR)0xDEAD, 1, &uf, sizeof uf) && GetLastError() == ERROR_INVALID_HANDLE,
                  "SetUserObjectInformationW invalid handle");
        }
    }

    /* 16. PackTouchHitTestingProximityEvaluation */
    pPackTouchHitTestingProximityEvaluation p_ptht =
        (pPackTouchHitTestingProximityEvaluation)GetProcAddress(u32, "PackTouchHitTestingProximityEvaluation");
    CHECK(p_ptht != NULL, "GetProcAddress PackTouchHitTestingProximityEvaluation");
    if (p_ptht) {
        struct ctx_pack_tht c;
        memset(&c, 0, sizeof c);
        c.fn = p_ptht;
        c.inp.point.x = 100;
        c.inp.point.y = 200;
        c.ev.score = 123;
        c.ev.adjustedPoint.x = 105;
        c.ev.adjustedPoint.y = 196;
        CHECK(xmm_call_check(call_pack_tht, &c), "PackTouchHitTestingProximityEvaluation XMM6-15");
        uint32_t want = (123u & 0xFFFu) | ((5u & 0x3FFu) << 12) | (((uint32_t)(-4) & 0x3FFu) << 22);
        CHECK((uint32_t)c.res == want, "PackTouchHitTestingProximityEvaluation got=0x%08lx want=0x%08lx",
              (unsigned long)(uint32_t)c.res, (unsigned long)want);
        c.ev.score = 9999;
        c.ev.adjustedPoint.x = 2000;
        c.ev.adjustedPoint.y = -2000;
        LRESULT clamped = p_ptht(&c.inp, &c.ev);
        uint32_t want_c = 4095u | ((511u & 0x3FFu) << 12) | (((uint32_t)(-512) & 0x3FFu) << 22);
        CHECK((uint32_t)clamped == want_c, "PackTouchHitTestingProximityEvaluation clamp got=0x%08lx want=0x%08lx",
              (unsigned long)(uint32_t)clamped, (unsigned long)want_c);
        SetLastError(0);
        CHECK(p_ptht(NULL, &c.ev) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "PackTouchHitTestingProximityEvaluation NULL");
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (g_fails) {
        printf("TEST_O3_CLONE_SPILLS_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_O3_CLONE_SPILLS_1440 OK\n");
    return 0;
}

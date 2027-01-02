/*
 * Focused dual-arch regression test for Bug Hunt 91 P1 perf3:
 *   - H91-PRF-03: RtlActivateActivationContextUnsafeFast & GetCurrentActCtx
 *     (TT_NOSP + tt_probe_write_range, BB0=0 ALL=0, RO/unmapped/NULL/nested/LastError parity)
 *   - H91-PRF-05: LdrGetDllHandle & LdrGetDllHandleEx
 *     (stack SBO WCHAR[260] + WINAPI fast path, short/boundary/>260 WCHAR/odd-length/empty/
 *      missing/invalid-ptr/refcount/PIN/optional-NULL-out, LastError & LastStatusValue parity)
 *   - H91-PRF-17: RtlCreateUnicodeStringFromAsciiz (NULL/RO/unmapped/empty/ASCII/255/256/400/
 *      non-ASCII/page-boundary) & RtlStringFromGUID (NULL/valid/zero/0xFF/unaligned/RO-AV)
 *   - x64 XMM6-15 callee-saved register preservation across all tested paths.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS            ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION   ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_DLL_NOT_FOUND
#define STATUS_DLL_NOT_FOUND      ((NTSTATUS)0xC0000135L)
#endif

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR;

typedef struct RTL_ACTCTX_FRAME_ {
    struct RTL_ACTCTX_FRAME_ *Previous;
    void *ActivationContext;
    ULONG Flags;
} RTL_ACTCTX_FRAME_;

typedef struct {
    SIZE_T Size;
    ULONG Format;
#ifdef __x86_64__
    ULONG Pad0;
#endif
    RTL_ACTCTX_FRAME_ Frame;
    void *Extra1, *Extra2, *Extra3, *Extra4;
} RTL_CALLER_ACTCTX_FRAME_;

#ifdef __x86_64__
#define ACTCTX_FASTCALL WINAPI
#else
#define ACTCTX_FASTCALL __attribute__((fastcall))
#endif

typedef RTL_ACTCTX_FRAME_ *(ACTCTX_FASTCALL *pRtlActivateActCtxUnsafeFast_t)(RTL_CALLER_ACTCTX_FRAME_ *, void *);
typedef void (ACTCTX_FASTCALL *pRtlDeactivateActCtxUnsafeFast_t)(RTL_CALLER_ACTCTX_FRAME_ *);
typedef NTSTATUS (WINAPI *pLdrGetDllHandle_t)(const WCHAR *, ULONG *, const USTR *, HMODULE *);
typedef NTSTATUS (WINAPI *pLdrGetDllHandleEx_t)(ULONG, const WCHAR *, ULONG *, const USTR *, HMODULE *);
typedef NTSTATUS (WINAPI *pLdrUnloadDll_t)(HMODULE);
typedef BOOLEAN (WINAPI *pRtlCreateUnicodeStringFromAsciiz_t)(USTR *, const char *);
typedef void (WINAPI *pRtlFreeUnicodeString_t)(USTR *);
typedef NTSTATUS (WINAPI *pRtlStringFromGUID_t)(const GUID *, USTR *);

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

static inline NTSTATUS get_teb_lsv(void)
{
    NTSTATUS v;
#ifdef __x86_64__
    __asm__ __volatile__("movl %%gs:0x1250, %0" : "=r"(v));
#else
    __asm__ __volatile__("movl %%fs:0xbf4, %0" : "=r"(v));
#endif
    return v;
}
static inline void set_teb_lsv(NTSTATUS v)
{
#ifdef __x86_64__
    __asm__ __volatile__("movl %0, %%gs:0x1250" : : "r"(v) : "memory");
#else
    __asm__ __volatile__("movl %0, %%fs:0xbf4" : : "r"(v) : "memory");
#endif
}

static pRtlActivateActCtxUnsafeFast_t pActFast;
static pRtlDeactivateActCtxUnsafeFast_t pDeactFast;
static pLdrGetDllHandle_t pLdrGetDllHandle;
static pLdrGetDllHandleEx_t pLdrGetDllHandleEx;
static pLdrUnloadDll_t pLdrUnloadDll;
static pRtlCreateUnicodeStringFromAsciiz_t pRtlCreateUstrA;
static pRtlFreeUnicodeString_t pRtlFreeUstr;
static pRtlStringFromGUID_t pRtlStringFromGUID;

/* Allocates 2 pages: page 0 is RW (or RO after VirtualProtect), page 1 is PAGE_NOACCESS. */
static uint8_t *alloc_guarded_pair(void)
{
    uint8_t *p = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &oldp)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* ---- 1. H91-PRF-03: RtlActivateActivationContextUnsafeFast & GetCurrentActCtx ---- */
static void test_actctx(void)
{
    uint8_t *pair = alloc_guarded_pair();
    CHECK(pair != NULL, "alloc_guarded_pair");
    if (!pair) return;
    DWORD oldp = 0;
    VirtualProtect(pair, 4096, PAGE_READONLY, &oldp);
    void *ro_page = pair;
    void *na_page = pair + 4096;

    /* GetCurrentActCtx bad pointers */
    {
        XMM_GUARD_BEGIN();
        SetLastError(0);
        BOOL ok = GetCurrentActCtx(NULL);
        XMM_GUARD_END("GetCurrentActCtx(NULL)");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "GetCurrentActCtx(NULL) ok=%d", ok);
    }
    {
        XMM_GUARD_BEGIN();
        SetLastError(0);
        BOOL ok = GetCurrentActCtx((HANDLE *)ro_page);
        XMM_GUARD_END("GetCurrentActCtx(RO)");
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetCurrentActCtx(RO) ok=%d", ok);
    }
    {
        XMM_GUARD_BEGIN();
        SetLastError(0);
        BOOL ok = GetCurrentActCtx((HANDLE *)na_page);
        XMM_GUARD_END("GetCurrentActCtx(NOACCESS)");
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetCurrentActCtx(NOACCESS) ok=%d", ok);
    }

    /* RtlActivateActivationContextUnsafeFast bad pointers */
    {
        XMM_GUARD_BEGIN();
        SetLastError(0x7777);
        RTL_ACTCTX_FRAME_ *fr = pActFast(NULL, NULL);
        XMM_GUARD_END("ActFast(NULL)");
        CHECK(fr == NULL && GetLastError() == 0x7777, "ActFast(NULL)");
    }
    {
        XMM_GUARD_BEGIN();
        SetLastError(0x7778);
        RTL_ACTCTX_FRAME_ *fr = pActFast((RTL_CALLER_ACTCTX_FRAME_ *)ro_page, NULL);
        XMM_GUARD_END("ActFast(RO)");
        CHECK(fr == NULL && GetLastError() == 0x7778, "ActFast(RO)");
    }
    {
        XMM_GUARD_BEGIN();
        SetLastError(0x7779);
        RTL_ACTCTX_FRAME_ *fr = pActFast((RTL_CALLER_ACTCTX_FRAME_ *)na_page, NULL);
        XMM_GUARD_END("ActFast(NOACCESS)");
        CHECK(fr == NULL && GetLastError() == 0x7779, "ActFast(NOACCESS)");
    }

    /* Create a minimal manifest file for real ActCtx activation/nesting */
    WCHAR tmpdir[MAX_PATH], mpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(mpath, L"%sh91_p1_perf3_%lu.manifest", tmpdir, (unsigned long)GetCurrentProcessId());
    const char *xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"Titania.H91Perf3.Test\" version=\"1.0.0.0\"/>\r\n"
        "</assembly>\r\n";
    HANDLE hf = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW manifest");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, xml, (DWORD)strlen(xml), &wr, NULL);
        CloseHandle(hf);
    }

    ACTCTXW ac = {0};
    ac.cbSize = sizeof(ac);
    ac.lpSource = mpath;
    HANDLE hAct = CreateActCtxW(&ac);
    CHECK(hAct != INVALID_HANDLE_VALUE, "CreateActCtxW");

    if (hAct != INVALID_HANDLE_VALUE) {
        RTL_CALLER_ACTCTX_FRAME_ f1 = {0}, f2 = {0};
        f1.Size = sizeof(f1); f1.Format = 1;
        f2.Size = sizeof(f2); f2.Format = 1;

        /* Activate hAct via UnsafeFast, check LastError preserved & GetCurrentActCtx */
        SetLastError(0x13579);
        RTL_ACTCTX_FRAME_ *r1;
        {
            XMM_GUARD_BEGIN();
            r1 = pActFast(&f1, hAct);
            XMM_GUARD_END("ActFast(hAct)");
        }
        CHECK(r1 == &f1.Frame, "ActFast(hAct) returned %p expected %p", (void *)r1, (void *)&f1.Frame);
        CHECK(f1.Frame.ActivationContext == hAct && f1.Frame.Flags == 0, "f1 frame fields");
        CHECK(GetLastError() == 0x13579, "ActFast preserved GLE");

        HANDLE cur = (HANDLE)(uintptr_t)0xdead;
        BOOL ok;
        {
            XMM_GUARD_BEGIN();
            ok = GetCurrentActCtx(&cur);
            XMM_GUARD_END("GetCurrentActCtx(active)");
        }
        CHECK(ok && cur == hAct, "GetCurrentActCtx(active) ok=%d cur=%p hAct=%p", ok, cur, hAct);
        if (cur) ReleaseActCtx(cur);

        /* Nested activate NULL (process default) */
        SetLastError(0x2468A);
        RTL_ACTCTX_FRAME_ *r2;
        {
            XMM_GUARD_BEGIN();
            r2 = pActFast(&f2, NULL);
            XMM_GUARD_END("ActFast(nested NULL)");
        }
        CHECK(r2 == &f2.Frame && f2.Frame.Previous == &f1.Frame && f2.Frame.ActivationContext == NULL,
              "nested f2 frame fields");
        CHECK(GetLastError() == 0x2468A, "nested ActFast preserved GLE");

        cur = (HANDLE)(uintptr_t)0xdead;
        {
            XMM_GUARD_BEGIN();
            ok = GetCurrentActCtx(&cur);
            XMM_GUARD_END("GetCurrentActCtx(nested NULL)");
        }
        CHECK(ok && cur == NULL, "GetCurrentActCtx(nested NULL) ok=%d cur=%p", ok, cur);

        /* Invalid handle fails and preserves LastError */
        RTL_CALLER_ACTCTX_FRAME_ fbad = {0};
        SetLastError(0x55555);
        RTL_ACTCTX_FRAME_ *rbad;
        {
            XMM_GUARD_BEGIN();
            rbad = pActFast(&fbad, (void *)(uintptr_t)0x12345678);
            XMM_GUARD_END("ActFast(invalid handle)");
        }
        CHECK(rbad == NULL && GetLastError() == 0x55555, "ActFast(invalid handle)");

        /* Deactivate f2 -> back to hAct */
        pDeactFast(&f2);
        cur = NULL;
        ok = GetCurrentActCtx(&cur);
        CHECK(ok && cur == hAct, "after deact f2, cur == hAct");
        if (cur) ReleaseActCtx(cur);

        /* Deactivate f1 -> back to default */
        pDeactFast(&f1);
        cur = (HANDLE)(uintptr_t)0xdead;
        ok = GetCurrentActCtx(&cur);
        CHECK(ok && cur == NULL, "after deact f1, cur == NULL");

        ReleaseActCtx(hAct);
    }

    DeleteFileW(mpath);
    VirtualFree(pair, 0, MEM_RELEASE);
}

/* ---- 2. H91-PRF-05: LdrGetDllHandle & LdrGetDllHandleEx ---- */
static void test_ldr_get_dll_handle(void)
{
    uint8_t *pair = alloc_guarded_pair();
    CHECK(pair != NULL, "alloc_guarded_pair ldr");
    if (!pair) return;
    void *na_page = pair + 4096;

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE ntd = GetModuleHandleW(L"ntdll.dll");
    CHECK(k32 != NULL && ntd != NULL, "k32/ntd handles");

    /* Short names + LastError & LastStatusValue preservation */
    static const WCHAR k32_w[] = L"kernel32.dll";
    USTR u_k32 = { (USHORT)(wcslen(k32_w) * 2), (USHORT)((wcslen(k32_w) + 1) * 2), (WCHAR *)k32_w };
    HMODULE m = NULL;

    SetLastError(0x112233);
    set_teb_lsv((NTSTATUS)0xC000009A);
    NTSTATUS st;
    {
        XMM_GUARD_BEGIN();
        st = pLdrGetDllHandle(NULL, NULL, &u_k32, &m);
        XMM_GUARD_END("LdrGetDllHandle(kernel32)");
    }
    CHECK(st == STATUS_SUCCESS && m == k32, "LdrGetDllHandle(kernel32) st=0x%lx m=%p", (unsigned long)st, m);
    CHECK(GetLastError() == 0x112233 && get_teb_lsv() == (NTSTATUS)0xC000009A,
          "LdrGetDllHandle preserved GLE=0x%lx LSV=0x%lx", (unsigned long)GetLastError(), (unsigned long)get_teb_lsv());

    /* LdrGetDllHandleEx: UNCHANGED_REFCOUNT (0x1), optional NULL out, flags=0 (refcount), PIN (0x2) */
    m = NULL;
    SetLastError(0x223344);
    set_teb_lsv((NTSTATUS)0xC0000022);
    {
        XMM_GUARD_BEGIN();
        st = pLdrGetDllHandleEx(1, NULL, NULL, &u_k32, &m);
        XMM_GUARD_END("LdrGetDllHandleEx(UNCHANGED)");
    }
    CHECK(st == STATUS_SUCCESS && m == k32, "LdrGetDllHandleEx(UNCHANGED) st=0x%lx", (unsigned long)st);
    CHECK(GetLastError() == 0x223344 && get_teb_lsv() == (NTSTATUS)0xC0000022, "Ex(UNCHANGED) preserved GLE/LSV");

    /* Optional NULL out */
    SetLastError(0x334455);
    set_teb_lsv((NTSTATUS)0xC0000001);
    {
        XMM_GUARD_BEGIN();
        st = pLdrGetDllHandleEx(1, NULL, NULL, &u_k32, NULL);
        XMM_GUARD_END("LdrGetDllHandleEx(NULL out)");
    }
    CHECK(st == STATUS_SUCCESS, "LdrGetDllHandleEx(NULL out) st=0x%lx", (unsigned long)st);
    CHECK(GetLastError() == 0x334455 && get_teb_lsv() == (NTSTATUS)0xC0000001, "Ex(NULL out) preserved GLE/LSV");

    /* flags == 0 increments refcount; pair with LdrUnloadDll */
    m = NULL;
    SetLastError(0x445566);
    set_teb_lsv((NTSTATUS)0xC0000008);
    {
        XMM_GUARD_BEGIN();
        st = pLdrGetDllHandleEx(0, NULL, NULL, &u_k32, &m);
        XMM_GUARD_END("LdrGetDllHandleEx(ref)");
    }
    CHECK(st == STATUS_SUCCESS && m == k32, "LdrGetDllHandleEx(0) st=0x%lx", (unsigned long)st);
    CHECK(GetLastError() == 0x445566 && get_teb_lsv() == (NTSTATUS)0xC0000008, "Ex(0) preserved GLE/LSV");
    if (st == STATUS_SUCCESS && pLdrUnloadDll) pLdrUnloadDll(m);

    /* PIN (0x2) on ntdll.dll */
    static const WCHAR ntd_w[] = L"ntdll.dll";
    USTR u_ntd = { (USHORT)(wcslen(ntd_w) * 2), (USHORT)((wcslen(ntd_w) + 1) * 2), (WCHAR *)ntd_w };
    m = NULL;
    {
        XMM_GUARD_BEGIN();
        st = pLdrGetDllHandleEx(2, NULL, NULL, &u_ntd, &m);
        XMM_GUARD_END("LdrGetDllHandleEx(PIN)");
    }
    CHECK(st == STATUS_SUCCESS && m == ntd, "LdrGetDllHandleEx(PIN) st=0x%lx m=%p", (unsigned long)st, m);

    /* Missing DLL preserves GLE & LSV and clears *out */
    static const WCHAR miss_w[] = L"nonexistent_h91_p1_perf3_1440.dll";
    USTR u_miss = { (USHORT)(wcslen(miss_w) * 2), (USHORT)((wcslen(miss_w) + 1) * 2), (WCHAR *)miss_w };
    m = (HMODULE)(uintptr_t)0xdead;
    SetLastError(0x556677);
    set_teb_lsv((NTSTATUS)0xC0000034);
    {
        XMM_GUARD_BEGIN();
        st = pLdrGetDllHandle(NULL, NULL, &u_miss, &m);
        XMM_GUARD_END("LdrGetDllHandle(missing)");
    }
    CHECK(st == STATUS_DLL_NOT_FOUND && m == NULL, "LdrGetDllHandle(missing) st=0x%lx m=%p", (unsigned long)st, m);
    CHECK(GetLastError() == 0x556677 && get_teb_lsv() == (NTSTATUS)0xC0000034, "missing preserved GLE/LSV");

    m = (HMODULE)(uintptr_t)0xdead;
    {
        XMM_GUARD_BEGIN();
        st = pLdrGetDllHandleEx(1, NULL, NULL, &u_miss, &m);
        XMM_GUARD_END("LdrGetDllHandleEx(missing)");
    }
    CHECK(st == STATUS_DLL_NOT_FOUND && m == NULL, "LdrGetDllHandleEx(missing) st=0x%lx m=%p", (unsigned long)st, m);
    CHECK(GetLastError() == 0x556677 && get_teb_lsv() == (NTSTATUS)0xC0000034, "Ex(missing) preserved GLE/LSV");

    /* Empty UNICODE_STRING (Length == 0, Buffer == NULL must NOT fault) */
    USTR u_empty = { 0, 0, NULL };
    m = (HMODULE)(uintptr_t)0xdead;
    st = pLdrGetDllHandle(NULL, NULL, &u_empty, &m);
    CHECK(st == STATUS_DLL_NOT_FOUND && m == NULL, "LdrGetDllHandle(empty) st=0x%lx", (unsigned long)st);
    m = (HMODULE)(uintptr_t)0xdead;
    st = pLdrGetDllHandleEx(1, NULL, NULL, &u_empty, &m);
    CHECK(st == STATUS_DLL_NOT_FOUND && m == NULL, "LdrGetDllHandleEx(empty) st=0x%lx", (unsigned long)st);

    /* Exact SBO boundary (259 WCHARs = 518 bytes) and >260 WCHARs (320 WCHARs = 640 bytes, cold path) */
    WCHAR long_buf[360];
    for (int i = 0; i < 320; i++) long_buf[i] = L'a';
    long_buf[320] = 0;

    USTR u_518 = { 518, 520, long_buf };
    m = (HMODULE)(uintptr_t)0xdead;
    SetLastError(0x667788);
    set_teb_lsv((NTSTATUS)0xC000000D);
    {
        XMM_GUARD_BEGIN();
        st = pLdrGetDllHandle(NULL, NULL, &u_518, &m);
        XMM_GUARD_END("LdrGetDllHandle(518B)");
    }
    CHECK(st == STATUS_DLL_NOT_FOUND && m == NULL, "LdrGetDllHandle(518B) st=0x%lx", (unsigned long)st);
    CHECK(GetLastError() == 0x667788 && get_teb_lsv() == (NTSTATUS)0xC000000D, "518B preserved GLE/LSV");

    USTR u_640 = { 640, 642, long_buf };
    m = (HMODULE)(uintptr_t)0xdead;
    {
        XMM_GUARD_BEGIN();
        st = pLdrGetDllHandle(NULL, NULL, &u_640, &m);
        XMM_GUARD_END("LdrGetDllHandle(640B cold)");
    }
    CHECK(st == STATUS_DLL_NOT_FOUND && m == NULL, "LdrGetDllHandle(640B) st=0x%lx", (unsigned long)st);
    CHECK(GetLastError() == 0x667788 && get_teb_lsv() == (NTSTATUS)0xC000000D, "640B preserved GLE/LSV");

    m = (HMODULE)(uintptr_t)0xdead;
    {
        XMM_GUARD_BEGIN();
        st = pLdrGetDllHandleEx(1, NULL, NULL, &u_640, &m);
        XMM_GUARD_END("LdrGetDllHandleEx(640B cold)");
    }
    CHECK(st == STATUS_DLL_NOT_FOUND && m == NULL, "LdrGetDllHandleEx(640B) st=0x%lx", (unsigned long)st);
    CHECK(GetLastError() == 0x667788 && get_teb_lsv() == (NTSTATUS)0xC000000D, "Ex(640B) preserved GLE/LSV");

    /* Valid >260 WCHAR path resolving to kernel32.dll (tests cold path hit, not just miss!) */
    WCHAR k32_full[512];
    DWORD klen = GetModuleFileNameW(k32, k32_full, 512);
    if (klen > 3 && k32_full[1] == L':') {
        /* Build C:\.\.\...\<rest> > 260 WCHARs */
        WCHAR padded[400];
        size_t pos = 0;
        padded[pos++] = k32_full[0];
        padded[pos++] = L':';
        padded[pos++] = L'\\';
        while (pos < 270) { padded[pos++] = L'.'; padded[pos++] = L'\\'; }
        wcscpy(padded + pos, k32_full + 3);
        size_t plen = wcslen(padded);
        CHECK(plen > 260, "padded k32 path len=%u", (unsigned)plen);
        USTR u_long_k32 = { (USHORT)(plen * 2), (USHORT)((plen + 1) * 2), padded };
        m = NULL;
        st = pLdrGetDllHandle(NULL, NULL, &u_long_k32, &m);
        CHECK(st == STATUS_SUCCESS && m == k32, "LdrGetDllHandle(>260 valid) st=0x%lx m=%p k32=%p", (unsigned long)st, m, k32);
        m = NULL;
        st = pLdrGetDllHandleEx(1, NULL, NULL, &u_long_k32, &m);
        CHECK(st == STATUS_SUCCESS && m == k32, "LdrGetDllHandleEx(>260 valid) st=0x%lx m=%p k32=%p", (unsigned long)st, m, k32);
    }

    /* Odd Length (valid odd byte + odd byte crossing into PAGE_NOACCESS) */
    WCHAR *end_k32 = (WCHAR *)(pair + 4096 - 24); /* 12 WCHARs = 24 bytes ("kernel32.dll") right before NOACCESS */
    memcpy(end_k32, k32_w, 24);
    USTR u_odd_fault = { 25, 26, end_k32 }; /* 25th byte is on na_page -> STATUS_ACCESS_VIOLATION */
    m = NULL;
    st = pLdrGetDllHandle(NULL, NULL, &u_odd_fault, &m);
    CHECK(st == STATUS_ACCESS_VIOLATION, "LdrGetDllHandle(odd tail fault) st=0x%lx", (unsigned long)st);
    st = pLdrGetDllHandleEx(1, NULL, NULL, &u_odd_fault, &m);
    CHECK(st == STATUS_ACCESS_VIOLATION, "LdrGetDllHandleEx(odd tail fault) st=0x%lx", (unsigned long)st);

    /* Exact 24 bytes before NOACCESS succeeds (SBO does not over-read) */
    USTR u_exact_edge = { 24, 24, end_k32 };
    m = NULL;
    st = pLdrGetDllHandle(NULL, NULL, &u_exact_edge, &m);
    CHECK(st == STATUS_SUCCESS && m == k32, "LdrGetDllHandle(exact page edge) st=0x%lx m=%p", (unsigned long)st, m);

    /* Invalid params & invalid pointers */
    CHECK(pLdrGetDllHandle(NULL, NULL, NULL, &m) == STATUS_INVALID_PARAMETER, "LdrGetDllHandle(NULL name)");
    CHECK(pLdrGetDllHandle(NULL, NULL, &u_k32, NULL) == STATUS_INVALID_PARAMETER, "LdrGetDllHandle(NULL out)");
    CHECK(pLdrGetDllHandleEx(3, NULL, NULL, &u_k32, &m) == STATUS_INVALID_PARAMETER, "LdrGetDllHandleEx(flags=3)");
    CHECK(pLdrGetDllHandleEx(8, NULL, NULL, &u_k32, &m) == STATUS_INVALID_PARAMETER, "LdrGetDllHandleEx(flags=8)");
    CHECK(pLdrGetDllHandleEx(1, NULL, NULL, NULL, &m) == STATUS_INVALID_PARAMETER, "LdrGetDllHandleEx(NULL name)");
    CHECK(pLdrGetDllHandle(NULL, NULL, (const USTR *)na_page, &m) == STATUS_ACCESS_VIOLATION, "LdrGetDllHandle(bad name ptr)");
    CHECK(pLdrGetDllHandle(NULL, NULL, &u_k32, (HMODULE *)na_page) == STATUS_ACCESS_VIOLATION, "LdrGetDllHandle(bad out ptr)");
    CHECK(pLdrGetDllHandleEx(1, NULL, NULL, (const USTR *)na_page, &m) == STATUS_ACCESS_VIOLATION, "LdrGetDllHandleEx(bad name ptr)");
    CHECK(pLdrGetDllHandleEx(1, NULL, NULL, &u_k32, (HMODULE *)na_page) == STATUS_ACCESS_VIOLATION, "LdrGetDllHandleEx(bad out ptr)");

    USTR u_badbuf = { 10, 10, (WCHAR *)na_page };
    CHECK(pLdrGetDllHandle(NULL, NULL, &u_badbuf, &m) == STATUS_ACCESS_VIOLATION, "LdrGetDllHandle(bad Buffer)");
    CHECK(pLdrGetDllHandleEx(1, NULL, NULL, &u_badbuf, &m) == STATUS_ACCESS_VIOLATION, "LdrGetDllHandleEx(bad Buffer)");

    USTR u_badbuf_long = { 600, 600, (WCHAR *)na_page };
    CHECK(pLdrGetDllHandle(NULL, NULL, &u_badbuf_long, &m) == STATUS_ACCESS_VIOLATION, "LdrGetDllHandle(bad Buffer >518)");
    CHECK(pLdrGetDllHandleEx(1, NULL, NULL, &u_badbuf_long, &m) == STATUS_ACCESS_VIOLATION, "LdrGetDllHandleEx(bad Buffer >518)");

    DWORD oldp = 0;
    VirtualProtect(pair, 4096, PAGE_READONLY, &oldp);
    CHECK(pLdrGetDllHandle(NULL, NULL, &u_k32, (HMODULE *)pair) == STATUS_ACCESS_VIOLATION, "LdrGetDllHandle(RO out)");
    CHECK(pLdrGetDllHandleEx(1, NULL, NULL, &u_k32, (HMODULE *)pair) == STATUS_ACCESS_VIOLATION, "LdrGetDllHandleEx(RO out)");

    VirtualFree(pair, 0, MEM_RELEASE);
}

/* ---- 3. H91-PRF-17: RtlCreateUnicodeStringFromAsciiz & RtlStringFromGUID ---- */
static volatile LONG g_veh_caught = 0;
static volatile DWORD g_veh_code = 0;
static void *g_veh_target = NULL;
static void *g_veh_resume_ip = NULL;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_target && ep->ExceptionRecord->ExceptionCode == (DWORD)STATUS_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1] >= (uintptr_t)g_veh_target &&
        (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1] < (uintptr_t)g_veh_target + 4096) {
        g_veh_caught++;
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        DWORD oldp = 0;
        VirtualProtect(g_veh_target, 4096, PAGE_READWRITE, &oldp);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    (void)g_veh_resume_ip;
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_rtl_strings_and_guid(void)
{
    uint8_t *pair = alloc_guarded_pair();
    CHECK(pair != NULL, "alloc_guarded_pair rtl");
    if (!pair) return;
    void *na_page = pair + 4096;

    /* RtlCreateUnicodeStringFromAsciiz: NULL & bad pointers */
    USTR s = {0};
    {
        XMM_GUARD_BEGIN();
        BOOLEAN r1 = pRtlCreateUstrA(NULL, "abc");
        BOOLEAN r2 = pRtlCreateUstrA(&s, NULL);
        BOOLEAN r3 = pRtlCreateUstrA((USTR *)na_page, "abc");
        BOOLEAN r4 = pRtlCreateUstrA(&s, (const char *)na_page);
        XMM_GUARD_END("RtlCreateUstrA(bad)");
        CHECK(!r1 && !r2 && !r3 && !r4, "RtlCreateUstrA bad inputs r=%d,%d,%d,%d", r1, r2, r3, r4);
    }

    /* Empty string */
    memset(&s, 0xCC, sizeof(s));
    {
        XMM_GUARD_BEGIN();
        BOOLEAN ok = pRtlCreateUstrA(&s, "");
        XMM_GUARD_END("RtlCreateUstrA(empty)");
        CHECK(ok && s.Length == 0 && s.MaximumLength == 2 && s.Buffer && s.Buffer[0] == 0,
              "RtlCreateUstrA(empty) ok=%d len=%u max=%u", ok, s.Length, s.MaximumLength);
        if (ok) pRtlFreeUstr(&s);
    }

    /* Short ASCII */
    {
        XMM_GUARD_BEGIN();
        BOOLEAN ok = pRtlCreateUstrA(&s, "Hello, Titania!");
        XMM_GUARD_END("RtlCreateUstrA(short ASCII)");
        CHECK(ok && s.Length == 30 && s.MaximumLength == 32 && wcscmp(s.Buffer, L"Hello, Titania!") == 0,
              "RtlCreateUstrA(short ASCII) ok=%d len=%u max=%u", ok, s.Length, s.MaximumLength);
        if (ok) pRtlFreeUstr(&s);
    }

    /* SBO boundaries: 255 (fast), 256 (slow), 400 (slow) */
    static const size_t lens[3] = { 255, 256, 400 };
    char abuf[416];
    for (int k = 0; k < 3; k++) {
        size_t n = lens[k];
        for (size_t i = 0; i < n; i++) abuf[i] = (char)('A' + (i % 26));
        abuf[n] = '\0';
        XMM_GUARD_BEGIN();
        BOOLEAN ok = pRtlCreateUstrA(&s, abuf);
        XMM_GUARD_END("RtlCreateUstrA(boundary)");
        int match = ok && s.Length == n * 2 && s.MaximumLength == (n + 1) * 2 && s.Buffer[n] == 0;
        for (size_t i = 0; match && i < n; i++) {
            if (s.Buffer[i] != (WCHAR)(unsigned char)abuf[i]) match = 0;
        }
        CHECK(match, "RtlCreateUstrA(len=%u)", (unsigned)n);
        if (ok) pRtlFreeUstr(&s);
    }

    /* Non-ASCII (delegates to cold ACP path, matches MultiByteToWideChar(CP_ACP)) */
    {
        const char non_ascii[] = "caf\xE9\xC3\xA9";
        WCHAR expect[32];
        int elen = MultiByteToWideChar(CP_ACP, 0, non_ascii, -1, expect, 32);
        CHECK(elen > 1, "MultiByteToWideChar reference");
        XMM_GUARD_BEGIN();
        BOOLEAN ok = pRtlCreateUstrA(&s, non_ascii);
        XMM_GUARD_END("RtlCreateUstrA(non-ASCII)");
        CHECK(ok && s.Length == (USHORT)((elen - 1) * 2) && s.MaximumLength == (USHORT)(elen * 2) &&
              memcmp(s.Buffer, expect, (size_t)elen * 2) == 0,
              "RtlCreateUstrA(non-ASCII) ok=%d len=%u expect=%d", ok, s.Length, elen);
        if (ok) pRtlFreeUstr(&s);
    }

    /* Unterminated ASCII string hitting PAGE_NOACCESS boundary -> FALSE (no crash) */
    memset(pair + 4096 - 16, 'Z', 16);
    {
        XMM_GUARD_BEGIN();
        BOOLEAN ok = pRtlCreateUstrA(&s, (const char *)(pair + 4096 - 16));
        XMM_GUARD_END("RtlCreateUstrA(unterm fault)");
        CHECK(!ok, "RtlCreateUstrA(unterminated page fault) returned %d", ok);
    }

    /* RtlStringFromGUID: NULL, valid, zero, 0xFF, unaligned */
    {
        const GUID g = { 0x12345678, 0x9abc, 0xdef0, { 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0 } };
        XMM_GUARD_BEGIN();
        NTSTATUS st1 = pRtlStringFromGUID(NULL, &s);
        NTSTATUS st2 = pRtlStringFromGUID(&g, NULL);
        NTSTATUS st3 = pRtlStringFromGUID(&g, &s);
        XMM_GUARD_END("RtlStringFromGUID(valid)");
        CHECK(st1 == STATUS_INVALID_PARAMETER && st2 == STATUS_INVALID_PARAMETER, "RtlStringFromGUID NULL params");
        CHECK(st3 == STATUS_SUCCESS && s.Length == 76 && s.MaximumLength == 78 &&
              wcscmp(s.Buffer, L"{12345678-9abc-def0-1234-56789abcdef0}") == 0,
              "RtlStringFromGUID(valid) st=0x%lx", (unsigned long)st3);
        if (st3 == STATUS_SUCCESS) pRtlFreeUstr(&s);
    }
    {
        const GUID gz = { 0 };
        NTSTATUS st = pRtlStringFromGUID(&gz, &s);
        CHECK(st == STATUS_SUCCESS && wcscmp(s.Buffer, L"{00000000-0000-0000-0000-000000000000}") == 0,
              "RtlStringFromGUID(zero)");
        if (st == STATUS_SUCCESS) pRtlFreeUstr(&s);

        GUID gf;
        memset(&gf, 0xFF, sizeof(gf));
        st = pRtlStringFromGUID(&gf, &s);
        CHECK(st == STATUS_SUCCESS && wcscmp(s.Buffer, L"{ffffffff-ffff-ffff-ffff-ffffffffffff}") == 0,
              "RtlStringFromGUID(0xFF)");
        if (st == STATUS_SUCCESS) pRtlFreeUstr(&s);

        /* Unaligned GUID pointer (+1 byte) */
        uint8_t raw[32];
        const GUID gu = { 0xdeadbeef, 0x1020, 0x3040, { 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0 } };
        memcpy(raw + 1, &gu, sizeof(gu));
        XMM_GUARD_BEGIN();
        st = pRtlStringFromGUID((const GUID *)(raw + 1), &s);
        XMM_GUARD_END("RtlStringFromGUID(unaligned)");
        CHECK(st == STATUS_SUCCESS && wcscmp(s.Buffer, L"{deadbeef-1020-3040-5060-708090a0b0c0}") == 0,
              "RtlStringFromGUID(unaligned)");
        if (st == STATUS_SUCCESS) pRtlFreeUstr(&s);
    }

    /* RtlStringFromGUID writing to RO output page: VEH flips to RW and continues cleanly (tests cold retry path!) */
    {
        DWORD oldp = 0;
        VirtualProtect(pair, 4096, PAGE_READONLY, &oldp);
        g_veh_caught = 0;
        g_veh_code = 0;
        g_veh_target = pair;
        PVOID vh = AddVectoredExceptionHandler(1, test_veh);
        const GUID g = { 0x01020304, 0x0506, 0x0708, { 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10 } };
        USTR *ro_s = (USTR *)pair;
        XMM_GUARD_BEGIN();
        NTSTATUS st = pRtlStringFromGUID(&g, ro_s);
        XMM_GUARD_END("RtlStringFromGUID(RO VEH continue)");
        RemoveVectoredExceptionHandler(vh);
        g_veh_target = NULL;
        CHECK(g_veh_caught == 1 && g_veh_code == (DWORD)STATUS_ACCESS_VIOLATION,
              "RtlStringFromGUID RO VEH caught=%ld code=0x%lx", g_veh_caught, (unsigned long)g_veh_code);
        CHECK(st == STATUS_SUCCESS && ro_s->Length == 76 && ro_s->MaximumLength == 78 &&
              wcscmp(ro_s->Buffer, L"{01020304-0506-0708-090a-0b0c0d0e0f10}") == 0,
              "RtlStringFromGUID RO VEH retry result st=0x%lx", (unsigned long)st);
        if (st == STATUS_SUCCESS) pRtlFreeUstr(ro_s);
    }

    VirtualFree(pair, 0, MEM_RELEASE);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pActFast = (pRtlActivateActCtxUnsafeFast_t)GetProcAddress(ntdll, "RtlActivateActivationContextUnsafeFast");
    pDeactFast = (pRtlDeactivateActCtxUnsafeFast_t)GetProcAddress(ntdll, "RtlDeactivateActivationContextUnsafeFast");
    pLdrGetDllHandle = (pLdrGetDllHandle_t)GetProcAddress(ntdll, "LdrGetDllHandle");
    pLdrGetDllHandleEx = (pLdrGetDllHandleEx_t)GetProcAddress(ntdll, "LdrGetDllHandleEx");
    pLdrUnloadDll = (pLdrUnloadDll_t)GetProcAddress(ntdll, "LdrUnloadDll");
    pRtlCreateUstrA = (pRtlCreateUnicodeStringFromAsciiz_t)GetProcAddress(ntdll, "RtlCreateUnicodeStringFromAsciiz");
    pRtlFreeUstr = (pRtlFreeUnicodeString_t)GetProcAddress(ntdll, "RtlFreeUnicodeString");
    pRtlStringFromGUID = (pRtlStringFromGUID_t)GetProcAddress(ntdll, "RtlStringFromGUID");

    CHECK(pActFast && pDeactFast && pLdrGetDllHandle && pLdrGetDllHandleEx &&
          pRtlCreateUstrA && pRtlFreeUstr && pRtlStringFromGUID, "resolve ntdll exports");

    test_actctx();
    test_ldr_get_dll_handle();
    test_rtl_strings_and_guid();

    if (g_fails == 0) {
        printf("TEST_H91_P1_PERF3_1440 OK (%ld checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H91_P1_PERF3_1440 FAILED (%ld/%ld failed)\n", g_fails, g_checks);
    return 1;
}

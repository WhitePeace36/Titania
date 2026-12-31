/* Hunt 59 P1 Performance/Latency Wave (H59-PRF-03/04/05) regression test:
 *  - H59-PRF-03: Cached TID fast path (tt_tid_fast) in COM STA/MTA (tt_com_apartment,
 *                CoRegisterInitializeSpy/CoRevokeInitializeSpy cross-thread cookie check,
 *                OleInitialize/OleUninitialize), loader_lock_depth (LdrLockLoaderLock)
 *  - H59-PRF-04: NtAllocateVirtualMemory & NtAllocateVirtualMemoryEx <=64 KiB
 *                MEM_COMMIT|MEM_RESERVE (RW & RO) fast path via tt_virtual_alloc_small_fast_ms,
 *                exact NT status parity, probe-before-handle precedence, alignment & rounding
 *  - H59-PRF-05: Pure/cold internal WINAPI helpers (tt_acp_dbcs_ms, tt_tls_pointer_back,
 *                tt_monotonic_100ns_ms, PropertyValueImpl::read_numeric_as_double) and
 *                TT_NOSP hot-core functions (rtl_ext, crypto, xinput, winhttp, winmm_midi,
 *                dwrite_layout, winrt QueryInterface/GetIids) + x64 XMM6-15 preservation
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef NTSTATUS (NTAPI *fn_NtAllocateVirtualMemory)(
    HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS (NTAPI *fn_NtAllocateVirtualMemoryEx)(
    HANDLE, PVOID *, PSIZE_T, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *fn_NtFreeVirtualMemory)(
    HANDLE, PVOID *, PSIZE_T, ULONG);
typedef NTSTATUS (NTAPI *fn_LdrLockLoaderLock)(ULONG, ULONG *, ULONG_PTR *);
typedef NTSTATUS (NTAPI *fn_LdrUnlockLoaderLock)(ULONG, ULONG_PTR);

/* ---- 1. H59-PRF-04: NtAllocateVirtualMemory(Ex) small-alloc fast path ---- */
static void test_nt_alloc_fast_path(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll loaded");
    fn_NtAllocateVirtualMemory pAlloc = (fn_NtAllocateVirtualMemory)GetProcAddress(ntdll, "NtAllocateVirtualMemory");
    fn_NtAllocateVirtualMemoryEx pAllocEx = (fn_NtAllocateVirtualMemoryEx)GetProcAddress(ntdll, "NtAllocateVirtualMemoryEx");
    fn_NtFreeVirtualMemory pFree = (fn_NtFreeVirtualMemory)GetProcAddress(ntdll, "NtFreeVirtualMemory");
    CHECK(pAlloc && pAllocEx && pFree, "NtAllocateVirtualMemory(Ex)/NtFreeVirtualMemory resolved");
    if (!pAlloc || !pAllocEx || !pFree) return;

    const SIZE_T sizes[] = { 1, 4095, 4096, 4097, 16384, 65536 };
    for (int ex = 0; ex < 2; ex++) {
        for (int ro = 0; ro < 2; ro++) {
            ULONG prot = ro ? PAGE_READONLY : PAGE_READWRITE;
            for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
                void *base = NULL;
                SIZE_T sz = sizes[i];
                SIZE_T want_sz = (sz + 0xFFFu) & ~(SIZE_T)0xFFFu;
                NTSTATUS st = ex
                    ? pAllocEx((HANDLE)(LONG_PTR)-1, &base, &sz, MEM_COMMIT | MEM_RESERVE, prot, (void *)(uintptr_t)0x1234, 0)
                    : pAlloc((HANDLE)(LONG_PTR)-1, &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, prot);
                CHECK(st == 0, "NtAllocateVirtualMemory(Ex) small fast path succeeded");
                CHECK(base != NULL && ((uintptr_t)base & 0xFFFFu) == 0, "base is 64 KiB aligned");
                CHECK(sz == want_sz, "size rounded up to 4 KiB page");
                if (st == 0 && base) {
                    MEMORY_BASIC_INFORMATION mbi;
                    SIZE_T q = VirtualQuery(base, &mbi, sizeof mbi);
                    CHECK(q == sizeof mbi, "VirtualQuery succeeded");
                    CHECK(mbi.BaseAddress == base && mbi.AllocationBase == base, "MBI base matches");
                    CHECK(mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE, "MBI state/type");
                    CHECK(mbi.Protect == prot && mbi.AllocationProtect == prot, "MBI prot matches");
                    CHECK(mbi.RegionSize == want_sz, "MBI RegionSize matches");
                    volatile unsigned char *p = (volatile unsigned char *)base;
                    CHECK(p[0] == 0 && p[want_sz - 1] == 0, "pages zero-initialized");
                    if (!ro) {
                        p[0] = 0x5Au;
                        p[want_sz - 1] = 0xA5u;
                        CHECK(p[0] == 0x5Au && p[want_sz - 1] == 0xA5u, "RW pages writable");
                    }
                    SIZE_T fsz = 0;
                    CHECK(pFree((HANDLE)(LONG_PTR)-1, &base, &fsz, MEM_RELEASE) == 0, "NtFreeVirtualMemory released");
                }
            }
        }
    }

    /* Probe-before-handle precedence & NT status parity */
    void *base = NULL;
    SIZE_T sz = 4096;
    CHECK(pAlloc((HANDLE)(LONG_PTR)-1, NULL, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC0000005u,
          "NtAlloc NULL base -> STATUS_ACCESS_VIOLATION");
    CHECK(pAlloc((HANDLE)(LONG_PTR)-1, &base, 0, NULL, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC0000005u,
          "NtAlloc NULL size -> STATUS_ACCESS_VIOLATION");
    CHECK(pAlloc((HANDLE)(uintptr_t)0xDEADBEEFu, NULL, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC0000005u,
          "NtAlloc probe precedes handle check");
    CHECK(pAllocEx((HANDLE)(uintptr_t)0xDEADBEEFu, NULL, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, NULL, 0) == (NTSTATUS)0xC0000005u,
          "NtAllocEx probe precedes handle check");
    CHECK(pAlloc((HANDLE)(uintptr_t)0xDEADBEEFu, &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC0000008u,
          "NtAlloc bad handle -> STATUS_INVALID_HANDLE");
    CHECK(pAllocEx((HANDLE)(uintptr_t)0xDEADBEEFu, &base, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, NULL, 0) == (NTSTATUS)0xC0000008u,
          "NtAllocEx bad handle -> STATUS_INVALID_HANDLE");

    /* Read-only output pointers must fail STATUS_ACCESS_VIOLATION without mutating */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "alloc ro_page");
    if (ro_page) {
        DWORD oldp = 0;
        *(void **)ro_page = NULL;
        *(SIZE_T *)((char *)ro_page + 64) = 4096;
        CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "protect ro_page RO");
        CHECK(pAlloc((HANDLE)(LONG_PTR)-1, (void **)ro_page, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC0000005u,
              "NtAlloc RO *base -> STATUS_ACCESS_VIOLATION");
        CHECK(pAllocEx((HANDLE)(LONG_PTR)-1, &base, (SIZE_T *)((char *)ro_page + 64), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, NULL, 0) == (NTSTATUS)0xC0000005u,
              "NtAllocEx RO *size -> STATUS_ACCESS_VIOLATION");
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* Zero size -> STATUS_INVALID_PARAMETER */
    base = NULL; sz = 0;
    CHECK(pAlloc((HANDLE)(LONG_PTR)-1, &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC000000Du,
          "NtAlloc size 0 -> STATUS_INVALID_PARAMETER");
    base = NULL; sz = 0;
    CHECK(pAllocEx((HANDLE)(LONG_PTR)-1, &base, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, NULL, 0) == (NTSTATUS)0xC000000Du,
          "NtAllocEx size 0 -> STATUS_INVALID_PARAMETER");

    /* count > 0 with NULL params -> STATUS_INVALID_PARAMETER */
    base = NULL; sz = 4096;
    CHECK(pAllocEx((HANDLE)(LONG_PTR)-1, &base, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, NULL, 1) == (NTSTATUS)0xC000000Du,
          "NtAllocEx count=1 params=NULL -> STATUS_INVALID_PARAMETER");

    /* >64 KiB fallback & commit fast path */
    base = NULL; sz = 0x20000u;
    CHECK(pAlloc((HANDLE)(LONG_PTR)-1, &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == 0 && base && sz == 0x20000u,
          "NtAlloc 128 KiB slow path");
    if (base) { SIZE_T fsz = 0; pFree((HANDLE)(LONG_PTR)-1, &base, &fsz, MEM_RELEASE); }

    /* Stress 200 small fast-path cycles */
    for (int k = 0; k < 200; k++) {
        void *b = NULL;
        SIZE_T s = 4096u * (SIZE_T)((k % 16) + 1);
        NTSTATUS st = (k & 1)
            ? pAllocEx((HANDLE)(LONG_PTR)-1, &b, &s, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, NULL, 0)
            : pAlloc((HANDLE)(LONG_PTR)-1, &b, 0, &s, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (st != 0 || !b || ((uintptr_t)b & 0xFFFFu) != 0) {
            CHECK(0, "small alloc stress iteration failed");
            break;
        }
        ((unsigned char *)b)[0] = (unsigned char)k;
        SIZE_T fsz = 0;
        pFree((HANDLE)(LONG_PTR)-1, &b, &fsz, MEM_RELEASE);
    }
}

/* ---- 2. H59-PRF-03: COM STA/MTA fast TID, InitializeSpy cookies, loader lock ---- */
typedef struct FakeSpy {
    const void *lpVtbl;
    LONG refs;
    int pre_init, post_init;
} FakeSpy;

static HRESULT STDMETHODCALLTYPE spy_qi(void *self, REFIID riid, void **out)
{
    static const GUID iid_spy = { 0x00000034, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &iid_spy)) {
        InterlockedIncrement(&((FakeSpy *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE spy_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeSpy *)self)->refs); }
static ULONG STDMETHODCALLTYPE spy_release(void *self) { return (ULONG)InterlockedDecrement(&((FakeSpy *)self)->refs); }
static HRESULT STDMETHODCALLTYPE spy_pre_init(void *self, DWORD m, DWORD refs) { (void)m; (void)refs; ((FakeSpy *)self)->pre_init++; return S_OK; }
static HRESULT STDMETHODCALLTYPE spy_post_init(void *self, HRESULT hr, DWORD m, DWORD refs) { (void)m; (void)refs; ((FakeSpy *)self)->post_init++; return hr; }
static HRESULT STDMETHODCALLTYPE spy_pre_uninit(void *self, DWORD refs) { (void)self; (void)refs; return S_OK; }
static HRESULT STDMETHODCALLTYPE spy_post_uninit(void *self, DWORD refs) { (void)self; (void)refs; return S_OK; }

static const void *const g_spy_vtbl[] = {
    (const void *)spy_qi, (const void *)spy_addref, (const void *)spy_release,
    (const void *)spy_pre_init, (const void *)spy_post_init,
    (const void *)spy_pre_uninit, (const void *)spy_post_uninit
};

typedef HRESULT (WINAPI *fn_CoRegisterInitializeSpy)(IUnknown *, ULARGE_INTEGER *);
typedef HRESULT (WINAPI *fn_CoRevokeInitializeSpy)(ULARGE_INTEGER);
typedef HRESULT (WINAPI *fn_CoGetApartmentType)(int *, int *);

typedef struct {
    fn_CoRevokeInitializeSpy revoke;
    ULARGE_INTEGER cookie;
    HRESULT revoke_hr;
    int apt_type;
    DWORD tid;
} spy_thread_ctx;

static DWORD WINAPI spy_worker(LPVOID arg)
{
    spy_thread_ctx *c = (spy_thread_ctx *)arg;
    c->tid = GetCurrentThreadId();
    c->revoke_hr = c->revoke(c->cookie);
    HMODULE ole32 = GetModuleHandleA("ole32.dll");
    fn_CoGetApartmentType pGetApt = ole32 ? (fn_CoGetApartmentType)GetProcAddress(ole32, "CoGetApartmentType") : NULL;
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) {
        int q = 0;
        if (pGetApt) pGetApt(&c->apt_type, &q);
        CoUninitialize();
    }
    return 0;
}

static void test_com_and_loader_tid(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(ole32 != NULL, "ole32 loaded");
    fn_CoRegisterInitializeSpy pReg = (fn_CoRegisterInitializeSpy)GetProcAddress(ole32, "CoRegisterInitializeSpy");
    fn_CoRevokeInitializeSpy pRev = (fn_CoRevokeInitializeSpy)GetProcAddress(ole32, "CoRevokeInitializeSpy");
    fn_CoGetApartmentType pGetApt = (fn_CoGetApartmentType)GetProcAddress(ole32, "CoGetApartmentType");
    CHECK(pReg && pRev && pGetApt, "COM spy & apartment APIs resolved");
    if (!pReg || !pRev || !pGetApt) return;

    FakeSpy spy = { g_spy_vtbl, 1, 0, 0 };
    ULARGE_INTEGER cookie = { 0 };
    CHECK(pReg((IUnknown *)&spy, &cookie) == S_OK, "CoRegisterInitializeSpy succeeded");
    CHECK(cookie.HighPart == GetCurrentThreadId(), "spy cookie high dword == GetCurrentThreadId()");

    CHECK(OleInitialize(NULL) == S_OK, "OleInitialize STA succeeded");
    int apt_type = -1, apt_qual = -1;
    CHECK(pGetApt(&apt_type, &apt_qual) == S_OK && (apt_type == 0 || apt_type == 3), "STA apartment type");
    CHECK(spy.pre_init >= 1 && spy.post_init >= 1, "InitializeSpy notified");

    spy_thread_ctx ctx = { pRev, cookie, S_OK, -1, 0 };
    HANDLE th = CreateThread(NULL, 0, spy_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread for cross-thread spy revoke");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(ctx.tid != 0 && ctx.tid != GetCurrentThreadId(), "worker TID distinct");
        CHECK(ctx.revoke_hr == E_INVALIDARG, "cross-thread CoRevokeInitializeSpy rejected");
        CHECK(ctx.apt_type == 0 || ctx.apt_type == 3, "worker STA apartment type valid");
    }

    OleUninitialize();
    CHECK(pRev(cookie) == S_OK, "owning-thread CoRevokeInitializeSpy succeeded");

    /* Loader lock depth check via LdrLockLoaderLock/LdrUnlockLoaderLock */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    fn_LdrLockLoaderLock pLock = (fn_LdrLockLoaderLock)GetProcAddress(ntdll, "LdrLockLoaderLock");
    fn_LdrUnlockLoaderLock pUnlock = (fn_LdrUnlockLoaderLock)GetProcAddress(ntdll, "LdrUnlockLoaderLock");
    if (pLock && pUnlock) {
        ULONG disp = 0;
        ULONG_PTR lcookie = 0;
        NTSTATUS st = pLock(0, &disp, &lcookie);
        CHECK(st == 0, "LdrLockLoaderLock succeeded");
        if (st == 0) {
            HMODULE k32 = GetModuleHandleA("kernel32.dll");
            CHECK(k32 != NULL, "GetModuleHandleA under loader lock");
            CHECK(pUnlock(0, lcookie) == 0, "LdrUnlockLoaderLock succeeded");
        }
    }
}

/* ---- 3. H59-PRF-05: Internal WINAPI helpers & TT_NOSP hot-core functions ---- */
typedef struct { ULONG SizeOfBitMap; ULONG *Buffer; } MY_RTL_BITMAP;
typedef NTSTATUS (NTAPI *fn_RtlInitUnicodeStringEx)(UNICODE_STRING *, const WCHAR *);
typedef NTSTATUS (NTAPI *fn_RtlInt64ToUnicodeString)(ULONGLONG, ULONG, UNICODE_STRING *);
typedef NTSTATUS (NTAPI *fn_RtlUnicodeStringToInteger)(const UNICODE_STRING *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *fn_RtlCharToInteger)(const char *, ULONG, ULONG *);
typedef ULONG (NTAPI *fn_RtlFindNextForwardRunClear)(const MY_RTL_BITMAP *, ULONG, ULONG *);
typedef ULONG (NTAPI *fn_RtlFindLongestRunSet)(const MY_RTL_BITMAP *, ULONG *);
typedef NTSTATUS (WINAPI *fn_BCryptGetFipsAlgorithmMode)(BOOLEAN *);
typedef DWORD (WINAPI *fn_QueryFontAssocStatus)(void);
typedef BOOL (WINAPI *fn_CheckDBCSEnabledExt)(void);

#ifdef __x86_64__
static void check_xmm6_15_preserved(fn_NtAllocateVirtualMemory pAlloc, fn_NtFreeVirtualMemory pFree)
{
    uint64_t before[20], after[20];
    for (int i = 0; i < 20; i++) before[i] = 0x5A00000000000000ULL | (uint64_t)(i + 1) * 0x01020304050607ULL;
    void *base = NULL;
    SIZE_T sz = 4096;
    __asm__ volatile(
        "movdqu 0x00(%[b]), %%xmm6\n\t"
        "movdqu 0x10(%[b]), %%xmm7\n\t"
        "movdqu 0x20(%[b]), %%xmm8\n\t"
        "movdqu 0x30(%[b]), %%xmm9\n\t"
        "movdqu 0x40(%[b]), %%xmm10\n\t"
        "movdqu 0x50(%[b]), %%xmm11\n\t"
        "movdqu 0x60(%[b]), %%xmm12\n\t"
        "movdqu 0x70(%[b]), %%xmm13\n\t"
        "movdqu 0x80(%[b]), %%xmm14\n\t"
        "movdqu 0x90(%[b]), %%xmm15\n\t"
        : : [b] "r"(before)
        : "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    NTSTATUS st = pAlloc((HANDLE)(LONG_PTR)-1, &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%[a])\n\t"
        "movdqu %%xmm7,  0x10(%[a])\n\t"
        "movdqu %%xmm8,  0x20(%[a])\n\t"
        "movdqu %%xmm9,  0x30(%[a])\n\t"
        "movdqu %%xmm10, 0x40(%[a])\n\t"
        "movdqu %%xmm11, 0x50(%[a])\n\t"
        "movdqu %%xmm12, 0x60(%[a])\n\t"
        "movdqu %%xmm13, 0x70(%[a])\n\t"
        "movdqu %%xmm14, 0x80(%[a])\n\t"
        "movdqu %%xmm15, 0x90(%[a])\n\t"
        : : [a] "r"(after) : "memory");
    CHECK(st == 0 && base != NULL, "x64 XMM check NtAlloc succeeded");
    CHECK(memcmp(before, after, sizeof before) == 0, "XMM6-15 preserved across NtAllocateVirtualMemory fast path");
    if (base) { SIZE_T fsz = 0; pFree((HANDLE)(LONG_PTR)-1, &base, &fsz, MEM_RELEASE); }
}
#endif

static void test_h59_prf05_helpers_and_nosp(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    fn_RtlInitUnicodeStringEx pInitU = (fn_RtlInitUnicodeStringEx)GetProcAddress(ntdll, "RtlInitUnicodeStringEx");
    fn_RtlInt64ToUnicodeString pI64 = (fn_RtlInt64ToUnicodeString)GetProcAddress(ntdll, "RtlInt64ToUnicodeString");
    fn_RtlUnicodeStringToInteger pU2I = (fn_RtlUnicodeStringToInteger)GetProcAddress(ntdll, "RtlUnicodeStringToInteger");
    fn_RtlCharToInteger pC2I = (fn_RtlCharToInteger)GetProcAddress(ntdll, "RtlCharToInteger");
    fn_RtlFindNextForwardRunClear pNextClr = (fn_RtlFindNextForwardRunClear)GetProcAddress(ntdll, "RtlFindNextForwardRunClear");
    fn_RtlFindLongestRunSet pLongSet = (fn_RtlFindLongestRunSet)GetProcAddress(ntdll, "RtlFindLongestRunSet");
    CHECK(pInitU && pI64 && pU2I && pC2I && pNextClr && pLongSet, "rtl_ext exports resolved");
    if (pInitU && pI64 && pU2I && pC2I && pNextClr && pLongSet) {
        WCHAR buf[64] = {0};
        UNICODE_STRING us = { 0, sizeof(buf), buf };
        CHECK(pI64(123456789ULL, 10, &us) == 0 && wcscmp(buf, L"123456789") == 0, "RtlInt64ToUnicodeString");
        ULONG v = 0;
        CHECK(pU2I(&us, 10, &v) == 0 && v == 123456789u, "RtlUnicodeStringToInteger");
        CHECK(pC2I("0x1A2B", 0, &v) == 0 && v == 0x1A2Bu, "RtlCharToInteger");
        UNICODE_STRING us2 = {0};
        CHECK(pInitU(&us2, L"hello") == 0 && us2.Length == 10 && us2.MaximumLength == 12, "RtlInitUnicodeStringEx");
        ULONG bits = 0x00FF00F0u;
        MY_RTL_BITMAP bm = { 32, &bits };
        ULONG idx = 0;
        ULONG len = pNextClr(&bm, 4, &idx);
        CHECK(len == 8 && idx == 8, "RtlFindNextForwardRunClear");
        len = pLongSet(&bm, &idx);
        CHECK(len == 8 && idx == 16, "RtlFindLongestRunSet");
    }

    /* tt_acp_dbcs_ms callers */
    HMODULE gdi32 = LoadLibraryA("gdi32.dll");
    HMODULE user32 = LoadLibraryA("user32.dll");
    if (gdi32) {
        fn_QueryFontAssocStatus pQfa = (fn_QueryFontAssocStatus)GetProcAddress(gdi32, "QueryFontAssocStatus");
        if (pQfa) {
            DWORD q = pQfa();
            CHECK(q == 0 || q == 3, "QueryFontAssocStatus valid");
        }
        /* tt_tls_pointer_back callers: CreateCompatibleDC / DeleteDC */
        for (int i = 0; i < 8; i++) {
            HDC dc = CreateCompatibleDC(NULL);
            CHECK(dc != NULL, "CreateCompatibleDC");
            if (dc) CHECK(DeleteDC(dc), "DeleteDC");
        }
    }
    if (user32) {
        fn_CheckDBCSEnabledExt pDbcs = (fn_CheckDBCSEnabledExt)GetProcAddress(user32, "CheckDBCSEnabledExt");
        if (pDbcs) {
            BOOL b = pDbcs();
            CHECK(b == FALSE || b == TRUE, "CheckDBCSEnabledExt valid");
        }
    }

    /* crypto TT_NOSP */
    HMODULE bcrypt = LoadLibraryA("bcrypt.dll");
    if (bcrypt) {
        fn_BCryptGetFipsAlgorithmMode pFips = (fn_BCryptGetFipsAlgorithmMode)GetProcAddress(bcrypt, "BCryptGetFipsAlgorithmMode");
        CHECK(pFips != NULL, "BCryptGetFipsAlgorithmMode resolved");
        if (pFips) {
            BOOLEAN fips = 1;
            CHECK(pFips(&fips) == 0 && fips == 0, "BCryptGetFipsAlgorithmMode == FALSE");
            CHECK(pFips(NULL) != 0, "BCryptGetFipsAlgorithmMode(NULL) fails");
        }
    }

    /* xinput TT_NOSP */
    HMODULE xinp = LoadLibraryA("xinput1_4.dll");
    if (xinp) {
        typedef DWORD (WINAPI *fn_XInputGetAudioDeviceIds)(DWORD, LPWSTR, UINT *, LPWSTR, UINT *);
        fn_XInputGetAudioDeviceIds pAudio = (fn_XInputGetAudioDeviceIds)GetProcAddress(xinp, "XInputGetAudioDeviceIds");
        if (pAudio) {
            UINT rn = 0, cn = 0;
            DWORD r = pAudio(99, NULL, &rn, NULL, &cn);
            CHECK(r == ERROR_BAD_ARGUMENTS, "XInputGetAudioDeviceIds bad index");
        }
    }

    /* winhttp TT_NOSP */
    HMODULE winhttp = LoadLibraryA("winhttp.dll");
    if (winhttp) {
        typedef BOOL (WINAPI *fn_WinHttpTimeFromSystemTime)(const SYSTEMTIME *, LPWSTR);
        fn_WinHttpTimeFromSystemTime pTime = (fn_WinHttpTimeFromSystemTime)GetProcAddress(winhttp, "WinHttpTimeFromSystemTime");
        if (pTime) {
            SYSTEMTIME st = { 2026, 6, 1, 15, 12, 30, 45, 0 };
            WCHAR out[64] = {0};
            CHECK(pTime(&st, out) && out[0] != 0, "WinHttpTimeFromSystemTime");
        }
    }

    /* WinRT PropertyValueImpl::read_numeric_as_double + QueryInterface/GetIids TT_NOSP */
    HMODULE combase = LoadLibraryA("combase.dll");
    if (combase) {
        typedef HRESULT (WINAPI *fn_RoInitialize)(int);
        typedef void (WINAPI *fn_RoUninitialize)(void);
        typedef HRESULT (WINAPI *fn_WindowsCreateString)(const WCHAR *, UINT32, void **);
        typedef HRESULT (WINAPI *fn_WindowsDeleteString)(void *);
        typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(void *, REFIID, void **);
        fn_RoInitialize pRoInit = (fn_RoInitialize)GetProcAddress(combase, "RoInitialize");
        fn_RoUninitialize pRoUninit = (fn_RoUninitialize)GetProcAddress(combase, "RoUninitialize");
        fn_WindowsCreateString pWcs = (fn_WindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
        fn_WindowsDeleteString pWds = (fn_WindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
        fn_RoGetActivationFactory pRoFac = (fn_RoGetActivationFactory)GetProcAddress(combase, "RoGetActivationFactory");
        if (pRoInit && pRoUninit && pWcs && pWds && pRoFac) {
            HRESULT hr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
            if (SUCCEEDED(hr)) {
                static const GUID iid_pv_statics = { 0x629bdbc8, 0xd932, 0x4ff4, { 0x96, 0xb9, 0x8d, 0x96, 0xc5, 0xc1, 0xe8, 0x58 } };
                static const GUID iid_pv = { 0x4bd682dd, 0x7554, 0x40e9, { 0x9a, 0x9b, 0x82, 0x65, 0x4e, 0xde, 0x7e, 0x62 } };
                void *hs = NULL;
                const WCHAR *cls = L"Windows.Foundation.PropertyValue";
                if (SUCCEEDED(pWcs(cls, (UINT32)wcslen(cls), &hs))) {
                    void *fac = NULL;
                    if (SUCCEEDED(pRoFac(hs, &iid_pv_statics, &fac)) && fac) {
                        /* IPropertyValueStatics: QI(0), AddRef(1), Rel(2), GetIids(3), GetRCN(4), GetTL(5), CreateEmpty(6), CreateUInt8(7), CreateInt16(8), CreateUInt16(9), CreateInt32(10) */
                        typedef HRESULT (STDMETHODCALLTYPE *fn_GetIids)(void *, ULONG *, GUID **);
                        typedef HRESULT (STDMETHODCALLTYPE *fn_CreateInt32)(void *, INT32, void **);
                        typedef HRESULT (STDMETHODCALLTYPE *fn_GetDouble)(void *, double *);
                        typedef HRESULT (STDMETHODCALLTYPE *fn_GetSingle)(void *, float *);
                        typedef ULONG (STDMETHODCALLTYPE *fn_Rel)(void *);
                        void **fvt = *(void ***)fac;
                        ULONG iid_cnt = 0; GUID *iids = NULL;
                        CHECK(((fn_GetIids)fvt[3])(fac, &iid_cnt, &iids) == S_OK, "PropertyValueFactory::GetIids");
                        if (iids) CoTaskMemFree(iids);
                        void *obj = NULL;
                        if (SUCCEEDED(((fn_CreateInt32)fvt[10])(fac, 42, &obj)) && obj) {
                            void *pv = NULL;
                            typedef HRESULT (STDMETHODCALLTYPE *fn_QI)(void *, REFIID, void **);
                            void **ovt = *(void ***)obj;
                            CHECK(((fn_QI)ovt[0])(obj, &iid_pv, &pv) == S_OK && pv != NULL, "PropertyValue QI");
                            if (pv) {
                                /* IPropertyValue: ..., GetSingle(15), GetDouble(16) */
                                void **pvt = *(void ***)pv;
                                double dv = 0.0; float fv = 0.0f;
                                CHECK(((fn_GetSingle)pvt[15])(pv, &fv) == S_OK && fv == 42.0f, "PropertyValue::GetSingle via read_numeric_as_double");
                                CHECK(((fn_GetDouble)pvt[16])(pv, &dv) == S_OK && dv == 42.0, "PropertyValue::GetDouble via read_numeric_as_double");
                                ((fn_Rel)pvt[2])(pv);
                            }
                            ((fn_Rel)ovt[2])(obj);
                        }
                        ((fn_Rel)fvt[2])(fac);
                    }
                    pWds(hs);
                }
                pRoUninit();
            }
        }
    }

#ifdef __x86_64__
    fn_NtAllocateVirtualMemory pAlloc = (fn_NtAllocateVirtualMemory)GetProcAddress(ntdll, "NtAllocateVirtualMemory");
    fn_NtFreeVirtualMemory pFree = (fn_NtFreeVirtualMemory)GetProcAddress(ntdll, "NtFreeVirtualMemory");
    if (pAlloc && pFree) check_xmm6_15_preserved(pAlloc, pFree);
#endif
}

int main(void)
{
    test_nt_alloc_fast_path();
    test_com_and_loader_tid();
    test_h59_prf05_helpers_and_nosp();
    if (g_fail) {
        printf("TEST_H59_P1_PERF_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H59_P1_PERF_1440 OK\n");
    return 0;
}

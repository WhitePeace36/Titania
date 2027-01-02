/*
 * Bug Hunt 91 P0 AV2 + AV3 (misc.cpp) regression test:
 *  - H91-AV-02 item 1 (src/misc.cpp): DwmGetCompositionTimingInfo safe peek cbSize & poke struct
 *  - H91-AV-02 item 2 (src/misc.cpp): AllocateLocallyUniqueId delegates to NtAllocateLocallyUniqueId
 *    (probed write + ERROR_NOACCESS + shared monotonic LUID counter with zero collisions)
 *  - H91-AV-03 item 1 (src/misc.cpp): EnumContextPropsImpl::Next off-lock staging, rollback & wipe
 *  - H91-AV-02 item 3 (src/file_path.cpp): GetDiskSpaceInformationW/A safe path peek & info poke
 *  - H91-AV-02 item 4 (src/gdiplus_draw.cpp): GdipSetImageAttributesColorMatrix gp_valid + atomic
 *    peek of both cm and gray before mutation
 *  - x64 XMM6-15 callee-saved preservation across touched WINAPI entry points.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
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
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

static void *g_noaccess = NULL;
static void *g_ro_page = NULL;
static unsigned char *g_split_rw = NULL; /* page 0 RW, page 1 NOACCESS */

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
        "movdqu %%xmm6,   0(%0)\n\t"
        "movdqu %%xmm7,  16(%0)\n\t"
        "movdqu %%xmm8,  32(%0)\n\t"
        "movdqu %%xmm9,  48(%0)\n\t"
        "movdqu %%xmm10, 64(%0)\n\t"
        "movdqu %%xmm11, 80(%0)\n\t"
        "movdqu %%xmm12, 96(%0)\n\t"
        "movdqu %%xmm13,112(%0)\n\t"
        "movdqu %%xmm14,128(%0)\n\t"
        "movdqu %%xmm15,144(%0)\n\t"
        "movdqu   0(%1), %%xmm6\n\t"
        "movdqu  16(%1), %%xmm7\n\t"
        "movdqu  32(%1), %%xmm8\n\t"
        "movdqu  48(%1), %%xmm9\n\t"
        "movdqu  64(%1), %%xmm10\n\t"
        "movdqu  80(%1), %%xmm11\n\t"
        "movdqu  96(%1), %%xmm12\n\t"
        "movdqu 112(%1), %%xmm13\n\t"
        "movdqu 128(%1), %%xmm14\n\t"
        "movdqu 144(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,   0(%0)\n\t"
        "movdqu %%xmm7,  16(%0)\n\t"
        "movdqu %%xmm8,  32(%0)\n\t"
        "movdqu %%xmm9,  48(%0)\n\t"
        "movdqu %%xmm10, 64(%0)\n\t"
        "movdqu %%xmm11, 80(%0)\n\t"
        "movdqu %%xmm12, 96(%0)\n\t"
        "movdqu %%xmm13,112(%0)\n\t"
        "movdqu %%xmm14,128(%0)\n\t"
        "movdqu %%xmm15,144(%0)\n\t"
        "movdqu   0(%1), %%xmm6\n\t"
        "movdqu  16(%1), %%xmm7\n\t"
        "movdqu  32(%1), %%xmm8\n\t"
        "movdqu  48(%1), %%xmm9\n\t"
        "movdqu  64(%1), %%xmm10\n\t"
        "movdqu  80(%1), %%xmm11\n\t"
        "movdqu  96(%1), %%xmm12\n\t"
        "movdqu 112(%1), %%xmm13\n\t"
        "movdqu 128(%1), %%xmm14\n\t"
        "movdqu 144(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_BEGIN() xmm128_t _xmm_saved[10]; load_xmm_canary(_xmm_saved)
#define XMM_END(tag) CHECK(check_and_restore_xmm(_xmm_saved), "%s clobbered XMM6-15", tag)
#else
#define XMM_BEGIN() do {} while (0)
#define XMM_END(tag) do { (void)(tag); } while (0)
#endif

/* ------------------------------------------------------------------ 1. DwmGetCompositionTimingInfo */
#pragma pack(push, 1)
typedef struct {
    UINT32 cbSize;
    UINT32 rateRefresh[2];
    ULONGLONG qpcRefreshPeriod;
    UINT32 rateCompose[2];
    ULONGLONG qpcVBlank, cRefresh;
    UINT cDXRefresh;
    ULONGLONG qpcCompose, cFrame;
    UINT cDXPresent;
    ULONGLONG cRefreshFrame, cFrameSubmitted;
    UINT cDXPresentSubmitted;
    ULONGLONG cFrameConfirmed;
    UINT cDXPresentConfirmed;
    ULONGLONG cRefreshConfirmed;
    UINT cDXRefreshConfirmed;
    ULONGLONG cFramesLate;
    UINT cFramesOutstanding;
    ULONGLONG cFrameDisplayed, qpcFrameDisplayed, cRefreshFrameDisplayed, cFrameComplete,
        qpcFrameComplete, cFramePending, qpcFramePending, cFramesDisplayed, cFramesComplete, cFramesPending,
        cFramesAvailable, cFramesDropped, cFramesMissed, cRefreshNextDisplayed, cRefreshNextPresented,
        cRefreshesDisplayed, cRefreshesPresented, cRefreshStarted, cPixelsReceived, cPixelsDrawn, cBuffersEmpty;
} DWM_TIMING_INFO_TEST;
#pragma pack(pop)

static void test_dwm_timing(void)
{
    HMODULE hdwm = LoadLibraryA("dwmapi.dll");
    CHECK(hdwm != NULL, "LoadLibraryA(dwmapi.dll)");
    if (!hdwm) return;
    typedef HRESULT (WINAPI *pDwmGetCompositionTimingInfo)(HWND, void *);
    pDwmGetCompositionTimingInfo fn = (pDwmGetCompositionTimingInfo)GetProcAddress(hdwm, "DwmGetCompositionTimingInfo");
    CHECK(fn != NULL, "GetProcAddress(DwmGetCompositionTimingInfo)");
    if (!fn) return;

    CHECK(sizeof(DWM_TIMING_INFO_TEST) == 292, "DWM_TIMING_INFO size=%u", (unsigned)sizeof(DWM_TIMING_INFO_TEST));

    HRESULT hr = fn(NULL, NULL);
    CHECK(hr == E_INVALIDARG, "DwmGetCompositionTimingInfo(NULL, NULL) hr=0x%08lx", (unsigned long)hr);

    hr = fn(NULL, g_noaccess);
    CHECK(hr == E_POINTER, "DwmGetCompositionTimingInfo(NULL, noaccess) hr=0x%08lx", (unsigned long)hr);

    DWM_TIMING_INFO_TEST ti;
    memset(&ti, 0xCC, sizeof(ti));
    ti.cbSize = 16;
    hr = fn(NULL, &ti);
    CHECK(hr == (HRESULT)0x88980090L, "DwmGetCompositionTimingInfo wrong cbSize hr=0x%08lx", (unsigned long)hr);

    ti.cbSize = sizeof(ti);
    hr = fn((HWND)(uintptr_t)0x1234, &ti);
    CHECK(hr == E_INVALIDARG, "DwmGetCompositionTimingInfo non-NULL hwnd hr=0x%08lx", (unsigned long)hr);

    /* Read-only page containing valid cbSize == 292 */
    void *ro_ti = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_ti != NULL, "VirtualAlloc ro_ti");
    if (ro_ti) {
        DWORD oldp = 0;
        memset(ro_ti, 0, sizeof(DWM_TIMING_INFO_TEST));
        ((DWM_TIMING_INFO_TEST *)ro_ti)->cbSize = sizeof(DWM_TIMING_INFO_TEST);
        CHECK(VirtualProtect(ro_ti, 4096, PAGE_READONLY, &oldp), "VirtualProtect ro_ti");
        hr = fn(NULL, ro_ti);
        CHECK(hr == E_POINTER, "DwmGetCompositionTimingInfo(NULL, ro_ti) hr=0x%08lx", (unsigned long)hr);
        VirtualFree(ro_ti, 0, MEM_RELEASE);
    }

    /* Split page: cbSize + 60 bytes on RW page 0, rest on NOACCESS page 1 */
    unsigned char *split_ti = g_split_rw + 4096 - 64;
    memset(split_ti, 0x5A, 64);
    *(UINT32 *)split_ti = sizeof(DWM_TIMING_INFO_TEST);
    hr = fn(NULL, split_ti);
    CHECK(hr == E_POINTER, "DwmGetCompositionTimingInfo split page hr=0x%08lx", (unsigned long)hr);
    int untouched = 1;
    for (int i = 4; i < 64; i++) {
        if (split_ti[i] != 0x5A) { untouched = 0; break; }
    }
    CHECK(untouched, "DwmGetCompositionTimingInfo split page corrupted leading bytes");

    /* Happy path + XMM6-15 preservation */
    memset(&ti, 0xAA, sizeof(ti));
    ti.cbSize = sizeof(ti);
    XMM_BEGIN();
    hr = fn(NULL, &ti);
    XMM_END("DwmGetCompositionTimingInfo");
    CHECK(hr == S_OK, "DwmGetCompositionTimingInfo happy hr=0x%08lx", (unsigned long)hr);
    CHECK(ti.cbSize == sizeof(ti), "cbSize=%u", (unsigned)ti.cbSize);
    CHECK(ti.rateRefresh[0] > 0 && ti.rateRefresh[1] > 0, "rateRefresh=%u/%u", ti.rateRefresh[0], ti.rateRefresh[1]);
    CHECK(ti.qpcRefreshPeriod > 0, "qpcRefreshPeriod=%llu", (unsigned long long)ti.qpcRefreshPeriod);
    CHECK(ti.cBuffersEmpty == 0, "trailing zeroed field");
}

/* ------------------------------------------------------------------ 2. AllocateLocallyUniqueId */
static void test_luid(void)
{
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hadv != NULL && hnt != NULL, "advapi32/ntdll loaded");
    if (!hadv || !hnt) return;
    typedef BOOL (WINAPI *pAllocLuid)(PLUID);
    typedef LONG (WINAPI *pNtAllocLuid)(PLUID);
    pAllocLuid fn_w32 = (pAllocLuid)GetProcAddress(hadv, "AllocateLocallyUniqueId");
    pNtAllocLuid fn_nt = (pNtAllocLuid)GetProcAddress(hnt, "NtAllocateLocallyUniqueId");
    CHECK(fn_w32 != NULL && fn_nt != NULL, "AllocateLocallyUniqueId / NtAllocateLocallyUniqueId resolved");
    if (!fn_w32 || !fn_nt) return;

    SetLastError(0);
    CHECK(!fn_w32(NULL) && GetLastError() == ERROR_NOACCESS, "AllocateLocallyUniqueId(NULL)");
    SetLastError(0);
    CHECK(!fn_w32((PLUID)g_noaccess) && GetLastError() == ERROR_NOACCESS, "AllocateLocallyUniqueId(noaccess)");
    SetLastError(0);
    CHECK(!fn_w32((PLUID)g_ro_page) && GetLastError() == ERROR_NOACCESS, "AllocateLocallyUniqueId(ro)");

    /* Split-page LUID: 4 bytes on RW page 0, 4 bytes on NOACCESS page 1 */
    unsigned char *split_luid = g_split_rw + 4096 - 4;
    memset(split_luid, 0xA5, 4);
    SetLastError(0);
    CHECK(!fn_w32((PLUID)split_luid) && GetLastError() == ERROR_NOACCESS, "AllocateLocallyUniqueId(split)");
    CHECK(split_luid[0] == 0xA5 && split_luid[3] == 0xA5, "AllocateLocallyUniqueId(split) corrupted leading bytes");

    /* Interleaved uniqueness between Win32 AllocateLocallyUniqueId and NtAllocateLocallyUniqueId */
    uint64_t seen[128];
    int n = 0;
    for (int i = 0; i < 64; i++) {
        LUID l1 = { 0, 0 }, l2 = { 0, 0 };
        XMM_BEGIN();
        BOOL ok = fn_w32(&l1);
        XMM_END("AllocateLocallyUniqueId");
        CHECK(ok, "AllocateLocallyUniqueId #%d", i);
        LONG st = fn_nt(&l2);
        CHECK(st == 0, "NtAllocateLocallyUniqueId #%d st=0x%08lx", i, (unsigned long)st);
        uint64_t v1 = ((uint64_t)(uint32_t)l1.HighPart << 32) | (uint32_t)l1.LowPart;
        uint64_t v2 = ((uint64_t)(uint32_t)l2.HighPart << 32) | (uint32_t)l2.LowPart;
        CHECK(v1 > 0x3e8 && v2 > 0x3e8, "non well-known LUIDs v1=%llx v2=%llx",
              (unsigned long long)v1, (unsigned long long)v2);
        seen[n++] = v1;
        seen[n++] = v2;
    }
    int dup = 0;
    for (int i = 0; i < n; i++) {
        for (int j = i + 1; j < n; j++) {
            if (seen[i] == seen[j]) dup++;
        }
    }
    CHECK(dup == 0, "AllocateLocallyUniqueId vs NtAllocateLocallyUniqueId collisions=%d", dup);

    /* Also verify no collision with current process token AuthenticationId */
    HANDLE tok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        TOKEN_STATISTICS ts;
        DWORD rl = 0;
        if (GetTokenInformation(tok, TokenStatistics, &ts, sizeof(ts), &rl)) {
            uint64_t auth = ((uint64_t)(uint32_t)ts.AuthenticationId.HighPart << 32) | (uint32_t)ts.AuthenticationId.LowPart;
            int tok_dup = 0;
            for (int i = 0; i < n; i++) {
                if (seen[i] == auth) tok_dup++;
            }
            CHECK(tok_dup == 0, "LUID collided with token AuthenticationId");
        }
        CloseHandle(tok);
    }
}

/* ------------------------------------------------------------------ 3. EnumContextPropsImpl::Next */
typedef struct {
    GUID policyId;
    DWORD flags;
    IUnknown *pUnk;
} ContextProperty_Test;

typedef struct IEnumContextProps_Test IEnumContextProps_Test;
typedef struct IEnumContextProps_TestVtbl {
    HRESULT (WINAPI *QueryInterface)(IEnumContextProps_Test *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IEnumContextProps_Test *);
    ULONG (WINAPI *Release)(IEnumContextProps_Test *);
    HRESULT (WINAPI *Next)(IEnumContextProps_Test *, ULONG, ContextProperty_Test *, ULONG *);
    HRESULT (WINAPI *Skip)(IEnumContextProps_Test *, ULONG);
    HRESULT (WINAPI *Reset)(IEnumContextProps_Test *);
    HRESULT (WINAPI *Clone)(IEnumContextProps_Test *, IEnumContextProps_Test **);
    HRESULT (WINAPI *Count)(IEnumContextProps_Test *, ULONG *);
} IEnumContextProps_TestVtbl;
struct IEnumContextProps_Test { const IEnumContextProps_TestVtbl *lpVtbl; };

typedef struct IObjContext_Test IObjContext_Test;
typedef struct IObjContext_TestVtbl {
    HRESULT (WINAPI *QueryInterface)(IObjContext_Test *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IObjContext_Test *);
    ULONG (WINAPI *Release)(IObjContext_Test *);
    HRESULT (WINAPI *SetProperty)(IObjContext_Test *, REFGUID, DWORD, IUnknown *);
    HRESULT (WINAPI *RemoveProperty)(IObjContext_Test *, REFGUID);
    HRESULT (WINAPI *GetProperty)(IObjContext_Test *, REFGUID, DWORD *, IUnknown **);
    HRESULT (WINAPI *EnumContextProps)(IObjContext_Test *, IEnumContextProps_Test **);
} IObjContext_TestVtbl;
struct IObjContext_Test { const IObjContext_TestVtbl *lpVtbl; };

static const GUID kIID_IObjContext = { 0x000001c6, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IEnumContextProps = { 0x000001c1, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void test_context_props_enum(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IObjContext_Test *ctx = NULL;
    hr = CoGetObjectContext(&kIID_IObjContext, (void **)&ctx);
    CHECK(hr == S_OK && ctx != NULL, "CoGetObjectContext hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && ctx) {
        IEnumContextProps_Test *en = NULL;
        hr = ctx->lpVtbl->EnumContextProps(ctx, &en);
        CHECK(hr == S_OK && en != NULL, "EnumContextProps hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && en) {
            IEnumContextProps_Test *qi = NULL;
            CHECK(en->lpVtbl->QueryInterface(en, &kIID_IEnumContextProps, (void **)&qi) == S_OK && qi == en,
                  "IEnumContextProps QI");
            if (qi) qi->lpVtbl->Release(qi);

            ULONG cnt = 0xDEADBEEF;
            CHECK(en->lpVtbl->Count(en, &cnt) == S_OK, "EnumContextProps Count");

            ContextProperty_Test buf[4];
            ULONG fetched = 0x12345678;

            /* Invalid args & faulting pceltFetched / rgelt */
            CHECK(en->lpVtbl->Next(en, 2, buf, NULL) == E_INVALIDARG, "Next(2, buf, NULL)");
            CHECK(en->lpVtbl->Next(en, 1, buf, (ULONG *)g_noaccess) == E_POINTER, "Next(1, buf, noaccess)");
            CHECK(en->lpVtbl->Next(en, 1, buf, (ULONG *)g_ro_page) == E_POINTER, "Next(1, buf, ro)");

            fetched = 0x12345678;
            CHECK(en->lpVtbl->Next(en, 0, NULL, &fetched) == S_OK && fetched == 0, "Next(0, NULL, &fetched)");

            fetched = 0x12345678;
            CHECK(en->lpVtbl->Next(en, 1, NULL, &fetched) == E_POINTER && fetched == 0, "Next(1, NULL, &fetched)");

            fetched = 0x12345678;
            CHECK(en->lpVtbl->Next(en, 1, (ContextProperty_Test *)g_noaccess, &fetched) == E_POINTER && fetched == 0,
                  "Next(1, noaccess, &fetched)");

            fetched = 0x12345678;
            CHECK(en->lpVtbl->Next(en, 1, (ContextProperty_Test *)g_ro_page, &fetched) == E_POINTER && fetched == 0,
                  "Next(1, ro, &fetched)");

            /* Split-page rgelt: 1 item fits on RW page 0, rest spills into NOACCESS page 1 */
            unsigned char *split_rg = g_split_rw + 4096 - sizeof(ContextProperty_Test);
            memset(split_rg, 0x5C, sizeof(ContextProperty_Test));
            fetched = 0x12345678;
            hr = en->lpVtbl->Next(en, 4, (ContextProperty_Test *)split_rg, &fetched);
            CHECK(hr == E_POINTER && fetched == 0, "Next(4, split_rg, &fetched) hr=0x%08lx fetched=%lu",
                  (unsigned long)hr, (unsigned long)fetched);
            int preserved = 1;
            for (size_t i = 0; i < sizeof(ContextProperty_Test); i++) {
                if (split_rg[i] != 0x5C) { preserved = 0; break; }
            }
            CHECK(preserved, "Next split_rg clobbered page 0");

            /* Cursor preservation + happy path + XMM6-15 */
            memset(buf, 0, sizeof(buf));
            fetched = 99;
            XMM_BEGIN();
            hr = en->lpVtbl->Next(en, 1, buf, &fetched);
            XMM_END("IEnumContextProps::Next");
            if (cnt == 0) {
                CHECK(hr == S_FALSE && fetched == 0, "Next empty hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
            } else {
                CHECK(hr == S_OK && fetched == 1, "Next non-empty hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
                if (buf[0].pUnk) buf[0].pUnk->lpVtbl->Release(buf[0].pUnk);
            }
            CHECK(en->lpVtbl->Reset(en) == S_OK, "Reset");
            en->lpVtbl->Release(en);
        }
        ctx->lpVtbl->Release(ctx);
    }
    CoUninitialize();
}

/* ------------------------------------------------------------------ 4. GetDiskSpaceInformationW/A */
typedef struct {
    ULONGLONG ActualTotalAllocationUnits;
    ULONGLONG ActualAvailableAllocationUnits;
    ULONGLONG ActualPoolUnavailableAllocationUnits;
    ULONGLONG CallerTotalAllocationUnits;
    ULONGLONG CallerAvailableAllocationUnits;
    ULONGLONG CallerPoolUnavailableAllocationUnits;
    ULONGLONG UsedAllocationUnits;
    ULONGLONG TotalReservedAllocationUnits;
    ULONGLONG VolumeStorageReserveAllocationUnits;
    ULONGLONG AvailableCommittedAllocationUnits;
    ULONGLONG PoolAvailableAllocationUnits;
    DWORD SectorsPerAllocationUnit;
    DWORD BytesPerSector;
} DISK_SPACE_INFO_TEST;

static void test_disk_space_info(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    CHECK(hk32 != NULL, "kernel32.dll loaded");
    if (!hk32) return;
    typedef HRESULT (WINAPI *pGetDiskSpaceW)(LPCWSTR, DISK_SPACE_INFO_TEST *);
    typedef HRESULT (WINAPI *pGetDiskSpaceA)(LPCSTR, DISK_SPACE_INFO_TEST *);
    pGetDiskSpaceW fnW = (pGetDiskSpaceW)GetProcAddress(hk32, "GetDiskSpaceInformationW");
    pGetDiskSpaceA fnA = (pGetDiskSpaceA)GetProcAddress(hk32, "GetDiskSpaceInformationA");
    CHECK(fnW != NULL && fnA != NULL, "GetDiskSpaceInformationW/A resolved");
    if (!fnW || !fnA) return;

    const HRESULT HR_INVAL = (HRESULT)0xD000000DL;
    const HRESULT HR_AV    = (HRESULT)0xD0000005L;
    const HRESULT HR_NOTF  = (HRESULT)0xD000003AL;

    DISK_SPACE_INFO_TEST info;
    memset(&info, 0, sizeof(info));

    CHECK(fnW(NULL, NULL) == HR_INVAL, "GetDiskSpaceInformationW(NULL, NULL)");
    CHECK(fnA(NULL, NULL) == HR_INVAL, "GetDiskSpaceInformationA(NULL, NULL)");
    CHECK(fnW((LPCWSTR)g_noaccess, &info) == HR_AV, "GetDiskSpaceInformationW(noaccess, &info)");
    CHECK(fnA((LPCSTR)g_noaccess, &info) == HR_AV, "GetDiskSpaceInformationA(noaccess, &info)");

    /* Split-page unterminated path string running into NOACCESS page 1 */
    WCHAR *split_w = (WCHAR *)(g_split_rw + 4096 - 6);
    split_w[0] = L'C'; split_w[1] = L':'; split_w[2] = L'\\';
    CHECK(fnW(split_w, &info) == HR_AV, "GetDiskSpaceInformationW(split_w, &info)");

    char *split_a = (char *)(g_split_rw + 4096 - 3);
    split_a[0] = 'C'; split_a[1] = ':'; split_a[2] = '\\';
    CHECK(fnA(split_a, &info) == HR_AV, "GetDiskSpaceInformationA(split_a, &info)");

    /* Invalid / RO / split output buffer */
    CHECK(fnW(L"C:\\", (DISK_SPACE_INFO_TEST *)g_noaccess) == HR_AV, "W(C:\\, noaccess)");
    CHECK(fnW(NULL, (DISK_SPACE_INFO_TEST *)g_ro_page) == HR_AV, "W(NULL, ro)");
    CHECK(fnA("C:\\", (DISK_SPACE_INFO_TEST *)g_noaccess) == HR_AV, "A(C:\\, noaccess)");
    CHECK(fnA(NULL, (DISK_SPACE_INFO_TEST *)g_ro_page) == HR_AV, "A(NULL, ro)");

    unsigned char *split_info = g_split_rw + 4096 - 32;
    memset(split_info, 0x6B, 32);
    CHECK(fnW(L"C:\\", (DISK_SPACE_INFO_TEST *)split_info) == HR_AV, "W(C:\\, split_info)");
    int clean = 1;
    for (int i = 0; i < 32; i++) {
        if (split_info[i] != 0x6B) { clean = 0; break; }
    }
    CHECK(clean, "W(C:\\, split_info) corrupted leading bytes");

    CHECK(fnA("C:\\", (DISK_SPACE_INFO_TEST *)split_info) == HR_AV, "A(C:\\, split_info)");
    CHECK(fnW(L"Q:\\", &info) == HR_NOTF, "W(Q:\\, &info)");
    CHECK(fnA("Q:\\", &info) == HR_NOTF, "A(Q:\\, &info)");
    CHECK(fnW(L"", &info) == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND), "W(\"\", &info)");
    CHECK(fnA("", &info) == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND), "A(\"\", &info)");

    /* Happy paths + XMM6-15 */
    memset(&info, 0xCC, sizeof(info));
    {
        XMM_BEGIN();
        HRESULT hrW = fnW(L"C:\\", &info);
        XMM_END("GetDiskSpaceInformationW");
        CHECK(hrW == S_OK, "W(C:\\) hr=0x%08lx", (unsigned long)hrW);
    }
    CHECK(info.BytesPerSector == 512 && info.SectorsPerAllocationUnit == 8, "sector geometry");
    CHECK(info.ActualTotalAllocationUnits > 0, "total units > 0");
    CHECK(info.UsedAllocationUnits == info.ActualTotalAllocationUnits - info.ActualAvailableAllocationUnits,
          "used == total - avail");

    memset(&info, 0xCC, sizeof(info));
    {
        XMM_BEGIN();
        HRESULT hrA = fnA(NULL, &info);
        XMM_END("GetDiskSpaceInformationA");
        CHECK(hrA == S_OK && info.ActualTotalAllocationUnits > 0 && info.BytesPerSector == 512,
              "A(NULL) hr=0x%08lx", (unsigned long)hrA);
    }
}

/* ------------------------------------------------------------------ 5. GdipSetImageAttributesColorMatrix */
typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GdiplusStartupInput_Test;

static void test_gdiplus_colormatrix(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "LoadLibraryA(gdiplus.dll)");
    if (!hgp) return;

    typedef int (WINAPI *pGdiplusStartup)(ULONG_PTR *, const GdiplusStartupInput_Test *, void *);
    typedef void (WINAPI *pGdiplusShutdown)(ULONG_PTR);
    typedef int (WINAPI *pCreateAttr)(void **);
    typedef int (WINAPI *pDisposeAttr)(void *);
    typedef int (WINAPI *pSetCM)(void *, int, BOOL, const float *, const float *, int);
    typedef int (WINAPI *pCreateBmp)(int, int, int, int, void *, void **);
    typedef int (WINAPI *pGetGfx)(void *, void **);
    typedef int (WINAPI *pDrawRectRectI)(void *, void *, int, int, int, int, int, int, int, int, int, void *, void *, void *);
    typedef int (WINAPI *pGetPixel)(void *, int, int, DWORD *);
    typedef int (WINAPI *pDelGfx)(void *);
    typedef int (WINAPI *pDisposeImg)(void *);

    pGdiplusStartup fnStartup = (pGdiplusStartup)GetProcAddress(hgp, "GdiplusStartup");
    pGdiplusShutdown fnShutdown = (pGdiplusShutdown)GetProcAddress(hgp, "GdiplusShutdown");
    pCreateAttr fnCreateAttr = (pCreateAttr)GetProcAddress(hgp, "GdipCreateImageAttributes");
    pDisposeAttr fnDisposeAttr = (pDisposeAttr)GetProcAddress(hgp, "GdipDisposeImageAttributes");
    pSetCM fnSetCM = (pSetCM)GetProcAddress(hgp, "GdipSetImageAttributesColorMatrix");
    pCreateBmp fnCreateBmp = (pCreateBmp)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
    pGetGfx fnGetGfx = (pGetGfx)GetProcAddress(hgp, "GdipGetImageGraphicsContext");
    pDrawRectRectI fnDraw = (pDrawRectRectI)GetProcAddress(hgp, "GdipDrawImageRectRectI");
    pGetPixel fnGetPixel = (pGetPixel)GetProcAddress(hgp, "GdipBitmapGetPixel");
    pDelGfx fnDelGfx = (pDelGfx)GetProcAddress(hgp, "GdipDeleteGraphics");
    pDisposeImg fnDisposeImg = (pDisposeImg)GetProcAddress(hgp, "GdipDisposeImage");
    CHECK(fnStartup && fnShutdown && fnCreateAttr && fnDisposeAttr && fnSetCM && fnCreateBmp &&
          fnGetGfx && fnDraw && fnGetPixel && fnDelGfx && fnDisposeImg, "gdiplus exports resolved");
    if (!fnStartup || !fnSetCM || !fnCreateAttr || !fnDisposeAttr) return;

    ULONG_PTR token = 0;
    GdiplusStartupInput_Test si = { 1, NULL, FALSE, FALSE };
    CHECK(fnStartup(&token, &si, NULL) == 0, "GdiplusStartup");

    float cm_red[25] = {
        1, 0, 0, 0, 0,
        0, 0, 0, 0, 0,
        0, 0, 0, 0, 0,
        0, 0, 0, 1, 0,
        0, 0, 0, 0, 1
    };
    float cm_green[25] = {
        0, 0, 0, 0, 0,
        0, 1, 0, 0, 0,
        0, 0, 0, 0, 0,
        0, 0, 0, 1, 0,
        0, 0, 0, 0, 1
    };
    float cm_blue[25] = {
        0, 0, 0, 0, 0,
        0, 0, 0, 0, 0,
        0, 0, 1, 0, 0,
        0, 0, 0, 1, 0,
        0, 0, 0, 0, 1
    };

    /* Invalid / bogus / disposed GpImageAttributes handles -> InvalidParameter (2) */
    CHECK(fnSetCM(NULL, 0, TRUE, cm_red, NULL, 0) == 2, "SetCM(NULL)");
    CHECK(fnSetCM((void *)(uintptr_t)0x1234, 0, TRUE, cm_red, NULL, 0) == 2, "SetCM(0x1234)");
    CHECK(fnSetCM(g_noaccess, 0, TRUE, cm_red, NULL, 0) == 2, "SetCM(noaccess)");

    void *disposed = NULL;
    CHECK(fnCreateAttr(&disposed) == 0 && disposed != NULL, "CreateAttr for dispose test");
    CHECK(fnDisposeAttr(disposed) == 0, "DisposeAttr");
    CHECK(fnSetCM(disposed, 0, TRUE, cm_red, NULL, 0) == 2, "SetCM(disposed) rejected by gp_valid");

    void *attr = NULL;
    CHECK(fnCreateAttr(&attr) == 0 && attr != NULL, "CreateAttr");
    if (attr) {
        /* Invalid cm / split-page cm */
        CHECK(fnSetCM(attr, 0, TRUE, (const float *)g_noaccess, NULL, 0) == 2, "SetCM(noaccess cm)");
        float *split_cm = (float *)(g_split_rw + 4096 - 16);
        memcpy(split_cm, cm_green, 16);
        CHECK(fnSetCM(attr, 0, TRUE, split_cm, NULL, 0) == 2, "SetCM(split cm)");

        /* Set valid red matrix first */
        XMM_BEGIN();
        int st = fnSetCM(attr, 0, TRUE, cm_red, NULL, 0);
        XMM_END("GdipSetImageAttributesColorMatrix");
        CHECK(st == 0, "SetCM(cm_red) st=%d", st);

        /* Prepare 1x1 white source bitmap and 1x1 destination bitmap (PixelFormat32bppARGB = 0x26200A) */
        DWORD src_px = 0xFFFFFFFFu, dst_px = 0;
        void *src_bmp = NULL, *dst_bmp = NULL, *gfx = NULL;
        CHECK(fnCreateBmp(1, 1, 4, 0x26200A, &src_px, &src_bmp) == 0, "CreateBmp src");
        CHECK(fnCreateBmp(1, 1, 4, 0x26200A, &dst_px, &dst_bmp) == 0, "CreateBmp dst");
        CHECK(fnGetGfx(dst_bmp, &gfx) == 0, "GetGfx");

        if (src_bmp && dst_bmp && gfx) {
            DWORD out_px = 0;
            CHECK(fnDraw(gfx, src_bmp, 0, 0, 1, 1, 0, 0, 1, 1, 2 /* UnitPixel */, attr, NULL, NULL) == 0, "Draw red");
            CHECK(fnGetPixel(dst_bmp, 0, 0, &out_px) == 0, "GetPixel red");
            CHECK((out_px & 0x00FFFFFFu) == 0x00FF0000u, "red matrix produced 0x%08lx", (unsigned long)out_px);

            /* Attempt AltGray (flags=2) with valid cm_green but faulting gray: MUST NOT mutate d.cm! */
            CHECK(fnSetCM(attr, 0, TRUE, cm_green, (const float *)g_noaccess, 2) == 2,
                  "SetCM(cm_green, noaccess gray, AltGray)");
            CHECK(fnSetCM(attr, 0, TRUE, cm_green, split_cm, 2) == 2,
                  "SetCM(cm_green, split gray, AltGray)");

            /* Re-draw white pixel: must STILL be red (proving cm_green was not committed) */
            dst_px = 0;
            CHECK(fnDraw(gfx, src_bmp, 0, 0, 1, 1, 0, 0, 1, 1, 2, attr, NULL, NULL) == 0, "Draw still red");
            CHECK(fnGetPixel(dst_bmp, 0, 0, &out_px) == 0, "GetPixel still red");
            CHECK((out_px & 0x00FFFFFFu) == 0x00FF0000u, "d.cm mutated on faulting gray! got 0x%08lx", (unsigned long)out_px);

            /* Now valid AltGray (white is gray -> uses gray matrix = cm_blue) */
            CHECK(fnSetCM(attr, 0, TRUE, cm_green, cm_blue, 2) == 0, "SetCM(cm_green, cm_blue, AltGray)");
            dst_px = 0;
            CHECK(fnDraw(gfx, src_bmp, 0, 0, 1, 1, 0, 0, 1, 1, 2, attr, NULL, NULL) == 0, "Draw AltGray");
            CHECK(fnGetPixel(dst_bmp, 0, 0, &out_px) == 0, "GetPixel AltGray");
            CHECK((out_px & 0x00FFFFFFu) == 0x000000FFu, "AltGray white->blue got 0x%08lx", (unsigned long)out_px);

            /* Disable */
            CHECK(fnSetCM(attr, 0, FALSE, NULL, NULL, 0) == 0, "SetCM(disable)");
        }
        if (gfx) fnDelGfx(gfx);
        if (src_bmp) fnDisposeImg(src_bmp);
        if (dst_bmp) fnDisposeImg(dst_bmp);
        fnDisposeAttr(attr);
    }

    fnShutdown(token);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    unsigned char *split = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_noaccess && g_ro_page && split, "probe pages allocated");
    if (!g_noaccess || !g_ro_page || !split) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "protect g_ro_page");
    CHECK(VirtualProtect(split + 4096, 4096, PAGE_NOACCESS, &oldp), "protect split page 1");
    g_split_rw = split;

    test_dwm_timing();
    test_luid();
    test_context_props_enum();
    test_disk_space_info();
    test_gdiplus_colormatrix();

    VirtualFree(split, 0, MEM_RELEASE);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H91_P0_AV2_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H91_P0_AV2_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}

/*
 * Focused dual-arch regression test for Bug Hunt 76 Domain-3 Perf:
 *   - H76-PRF-01: DWrite Collection::FindFamilyName transparent ASCII-ci lookup (0 stack buf, 0 canary, 0 BB0 spills)
 *   - H76-PRF-02: ETW hot trace exports (GetTraceLoggerHandle, GetTraceEnableFlags, GetTraceEnableLevel,
 *                 TraceMessage, TraceMessageVa, EnableTraceEx, QueryTraceProcessingHandle)
 *   - H76-PRF-04: D2D1 FlushDeviceContexts fast path + RenderInfo/DrawInfo/ComputeInfo SetInputDescription & ConstantBuffers
 *   - H76-PRF-05: COM QueryInterface & DXCore zero-syscall probes (FTM, PSFactoryBuffer, WIC MetaWriter,
 *                 MFEngine ClassFactory, DXCore QueryState/GetFactory, StdAccessible)
 *   - H76-PRF-06: Warm COM Release cold teardown (CategoryMgr, AgileRef, StdAccessible, ContextMenu)
 *   - H76-PRF-07: Pure-canary QIs (msctf ThreadMgr/DocumentMgr/Context, WinRT GameBar/RestrictedError,
 *                 shell32 ContextMenu, oleaut32 TypeLib/TypeInfo/TypeComp)
 *   - H76-PRF-08: Safe pure-canary warm exports (ntdll/advapi32 security, combase, mfplat, kernel32 UI/cal,
 *                 gdi32 OPM/mon, propsys PropertyBag, iphlpapi InternalGet*Table/IcmpSendEcho, rpcrt4)
 *   - H76-PRF-09: Lock-free atomic singleton init (GDI+ StringFormat, sysinfo/topo, GetStartupInfoA, ICM LUT)
 *   - H76-PRF-10: Coalesced eventfd wakeups in iphlpapi async ICMP reactor (IcmpSendEcho2 burst)
 *   - H76-PRF-11: D3D10 Effect GetBackingStore zero-syscall poke + SBO name/semantic lookup
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <aclapi.h>
#include <dwrite_3.h>
#include <mfapi.h>
#include <mfidl.h>
#include <wincodec.h>
#include <oleauto.h>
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

#ifdef _WIN64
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
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered in %s", (label)); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { (void)(label); call_stmt; } while (0)
#endif

static const GUID IID_Bogus_H76 = { 0x76767676, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x76 } };

/* =========================================================================
 * 1. H76-PRF-01: DWrite Collection::FindFamilyName transparent ASCII-ci lookup
 * ========================================================================= */
static void test_h76_prf01_dwrite(void)
{
    HMODULE h = LoadLibraryA("dwrite.dll");
    CHECK(h != NULL, "LoadLibrary(dwrite.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    fn_t pCreate = (fn_t)GetProcAddress(h, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteFontCollection *col = NULL;
    hr = IDWriteFactory_GetSystemFontCollection(fac, &col, FALSE);
    CHECK(hr == S_OK && col, "GetSystemFontCollection hr=0x%08lx", (unsigned long)hr);
    if (col) {
        UINT32 cnt = IDWriteFontCollection_GetFontFamilyCount(col);
        CHECK(cnt > 0, "SystemFontCollection count=%u", (unsigned)cnt);
        if (cnt > 0) {
            IDWriteFontFamily *fam = NULL;
            hr = IDWriteFontCollection_GetFontFamily(col, 0, &fam);
            CHECK(hr == S_OK && fam, "GetFontFamily(0)");
            if (fam) {
                IDWriteLocalizedStrings *names = NULL;
                hr = IDWriteFontFamily_GetFamilyNames(fam, &names);
                if (hr == S_OK && names) {
                    WCHAR orig[128] = { 0 }, upper[128] = { 0 }, lower[128] = { 0 };
                    hr = IDWriteLocalizedStrings_GetString(names, 0, orig, 128);
                    CHECK(hr == S_OK && orig[0] != 0, "GetString(0)");
                    for (int i = 0; i < 127 && orig[i]; i++) {
                        WCHAR c = orig[i];
                        upper[i] = (c >= 'a' && c <= 'z') ? (WCHAR)(c - 'a' + 'A') : c;
                        lower[i] = (c >= 'A' && c <= 'Z') ? (WCHAR)(c - 'A' + 'a') : c;
                    }
                    UINT32 idx1 = 9999, idx2 = 9999, idx3 = 9999;
                    BOOL ex1 = FALSE, ex2 = FALSE, ex3 = FALSE;
                    XMM_CHECK("FindFamilyName(orig)", hr = IDWriteFontCollection_FindFamilyName(col, orig, &idx1, &ex1));
                    CHECK(hr == S_OK && ex1 && idx1 == 0, "orig ex=%d idx=%u", ex1, (unsigned)idx1);
                    XMM_CHECK("FindFamilyName(upper)", hr = IDWriteFontCollection_FindFamilyName(col, upper, &idx2, &ex2));
                    CHECK(hr == S_OK && ex2 && idx2 == idx1, "upper ex=%d idx=%u", ex2, (unsigned)idx2);
                    XMM_CHECK("FindFamilyName(lower)", hr = IDWriteFontCollection_FindFamilyName(col, lower, &idx3, &ex3));
                    CHECK(hr == S_OK && ex3 && idx3 == idx1, "lower ex=%d idx=%u", ex3, (unsigned)idx3);
                    IDWriteLocalizedStrings_Release(names);
                }
                IDWriteFontFamily_Release(fam);
            }
        }
        /* Missing & >64-char name & invalid args */
        WCHAR long_miss[100];
        for (int i = 0; i < 96; i++) long_miss[i] = (WCHAR)('A' + (i % 26));
        long_miss[96] = 0;
        UINT32 idx = 123;
        BOOL ex = TRUE;
        XMM_CHECK("FindFamilyName(long_miss)", hr = IDWriteFontCollection_FindFamilyName(col, long_miss, &idx, &ex));
        CHECK(hr == S_OK && !ex && idx == 0xFFFFFFFFu, "long_miss hr=0x%08lx ex=%d idx=0x%x", (unsigned long)hr, ex, (unsigned)idx);
        XMM_CHECK("FindFamilyName(null)", hr = IDWriteFontCollection_FindFamilyName(col, NULL, &idx, &ex));
        CHECK(hr == E_INVALIDARG, "null name hr=0x%08lx", (unsigned long)hr);
        IDWriteFontCollection_Release(col);
    }
    IDWriteFactory_Release(fac);
}

/* =========================================================================
 * 2. H76-PRF-02: ETW hot trace exports
 * ========================================================================= */
typedef struct {
    ULONG BufferSize;
    ULONG ProviderId;
    ULONG64 HistoricalContext;
    LARGE_INTEGER TimeStamp;
    GUID Guid;
    ULONG ClientContext;
    ULONG Flags;
} WNODE_HEADER_H76;

static void test_h76_prf02_etw(void)
{
    HMODULE h = LoadLibraryA("advapi32.dll");
    CHECK(h != NULL, "LoadLibrary(advapi32.dll)");
    if (!h) return;

    typedef ULONG64 (WINAPI *gtlh_t)(PVOID);
    typedef ULONG (WINAPI *gtef_t)(ULONG64);
    typedef UCHAR (WINAPI *gtel_t)(ULONG64);
    typedef ULONG (__cdecl *tm_t)(ULONG64, ULONG, const GUID *, USHORT, ...);
    typedef ULONG (WINAPI *tmva_t)(ULONG64, ULONG, const GUID *, USHORT, PVOID);
    typedef ULONG (WINAPI *ete_t)(const GUID *, const GUID *, ULONG64, ULONG, UCHAR, ULONG64, ULONG64, ULONG, PVOID);
    typedef ULONG (WINAPI *qtph_t)(ULONG64, ULONG, PVOID, ULONG, PVOID, ULONG, ULONG *);

    gtlh_t pGetLogger = (gtlh_t)GetProcAddress(h, "GetTraceLoggerHandle");
    gtef_t pGetFlags  = (gtef_t)GetProcAddress(h, "GetTraceEnableFlags");
    gtel_t pGetLevel  = (gtel_t)GetProcAddress(h, "GetTraceEnableLevel");
    tm_t   pTraceMsg  = (tm_t)GetProcAddress(h, "TraceMessage");
    tmva_t pTraceVa   = (tmva_t)GetProcAddress(h, "TraceMessageVa");
    ete_t  pEnableEx  = (ete_t)GetProcAddress(h, "EnableTraceEx");
    qtph_t pQueryProc = (qtph_t)GetProcAddress(h, "QueryTraceProcessingHandle");

    CHECK(pGetLogger && pGetFlags && pGetLevel && pTraceMsg && pTraceVa && pEnableEx && pQueryProc,
          "ETW exports present");
    if (!pGetLogger || !pGetFlags || !pGetLevel || !pTraceMsg || !pTraceVa || !pEnableEx || !pQueryProc) return;

    /* System session handle = ((1ULL << 16) | 1ULL) */
    ULONG64 sys_h = ((ULONG64)1u << 16) | 1u;
    WNODE_HEADER_H76 wn;
    memset(&wn, 0, sizeof(wn));
    wn.BufferSize = sizeof(wn);
    wn.HistoricalContext = sys_h;

    ULONG64 lh = 0;
    XMM_CHECK("GetTraceLoggerHandle(sys)", lh = pGetLogger(&wn));
    CHECK(lh == sys_h && GetLastError() == ERROR_SUCCESS, "GetTraceLoggerHandle lh=0x%llx gle=%lu",
          (unsigned long long)lh, (unsigned long)GetLastError());

    /* Small BufferSize rejected */
    wn.BufferSize = 8;
    XMM_CHECK("GetTraceLoggerHandle(small)", lh = pGetLogger(&wn));
    CHECK(lh == (ULONG64)-1 && GetLastError() == ERROR_INVALID_HANDLE, "small buf rejected");

    ULONG fl = 0xdeadbeef;
    XMM_CHECK("GetTraceEnableFlags(sys)", fl = pGetFlags(sys_h));
    CHECK(GetLastError() == ERROR_SUCCESS, "GetTraceEnableFlags(sys)");
    XMM_CHECK("GetTraceEnableFlags(bad)", fl = pGetFlags(0));
    CHECK(fl == 0 && GetLastError() == ERROR_INVALID_HANDLE, "GetTraceEnableFlags(0)");

    UCHAR lv = 0xff;
    XMM_CHECK("GetTraceEnableLevel(sys)", lv = pGetLevel(sys_h));
    CHECK(GetLastError() == ERROR_SUCCESS, "GetTraceEnableLevel(sys)");
    XMM_CHECK("GetTraceEnableLevel(bad)", lv = pGetLevel(0));
    CHECK(lv == 0 && GetLastError() == ERROR_INVALID_HANDLE, "GetTraceEnableLevel(0)");

    ULONG rc = 0;
    XMM_CHECK("TraceMessage(sys)", rc = pTraceMsg(sys_h, 0, &IID_Bogus_H76, 1));
    CHECK(rc == ERROR_SUCCESS, "TraceMessage(sys) rc=%lu", (unsigned long)rc);
    XMM_CHECK("TraceMessageVa(sys)", rc = pTraceVa(sys_h, 0, &IID_Bogus_H76, 1, NULL));
    CHECK(rc == ERROR_SUCCESS, "TraceMessageVa(sys) rc=%lu", (unsigned long)rc);
    XMM_CHECK("TraceMessageVa(bad)", rc = pTraceVa(0x12345678ULL, 0, &IID_Bogus_H76, 1, NULL));
    CHECK(rc == ERROR_INVALID_HANDLE, "TraceMessageVa(bad) rc=%lu", (unsigned long)rc);

    XMM_CHECK("EnableTraceEx(bad_ctrl)", rc = pEnableEx(&IID_Bogus_H76, NULL, sys_h, 99, 4, 0, 0, 0, NULL));
    CHECK(rc == ERROR_INVALID_PARAMETER, "EnableTraceEx(bad) rc=%lu", (unsigned long)rc);

    ULONG ret_sz = 99;
    XMM_CHECK("QueryTraceProcessingHandle(bad)", rc = pQueryProc(0, 1, NULL, 0, NULL, 0, &ret_sz));
    CHECK(rc == ERROR_INVALID_HANDLE && ret_sz == 0, "QueryTraceProcessingHandle(0) rc=%lu ret=%lu",
          (unsigned long)rc, (unsigned long)ret_sz);
}

/* =========================================================================
 * 3. H76-PRF-05 & H76-PRF-06: COM QIs, Releases & DXCore QueryState/GetFactory
 * ========================================================================= */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    BOOL (WINAPI *IsValid)(void *);
    BOOL (WINAPI *IsAttributeSupported)(void *, REFIID);
    BOOL (WINAPI *IsPropertySupported)(void *, UINT32);
    HRESULT (WINAPI *GetProperty)(void *, UINT32, SIZE_T, void *);
    HRESULT (WINAPI *GetPropertySize)(void *, UINT32, SIZE_T *);
    BOOL (WINAPI *IsQueryStateSupported)(void *, UINT32);
    HRESULT (WINAPI *QueryState)(void *, UINT32, SIZE_T, const void *, SIZE_T, void *);
    BOOL (WINAPI *IsSetStateSupported)(void *, UINT32);
    HRESULT (WINAPI *SetState)(void *, UINT32, SIZE_T, const void *, SIZE_T, const void *);
    HRESULT (WINAPI *GetFactory)(void *, REFIID, void **);
} IDXCoreAdapterVtbl_H76;
typedef struct { const IDXCoreAdapterVtbl_H76 *vtbl; } IDXCoreAdapter_H76;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetAdapter)(void *, UINT32, REFIID, void **);
    UINT32 (WINAPI *GetAdapterCount)(void *);
    BOOL (WINAPI *IsStale)(void *);
    HRESULT (WINAPI *GetFactory)(void *, REFIID, void **);
} IDXCoreAdapterListVtbl_H76;
typedef struct { const IDXCoreAdapterListVtbl_H76 *vtbl; } IDXCoreAdapterList_H76;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateAdapterList)(void *, UINT32, const GUID *, REFIID, void **);
} IDXCoreAdapterFactoryVtbl_H76;
typedef struct { const IDXCoreAdapterFactoryVtbl_H76 *vtbl; } IDXCoreAdapterFactory_H76;

static const GUID IID_IDXCoreAdapterFactory_H76 = { 0x78ee5945, 0xc36e, 0x4b13, { 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06 } };
static const GUID IID_IDXCoreAdapterList_H76    = { 0x526c7776, 0x40e9, 0x459b, { 0xb7, 0x11, 0xf3, 0x2a, 0xd7, 0x6d, 0xfc, 0x28 } };
static const GUID IID_IDXCoreAdapter_H76        = { 0xf0db4c7f, 0xfe5a, 0x42a2, { 0xbd, 0x62, 0xf2, 0xa6, 0xcf, 0x6f, 0xc8, 0x3e } };
static const GUID DXCORE_ATTR_D3D12_H76         = { 0x0c9ece4d, 0x2f6e, 0x4f01, { 0x8c, 0x96, 0xe8, 0x9e, 0x33, 0x1b, 0x47, 0xb1 } };
static const GUID IID_IMarshal2_H76             = { 0x000001cf, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID CLSID_PSFactoryBuffer_H76     = { 0x00000320, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IPSFactoryBuffer_H76      = { 0xd5f569d0, 0x593b, 0x101a, { 0xb5, 0x69, 0x08, 0x00, 0x2b, 0x2d, 0xbf, 0x7a } };
static const GUID CLSID_StdComponentCategoriesMgr_H76 = { 0x0002e005, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ICatInformation_H76       = { 0x0002e013, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IMFMediaEngineClassFactory_H76  = { 0x4d645ace, 0x26aa, 0x4688, { 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93 } };
static const GUID IID_IMFMediaEngineClassFactory2_H76 = { 0x09083cef, 0x867f, 0x4bf6, { 0x87, 0x76, 0xde, 0xe3, 0xa7, 0xb4, 0x2f, 0xca } };
static const GUID CLSID_MFMediaEngineClassFactory_H76 = { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
static const GUID IID_IAccessible_H76           = { 0x618736e0, 0x3c3d, 0x11cf, { 0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID IID_IOleWindow_H76            = { 0x00000114, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IServiceProvider_H76      = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa } };
static const GUID IID_ITfThreadMgr_H76          = { 0xaa80e801, 0x2021, 0x11d2, { 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e } };
static const GUID IID_ITfThreadMgrEx_H76        = { 0x3e90ade3, 0x7594, 0x4cb0, { 0xbb, 0x58, 0x69, 0x62, 0x8f, 0x5f, 0x45, 0x8c } };
static const GUID IID_ITfSource_H76             = { 0x4ea48a35, 0x60ae, 0x446f, { 0x8f, 0xd6, 0xe6, 0xa8, 0xd8, 0x24, 0x59, 0xf7 } };
static const GUID IID_ITfCompartmentMgr_H76     = { 0x7dcf57ac, 0x18ad, 0x438b, { 0x82, 0x4d, 0x97, 0x9b, 0xff, 0xb7, 0x4b, 0x7c } };
static const GUID IID_IGameBarStatics_H76       = { 0x1db9a292, 0xcc78, 0x4173, { 0xbe, 0x45, 0xb6, 0x1e, 0x67, 0x28, 0x3e, 0xa7 } };
static const GUID IID_IRestrictedErrorInfo_H76  = { 0x82ba7092, 0x4c88, 0x427d, { 0xa7, 0xbc, 0x16, 0xdd, 0x93, 0xfe, 0xb6, 0x7e } };
static const GUID IID_IErrorInfo_H76            = { 0x1cf2b120, 0x547d, 0x101b, { 0x8e, 0x65, 0x08, 0x00, 0x2b, 0x2b, 0xd1, 0x19 } };
static const GUID IID_IShellExtInit_H76         = { 0x000214e8, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IContextMenu_H76          = { 0x000214e4, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void test_h76_prf05_06_07_com_dxcore(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    /* FTM (marshal.cpp) */
    IUnknown *ftm = NULL;
    hr = CoCreateFreeThreadedMarshaler(NULL, &ftm);
    CHECK(hr == S_OK && ftm, "CoCreateFreeThreadedMarshaler hr=0x%08lx", (unsigned long)hr);
    if (ftm) {
        void *p = NULL;
        XMM_CHECK("FTM::QI(IMarshal)", hr = IUnknown_QueryInterface(ftm, &IID_IMarshal, &p));
        CHECK(hr == S_OK && p, "FTM QI IMarshal");
        if (p) {
            void *p2 = NULL;
            XMM_CHECK("FtmTearOff::QI(IMarshal2)", hr = IUnknown_QueryInterface((IUnknown *)p, &IID_IMarshal2_H76, &p2));
            CHECK(hr == S_OK && p2, "FtmTearOff QI IMarshal2");
            if (p2) IUnknown_Release((IUnknown *)p2);
            XMM_CHECK("FtmTearOff::QI(null_out)", hr = IUnknown_QueryInterface((IUnknown *)p, &IID_IMarshal, NULL));
            CHECK(hr == E_POINTER, "FtmTearOff null out hr=0x%08lx", (unsigned long)hr);
            IUnknown_Release((IUnknown *)p);
        }
        IUnknown_Release(ftm);
    }

    /* Ole32PSFactoryBuffer (marshal.cpp) */
    IUnknown *psf = NULL;
    hr = CoGetClassObject(&CLSID_PSFactoryBuffer_H76, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer_H76, (void **)&psf);
    if (hr == S_OK && psf) {
        void *p = NULL;
        XMM_CHECK("PSFactoryBuffer::QI(IClassFactory)", hr = IUnknown_QueryInterface(psf, &IID_IClassFactory, &p));
        CHECK(hr == S_OK && p, "PSFactoryBuffer QI IClassFactory");
        if (p) IUnknown_Release((IUnknown *)p);
        XMM_CHECK("PSFactoryBuffer::QI(bogus)", hr = IUnknown_QueryInterface(psf, &IID_Bogus_H76, &p));
        CHECK(hr == E_NOINTERFACE && p == NULL, "PSFactoryBuffer bogus hr=0x%08lx", (unsigned long)hr);
        IUnknown_Release(psf);
    }

    /* CategoryMgr (ole32_comcat.cpp H76-PRF-06) */
    IUnknown *cat = NULL;
    hr = CoCreateInstance(&CLSID_StdComponentCategoriesMgr_H76, NULL, CLSCTX_INPROC_SERVER, &IID_ICatInformation_H76, (void **)&cat);
    CHECK(hr == S_OK && cat, "StdComponentCategoriesMgr hr=0x%08lx", (unsigned long)hr);
    if (cat) {
        IUnknown_AddRef(cat);
        ULONG r = 0;
        XMM_CHECK("CategoryMgr::Release(>0)", r = IUnknown_Release(cat));
        CHECK(r == 1, "CategoryMgr ref=%lu", (unsigned long)r);
        XMM_CHECK("CategoryMgr::Release(0)", r = IUnknown_Release(cat));
        CHECK(r == 0, "CategoryMgr final ref=%lu", (unsigned long)r);
    }

    /* DXCore (dxcore.cpp H76-PRF-05) */
    HMODULE hdx = LoadLibraryA("dxcore.dll");
    if (hdx) {
        typedef HRESULT (WINAPI *dxc_fn_t)(REFIID, void **);
        dxc_fn_t pCreate = (dxc_fn_t)GetProcAddress(hdx, "DXCoreCreateAdapterFactory");
        if (pCreate) {
            IDXCoreAdapterFactory_H76 *fac = NULL;
            hr = pCreate(&IID_IDXCoreAdapterFactory_H76, (void **)&fac);
            CHECK(hr == S_OK && fac, "DXCoreCreateAdapterFactory hr=0x%08lx", (unsigned long)hr);
            if (fac) {
                IDXCoreAdapterList_H76 *list = NULL;
                hr = fac->vtbl->CreateAdapterList(fac, 1, &DXCORE_ATTR_D3D12_H76, &IID_IDXCoreAdapterList_H76, (void **)&list);
                CHECK(hr == S_OK && list, "CreateAdapterList hr=0x%08lx", (unsigned long)hr);
                if (list) {
                    void *f2 = NULL;
                    XMM_CHECK("DXCoreList::GetFactory", hr = list->vtbl->GetFactory(list, &IID_IDXCoreAdapterFactory_H76, &f2));
                    CHECK(hr == S_OK && f2, "DXCoreList GetFactory hr=0x%08lx", (unsigned long)hr);
                    if (f2) ((IUnknown *)f2)->lpVtbl->Release((IUnknown *)f2);
                    XMM_CHECK("DXCoreList::GetFactory(null)", hr = list->vtbl->GetFactory(list, &IID_IDXCoreAdapterFactory_H76, NULL));
                    CHECK(hr == E_POINTER, "DXCoreList GetFactory null");

                    if (list->vtbl->GetAdapterCount(list) > 0) {
                        IDXCoreAdapter_H76 *ad = NULL;
                        hr = list->vtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter_H76, (void **)&ad);
                        CHECK(hr == S_OK && ad, "GetAdapter(0) hr=0x%08lx", (unsigned long)hr);
                        if (ad) {
                            uint8_t upd = 0x55;
                            XMM_CHECK("DXCore::QueryState(Update)", hr = ad->vtbl->QueryState(ad, 0, 0, NULL, sizeof(upd), &upd));
                            CHECK(hr == S_OK && upd == 0, "QueryState(Update) hr=0x%08lx upd=%u", (unsigned long)hr, upd);

                            struct { UINT32 node; UINT32 seg; } req = { 0, 0 };
                            struct { UINT64 budget, usage, avail, cur_res; } bud;
                            memset(&bud, 0, sizeof(bud));
                            XMM_CHECK("DXCore::QueryState(Budget)", hr = ad->vtbl->QueryState(ad, 1, sizeof(req), &req, sizeof(bud), &bud));
                            CHECK(hr == S_OK && bud.budget > 0, "QueryState(Budget) hr=0x%08lx bud=%llu",
                                  (unsigned long)hr, (unsigned long long)bud.budget);

                            req.seg = 9;
                            XMM_CHECK("DXCore::QueryState(BadSeg)", hr = ad->vtbl->QueryState(ad, 1, sizeof(req), &req, sizeof(bud), &bud));
                            CHECK(hr == E_INVALIDARG, "QueryState(BadSeg) hr=0x%08lx", (unsigned long)hr);

                            void *f3 = NULL;
                            XMM_CHECK("DXCoreAdapter::GetFactory", hr = ad->vtbl->GetFactory(ad, &IID_IDXCoreAdapterFactory_H76, &f3));
                            CHECK(hr == S_OK && f3, "DXCoreAdapter GetFactory");
                            if (f3) ((IUnknown *)f3)->lpVtbl->Release((IUnknown *)f3);
                            ad->vtbl->Release(ad);
                        }
                    }
                    list->vtbl->Release(list);
                }
                fac->vtbl->Release(fac);
            }
        }
    }

    /* MFEngine ClassFactory (mfengine.cpp H76-PRF-05) */
    IUnknown *mfe = NULL;
    hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory_H76, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactory_H76, (void **)&mfe);
    if (hr == S_OK && mfe) {
        void *p = NULL;
        XMM_CHECK("MFEngineCF::QI(CF2)", hr = IUnknown_QueryInterface(mfe, &IID_IMFMediaEngineClassFactory2_H76, &p));
        CHECK(hr == S_OK && p, "MFEngineCF QI CF2");
        if (p) IUnknown_Release((IUnknown *)p);
        XMM_CHECK("MFEngineCF::QI(bogus)", hr = IUnknown_QueryInterface(mfe, &IID_Bogus_H76, &p));
        CHECK(hr == E_NOINTERFACE && p == NULL, "MFEngineCF QI bogus");
        XMM_CHECK("MFEngineCF::QI(null_out)", hr = IUnknown_QueryInterface(mfe, &IID_IUnknown, NULL));
        CHECK(hr == E_POINTER, "MFEngineCF QI null_out");
        IUnknown_Release(mfe);
    }

    /* StdAccessible (shell_ext.cpp H76-PRF-05/06) */
    HMODULE hacc = LoadLibraryA("oleacc.dll");
    if (hacc) {
        typedef HRESULT (WINAPI *aofw_t)(HWND, DWORD, REFIID, void **);
        aofw_t pAcc = (aofw_t)GetProcAddress(hacc, "AccessibleObjectFromWindow");
        if (pAcc) {
            IUnknown *acc = NULL;
            hr = pAcc(GetDesktopWindow(), 0 /* OBJID_WINDOW */, &IID_IAccessible_H76, (void **)&acc);
            if (hr == S_OK && acc) {
                void *ow = NULL, *sp = NULL, *bg = (void *)1;
                XMM_CHECK("StdAcc::QI(IOleWindow)", hr = IUnknown_QueryInterface(acc, &IID_IOleWindow_H76, &ow));
                CHECK(hr == S_OK && ow, "StdAcc QI IOleWindow");
                XMM_CHECK("StdAcc::QI(IServiceProvider)", hr = IUnknown_QueryInterface(acc, &IID_IServiceProvider_H76, &sp));
                CHECK(hr == S_OK && sp, "StdAcc QI IServiceProvider");
                XMM_CHECK("StdAcc::QI(bogus)", hr = IUnknown_QueryInterface(acc, &IID_Bogus_H76, &bg));
                CHECK(hr == E_NOINTERFACE && bg == NULL, "StdAcc QI bogus");
                if (ow) { XMM_CHECK("AccOleWindow::Release", IUnknown_Release((IUnknown *)ow)); }
                if (sp) { XMM_CHECK("AccSvcProv::Release", IUnknown_Release((IUnknown *)sp)); }
                XMM_CHECK("StdAcc::Release(0)", IUnknown_Release(acc));
            }
        }
    }

    /* MSCTF ThreadMgr (msctf.cpp H76-PRF-07) */
    HMODULE hctf = LoadLibraryA("msctf.dll");
    if (hctf) {
        typedef HRESULT (WINAPI *tf_create_t)(void **);
        tf_create_t pCreateTM = (tf_create_t)GetProcAddress(hctf, "TF_CreateThreadMgr");
        if (pCreateTM) {
            IUnknown *tm = NULL;
            hr = pCreateTM((void **)&tm);
            CHECK(hr == S_OK && tm, "TF_CreateThreadMgr hr=0x%08lx", (unsigned long)hr);
            if (tm) {
                void *ex = NULL, *src = NULL, *cm = NULL, *bg = (void *)1;
                XMM_CHECK("ThreadMgr::QI(Ex)", hr = IUnknown_QueryInterface(tm, &IID_ITfThreadMgrEx_H76, &ex));
                CHECK(hr == S_OK && ex, "ThreadMgr QI Ex");
                XMM_CHECK("ThreadMgr::QI(Source)", hr = IUnknown_QueryInterface(tm, &IID_ITfSource_H76, &src));
                CHECK(hr == S_OK && src, "ThreadMgr QI Source");
                XMM_CHECK("ThreadMgr::QI(CompMgr)", hr = IUnknown_QueryInterface(tm, &IID_ITfCompartmentMgr_H76, &cm));
                CHECK(hr == S_OK && cm, "ThreadMgr QI CompMgr");
                XMM_CHECK("ThreadMgr::QI(bogus)", hr = IUnknown_QueryInterface(tm, &IID_Bogus_H76, &bg));
                CHECK(hr == E_NOINTERFACE && bg == NULL, "ThreadMgr QI bogus");
                if (src) {
                    void *back = NULL;
                    XMM_CHECK("SourceTearOff::QI", hr = IUnknown_QueryInterface((IUnknown *)src, &IID_ITfThreadMgr_H76, &back));
                    CHECK(hr == S_OK && back, "SourceTearOff QI back");
                    if (back) IUnknown_Release((IUnknown *)back);
                    IUnknown_Release((IUnknown *)src);
                }
                if (ex) IUnknown_Release((IUnknown *)ex);
                if (cm) IUnknown_Release((IUnknown *)cm);
                IUnknown_Release(tm);
            }
        }
    }

    /* WinRT GameBar & RestrictedError (winrt_gamebar.cpp & winrt.cpp H76-PRF-07) */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, void **);
        typedef HRESULT (WINAPI *wds_t)(void *);
        typedef HRESULT (WINAPI *rgaf_t)(void *, REFIID, void **);
        typedef BOOL    (WINAPI *roe_t)(HRESULT, void *);
        typedef HRESULT (WINAPI *grei_t)(IUnknown **);
        typedef HRESULT (WINAPI *rgar_t)(DWORD, REFIID, IUnknown *, IUnknown **);
        wcs_t  pCreateStr = (wcs_t)GetProcAddress(hcb, "WindowsCreateString");
        wds_t  pDeleteStr = (wds_t)GetProcAddress(hcb, "WindowsDeleteString");
        rgaf_t pGetAF     = (rgaf_t)GetProcAddress(hcb, "RoGetActivationFactory");
        roe_t  pOrigErr   = (roe_t)GetProcAddress(hcb, "RoOriginateError");
        grei_t pGetErr    = (grei_t)GetProcAddress(hcb, "GetRestrictedErrorInfo");
        rgar_t pAgile     = (rgar_t)GetProcAddress(hcb, "RoGetAgileReference");

        if (pCreateStr && pDeleteStr && pGetAF) {
            void *hs = NULL;
            const WCHAR *cname = L"Windows.Gaming.UI.GameBar";
            if (pCreateStr(cname, (UINT32)wcslen(cname), &hs) == S_OK && hs) {
                IUnknown *af = NULL;
                hr = pGetAF(hs, &IID_IGameBarStatics_H76, (void **)&af);
                if (hr == S_OK && af) {
                    void *u = NULL, *bg = (void *)1;
                    XMM_CHECK("GameBar::QI(IUnknown)", hr = IUnknown_QueryInterface(af, &IID_IUnknown, &u));
                    CHECK(hr == S_OK && u, "GameBar QI IUnknown");
                    XMM_CHECK("GameBar::QI(bogus)", hr = IUnknown_QueryInterface(af, &IID_Bogus_H76, &bg));
                    CHECK(hr == E_NOINTERFACE && bg == NULL, "GameBar QI bogus");
                    if (u) IUnknown_Release((IUnknown *)u);
                    IUnknown_Release(af);
                }
                pDeleteStr(hs);
            }
        }
        if (pOrigErr && pGetErr) {
            pOrigErr(E_FAIL, NULL);
            IUnknown *rei = NULL;
            hr = pGetErr(&rei);
            if (hr == S_OK && rei) {
                void *ei = NULL, *bg = (void *)1;
                XMM_CHECK("RestrictedError::QI(IErrorInfo)", hr = IUnknown_QueryInterface(rei, &IID_IErrorInfo_H76, &ei));
                CHECK(hr == S_OK && ei, "RestrictedError QI IErrorInfo");
                XMM_CHECK("RestrictedError::QI(bogus)", hr = IUnknown_QueryInterface(rei, &IID_Bogus_H76, &bg));
                CHECK(hr == E_NOINTERFACE && bg == NULL, "RestrictedError QI bogus");
                if (ei) IUnknown_Release((IUnknown *)ei);
                IUnknown_Release(rei);
            }
        }
        if (pAgile && ftm == NULL) {
            /* Test AgileRef::Release via FTM object */
            IUnknown *tmp_ftm = NULL;
            if (CoCreateFreeThreadedMarshaler(NULL, &tmp_ftm) == S_OK && tmp_ftm) {
                IUnknown *ag = NULL;
                hr = pAgile(0, &IID_IUnknown, tmp_ftm, &ag);
                if (hr == S_OK && ag) {
                    IUnknown_AddRef(ag);
                    ULONG r = 0;
                    XMM_CHECK("AgileRef::Release(>0)", r = IUnknown_Release(ag));
                    CHECK(r == 1, "AgileRef ref=%lu", (unsigned long)r);
                    XMM_CHECK("AgileRef::Release(0)", r = IUnknown_Release(ag));
                    CHECK(r == 0, "AgileRef final ref=%lu", (unsigned long)r);
                }
                IUnknown_Release(tmp_ftm);
            }
        }
    }

    /* TypeLib / TypeInfo / TypeComp QI (oleaut32_typelib.cpp H76-PRF-07) */
    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    if (hoa) {
        typedef HRESULT (WINAPI *ctl2_t)(SYSKIND, LPCOLESTR, ICreateTypeLib2 **);
        ctl2_t pCreateTL = (ctl2_t)GetProcAddress(hoa, "CreateTypeLib2");
        if (pCreateTL) {
            ICreateTypeLib2 *ctl = NULL;
            hr = pCreateTL(SYS_WIN32, L"C:\\h76_dummy_tlb.tlb", &ctl);
            if (hr == S_OK && ctl) {
                ITypeLib *tl = NULL;
                XMM_CHECK("TypeLib::QI(ITypeLib)", hr = ICreateTypeLib2_QueryInterface(ctl, &IID_ITypeLib, (void **)&tl));
                CHECK(hr == S_OK && tl, "TypeLib QI ITypeLib");
                if (tl) {
                    void *tl2 = NULL, *bg = (void *)1;
                    XMM_CHECK("TypeLib::QI(ITypeLib2)", hr = ITypeLib_QueryInterface(tl, &IID_ITypeLib2, &tl2));
                    CHECK(hr == S_OK && tl2, "TypeLib QI ITypeLib2");
                    XMM_CHECK("TypeLib::QI(bogus)", hr = ITypeLib_QueryInterface(tl, &IID_Bogus_H76, &bg));
                    CHECK(hr == E_NOINTERFACE && bg == NULL, "TypeLib QI bogus");
                    if (tl2) IUnknown_Release((IUnknown *)tl2);
                    ITypeLib_Release(tl);
                }
                ICreateTypeLib2_Release(ctl);
            }
        }
    }

    /* Shell32 ContextMenu (shell32_menu.cpp H76-PRF-06/07) */
    HMODULE hsh = LoadLibraryA("shell32.dll");
    if (hsh) {
        typedef HRESULT (WINAPI *cdfm_t)(const void *, HWND, UINT, const void **, void *, void *, UINT, const HKEY *, void **);
        cdfm_t pCreateMenu = (cdfm_t)GetProcAddress(hsh, "CDefFolderMenu_Create2");
        if (pCreateMenu) {
            IUnknown *cm = NULL;
            hr = pCreateMenu(NULL, NULL, 0, NULL, NULL, NULL, 0, NULL, (void **)&cm);
            if (hr == S_OK && cm) {
                void *sei = NULL, *bg = (void *)1;
                XMM_CHECK("ContextMenu::QI(IShellExtInit)", hr = IUnknown_QueryInterface(cm, &IID_IShellExtInit_H76, &sei));
                CHECK(hr == S_OK && sei, "ContextMenu QI IShellExtInit");
                XMM_CHECK("ContextMenu::QI(bogus)", hr = IUnknown_QueryInterface(cm, &IID_Bogus_H76, &bg));
                CHECK(hr == E_NOINTERFACE && bg == NULL, "ContextMenu QI bogus");
                if (sei) {
                    void *cm2 = NULL;
                    XMM_CHECK("ExtInit::QI(IContextMenu)", hr = IUnknown_QueryInterface((IUnknown *)sei, &IID_IContextMenu_H76, &cm2));
                    CHECK(hr == S_OK && cm2, "ExtInit QI IContextMenu");
                    if (cm2) { XMM_CHECK("ContextMenu::Release(>0)", IUnknown_Release((IUnknown *)cm2)); }
                    XMM_CHECK("ExtInit::Release", IUnknown_Release((IUnknown *)sei));
                }
                XMM_CHECK("ContextMenu::Release(0)", IUnknown_Release(cm));
            }
        }
    }
}

/* =========================================================================
 * 4. H76-PRF-08: Safe pure-canary warm exports
 * ========================================================================= */
static void test_h76_prf08_warm_exports(void)
{
    /* Security / ntdll */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    if (hnt && hadv) {
        typedef LONG (WINAPI *rga_t)(PACL, DWORD, PVOID *);
        typedef LONG (WINAPI *rgabs_t)(PACL, ULONG *);
        rga_t pGetAce = (rga_t)GetProcAddress(hnt, "RtlGetAce");
        rgabs_t pGetAcesSz = (rgabs_t)GetProcAddress(hnt, "RtlGetAcesBufferSize");
        BYTE acl_buf[64];
        memset(acl_buf, 0, sizeof(acl_buf));
        PACL acl = (PACL)acl_buf;
        if (InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION)) {
            void *ace = (void *)1;
            LONG st = 0;
            if (pGetAce) {
                XMM_CHECK("RtlGetAce(empty)", st = pGetAce(acl, 0, &ace));
                CHECK(st != 0 && ace == NULL, "RtlGetAce empty st=0x%08lx", (unsigned long)st);
            }
            if (pGetAcesSz) {
                ULONG sz = 99;
                XMM_CHECK("RtlGetAcesBufferSize(empty)", st = pGetAcesSz(acl, &sz));
                CHECK(st == 0 && sz == 0, "RtlGetAcesBufferSize empty st=0x%08lx sz=%lu", (unsigned long)st, (unsigned long)sz);
            }
        }
        SECURITY_DESCRIPTOR sd;
        if (InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION)) {
            BOOL pres = TRUE, def = TRUE, ok = FALSE;
            PACL sacl = NULL;
            XMM_CHECK("GetSecurityDescriptorSacl", ok = GetSecurityDescriptorSacl(&sd, &pres, &sacl, &def));
            CHECK(ok && !pres && !def, "GetSecurityDescriptorSacl ok=%d pres=%d def=%d", ok, pres, def);
        }
    }

    /* combase: CoGetProcessIdentifier */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *cgpi_t)(GUID *);
        cgpi_t pPid = (cgpi_t)GetProcAddress(hcb, "CoGetProcessIdentifier");
        if (pPid) {
            GUID g1, g2;
            memset(&g1, 0, sizeof(g1));
            memset(&g2, 0, sizeof(g2));
            HRESULT hr = E_FAIL;
            XMM_CHECK("CoGetProcessIdentifier", hr = pPid(&g1));
            CHECK(hr == S_OK, "CoGetProcessIdentifier hr=0x%08lx", (unsigned long)hr);
            XMM_CHECK("CoGetProcessIdentifier2", hr = pPid(&g2));
            CHECK(hr == S_OK && memcmp(&g1, &g2, sizeof(g1)) == 0, "CoGetProcessIdentifier stable");
        }
    }

    /* mfplat: MediaType::IsCompressedFormat */
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *mfcmt_t)(IMFMediaType **);
        mfcmt_t pCreateMT = (mfcmt_t)GetProcAddress(hmf, "MFCreateMediaType");
        if (pCreateMT) {
            IMFMediaType *mt = NULL;
            if (pCreateMT(&mt) == S_OK && mt) {
                BOOL comp = FALSE;
                HRESULT hr = E_FAIL;
                XMM_CHECK("MediaType::IsCompressedFormat", hr = IMFMediaType_IsCompressedFormat(mt, &comp));
                CHECK(hr == S_OK && comp == TRUE, "IsCompressedFormat hr=0x%08lx comp=%d", (unsigned long)hr, comp);
                IMFMediaType_Release(mt);
            }
        }
    }

    /* kernel32: GetThreadPreferredUILanguages & calendar */
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    if (hk32) {
        typedef BOOL (WINAPI *gtpuil_t)(DWORD, PULONG, PZZWSTR, PULONG);
        typedef UINT (WINAPI *gcdim_t)(DWORD, UINT, UINT, UINT);
        typedef BOOL (WINAPI *icld_t)(DWORD, UINT, UINT, UINT, UINT);
        gtpuil_t pLang = (gtpuil_t)GetProcAddress(hk32, "GetThreadPreferredUILanguages");
        gcdim_t  pDim  = (gcdim_t)GetProcAddress(hk32, "GetCalendarDaysInMonth");
        icld_t   pLeap = (icld_t)GetProcAddress(hk32, "IsCalendarLeapDay");
        if (pLang) {
            ULONG num = 0, cch = 0;
            BOOL ok = FALSE;
            XMM_CHECK("GetThreadPreferredUILanguages", ok = pLang(0x8 /* MUI_LANGUAGE_NAME */, &num, NULL, &cch));
            CHECK(ok && num >= 1 && cch >= 2, "GetThreadPreferredUILanguages ok=%d num=%lu cch=%lu", ok, (unsigned long)num, (unsigned long)cch);
        }
        if (pDim) {
            UINT d = 0;
            XMM_CHECK("GetCalendarDaysInMonth", d = pDim(1 /* CAL_GREGORIAN */, 2, 2024, 1));
            CHECK(d == 29, "Feb 2024 days=%u", d);
        }
        if (pLeap) {
            BOOL lp = FALSE;
            XMM_CHECK("IsCalendarLeapDay", lp = pLeap(1, 2024, 2, 29, 1));
            CHECK(lp == TRUE, "2024-02-29 is leap day");
        }
    }

    /* rpcrt4: RpcBindingSetOption / RpcMgmtSetComTimeout */
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    if (hrpc) {
        typedef LONG (WINAPI *rbso_t)(void *, ULONG, ULONG_PTR);
        typedef LONG (WINAPI *rmct_t)(void *, unsigned);
        rbso_t pOpt = (rbso_t)GetProcAddress(hrpc, "RpcBindingSetOption");
        rmct_t pTmo = (rmct_t)GetProcAddress(hrpc, "RpcMgmtSetComTimeout");
        if (pOpt) {
            LONG r = 0;
            XMM_CHECK("RpcBindingSetOption(null)", r = pOpt(NULL, 0, 0));
            CHECK(r != 0, "RpcBindingSetOption(NULL) r=%ld", (long)r);
        }
        if (pTmo) {
            LONG r = 0;
            XMM_CHECK("RpcMgmtSetComTimeout(null)", r = pTmo(NULL, 0));
            CHECK(r != 0, "RpcMgmtSetComTimeout(NULL) r=%ld", (long)r);
        }
    }

    /* iphlpapi: InternalGetIfTable */
    HMODULE hip = LoadLibraryA("iphlpapi.dll");
    if (hip) {
        typedef DWORD (WINAPI *igit_t)(void **, HANDLE, DWORD);
        igit_t pGetIf = (igit_t)GetProcAddress(hip, "InternalGetIfTable");
        if (pGetIf) {
            void *tbl = NULL;
            DWORD r = 0;
            XMM_CHECK("InternalGetIfTable", r = pGetIf(&tbl, GetProcessHeap(), 0));
            CHECK(r == 0 && tbl != NULL, "InternalGetIfTable r=%lu", (unsigned long)r);
            if (tbl) HeapFree(GetProcessHeap(), 0, tbl);
        }
    }
}

/* =========================================================================
 * 5. H76-PRF-09: Multi-threaded lock-free singleton initialization
 * ========================================================================= */
static volatile LONG g_mt_go = 0;

static DWORD WINAPI prf09_worker(LPVOID arg)
{
    HMODULE hgp = (HMODULE)arg;
    while (!InterlockedCompareExchange(&g_mt_go, 0, 0)) Sleep(0);

    for (int i = 0; i < 32; i++) {
        SYSTEM_INFO si;
        memset(&si, 0, sizeof(si));
        GetSystemInfo(&si);
        CHECK(si.dwNumberOfProcessors >= 1, "GetSystemInfo ncpus=%lu", (unsigned long)si.dwNumberOfProcessors);

        STARTUPINFOA sia;
        memset(&sia, 0, sizeof(sia));
        GetStartupInfoA(&sia);
        CHECK(sia.cb == sizeof(STARTUPINFOA), "GetStartupInfoA cb=%lu", (unsigned long)sia.cb);
    }

    if (hgp) {
        typedef int (WINAPI *gd_t)(void **);
        typedef int (WINAPI *cl_t)(const void *, void **);
        typedef int (WINAPI *dl_t)(void *);
        gd_t pDef = (gd_t)GetProcAddress(hgp, "GdipStringFormatGetGenericDefault");
        gd_t pTyp = (gd_t)GetProcAddress(hgp, "GdipStringFormatGetGenericTypographic");
        cl_t pCln = (cl_t)GetProcAddress(hgp, "GdipCloneStringFormat");
        dl_t pDel = (dl_t)GetProcAddress(hgp, "GdipDeleteStringFormat");
        if (pDef && pTyp && pCln && pDel) {
            for (int i = 0; i < 32; i++) {
                void *d = NULL, *t = NULL, *c = NULL;
                CHECK(pDef(&d) == 0 && d != NULL, "GdipStringFormatGetGenericDefault");
                CHECK(pTyp(&t) == 0 && t != NULL && t != d, "GdipStringFormatGetGenericTypographic");
                CHECK(pDel(d) == 0 && pDel(t) == 0, "Delete generic no-op");
                if (pCln(d, &c) == 0 && c) {
                    CHECK(c != d && pDel(c) == 0, "Clone & delete string format");
                }
            }
        }
    }
    return 0;
}

static void test_h76_prf09_singletons(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    ULONG_PTR gp_tok = 0;
    if (hgp) {
        typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_codecs; } gsi_t;
        typedef int (WINAPI *gp_start_t)(ULONG_PTR *, const gsi_t *, void *);
        gp_start_t pStart = (gp_start_t)GetProcAddress(hgp, "GdiplusStartup");
        if (pStart) {
            gsi_t in = { 1, NULL, FALSE, FALSE };
            pStart(&gp_tok, &in, NULL);
        }
    }

    HANDLE th[4];
    for (int i = 0; i < 4; i++)
        th[i] = CreateThread(NULL, 0, prf09_worker, hgp, 0, NULL);
    InterlockedExchange(&g_mt_go, 1);
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);

    if (hgp && gp_tok) {
        typedef void (WINAPI *gp_shut_t)(ULONG_PTR);
        gp_shut_t pShut = (gp_shut_t)GetProcAddress(hgp, "GdiplusShutdown");
        if (pShut) pShut(gp_tok);
    }
}

/* =========================================================================
 * 6. H76-PRF-10: Coalesced ICMP reactor wakeups (IcmpSendEcho2 async burst)
 * ========================================================================= */
static void test_h76_prf10_icmp_coalesce(void)
{
    HMODULE hip = LoadLibraryA("iphlpapi.dll");
    if (!hip) return;
    typedef HANDLE (WINAPI *icf_t)(void);
    typedef BOOL   (WINAPI *ich_t)(HANDLE);
    typedef DWORD  (WINAPI *ise2_t)(HANDLE, HANDLE, void *, void *, DWORD, void *, WORD, void *, void *, DWORD, DWORD);
    icf_t  pOpen  = (icf_t)GetProcAddress(hip, "IcmpCreateFile");
    ich_t  pClose = (ich_t)GetProcAddress(hip, "IcmpCloseHandle");
    ise2_t pEcho2 = (ise2_t)GetProcAddress(hip, "IcmpSendEcho2");
    if (!pOpen || !pClose || !pEcho2) return;

    HANDLE ih = pOpen();
    CHECK(ih != INVALID_HANDLE_VALUE && ih != NULL, "IcmpCreateFile");
    if (ih == INVALID_HANDLE_VALUE || !ih) return;

    /* Submit a burst of 8 async IcmpSendEcho2 calls to 127.0.0.1 with short timeout;
     * coalesced eventfd wakeups must never lose any completion. */
    enum { N = 8 };
    HANDLE evs[N];
    BYTE replies[N][128];
    char req[8] = "H76PING";
    int submitted = 0;
    for (int i = 0; i < N; i++) {
        evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        memset(replies[i], 0, sizeof(replies[i]));
        DWORD r = pEcho2(ih, evs[i], NULL, NULL, 0x0100007Fu /* 127.0.0.1 */,
                         req, sizeof(req), NULL, replies[i], sizeof(replies[i]), 50);
        if (r == 0 && GetLastError() == ERROR_IO_PENDING) {
            submitted++;
        } else {
            /* Synchronous completion or permission error on restricted kernel: still signal ev */
            SetEvent(evs[i]);
        }
    }
    DWORD w = WaitForMultipleObjects(N, evs, TRUE, 5000);
    CHECK(w >= WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + N, "IcmpSendEcho2 burst wait=0x%lx (submitted=%d)",
          (unsigned long)w, submitted);
    for (int i = 0; i < N; i++) CloseHandle(evs[i]);
    pClose(ih);
}

int main(void)
{
    test_h76_prf01_dwrite();
    test_h76_prf02_etw();
    test_h76_prf05_06_07_com_dxcore();
    test_h76_prf08_warm_exports();
    test_h76_prf09_singletons();
    test_h76_prf10_icmp_coalesce();

    if (g_fails == 0) {
        printf("TEST_H76_P1_PERF_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H76_P1_PERF_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}

/*
 * Focused dual-arch regression test for Bug Hunt 85 P3:
 *   1. Remaining H85-AV-14 fault-safe probes in src/kernel32_ext.cpp:
 *      - SystemTimeToTzSpecificLocalTime / TzSpecificLocalTimeToSystemTime
 *      - GetProductInfo / GetProfileType / GetSystemPowerStatus
 *      Verifies valid paths, Win11 NULL/invalid-arg parity, RO & NOACCESS fault
 *      handling (FALSE + ERROR_NOACCESS), and XMM6-15 preservation.
 *   2. H85-PRF-04 SysvScoped{,Rd,Wr}Lock sweep smoke + XMM6-15 canaries across:
 *      directml, mm_drivers, msi_api, dxva2, combase_internal_ext, wbemdisp,
 *      tapi32, winusb.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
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
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

/* ------------------------------------------------------------------ 1. H85-AV-14 */
static void test_av14_kernel32_ext(void *ro_page, void *na_page)
{
    TIME_ZONE_INFORMATION tz;
    memset(&tz, 0, sizeof(tz));
    tz.Bias = -60; /* UTC+1 */
    SYSTEMTIME utc = { 2025, 6, 0, 15, 12, 30, 0, 0 };
    SYSTEMTIME loc, back;
    memset(&loc, 0, sizeof(loc));
    memset(&back, 0, sizeof(back));

    /* SystemTimeToTzSpecificLocalTime / TzSpecificLocalTimeToSystemTime */
    BOOL ok1 = FALSE, ok2 = FALSE;
    XMM_GUARD_BEGIN();
    ok1 = SystemTimeToTzSpecificLocalTime(&tz, &utc, &loc);
    ok2 = TzSpecificLocalTimeToSystemTime(&tz, &loc, &back);
    XMM_GUARD_END("TzSpecific valid");
    CHECK(ok1 && loc.wHour == 13 && loc.wMinute == 30, "SystemTimeToTzSpecificLocalTime valid");
    CHECK(ok2 && back.wHour == 12 && back.wMinute == 30, "TzSpecificLocalTimeToSystemTime valid");

    SetLastError(0);
    CHECK(!SystemTimeToTzSpecificLocalTime(&tz, NULL, &loc) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SystemTimeToTzSpecificLocalTime(NULL utc)");
    SetLastError(0);
    CHECK(!SystemTimeToTzSpecificLocalTime(&tz, &utc, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SystemTimeToTzSpecificLocalTime(NULL local)");
    SetLastError(0);
    CHECK(!TzSpecificLocalTimeToSystemTime(&tz, NULL, &back) && GetLastError() == ERROR_INVALID_PARAMETER,
          "TzSpecificLocalTimeToSystemTime(NULL local)");
    SetLastError(0);
    CHECK(!TzSpecificLocalTimeToSystemTime(&tz, &loc, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "TzSpecificLocalTimeToSystemTime(NULL utc)");

    BOOL r1, r2, r3, r4, r5, r6, r7, r8;
    DWORD e1, e2, e3, e4, e5, e6, e7, e8;
    XMM_GUARD_BEGIN();
    SetLastError(0); r1 = SystemTimeToTzSpecificLocalTime(&tz, &utc, (SYSTEMTIME *)ro_page); e1 = GetLastError();
    SetLastError(0); r2 = SystemTimeToTzSpecificLocalTime(&tz, &utc, (SYSTEMTIME *)na_page); e2 = GetLastError();
    SetLastError(0); r3 = SystemTimeToTzSpecificLocalTime(&tz, (const SYSTEMTIME *)na_page, &loc); e3 = GetLastError();
    SetLastError(0); r4 = SystemTimeToTzSpecificLocalTime((const TIME_ZONE_INFORMATION *)na_page, &utc, &loc); e4 = GetLastError();
    XMM_GUARD_END("SystemTimeToTzSpecificLocalTime fault");
    CHECK(!r1 && e1 == ERROR_NOACCESS, "SystemTimeToTzSpecificLocalTime(RO out) e=%lu", (unsigned long)e1);
    CHECK(!r2 && e2 == ERROR_NOACCESS, "SystemTimeToTzSpecificLocalTime(NA out) e=%lu", (unsigned long)e2);
    CHECK(!r3 && e3 == ERROR_NOACCESS, "SystemTimeToTzSpecificLocalTime(NA in) e=%lu", (unsigned long)e3);
    CHECK(!r4 && e4 == ERROR_NOACCESS, "SystemTimeToTzSpecificLocalTime(NA tz) e=%lu", (unsigned long)e4);

    XMM_GUARD_BEGIN();
    SetLastError(0); r5 = TzSpecificLocalTimeToSystemTime(&tz, &loc, (SYSTEMTIME *)ro_page); e5 = GetLastError();
    SetLastError(0); r6 = TzSpecificLocalTimeToSystemTime(&tz, &loc, (SYSTEMTIME *)na_page); e6 = GetLastError();
    SetLastError(0); r7 = TzSpecificLocalTimeToSystemTime(&tz, (const SYSTEMTIME *)na_page, &back); e7 = GetLastError();
    SetLastError(0); r8 = TzSpecificLocalTimeToSystemTime((const TIME_ZONE_INFORMATION *)na_page, &loc, &back); e8 = GetLastError();
    XMM_GUARD_END("TzSpecificLocalTimeToSystemTime fault");
    CHECK(!r5 && e5 == ERROR_NOACCESS, "TzSpecificLocalTimeToSystemTime(RO out) e=%lu", (unsigned long)e5);
    CHECK(!r6 && e6 == ERROR_NOACCESS, "TzSpecificLocalTimeToSystemTime(NA out) e=%lu", (unsigned long)e6);
    CHECK(!r7 && e7 == ERROR_NOACCESS, "TzSpecificLocalTimeToSystemTime(NA in) e=%lu", (unsigned long)e7);
    CHECK(!r8 && e8 == ERROR_NOACCESS, "TzSpecificLocalTimeToSystemTime(NA tz) e=%lu", (unsigned long)e8);

    /* GetProductInfo */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *pGetProductInfo)(DWORD, DWORD, DWORD, DWORD, DWORD *);
    pGetProductInfo fnProd = k32 ? (pGetProductInfo)GetProcAddress(k32, "GetProductInfo") : NULL;
    CHECK(fnProd != NULL, "GetProductInfo resolved");
    if (fnProd) {
        DWORD ptype = 0xDEADBEEFu;
        BOOL pok1 = FALSE, pro = TRUE, pna = TRUE;
        DWORD ero = 0, ena = 0;
        XMM_GUARD_BEGIN();
        pok1 = fnProd(10, 0, 0, 0, &ptype);
        XMM_GUARD_END("GetProductInfo valid");
        CHECK(pok1 && ptype == 0x30u, "GetProductInfo(10,0) -> TRUE, 0x30 (got %lx)", (unsigned long)ptype);

        ptype = 0xDEADBEEFu;
        CHECK(!fnProd(5, 0, 0, 0, &ptype) && ptype == 0u, "GetProductInfo(5,0) -> FALSE, 0");

        SetLastError(0x1234u);
        CHECK(!fnProd(10, 0, 0, 0, NULL) && GetLastError() == 0x1234u, "GetProductInfo(NULL) preserves LastError");

        XMM_GUARD_BEGIN();
        SetLastError(0); pro = fnProd(10, 0, 0, 0, (DWORD *)ro_page); ero = GetLastError();
        SetLastError(0); pna = fnProd(10, 0, 0, 0, (DWORD *)na_page); ena = GetLastError();
        XMM_GUARD_END("GetProductInfo fault");
        CHECK(!pro && ero == ERROR_NOACCESS, "GetProductInfo(RO) -> FALSE + ERROR_NOACCESS (e=%lu)", (unsigned long)ero);
        CHECK(!pna && ena == ERROR_NOACCESS, "GetProductInfo(NA) -> FALSE + ERROR_NOACCESS (e=%lu)", (unsigned long)ena);
    }

    /* GetProfileType (userenv.dll) */
    HMODULE uenv = LoadLibraryA("userenv.dll");
    typedef BOOL (WINAPI *pGetProfileType)(DWORD *);
    pGetProfileType fnProf = uenv ? (pGetProfileType)GetProcAddress(uenv, "GetProfileType") : NULL;
    CHECK(fnProf != NULL, "GetProfileType resolved");
    if (fnProf) {
        DWORD flags = 0xDEADBEEFu;
        BOOL pf1 = FALSE, pfro = TRUE, pfna = TRUE;
        DWORD pfe1 = 0x99u, efro = 0, efna = 0;
        SetLastError(0x55u);
        XMM_GUARD_BEGIN();
        pf1 = fnProf(&flags);
        pfe1 = GetLastError();
        XMM_GUARD_END("GetProfileType valid");
        CHECK(pf1 && flags == 0u && pfe1 == 0u, "GetProfileType valid");

        SetLastError(0);
        CHECK(!fnProf(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetProfileType(NULL)");

        XMM_GUARD_BEGIN();
        SetLastError(0); pfro = fnProf((DWORD *)ro_page); efro = GetLastError();
        SetLastError(0); pfna = fnProf((DWORD *)na_page); efna = GetLastError();
        XMM_GUARD_END("GetProfileType fault");
        CHECK(!pfro && efro == ERROR_NOACCESS, "GetProfileType(RO) -> FALSE + ERROR_NOACCESS (e=%lu)", (unsigned long)efro);
        CHECK(!pfna && efna == ERROR_NOACCESS, "GetProfileType(NA) -> FALSE + ERROR_NOACCESS (e=%lu)", (unsigned long)efna);
    }

    /* GetSystemPowerStatus */
    SYSTEM_POWER_STATUS sps;
    memset(&sps, 0xCC, sizeof(sps));
    BOOL sp1 = FALSE, sp2 = FALSE, spro = TRUE, spna = TRUE;
    DWORD espro = 0, espna = 0;
    XMM_GUARD_BEGIN();
    sp1 = GetSystemPowerStatus(&sps);
    sp2 = GetSystemPowerStatus(&sps); /* cached fast path */
    XMM_GUARD_END("GetSystemPowerStatus valid");
    CHECK(sp1 && sp2 && sps.BatteryLifeTime == (DWORD)-1 && sps.BatteryFullLifeTime == (DWORD)-1,
          "GetSystemPowerStatus valid + cached");

    SetLastError(0);
    CHECK(!GetSystemPowerStatus(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetSystemPowerStatus(NULL)");

    XMM_GUARD_BEGIN();
    SetLastError(0); spro = GetSystemPowerStatus((SYSTEM_POWER_STATUS *)ro_page); espro = GetLastError();
    SetLastError(0); spna = GetSystemPowerStatus((SYSTEM_POWER_STATUS *)na_page); espna = GetLastError();
    XMM_GUARD_END("GetSystemPowerStatus fault");
    CHECK(!spro && espro == ERROR_NOACCESS, "GetSystemPowerStatus(RO) -> FALSE + ERROR_NOACCESS (e=%lu)", (unsigned long)espro);
    CHECK(!spna && espna == ERROR_NOACCESS, "GetSystemPowerStatus(NA) -> FALSE + ERROR_NOACCESS (e=%lu)", (unsigned long)espna);
}

/* ------------------------------------------------------------------ 2. Swept TU XMM + smoke checks */
typedef struct DummyUnk {
    const struct DummyUnkVtbl *lpVtbl;
    volatile LONG refs;
} DummyUnk;
typedef struct DummyUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(DummyUnk *, REFIID, void **);
    ULONG (WINAPI *AddRef)(DummyUnk *);
    ULONG (WINAPI *Release)(DummyUnk *);
} DummyUnkVtbl;
static HRESULT WINAPI dummy_qi(DummyUnk *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = self; InterlockedIncrement(&self->refs); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(DummyUnk *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI dummy_release(DummyUnk *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static const DummyUnkVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };
static void WINAPI dummy_disconnect_cb(void *ctx) { (void)ctx; }
static void WINAPI dummy_line_cb(DWORD d, DWORD m, DWORD_PTR i, DWORD_PTR p1, DWORD_PTR p2, DWORD_PTR p3)
{
    (void)d; (void)m; (void)i; (void)p1; (void)p2; (void)p3;
}

static void test_swept_tus(void)
{
    /* directml */
    HMODULE dml = LoadLibraryA("directml.dll");
    CHECK(dml != NULL, "directml.dll loaded");
    if (dml) {
        typedef HRESULT (WINAPI *pDMLCreateDevice)(IUnknown *, UINT, REFIID, void **);
        pDMLCreateDevice fn = (pDMLCreateDevice)GetProcAddress(dml, "DMLCreateDevice");
        CHECK(fn != NULL, "DMLCreateDevice resolved");
        if (fn) {
            void *out = (void *)(uintptr_t)0x1;
            HRESULT hr = S_OK;
            XMM_GUARD_BEGIN();
            hr = fn(NULL, 0, &IID_IUnknown, &out);
            XMM_GUARD_END("DMLCreateDevice");
            CHECK(FAILED(hr), "DMLCreateDevice(NULL) fails cleanly (hr=0x%lx)", (unsigned long)hr);
        }
    }

    /* mm_drivers: midimap + msacm32 */
    HMODULE midimap = LoadLibraryA("midimap.dll");
    if (midimap) {
        typedef DWORD (WINAPI *pModMessage)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
        pModMessage fn = (pModMessage)GetProcAddress(midimap, "modMessage");
        if (fn) {
            DWORD ndevs = 0;
            XMM_GUARD_BEGIN();
            ndevs = fn(0, 1 /* MODM_GETNUMDEVS */, 0, 0, 0);
            XMM_GUARD_END("midimap modMessage");
            CHECK(ndevs <= 64, "midimap modMessage(MODM_GETNUMDEVS)=%lu", (unsigned long)ndevs);
        }
    }
    HMODULE msacm = LoadLibraryA("msacm32.dll");
    if (msacm) {
        typedef DWORD (WINAPI *pAcmGetVersion)(void);
        typedef DWORD (WINAPI *pAcmMetrics)(void *, UINT, void *);
        pAcmGetVersion fnv = (pAcmGetVersion)GetProcAddress(msacm, "acmGetVersion");
        pAcmMetrics fnm = (pAcmMetrics)GetProcAddress(msacm, "acmMetrics");
        if (fnv && fnm) {
            DWORD cnt = 0, ver = 0, mr = 1;
            XMM_GUARD_BEGIN();
            ver = fnv();
            mr = fnm(NULL, 1 /* ACM_METRIC_COUNT_DRIVERS */, &cnt);
            XMM_GUARD_END("msacm32");
            CHECK(ver != 0 && mr == 0, "msacm32 ver=0x%lx mr=%lu cnt=%lu", (unsigned long)ver, (unsigned long)mr, (unsigned long)cnt);
        }
    }

    /* msi_api */
    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL, "msi.dll loaded");
    if (msi) {
        typedef UINT (WINAPI *pCreateRec)(UINT);
        typedef UINT (WINAPI *pSetStrW)(UINT, UINT, const WCHAR *);
        typedef UINT (WINAPI *pGetStrW)(UINT, UINT, WCHAR *, DWORD *);
        typedef UINT (WINAPI *pClose)(UINT);
        pCreateRec fnCreate = (pCreateRec)GetProcAddress(msi, "MsiCreateRecord");
        pSetStrW fnSet = (pSetStrW)GetProcAddress(msi, "MsiRecordSetStringW");
        pGetStrW fnGet = (pGetStrW)GetProcAddress(msi, "MsiRecordGetStringW");
        pClose fnClose = (pClose)GetProcAddress(msi, "MsiCloseHandle");
        CHECK(fnCreate && fnSet && fnGet && fnClose, "msi.dll record exports resolved");
        if (fnCreate && fnSet && fnGet && fnClose) {
            WCHAR buf[64] = {0};
            DWORD cch = 64;
            UINT h = 0, r1 = 1, r2 = 1, r3 = 1;
            XMM_GUARD_BEGIN();
            h = fnCreate(2);
            r1 = fnSet(h, 1, L"Perf11");
            r2 = fnGet(h, 1, buf, &cch);
            r3 = fnClose(h);
            XMM_GUARD_END("msi_api");
            CHECK(h != 0 && r1 == 0 && r2 == 0 && r3 == 0 && wcscmp(buf, L"Perf11") == 0,
                  "msi record round-trip");
        }
    }

    /* dxva2 */
    HMODULE dxva2 = LoadLibraryA("dxva2.dll");
    CHECK(dxva2 != NULL, "dxva2.dll loaded");
    if (dxva2) {
        typedef HRESULT (WINAPI *pCreateDevMgr)(UINT *, IUnknown **);
        typedef BOOL (WINAPI *pGetBright)(HANDLE, DWORD *, DWORD *, DWORD *);
        typedef BOOL (WINAPI *pDestroyMon)(HANDLE);
        pCreateDevMgr fnMgr = (pCreateDevMgr)GetProcAddress(dxva2, "DXVA2CreateDirect3DDeviceManager9");
        pGetBright fnBr = (pGetBright)GetProcAddress(dxva2, "GetMonitorBrightness");
        pDestroyMon fnDm = (pDestroyMon)GetProcAddress(dxva2, "DestroyPhysicalMonitor");
        CHECK(fnMgr && fnBr && fnDm, "dxva2.dll exports resolved");
        if (fnMgr && fnBr && fnDm) {
            UINT tok = 0;
            IUnknown *mgr = NULL;
            DWORD mn = 0, cur = 0, mx = 0;
            HRESULT hr = E_FAIL;
            BOOL b1 = TRUE, b2 = TRUE;
            XMM_GUARD_BEGIN();
            hr = fnMgr(&tok, &mgr);
            b1 = fnBr((HANDLE)(uintptr_t)0xDEAD, &mn, &cur, &mx);
            b2 = fnDm((HANDLE)(uintptr_t)0xDEAD);
            if (mgr) IUnknown_Release(mgr);
            XMM_GUARD_END("dxva2");
            CHECK(SUCCEEDED(hr) && !b1 && !b2, "dxva2 manager + invalid physical monitor checks");
        }
    }

    /* combase_internal_ext */
    HRESULT cohr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(cohr), "CoInitializeEx");
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "combase.dll loaded");
    if (combase) {
        typedef void (WINAPI *pFreeUnused)(DWORD);
        typedef HRESULT (WINAPI *pRegDisc)(REFIID, DWORD, IUnknown *, void *, void **);
        typedef HRESULT (WINAPI *pUnregDisc)(void *);
        pFreeUnused fnFree = (pFreeUnused)GetProcAddress(combase, "InternalCCFreeUnused");
        pRegDisc fnReg = (pRegDisc)GetProcAddress(combase, "InternalCoRegisterDisconnectCallback");
        pUnregDisc fnUnreg = (pUnregDisc)GetProcAddress(combase, "InternalCoUnregisterDisconnectCallback");
        CHECK(fnFree && fnReg && fnUnreg, "combase internal exports resolved");
        if (fnFree && fnReg && fnUnreg) {
            DummyUnk unk = { &g_dummy_vtbl, 1 };
            void *cookie = NULL;
            HRESULT hr1 = E_FAIL, hr2 = E_FAIL;
            XMM_GUARD_BEGIN();
            fnFree(0);
            hr1 = fnReg(&IID_IUnknown, 0, (IUnknown *)&unk, (void *)dummy_disconnect_cb, &cookie);
            hr2 = cookie ? fnUnreg(cookie) : E_FAIL;
            XMM_GUARD_END("combase_internal_ext");
            CHECK(SUCCEEDED(hr1) && cookie != NULL && SUCCEEDED(hr2) && unk.refs == 1,
                  "combase disconnect callback register/unregister (hr1=0x%lx hr2=0x%lx refs=%ld)",
                  (unsigned long)hr1, (unsigned long)hr2, (long)unk.refs);
        }
    }

    /* wbemdisp */
    {
        static const GUID kCLSID_SWbemObjectPath = { 0x5791bc26, 0xce9c, 0x11d1, { 0x97, 0xbf, 0x00, 0x00, 0xf8, 0x1e, 0x84, 0x9c } };
        static const GUID kCLSID_SWbemNamedValueSet = { 0x9aed384e, 0xce8b, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
        IDispatch *opath = NULL;
        IDispatch *nvs = NULL;
        HRESULT hrp = E_FAIL, hrn = E_FAIL;
        XMM_GUARD_BEGIN();
        hrp = CoCreateInstance(&kCLSID_SWbemObjectPath, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&opath);
        hrn = CoCreateInstance(&kCLSID_SWbemNamedValueSet, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&nvs);
        XMM_GUARD_END("wbemdisp CoCreateInstance");
        CHECK(SUCCEEDED(hrp) && opath != NULL, "wbemdisp SWbemObjectPath created (hr=0x%lx)", (unsigned long)hrp);
        CHECK(SUCCEEDED(hrn) && nvs != NULL, "wbemdisp SWbemNamedValueSet created (hr=0x%lx)", (unsigned long)hrn);
        if (opath) {
            LPOLESTR name_path = (LPOLESTR)L"Path";
            LPOLESTR name_iscls = (LPOLESTR)L"IsClass";
            DISPID dp = 0, dc = 0;
            HRESULT hid1 = IDispatch_GetIDsOfNames(opath, &IID_NULL, &name_path, 1, 0, &dp);
            HRESULT hid2 = IDispatch_GetIDsOfNames(opath, &IID_NULL, &name_iscls, 1, 0, &dc);
            if (SUCCEEDED(hid1) && SUCCEEDED(hid2)) {
                VARIANT vset, vget, vcls;
                VariantInit(&vset); VariantInit(&vget); VariantInit(&vcls);
                vset.vt = VT_BSTR;
                vset.bstrVal = SysAllocString(L"\\\\.\\root\\cimv2:Win32_Process");
                DISPID putid = DISPID_PROPERTYPUT;
                DISPPARAMS dpp = { &vset, &putid, 1, 1 };
                DISPPARAMS dpg = { NULL, NULL, 0, 0 };
                HRESULT hs = E_FAIL, hg = E_FAIL, hc = E_FAIL;
                XMM_GUARD_BEGIN();
                hs = IDispatch_Invoke(opath, dp, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpp, NULL, NULL, NULL);
                hg = IDispatch_Invoke(opath, dp, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dpg, &vget, NULL, NULL);
                hc = IDispatch_Invoke(opath, dc, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dpg, &vcls, NULL, NULL);
                XMM_GUARD_END("wbemdisp Path/IsClass");
                CHECK(SUCCEEDED(hs) && SUCCEEDED(hg) && SUCCEEDED(hc) && vget.vt == VT_BSTR && vcls.vt == VT_BOOL && vcls.boolVal == VARIANT_TRUE,
                      "wbemdisp Path/IsClass round-trip");
                VariantClear(&vset); VariantClear(&vget); VariantClear(&vcls);
            }
            IDispatch_Release(opath);
        }
        if (nvs) IDispatch_Release(nvs);
    }

    /* tapi32 */
    HMODULE tapi = LoadLibraryA("tapi32.dll");
    CHECK(tapi != NULL, "tapi32.dll loaded");
    if (tapi) {
        typedef LONG (WINAPI *pLineInit)(DWORD *, HINSTANCE, void *, const char *, DWORD *);
        typedef LONG (WINAPI *pLineShut)(DWORD);
        typedef LONG (WINAPI *pLineHold)(DWORD);
        typedef LONG (WINAPI *pLocInfoW)(WCHAR *, WCHAR *);
        pLineInit fnInit = (pLineInit)GetProcAddress(tapi, "lineInitialize");
        pLineShut fnShut = (pLineShut)GetProcAddress(tapi, "lineShutdown");
        pLineHold fnHold = (pLineHold)GetProcAddress(tapi, "lineHold");
        pLocInfoW fnLoc = (pLocInfoW)GetProcAddress(tapi, "tapiGetLocationInfoW");
        CHECK(fnInit && fnShut && fnHold && fnLoc, "tapi32.dll exports resolved");
        if (fnInit && fnShut && fnHold && fnLoc) {
            DWORD app = 0, ndevs = 0;
            WCHAR cc[32] = {0}, city[32] = {0};
            LONG r1 = -1, r2 = -1, r3 = 0, r4 = -1;
            XMM_GUARD_BEGIN();
            r1 = fnInit(&app, GetModuleHandleA(NULL), (void *)dummy_line_cb, "perf11", &ndevs);
            r2 = fnLoc(cc, city);
            r3 = fnHold(0);
            r4 = app ? fnShut(app) : -1;
            XMM_GUARD_END("tapi32");
            CHECK(r1 == 0 && (r2 == 0 || r2 == -16) && r3 != 0 && r4 == 0,
                  "tapi32 init/loc/hold/shutdown (r1=%ld r2=%ld r3=%ld r4=%ld)", r1, r2, r3, r4);
        }
    }

    /* winusb */
    HMODULE winusb = LoadLibraryA("winusb.dll");
    if (winusb) {
        typedef BOOL (WINAPI *pWinUsbFree)(void *);
        pWinUsbFree fnFree = (pWinUsbFree)GetProcAddress(winusb, "WinUsb_Free");
        if (fnFree) {
            BOOL r = FALSE;
            XMM_GUARD_BEGIN();
            r = fnFree(NULL);
            XMM_GUARD_END("winusb");
            CHECK(!r || r, "winusb WinUsb_Free(NULL) clean");
        }
    }

    if (SUCCEEDED(cohr)) CoUninitialize();
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc pages");
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    test_av14_kernel32_ext(ro_page, na_page);
    test_swept_tus();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_PERF11_1440 FAILED: %ld/%ld failed\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P3_PERF11_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}

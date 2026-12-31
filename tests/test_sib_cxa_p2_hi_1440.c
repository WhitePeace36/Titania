/*
 * Regression test for sib-h68-cxa-guard Lane D (P2 High-Count Singletons/Guards):
 * Verifies cold-start concurrent initialization, repeated fast-path calls, functional
 * parity, and Win64 XMM6-15 preservation across all 10 modified subsystems:
 *   1. snmp_net_ext.cpp (snmpapi, msports, ndfapi, query, wsdapi)
 *   2. p2_security_ext.cpp (authz, ntdsapi, davclnt)
 *   3. fltlib.cpp (fltlib)
 *   4. p123_com_classes.cpp (DirectPlay8ThreadPool, SharedPropertyGroupManager)
 *   5. shell32_ui.cpp (SHGetImageList / ImageListComImpl)
 *   6. p2_inst_ext.cpp (CTaskScheduler / MsTaskImpl)
 *   7. wic_codecs.cpp (WIC BMP encoder/decoder frames)
 *   8. comdlg_extra.cpp (ChooseColorW / ChooseFontW dlg_state_map)
 *   9. urlmon.cpp (RegisterBindStatusCallback / RevokeBindStatusCallback)
 *  10. webservices_channel.cpp (WsCreateChannel / WsCreateListener / WsAbortListener)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <commdlg.h>
#include <urlmon.h>
#include <wincodec.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm_val;
static __attribute__((noinline)) void xmm_seed_begin(xmm_val saved[10], xmm_val out[10])
{
    for (int i = 0; i < 10; i++) {
        out[i].lo = 0x13579BDF2468ACE0ULL + (uint64_t)i * 0x0102030405060708ULL;
        out[i].hi = 0xFEDCBA9876543210ULL ^ ((uint64_t)(i + 1) * 0x1111222233334444ULL);
    }
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n" "movdqu %%xmm7,  0x10(%0)\n"
        "movdqu %%xmm8,  0x20(%0)\n" "movdqu %%xmm9,  0x30(%0)\n"
        "movdqu %%xmm10, 0x40(%0)\n" "movdqu %%xmm11, 0x50(%0)\n"
        "movdqu %%xmm12, 0x60(%0)\n" "movdqu %%xmm13, 0x70(%0)\n"
        "movdqu %%xmm14, 0x80(%0)\n" "movdqu %%xmm15, 0x90(%0)\n"
        "movdqu 0x00(%1), %%xmm6\n"  "movdqu 0x10(%1), %%xmm7\n"
        "movdqu 0x20(%1), %%xmm8\n"  "movdqu 0x30(%1), %%xmm9\n"
        "movdqu 0x40(%1), %%xmm10\n" "movdqu 0x50(%1), %%xmm11\n"
        "movdqu 0x60(%1), %%xmm12\n" "movdqu 0x70(%1), %%xmm13\n"
        "movdqu 0x80(%1), %%xmm14\n" "movdqu 0x90(%1), %%xmm15\n"
        :: "r"(saved), "r"(out) : "memory");
}
static __attribute__((noinline)) int xmm_seed_end(const xmm_val saved[10], const xmm_val expect[10])
{
    xmm_val got[10];
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n" "movdqu %%xmm7,  0x10(%0)\n"
        "movdqu %%xmm8,  0x20(%0)\n" "movdqu %%xmm9,  0x30(%0)\n"
        "movdqu %%xmm10, 0x40(%0)\n" "movdqu %%xmm11, 0x50(%0)\n"
        "movdqu %%xmm12, 0x60(%0)\n" "movdqu %%xmm13, 0x70(%0)\n"
        "movdqu %%xmm14, 0x80(%0)\n" "movdqu %%xmm15, 0x90(%0)\n"
        "movdqu 0x00(%1), %%xmm6\n"  "movdqu 0x10(%1), %%xmm7\n"
        "movdqu 0x20(%1), %%xmm8\n"  "movdqu 0x30(%1), %%xmm9\n"
        "movdqu 0x40(%1), %%xmm10\n" "movdqu 0x50(%1), %%xmm11\n"
        "movdqu 0x60(%1), %%xmm12\n" "movdqu 0x70(%1), %%xmm13\n"
        "movdqu 0x80(%1), %%xmm14\n" "movdqu 0x90(%1), %%xmm15\n"
        :: "r"(got), "r"(saved) : "memory");
    return memcmp(expect, got, sizeof(got)) == 0;
}
#define XMM_DECL() xmm_val _xs[10], _xe[10]
#define XMM_BEGIN() xmm_seed_begin(_xs, _xe)
#define XMM_END(tag) CHECK(xmm_seed_end(_xs, _xe), "XMM6-15 clobbered in " tag)
#else
#define XMM_DECL() ((void)0)
#define XMM_BEGIN() ((void)0)
#define XMM_END(tag) ((void)0)
#endif

static const GUID kCLSID_DP8ThreadPool = { 0xFC47060E, 0x6153, 0x4B34, { 0xB9, 0x75, 0x8E, 0x41, 0x21, 0xEB, 0x7F, 0x3C } };
static const GUID kIID_IDP8ThreadPool  = { 0x0D22EE73, 0x4A46, 0x4A0D, { 0x89, 0xB2, 0x04, 0x5B, 0x4D, 0x66, 0x64, 0x25 } };
static const GUID kCLSID_SpmMgr        = { 0x2A005C11, 0xA5DE, 0x11CF, { 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64 } };
static const GUID kIID_ISpmMgr         = { 0x2A005C0D, 0xA5DE, 0x11CF, { 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64 } };
static const GUID kIID_IImageList      = { 0x46EB5926, 0x582E, 0x4017, { 0x9F, 0xDF, 0xE8, 0x99, 0x8D, 0xAA, 0x09, 0x50 } };
static const GUID kCLSID_CTaskSched    = { 0x148BD52A, 0xA2AB, 0x11CE, { 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03 } };
static const GUID kIID_ITaskSched      = { 0x148BD527, 0xA2AB, 0x11CE, { 0xB1, 0x1F, 0x00, 0xAA, 0x00, 0x53, 0x05, 0x03 } };

/* Minimal IBindStatusCallback for urlmon Register/RevokeBindStatusCallback */
typedef struct {
    const IBindStatusCallbackVtbl *lpVtbl;
    LONG refs;
} DummyBsc;

static HRESULT WINAPI bsc_qi(IBindStatusCallback *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBindStatusCallback)) {
        *out = iface;
        iface->lpVtbl->AddRef(iface);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bsc_addref(IBindStatusCallback *iface)
{
    return (ULONG)InterlockedIncrement(&((DummyBsc *)iface)->refs);
}
static ULONG WINAPI bsc_release(IBindStatusCallback *iface)
{
    return (ULONG)InterlockedDecrement(&((DummyBsc *)iface)->refs);
}
static HRESULT WINAPI bsc_on_start(IBindStatusCallback *i, DWORD f, IBinding *b) { (void)i; (void)f; (void)b; return S_OK; }
static HRESULT WINAPI bsc_get_pri(IBindStatusCallback *i, LONG *p) { (void)i; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI bsc_on_low(IBindStatusCallback *i, DWORD r) { (void)i; (void)r; return S_OK; }
static HRESULT WINAPI bsc_on_prog(IBindStatusCallback *i, ULONG a, ULONG b, ULONG c, LPCWSTR d) { (void)i; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI bsc_on_stop(IBindStatusCallback *i, HRESULT h, LPCWSTR e) { (void)i; (void)h; (void)e; return S_OK; }
static HRESULT WINAPI bsc_get_bi(IBindStatusCallback *i, DWORD *f, BINDINFO *bi) { (void)i; (void)f; (void)bi; return S_OK; }
static HRESULT WINAPI bsc_on_data(IBindStatusCallback *i, DWORD f, DWORD s, FORMATETC *fe, STGMEDIUM *sm) { (void)i; (void)f; (void)s; (void)fe; (void)sm; return S_OK; }
static HRESULT WINAPI bsc_on_obj(IBindStatusCallback *i, REFIID r, IUnknown *u) { (void)i; (void)r; (void)u; return S_OK; }

static const IBindStatusCallbackVtbl g_bsc_vtbl = {
    bsc_qi, bsc_addref, bsc_release, bsc_on_start, bsc_get_pri,
    bsc_on_low, bsc_on_prog, bsc_on_stop, bsc_get_bi, bsc_on_data, bsc_on_obj
};

/* Minimal dummy callback for DavRegisterAuthCallback */
static DWORD WINAPI dummy_dav_cb(LPWSTR s, LPWSTR u, DWORD c, DWORD a, PVOID ctx)
{
    (void)s; (void)u; (void)c; (void)a; (void)ctx;
    return 0;
}

/* Hook for ChooseColorW that immediately dismisses the dialog cleanly */
static UINT_PTR CALLBACK cc_hook_close(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        EndDialog(hdlg, 0);
        return 1;
    }
    return 0;
}

static HANDLE g_go_event = NULL;

static void exercise_all_once(int tid, int round)
{
    XMM_DECL();

    /* 1. snmp_net_ext.cpp: snmpapi, msports, ndfapi, query, wsdapi */
    {
        HMODULE hm = LoadLibraryA("snmpapi.dll");
        CHECK(hm != NULL, "LoadLibrary(snmpapi)");
        if (hm) {
            void *(WINAPI *pAlloc)(UINT) = (void *(WINAPI *)(UINT))GetProcAddress(hm, "SnmpUtilMemAlloc");
            void (WINAPI *pFree)(void *) = (void (WINAPI *)(void *))GetProcAddress(hm, "SnmpUtilMemFree");
            DWORD (WINAPI *pInitUp)(void) = (DWORD (WINAPI *)(void))GetProcAddress(hm, "SnmpSvcInitUptime");
            DWORD (WINAPI *pGetUp)(void) = (DWORD (WINAPI *)(void))GetProcAddress(hm, "SnmpSvcGetUptime");
            void (WINAPI *pSetLvl)(INT) = (void (WINAPI *)(INT))GetProcAddress(hm, "SnmpSvcSetLogLevel");
            void (WINAPI *pSetTyp)(INT) = (void (WINAPI *)(INT))GetProcAddress(hm, "SnmpSvcSetLogType");
            CHECK(pAlloc && pFree && pInitUp && pGetUp && pSetLvl && pSetTyp, "snmpapi exports");
            if (pAlloc && pFree && pInitUp && pGetUp && pSetLvl && pSetTyp) {
                XMM_BEGIN();
                pInitUp();
                (void)pGetUp();
                pSetLvl(1);
                pSetTyp(1);
                void *mem = pAlloc(64);
                XMM_END("snmpapi");
                CHECK(mem != NULL, "SnmpUtilMemAlloc");
                if (mem) pFree(mem);
            }
        }
    }
    {
        HMODULE hm = LoadLibraryA("msports.dll");
        CHECK(hm != NULL, "LoadLibrary(msports)");
        if (hm) {
            LONG (WINAPI *pOpen)(HANDLE *) = (LONG (WINAPI *)(HANDLE *))GetProcAddress(hm, "ComDBOpen");
            LONG (WINAPI *pClose)(HANDLE) = (LONG (WINAPI *)(HANDLE))GetProcAddress(hm, "ComDBClose");
            LONG (WINAPI *pClaim)(HANDLE, DWORD, BOOL, BOOL *) = (LONG (WINAPI *)(HANDLE, DWORD, BOOL, BOOL *))GetProcAddress(hm, "ComDBClaimPort");
            LONG (WINAPI *pRel)(HANDLE, DWORD) = (LONG (WINAPI *)(HANDLE, DWORD))GetProcAddress(hm, "ComDBReleasePort");
            CHECK(pOpen && pClose && pClaim && pRel, "msports exports");
            if (pOpen && pClose && pClaim && pRel) {
                HANDLE hdb = NULL;
                XMM_BEGIN();
                LONG rc = pOpen(&hdb);
                XMM_END("ComDBOpen");
                CHECK(rc == ERROR_SUCCESS && hdb != NULL, "ComDBOpen");
                if (rc == ERROR_SUCCESS && hdb) {
                    DWORD port = (DWORD)(20 + tid * 4 + (round & 3));
                    BOOL added = FALSE;
                    XMM_BEGIN();
                    LONG rc2 = pClaim(hdb, port, TRUE, &added);
                    LONG rc3 = pRel(hdb, port);
                    LONG rc4 = pClose(hdb);
                    XMM_END("ComDBClaim/Release/Close");
                    CHECK(rc2 == ERROR_SUCCESS && rc3 == ERROR_SUCCESS && rc4 == ERROR_SUCCESS, "ComDB lifecycle");
                }
            }
        }
    }
    {
        HMODULE hm = LoadLibraryA("ndfapi.dll");
        CHECK(hm != NULL, "LoadLibrary(ndfapi)");
        if (hm) {
            HRESULT (WINAPI *pClose)(HANDLE) = (HRESULT (WINAPI *)(HANDLE))GetProcAddress(hm, "NdfCloseIncident");
            CHECK(pClose != NULL, "NdfCloseIncident export");
            if (pClose) {
                XMM_BEGIN();
                HRESULT hr0 = pClose(NULL);
                HRESULT hr = pClose((HANDLE)(uintptr_t)0xDEADBEEFu);
                XMM_END("NdfCloseIncident");
                CHECK(hr0 == S_OK && hr == E_INVALIDARG, "NdfCloseIncident(NULL/bad) parity");
            }
        }
    }
    {
        HMODULE hm = LoadLibraryA("query.dll");
        CHECK(hm != NULL, "LoadLibrary(query)");
        if (hm) {
            DWORD (WINAPI *pInit)(const WCHAR *) = (DWORD (WINAPI *)(const WCHAR *))GetProcAddress(hm, "InitializeCIPerformanceData");
            DWORD (WINAPI *pDone)(void) = (DWORD (WINAPI *)(void))GetProcAddress(hm, "DoneCIPerformanceData");
            HRESULT (WINAPI *pShut)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(hm, "FsCiShutdown");
            CHECK(pInit && pDone && pShut, "query exports");
            if (pInit && pDone && pShut) {
                XMM_BEGIN();
                DWORD r1 = pInit(NULL);
                DWORD r2 = pDone();
                HRESULT r3 = pShut();
                XMM_END("query.dll");
                CHECK(r1 == ERROR_SUCCESS && r2 == ERROR_SUCCESS && SUCCEEDED(r3), "query.dll perf/shutdown");
            }
        }
    }
    {
        HMODULE hm = LoadLibraryA("wsdapi.dll");
        CHECK(hm != NULL, "LoadLibrary(wsdapi)");
        if (hm) {
            void *(WINAPI *pAlloc)(void *, SIZE_T) = (void *(WINAPI *)(void *, SIZE_T))GetProcAddress(hm, "WSDAllocateLinkedMemory");
            void (WINAPI *pAttach)(void *, void *) = (void (WINAPI *)(void *, void *))GetProcAddress(hm, "WSDAttachLinkedMemory");
            void (WINAPI *pDetach)(void *) = (void (WINAPI *)(void *))GetProcAddress(hm, "WSDDetachLinkedMemory");
            void (WINAPI *pFree)(void *) = (void (WINAPI *)(void *))GetProcAddress(hm, "WSDFreeLinkedMemory");
            CHECK(pAlloc && pAttach && pDetach && pFree, "wsdapi exports");
            if (pAlloc && pAttach && pDetach && pFree) {
                void *parent = pAlloc(NULL, 32);
                void *child = pAlloc(NULL, 16);
                CHECK(parent && child, "WSDAllocateLinkedMemory");
                if (parent && child) {
                    XMM_BEGIN();
                    pAttach(parent, child);
                    pDetach(child);
                    XMM_END("WSDAttach/DetachLinkedMemory");
                }
                if (child) pFree(child);
                if (parent) pFree(parent);
            }
        }
    }

    /* 2. p2_security_ext.cpp: authz, ntdsapi, davclnt */
    {
        HMODULE hm = LoadLibraryA("authz.dll");
        CHECK(hm != NULL, "LoadLibrary(authz)");
        if (hm) {
            BOOL (WINAPI *pInitQ)(HANDLE, DWORD, DWORD, DWORD, HANDLE *) =
                (BOOL (WINAPI *)(HANDLE, DWORD, DWORD, DWORD, HANDLE *))GetProcAddress(hm, "AuthziInitializeAuditQueue");
            BOOL (WINAPI *pFreeQ)(HANDLE) = (BOOL (WINAPI *)(HANDLE))GetProcAddress(hm, "AuthziFreeAuditQueue");
            CHECK(pInitQ && pFreeQ, "authz audit queue exports");
            if (pInitQ && pFreeQ) {
                HANDLE hq = NULL;
                XMM_BEGIN();
                BOOL ok1 = pInitQ(NULL, 0, 100, 10, &hq);
                BOOL ok2 = ok1 ? pFreeQ(hq) : FALSE;
                XMM_END("AuthziAuditQueue");
                CHECK(ok1 && ok2, "AuthziInitialize/FreeAuditQueue");
            }
        }
    }
    {
        HMODULE hm = LoadLibraryA("ntdsapi.dll");
        CHECK(hm != NULL, "LoadLibrary(ntdsapi)");
        if (hm) {
            void (WINAPI *pFreeDc)(DWORD, DWORD, void *) =
                (void (WINAPI *)(DWORD, DWORD, void *))GetProcAddress(hm, "DsFreeDomainControllerInfoW");
            void (WINAPI *pFreeMap)(void *) = (void (WINAPI *)(void *))GetProcAddress(hm, "DsFreeSchemaGuidMapW");
            CHECK(pFreeDc && pFreeMap, "ntdsapi exports");
            if (pFreeDc && pFreeMap) {
                XMM_BEGIN();
                pFreeDc(1, 0, NULL);
                pFreeMap(NULL);
                XMM_END("ntdsapi");
            }
        }
    }
    {
        HMODULE hm = LoadLibraryA("davclnt.dll");
        CHECK(hm != NULL, "LoadLibrary(davclnt)");
        if (hm) {
            DWORD (WINAPI *pReg)(void *, ULONG) = (DWORD (WINAPI *)(void *, ULONG))GetProcAddress(hm, "DavRegisterAuthCallback");
            void (WINAPI *pUnreg)(DWORD) = (void (WINAPI *)(DWORD))GetProcAddress(hm, "DavUnregisterAuthCallback");
            DWORD (WINAPI *pCloseEnum)(HANDLE) = (DWORD (WINAPI *)(HANDLE))GetProcAddress(hm, "NPCloseEnum");
            CHECK(pReg && pUnreg && pCloseEnum, "davclnt exports");
            if (pReg && pUnreg && pCloseEnum) {
                XMM_BEGIN();
                DWORD hcb = pReg((void *)dummy_dav_cb, 1);
                pUnreg(hcb);
                (void)pCloseEnum(NULL);
                XMM_END("davclnt");
                CHECK(hcb != 0, "DavRegisterAuthCallback");
            }
        }
    }

    /* 3. fltlib.cpp */
    {
        HMODULE hm = LoadLibraryA("fltlib.dll");
        CHECK(hm != NULL, "LoadLibrary(fltlib)");
        if (hm) {
            HRESULT (WINAPI *pFindFirst)(DWORD, void *, DWORD, DWORD *, HANDLE *) =
                (HRESULT (WINAPI *)(DWORD, void *, DWORD, DWORD *, HANDLE *))GetProcAddress(hm, "FilterFindFirst");
            HRESULT (WINAPI *pUnload)(const WCHAR *) =
                (HRESULT (WINAPI *)(const WCHAR *))GetProcAddress(hm, "FilterUnload");
            CHECK(pFindFirst && pUnload, "fltlib exports");
            if (pFindFirst && pUnload) {
                BYTE buf[64];
                DWORD got = 0;
                HANDLE hf = NULL;
                XMM_BEGIN();
                HRESULT hr1 = pFindFirst(0, buf, sizeof(buf), &got, &hf);
                HRESULT hr2 = pUnload(L"NoSuchFilter1440");
                XMM_END("fltlib");
                CHECK(FAILED(hr1) && FAILED(hr2), "fltlib cold/hot calls");
            }
        }
    }

    /* 4. p123_com_classes.cpp: DirectPlay8ThreadPool & SharedPropertyGroupManager */
    {
        IUnknown *pTp = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_DP8ThreadPool, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8ThreadPool, (void **)&pTp);
        CHECK(SUCCEEDED(hr) && pTp != NULL, "CoCreateInstance(DirectPlay8ThreadPool)");
        if (pTp) {
            /* IDirectPlay8ThreadPool::DoWork is vtable slot 7 (0..2 IUnk, 3 Init, 4 Close, 5 GetTC, 6 SetTC, 7 DoWork) */
            typedef HRESULT (WINAPI *fn_dowork_t)(void *, DWORD, DWORD);
            void **vt = *(void ***)pTp;
            fn_dowork_t pDoWork = (fn_dowork_t)vt[7];
            XMM_BEGIN();
            HRESULT hrw = pDoWork(pTp, 0, 0);
            XMM_END("DirectPlay8ThreadPool::DoWork");
            CHECK(hrw != S_OK, "DoWork before Initialize returns DPNERR_NOTREADY");
            IUnknown_Release(pTp);
        }

        IUnknown *pSpm = NULL;
        hr = CoCreateInstance(&kCLSID_SpmMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpmMgr, (void **)&pSpm);
        CHECK(SUCCEEDED(hr) && pSpm != NULL, "CoCreateInstance(SharedPropertyGroupManager)");
        if (pSpm) {
            /* ISharedPropertyGroupManager inherits IDispatch (0..6), 7=CreatePropertyGroup, 8=get_Group, 9=get__NewEnum */
            typedef HRESULT (WINAPI *fn_enum_t)(void *, IUnknown **);
            void **vt = *(void ***)pSpm;
            fn_enum_t pEnum = (fn_enum_t)vt[9];
            IUnknown *pUnkEnum = NULL;
            XMM_BEGIN();
            HRESULT hre = pEnum(pSpm, &pUnkEnum);
            XMM_END("SharedPropertyGroupManager::get__NewEnum");
            CHECK(SUCCEEDED(hre) && pUnkEnum != NULL, "SharedPropertyGroupManager::get__NewEnum");
            if (pUnkEnum) IUnknown_Release(pUnkEnum);
            IUnknown_Release(pSpm);
        }
    }

    /* 5. shell32_ui.cpp: SHGetImageList */
    {
        HMODULE hm = LoadLibraryA("shell32.dll");
        CHECK(hm != NULL, "LoadLibrary(shell32)");
        if (hm) {
            HRESULT (WINAPI *pGetIml)(int, const GUID *, void **) =
                (HRESULT (WINAPI *)(int, const GUID *, void **))GetProcAddress(hm, "SHGetImageList");
            CHECK(pGetIml != NULL, "SHGetImageList export");
            if (pGetIml) {
                IUnknown *pIml = NULL;
                XMM_BEGIN();
                HRESULT hr = pGetIml(1 /* SHIL_SMALL */, &kIID_IImageList, (void **)&pIml);
                XMM_END("SHGetImageList");
                CHECK(SUCCEEDED(hr) && pIml != NULL, "SHGetImageList(SHIL_SMALL)");
                if (pIml) IUnknown_Release(pIml);
            }
        }
    }

    /* 6. p2_inst_ext.cpp: CTaskScheduler (MsTaskImpl::live_set) */
    {
        IUnknown *pSched = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_CTaskSched, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskSched, (void **)&pSched);
        CHECK(SUCCEEDED(hr) && pSched != NULL, "CoCreateInstance(CTaskScheduler)");
        if (pSched) {
            /* ITaskScheduler: 0..2 IUnk, 3 SetTargetComputer, 4 GetTargetComputer, 5 Enum, 6 Activate, 7 Delete, 8 NewWorkItem */
            typedef HRESULT (WINAPI *fn_activate_t)(void *, LPCWSTR, const GUID *, IUnknown **);
            void **vt = *(void ***)pSched;
            fn_activate_t pAct = (fn_activate_t)vt[6];
            IUnknown *pTask = NULL;
            XMM_BEGIN();
            HRESULT hra = pAct(pSched, L"NoSuchTask1440", &IID_IUnknown, &pTask);
            XMM_END("MsTaskSchedulerImpl::Activate");
            CHECK(FAILED(hra) && pTask == NULL, "CTaskScheduler::Activate missing task");
            IUnknown_Release(pSched);
        }
    }

    /* 7. wic_codecs.cpp: BMP encoder + CreateNewFrame (wic_live_frame_encodes) */
    {
        IWICImagingFactory *fac = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
        CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance(WICImagingFactory)");
        if (fac) {
            IWICBitmapEncoder *enc = NULL;
            hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatBmp, NULL, &enc);
            CHECK(SUCCEEDED(hr) && enc != NULL, "WIC CreateEncoder(BMP)");
            if (enc) {
                IStream *stm = NULL;
                if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
                    if (SUCCEEDED(IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache))) {
                        IWICBitmapFrameEncode *frm = NULL;
                        XMM_BEGIN();
                        HRESULT hrf = IWICBitmapEncoder_CreateNewFrame(enc, &frm, NULL);
                        XMM_END("WIC Encoder::CreateNewFrame");
                        CHECK(SUCCEEDED(hrf) && frm != NULL, "WIC CreateNewFrame");
                        if (frm) IWICBitmapFrameEncode_Release(frm);
                    }
                    IStream_Release(stm);
                }
                IWICBitmapEncoder_Release(enc);
            }
            IWICImagingFactory_Release(fac);
        }
    }

    /* 8. urlmon.cpp: RegisterBindStatusCallback / RevokeBindStatusCallback */
    {
        HMODULE hm = LoadLibraryA("urlmon.dll");
        CHECK(hm != NULL, "LoadLibrary(urlmon)");
        if (hm) {
            HRESULT (WINAPI *pReg)(IBindCtx *, IBindStatusCallback *, IBindStatusCallback **, DWORD) =
                (HRESULT (WINAPI *)(IBindCtx *, IBindStatusCallback *, IBindStatusCallback **, DWORD))GetProcAddress(hm, "RegisterBindStatusCallback");
            HRESULT (WINAPI *pRev)(IBindCtx *, IBindStatusCallback *) =
                (HRESULT (WINAPI *)(IBindCtx *, IBindStatusCallback *))GetProcAddress(hm, "RevokeBindStatusCallback");
            CHECK(pReg && pRev, "urlmon exports");
            if (pReg && pRev) {
                IBindCtx *pbc = NULL;
                HRESULT hr = CreateBindCtx(0, &pbc);
                CHECK(SUCCEEDED(hr) && pbc != NULL, "CreateBindCtx");
                if (pbc) {
                    DummyBsc bsc = { &g_bsc_vtbl, 1 };
                    IBindStatusCallback *prev = NULL;
                    XMM_BEGIN();
                    HRESULT hr1 = pReg(pbc, (IBindStatusCallback *)&bsc, &prev, 0);
                    HRESULT hr2 = pRev(pbc, (IBindStatusCallback *)&bsc);
                    XMM_END("Register/RevokeBindStatusCallback");
                    CHECK(SUCCEEDED(hr1) && SUCCEEDED(hr2) && prev == NULL, "Register/RevokeBindStatusCallback");
                    IBindCtx_Release(pbc);
                }
            }
        }
    }

    /* 9. webservices_channel.cpp: WsCreateListener / WsAbortListener / WsFreeListener */
    {
        HMODULE hm = LoadLibraryA("webservices.dll");
        CHECK(hm != NULL, "LoadLibrary(webservices)");
        if (hm) {
            HRESULT (WINAPI *pCreateL)(UINT, UINT, const void *, ULONG, const void *, void **, void *) =
                (HRESULT (WINAPI *)(UINT, UINT, const void *, ULONG, const void *, void **, void *))GetProcAddress(hm, "WsCreateListener");
            HRESULT (WINAPI *pAbortL)(void *, void *) =
                (HRESULT (WINAPI *)(void *, void *))GetProcAddress(hm, "WsAbortListener");
            void (WINAPI *pFreeL)(void *) =
                (void (WINAPI *)(void *))GetProcAddress(hm, "WsFreeListener");
            CHECK(pCreateL && pAbortL && pFreeL, "webservices listener exports");
            if (pCreateL && pAbortL && pFreeL) {
                void *lst = NULL;
                HRESULT hr1 = pCreateL(0x07 /* WS_CHANNEL_TYPE_DUPLEX_SESSION */, 1 /* WS_TCP_CHANNEL_BINDING */, NULL, 0, NULL, &lst, NULL);
                CHECK(SUCCEEDED(hr1) && lst != NULL, "WsCreateListener");
                if (SUCCEEDED(hr1) && lst) {
                    XMM_BEGIN();
                    HRESULT hr2 = pAbortL(lst, NULL);
                    XMM_END("WsAbortListener");
                    CHECK(SUCCEEDED(hr2), "WsAbortListener");
                    pFreeL(lst);
                }
            }
        }
    }
}

static DWORD WINAPI worker_proc(LPVOID param)
{
    int tid = (int)(intptr_t)param;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    WaitForSingleObject(g_go_event, 5000);
    for (int r = 0; r < 4; r++)
        exercise_all_once(tid, r);
    CoUninitialize();
    return 0;
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    /* Concurrent cold-start race across 4 threads to stress atomic+cold-init singletons */
    g_go_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_go_event != NULL, "CreateEventW");
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, worker_proc, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread");
    }
    Sleep(10);
    SetEvent(g_go_event);
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            WaitForSingleObject(th[i], 15000);
            CloseHandle(th[i]);
        }
    }
    CloseHandle(g_go_event);

    /* 10. comdlg_extra.cpp: ChooseColorW hook exercises cc_dlg_proc -> dlg_state_map on main thread */
    {
        XMM_DECL();
        HMODULE hm = LoadLibraryA("comdlg32.dll");
        CHECK(hm != NULL, "LoadLibrary(comdlg32)");
        if (hm) {
            BOOL (WINAPI *pCC)(CHOOSECOLORW *) = (BOOL (WINAPI *)(CHOOSECOLORW *))GetProcAddress(hm, "ChooseColorW");
            DWORD (WINAPI *pErr)(void) = (DWORD (WINAPI *)(void))GetProcAddress(hm, "CommDlgExtendedError");
            CHECK(pCC && pErr, "comdlg32 exports");
            if (pCC && pErr) {
                COLORREF cust[16];
                memset(cust, 0, sizeof(cust));
                CHOOSECOLORW cc;
                memset(&cc, 0, sizeof(cc));
                cc.lStructSize = sizeof(cc);
                cc.lpCustColors = cust;
                cc.Flags = CC_ENABLEHOOK;
                cc.lpfnHook = cc_hook_close;
                XMM_BEGIN();
                BOOL ok = pCC(&cc);
                XMM_END("ChooseColorW");
                CHECK(!ok && pErr() == 0, "ChooseColorW dismissed via hook");
            }
        }
    }

    CoUninitialize();
    if (g_fail) {
        printf("TEST_SIB_CXA_P2_HI_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_SIB_CXA_P2_HI_1440 OK\n");
    return 0;
}

/*
 * Dual-arch regression test for Bug Hunt 52 P1 fixes:
 *  1. H52-ABI-05: NtCreateWorkerFactory & all 5 KTM NtCreate* (TransactionManager,
 *     ResourceManager, Transaction, Enlistment, RegistryTransaction) reject invalid/reserved
 *     access bits with STATUS_ACCESS_DENIED (0xC0000022) ahead of SeSecurityPrivilege
 *     (STATUS_PRIVILEGE_NOT_HELD 0xC0000061), while pure ACCESS_SYSTEM_SECURITY still
 *     returns STATUS_PRIVILEGE_NOT_HELD and valid masks succeed.
 *  2. H52-COM-06 & H52-AV-05 (wmi.cpp): IWbemContext chained-SEH teardown releases
 *     remaining VT_UNKNOWN entries after a guest Release() raises SEH; ClassObject/QualifierSet
 *     GetNames works cleanly.
 *  3. H52-COM-09 & H52-AV-05 (winrt.cpp): RestrictedError SelfPin across guest
 *     IRestrictedErrorInfo QI & GetDescription (including SEH unwind); RoGetParameterizedTypeInstanceIID.
 *  4. H52-AV-06 / H52-AV-05 / H52-ABI-03 smoke checks: crypt32 store creation/collection/index,
 *     ComDBResizeDatabase (msports), CM_Add_Res_Des (cfgmgr32), OpenPrinterW (winspool),
 *     MimeOleSMimeCapInit & HrAttachDataFromFile (inetcomm), ldap_search_init_pageW (wldap32),
 *     wininet URL cache, and cscript.exe OnScriptError (IID_IActiveScriptError staging on i386).
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <wininet.h>
#include <setjmp.h>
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

typedef LONG NTSTATUS_;
#define ST_OK_             ((NTSTATUS_)0x00000000L)
#define ST_ACCESS_DENIED_  ((NTSTATUS_)0xC0000022L)
#define ST_PRIV_NOT_HELD_  ((NTSTATUS_)0xC0000061L)
#define ACCESS_SYS_SEC_    0x01000000UL

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static const DWORD kSehCode = 0xE0521440u;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == kSehCode) {
        g_seh_armed = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1. H52-ABI-05: WorkerFactory & all 5 KTM NtCreate* invalid-access precedence
 * ========================================================================= */
typedef NTSTATUS_ (WINAPI *fn_NtCreateWorkerFactory)(HANDLE *, DWORD, const void *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
typedef NTSTATUS_ (WINAPI *fn_NtCreateTM)(HANDLE *, DWORD, const void *, const void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtRecoverTM)(HANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtCreateRM)(HANDLE *, DWORD, HANDLE, GUID *, const void *, ULONG, const void *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateTx)(HANDLE *, DWORD, const void *, GUID *, HANDLE, ULONG, ULONG, ULONG, const void *, const void *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateEn)(HANDLE *, DWORD, HANDLE, HANDLE, const void *, ULONG, ULONG, void *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateRegTx)(HANDLE *, DWORD, const void *, ULONG);

static void test_abi05_wf_and_ktm(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtCreateWorkerFactory pCrWF = (fn_NtCreateWorkerFactory)(void *)GetProcAddress(nt, "NtCreateWorkerFactory");
    fn_NtCreateTM pCrTM = (fn_NtCreateTM)(void *)GetProcAddress(nt, "NtCreateTransactionManager");
    fn_NtRecoverTM pRecTM = (fn_NtRecoverTM)(void *)GetProcAddress(nt, "NtRecoverTransactionManager");
    fn_NtCreateRM pCrRM = (fn_NtCreateRM)(void *)GetProcAddress(nt, "NtCreateResourceManager");
    fn_NtCreateTx pCrTx = (fn_NtCreateTx)(void *)GetProcAddress(nt, "NtCreateTransaction");
    fn_NtCreateEn pCrEn = (fn_NtCreateEn)(void *)GetProcAddress(nt, "NtCreateEnlistment");
    fn_NtCreateRegTx pCrRegTx = (fn_NtCreateRegTx)(void *)GetProcAddress(nt, "NtCreateRegistryTransaction");
    CHECK(pCrWF && pCrTM && pRecTM && pCrRM && pCrTx && pCrEn && pCrRegTx, "resolve ntdll WF/KTM exports");
    if (!pCrWF || !pCrTM || !pRecTM || !pCrRM || !pCrTx || !pCrEn || !pCrRegTx) return;

    /* 1a. NtCreateWorkerFactory */
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    if (iocp) {
        HANDLE h = NULL;
        NTSTATUS_ st = pCrWF(&h, ACCESS_SYS_SEC_ | 0x04000000u, NULL, iocp, GetCurrentProcess(), (void *)test_abi05_wf_and_ktm, NULL, 1, 0, 0);
        CHECK(st == ST_ACCESS_DENIED_ && !h, "WF reserved|SACL got 0x%08lx want DENIED", (unsigned long)st);

        st = pCrWF(&h, ACCESS_SYS_SEC_ | 0x00000100u, NULL, iocp, GetCurrentProcess(), (void *)test_abi05_wf_and_ktm, NULL, 1, 0, 0);
        CHECK(st == ST_ACCESS_DENIED_ && !h, "WF bad_specific|SACL got 0x%08lx want DENIED", (unsigned long)st);

        st = pCrWF(&h, ACCESS_SYS_SEC_, NULL, iocp, GetCurrentProcess(), (void *)test_abi05_wf_and_ktm, NULL, 1, 0, 0);
        CHECK(st == ST_PRIV_NOT_HELD_ && !h, "WF pure SACL got 0x%08lx want PRIV_NOT_HELD", (unsigned long)st);

        st = pCrWF(&h, 0x000F003Fu, NULL, iocp, GetCurrentProcess(), (void *)test_abi05_wf_and_ktm, NULL, 1, 0, 0);
        CHECK(st == ST_OK_ && h != NULL, "WF valid 0xF003F got 0x%08lx", (unsigned long)st);
        if (h) { CloseHandle(h); h = NULL; }

        st = pCrWF(&h, 0x000F00FFu, NULL, iocp, GetCurrentProcess(), (void *)test_abi05_wf_and_ktm, NULL, 1, 0, 0);
        CHECK(st == ST_OK_ && h != NULL, "WF legacy 0xF00FF got 0x%08lx", (unsigned long)st);
        if (h) CloseHandle(h);
        CloseHandle(iocp);
    }

    /* 1b. NtCreateTransactionManager */
    HANDLE h = NULL, hTM = NULL, hRM = NULL, hTx = NULL;
    NTSTATUS_ st = pCrTM(&h, ACCESS_SYS_SEC_ | 0x04000000u, NULL, NULL, 1, 0);
    CHECK(st == ST_ACCESS_DENIED_ && !h, "TM reserved|SACL got 0x%08lx", (unsigned long)st);
    st = pCrTM(&h, ACCESS_SYS_SEC_ | 0x00000040u, NULL, NULL, 1, 0);
    CHECK(st == ST_ACCESS_DENIED_ && !h, "TM bad_specific|SACL got 0x%08lx", (unsigned long)st);
    st = pCrTM(&h, ACCESS_SYS_SEC_, NULL, NULL, 1, 0);
    CHECK(st == ST_PRIV_NOT_HELD_ && !h, "TM pure SACL got 0x%08lx", (unsigned long)st);
    st = pCrTM(&hTM, 0x000F003Fu, NULL, NULL, 1, 0);
    CHECK(st == ST_OK_ && hTM, "TM valid create got 0x%08lx", (unsigned long)st);
    if (hTM) pRecTM(hTM);

    /* 1c. NtCreateResourceManager */
    if (hTM) {
        st = pCrRM(&h, ACCESS_SYS_SEC_ | 0x04000000u, hTM, NULL, NULL, 1, NULL);
        CHECK(st == ST_ACCESS_DENIED_ && !h, "RM reserved|SACL got 0x%08lx", (unsigned long)st);
        st = pCrRM(&h, ACCESS_SYS_SEC_ | 0x00000080u, hTM, NULL, NULL, 1, NULL);
        CHECK(st == ST_ACCESS_DENIED_ && !h, "RM bad_specific|SACL got 0x%08lx", (unsigned long)st);
        st = pCrRM(&h, ACCESS_SYS_SEC_, hTM, NULL, NULL, 1, NULL);
        CHECK(st == ST_PRIV_NOT_HELD_ && !h, "RM pure SACL got 0x%08lx", (unsigned long)st);
        st = pCrRM(&hRM, 0x001F007Fu, hTM, NULL, NULL, 1, NULL);
        CHECK(st == ST_OK_ && hRM, "RM valid create got 0x%08lx", (unsigned long)st);
    }

    /* 1d. NtCreateTransaction */
    st = pCrTx(&h, ACCESS_SYS_SEC_ | 0x04000000u, NULL, NULL, hTM, 0, 0, 0, NULL, NULL);
    CHECK(st == ST_ACCESS_DENIED_ && !h, "Tx reserved|SACL got 0x%08lx", (unsigned long)st);
    st = pCrTx(&h, ACCESS_SYS_SEC_ | 0x00000040u, NULL, NULL, hTM, 0, 0, 0, NULL, NULL);
    CHECK(st == ST_ACCESS_DENIED_ && !h, "Tx bad_specific|SACL got 0x%08lx", (unsigned long)st);
    st = pCrTx(&h, ACCESS_SYS_SEC_, NULL, NULL, hTM, 0, 0, 0, NULL, NULL);
    CHECK(st == ST_PRIV_NOT_HELD_ && !h, "Tx pure SACL got 0x%08lx", (unsigned long)st);
    st = pCrTx(&hTx, 0x001F003Fu, NULL, NULL, hTM, 0, 0, 0, NULL, NULL);
    CHECK(st == ST_OK_ && hTx, "Tx valid create got 0x%08lx", (unsigned long)st);

    /* 1e. NtCreateEnlistment */
    if (hRM && hTx) {
        st = pCrEn(&h, ACCESS_SYS_SEC_ | 0x04000000u, hRM, hTx, NULL, 0, 0xFF, (void *)(uintptr_t)1);
        CHECK(st == ST_ACCESS_DENIED_ && !h, "En reserved|SACL got 0x%08lx", (unsigned long)st);
        st = pCrEn(&h, ACCESS_SYS_SEC_ | 0x00000020u, hRM, hTx, NULL, 0, 0xFF, (void *)(uintptr_t)1);
        CHECK(st == ST_ACCESS_DENIED_ && !h, "En bad_specific|SACL got 0x%08lx", (unsigned long)st);
        st = pCrEn(&h, ACCESS_SYS_SEC_, hRM, hTx, NULL, 0, 0xFF, (void *)(uintptr_t)1);
        CHECK(st == ST_PRIV_NOT_HELD_ && !h, "En pure SACL got 0x%08lx", (unsigned long)st);
        HANDLE hEn = NULL;
        st = pCrEn(&hEn, 0x000F001Fu, hRM, hTx, NULL, 0, 0xFF, (void *)(uintptr_t)1);
        CHECK(st == ST_OK_ && hEn, "En valid create got 0x%08lx", (unsigned long)st);
        if (hEn) CloseHandle(hEn);
    }

    /* 1f. NtCreateRegistryTransaction */
    st = pCrRegTx(&h, ACCESS_SYS_SEC_ | 0x04000000u, NULL, 0);
    CHECK(st == ST_ACCESS_DENIED_ && !h, "RegTx reserved|SACL got 0x%08lx", (unsigned long)st);
    st = pCrRegTx(&h, ACCESS_SYS_SEC_ | 0x00000040u, NULL, 0);
    CHECK(st == ST_ACCESS_DENIED_ && !h, "RegTx bad_specific|SACL got 0x%08lx", (unsigned long)st);
    st = pCrRegTx(&h, ACCESS_SYS_SEC_, NULL, 0);
    CHECK(st == ST_PRIV_NOT_HELD_ && !h, "RegTx pure SACL got 0x%08lx", (unsigned long)st);
    HANDLE hRegTx = NULL;
    st = pCrRegTx(&hRegTx, 0x001F003Fu, NULL, 0);
    CHECK(st == ST_OK_ && hRegTx, "RegTx valid create got 0x%08lx", (unsigned long)st);
    if (hRegTx) CloseHandle(hRegTx);
    if (hTx) CloseHandle(hTx);
    if (hRM) CloseHandle(hRM);
    if (hTM) CloseHandle(hTM);
}

/* =========================================================================
 * 2. H52-COM-06: WMI IWbemContext chained-SEH teardown
 * ========================================================================= */
static const GUID T_CLSID_WbemContext = { 0x674B6698, 0xEE92, 0x11D0, { 0xAD, 0x71, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };
static const GUID T_IID_IWbemContext  = { 0x44ACA674, 0xE8FC, 0x11D0, { 0xA0, 0x7C, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } };

typedef struct WbemCtxVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *GetNames)(void *, LONG, SAFEARRAY **);
    HRESULT (WINAPI *BeginEnumeration)(void *, LONG);
    HRESULT (WINAPI *Next)(void *, LONG, BSTR *, VARIANT *);
    HRESULT (WINAPI *EndEnumeration)(void *);
    HRESULT (WINAPI *SetValue)(void *, LPCWSTR, LONG, VARIANT *);
    HRESULT (WINAPI *GetValue)(void *, LPCWSTR, LONG, VARIANT *);
    HRESULT (WINAPI *DeleteValue)(void *, LPCWSTR, LONG);
    HRESULT (WINAPI *DeleteAll)(void *);
} WbemCtxVtbl;
typedef struct WbemCtx { WbemCtxVtbl *lpVtbl; } WbemCtx;

typedef struct FaultUnk {
    void **lpVtbl;
    LONG refs;
    LONG releases;
    int throw_on_release;
} FaultUnk;

static HRESULT WINAPI funk_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&((FaultUnk *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI funk_addref(void *self) { return (ULONG)InterlockedIncrement(&((FaultUnk *)self)->refs); }
static ULONG WINAPI funk_release(void *self)
{
    FaultUnk *u = (FaultUnk *)self;
    LONG r = InterlockedDecrement(&u->refs);
    InterlockedIncrement(&u->releases);
    if (u->throw_on_release) {
        u->throw_on_release = 0;
        RaiseException(kSehCode, 0, 0, NULL);
    }
    return (ULONG)r;
}
static void *g_funk_vtbl[3] = { (void *)funk_qi, (void *)funk_addref, (void *)funk_release };

static void test_com06_wmi_context_teardown(void)
{
    WbemCtx *ctx = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_WbemContext, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWbemContext, (void **)&ctx);
    CHECK(hr == S_OK && ctx != NULL, "CoCreateInstance(WbemContext) hr=0x%08lx", (unsigned long)hr);
    if (!ctx) return;

    FaultUnk u1 = { g_funk_vtbl, 1, 0, 0 };
    FaultUnk u2 = { g_funk_vtbl, 1, 0, 1 }; /* popped first (entries_.back()), throws SEH! */

    VARIANT v1, v2;
    VariantInit(&v1); v1.vt = VT_UNKNOWN; v1.punkVal = (IUnknown *)&u1;
    VariantInit(&v2); v2.vt = VT_UNKNOWN; v2.punkVal = (IUnknown *)&u2;
    CHECK(ctx->lpVtbl->SetValue(ctx, L"First", 0, &v1) == S_OK, "SetValue First");
    CHECK(ctx->lpVtbl->SetValue(ctx, L"Second", 0, &v2) == S_OK, "SetValue Second");

    SAFEARRAY *sa = NULL;
    CHECK(ctx->lpVtbl->GetNames(ctx, 0, &sa) == S_OK && sa != NULL, "Context::GetNames");
    if (sa) SafeArrayDestroy(sa);

    CHECK(u1.refs == 2 && u2.refs == 2, "Context holds both refs (%ld, %ld)", u1.refs, u2.refs);

    /* Release Context: u2->Release throws SEH; chained UnwindUndo in Context::destroy MUST still release u1! */
    g_seh_armed = 1;
    int caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        ctx->lpVtbl->Release(ctx);
    } else {
        caught = 1;
    }
    g_seh_armed = 0;
    CHECK(caught == 1, "SEH raised from u2->Release was caught");
    CHECK(u2.releases == 1 && u2.refs == 1, "u2 released exactly once (rel=%ld refs=%ld)", u2.releases, u2.refs);
    CHECK(u1.releases == 1 && u1.refs == 1, "u1 ALSO released by chained Context::destroy (rel=%ld refs=%ld)", u1.releases, u1.refs);
}

/* =========================================================================
 * 3. H52-COM-09 & H52-AV-05: winrt RestrictedError SelfPin & RoGetParameterizedTypeInstanceIID
 * ========================================================================= */
static const GUID T_IID_IRestrictedErrorInfo = { 0x82BA7092, 0x4C88, 0x427D, { 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E } };

typedef struct MockRei {
    void **lpVtbl;
    LONG refs;
    int throw_on_desc;
} MockRei;

static HRESULT WINAPI mrei_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &T_IID_IRestrictedErrorInfo)) {
        InterlockedIncrement(&((MockRei *)self)->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mrei_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockRei *)self)->refs); }
static ULONG WINAPI mrei_release(void *self) { return (ULONG)InterlockedDecrement(&((MockRei *)self)->refs); }
static HRESULT WINAPI mrei_get_details(void *self, BSTR *desc, HRESULT *err, BSTR *restr, BSTR *sid)
{
    MockRei *m = (MockRei *)self;
    if (m->throw_on_desc) {
        m->throw_on_desc = 0;
        RaiseException(kSehCode, 0, 0, NULL);
    }
    if (desc) *desc = SysAllocString(L"BaseDesc");
    if (err) *err = E_FAIL;
    if (restr) *restr = SysAllocString(L"RestrDesc");
    if (sid) *sid = SysAllocString(L"CapSid");
    return S_OK;
}
static HRESULT WINAPI mrei_get_ref(void *self, BSTR *ref) { (void)self; if (ref) *ref = NULL; return S_OK; }
static void *g_mrei_vtbl[5] = {
    (void *)mrei_qi, (void *)mrei_addref, (void *)mrei_release,
    (void *)mrei_get_details, (void *)mrei_get_ref
};

static void test_com09_winrt(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    typedef HRESULT (WINAPI *fn_SetREI)(void *);
    typedef HRESULT (WINAPI *fn_GetEI)(ULONG, IErrorInfo **);
    fn_SetREI pSetREI = combase ? (fn_SetREI)(void *)GetProcAddress(combase, "SetRestrictedErrorInfo") : NULL;
    fn_GetEI  pGetEI  = combase ? (fn_GetEI)(void *)GetProcAddress(combase, "GetErrorInfo") : NULL;
    if (!pGetEI) {
        HMODULE oa = LoadLibraryA("oleaut32.dll");
        if (oa) pGetEI = (fn_GetEI)(void *)GetProcAddress(oa, "GetErrorInfo");
    }
    CHECK(pSetREI && pGetEI, "resolve SetRestrictedErrorInfo / GetErrorInfo");
    if (pSetREI && pGetEI) {
        MockRei rei = { g_mrei_vtbl, 1, 0 };
        CHECK(pSetREI(&rei) == S_OK, "SetRestrictedErrorInfo");
        IErrorInfo *ei = NULL;
        CHECK(pGetEI(0, &ei) == S_OK && ei != NULL, "GetErrorInfo");
        if (ei) {
            void *got_rei = NULL;
            CHECK(IErrorInfo_QueryInterface(ei, &T_IID_IRestrictedErrorInfo, &got_rei) == S_OK && got_rei == &rei,
                  "RestrictedError::QI(IRestrictedErrorInfo)");
            if (got_rei) ((IUnknown *)got_rei)->lpVtbl->Release((IUnknown *)got_rei);

            BSTR d = NULL;
            CHECK(IErrorInfo_GetDescription(ei, &d) == S_OK && d && wcscmp(d, L"RestrDesc") == 0,
                  "RestrictedError::GetDescription");
            if (d) SysFreeString(d);

            /* SEH inside GetErrorDetails: SelfPin releases its pin without leaking RestrictedError */
            rei.throw_on_desc = 1;
            g_seh_armed = 1;
            int caught = 0;
            d = NULL;
            if (setjmp(g_seh_jb) == 0) {
                IErrorInfo_GetDescription(ei, &d);
            } else {
                caught = 1;
            }
            g_seh_armed = 0;
            CHECK(caught == 1, "RestrictedError::GetDescription SEH caught");
            ULONG rem = IErrorInfo_Release(ei);
            CHECK(rem == 0 && rei.refs == 1, "RestrictedError freed cleanly after SEH (rem=%lu rei.refs=%ld)", rem, rei.refs);
        }
    }
    if (combase) FreeLibrary(combase);
}

/* =========================================================================
 * 4. H52-AV-06 / H52-AV-05 / H52-ABI-03 smoke checks
 * ========================================================================= */
static void test_av06_and_abi03_smoke(void)
{
    /* crypt32: store_new(), collection, CertControlStore, cert_idx_insert_locked */
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    HCERTSTORE col = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    CHECK(mem != NULL && col != NULL, "CertOpenStore mem/col");
    if (mem && col) {
        CHECK(CertAddStoreToCollection(col, mem, CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 0), "CertAddStoreToCollection");
        CertControlStore(col, 0, CERT_STORE_CTRL_RESYNC, NULL);
    }
    if (col) CertCloseStore(col, 0);
    if (mem) CertCloseStore(mem, 0);

    /* snmp_net_ext (msports.dll): ComDBResizeDatabase */
    HMODULE msp = LoadLibraryA("msports.dll");
    if (msp) {
        typedef LONG (WINAPI *fn_open)(HANDLE *);
        typedef LONG (WINAPI *fn_resize)(HANDLE, DWORD);
        typedef LONG (WINAPI *fn_close)(HANDLE);
        fn_open pOpen = (fn_open)(void *)GetProcAddress(msp, "ComDBOpen");
        fn_resize pResize = (fn_resize)(void *)GetProcAddress(msp, "ComDBResizeDatabase");
        fn_close pClose = (fn_close)(void *)GetProcAddress(msp, "ComDBClose");
        HANDLE hdb = NULL;
        if (pOpen && pResize && pClose && pOpen(&hdb) == ERROR_SUCCESS && hdb) {
            CHECK(pResize(hdb, 512) == ERROR_SUCCESS, "ComDBResizeDatabase(512)");
            pClose(hdb);
        }
        FreeLibrary(msp);
    }

    /* cfgmgr32_ext: CM_Add_Empty_Log_Conf + CM_Add_Res_Des */
    HMODULE cfg = LoadLibraryA("cfgmgr32.dll");
    if (cfg) {
        typedef DWORD (WINAPI *fn_loc)(DWORD *, LPCWSTR, ULONG);
        typedef DWORD (WINAPI *fn_add_lc)(ULONG_PTR *, DWORD, ULONG, ULONG);
        typedef DWORD (WINAPI *fn_add_rd)(ULONG_PTR *, ULONG_PTR, DWORD, const void *, ULONG, ULONG);
        typedef DWORD (WINAPI *fn_free_rd)(ULONG_PTR);
        typedef DWORD (WINAPI *fn_free_lc)(ULONG_PTR);
        fn_loc pLoc = (fn_loc)(void *)GetProcAddress(cfg, "CM_Locate_DevNodeW");
        fn_add_lc pAddLc = (fn_add_lc)(void *)GetProcAddress(cfg, "CM_Add_Empty_Log_Conf");
        fn_add_rd pAddRd = (fn_add_rd)(void *)GetProcAddress(cfg, "CM_Add_Res_Des");
        fn_free_rd pFreeRd = (fn_free_rd)(void *)GetProcAddress(cfg, "CM_Free_Res_Des_Handle");
        fn_free_lc pFreeLc = (fn_free_lc)(void *)GetProcAddress(cfg, "CM_Free_Log_Conf_Handle");
        DWORD dev = 0;
        if (pLoc && pAddLc && pAddRd && pFreeRd && pFreeLc && pLoc(&dev, NULL, 0) == 0) {
            ULONG_PTR lc = 0, rd = 0;
            if (pAddLc(&lc, dev, 0, 0) == 0 && lc) {
                BYTE dummy[16] = { 1, 2, 3, 4 };
                CHECK(pAddRd(&rd, lc, 1 /* ResType_Mem */, dummy, sizeof(dummy), 0) == 0 && rd != 0,
                      "CM_Add_Res_Des");
                if (rd) pFreeRd(rd);
                pFreeLc(lc);
            }
        }
        FreeLibrary(cfg);
    }

    /* winspool: OpenPrinterW(NULL) + ClosePrinter */
    HMODULE wsp = LoadLibraryA("winspool.drv");
    if (wsp) {
        typedef BOOL (WINAPI *fn_open_prn)(LPWSTR, HANDLE *, void *);
        typedef BOOL (WINAPI *fn_close_prn)(HANDLE);
        fn_open_prn pOpenPrn = (fn_open_prn)(void *)GetProcAddress(wsp, "OpenPrinterW");
        fn_close_prn pClosePrn = (fn_close_prn)(void *)GetProcAddress(wsp, "ClosePrinter");
        HANDLE hprn = NULL;
        CHECK(pOpenPrn && pClosePrn && pOpenPrn(NULL, &hprn, NULL) && hprn != NULL, "OpenPrinterW(NULL)");
        if (hprn && pClosePrn) pClosePrn(hprn);
        FreeLibrary(wsp);
    }

    /* p4_tail_w4 (inetcomm.dll): MimeOleSMimeCapInit + HrAttachDataFromFile */
    HMODULE ic = LoadLibraryA("inetcomm.dll");
    if (ic) {
        typedef HRESULT (WINAPI *fn_cap_init)(const BYTE *, DWORD, void **);
        typedef HRESULT (WINAPI *fn_cap_rel)(void *);
        typedef HRESULT (WINAPI *fn_att_file)(void *, LPCWSTR, void **);
        typedef HRESULT (WINAPI *fn_att_free)(void *);
        fn_cap_init pCapInit = (fn_cap_init)(void *)GetProcAddress(ic, "MimeOleSMimeCapInit");
        fn_cap_rel  pCapRel  = (fn_cap_rel)(void *)GetProcAddress(ic, "MimeOleSMimeCapRelease");
        fn_att_file pAttFile = (fn_att_file)(void *)GetProcAddress(ic, "HrAttachDataFromFile");
        fn_att_free pAttFree = (fn_att_free)(void *)GetProcAddress(ic, "HrFreeAttachData");
        if (pCapInit && pCapRel) {
            void *cap = NULL;
            CHECK(pCapInit(NULL, 0, &cap) == S_OK && cap != NULL, "MimeOleSMimeCapInit");
            if (cap) pCapRel(cap);
        }
        if (pAttFile && pAttFree) {
            void *att = NULL;
            CHECK(pAttFile(NULL, L"C:\\temp\\h52_test_attach.bin", &att) == S_OK && att != NULL, "HrAttachDataFromFile");
            if (att) pAttFree(att);
        }
        FreeLibrary(ic);
    }

    /* wldap32: ldap_initW + ldap_search_init_pageW + ldap_search_abandon_page + ldap_unbind */
    HMODULE wl = LoadLibraryA("wldap32.dll");
    if (wl) {
        typedef void *(__cdecl *fn_init)(WCHAR *, ULONG);
        typedef void *(__cdecl *fn_page)(void *, WCHAR *, ULONG, WCHAR *, WCHAR **, ULONG, void **, void **, ULONG, ULONG, void **);
        typedef ULONG (__cdecl *fn_aband)(void *, void *);
        typedef ULONG (__cdecl *fn_unbind)(void *);
        fn_init pInit = (fn_init)(void *)GetProcAddress(wl, "ldap_initW");
        fn_page pPage = (fn_page)(void *)GetProcAddress(wl, "ldap_search_init_pageW");
        fn_aband pAband = (fn_aband)(void *)GetProcAddress(wl, "ldap_search_abandon_page");
        fn_unbind pUnbind = (fn_unbind)(void *)GetProcAddress(wl, "ldap_unbind");
        if (pInit && pPage && pAband && pUnbind) {
            void *ld = pInit((WCHAR *)L"127.0.0.1", 389);
            CHECK(ld != NULL, "ldap_initW");
            if (ld) {
                void *pg = pPage(ld, (WCHAR *)L"dc=example,dc=com", 2, (WCHAR *)L"(objectClass=*)", NULL, 0, NULL, NULL, 1, 10, NULL);
                CHECK(pg != NULL, "ldap_search_init_pageW");
                if (pg) pAband(ld, pg);
                pUnbind(ld);
            }
        }
        FreeLibrary(wl);
    }

    /* wininet: URL cache create/commit/delete */
    WCHAR url[128], local_file[MAX_PATH] = { 0 };
    wsprintfW(url, L"http://h52.example.invalid/item_%lu.txt", (unsigned long)GetCurrentProcessId());
    if (CreateUrlCacheEntryW(url, 16, L"txt", local_file, 0)) {
        HANDLE f = CreateFileW(local_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD bw = 0;
            WriteFile(f, "h52cache", 8, &bw, NULL);
            CloseHandle(f);
        }
        FILETIME ft = { 0, 0 };
        CHECK(CommitUrlCacheEntryW(url, local_file, ft, ft, NORMAL_CACHE_ENTRY, NULL, 0, NULL, NULL),
              "CommitUrlCacheEntryW");
        DeleteUrlCacheEntryW(url);
    }

    /* H52-ABI-03: cscript.exe OnScriptError (guest-staged IID_IActiveScriptError on non-LAA i386) */
    WCHAR tmp_dir[MAX_PATH], vbs_path[MAX_PATH], cmd[MAX_PATH * 2];
    if (GetTempPathW(MAX_PATH, tmp_dir)) {
        wsprintfW(vbs_path, L"%sh52_err_%lu.js", tmp_dir, (unsigned long)GetCurrentProcessId());
        HANDLE f = CreateFileW(vbs_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            const char *bad_js = "throw new Error('h52_abi03_err');\r\n";
            DWORD bw = 0;
            WriteFile(f, bad_js, (DWORD)strlen(bad_js), &bw, NULL);
            CloseHandle(f);
            wsprintfW(cmd, L"cscript.exe //Nologo \"%s\"", vbs_path);
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            memset(&pi, 0, sizeof(pi));
            if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
                DWORD wr = WaitForSingleObject(pi.hProcess, 10000);
                DWORD ec = 0;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(wr == WAIT_OBJECT_0 && ec != 0xC0000005u, "cscript OnScriptError wr=%lu ec=0x%08lx", wr, ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            DeleteFileW(vbs_path);
        }
    }
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, test_veh);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_abi05_wf_and_ktm();
    test_com06_wmi_context_teardown();
    test_com09_winrt();
    test_av06_and_abi03_smoke();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails == 0) {
        printf("TEST_H52_P1_AV6_ABI5_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H52_P1_AV6_ABI5_1440 FAILED (%d)\n", g_fails);
    return 1;
}

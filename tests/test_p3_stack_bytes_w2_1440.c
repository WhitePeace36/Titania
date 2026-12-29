/*
 * Regression test: combase i386 __stdcall stack-pop arity parity (17 exports vs Win11 26100).
 * Verifies exact ESP balance on i386 and functional/probe behavior on both x64 and i386 for:
 *   combase_winrt_co_ext.cpp (4):
 *     CoCreateInstanceExFromPackage (@24), CoGetClassObjectFromPackage (@20),
 *     CoRevokeConsoleHandles (@8, 64-bit cookie), FreePropVariantArrayWorker (@12)
 *   combase_internal_ext.cpp (13):
 *     InternalCMLSendReceive (@16), InternalCStdIdentityGetIProxyManager (@4),
 *     InternalCStdIdentityGetInternalUnk (@4), InternalCallFrameExceptionFilter (@8),
 *     InternalCanMakeOutCall (@4), InternalCanMakeOutCall2 (@4),
 *     InternalCoRegisterDisconnectCallback (@20), InternalCreateCAggId (@8),
 *     InternalCreateIdentityHandler (@12), InternalGetWindowPropInterface2 (@24),
 *     InternalRegisterWindowPropInterface (@20), InternalRevokeWindowPropInterface (@20),
 *     InternalSTAInvoke (@28)
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <propidl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

#ifdef __i386__
/* Explicit call-wrapper check: capture ESP before and after __stdcall call via volatile asm
 * so any callee stack-pop mismatch is caught immediately with zero stack corruption. */
static volatile unsigned int g_esp_before = 0, g_esp_after = 0;
#define ESP_GUARD_BEGIN() \
    __asm__ __volatile__("movl %%esp, %0" : "=m"(g_esp_before) : : "memory")
#define ESP_GUARD_END(label) do { \
    __asm__ __volatile__("movl %%esp, %0" : "=m"(g_esp_after) : : "memory"); \
    CHECK(g_esp_before == g_esp_after, "i386 ESP balanced (%s): before=0x%x after=0x%x", label, g_esp_before, g_esp_after); \
} while (0)
#else
#define ESP_GUARD_BEGIN() do {} while (0)
#define ESP_GUARD_END(label) do { (void)(label); } while (0)
#endif

static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IMarshal = { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kCLSID_Unreg  = { 0x1440CAFE, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99 } };

#pragma pack(push, 4)
typedef struct {
    DWORD flags;
    DWORD cPublicRefs;
    uint64_t oxid;
    uint64_t oid;
    GUID ipid;
} STDOBJREF_T;
#pragma pack(pop)

typedef struct { USHORT MajorVersion; USHORT MinorVersion; } COMVERSION_T;
typedef struct {
    DWORD dwTid;
    DWORD dwPid;
    DWORD dwAuthnHint;
    COMVERSION_T version;
    GUID ipidRemUnknown;
    DWORD dwFlags;
    void *psa;
} OXID_INFO_T;

typedef struct {
    void *reserved1;
    ULONG dataRepresentation;
    void *Buffer;
    ULONG cbBuffer;
    ULONG iMethod;
    void *reserved2[5];
    ULONG rpcFlags;
} RPCOLEMESSAGE_T;

/* Minimal mock COM object (IUnknown + IRpcChannelBuffer + IRpcStubBuffer slots) */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int calls;
} MockCom;

static HRESULT WINAPI m_qi(MockCom *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown)) {
        InterlockedIncrement(&self->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI m_addref(MockCom *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI m_release(MockCom *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI m_slot3(MockCom *self, void *a) { (void)self; (void)a; return S_OK; }
static HRESULT WINAPI m_sendrecv(MockCom *self, RPCOLEMESSAGE_T *m, ULONG *st)
{
    self->calls++;
    if (st) *st = 0x55AAu;
    if (m) m->cbBuffer = 77u;
    return S_OK;
}
static HRESULT WINAPI m_invoke(MockCom *self, RPCOLEMESSAGE_T *m, void *chnl)
{
    (void)chnl;
    self->calls++;
    if (m) m->rpcFlags = 0xCAFEu;
    return S_OK;
}
static void *g_mock_vtbl[8] = {
    (void *)m_qi, (void *)m_addref, (void *)m_release,
    (void *)m_slot3, (void *)m_sendrecv, (void *)m_invoke,
    (void *)m_slot3, (void *)m_slot3
};

static void WINAPI dummy_disconnect_cb(void *ctx) { (void)ctx; }

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");

    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibraryA(combase.dll)");
    if (!hcb) return 1;

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx(STA) hr=0x%lx", (unsigned long)hr);

    /* ---- 1. combase_winrt_co_ext.cpp (4 fixed exports) ---- */
    {
        typedef HRESULT (WINAPI *fn_ciex_pkg)(const GUID *, IUnknown *, DWORD, const WCHAR *, DWORD, MULTI_QI *);
        typedef HRESULT (WINAPI *fn_gco_pkg)(const GUID *, DWORD, const WCHAR *, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_reg_con)(HANDLE, HANDLE, HANDLE, uint64_t *);
        typedef HRESULT (WINAPI *fn_rev_con)(uint64_t);
        typedef HRESULT (WINAPI *fn_free_pv)(ULONG, PROPVARIANT *, BOOL);

        fn_ciex_pkg pCIExPkg = (fn_ciex_pkg)(void *)GetProcAddress(hcb, "CoCreateInstanceExFromPackage");
        fn_gco_pkg  pGCOPkg  = (fn_gco_pkg)(void *)GetProcAddress(hcb, "CoGetClassObjectFromPackage");
        fn_reg_con  pRegCon  = (fn_reg_con)(void *)GetProcAddress(hcb, "CoRegisterConsoleHandles");
        fn_rev_con  pRevCon  = (fn_rev_con)(void *)GetProcAddress(hcb, "CoRevokeConsoleHandles");
        fn_free_pv  pFreePv  = (fn_free_pv)(void *)GetProcAddress(hcb, "FreePropVariantArrayWorker");
        CHECK(pCIExPkg && pGCOPkg && pRegCon && pRevCon && pFreePv, "resolve 4 winrt_co exports");

        /* CoCreateInstanceExFromPackage (@24) */
        MULTI_QI mqi;
        memset(&mqi, 0, sizeof(mqi));
        mqi.pIID = &kIID_IUnknown;
        ESP_GUARD_BEGIN();
        hr = pCIExPkg(&kCLSID_Unreg, NULL, CLSCTX_INPROC_SERVER, L"TestPkg_1.0", 1, &mqi);
        ESP_GUARD_END("CoCreateInstanceExFromPackage @24");
        CHECK(FAILED(hr), "CoCreateInstanceExFromPackage unregistered fails cleanly (0x%lx)", (unsigned long)hr);
        ESP_GUARD_BEGIN();
        hr = pCIExPkg(&kCLSID_Unreg, NULL, CLSCTX_INPROC_SERVER, (const WCHAR *)noaccess, 1, &mqi);
        ESP_GUARD_END("CoCreateInstanceExFromPackage bad pkg @24");
        CHECK(hr == E_INVALIDARG, "CoCreateInstanceExFromPackage NOACCESS pkg -> E_INVALIDARG");

        /* CoGetClassObjectFromPackage (@20) */
        void *cf = (void *)(uintptr_t)1;
        ESP_GUARD_BEGIN();
        hr = pGCOPkg(&kCLSID_Unreg, CLSCTX_INPROC_SERVER, L"TestPkg_1.0", &kIID_IUnknown, &cf);
        ESP_GUARD_END("CoGetClassObjectFromPackage @20");
        CHECK(FAILED(hr) && cf == NULL, "CoGetClassObjectFromPackage unregistered fails + nulls out");
        ESP_GUARD_BEGIN();
        hr = pGCOPkg(&kCLSID_Unreg, CLSCTX_INPROC_SERVER, (const WCHAR *)noaccess, &kIID_IUnknown, &cf);
        ESP_GUARD_END("CoGetClassObjectFromPackage bad pkg @20");
        CHECK(hr == E_INVALIDARG, "CoGetClassObjectFromPackage NOACCESS pkg -> E_INVALIDARG");

        /* CoRegisterConsoleHandles (@16) + CoRevokeConsoleHandles (@8, uint64_t cookie) */
        uint64_t con_cookie = 0;
        ESP_GUARD_BEGIN();
        hr = pRegCon(GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE),
                     GetStdHandle(STD_ERROR_HANDLE), &con_cookie);
        ESP_GUARD_END("CoRegisterConsoleHandles @16");
        CHECK(hr == S_OK && con_cookie != 0, "CoRegisterConsoleHandles S_OK cookie=%llu", (unsigned long long)con_cookie);

        ESP_GUARD_BEGIN();
        hr = pRevCon(con_cookie);
        ESP_GUARD_END("CoRevokeConsoleHandles @8");
        CHECK(hr == S_OK, "CoRevokeConsoleHandles S_OK");

        ESP_GUARD_BEGIN();
        hr = pRevCon(con_cookie);
        ESP_GUARD_END("CoRevokeConsoleHandles double-revoke @8");
        CHECK(hr == E_INVALIDARG, "CoRevokeConsoleHandles double-revoke -> E_INVALIDARG");

        /* FreePropVariantArrayWorker (@12) */
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_LPWSTR;
        pv.pwszVal = (LPWSTR)CoTaskMemAlloc(12);
        wcscpy(pv.pwszVal, L"arity");
        ESP_GUARD_BEGIN();
        hr = pFreePv(1, &pv, FALSE);
        ESP_GUARD_END("FreePropVariantArrayWorker @12");
        CHECK(hr == S_OK && pv.vt == VT_EMPTY, "FreePropVariantArrayWorker clears VT_LPWSTR");
    }

    /* ---- 2. combase_internal_ext.cpp (13 fixed exports) ---- */
    {
        typedef LONG    (WINAPI *fn_cf_filter)(EXCEPTION_POINTERS *, HRESULT *);
        typedef HRESULT (WINAPI *fn_create_stdid)(IUnknown *, DWORD, void **);
        typedef HRESULT (WINAPI *fn_create_aggid)(const GUID *, void **);
        typedef void   *(WINAPI *fn_get_pm)(IUnknown *);
        typedef IUnknown *(WINAPI *fn_get_iu)(IUnknown *);
        typedef HRESULT (WINAPI *fn_cml_sr)(RPCOLEMESSAGE_T *, ULONG *, void *, void *);
        typedef HRESULT (WINAPI *fn_can_out)(DWORD);
        typedef HRESULT (WINAPI *fn_sta_inv)(RPCOLEMESSAGE_T *, DWORD, void *, void *, void *, DWORD *, void *);
        typedef HRESULT (WINAPI *fn_reg_disc)(const GUID *, DWORD, IUnknown *, void *, void **);
        typedef HRESULT (WINAPI *fn_unreg_disc)(void *);
        typedef HRESULT (WINAPI *fn_reg_wp)(HWND, const STDOBJREF_T *, const OXID_INFO_T *, DWORD_PTR *, DWORD);
        typedef HRESULT (WINAPI *fn_get_wp2)(HWND, DWORD_PTR, BOOL, STDOBJREF_T *, OXID_INFO_T *, DWORD);
        typedef HRESULT (WINAPI *fn_rev_wp)(HWND, DWORD_PTR, STDOBJREF_T *, OXID_INFO_T *, DWORD);

        fn_cf_filter   pCfFilter  = (fn_cf_filter)(void *)GetProcAddress(hcb, "InternalCallFrameExceptionFilter");
        fn_create_stdid pCreateStd = (fn_create_stdid)(void *)GetProcAddress(hcb, "InternalCreateIdentityHandler");
        fn_create_aggid pCreateAgg = (fn_create_aggid)(void *)GetProcAddress(hcb, "InternalCreateCAggId");
        fn_get_pm      pGetPM     = (fn_get_pm)(void *)GetProcAddress(hcb, "InternalCStdIdentityGetIProxyManager");
        fn_get_iu      pGetIU     = (fn_get_iu)(void *)GetProcAddress(hcb, "InternalCStdIdentityGetInternalUnk");
        fn_cml_sr      pCmlSR     = (fn_cml_sr)(void *)GetProcAddress(hcb, "InternalCMLSendReceive");
        fn_can_out     pCanOut    = (fn_can_out)(void *)GetProcAddress(hcb, "InternalCanMakeOutCall");
        fn_can_out     pCanOut2   = (fn_can_out)(void *)GetProcAddress(hcb, "InternalCanMakeOutCall2");
        fn_sta_inv     pStaInv    = (fn_sta_inv)(void *)GetProcAddress(hcb, "InternalSTAInvoke");
        fn_reg_disc    pRegDisc   = (fn_reg_disc)(void *)GetProcAddress(hcb, "InternalCoRegisterDisconnectCallback");
        fn_unreg_disc  pUnregDisc = (fn_unreg_disc)(void *)GetProcAddress(hcb, "InternalCoUnregisterDisconnectCallback");
        fn_reg_wp      pRegWP     = (fn_reg_wp)(void *)GetProcAddress(hcb, "InternalRegisterWindowPropInterface");
        fn_get_wp2     pGetWP2    = (fn_get_wp2)(void *)GetProcAddress(hcb, "InternalGetWindowPropInterface2");
        fn_rev_wp      pRevWP     = (fn_rev_wp)(void *)GetProcAddress(hcb, "InternalRevokeWindowPropInterface");

        CHECK(pCfFilter && pCreateStd && pCreateAgg && pGetPM && pGetIU && pCmlSR &&
              pCanOut && pCanOut2 && pStaInv && pRegDisc && pUnregDisc && pRegWP && pGetWP2 && pRevWP,
              "resolve all 13 internal exports");

        /* InternalCallFrameExceptionFilter (@8) */
        EXCEPTION_RECORD er;
        memset(&er, 0, sizeof(er));
        er.ExceptionCode = STATUS_ACCESS_VIOLATION;
        EXCEPTION_POINTERS ep = { &er, NULL };
        HRESULT cf_hr = S_OK;
        LONG flt = 0;
        ESP_GUARD_BEGIN();
        flt = pCfFilter(&ep, &cf_hr);
        ESP_GUARD_END("InternalCallFrameExceptionFilter @8");
        CHECK(flt == EXCEPTION_EXECUTE_HANDLER && cf_hr == (HRESULT)0x80010105,
              "InternalCallFrameExceptionFilter AV -> EXECUTE_HANDLER + RPC_E_SERVERFAULT");

        /* InternalCreateIdentityHandler (@12) + GetIProxyManager (@4) + GetInternalUnk (@4) */
        IUnknown *stdid = NULL;
        ESP_GUARD_BEGIN();
        hr = pCreateStd(NULL, 0, (void **)&stdid);
        ESP_GUARD_END("InternalCreateIdentityHandler @12");
        CHECK(hr == S_OK && stdid != NULL, "InternalCreateIdentityHandler S_OK");
        if (stdid) {
            void *pm = NULL;
            ESP_GUARD_BEGIN();
            pm = pGetPM(stdid);
            ESP_GUARD_END("InternalCStdIdentityGetIProxyManager @4");
            CHECK(pm != NULL, "InternalCStdIdentityGetIProxyManager returns non-NULL");

            IUnknown *iu = NULL;
            ESP_GUARD_BEGIN();
            iu = pGetIU((IUnknown *)pm);
            ESP_GUARD_END("InternalCStdIdentityGetInternalUnk @4");
            CHECK(iu != NULL, "InternalCStdIdentityGetInternalUnk returns non-NULL");
            if (iu) IUnknown_Release(iu);
            if (pm) IUnknown_Release((IUnknown *)pm);
            IUnknown_Release(stdid);
        }

        /* InternalCreateCAggId (@8) */
        IUnknown *agg = NULL;
        ESP_GUARD_BEGIN();
        hr = pCreateAgg(&kCLSID_Unreg, (void **)&agg);
        ESP_GUARD_END("InternalCreateCAggId @8");
        CHECK(hr == S_OK && agg != NULL, "InternalCreateCAggId S_OK");
        if (agg) IUnknown_Release(agg);

        /* InternalCMLSendReceive (@16) */
        MockCom chnl = { g_mock_vtbl, 1, 0 };
        RPCOLEMESSAGE_T msg;
        memset(&msg, 0, sizeof(msg));
        ULONG status = 0;
        ESP_GUARD_BEGIN();
        hr = pCmlSR(&msg, &status, &chnl, NULL);
        ESP_GUARD_END("InternalCMLSendReceive @16");
        CHECK(hr == S_OK && chnl.calls == 1 && status == 0x55AAu && msg.cbBuffer == 77u,
              "InternalCMLSendReceive dispatches SendReceive");

        /* InternalCanMakeOutCall (@4) + InternalCanMakeOutCall2 (@4) */
        ESP_GUARD_BEGIN();
        hr = pCanOut(1u);
        ESP_GUARD_END("InternalCanMakeOutCall @4");
        CHECK(hr == S_OK, "InternalCanMakeOutCall(1) S_OK");

        ESP_GUARD_BEGIN();
        hr = pCanOut2(1u);
        ESP_GUARD_END("InternalCanMakeOutCall2 @4");
        CHECK(hr == S_OK, "InternalCanMakeOutCall2(1) S_OK");

        /* InternalSTAInvoke (@28) */
        MockCom stub = { g_mock_vtbl, 1, 0 };
        DWORD fault = 0x1234u;
        ESP_GUARD_BEGIN();
        hr = pStaInv(&msg, 1u, &stub, &chnl, NULL, &fault, NULL);
        ESP_GUARD_END("InternalSTAInvoke @28");
        CHECK(hr == S_OK && stub.calls == 1 && fault == 0 && msg.rpcFlags == 0xCAFEu,
              "InternalSTAInvoke dispatches Invoke");

        /* InternalCoRegisterDisconnectCallback (@20) */
        MockCom dobj = { g_mock_vtbl, 1, 0 };
        void *dcookie = NULL;
        ESP_GUARD_BEGIN();
        hr = pRegDisc(&kIID_IUnknown, 0, (IUnknown *)&dobj, (void *)dummy_disconnect_cb, &dcookie);
        ESP_GUARD_END("InternalCoRegisterDisconnectCallback @20");
        CHECK(hr == S_OK && dcookie != NULL && dobj.refs == 2, "InternalCoRegisterDisconnectCallback S_OK");
        if (dcookie) {
            CHECK(pUnregDisc(dcookie) == S_OK && dobj.refs == 1, "InternalCoUnregisterDisconnectCallback S_OK");
        }

        /* WindowPropInterface family: Register (@20), Get2 (@24), Revoke (@20) */
        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc   = DefWindowProcW;
        wc.hInstance     = GetModuleHandleW(NULL);
        wc.lpszClassName = L"TitaniaP3StackBytesW2Wnd";
        RegisterClassW(&wc);
        HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"W2", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
        CHECK(hwnd != NULL, "CreateWindowExW HWND_MESSAGE");

        STDOBJREF_T std_in, std_out;
        OXID_INFO_T ox_in, ox_out;
        memset(&std_in, 0, sizeof(std_in));
        memset(&ox_in, 0, sizeof(ox_in));
        std_in.flags = 1; std_in.cPublicRefs = 3; std_in.oxid = 0x1020304050607080ULL; std_in.oid = 0x9988776655443322ULL;
        std_in.ipid = kIID_IMarshal;
        ox_in.dwPid = GetCurrentProcessId();
        ox_in.dwTid = GetCurrentThreadId();

        DWORD_PTR wcookie = 0;
        ESP_GUARD_BEGIN();
        hr = pRegWP(hwnd, &std_in, &ox_in, &wcookie, 0);
        ESP_GUARD_END("InternalRegisterWindowPropInterface @20");
        CHECK(hr == S_OK && wcookie != 0, "InternalRegisterWindowPropInterface S_OK");

        memset(&std_out, 0, sizeof(std_out));
        memset(&ox_out, 0, sizeof(ox_out));
        ESP_GUARD_BEGIN();
        hr = pGetWP2(hwnd, wcookie, FALSE, &std_out, &ox_out, 0);
        ESP_GUARD_END("InternalGetWindowPropInterface2 @24");
        CHECK(hr == S_OK && std_out.oxid == std_in.oxid && std_out.oid == std_in.oid,
              "InternalGetWindowPropInterface2 returns registered STDOBJREF");

        memset(&std_out, 0, sizeof(std_out));
        memset(&ox_out, 0, sizeof(ox_out));
        ESP_GUARD_BEGIN();
        hr = pRevWP(hwnd, wcookie, &std_out, &ox_out, 0);
        ESP_GUARD_END("InternalRevokeWindowPropInterface @20");
        CHECK(hr == S_OK && std_out.oid == std_in.oid && ox_out.dwPid == ox_in.dwPid,
              "InternalRevokeWindowPropInterface revokes and fills optional out-params");

        ESP_GUARD_BEGIN();
        hr = pRevWP(hwnd, wcookie, NULL, NULL, 0);
        ESP_GUARD_END("InternalRevokeWindowPropInterface second revoke @20");
        CHECK(hr == E_FAIL, "InternalRevokeWindowPropInterface second revoke -> E_FAIL");

        ESP_GUARD_BEGIN();
        hr = pRevWP(hwnd, wcookie, (STDOBJREF_T *)noaccess, NULL, 0);
        ESP_GUARD_END("InternalRevokeWindowPropInterface NOACCESS @20");
        CHECK(hr == E_INVALIDARG, "InternalRevokeWindowPropInterface NOACCESS pStd -> E_INVALIDARG");

        if (hwnd) DestroyWindow(hwnd);
    }

    CoUninitialize();
    VirtualFree(noaccess, 0, MEM_RELEASE);

    printf("test_p3_stack_bytes_w2_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_P3_STACK_BYTES_W2_1440 OK\n");
        return 0;
    }
    return 1;
}

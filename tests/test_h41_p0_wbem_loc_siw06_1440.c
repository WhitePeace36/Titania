/*
 * Dual-arch regression test for:
 *   1. H41-MEM-05 (src/wbemdisp.cpp): SWbemObject::Invoke SelfPin across re-entrant
 *      guest AddRef/Invoke Release, SEH unwind boxing (DispBstr/BoxVar/BstrGuard),
 *      and post-AppCall RO pVarResult wb_poke rollback.
 *   2. H41-MEM-06 (src/mshtml_location.cpp): HtmlDataTransferObj::setData SelfPin across
 *      re-entrant guest IDispatch::Invoke Release, RO pret post-AppCall tt_probe_poke_copy,
 *      SEH unwind U16Box cleanup, and sibling getData/clearData RO output safety.
 *   3. H45-SIW-06 (src/kernel32_p3_ext.cpp + src/file_path.cpp):
 *      CheckNameLegalDOS8Dot3W/A, GetVolumeInformationW, GetFileAttributesExW/A,
 *      GetCurrentDirectoryW/A, GetConsoleKeyboardLayoutNameW/A RO & RW->RO no-clobber,
 *      DefineDosDeviceW exact-match remove, and I_ScRegisterDeviceNotification guest-low handle.
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define VSLOT(obj, idx, fn_t) ((fn_t)((*(void ***)(obj))[(idx)]))

/* ---- VEH + setjmp helper for SEH unwind tests ---- */
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_code = 0;
#define CUSTOM_SEH_CODE 0xE0410506u

static LONG CALLBACK seh_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == CUSTOM_SEH_CODE &&
        InterlockedCompareExchange(&g_seh_armed, 0, 1) == 1) {
        g_seh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- Evil guest IDispatch for re-entrant Release / VirtualProtect RO / SEH unwind ---- */
typedef struct {
    IDispatchVtbl *lpVtbl;
    LONG refs;
    IUnknown *target_to_release;
    int release_on_qi;
    int release_on_addref;
    int release_on_invoke;
    void *ro_page_on_qi;
    void *ro_page_on_invoke;
    int raise_on_invoke;
    int qi_calls;
    int invoke_calls;
    int addref_calls;
    int return_i4;
    LONG i4_val;
    const WCHAR *bstr_val;
} EvilDisp;

static HRESULT WINAPI evil_qi(IDispatch *self, REFIID riid, void **ppv)
{
    EvilDisp *e = (EvilDisp *)self;
    e->qi_calls++;
    if (e->release_on_qi && e->target_to_release) {
        IUnknown *t = e->target_to_release;
        e->target_to_release = NULL;
        t->lpVtbl->Release(t);
    }
    if (e->ro_page_on_qi) {
        DWORD oldp = 0;
        VirtualProtect(e->ro_page_on_qi, 4096, PAGE_READONLY, &oldp);
        e->ro_page_on_qi = NULL;
    }
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI evil_addref(IDispatch *self)
{
    EvilDisp *e = (EvilDisp *)self;
    e->addref_calls++;
    if (e->release_on_addref && e->target_to_release) {
        IUnknown *t = e->target_to_release;
        e->target_to_release = NULL;
        t->lpVtbl->Release(t);
    }
    return (ULONG)InterlockedIncrement(&e->refs);
}

static ULONG WINAPI evil_release(IDispatch *self)
{
    EvilDisp *e = (EvilDisp *)self;
    return (ULONG)InterlockedDecrement(&e->refs);
}

static HRESULT WINAPI evil_gtic(IDispatch *self, UINT *n) { (void)self; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI evil_gti(IDispatch *self, UINT i, LCID l, ITypeInfo **t) { (void)self; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI evil_gid(IDispatch *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)self; (void)r; (void)n; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }

static HRESULT WINAPI evil_invoke(IDispatch *self, DISPID id, REFIID riid, LCID lcid, WORD flags,
                                  DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    (void)id; (void)riid; (void)lcid; (void)flags; (void)dp; (void)ei; (void)argerr;
    EvilDisp *e = (EvilDisp *)self;
    e->invoke_calls++;
    if (e->release_on_invoke && e->target_to_release) {
        IUnknown *t = e->target_to_release;
        e->target_to_release = NULL;
        t->lpVtbl->Release(t);
    }
    if (e->ro_page_on_invoke) {
        DWORD oldp = 0;
        VirtualProtect(e->ro_page_on_invoke, 4096, PAGE_READONLY, &oldp);
        e->ro_page_on_invoke = NULL;
    }
    if (e->raise_on_invoke) {
        RaiseException(CUSTOM_SEH_CODE, 0, 0, NULL);
    }
    if (res) {
        VariantInit(res);
        if (e->return_i4) {
            res->vt = VT_I4;
            res->lVal = e->i4_val;
        } else {
            res->vt = VT_BSTR;
            res->bstrVal = SysAllocString(e->bstr_val ? e->bstr_val : L"EvilStr");
        }
    }
    return S_OK;
}

static IDispatchVtbl g_evil_vtbl = {
    evil_qi, evil_addref, evil_release, evil_gtic, evil_gti, evil_gid, evil_invoke
};

/* ============================================================================
 * 1. H41-MEM-05: SWbemObject::Invoke SelfPin, SEH unwind & RO res poke
 * ============================================================================ */
static void test_wbemdisp_selfpin(void)
{
    /* (a) Dynamic property PUT where VariantCopyInd -> AddRef releases last ref on SWbemObject */
    IDispatch *obj = NULL;
    HRESULT hr = CoGetObject(L"winmgmts:!\\\\.\\root\\cimv2:Win32_LogicalDisk.DeviceID=\"C:\"",
                             NULL, &IID_IDispatch, (void **)&obj);
    CHECK(hr == S_OK && obj != NULL, "CoGetObject SWbemObject #1 hr=0x%08lx", (unsigned long)hr);
    if (obj) {
        LPOLESTR prop = (LPOLESTR)L"DeviceID";
        DISPID pid = -1;
        hr = IDispatch_GetIDsOfNames(obj, &IID_NULL, &prop, 1, 0, &pid);
        CHECK(hr == S_OK && pid != -1, "GetIDsOfNames(DeviceID) hr=0x%08lx pid=%ld", (unsigned long)hr, (long)pid);

        EvilDisp evil;
        memset(&evil, 0, sizeof evil);
        evil.lpVtbl = &g_evil_vtbl;
        evil.refs = 1;
        evil.target_to_release = (IUnknown *)obj;
        evil.release_on_addref = 1;

        VARIANT arg;
        VariantInit(&arg);
        arg.vt = VT_DISPATCH;
        arg.pdispVal = (IDispatch *)&evil;
        DISPID named = DISPID_PROPERTYPUT;
        DISPPARAMS dp = { &arg, &named, 1, 1 };

        /* Without SelfPin, obj is freed inside VariantCopyInd before obj_->Put runs -> UAF! */
        hr = IDispatch_Invoke(obj, pid, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
        CHECK(evil.addref_calls >= 1 && evil.target_to_release == NULL,
              "re-entrant AddRef Release fired (calls=%d)", evil.addref_calls);
        CHECK(evil.refs == 1, "BoxVar cleared evil disp ref (refs=%ld)", (long)evil.refs);
        /* obj was already released by evil_addref; SelfPin kept it alive during Invoke and released at exit */
        (void)hr;
    }

    /* (b) SWbemObject::Invoke(GetObjectText_, DISPID 16) with re-entrant Release + RO res page flip */
    obj = NULL;
    hr = CoGetObject(L"winmgmts:!\\\\.\\root\\cimv2:Win32_LogicalDisk.DeviceID=\"C:\"",
                     NULL, &IID_IDispatch, (void **)&obj);
    CHECK(hr == S_OK && obj != NULL, "CoGetObject SWbemObject #2 hr=0x%08lx", (unsigned long)hr);
    if (obj) {
        VARIANT *res_page = (VARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(res_page != NULL, "VirtualAlloc res_page");
        if (res_page) {
            VariantInit(res_page);
            EvilDisp evil;
            memset(&evil, 0, sizeof evil);
            evil.lpVtbl = &g_evil_vtbl;
            evil.refs = 1;
            evil.target_to_release = (IUnknown *)obj;
            evil.release_on_invoke = 1;
            evil.ro_page_on_invoke = res_page;
            evil.return_i4 = 1;
            evil.i4_val = 0;

            VARIANT arg;
            VariantInit(&arg);
            arg.vt = VT_DISPATCH;
            arg.pdispVal = (IDispatch *)&evil;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };

            hr = IDispatch_Invoke(obj, 16 /* GetObjectText_ */, &IID_NULL, 0, DISPATCH_METHOD, &dp, res_page, NULL, NULL);
            CHECK(evil.invoke_calls == 1 && evil.target_to_release == NULL,
                  "SWbemObject::Invoke(16) re-entrant Release+RO flip fired (calls=%d)", evil.invoke_calls);
            CHECK(hr == E_POINTER, "SWbemObject::Invoke(16) post-AppCall RO res -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
            CHECK(evil.refs == 1, "SWbemObject::Invoke(16) evil refs balanced (%ld)", (long)evil.refs);
            VirtualFree(res_page, 0, MEM_RELEASE);
        } else {
            IDispatch_Release(obj);
        }
    }

    /* (c) SEH unwind mid-SWbemObject::Invoke(Associators_, DISPID 9) with live DispBstr + BoxVar + SelfPin */
    obj = NULL;
    hr = CoGetObject(L"winmgmts:!\\\\.\\root\\cimv2:Win32_LogicalDisk.DeviceID=\"C:\"",
                     NULL, &IID_IDispatch, (void **)&obj);
    CHECK(hr == S_OK && obj != NULL, "CoGetObject SWbemObject #3 hr=0x%08lx", (unsigned long)hr);
    if (obj) {
        EvilDisp evil;
        memset(&evil, 0, sizeof evil);
        evil.lpVtbl = &g_evil_vtbl;
        evil.refs = 1;
        evil.target_to_release = (IUnknown *)obj;
        evil.release_on_invoke = 1;
        evil.raise_on_invoke = 1;

        /* Associators_ positional args (reversed in rgvarg): 0=a, 1=rc, 2=rr, 3=r, 4=co(evil) */
        VARIANT args[5];
        for (int i = 0; i < 5; i++) VariantInit(&args[i]);
        args[4].vt = VT_BSTR; args[4].bstrVal = SysAllocString(L"Win32_Assoc");
        args[3].vt = VT_BSTR; args[3].bstrVal = SysAllocString(L"Win32_Result");
        args[2].vt = VT_BSTR; args[2].bstrVal = SysAllocString(L"RoleA");
        args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"RoleB");
        args[0].vt = VT_DISPATCH; args[0].pdispVal = (IDispatch *)&evil;
        DISPPARAMS dp = { args, NULL, 5, 0 };

        g_seh_code = 0;
        InterlockedExchange(&g_seh_armed, 1);
        int caught = 0;
        if (setjmp(g_seh_jb) == 0) {
            IDispatch_Invoke(obj, 9 /* Associators_ */, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
        } else {
            caught = 1;
        }
        InterlockedExchange(&g_seh_armed, 0);
        CHECK(caught == 1 && g_seh_code == CUSTOM_SEH_CODE, "SWbemObject::Invoke SEH unwind caught=%d code=0x%08lx",
              caught, (unsigned long)g_seh_code);
        CHECK(evil.target_to_release == NULL && evil.refs == 1,
              "SWbemObject::Invoke SEH unwind cleaned BoxVar & SelfPin (refs=%ld)", (long)evil.refs);
        for (int i = 1; i < 5; i++) VariantClear(&args[i]);
    }

    /* (d) Direct SWbemServices::ExecQuery (slot 15) with re-entrant Release + RO out-param flip in nvs->QI */
    static const IID IID_ISWbemServices_t = { 0x76a6415c, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
    void *svc = NULL;
    hr = CoGetObject(L"winmgmts:!\\\\.\\root\\cimv2", NULL, &IID_ISWbemServices_t, &svc);
    CHECK(hr == S_OK && svc != NULL, "CoGetObject SWbemServices hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        typedef HRESULT (WINAPI *fn_ExecQuery)(void *, BSTR, BSTR, LONG, IDispatch *, void **);
        typedef HRESULT (WINAPI *fn_ExecNotif)(void *, BSTR, BSTR, LONG, IDispatch *, void **);
        void **out_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(out_page != NULL, "VirtualAlloc SWbemServices out_page");
        if (out_page) {
            /* ExecNotificationQuery (slot 21) NULL es -> RPC_X_NULL_REF_POINTER */
            BSTR q = SysAllocString(L"SELECT * FROM Win32_LogicalDisk");
            HRESULT nhr = VSLOT(svc, 21, fn_ExecNotif)(svc, q, NULL, 0, NULL, NULL);
            CHECK(nhr == (HRESULT)0x800706F4u, "SWbemServices::ExecNotificationQuery(NULL) hr=0x%08lx", (unsigned long)nhr);

            EvilDisp evil_nvs;
            memset(&evil_nvs, 0, sizeof evil_nvs);
            evil_nvs.lpVtbl = &g_evil_vtbl;
            evil_nvs.refs = 1;
            evil_nvs.target_to_release = (IUnknown *)svc;
            evil_nvs.release_on_qi = 1;
            evil_nvs.ro_page_on_qi = out_page;

            /* ExecQuery (slot 15): CtxGuard calls evil_nvs->QI which releases svc and flips out_page RO */
            hr = VSLOT(svc, 15, fn_ExecQuery)(svc, q, NULL, 0, (IDispatch *)&evil_nvs, out_page);
            CHECK(evil_nvs.qi_calls >= 1 && evil_nvs.target_to_release == NULL,
                  "SWbemServices::ExecQuery re-entrant QI Release+RO fired (qi=%d)", evil_nvs.qi_calls);
            CHECK(hr == E_POINTER, "SWbemServices::ExecQuery post-QI RO out -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
            SysFreeString(q);
            VirtualFree(out_page, 0, MEM_RELEASE);
        } else {
            ((IUnknown *)svc)->lpVtbl->Release((IUnknown *)svc);
        }
    }
}

/* ============================================================================
 * 2. H41-MEM-06: HtmlDataTransferObj::setData SelfPin, RO pret & SEH unwind
 * ============================================================================ */
static const CLSID CLSID_HTMLDoc_t = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const IID IID_IHTMLDoc2_t   = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const IID IID_IHTMLWin3_t   = { 0x3050F4AE, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

static void *create_data_transfer(void **out_doc, void **out_win2, void **out_win3)
{
    *out_doc = *out_win2 = *out_win3 = NULL;
    void *doc2 = NULL;
    if (CoCreateInstance(&CLSID_HTMLDoc_t, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDoc2_t, &doc2) != S_OK || !doc2)
        return NULL;
    /* IHTMLDocument2::get_parentWindow is slot 108 */
    void *win2 = NULL;
    if (VSLOT(doc2, 108, HRESULT (WINAPI *)(void *, void **))(doc2, &win2) != S_OK || !win2) {
        ((IUnknown *)doc2)->lpVtbl->Release((IUnknown *)doc2);
        return NULL;
    }
    void *win3 = NULL;
    if (((IUnknown *)win2)->lpVtbl->QueryInterface((IUnknown *)win2, &IID_IHTMLWin3_t, &win3) != S_OK || !win3) {
        ((IUnknown *)win2)->lpVtbl->Release((IUnknown *)win2);
        ((IUnknown *)doc2)->lpVtbl->Release((IUnknown *)doc2);
        return NULL;
    }
    /* IHTMLWindow3::get_clipboardData is slot 18 */
    void *dt = NULL;
    if (VSLOT(win3, 18, HRESULT (WINAPI *)(void *, void **))(win3, &dt) != S_OK || !dt) {
        ((IUnknown *)win3)->lpVtbl->Release((IUnknown *)win3);
        ((IUnknown *)win2)->lpVtbl->Release((IUnknown *)win2);
        ((IUnknown *)doc2)->lpVtbl->Release((IUnknown *)doc2);
        return NULL;
    }
    *out_doc = doc2; *out_win2 = win2; *out_win3 = win3;
    return dt;
}

static void release_dt_hosts(void *doc, void *win2, void *win3)
{
    if (win3) ((IUnknown *)win3)->lpVtbl->Release((IUnknown *)win3);
    if (win2) ((IUnknown *)win2)->lpVtbl->Release((IUnknown *)win2);
    if (doc)  ((IUnknown *)doc)->lpVtbl->Release((IUnknown *)doc);
}

static void test_mshtml_datatransfer(void)
{
    typedef HRESULT (WINAPI *fn_setData)(void *, BSTR, VARIANT *, VARIANT_BOOL *);
    typedef HRESULT (WINAPI *fn_getData)(void *, BSTR, VARIANT *);
    typedef HRESULT (WINAPI *fn_clearData)(void *, BSTR, VARIANT_BOOL *);

    void *doc = NULL, *win2 = NULL, *win3 = NULL;
    BSTR fmt = SysAllocString(L"CustomFormat");

    /* (a) Re-entrant Release on DataTransferObj inside setData -> VariantChangeType -> IDispatch::Invoke */
    void *dt = create_data_transfer(&doc, &win2, &win3);
    CHECK(dt != NULL, "create_data_transfer #1");
    if (dt) {
        EvilDisp evil;
        memset(&evil, 0, sizeof evil);
        evil.lpVtbl = &g_evil_vtbl;
        evil.refs = 1;
        evil.target_to_release = (IUnknown *)dt;
        evil.release_on_invoke = 1;
        evil.bstr_val = L"ReEntrantValue";

        VARIANT v;
        VariantInit(&v);
        v.vt = VT_DISPATCH;
        v.pdispVal = (IDispatch *)&evil;
        VARIANT_BOOL ret = VARIANT_FALSE;

        /* Without SelfPin, dt is deleted inside VariantChangeType -> destroyed mu_ lock + UAF! */
        HRESULT hr = VSLOT(dt, 7, fn_setData)(dt, fmt, &v, &ret);
        CHECK(hr == S_OK && ret == VARIANT_TRUE, "DataTransfer::setData re-entrant Release hr=0x%08lx ret=%d", (unsigned long)hr, (int)ret);
        CHECK(evil.invoke_calls == 1 && evil.target_to_release == NULL, "DataTransfer::setData evil Invoke fired");
        release_dt_hosts(doc, win2, win3);
    }

    /* (b) Re-entrant Release + VirtualProtect(pret, PAGE_READONLY) during VariantChangeType */
    dt = create_data_transfer(&doc, &win2, &win3);
    CHECK(dt != NULL, "create_data_transfer #2");
    if (dt) {
        VARIANT_BOOL *pret_page = (VARIANT_BOOL *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pret_page != NULL, "VirtualAlloc pret_page");
        if (pret_page) {
            *pret_page = VARIANT_FALSE;
            EvilDisp evil;
            memset(&evil, 0, sizeof evil);
            evil.lpVtbl = &g_evil_vtbl;
            evil.refs = 1;
            evil.target_to_release = (IUnknown *)dt;
            evil.release_on_invoke = 1;
            evil.ro_page_on_invoke = pret_page;
            evil.bstr_val = L"RoPretValue";

            VARIANT v;
            VariantInit(&v);
            v.vt = VT_DISPATCH;
            v.pdispVal = (IDispatch *)&evil;

            HRESULT hr = VSLOT(dt, 7, fn_setData)(dt, fmt, &v, pret_page);
            CHECK(hr == E_POINTER, "DataTransfer::setData post-AppCall RO pret -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
            CHECK(evil.invoke_calls == 1 && evil.target_to_release == NULL, "RO pret evil Invoke fired");
            VirtualFree(pret_page, 0, MEM_RELEASE);
        } else {
            ((IUnknown *)dt)->lpVtbl->Release((IUnknown *)dt);
        }
        release_dt_hosts(doc, win2, win3);
    }

    /* (c) SEH unwind inside setData -> VariantChangeType -> IDispatch::Invoke */
    dt = create_data_transfer(&doc, &win2, &win3);
    CHECK(dt != NULL, "create_data_transfer #3");
    if (dt) {
        EvilDisp evil;
        memset(&evil, 0, sizeof evil);
        evil.lpVtbl = &g_evil_vtbl;
        evil.refs = 1;
        evil.target_to_release = (IUnknown *)dt;
        evil.release_on_invoke = 1;
        evil.raise_on_invoke = 1;

        VARIANT v;
        VariantInit(&v);
        v.vt = VT_DISPATCH;
        v.pdispVal = (IDispatch *)&evil;
        VARIANT_BOOL ret = VARIANT_FALSE;

        g_seh_code = 0;
        InterlockedExchange(&g_seh_armed, 1);
        int caught = 0;
        if (setjmp(g_seh_jb) == 0) {
            VSLOT(dt, 7, fn_setData)(dt, fmt, &v, &ret);
        } else {
            caught = 1;
        }
        InterlockedExchange(&g_seh_armed, 0);
        CHECK(caught == 1 && g_seh_code == CUSTOM_SEH_CODE, "DataTransfer::setData SEH unwind caught=%d", caught);
        CHECK(evil.target_to_release == NULL, "DataTransfer::setData SEH unwind target released");
        release_dt_hosts(doc, win2, win3);
    }

    /* (d) Sibling getData / clearData with RO output pointers */
    dt = create_data_transfer(&doc, &win2, &win3);
    CHECK(dt != NULL, "create_data_transfer #4");
    if (dt) {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc RO for getData/clearData");
        if (ro) {
            CHECK(VSLOT(dt, 8, fn_getData)(dt, fmt, (VARIANT *)ro) == E_POINTER, "getData(RO) -> E_POINTER");
            CHECK(VSLOT(dt, 9, fn_clearData)(dt, fmt, (VARIANT_BOOL *)ro) == E_POINTER, "clearData(RO) -> E_POINTER");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        ((IUnknown *)dt)->lpVtbl->Release((IUnknown *)dt);
        release_dt_hosts(doc, win2, win3);
    }

    /* (e) HtmlOptionFactoryObj & HtmlImageFactoryObj Invoke/create with RO res flip during VariantChangeType */
    dt = create_data_transfer(&doc, &win2, &win3);
    CHECK(dt != NULL && win2 != NULL, "create_data_transfer #5 for Option/Image factories");
    if (dt && win2) {
        ((IUnknown *)dt)->lpVtbl->Release((IUnknown *)dt);
        const DISPID fac_ids[2] = { 1162 /* Option */, 1163 /* Image */ };
        for (int k = 0; k < 2; k++) {
            VARIANT vfac; VariantInit(&vfac);
            DISPPARAMS empty_dp = { NULL, NULL, 0, 0 };
            HRESULT hr = IDispatch_Invoke((IDispatch *)win2, fac_ids[k], &IID_NULL, 0, DISPATCH_PROPERTYGET, &empty_dp, &vfac, NULL, NULL);
            CHECK(hr == S_OK && vfac.vt == VT_DISPATCH && vfac.pdispVal != NULL,
                  "window factory dispid=%ld hr=0x%08lx vt=%u", (long)fac_ids[k], (unsigned long)hr, vfac.vt);
            if (hr == S_OK && vfac.vt == VT_DISPATCH && vfac.pdispVal) {
                IDispatch *fac = vfac.pdispVal;
                VARIANT *res_page = (VARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(res_page != NULL, "VirtualAlloc factory res_page");
                if (res_page) {
                    VariantInit(res_page);
                    EvilDisp evil;
                    memset(&evil, 0, sizeof evil);
                    evil.lpVtbl = &g_evil_vtbl;
                    evil.refs = 1;
                    evil.target_to_release = (IUnknown *)fac;
                    evil.release_on_invoke = 1;
                    evil.ro_page_on_invoke = res_page;
                    evil.return_i4 = (k == 1);
                    evil.i4_val = 64;
                    evil.bstr_val = L"OptText";

                    VARIANT arg; VariantInit(&arg);
                    arg.vt = VT_DISPATCH;
                    arg.pdispVal = (IDispatch *)&evil;
                    DISPPARAMS dp = { &arg, NULL, 1, 0 };

                    hr = IDispatch_Invoke(fac, 0, &IID_NULL, 0, DISPATCH_METHOD, &dp, res_page, NULL, NULL);
                    CHECK(evil.invoke_calls == 1 && evil.target_to_release == NULL,
                          "factory[%d] Invoke re-entrant Release+RO fired", k);
                    CHECK(hr == E_POINTER, "factory[%d] Invoke post-VariantChangeType RO res -> E_POINTER (got 0x%08lx)",
                          k, (unsigned long)hr);
                    VirtualFree(res_page, 0, MEM_RELEASE);
                } else {
                    IDispatch_Release(fac);
                }
            } else {
                VariantClear(&vfac);
            }
        }
        release_dt_hosts(doc, win2, win3);
    }
    SysFreeString(fmt);
}

/* ============================================================================
 * 3. H45-SIW-06: kernel32_p3_ext & file_path RO / RW->RO no-clobber & STL safety
 * ============================================================================ */
static int buf_all_byte(const void *p, size_t n, unsigned char val)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) if (b[i] != val) return 0;
    return 1;
}

static void test_siw06_no_clobber(void)
{
    /* 2 contiguous pages: [page0 RW | page1 RO] */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect page1 RO");
    BYTE *rw_end = pages + 4096;
    BYTE *ro_page = pages + 4096;

    /* (a) CheckNameLegalDOS8Dot3W: RW oem_name + RO is_legal -> no clobber */
    typedef BOOL (WINAPI *fn_CheckNameW)(LPCWSTR, LPSTR, DWORD, PBOOL, PBOOL);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_CheckNameW pCheckNameW = (fn_CheckNameW)GetProcAddress(k32, "CheckNameLegalDOS8Dot3W");
    CHECK(pCheckNameW != NULL, "CheckNameLegalDOS8Dot3W missing");
    if (pCheckNameW) {
        memset(pages, 0xA5, 64);
        SetLastError(0);
        BOOL ok = pCheckNameW(L"TEST.TXT", (char *)pages, 64, NULL, (BOOL *)ro_page);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == ERROR_NOACCESS, "CheckNameLegalDOS8Dot3W(RO is_legal) ok=%d gle=%lu", ok, (unsigned long)gle);
        CHECK(buf_all_byte(pages, 64, 0xA5), "CheckNameLegalDOS8Dot3W clobbered oem_name when is_legal RO");

        /* RW->RO straddling oem_name (4 bytes in RW, 5 bytes in RO) */
        memset(rw_end - 16, 0xA5, 16);
        BOOL legal = FALSE;
        SetLastError(0);
        ok = pCheckNameW(L"TEST.TXT", (char *)(rw_end - 4), 16, NULL, &legal);
        gle = GetLastError();
        CHECK(!ok && gle == ERROR_NOACCESS, "CheckNameLegalDOS8Dot3W(RW->RO oem) ok=%d gle=%lu", ok, (unsigned long)gle);
        CHECK(buf_all_byte(rw_end - 16, 16, 0xA5), "CheckNameLegalDOS8Dot3W partial clobber on RW->RO oem_name");

        /* Valid call */
        char oem[32] = {};
        BOOL has_sp = TRUE;
        legal = FALSE;
        ok = pCheckNameW(L"TEST.TXT", oem, sizeof oem, &has_sp, &legal);
        CHECK(ok && legal == TRUE && has_sp == FALSE && strcmp(oem, "TEST.TXT") == 0,
              "CheckNameLegalDOS8Dot3W valid ok=%d legal=%d sp=%d oem=%s", ok, legal, has_sp, oem);
    }

    /* (b) GetVolumeInformationW: RW name + RO fs/flags -> no clobber, and RW->RO straddling fs */
    memset(pages, 0xA5, 128);
    SetLastError(0);
    BOOL ok = GetVolumeInformationW(L"C:\\", (LPWSTR)pages, 64, NULL, NULL, (LPDWORD)ro_page, NULL, 0);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == ERROR_NOACCESS, "GetVolumeInformationW(RO flags) ok=%d gle=%lu", ok, (unsigned long)gle);
    CHECK(buf_all_byte(pages, 128, 0xA5), "GetVolumeInformationW clobbered name when flags RO");

    memset(rw_end - 16, 0xA5, 16);
    SetLastError(0);
    ok = GetVolumeInformationW(L"C:\\", NULL, 0, NULL, NULL, NULL, (LPWSTR)(rw_end - 4), 16);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_NOACCESS, "GetVolumeInformationW(RW->RO fs) ok=%d gle=%lu", ok, (unsigned long)gle);
    CHECK(buf_all_byte(rw_end - 16, 16, 0xA5), "GetVolumeInformationW partial clobber on RW->RO fs");

    WCHAR fsbuf[32] = {};
    DWORD ser = 0, mc = 0, flg = 0;
    ok = GetVolumeInformationW(L"C:\\", NULL, 0, &ser, &mc, &flg, fsbuf, 32);
    CHECK(ok && mc == 255 && fsbuf[0] != 0, "GetVolumeInformationW valid ok=%d mc=%lu", ok, (unsigned long)mc);

    /* (c) GetFileAttributesExW: RO and RW->RO straddling WIN32_FILE_ATTRIBUTE_DATA */
    memset(rw_end - 16, 0xA5, 16);
    SetLastError(0);
    ok = GetFileAttributesExW(L"C:\\", GetFileExInfoStandard, rw_end - 8);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_NOACCESS, "GetFileAttributesExW(RW->RO) ok=%d gle=%lu", ok, (unsigned long)gle);
    CHECK(buf_all_byte(rw_end - 16, 16, 0xA5), "GetFileAttributesExW partial clobber on RW->RO");

    SetLastError(0);
    ok = GetFileAttributesExW(L"C:\\", GetFileExInfoStandard, ro_page);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_NOACCESS, "GetFileAttributesExW(RO) ok=%d gle=%lu", ok, (unsigned long)gle);

    /* (d) GetCurrentDirectoryW / A: RW->RO straddling buffer */
    memset(rw_end - 16, 0xA5, 16);
    SetLastError(0);
    DWORD n = GetCurrentDirectoryW(260, (LPWSTR)(rw_end - 4));
    gle = GetLastError();
    CHECK(n == 0 && gle == ERROR_NOACCESS, "GetCurrentDirectoryW(RW->RO) n=%lu gle=%lu", (unsigned long)n, (unsigned long)gle);
    CHECK(buf_all_byte(rw_end - 16, 16, 0xA5), "GetCurrentDirectoryW partial clobber on RW->RO");

    memset(rw_end - 16, 0xA5, 16);
    SetLastError(0);
    n = GetCurrentDirectoryA(260, (LPSTR)(rw_end - 2));
    gle = GetLastError();
    CHECK(n == 0 && gle == ERROR_NOACCESS, "GetCurrentDirectoryA(RW->RO) n=%lu gle=%lu", (unsigned long)n, (unsigned long)gle);
    CHECK(buf_all_byte(rw_end - 16, 16, 0xA5), "GetCurrentDirectoryA partial clobber on RW->RO");

    /* (e) GetConsoleKeyboardLayoutNameA/W: RW->RO straddling + valid */
    typedef BOOL (WINAPI *fn_GklA)(LPSTR);
    typedef BOOL (WINAPI *fn_GklW)(LPWSTR);
    fn_GklA pGklA = (fn_GklA)GetProcAddress(k32, "GetConsoleKeyboardLayoutNameA");
    fn_GklW pGklW = (fn_GklW)GetProcAddress(k32, "GetConsoleKeyboardLayoutNameW");
    if (pGklA && pGklW) {
        memset(rw_end - 16, 0xA5, 16);
        ok = pGklA((LPSTR)(rw_end - 4));
        CHECK(!ok && buf_all_byte(rw_end - 16, 16, 0xA5), "GetConsoleKeyboardLayoutNameA RW->RO no-clobber");
        char kla[16] = {};
        CHECK(pGklA(kla) && strcmp(kla, "00000409") == 0, "GetConsoleKeyboardLayoutNameA valid=%s", kla);
        WCHAR klw[16] = {};
        CHECK(pGklW(klw) && wcscmp(klw, L"00000409") == 0, "GetConsoleKeyboardLayoutNameW valid");
    }

    /* (f) DefineDosDeviceW add + exact-match remove (off-lock match_target) */
    const WCHAR *dev = L"TitaniaTestH45Dev1440";
    CHECK(DefineDosDeviceW(0, dev, L"C:\\Windows"), "DefineDosDeviceW add");
    CHECK(DefineDosDeviceW(DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE, dev, L"C:\\Windows"),
          "DefineDosDeviceW exact-match remove");

    /* (g) I_ScRegisterDeviceNotification guest-low handle on i386 + unregister */
    HMODULE sh = LoadLibraryA("sechost.dll");
    if (sh) {
        typedef void *(WINAPI *fn_ScReg)(HANDLE, void *, DWORD);
        typedef BOOL (WINAPI *fn_ScUnreg)(void *);
        fn_ScReg pReg = (fn_ScReg)GetProcAddress(sh, "I_ScRegisterDeviceNotification");
        fn_ScUnreg pUnreg = (fn_ScUnreg)GetProcAddress(sh, "I_ScUnregisterDeviceNotification");
        if (pReg && pUnreg) {
            struct { DWORD sz, type, res; } hdr = { 12, 5, 0 };
            void *h = pReg((HANDLE)(uintptr_t)0x1234, &hdr, 0);
            CHECK(h != NULL, "I_ScRegisterDeviceNotification h=%p", h);
#if !defined(_WIN64)
            CHECK((uintptr_t)h < 0x80000000u, "I_ScRegisterDeviceNotification i386 <2GiB h=%p", h);
#endif
            if (h) CHECK(pUnreg(h), "I_ScUnregisterDeviceNotification");
        }
        FreeLibrary(sh);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, seh_veh);
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_wbemdisp_selfpin();
    test_mshtml_datatransfer();
    test_siw06_no_clobber();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    printf("test_h41_p0_wbem_loc_siw06_1440: pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail == 0) {
        puts("TEST_H41_P0_WBEM_LOC_SIW06_1440 OK");
        return 0;
    }
    return 1;
}

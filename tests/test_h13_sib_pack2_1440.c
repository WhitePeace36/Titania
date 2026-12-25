/*
 * Regression test for Hunt-13 sibling pack 2 (w1440-h13-sib-p2):
 *   1. OPWMI-SIB-3  (src/wbemdisp.cpp): IDispatch::Invoke probes & snapshots DISPPARAMS /
 *                   rgvarg / rgdispidNamedArgs / res / ei / argerr once per Invoke (no unprobed
 *                   deref, no TOCTOU, no unwritable out-param crash, p==NULL still allowed).
 *   2. H13U-16-SIB1 (src/user32_hooks.cpp): ll_invoke pauses/restores in_send_input &
 *                   injected_extra via value-encoded tt::UnwindUndo (and safe TEB-less path).
 *   3. H13X-24-SIB1 (src/audio.cpp): backend_init null-check on make_pipewire_backend() and
 *                   nothrow Device/Session/Job allocations.
 *   4. GDI region   (src/gdi_region.cpp): null-checked new_dc(1) and nothrow new_region()/visrgn.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_checks, g_fails;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static const CLSID kCLSID_SWbemLocator = { 0x76A64158, 0xCB41, 0x11D1, { 0x8B,0x02,0x00,0x60,0x08,0x06,0xD9,0xB6 } };
static const CLSID kCLSID_SWbemNamedValueSet = { 0x9AED384E, 0xCE8B, 0x11D1, { 0x8B,0x05,0x00,0x60,0x08,0x06,0xD9,0xB6 } };
static const CLSID kCLSID_SWbemObjectPath = { 0x5791BC26, 0xCE9C, 0x11D1, { 0x97,0xBF,0x00,0x00,0xF8,0x1E,0x84,0x9C } };
static const CLSID kCLSID_MMDeviceEnumerator = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E,0x3D,0xC4,0x57,0x92,0x91,0x69,0x2E } };
static const IID kIID_IMMDeviceEnumerator = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7,0x46,0xDE,0x8D,0xB6,0x36,0x17,0xE6 } };
static const IID kIID_IAudioClient = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1,0x78,0xC2,0xF5,0x68,0xA7,0x03,0xB2 } };
static const IID kIID_ISimpleAudioVolume = { 0x87CE5498, 0x68D6, 0x44E5, { 0x92,0x15,0x6D,0xA4,0x7E,0xF8,0x83,0xD8 } };
static const IID kIID_IAudioSessionManager2 = { 0x77AA99A0, 0x1BD6, 0x484F, { 0x8B,0xC7,0x2C,0x65,0x4C,0x9A,0x9B,0x6F } };

/* ============================================================================
 * 1. OPWMI-SIB-3: wbemdisp IDispatch::Invoke DISPPARAMS probing & TOCTOU
 * ============================================================================ */

static HRESULT disp_get_id(IDispatch *d, const WCHAR *name, DISPID *id)
{
    LPOLESTR nm = (LPOLESTR)name;
    return IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, 0, id);
}

static void check_bad_invoke(IDispatch *d, DISPID id, WORD flags, void *noacc, void *ro, const char *label)
{
    VARIANT res;
    VariantInit(&res);

    /* Unmapped DISPPARAMS pointer */
    HRESULT hr = IDispatch_Invoke(d, id, &IID_NULL, 0, flags, (DISPPARAMS *)noacc, &res, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "%s unmapped DISPPARAMS -> 0x%08lx (want E_INVALIDARG)", label, (unsigned long)hr);

    /* Unmapped rgvarg with cArgs=1 */
    DISPPARAMS dp1 = { (VARIANT *)noacc, NULL, 1, 0 };
    hr = IDispatch_Invoke(d, id, &IID_NULL, 0, flags, &dp1, &res, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "%s unmapped rgvarg -> 0x%08lx", label, (unsigned long)hr);

    /* NULL rgvarg with cArgs=1 */
    DISPPARAMS dp_null = { NULL, NULL, 1, 0 };
    hr = IDispatch_Invoke(d, id, &IID_NULL, 0, flags, &dp_null, &res, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "%s NULL rgvarg cArgs=1 -> 0x%08lx", label, (unsigned long)hr);

    /* Huge cArgs overflow / unreadable tail */
    VARIANT v0;
    VariantInit(&v0);
    v0.vt = VT_I4;
    v0.lVal = 1;
    DISPPARAMS dp_huge = { &v0, NULL, 0x40000000u, 0 };
    hr = IDispatch_Invoke(d, id, &IID_NULL, 0, flags, &dp_huge, &res, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "%s huge cArgs -> 0x%08lx", label, (unsigned long)hr);

    /* cNamedArgs > cArgs */
    DISPID nid = DISPID_PROPERTYPUT;
    DISPPARAMS dp_n1 = { &v0, &nid, 1, 2 };
    hr = IDispatch_Invoke(d, id, &IID_NULL, 0, flags, &dp_n1, &res, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "%s cNamedArgs>cArgs -> 0x%08lx", label, (unsigned long)hr);

    /* Unmapped rgdispidNamedArgs */
    DISPPARAMS dp_n2 = { &v0, (DISPID *)noacc, 1, 1 };
    hr = IDispatch_Invoke(d, id, &IID_NULL, 0, flags, &dp_n2, &res, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "%s unmapped rgdispidNamedArgs -> 0x%08lx", label, (unsigned long)hr);

    /* Unwritable res / ei / argerr */
    DISPPARAMS dp_ok = { NULL, NULL, 0, 0 };
    hr = IDispatch_Invoke(d, id, &IID_NULL, 0, flags, &dp_ok, (VARIANT *)ro, NULL, NULL);
    CHECK(hr == E_POINTER, "%s ro res -> 0x%08lx", label, (unsigned long)hr);
    hr = IDispatch_Invoke(d, id, &IID_NULL, 0, flags, &dp_ok, NULL, (EXCEPINFO *)ro, NULL);
    CHECK(hr == E_POINTER, "%s ro ei -> 0x%08lx", label, (unsigned long)hr);
    hr = IDispatch_Invoke(d, id, &IID_NULL, 0, flags, &dp_ok, NULL, NULL, (UINT *)ro);
    CHECK(hr == E_POINTER, "%s ro argerr -> 0x%08lx", label, (unsigned long)hr);

    VariantClear(&res);
}

struct toctou_ctx {
    DISPPARAMS *dp;
    VARIANT *good_args;
    VARIANT *bad_args;
    volatile LONG stop;
};

static DWORD WINAPI toctou_mutator(void *arg)
{
    struct toctou_ctx *c = (struct toctou_ctx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (i++ & 1) {
            c->dp->rgvarg = c->bad_args;
            c->dp->cArgs = 0x20000000u;
        } else {
            c->dp->cArgs = 1;
            c->dp->rgvarg = c->good_args;
        }
    }
    return 0;
}

static void test_wbemdisp_dispparams(void)
{
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noacc != NULL && ro != NULL, "VirtualAlloc probe pages");
    if (!noacc || !ro) return;

    IDispatch *loc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance SWbemLocator hr=0x%08lx", (unsigned long)hr);
    if (!loc) goto out;

    /* SWbemLocator: bad DISPPARAMS + valid NULL DISPPARAMS on Security_ */
    check_bad_invoke(loc, 1 /* ConnectServer */, DISPATCH_METHOD, noacc, ro, "Locator::ConnectServer");

    /* R1 #1: Unterminated 2 MiB (MAX_WQL_BSTR_CHARS) WCHAR buffer followed by PAGE_NOACCESS guard page */
    {
        SIZE_T bstr_bytes = (SIZE_T)(1024u * 1024u) * sizeof(WCHAR);
        BYTE *base = (BYTE *)VirtualAlloc(NULL, bstr_bytes + 4096, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(base != NULL, "VirtualAlloc 2MiB+4KiB reserve");
        if (base) {
            void *rw = VirtualAlloc(base, bstr_bytes, MEM_COMMIT, PAGE_READWRITE);
            void *gd = VirtualAlloc(base + bstr_bytes, 4096, MEM_COMMIT, PAGE_NOACCESS);
            CHECK(rw != NULL && gd != NULL, "VirtualAlloc 2MiB rw + guard");
            if (rw && gd) {
                WCHAR *w = (WCHAR *)rw;
                for (SIZE_T i = 0; i < 1024u * 1024u; i++) w[i] = L'A';
                VARIANT v1, v2, vres;
                VariantInit(&v1); VariantInit(&v2); VariantInit(&vres);
                v1.vt = VT_BSTR;
                v1.bstrVal = (BSTR)w;
                DISPPARAMS d1 = { &v1, NULL, 1, 0 };
                hr = IDispatch_Invoke(loc, 1 /* ConnectServer */, &IID_NULL, 0, DISPATCH_METHOD, &d1, &vres, NULL, NULL);
                CHECK(hr == DISP_E_TYPEMISMATCH, "Locator unterminated 2MiB VT_BSTR -> 0x%08lx", (unsigned long)hr);

                BSTR bp = (BSTR)w;
                v2.vt = VT_BSTR | VT_BYREF;
                v2.pbstrVal = &bp;
                DISPPARAMS d2 = { &v2, NULL, 1, 0 };
                hr = IDispatch_Invoke(loc, 1 /* ConnectServer */, &IID_NULL, 0, DISPATCH_METHOD, &d2, &vres, NULL, NULL);
                CHECK(hr == DISP_E_TYPEMISMATCH, "Locator unterminated 2MiB VT_BSTR|BYREF -> 0x%08lx", (unsigned long)hr);
            }
            VirtualFree(base, 0, MEM_RELEASE);
        }
    }

    {
        VARIANT res;
        VariantInit(&res);
        hr = IDispatch_Invoke(loc, 2 /* Security_ */, &IID_NULL, 0, DISPATCH_PROPERTYGET, NULL, &res, NULL, NULL);
        CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal != NULL, "Locator::Security_ NULL dp -> S_OK");
        if (res.vt == VT_DISPATCH && res.pdispVal) {
            IDispatch *sec = res.pdispVal;
            check_bad_invoke(sec, 1 /* ImpersonationLevel */, DISPATCH_PROPERTYGET, noacc, ro, "Security::ImpGet");
            check_bad_invoke(sec, 1 /* ImpersonationLevel */, DISPATCH_PROPERTYPUT, noacc, ro, "Security::ImpPut");

            /* Valid property put + get with aliased res == rgvarg[0] */
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_I4;
            v.lVal = 4;
            DISPID pp = DISPID_PROPERTYPUT;
            DISPPARAMS dput = { &v, &pp, 1, 1 };
            hr = IDispatch_Invoke(sec, 1, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dput, NULL, NULL, NULL);
            CHECK(hr == S_OK, "Security::put_ImpersonationLevel hr=0x%08lx", (unsigned long)hr);

            /* R1 #2: Bad VT_BSTR / VT_BSTR|VT_BYREF / page-offset-0 WCHAR* passed to disp_arg_long */
            {
                VARIANT vb1, vb2, vb3, vchk;
                VariantInit(&vb1); VariantInit(&vb2); VariantInit(&vb3); VariantInit(&vchk);
                vb1.vt = VT_BSTR;
                vb1.bstrVal = (BSTR)noacc;
                DISPPARAMS db1 = { &vb1, &pp, 1, 1 };
                hr = IDispatch_Invoke(sec, 1, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &db1, NULL, NULL, NULL);
                CHECK(hr == S_OK, "Security::put_Imp bad VT_BSTR no crash hr=0x%08lx", (unsigned long)hr);

                BSTR bad_bp = (BSTR)noacc;
                vb2.vt = VT_BSTR | VT_BYREF;
                vb2.pbstrVal = &bad_bp;
                DISPPARAMS db2 = { &vb2, &pp, 1, 1 };
                hr = IDispatch_Invoke(sec, 1, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &db2, NULL, NULL, NULL);
                CHECK(hr == S_OK, "Security::put_Imp bad VT_BSTR|BYREF no crash hr=0x%08lx", (unsigned long)hr);

                BYTE *pg2 = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
                if (pg2) {
                    VirtualAlloc(pg2, 4096, MEM_COMMIT, PAGE_NOACCESS);
                    WCHAR *p0 = (WCHAR *)VirtualAlloc(pg2 + 4096, 4096, MEM_COMMIT, PAGE_READWRITE);
                    if (p0) {
                        p0[0] = L'2'; p0[1] = 0;
                        vb3.vt = VT_BSTR;
                        vb3.bstrVal = (BSTR)p0; /* p0 - 4 lies in PAGE_NOACCESS */
                        DISPPARAMS db3 = { &vb3, &pp, 1, 1 };
                        hr = IDispatch_Invoke(sec, 1, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &db3, NULL, NULL, NULL);
                        CHECK(hr == S_OK, "Security::put_Imp page0 BSTR (prefix unmapped) no crash hr=0x%08lx", (unsigned long)hr);
                    }
                    VirtualFree(pg2, 0, MEM_RELEASE);
                }
                /* Verify imp_ remained 4 (default preserved on bad BSTR args) */
                hr = IDispatch_Invoke(sec, 1, &IID_NULL, 0, DISPATCH_PROPERTYGET, NULL, &vchk, NULL, NULL);
                CHECK(hr == S_OK && vchk.vt == VT_I4 && vchk.lVal == 4, "Security::Imp stayed 4 after bad BSTR args (%ld)", (long)vchk.lVal);
            }

            DISPPARAMS dget = { &v, NULL, 1, 0 };
            hr = IDispatch_Invoke(sec, 1, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dget, &v, NULL, NULL);
            CHECK(hr == S_OK && v.vt == VT_I4 && v.lVal == 4, "Security::get_ImpersonationLevel -> 4");

            /* Privileges -> SWbemPrivilegeSet -> SWbemPrivilege */
            VARIANT vps;
            VariantInit(&vps);
            hr = IDispatch_Invoke(sec, 3 /* Privileges */, &IID_NULL, 0, DISPATCH_PROPERTYGET, NULL, &vps, NULL, NULL);
            CHECK(hr == S_OK && vps.vt == VT_DISPATCH && vps.pdispVal != NULL, "Security::Privileges");
            if (vps.vt == VT_DISPATCH && vps.pdispVal) {
                IDispatch *ps = vps.pdispVal;
                check_bad_invoke(ps, 2 /* Add */, DISPATCH_METHOD, noacc, ro, "PrivilegeSet::Add");
                VARIANT a[1];
                VariantInit(&a[0]);
                a[0].vt = VT_I4;
                a[0].lVal = 20; /* wbemPrivilegeDebug */
                DISPPARAMS dadd = { a, NULL, 1, 0 };
                VARIANT vpr;
                VariantInit(&vpr);
                hr = IDispatch_Invoke(ps, 2, &IID_NULL, 0, DISPATCH_METHOD, &dadd, &vpr, NULL, NULL);
                CHECK(hr == S_OK && vpr.vt == VT_DISPATCH && vpr.pdispVal != NULL, "PrivilegeSet::Add(Debug)");
                if (vpr.vt == VT_DISPATCH && vpr.pdispVal) {
                    check_bad_invoke(vpr.pdispVal, DISPID_VALUE, DISPATCH_PROPERTYPUT, noacc, ro, "Privilege::IsEnabled");
                    check_bad_invoke(vpr.pdispVal, 1, DISPATCH_PROPERTYGET, noacc, ro, "Privilege::Name");
                }
                VariantClear(&vpr);
            }
            VariantClear(&vps);
        }
        VariantClear(&res);
    }

    /* SWbemNamedValueSet */
    IDispatch *nvs = NULL;
    hr = CoCreateInstance(&kCLSID_SWbemNamedValueSet, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&nvs);
    CHECK(SUCCEEDED(hr) && nvs != NULL, "CoCreateInstance SWbemNamedValueSet");
    if (nvs) {
        check_bad_invoke(nvs, 2 /* Add */, DISPATCH_METHOD, noacc, ro, "NVS::Add");
        /* Bad BSTR pointer inside VT_BSTR */
        VARIANT badb;
        VariantInit(&badb);
        badb.vt = VT_BSTR;
        badb.bstrVal = (BSTR)noacc;
        DISPPARAMS dbb = { &badb, NULL, 1, 0 };
        VARIANT vout;
        VariantInit(&vout);
        hr = IDispatch_Invoke(nvs, DISPID_VALUE /* Item */, &IID_NULL, 0, DISPATCH_METHOD, &dbb, &vout, NULL, NULL);
        CHECK(FAILED(hr), "NVS::Item unreadable BSTR -> fail (0x%08lx)", (unsigned long)hr);

        /* Valid Add + Item -> SWbemNamedValue */
        VARIANT add_args[2];
        VariantInit(&add_args[0]);
        VariantInit(&add_args[1]);
        add_args[1].vt = VT_BSTR;
        add_args[1].bstrVal = SysAllocString(L"Key1");
        add_args[0].vt = VT_I4;
        add_args[0].lVal = 42;
        DISPPARAMS dadd = { add_args, NULL, 2, 0 };
        hr = IDispatch_Invoke(nvs, 2, &IID_NULL, 0, DISPATCH_METHOD, &dadd, &vout, NULL, NULL);
        CHECK(hr == S_OK && vout.vt == VT_DISPATCH && vout.pdispVal != NULL, "NVS::Add(Key1,42)");
        if (vout.vt == VT_DISPATCH && vout.pdispVal) {
            check_bad_invoke(vout.pdispVal, DISPID_VALUE, DISPATCH_PROPERTYPUT, noacc, ro, "NamedValue::Put");
            check_bad_invoke(vout.pdispVal, DISPID_VALUE, DISPATCH_PROPERTYGET, noacc, ro, "NamedValue::Get");
        }
        VariantClear(&vout);
        SysFreeString(add_args[1].bstrVal);
        IDispatch_Release(nvs);
    }

    /* SWbemObjectPath + TOCTOU mutator stress */
    IDispatch *op = NULL;
    hr = CoCreateInstance(&kCLSID_SWbemObjectPath, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&op);
    CHECK(SUCCEEDED(hr) && op != NULL, "CoCreateInstance SWbemObjectPath");
    if (op) {
        check_bad_invoke(op, DISPID_VALUE, DISPATCH_PROPERTYPUT, noacc, ro, "ObjectPath::PutPath");
        check_bad_invoke(op, DISPID_VALUE, DISPATCH_PROPERTYGET, noacc, ro, "ObjectPath::GetPath");

        /* Unreadable BSTR in PROPERTYPUT */
        VARIANT badb;
        VariantInit(&badb);
        badb.vt = VT_BSTR;
        badb.bstrVal = (BSTR)noacc;
        DISPID pp = DISPID_PROPERTYPUT;
        DISPPARAMS dbb = { &badb, &pp, 1, 1 };
        hr = IDispatch_Invoke(op, 6 /* Class */, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dbb, NULL, NULL, NULL);
        CHECK(FAILED(hr), "ObjectPath::put_Class unreadable BSTR -> fail (0x%08lx)", (unsigned long)hr);

        /* Valid PROPERTYPUT + PROPERTYGET */
        VARIANT good_arg;
        VariantInit(&good_arg);
        good_arg.vt = VT_BSTR;
        good_arg.bstrVal = SysAllocString(L"Win32_OperatingSystem");
        DISPPARAMS dp_put = { &good_arg, &pp, 1, 1 };
        hr = IDispatch_Invoke(op, 6 /* Class */, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp_put, NULL, NULL, NULL);
        CHECK(hr == S_OK, "ObjectPath::put_Class valid");
        VARIANT got;
        VariantInit(&got);
        hr = IDispatch_Invoke(op, 6 /* Class */, &IID_NULL, 0, DISPATCH_PROPERTYGET, NULL, &got, NULL, NULL);
        CHECK(hr == S_OK && got.vt == VT_BSTR && got.bstrVal && wcscmp(got.bstrVal, L"Win32_OperatingSystem") == 0,
              "ObjectPath::get_Class NULL dp -> Win32_OperatingSystem");
        VariantClear(&got);

        /* Concurrent TOCTOU race on DISPPARAMS cArgs/rgvarg */
        DISPPARAMS race_dp = { &good_arg, NULL, 1, 0 };
        struct toctou_ctx tctx = { &race_dp, &good_arg, (VARIANT *)noacc, 0 };
        HANDLE th = CreateThread(NULL, 0, toctou_mutator, &tctx, 0, NULL);
        CHECK(th != NULL, "CreateThread TOCTOU mutator");
        if (th) {
            int ok_cnt = 0, err_cnt = 0;
            for (int i = 0; i < 1500; i++) {
                hr = IDispatch_Invoke(op, 6 /* Class */, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &race_dp, NULL, NULL, NULL);
                if (hr == S_OK) ok_cnt++;
                else if (hr == E_INVALIDARG || hr == DISP_E_BADPARAMCOUNT) err_cnt++;
                else CHECK(0, "TOCTOU unexpected hr=0x%08lx", (unsigned long)hr);
            }
            InterlockedExchange(&tctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(ok_cnt + err_cnt == 1500, "TOCTOU completed 1500 iters (ok=%d err=%d)", ok_cnt, err_cnt);
        }
        SysFreeString(good_arg.bstrVal);
        IDispatch_Release(op);
    }

    /* ConnectServer -> SWbemServices -> SWbemObject -> SWbemPropertySet/Property/QualifierSet/MethodSet/ObjectSet */
    VARIANT vsvc;
    VariantInit(&vsvc);
    DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
    hr = IDispatch_Invoke(loc, 1 /* ConnectServer */, &IID_NULL, 0, DISPATCH_METHOD, &dp0, &vsvc, NULL, NULL);
    CHECK(hr == S_OK && vsvc.vt == VT_DISPATCH && vsvc.pdispVal != NULL, "Locator::ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (vsvc.vt == VT_DISPATCH && vsvc.pdispVal) {
        IDispatch *svc = vsvc.pdispVal;
        check_bad_invoke(svc, 1 /* Get */, DISPATCH_METHOD, noacc, ro, "Services::Get");
        check_bad_invoke(svc, 9 /* ExecQuery */, DISPATCH_METHOD, noacc, ro, "Services::ExecQuery");

        VARIANT a_cls;
        VariantInit(&a_cls);
        a_cls.vt = VT_BSTR;
        a_cls.bstrVal = SysAllocString(L"Win32_OperatingSystem");
        DISPPARAMS dp_get = { &a_cls, NULL, 1, 0 };
        VARIANT vset;
        VariantInit(&vset);
        hr = IDispatch_Invoke(svc, 5 /* InstancesOf */, &IID_NULL, 0, DISPATCH_METHOD, &dp_get, &vset, NULL, NULL);
        CHECK(hr == S_OK && vset.vt == VT_DISPATCH && vset.pdispVal != NULL, "Services::InstancesOf hr=0x%08lx", (unsigned long)hr);
        if (vset.vt == VT_DISPATCH && vset.pdispVal) {
            IDispatch *oset = vset.pdispVal;
            check_bad_invoke(oset, 5 /* ItemIndex */, DISPATCH_METHOD, noacc, ro, "ObjectSet::ItemIndex");
            VARIANT idx0;
            VariantInit(&idx0);
            idx0.vt = VT_I4;
            idx0.lVal = 0;
            DISPPARAMS dp_idx = { &idx0, NULL, 1, 0 };
            VARIANT vobj;
            VariantInit(&vobj);
            hr = IDispatch_Invoke(oset, 5, &IID_NULL, 0, DISPATCH_METHOD, &dp_idx, &vobj, NULL, NULL);
            CHECK(hr == S_OK && vobj.vt == VT_DISPATCH && vobj.pdispVal != NULL, "ObjectSet::ItemIndex(0)");
            if (vobj.vt == VT_DISPATCH && vobj.pdispVal) {
                IDispatch *obj = vobj.pdispVal;
                check_bad_invoke(obj, 16 /* GetObjectText_ */, DISPATCH_METHOD, noacc, ro, "Object::GetObjectText_");

                /* Dynamic property Invoke */
                DISPID cap_id = -1;
                if (SUCCEEDED(disp_get_id(obj, L"Caption", &cap_id))) {
                    check_bad_invoke(obj, cap_id, DISPATCH_PROPERTYGET, noacc, ro, "Object::DynProp");
                    VARIANT vcap;
                    VariantInit(&vcap);
                    hr = IDispatch_Invoke(obj, cap_id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vcap, NULL, NULL);
                    CHECK(hr == S_OK && vcap.vt == VT_BSTR, "Object::DynProp(Caption) S_OK");
                    VariantClear(&vcap);
                }

                /* Properties_ -> SWbemPropertySet -> SWbemProperty */
                VARIANT vprops;
                VariantInit(&vprops);
                hr = IDispatch_Invoke(obj, 21 /* Properties_ */, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vprops, NULL, NULL);
                CHECK(hr == S_OK && vprops.vt == VT_DISPATCH && vprops.pdispVal != NULL, "Object::Properties_");
                if (vprops.vt == VT_DISPATCH && vprops.pdispVal) {
                    IDispatch *pset = vprops.pdispVal;
                    check_bad_invoke(pset, DISPID_VALUE, DISPATCH_METHOD, noacc, ro, "PropertySet::Item");
                    VARIANT pnm;
                    VariantInit(&pnm);
                    pnm.vt = VT_BSTR;
                    pnm.bstrVal = SysAllocString(L"Caption");
                    DISPPARAMS dpp = { &pnm, NULL, 1, 0 };
                    VARIANT vprop;
                    VariantInit(&vprop);
                    hr = IDispatch_Invoke(pset, DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD, &dpp, &vprop, NULL, NULL);
                    CHECK(hr == S_OK && vprop.vt == VT_DISPATCH && vprop.pdispVal != NULL, "PropertySet::Item(Caption)");
                    if (vprop.vt == VT_DISPATCH && vprop.pdispVal)
                        check_bad_invoke(vprop.pdispVal, DISPID_VALUE, DISPATCH_PROPERTYGET, noacc, ro, "Property::Value");
                    VariantClear(&vprop);
                    SysFreeString(pnm.bstrVal);
                }
                VariantClear(&vprops);

                /* Qualifiers_ -> SWbemQualifierSet */
                VARIANT vquals;
                VariantInit(&vquals);
                hr = IDispatch_Invoke(obj, 20 /* Qualifiers_ */, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vquals, NULL, NULL);
                CHECK(hr == S_OK && vquals.vt == VT_DISPATCH && vquals.pdispVal != NULL, "Object::Qualifiers_");
                if (vquals.vt == VT_DISPATCH && vquals.pdispVal)
                    check_bad_invoke(vquals.pdispVal, 1 /* Count */, DISPATCH_PROPERTYGET, noacc, ro, "QualifierSet::Count");
                VariantClear(&vquals);

                /* Methods_ -> SWbemMethodSet */
                VARIANT vmeths;
                VariantInit(&vmeths);
                hr = IDispatch_Invoke(obj, 22 /* Methods_ */, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vmeths, NULL, NULL);
                CHECK(hr == S_OK && vmeths.vt == VT_DISPATCH && vmeths.pdispVal != NULL, "Object::Methods_");
                if (vmeths.vt == VT_DISPATCH && vmeths.pdispVal)
                    check_bad_invoke(vmeths.pdispVal, 1 /* Count */, DISPATCH_PROPERTYGET, noacc, ro, "MethodSet::Count");
                VariantClear(&vmeths);
            }
            VariantClear(&vobj);
        }
        VariantClear(&vset);
        SysFreeString(a_cls.bstrVal);
    }
    VariantClear(&vsvc);
    IDispatch_Release(loc);
out:
    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ============================================================================
 * 2. H13U-16-SIB1: user32_hooks ll_invoke UnwindUndo on in_send_input/injected_extra
 * ============================================================================ */

static void *g_msgf_jb[5];
static int g_ll_count;
static DWORD g_ll_flags[4];
static ULONG_PTR g_ll_extra[4];
static int g_nested_done;

static LRESULT CALLBACK msgf_jumper(int code, WPARAM wp, LPARAM lp)
{
    (void)code; (void)wp; (void)lp;
    __builtin_longjmp(g_msgf_jb, 1);
    return 0;
}

static LRESULT CALLBACK test_ll_kbd(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION && g_ll_count < 4) {
        const KBDLLHOOKSTRUCT *k = (const KBDLLHOOKSTRUCT *)lp;
        int idx = g_ll_count++;
        g_ll_flags[idx] = k->flags;
        g_ll_extra[idx] = k->dwExtraInfo;
        if (idx == 0 && !g_nested_done) {
            g_nested_done = 1;
            /* Exercise __builtin_longjmp inside LL hook so UnwindUndo::back/dtor drains leaked entries */
            HHOOK mf = SetWindowsHookExW(WH_MSGFILTER, msgf_jumper, NULL, GetCurrentThreadId());
            if (mf) {
                MSG m = { 0 };
                if (!__builtin_setjmp(g_msgf_jb)) CallMsgFilterW(&m, 1);
                UnhookWindowsHookEx(mf);
            }
            /* Nested SendInput inside the LL hook */
            INPUT ni = { 0 };
            ni.type = INPUT_KEYBOARD;
            ni.ki.wVk = VK_F19;
            ni.ki.dwExtraInfo = (ULONG_PTR)0xCAFEBABEu;
            SendInput(1, &ni, sizeof(ni));
        }
        return 1; /* eat synthetic test keys */
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

struct xthr_ll_ctx {
    HANDLE ready;
    HANDLE stop;
    HWND sender_hwnd;
    volatile int saw_injected;
    volatile ULONG_PTR saw_extra;
    volatile int sent_ack;
};
static struct xthr_ll_ctx *g_xthr;

static LRESULT CALLBACK xthr_ll_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION && g_xthr) {
        const KBDLLHOOKSTRUCT *k = (const KBDLLHOOKSTRUCT *)lp;
        if (k->vkCode == VK_F20) {
            g_xthr->saw_injected = (k->flags & LLKHF_INJECTED) != 0;
            g_xthr->saw_extra = k->dwExtraInfo;
            if (g_xthr->sender_hwnd)
                g_xthr->sent_ack = (int)SendMessageW(g_xthr->sender_hwnd, WM_APP + 33, 0, 0);
            return 1;
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static DWORD WINAPI xthr_ll_thread(void *arg)
{
    struct xthr_ll_ctx *c = (struct xthr_ll_ctx *)arg;
    HHOOK hk = SetWindowsHookExW(WH_KEYBOARD_LL, xthr_ll_proc, NULL, 0);
    SetEvent(c->ready);
    while (MsgWaitForMultipleObjects(1, &c->stop, FALSE, 5000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    if (hk) UnhookWindowsHookEx(hk);
    return 0;
}

static LRESULT CALLBACK sender_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 33) return 77;
    return DefWindowProcW(h, m, w, l);
}

static void test_user32_hooks_ll(void)
{
    g_ll_count = 0;
    g_nested_done = 0;
    memset(g_ll_flags, 0, sizeof(g_ll_flags));
    memset(g_ll_extra, 0, sizeof(g_ll_extra));

    HHOOK hk = SetWindowsHookExW(WH_KEYBOARD_LL, test_ll_kbd, NULL, 0);
    CHECK(hk != NULL, "SetWindowsHookExW(WH_KEYBOARD_LL)");
    if (hk) {
        INPUT in[2];
        memset(in, 0, sizeof(in));
        in[0].type = INPUT_KEYBOARD;
        in[0].ki.wVk = VK_F18;
        in[0].ki.dwExtraInfo = (ULONG_PTR)0x13572468u;
        in[1].type = INPUT_KEYBOARD;
        in[1].ki.wVk = VK_F18;
        in[1].ki.dwFlags = KEYEVENTF_KEYUP;
        in[1].ki.dwExtraInfo = (ULONG_PTR)0x24681357u;
        UINT sent = SendInput(2, in, sizeof(INPUT));
        CHECK(sent == 2, "SendInput(2) -> %u", sent);
        CHECK(g_ll_count == 3, "LL hook count -> %d (want 3)", g_ll_count);
        CHECK((g_ll_flags[0] & LLKHF_INJECTED) && g_ll_extra[0] == (ULONG_PTR)0x13572468u, "LL[0] injected+extra");
        CHECK((g_ll_flags[1] & LLKHF_INJECTED) && g_ll_extra[1] == (ULONG_PTR)0xCAFEBABEu, "LL[1] nested injected+extra");
        CHECK((g_ll_flags[2] & LLKHF_INJECTED) && g_ll_extra[2] == (ULONG_PTR)0x24681357u, "LL[2] outer-restored injected+extra");
        UnhookWindowsHookEx(hk);
    }

    /* Cross-thread LL hook exercising ll_wait_answering + sent message pumping */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = sender_wnd_proc;
    wc.lpszClassName = L"H13SibP2Sender";
    wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"s", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW sender");
    if (hw) {
        struct xthr_ll_ctx ctx = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), hw, 0, 0, 0 };
        g_xthr = &ctx;
        HANDLE th = CreateThread(NULL, 0, xthr_ll_thread, &ctx, 0, NULL);
        CHECK(th != NULL && WaitForSingleObject(ctx.ready, 5000) == WAIT_OBJECT_0, "xthr LL ready");
        if (th) {
            INPUT ki = { 0 };
            ki.type = INPUT_KEYBOARD;
            ki.ki.wVk = VK_F20;
            ki.ki.dwExtraInfo = (ULONG_PTR)0x55AA1234u;
            CHECK(SendInput(1, &ki, sizeof(ki)) == 1, "xthr SendInput(1)");
            CHECK(ctx.saw_injected == 1 && ctx.saw_extra == (ULONG_PTR)0x55AA1234u && ctx.sent_ack == 77,
                  "xthr LL saw_injected=%d extra=0x%lx ack=%d", ctx.saw_injected, (unsigned long)ctx.saw_extra, ctx.sent_ack);
            SetEvent(ctx.stop);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        g_xthr = NULL;
        CloseHandle(ctx.ready);
        CloseHandle(ctx.stop);
        DestroyWindow(hw);
    }
}

/* ============================================================================
 * 3. H13X-24-SIB1: audio.cpp backend_init null fallback & nothrow session paths
 * ============================================================================ */

static void test_audio_fallback(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MMDeviceEnumerator, NULL, CLSCTX_INPROC_SERVER, &kIID_IMMDeviceEnumerator, (void **)&en);
    CHECK(SUCCEEDED(hr) && en != NULL, "CoCreateInstance MMDeviceEnumerator hr=0x%08lx", (unsigned long)hr);
    if (!en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    if (dev) {
        IAudioClient *ac = NULL;
        hr = IMMDevice_Activate(dev, &kIID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        CHECK(SUCCEEDED(hr) && ac != NULL, "Activate IAudioClient hr=0x%08lx", (unsigned long)hr);
        if (ac) {
            WAVEFORMATEX *wfx = NULL;
            hr = IAudioClient_GetMixFormat(ac, &wfx);
            CHECK(SUCCEEDED(hr) && wfx != NULL, "GetMixFormat hr=0x%08lx", (unsigned long)hr);
            if (wfx) {
                hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, wfx, NULL);
                CHECK(SUCCEEDED(hr), "IAudioClient::Initialize hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    ISimpleAudioVolume *vol = NULL;
                    hr = IAudioClient_GetService(ac, &kIID_ISimpleAudioVolume, (void **)&vol);
                    CHECK(SUCCEEDED(hr) && vol != NULL, "GetService ISimpleAudioVolume hr=0x%08lx", (unsigned long)hr);
                    if (vol) ISimpleAudioVolume_Release(vol);
                }
                CoTaskMemFree(wfx);
            }
            IAudioClient_Release(ac);
        }

        IAudioSessionManager2 *sm = NULL;
        hr = IMMDevice_Activate(dev, &kIID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&sm);
        CHECK(SUCCEEDED(hr) && sm != NULL, "Activate IAudioSessionManager2 hr=0x%08lx", (unsigned long)hr);
        if (sm) {
            IAudioSessionControl *sc = NULL;
            ISimpleAudioVolume *sv = NULL;
            hr = IAudioSessionManager2_GetAudioSessionControl(sm, NULL, 0, &sc);
            CHECK(SUCCEEDED(hr) && sc != NULL, "GetAudioSessionControl hr=0x%08lx", (unsigned long)hr);
            if (sc) IAudioSessionControl_Release(sc);
            hr = IAudioSessionManager2_GetSimpleAudioVolume(sm, NULL, 0, &sv);
            CHECK(SUCCEEDED(hr) && sv != NULL, "GetSimpleAudioVolume hr=0x%08lx", (unsigned long)hr);
            if (sv) ISimpleAudioVolume_Release(sv);
            IAudioSessionManager2_Release(sm);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
}

/* ============================================================================
 * 4. GDI region: window_dc (new_dc) & region creation nothrow paths
 * ============================================================================ */

static void test_gdi_region_dc(void)
{
    WNDCLASSW wc1 = { 0 }, wc2 = { 0 }, wc3 = { 0 };
    wc1.lpfnWndProc = DefWindowProcW; wc1.lpszClassName = L"H13SibP2Plain"; wc1.hInstance = GetModuleHandleW(NULL);
    wc2 = wc1; wc2.style = CS_OWNDC; wc2.lpszClassName = L"H13SibP2Own";
    wc3 = wc1; wc3.style = CS_CLASSDC; wc3.lpszClassName = L"H13SibP2Cls";
    RegisterClassW(&wc1); RegisterClassW(&wc2); RegisterClassW(&wc3);

    HWND w1 = CreateWindowExW(0, wc1.lpszClassName, L"1", WS_OVERLAPPEDWINDOW, 0, 0, 80, 60, NULL, NULL, wc1.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, wc2.lpszClassName, L"2", WS_OVERLAPPEDWINDOW, 0, 0, 80, 60, NULL, NULL, wc2.hInstance, NULL);
    HWND w3 = CreateWindowExW(0, wc3.lpszClassName, L"3", WS_OVERLAPPEDWINDOW, 0, 0, 80, 60, NULL, NULL, wc3.hInstance, NULL);
    CHECK(w1 && w2 && w3, "CreateWindowExW plain/own/cls");

    if (w1) {
        HDC d1 = GetDC(w1), d2 = GetWindowDC(w1);
        CHECK(d1 != NULL && d2 != NULL, "GetDC/GetWindowDC plain");
        if (d1) ReleaseDC(w1, d1);
        if (d2) ReleaseDC(w1, d2);
        DestroyWindow(w1);
    }
    if (w2) {
        HDC d1 = GetDC(w2), d2 = GetDC(w2);
        CHECK(d1 != NULL && d1 == d2, "CS_OWNDC returns same HDC");
        if (d1) ReleaseDC(w2, d1);
        DestroyWindow(w2);
    }
    if (w3) {
        HDC d1 = GetDC(w3), d2 = GetDC(w3);
        CHECK(d1 != NULL && d1 == d2, "CS_CLASSDC returns same HDC");
        if (d1) ReleaseDC(w3, d1);
        DestroyWindow(w3);
    }
    HDC desk = GetDC(NULL);
    CHECK(desk != NULL, "GetDC(NULL) desktop");
    if (desk) ReleaseDC(NULL, desk);

    SetLastError(0);
    HDC bad = GetDC((HWND)(uintptr_t)0x123456);
    CHECK(bad == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetDC(bad) -> ERROR_INVALID_WINDOW_HANDLE");

    HRGN r1 = CreateRectRgn(0, 0, 20, 20);
    HRGN r2 = CreateEllipticRgn(0, 0, 20, 20);
    HRGN r3 = CreateRoundRectRgn(0, 0, 20, 20, 4, 4);
    POINT poly[3] = { { 0, 0 }, { 10, 0 }, { 5, 10 } };
    INT cnt = 3;
    HRGN r4 = CreatePolyPolygonRgn(poly, &cnt, 1, WINDING);
    POINT far_poly[3] = { { 200000000, 0 }, { 200000010, 0 }, { 200000005, 10 } };
    HRGN r5 = CreatePolyPolygonRgn(far_poly, &cnt, 1, WINDING);
    CHECK(r1 && r2 && r3 && r4 && r5, "region creation (rect/elliptic/round/poly/outside)");
    if (r1) DeleteObject(r1);
    if (r2) DeleteObject(r2);
    if (r3) DeleteObject(r3);
    if (r4) DeleteObject(r4);
    if (r5) DeleteObject(r5);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_wbemdisp_dispparams();
    test_user32_hooks_ll();
    test_audio_fallback();
    test_gdi_region_dc();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H13_SIB_PACK2_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H13_SIB_PACK2_1440 OK (%d checks)\n", g_checks);
    return 0;
}

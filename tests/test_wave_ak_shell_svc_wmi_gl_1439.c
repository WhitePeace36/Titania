/* Wave AK (1439): WMI __SystemSecurity & SystemRestore Win11 parity regression test. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wbemcli.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void check_prop_null(IWbemClassObject *obj, const WCHAR *name, CIMTYPE want_cim)
{
    VARIANT v;
    CIMTYPE ct = 0;
    VariantInit(&v);
    HRESULT hr = IWbemClassObject_Get(obj, name, 0, &v, &ct, NULL);
    CHECK(hr == S_OK, "Get(%ls) hr=%#lx", name, (unsigned long)hr);
    CHECK(V_VT(&v) == VT_NULL, "Get(%ls) vt=%#x expected VT_NULL", name, V_VT(&v));
    CHECK(ct == want_cim, "Get(%ls) cim=%#lx expected %#lx", name, (unsigned long)ct, (unsigned long)want_cim);
    VariantClear(&v);
}

static void test_system_security(IWbemServices *svc)
{
    BSTR cls = SysAllocString(L"__SystemSecurity");
    IWbemClassObject *obj = NULL;
    HRESULT hr = IWbemServices_GetObject(svc, cls, 0, NULL, &obj, NULL);
    CHECK(hr == S_OK && obj != NULL, "GetObject(__SystemSecurity) hr=%#lx", (unsigned long)hr);
    if (obj) {
        IWbemClassObject *sig_in = (IWbemClassObject *)(uintptr_t)0xdeadbeef;
        IWbemClassObject *sig_out = NULL;
        hr = IWbemClassObject_GetMethod(obj, L"GetSD", 0, &sig_in, &sig_out);
        CHECK(hr == S_OK, "GetMethod(GetSD) hr=%#lx", (unsigned long)hr);
        CHECK(sig_in == NULL, "GetSD should have no in params, got %p", (void *)sig_in);
        CHECK(sig_out != NULL, "GetSD should have out params");
        if (sig_out) {
            check_prop_null(sig_out, L"SD", CIM_UINT8 | CIM_FLAG_ARRAY);
            check_prop_null(sig_out, L"ReturnValue", CIM_UINT32);
            IWbemClassObject_Release(sig_out);
        }
        IWbemClassObject_Release(obj);
    }

    /* Singleton path __SystemSecurity=@ also resolves */
    BSTR sing = SysAllocString(L"__SystemSecurity=@");
    obj = NULL;
    hr = IWbemServices_GetObject(svc, sing, 0, NULL, &obj, NULL);
    CHECK(hr == S_OK && obj != NULL, "GetObject(__SystemSecurity=@) hr=%#lx", (unsigned long)hr);
    if (obj) IWbemClassObject_Release(obj);

    /* Case-insensitive ExecMethod(gETsd) */
    BSTR meth = SysAllocString(L"gETsd");
    IWbemClassObject *out = NULL;
    hr = IWbemServices_ExecMethod(svc, cls, meth, 0, NULL, NULL, &out, NULL);
    CHECK(hr == S_OK && out != NULL, "ExecMethod(__SystemSecurity, gETsd) hr=%#lx", (unsigned long)hr);
    if (out) {
        VARIANT rv, vsd;
        CIMTYPE ct = 0;
        VariantInit(&rv);
        hr = IWbemClassObject_Get(out, L"ReturnValue", 0, &rv, &ct, NULL);
        CHECK(hr == S_OK, "Get(ReturnValue) hr=%#lx", (unsigned long)hr);
        CHECK(V_VT(&rv) == VT_I4 && V_I4(&rv) == 0, "ReturnValue vt=%#x val=%ld", V_VT(&rv), (long)V_I4(&rv));
        CHECK(ct == CIM_UINT32, "ReturnValue cim=%#lx", (unsigned long)ct);
        VariantClear(&rv);

        ct = 0;
        VariantInit(&vsd);
        hr = IWbemClassObject_Get(out, L"SD", 0, &vsd, &ct, NULL);
        CHECK(hr == S_OK, "Get(SD) hr=%#lx", (unsigned long)hr);
        CHECK(V_VT(&vsd) == (VT_UI1 | VT_ARRAY), "SD vt=%#x", V_VT(&vsd));
        CHECK(ct == (CIM_UINT8 | CIM_FLAG_ARRAY), "SD cim=%#lx", (unsigned long)ct);
        if (V_VT(&vsd) == (VT_UI1 | VT_ARRAY) && V_ARRAY(&vsd)) {
            void *data = NULL;
            hr = SafeArrayAccessData(V_ARRAY(&vsd), &data);
            CHECK(hr == S_OK && data != NULL, "SafeArrayAccessData hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && data) {
                SECURITY_DESCRIPTOR_RELATIVE *sd = (SECURITY_DESCRIPTOR_RELATIVE *)data;
                BYTE admin_buf[SECURITY_MAX_SID_SIZE];
                DWORD admin_sz = sizeof(admin_buf);
                CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admin_buf, &admin_sz), "CreateWellKnownSid failed");
                CHECK(IsValidSecurityDescriptor(sd), "IsValidSecurityDescriptor failed");
                CHECK((sd->Control & SE_SELF_RELATIVE) == SE_SELF_RELATIVE, "Control=%#x missing SE_SELF_RELATIVE", sd->Control);
                CHECK(sd->Owner != 0 && sd->Group != 0, "Owner=%lu Group=%lu", (unsigned long)sd->Owner, (unsigned long)sd->Group);
                if (sd->Owner)
                    CHECK(EqualSid((PSID)((BYTE *)sd + sd->Owner), admin_buf), "Owner SID != Administrators");
                if (sd->Group)
                    CHECK(EqualSid((PSID)((BYTE *)sd + sd->Group), admin_buf), "Group SID != Administrators");
                SafeArrayUnaccessData(V_ARRAY(&vsd));
            }
        }
        VariantClear(&vsd);
        IWbemClassObject_Release(out);
    }

    /* Unknown method fails cleanly */
    BSTR badm = SysAllocString(L"NoSuchMethod");
    out = NULL;
    hr = IWbemServices_ExecMethod(svc, cls, badm, 0, NULL, NULL, &out, NULL);
    CHECK(hr == WBEM_E_METHOD_NOT_IMPLEMENTED && out == NULL, "unknown method hr=%#lx out=%p", (unsigned long)hr, (void *)out);
    if (out) IWbemClassObject_Release(out);

    SysFreeString(badm);
    SysFreeString(meth);
    SysFreeString(sing);
    SysFreeString(cls);
}

static void test_system_restore(IWbemServices *cimv2, IWbemServices *defns)
{
    BSTR cls = SysAllocString(L"SystemRestore");
    IWbemClassObject *obj = NULL;

    /* Win11: SystemRestore is in ROOT\DEFAULT, not ROOT\CIMV2 */
    HRESULT hr = IWbemServices_GetObject(cimv2, cls, 0, NULL, &obj, NULL);
    CHECK(hr == WBEM_E_NOT_FOUND && obj == NULL, "ROOT\\CIMV2 SystemRestore hr=%#lx", (unsigned long)hr);
    if (obj) IWbemClassObject_Release(obj);

    obj = NULL;
    hr = IWbemServices_GetObject(defns, cls, 0, NULL, &obj, NULL);
    CHECK(hr == S_OK && obj != NULL, "ROOT\\DEFAULT SystemRestore hr=%#lx", (unsigned long)hr);
    if (!obj) { SysFreeString(cls); return; }

    check_prop_null(obj, L"CreationTime", CIM_STRING);
    check_prop_null(obj, L"Description", CIM_STRING);
    check_prop_null(obj, L"EventType", CIM_UINT32);
    check_prop_null(obj, L"RestorePointType", CIM_UINT32);
    check_prop_null(obj, L"SequenceNumber", CIM_UINT32);

    BSTR meth = SysAllocString(L"Enable");
    IWbemClassObject *sig_in = NULL, *sig_out = NULL;
    hr = IWbemClassObject_GetMethod(obj, meth, 0, &sig_in, &sig_out);
    CHECK(hr == S_OK && sig_in != NULL && sig_out != NULL, "GetMethod(Enable) hr=%#lx", (unsigned long)hr);
    if (sig_out) {
        check_prop_null(sig_out, L"ReturnValue", CIM_UINT32);
        IWbemClassObject_Release(sig_out);
    }

    if (sig_in) {
        IWbemClassObject *in = NULL;
        hr = IWbemClassObject_SpawnInstance(sig_in, 0, &in);
        CHECK(hr == S_OK && in != NULL, "SpawnInstance hr=%#lx", (unsigned long)hr);
        if (in) {
            WCHAR win_dir[MAX_PATH];
            GetWindowsDirectoryW(win_dir, MAX_PATH);
            VARIANT v;
            VariantInit(&v);
            V_VT(&v) = VT_BSTR;
            V_BSTR(&v) = SysAllocString(win_dir);
            hr = IWbemClassObject_Put(in, L"Drive", 0, &v, 0);
            CHECK(hr == S_OK, "Put(Drive) hr=%#lx", (unsigned long)hr);
            VariantClear(&v);

            IWbemClassObject *out = NULL;
            hr = IWbemServices_ExecMethod(defns, cls, meth, 0, NULL, in, &out, NULL);
            CHECK(hr == S_OK && out != NULL, "ExecMethod(Enable) hr=%#lx", (unsigned long)hr);
            if (out) {
                VARIANT rv;
                VariantInit(&rv);
                hr = IWbemClassObject_Get(out, L"ReturnValue", 0, &rv, NULL, NULL);
                CHECK(hr == S_OK && V_VT(&rv) == VT_I4 && V_I4(&rv) == ERROR_SUCCESS,
                      "Enable ReturnValue hr=%#lx vt=%#x val=%ld", (unsigned long)hr, V_VT(&rv), (long)V_I4(&rv));
                VariantClear(&rv);
                IWbemClassObject_Release(out);
            }

            /* Invalid drive returns ERROR_INVALID_DRIVE */
            VariantInit(&v);
            V_VT(&v) = VT_BSTR;
            V_BSTR(&v) = SysAllocString(L"not_a_drive");
            hr = IWbemClassObject_Put(in, L"Drive", 0, &v, 0);
            CHECK(hr == S_OK, "Put(bad Drive) hr=%#lx", (unsigned long)hr);
            VariantClear(&v);

            out = NULL;
            hr = IWbemServices_ExecMethod(defns, cls, meth, 0, NULL, in, &out, NULL);
            CHECK(hr == S_OK && out != NULL, "ExecMethod(Enable, bad drive) hr=%#lx", (unsigned long)hr);
            if (out) {
                VARIANT rv;
                VariantInit(&rv);
                hr = IWbemClassObject_Get(out, L"ReturnValue", 0, &rv, NULL, NULL);
                CHECK(hr == S_OK && V_VT(&rv) == VT_I4 && V_I4(&rv) == ERROR_INVALID_DRIVE,
                      "bad drive ReturnValue hr=%#lx vt=%#x val=%ld", (unsigned long)hr, V_VT(&rv), (long)V_I4(&rv));
                VariantClear(&rv);
                IWbemClassObject_Release(out);
            }

            IWbemClassObject_Release(in);
        }
        IWbemClassObject_Release(sig_in);
    }

    /* Missing in_params fails with WBEM_E_INVALID_METHOD_PARAMETERS */
    IWbemClassObject *out = NULL;
    hr = IWbemServices_ExecMethod(defns, cls, meth, 0, NULL, NULL, &out, NULL);
    CHECK(hr == WBEM_E_INVALID_METHOD_PARAMETERS && out == NULL,
          "Enable(NULL in_params) hr=%#lx out=%p", (unsigned long)hr, (void *)out);
    if (out) IWbemClassObject_Release(out);

    SysFreeString(meth);
    IWbemClassObject_Release(obj);
    SysFreeString(cls);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance WbemLocator hr=%#lx", (unsigned long)hr);
    if (!loc) return 1;

    BSTR ns_cim = SysAllocString(L"ROOT\\CIMV2");
    BSTR ns_def = SysAllocString(L"ROOT\\DEFAULT");
    IWbemServices *cimv2 = NULL, *defns = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns_cim, NULL, NULL, NULL, 0, NULL, NULL, &cimv2);
    CHECK(hr == S_OK && cimv2 != NULL, "ConnectServer(ROOT\\CIMV2) hr=%#lx", (unsigned long)hr);
    hr = IWbemLocator_ConnectServer(loc, ns_def, NULL, NULL, NULL, 0, NULL, NULL, &defns);
    CHECK(hr == S_OK && defns != NULL, "ConnectServer(ROOT\\DEFAULT) hr=%#lx", (unsigned long)hr);
    SysFreeString(ns_cim);
    SysFreeString(ns_def);

    if (cimv2) test_system_security(cimv2);
    if (defns) test_system_security(defns);
    if (cimv2 && defns) test_system_restore(cimv2, defns);

    if (cimv2) IWbemServices_Release(cimv2);
    if (defns) IWbemServices_Release(defns);
    IWbemLocator_Release(loc);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_AK_SHELL_SVC_WMI_GL_1439 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_AK_SHELL_SVC_WMI_GL_1439 OK\n");
    return 0;
}

/*
 * Wave 1266: WMI DeviceGuard, Storage (MSFT_Partition / MSFT_PhysicalDisk),
 * Win32_PageFileUsage, and real-host Win32_Tpm regression tests.
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

static IWbemServices *connect_ns(IWbemLocator *loc, const WCHAR *ns)
{
    IWbemServices *svc = NULL;
    BSTR bns = SysAllocString(ns);
    HRESULT hr = IWbemLocator_ConnectServer(loc, bns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(bns);
    CHECK(hr == S_OK && svc != NULL);
    return svc;
}

static void check_invalid_class(IWbemServices *svc, const WCHAR *query_str)
{
    BSTR wql = SysAllocString(L"WQL"), q = SysAllocString(query_str);
    IEnumWbemClassObject *en = NULL;
    HRESULT hr = IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en);
    CHECK(hr == WBEM_E_INVALID_CLASS && en == NULL);
    if (en) IEnumWbemClassObject_Release(en);
    SysFreeString(q);
    SysFreeString(wql);
}

static void test_deviceguard(IWbemLocator *loc)
{
    IWbemServices *svc = connect_ns(loc, L"ROOT\\Microsoft\\Windows\\DeviceGuard");
    if (!svc) return;

    BSTR wql = SysAllocString(L"WQL"), q = SysAllocString(L"SELECT * FROM Win32_DeviceGuard");
    IEnumWbemClassObject *en = NULL;
    HRESULT hr = IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en);
    CHECK(hr == S_OK && en != NULL);

    int rows = 0;
    if (en) {
        for (;;) {
            IWbemClassObject *o = NULL;
            ULONG got = 0;
            hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got);
            if (hr != S_OK || got != 1 || !o) break;
            rows++;

            VARIANT v; CIMTYPE ct = 0;
            VariantInit(&v);
            CHECK(IWbemClassObject_Get(o, L"Version", 0, &v, &ct, NULL) == S_OK);
            CHECK(V_VT(&v) == VT_BSTR && ct == CIM_STRING && V_BSTR(&v) && wcscmp(V_BSTR(&v), L"1.0") == 0);
            VariantClear(&v);

            CHECK(IWbemClassObject_Get(o, L"InstanceIdentifier", 0, &v, &ct, NULL) == S_OK);
            CHECK(V_VT(&v) == VT_BSTR && ct == CIM_STRING && SysStringLen(V_BSTR(&v)) > 0);
            VariantClear(&v);

            CHECK(IWbemClassObject_Get(o, L"VirtualizationBasedSecurityStatus", 0, &v, &ct, NULL) == S_OK);
            CHECK(V_VT(&v) == VT_I4 && ct == CIM_UINT32 && V_I4(&v) == 0);
            VariantClear(&v);

            CHECK(IWbemClassObject_Get(o, L"UsermodeCodeIntegrityPolicyEnforcementStatus", 0, &v, &ct, NULL) == S_OK);
            CHECK(V_VT(&v) == VT_I4 && ct == CIM_UINT32 && V_I4(&v) == 0);
            VariantClear(&v);

            CHECK(IWbemClassObject_Get(o, L"CodeIntegrityPolicyEnforcementStatus", 0, &v, &ct, NULL) == S_OK);
            CHECK(V_VT(&v) == VT_I4 && ct == CIM_UINT32 && V_I4(&v) == 0);
            VariantClear(&v);

            const WCHAR *arr_props[] = {
                L"RequiredSecurityProperties",
                L"AvailableSecurityProperties",
                L"SecurityServicesConfigured",
                L"SecurityServicesRunning",
            };
            for (unsigned i = 0; i < sizeof(arr_props) / sizeof(arr_props[0]); i++) {
                CHECK(IWbemClassObject_Get(o, arr_props[i], 0, &v, &ct, NULL) == S_OK);
                CHECK(V_VT(&v) == (VT_ARRAY | VT_I4) && ct == (CIM_UINT32 | CIM_FLAG_ARRAY) && V_ARRAY(&v) != NULL);
                if (V_VT(&v) == (VT_ARRAY | VT_I4) && V_ARRAY(&v)) {
                    LONG lb = 0, ub = 0;
                    CHECK(SafeArrayGetLBound(V_ARRAY(&v), 1, &lb) == S_OK);
                    CHECK(SafeArrayGetUBound(V_ARRAY(&v), 1, &ub) == S_OK);
                    CHECK(ub < lb);
                }
                VariantClear(&v);
            }
            IWbemClassObject_Release(o);
        }
        IEnumWbemClassObject_Release(en);
    }
    CHECK(rows == 1);
    SysFreeString(q);
    SysFreeString(wql);

    check_invalid_class(svc, L"SELECT * FROM Win32_NoSuchDeviceGuardClass");
    IWbemServices_Release(svc);
}

static void test_storage(IWbemLocator *loc)
{
    IWbemServices *svc = connect_ns(loc, L"ROOT\\Microsoft\\Windows\\Storage");
    if (!svc) return;
    BSTR wql = SysAllocString(L"WQL");

    /* 1. SELECT DiskNumber FROM MSFT_Partition WHERE DriveLetter='C' and 'Z' and 'c' and 67 */
    LONG disk_c = -1, disk_z = -1;
    struct { const WCHAR *q; int expect_rows; LONG *out_disk; } pqueries[] = {
        { L"SELECT DiskNumber FROM MSFT_Partition WHERE DriveLetter='C'", 1, &disk_c },
        { L"SELECT DiskNumber FROM MSFT_Partition WHERE DriveLetter='c'", 1, NULL },
        { L"SELECT DiskNumber FROM MSFT_Partition WHERE DriveLetter=67", 1, NULL },
        { L"SELECT DiskNumber FROM MSFT_Partition WHERE DriveLetter='Z'", 1, &disk_z },
        { L"SELECT DiskNumber FROM MSFT_Partition WHERE DriveLetter='Q'", 0, NULL },
    };
    for (unsigned i = 0; i < sizeof(pqueries) / sizeof(pqueries[0]); i++) {
        BSTR q = SysAllocString(pqueries[i].q);
        IEnumWbemClassObject *en = NULL;
        HRESULT hr = IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en);
        CHECK(hr == S_OK && en != NULL);
        int rows = 0;
        if (en) {
            for (;;) {
                IWbemClassObject *o = NULL; ULONG got = 0;
                if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) != S_OK || got != 1 || !o) break;
                rows++;
                VARIANT v; CIMTYPE ct = 0; VariantInit(&v);
                CHECK(IWbemClassObject_Get(o, L"DiskNumber", 0, &v, &ct, NULL) == S_OK);
                CHECK(V_VT(&v) == VT_I4 && ct == CIM_UINT32 && V_I4(&v) >= 0);
                if (pqueries[i].out_disk) *pqueries[i].out_disk = V_I4(&v);
                VariantClear(&v);
                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        CHECK(rows == pqueries[i].expect_rows);
        SysFreeString(q);
    }

    /* 2. SELECT * FROM MSFT_Partition */
    {
        BSTR q = SysAllocString(L"SELECT * FROM MSFT_Partition");
        IEnumWbemClassObject *en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en != NULL);
        int rows = 0, saw_c = 0, saw_z = 0;
        if (en) {
            for (;;) {
                IWbemClassObject *o = NULL; ULONG got = 0;
                if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) != S_OK || got != 1 || !o) break;
                rows++;
                VARIANT v; CIMTYPE ct = 0; VariantInit(&v);
                CHECK(IWbemClassObject_Get(o, L"DriveLetter", 0, &v, &ct, NULL) == S_OK);
                CHECK(V_VT(&v) == VT_I2 && ct == CIM_CHAR16);
                if (V_I2(&v) == 'C') saw_c = 1;
                if (V_I2(&v) == 'Z') saw_z = 1;
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"PartitionNumber", 0, &v, &ct, NULL) == S_OK);
                CHECK(V_VT(&v) == VT_I4 && ct == CIM_UINT32 && V_I4(&v) >= 1);
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"Size", 0, &v, &ct, NULL) == S_OK);
                CHECK(V_VT(&v) == VT_BSTR && ct == CIM_UINT64 && V_BSTR(&v) && _wcstoui64(V_BSTR(&v), NULL, 10) > 0);
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"AccessPaths", 0, &v, &ct, NULL) == S_OK);
                CHECK(V_VT(&v) == (VT_ARRAY | VT_BSTR) && ct == (CIM_STRING | CIM_FLAG_ARRAY) && V_ARRAY(&v) != NULL);
                VariantClear(&v);

                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        CHECK(rows >= 2 && saw_c && saw_z);
        SysFreeString(q);
    }

    /* 3. SELECT * FROM MSFT_PhysicalDisk + join against disk_c / disk_z */
    {
        BSTR q = SysAllocString(L"SELECT * FROM MSFT_PhysicalDisk");
        IEnumWbemClassObject *en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en != NULL);
        int rows = 0, matched_c = 0, matched_z = 0;
        if (en) {
            for (;;) {
                IWbemClassObject *o = NULL; ULONG got = 0;
                if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) != S_OK || got != 1 || !o) break;
                rows++;
                VARIANT v; CIMTYPE ct = 0; VariantInit(&v);
                CHECK(IWbemClassObject_Get(o, L"DeviceId", 0, &v, &ct, NULL) == S_OK);
                CHECK(V_VT(&v) == VT_BSTR && ct == CIM_STRING && SysStringLen(V_BSTR(&v)) > 0);
                if (V_VT(&v) == VT_BSTR && V_BSTR(&v)) {
                    LONG id = wcstol(V_BSTR(&v), NULL, 10);
                    if (id == disk_c) matched_c = 1;
                    if (id == disk_z) matched_z = 1;
                }
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"FriendlyName", 0, &v, &ct, NULL) == S_OK);
                CHECK(V_VT(&v) == VT_BSTR && ct == CIM_STRING && SysStringLen(V_BSTR(&v)) > 0);
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"MediaType", 0, &v, &ct, NULL) == S_OK);
                CHECK(V_VT(&v) == VT_I4 && ct == CIM_UINT16 && (V_I4(&v) == 0 || V_I4(&v) == 3 || V_I4(&v) == 4));
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"HealthStatus", 0, &v, &ct, NULL) == S_OK);
                CHECK(V_VT(&v) == VT_I4 && ct == CIM_UINT16 && V_I4(&v) == 0);
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"OperationalStatus", 0, &v, &ct, NULL) == S_OK);
                CHECK(V_VT(&v) == (VT_ARRAY | VT_I4) && ct == (CIM_UINT16 | CIM_FLAG_ARRAY) && V_ARRAY(&v) != NULL);
                VariantClear(&v);

                CHECK(IWbemClassObject_Get(o, L"Size", 0, &v, &ct, NULL) == S_OK);
                CHECK(V_VT(&v) == VT_BSTR && ct == CIM_UINT64 && V_BSTR(&v) && _wcstoui64(V_BSTR(&v), NULL, 10) > 0);
                VariantClear(&v);

                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        CHECK(rows >= 1 && matched_c && matched_z);
        SysFreeString(q);
    }

    check_invalid_class(svc, L"SELECT * FROM MSFT_NoSuchStorageClass");
    SysFreeString(wql);
    IWbemServices_Release(svc);
}

static void test_pagefile_usage(IWbemLocator *loc)
{
    IWbemServices *svc = connect_ns(loc, L"ROOT\\CIMV2");
    if (!svc) return;

    BSTR wql = SysAllocString(L"WQL"), q = SysAllocString(L"SELECT Name, AllocatedBaseSize FROM Win32_PageFileUsage");
    IEnumWbemClassObject *en = NULL;
    CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en != NULL);
    int rows = 0;
    if (en) {
        for (;;) {
            IWbemClassObject *o = NULL; ULONG got = 0;
            if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) != S_OK || got != 1 || !o) break;
            rows++;
            VARIANT v; CIMTYPE ct = 0; VariantInit(&v);
            CHECK(IWbemClassObject_Get(o, L"Name", 0, &v, &ct, NULL) == S_OK);
            CHECK(V_VT(&v) == VT_BSTR && ct == CIM_STRING && V_BSTR(&v) && wcscmp(V_BSTR(&v), L"C:\\pagefile.sys") == 0);
            VariantClear(&v);

            CHECK(IWbemClassObject_Get(o, L"AllocatedBaseSize", 0, &v, &ct, NULL) == S_OK);
            CHECK(V_VT(&v) == VT_I4 && ct == CIM_UINT32 && V_I4(&v) > 0);
            VariantClear(&v);

            IWbemClassObject_Release(o);
        }
        IEnumWbemClassObject_Release(en);
    }
    CHECK(rows == 1);
    SysFreeString(q);
    SysFreeString(wql);
    IWbemServices_Release(svc);
}

static void test_tpm(IWbemLocator *loc)
{
    IWbemServices *svc = connect_ns(loc, L"ROOT\\CIMV2\\Security\\MicrosoftTpm");
    if (!svc) return;

    BSTR wql = SysAllocString(L"WQL"), q = SysAllocString(L"SELECT * FROM Win32_Tpm");
    IEnumWbemClassObject *en = NULL;
    CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en != NULL);
    int rows = 0;
    if (en) {
        for (;;) {
            IWbemClassObject *o = NULL; ULONG got = 0;
            if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) != S_OK || got != 1 || !o) break;
            rows++;
            VARIANT v; CIMTYPE ct = 0; VariantInit(&v);
            CHECK(IWbemClassObject_Get(o, L"SpecVersion", 0, &v, &ct, NULL) == S_OK);
            CHECK(V_VT(&v) == VT_BSTR && ct == CIM_STRING && V_BSTR(&v) &&
                  (wcsncmp(V_BSTR(&v), L"2.0", 3) == 0 || wcsncmp(V_BSTR(&v), L"1.2", 3) == 0));
            VariantClear(&v);

            CHECK(IWbemClassObject_Get(o, L"IsEnabled_InitialValue", 0, &v, &ct, NULL) == S_OK);
            CHECK(V_VT(&v) == VT_BOOL && ct == CIM_BOOLEAN);
            VariantClear(&v);

            CHECK(IWbemClassObject_Get(o, L"PhysicalPresenceVersionInfo", 0, &v, &ct, NULL) == S_OK);
            CHECK(V_VT(&v) == VT_BSTR && ct == CIM_STRING && SysStringLen(V_BSTR(&v)) > 0);
            VariantClear(&v);

            IWbemClassObject_Release(o);
        }
        IEnumWbemClassObject_Release(en);
    }
    CHECK(rows == 0 || rows == 1);
    SysFreeString(q);
    SysFreeString(wql);

    check_invalid_class(svc, L"SELECT * FROM Win32_NoSuchTpmClass");
    IWbemServices_Release(svc);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr));
    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL);
    if (loc) {
        test_deviceguard(loc);
        test_storage(loc);
        test_pagefile_usage(loc);
        test_tpm(loc);
        IWbemLocator_Release(loc);
    }
    CoUninitialize();
    if (g_fail) {
        printf("WAVE_1266_WMI_STORAGE_DG FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1266_WMI_STORAGE_DG OK\n");
    return 0;
}

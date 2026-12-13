/*
 * Wave 844: Combined Wine conformance regression tests for rpcrt4, cfgmgr32, & setupapi.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct { GUID fmtid; DWORD pid; } MY_DEVPROPKEY;
typedef struct { MY_DEVPROPKEY Key; DWORD Store; const WCHAR *LocaleName; } MY_DEVPROPCOMPKEY;
typedef struct { MY_DEVPROPCOMPKEY CompKey; DWORD Type; ULONG BufferSize; void *Buffer; } MY_DEVPROPERTY;
typedef struct { DWORD Operator; MY_DEVPROPERTY Property; } MY_DEVPROP_FILTER_EXPRESSION;
typedef struct { DWORD ObjectType; const WCHAR *pszObjectId; ULONG cPropertyCount; const MY_DEVPROPERTY *pProperties; } MY_DEV_OBJECT;

static const MY_DEVPROPKEY PKEY_INSTANCE_ID = {
    { 0x78c34fc8, 0x104a, 0x4aca, { 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 } }, 256
};
static const MY_DEVPROPKEY PKEY_CLASS_NAME = {
    { 0x259abffc, 0x50a7, 0x47ce, { 0xaf, 0x08, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66 } }, 2
};
static const MY_DEVPROPKEY PKEY_CLASS_SEC = {
    { 0x4321918b, 0xf69e, 0x470d, { 0xa5, 0xde, 0x4d, 0x88, 0xc7, 0x5a, 0xd2, 0x4b } }, 25
};
static const MY_DEVPROPKEY PKEY_CLASS_SECSDS = {
    { 0x4321918b, 0xf69e, 0x470d, { 0xa5, 0xde, 0x4d, 0x88, 0xc7, 0x5a, 0xd2, 0x4b } }, 26
};
static const MY_DEVPROPKEY PKEY_DEV_CLASSGUID = {
    { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 10
};
static const MY_DEVPROPKEY PKEY_DEV_DRIVER = {
    { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 11
};
static const MY_DEVPROPKEY PKEY_DEV_BASE_CONTAINER = {
    { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 38
};
static const MY_DEVPROPKEY PKEY_DEV_DRIVER_DATE = {
    { 0xa8b865dd, 0x2e3d, 0x4094, { 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 } }, 2
};
static const GUID MY_GUID_DEVCLASS_DISPLAY = {
    0x4d36e968, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
};
static const GUID MY_GUID_DEVCLASS_HIDCLASS = {
    0x745a17a0, 0x74d3, 0x11d0, { 0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda }
};
static const GUID MY_GUID_DEVINTERFACE_HID = {
    0x4d1e55b2, 0xf16f, 0x11cf, { 0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 }
};

static void * __RPC_USER my_alloc(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n); }
static void __RPC_USER my_free(void *p) { HeapFree(GetProcessHeap(), 0, p); }

static void test_rpcrt4(void)
{
    /* 1. Full pointer xlat: FULL_POINTER_FREED == 0x20 and next_ref_id advance */
    PFULL_PTR_XLAT_TABLES xlat = NdrFullPointerXlatInit(4, XLAT_CLIENT);
    CHECK(xlat != NULL, "NdrFullPointerXlatInit failed");
    if (xlat) {
        ULONG ref = 0;
        int dummy1 = 1, dummy2 = 2;
        CHECK(!NdrFullPointerQueryPointer(xlat, &dummy1, 1, &ref) && ref == 1, "query ptr 1 ref=%lu", ref);
        CHECK(NdrFullPointerFree(xlat, &dummy1) == 1, "first free should return 1");
        CHECK(NdrFullPointerFree(xlat, &dummy1) == 0, "second free should return 0 (0x20 flag)");
        NdrFullPointerInsertRefId(xlat, 10, &dummy2);
        ref = 0;
        CHECK(!NdrFullPointerQueryPointer(xlat, &ref, 1, &ref) && ref == 11, "next_ref_id=%lu expected 11", ref);
        NdrFullPointerXlatFree(xlat);
    }

    /* 2. NdrAllocate v2 pMemoryList trailer + NdrCorrelationInitialize CorrDespIncrement */
    MIDL_STUB_MESSAGE msg;
    MIDL_STUB_DESC desc;
    memset(&msg, 0, sizeof(msg));
    memset(&desc, 0, sizeof(desc));
    desc.pfnAllocate = my_alloc;
    desc.pfnFree = my_free;
    msg.StubDesc = &desc;
    void *p = NdrAllocate(&msg, 12);
    CHECK(p != NULL && msg.pMemoryList != NULL, "NdrAllocate p=%p list=%p", p, msg.pMemoryList);
    if (p && msg.pMemoryList) {
        DWORD *hdr = (DWORD *)msg.pMemoryList;
        CHECK(hdr[0] == 0x4D454D4Cu /* 'MEML' */, "MEML magic=0x%lx", hdr[0]);
        CHECK(hdr[1] == 16, "aligned size=%lu expected 16", hdr[1]);
        my_free(p);
    }
    ULONG_PTR corr_buf[32];
    NdrCorrelationInitialize(&msg, corr_buf, sizeof(corr_buf), 0);
    CHECK(msg.CorrDespIncrement == 2, "CorrDespIncrement=%u expected 2", (unsigned)msg.CorrDespIncrement);

    /* 3. NdrGetBuffer / NdrFreeBuffer fBufferValid & non-NULL Buffer preservation */
    RPC_MESSAGE rpc_msg;
    memset(&rpc_msg, 0, sizeof(rpc_msg));
    memset(&msg, 0, sizeof(msg));
    msg.RpcMsg = &rpc_msg;
    msg.StubDesc = &desc;
    msg.BufferLength = 64;
    msg.BufferStart = (unsigned char *)0x1234;
    msg.BufferEnd = (unsigned char *)0x5678;
    RPC_BINDING_HANDLE nbh = NULL;
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:[test_844_buf]", &nbh) == RPC_S_OK && nbh != NULL,
          "RpcBindingFromStringBindingA for NdrGetBuffer");
    unsigned char *buf = NdrGetBuffer(&msg, 64, nbh);
    CHECK(buf != NULL, "NdrGetBuffer returned NULL");
    CHECK(msg.BufferStart == (unsigned char *)0x1234 && msg.BufferEnd == (unsigned char *)0x5678,
          "NdrGetBuffer clobbered BufferStart/End");
    CHECK(msg.fBufferValid != 0, "fBufferValid=%d expected non-zero", (int)msg.fBufferValid);
    NdrFreeBuffer(&msg);
    CHECK(msg.fBufferValid == 0 && msg.Buffer != NULL && rpc_msg.Buffer != NULL,
          "NdrFreeBuffer state: valid=%u buf=%p rpc=%p", (unsigned)msg.fBufferValid, msg.Buffer, rpc_msg.Buffer);
    NdrFreeBuffer(&msg); /* second free must be a safe no-op */
    if (nbh) RpcBindingFree(&nbh);

    /* 4. I_RpcBindingInqLocalClientPID rejects non-ncalrpc bindings */
    typedef RPC_STATUS (RPC_ENTRY *pInqPid)(RPC_BINDING_HANDLE, unsigned long *);
    pInqPid fn_pid = (pInqPid)GetProcAddress(GetModuleHandleA("rpcrt4.dll"), "I_RpcBindingInqLocalClientPID");
    if (fn_pid) {
        RPC_BINDING_HANDLE bh = NULL;
        RPC_STATUS st = RpcBindingFromStringBindingA((RPC_CSTR)"ncacn_ip_tcp:127.0.0.1[135]", &bh);
        CHECK(st == RPC_S_OK && bh != NULL, "RpcBindingFromStringBindingA st=%ld", st);
        if (bh) {
            unsigned long pid = 0xdeadbeef;
            st = fn_pid(bh, &pid);
            CHECK(st == RPC_S_INVALID_BINDING, "I_RpcBindingInqLocalClientPID on tcp st=%ld", st);
            RpcBindingFree(&bh);
        }
    }
}

static void test_cfgmgr32(void)
{
    HMODULE cfg = LoadLibraryA("cfgmgr32.dll");
    CHECK(cfg != NULL, "LoadLibrary cfgmgr32 failed");
    if (!cfg) return;

    /* 1. CM_Get_Class_Key_NameW returns lowercase GUID */
    WCHAR keyname[64] = { 0 };
    ULONG klen = 64;
    CONFIGRET cr = CM_Get_Class_Key_NameW((GUID *)&MY_GUID_DEVCLASS_DISPLAY, keyname, &klen, 0);
    CHECK(cr == CR_SUCCESS && wcscmp(keyname, L"{4d36e968-e325-11ce-bfc1-08002be10318}") == 0,
          "CM_Get_Class_Key_NameW cr=0x%lx str=%ls", cr, keyname);

    /* 2. CM_Get_Class_PropertyW: key==NULL -> CR_FAILURE, missing -> len=0, Security/SecuritySDS defaults */
    typedef CONFIGRET (WINAPI *pGetClsPropW)(const GUID *, const MY_DEVPROPKEY *, DWORD *, BYTE *, ULONG *, ULONG);
    pGetClsPropW fn_cp = (pGetClsPropW)GetProcAddress(cfg, "CM_Get_Class_PropertyW");
    if (fn_cp) {
        DWORD pt = 0; BYTE b[128]; ULONG sz = sizeof(b);
        cr = fn_cp(&MY_GUID_DEVCLASS_DISPLAY, NULL, &pt, b, &sz, 0);
        CHECK(cr == CR_FAILURE, "CM_Get_Class_PropertyW(NULL key) cr=0x%lx", cr);
        GUID bogus; memset(&bogus, 0xcd, sizeof(bogus));
        sz = sizeof(b);
        cr = fn_cp(&bogus, &PKEY_CLASS_NAME, &pt, b, &sz, 0);
        CHECK(cr == CR_NO_SUCH_REGISTRY_KEY && sz == 0, "bogus class cr=0x%lx sz=%lu", cr, sz);
        sz = sizeof(b); pt = 0;
        cr = fn_cp(&MY_GUID_DEVCLASS_DISPLAY, &PKEY_CLASS_SEC, &pt, b, &sz, 0);
        CHECK(cr == CR_SUCCESS && pt == 0x13 && sz == 0x30, "Display Security cr=0x%lx pt=0x%lx sz=%lu", cr, pt, sz);
        sz = sizeof(b); pt = 0;
        cr = fn_cp(&MY_GUID_DEVCLASS_DISPLAY, &PKEY_CLASS_SECSDS, &pt, b, &sz, 0);
        CHECK(cr == CR_SUCCESS && pt == 0x14 && wcscmp((WCHAR *)b, L"D:P(A;;GA;;;SY)") == 0,
              "Display SecuritySDS cr=0x%lx pt=0x%lx", cr, pt);
    }

    /* 3. CM_Get_Device_ID_List* flags, relations, invalid class GUID, len==0 */
    ULONG sz = 0xdeadbeef;
    cr = CM_Get_Device_ID_List_SizeW(&sz, L"INVALID", CM_GETIDLIST_FILTER_CLASS);
    CHECK(cr == CR_INVALID_DATA && sz == 0, "invalid class filter cr=0x%lx sz=%lu", cr, sz);
    cr = CM_Get_Device_ID_List_SizeW(&sz, NULL, CM_GETIDLIST_FILTER_EJECTRELATIONS);
    CHECK(cr == CR_NO_SUCH_VALUE && sz == 0, "eject relations cr=0x%lx sz=%lu", cr, sz);
    WCHAR idbuf[16];
    cr = CM_Get_Device_ID_ListW(NULL, idbuf, 0, 0);
    CHECK(cr == CR_INVALID_POINTER, "ID list len=0 cr=0x%lx", cr);

    /* 4. CM_Open_Device_Interface_KeyW rejects malformed path with CR_INVALID_DATA */
    typedef CONFIGRET (WINAPI *pOpenIfaceKeyW)(const WCHAR *, REGSAM, ULONG, HKEY *, ULONG);
    pOpenIfaceKeyW fn_oik = (pOpenIfaceKeyW)GetProcAddress(cfg, "CM_Open_Device_Interface_KeyW");
    if (fn_oik) {
        HKEY hk = NULL;
        cr = fn_oik(L"NOT_AN_INTERFACE", KEY_QUERY_VALUE, 1, &hk, 0);
        CHECK(cr == CR_INVALID_DATA && hk == NULL, "bad iface path cr=0x%lx", cr);
    }

    /* 5. DevGetObjects with DEVPROP_TYPE_EMPTY filter */
    typedef HRESULT (WINAPI *pDevGetObjects)(DWORD, ULONG, ULONG, const MY_DEVPROPCOMPKEY *, ULONG,
                                             const MY_DEVPROP_FILTER_EXPRESSION *, ULONG *, const MY_DEV_OBJECT **);
    typedef void (WINAPI *pDevFreeObjects)(ULONG, const MY_DEV_OBJECT *);
    pDevGetObjects fn_dgo = (pDevGetObjects)GetProcAddress(cfg, "DevGetObjects");
    pDevFreeObjects fn_dfo = (pDevFreeObjects)GetProcAddress(cfg, "DevFreeObjects");
    if (fn_dgo && fn_dfo) {
        MY_DEVPROP_FILTER_EXPRESSION flt;
        memset(&flt, 0, sizeof(flt));
        flt.Operator = 0x00010002u; /* DEVPROP_OPERATOR_NOT_EQUALS */
        flt.Property.CompKey.Key = PKEY_INSTANCE_ID;
        flt.Property.Type = 0; /* DEVPROP_TYPE_EMPTY */
        ULONG cnt = 0;
        const MY_DEV_OBJECT *objs = NULL;
        HRESULT hr = fn_dgo(1 /* DeviceInterface */, 0, 0, NULL, 1, &flt, &cnt, &objs);
        CHECK(hr == S_OK && cnt > 0 && objs != NULL, "DevGetObjects EMPTY NOT_EQUALS hr=0x%lx cnt=%lu", hr, cnt);
        if (objs) fn_dfo(cnt, objs);

        /* DEVPROP_OPERATOR_LIST_CONTAINS (0x1000) is accepted, not rejected with E_INVALIDARG */
        WCHAR needle[] = L"HID";
        memset(&flt, 0, sizeof(flt));
        flt.Operator = 0x00001000u; /* DEVPROP_OPERATOR_LIST_CONTAINS */
        flt.Property.CompKey.Key = PKEY_INSTANCE_ID;
        flt.Property.Type = 0x12; /* DEVPROP_TYPE_STRING */
        flt.Property.Buffer = needle;
        flt.Property.BufferSize = sizeof(needle);
        cnt = 0; objs = NULL;
        hr = fn_dgo(1 /* DeviceInterface */, 0, 0, NULL, 1, &flt, &cnt, &objs);
        CHECK(hr == S_OK, "DevGetObjects LIST_CONTAINS hr=0x%lx expected S_OK", hr);
        if (objs) fn_dfo(cnt, objs);
    }
}

static void test_setupapi(void)
{
    /* 1. SetupDiCreateDeviceInfo uppercasing, SetupDiRemoveDevice, SetupDiSetDevicePropertyW, SetupDiCreateDeviceInterface */
    GUID cls = { 0x6a55b5a4, 0x3f65, 0x11db, { 0xb7, 0x04, 0x00, 0x11, 0x95, 0x5c, 0x2b, 0xdb } };
    HDEVINFO set = SetupDiCreateDeviceInfoList(&cls, NULL);
    CHECK(set != INVALID_HANDLE_VALUE, "SetupDiCreateDeviceInfoList failed");
    if (set != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA dev = { sizeof(dev) };
        CHECK(SetupDiCreateDeviceInfoA(set, "Root\\W844_TEST\\0001", &cls, NULL, NULL, 0, &dev),
              "SetupDiCreateDeviceInfoA failed err=%lu", GetLastError());
        char id[128] = { 0 };
        CHECK(SetupDiGetDeviceInstanceIdA(set, &dev, id, sizeof(id), NULL) && strcmp(id, "ROOT\\W844_TEST\\0001") == 0,
              "InstanceId='%s' expected uppercase", id);

        typedef BOOL (WINAPI *pSetDevPropW)(HDEVINFO, PSP_DEVINFO_DATA, const MY_DEVPROPKEY *, DWORD, const BYTE *, DWORD, DWORD);
        pSetDevPropW fn_sdp = (pSetDevPropW)GetProcAddress(GetModuleHandleA("setupapi.dll"), "SetupDiSetDevicePropertyW");
        if (fn_sdp) {
            /* Deleting an unset registry-backed property must return FALSE + ERROR_NOT_FOUND */
            SetLastError(0xdeadbeef);
            CHECK(!fn_sdp(set, &dev, &PKEY_DEV_DRIVER, 0 /* DEVPROP_TYPE_EMPTY */, NULL, 0, 0) &&
                  GetLastError() == ERROR_NOT_FOUND,
                  "Delete unset Driver err=0x%lx", GetLastError());
            WCHAR drv[] = L"dummy_drv";
            SetLastError(0xdeadbeef);
            CHECK(fn_sdp(set, &dev, &PKEY_DEV_DRIVER, 0x12 /* STRING */, (const BYTE *)drv, sizeof(drv), 0) && GetLastError() == 0,
                  "SetDevicePropertyW(Driver) err=%lu", GetLastError());
            CHECK(fn_sdp(set, &dev, &PKEY_DEV_DRIVER, 0 /* DEVPROP_TYPE_EMPTY */, NULL, 0, 0) && GetLastError() == 0,
                  "Delete existing Driver err=%lu", GetLastError());
            SetLastError(0xdeadbeef);
            CHECK(!fn_sdp(set, &dev, &PKEY_DEV_DRIVER, 0 /* DEVPROP_TYPE_EMPTY */, NULL, 0, 0) &&
                  GetLastError() == ERROR_NOT_FOUND,
                  "Re-delete Driver err=0x%lx", GetLastError());
            CHECK(fn_sdp(set, &dev, &PKEY_DEV_CLASSGUID, 0x0D /* GUID */, (const BYTE *)&cls, sizeof(cls), 0) && GetLastError() == 0,
                  "SetDevicePropertyW(ClassGuid) err=%lu", GetLastError());
            SetLastError(0xdeadbeef);
            CHECK(!fn_sdp(set, &dev, &PKEY_DEV_BASE_CONTAINER, 0x0D, (const BYTE *)&cls, sizeof(cls), 0) &&
                  GetLastError() == ERROR_INVALID_REG_PROPERTY,
                  "BaseContainerId err=0x%lx", GetLastError());
        }

        SP_DEVICE_INTERFACE_DATA ifd = { sizeof(ifd) };
        CHECK(SetupDiCreateDeviceInterfaceA(set, &dev, &cls, "RefStr", 0, &ifd), "CreateDeviceInterfaceA failed");
        CHECK(ifd.Flags == 0, "new interface Flags=0x%lx expected 0", ifd.Flags);
        BYTE dbuf[512];
        PSP_DEVICE_INTERFACE_DETAIL_DATA_A det = (PSP_DEVICE_INTERFACE_DETAIL_DATA_A)dbuf;
        det->cbSize = sizeof(*det);
        CHECK(SetupDiGetDeviceInterfaceDetailA(set, &ifd, det, sizeof(dbuf), NULL, NULL), "GetDeviceInterfaceDetailA failed");
        CHECK(strstr(det->DevicePath, "root#w844_test#0001") != NULL, "DevicePath not lowercase: %s", det->DevicePath);

        CHECK(SetupDiRemoveDeviceInterface(set, &ifd), "RemoveDeviceInterface failed");
        SP_DEVICE_INTERFACE_DATA ifd2 = { sizeof(ifd2) };
        CHECK(SetupDiEnumDeviceInterfaces(set, &dev, &cls, 0, &ifd2) && ifd2.Flags == SPINT_REMOVED,
              "removed interface Flags=0x%lx expected SPINT_REMOVED", ifd2.Flags);

        CHECK(SetupDiRemoveDevice(set, &dev), "SetupDiRemoveDevice failed");
        SP_DEVINFO_DATA rd = { sizeof(rd) };
        CHECK(SetupDiEnumDeviceInfo(set, 0, &rd), "removed device should remain enumerable in set");
        CHECK(!SetupDiGetDeviceInstanceIdA(set, &rd, id, sizeof(id), NULL) && GetLastError() == ERROR_NO_SUCH_DEVINST,
              "removed device GetInstanceId err=0x%lx", GetLastError());
        SetupDiDestroyDeviceInfoList(set);
    }

    /* 2. SetupDiGetClassDevsA enumerator validation & DriverDate on display adapter */
    CHECK(SetupDiGetClassDevsA(NULL, "", NULL, DIGCF_ALLCLASSES) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_DATA,
          "empty enumerator err=%lu", GetLastError());
    CHECK(SetupDiGetClassDevsA(NULL, "ROOT\\", NULL, DIGCF_ALLCLASSES) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_DATA,
          "trailing slash enumerator err=%lu", GetLastError());
    HDEVINFO dset = SetupDiGetClassDevsW(&MY_GUID_DEVCLASS_DISPLAY, NULL, NULL, DIGCF_PRESENT);
    CHECK(dset != INVALID_HANDLE_VALUE, "Display class devs failed");
    if (dset != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA dd = { sizeof(dd) };
        typedef BOOL (WINAPI *pGetDevPropW)(HDEVINFO, PSP_DEVINFO_DATA, const MY_DEVPROPKEY *, DWORD *, BYTE *, DWORD, DWORD *, DWORD);
        pGetDevPropW fn_gdp = (pGetDevPropW)GetProcAddress(GetModuleHandleA("setupapi.dll"), "SetupDiGetDevicePropertyW");
        if (SetupDiEnumDeviceInfo(dset, 0, &dd) && fn_gdp) {
            LARGE_INTEGER ft = { 0 }; DWORD pt = 0, req = 0;
            CHECK(fn_gdp(dset, &dd, &PKEY_DEV_DRIVER_DATE, &pt, (BYTE *)&ft, sizeof(ft), &req, 0) &&
                  pt == 0x10 /* FILETIME */ && req == 8 && (ft.QuadPart % 864000000000LL) == 0,
                  "DriverDate pt=0x%lx req=%lu", pt, req);
        }
        SetupDiDestroyDeviceInfoList(dset);
    }

    /* 3. SetupGetInfFileListA edge cases & SetupInstallServicesFromInfSectionA validation */
    DWORD req = 0;
    SetLastError(0xdeadbeef);
    CHECK(!SetupGetInfFileListA("", INF_STYLE_WIN4, NULL, 0, &req) && GetLastError() == ERROR_PATH_NOT_FOUND,
          "SetupGetInfFileListA('') err=%lu", GetLastError());

    char tmpdir[MAX_PATH], infpath[MAX_PATH];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(infpath, sizeof(infpath), "%sw844_test.inf", tmpdir);
    HANDLE hf = CreateFileA(infpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFile inf failed");
    if (hf != INVALID_HANDLE_VALUE) {
        const char *txt =
            "[Version]\r\nSignature=\"$Chicago$\"\r\n"
            "[EmptySvc]\r\n"
            "[BadSvc]\r\nAddService=W844Bad,0,MissingInstall\r\n"
            "[NullDrv]\r\nAddService=,2\r\n";
        DWORD nw = 0;
        WriteFile(hf, txt, (DWORD)strlen(txt), &nw, NULL);
        CloseHandle(hf);

        SetLastError(0xdeadbeef);
        CHECK(!SetupGetInfFileListA(infpath, INF_STYLE_WIN4, NULL, 0, &req) && GetLastError() == ERROR_DIRECTORY,
              "SetupGetInfFileListA(file) err=%lu", GetLastError());

        HINF hinf = SetupOpenInfFileA(infpath, NULL, INF_STYLE_WIN4, NULL);
        CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileA failed");
        if (hinf != INVALID_HANDLE_VALUE) {
            SetLastError(0xdeadbeef);
            CHECK(!SetupInstallServicesFromInfSectionA(hinf, "NoSuchSection", 0) && GetLastError() == ERROR_SECTION_NOT_FOUND,
                  "NoSuchSection err=0x%lx", GetLastError());
            SetLastError(0xdeadbeef);
            CHECK(!SetupInstallServicesFromInfSectionA(hinf, "BadSvc", 0) && GetLastError() == 0xE0000217u,
                  "BadSvc err=0x%lx", GetLastError());
            CHECK(SetupInstallServicesFromInfSectionA(hinf, "NullDrv", 0),
                  "NullDrv failed err=0x%lx", GetLastError());
            SetupCloseInfFile(hinf);
        }
        DeleteFileA(infpath);
    }
}

int main(void)
{
    test_rpcrt4();
    test_cfgmgr32();
    test_setupapi();
    if (g_fail) {
        fprintf(stderr, "WAVE_844 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("WAVE_844 OK\n");
    return 0;
}

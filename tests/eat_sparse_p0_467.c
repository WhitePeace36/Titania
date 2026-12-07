/*
 * Topic 467: Sparse Satellite Synthetic PE EAT Parity Sweep #1
 * Verifies 100% Wine .spec export coverage (both GetProcAddress AND manual PE EAT walk)
 * plus real functional behavior, bad-pointer probing, size queries, and i386 ABI across
 * all 12 P0 Security / Device / COM satellites:
 *   cfgmgr32, coml2, oleacc, mpr, dbgeng, amsi, slc, sppc, wintrust, tdh, wevtapi, authz.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* Manual PE Export Address Table (EAT) walker — matches anti-cheat / telemetry EAT checks */
static int pe_eat_has_export(HMODULE mod, const char *name)
{
    const uint8_t *base = (const uint8_t *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    const IMAGE_DATA_DIRECTORY *dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir->VirtualAddress || !dir->Size) return 0;
    const IMAGE_EXPORT_DIRECTORY *exp = (const IMAGE_EXPORT_DIRECTORY *)(base + dir->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + exp->AddressOfNames);
    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        const char *en = (const char *)(base + names[i]);
        if (strcmp(en, name) == 0) return 1;
    }
    return 0;
}

static void check_exports_list(const char *dll, const char *const *syms, size_t n)
{
    HMODULE h = LoadLibraryA(dll);
    CHECK(h != NULL, "LoadLibraryA(%s) failed err=%lu", dll, GetLastError());
    if (!h) return;
    for (size_t i = 0; i < n; i++) {
        void *p = (void *)GetProcAddress(h, syms[i]);
        int in_eat = pe_eat_has_export(h, syms[i]);
        CHECK(p != NULL && in_eat, "%s!%s missing (gpa=%p eat=%d)", dll, syms[i], p, in_eat);
    }
}

/* ---- 1. cfgmgr32.dll ---- */
typedef struct { GUID fmtid; ULONG pid; } DQ_PROPKEY;
typedef struct { DQ_PROPKEY Key; DWORD Store; const WCHAR *LocaleName; } DQ_COMPKEY;
typedef struct { DQ_COMPKEY CompKey; DWORD Type; ULONG BufferSize; void *Buffer; } DQ_PROPERTY;
typedef struct { DWORD Operator; DQ_PROPERTY Property; } DQ_FILTER;
typedef struct { DWORD ObjectType; const WCHAR *pszObjectId; ULONG cPropertyCount; const DQ_PROPERTY *pProperties; } DQ_OBJECT;
typedef struct {
    DWORD Action;
    union { DWORD State; DQ_OBJECT DeviceObject; } Data;
} DQ_ACTION_DATA;

typedef void (WINAPI *DQ_CB)(HANDLE, void *, const DQ_ACTION_DATA *);

struct dq_cb_state {
    HANDLE done_ev;
    LONG adds;
    LONG enum_completed;
    LONG saw_expected_id;
};

static void WINAPI test_dq_callback(HANDLE hq, void *ctx, const DQ_ACTION_DATA *data)
{
    struct dq_cb_state *st = (struct dq_cb_state *)ctx;
    (void)hq;
    if (!data) return;
    if (data->Action == 1 /* DevQueryResultAdd */) {
        InterlockedIncrement(&st->adds);
        if (data->Data.DeviceObject.pszObjectId &&
            wcsstr(data->Data.DeviceObject.pszObjectId, L"TT_TEST_OBJ_467")) {
            InterlockedExchange(&st->saw_expected_id, 1);
        }
    } else if (data->Action == 0 /* DevQueryResultStateChange */ && data->Data.State == 1 /* EnumCompleted */) {
        InterlockedExchange(&st->enum_completed, 1);
        SetEvent(st->done_ev);
    }
}

struct dq_async_close_state {
    HANDLE closed_ev;
    void (WINAPI *pCloseQ)(HANDLE);
    LONG enum_completed;
    LONG closed_count;
};

static void WINAPI test_dq_async_close_cb(HANDLE hq, void *ctx, const DQ_ACTION_DATA *data)
{
    struct dq_async_close_state *st = (struct dq_async_close_state *)ctx;
    if (!data) return;
    if (data->Action == 0 && data->Data.State == 1 /* EnumCompleted */) {
        InterlockedIncrement(&st->enum_completed);
        /* H1: Close with DevQueryFlagAsyncClose directly from inside EnumCompleted callback */
        st->pCloseQ(hq);
    } else if (data->Action == 0 && data->Data.State == 3 /* Closed */) {
        InterlockedIncrement(&st->closed_count);
        SetEvent(st->closed_ev);
    }
}

struct sw_cb_cap {
    WCHAR inst_id[256];
};

static void WINAPI test_sw_create_cb(HANDLE h, HRESULT hr, void *ctx, const WCHAR *id)
{
    struct sw_cb_cap *c = (struct sw_cb_cap *)ctx;
    (void)h; (void)hr;
    if (c && id) wcsncpy(c->inst_id, id, 255);
}

static void test_cfgmgr32(void)
{
    static const char *const syms[] = {
        "CMP_GetBlockedDriverInfo", "CMP_GetServerSideDeviceInstallFlags", "CMP_Init_Detection",
        "CMP_RegisterServiceNotification", "CMP_Register_Notification", "CMP_Report_LogOn",
        "CMP_WaitServicesAvailable",
        "CM_Add_Driver_PackageW", "CM_Add_Driver_Package_ExW", "CM_Apply_PowerScheme",
        "CM_Delete_Driver_PackageW", "CM_Delete_Driver_Package_ExW", "CM_Delete_PowerScheme",
        "CM_Duplicate_PowerScheme", "CM_Import_PowerScheme", "CM_Install_DevNodeW",
        "CM_Install_DevNode_ExW", "CM_MapCrToSpErr", "CM_Move_DevNode", "CM_Move_DevNode_Ex",
        "CM_Query_Remove_SubTree", "CM_Query_Remove_SubTree_Ex",
        "CM_Register_Device_InterfaceA", "CM_Register_Device_InterfaceW",
        "CM_Register_Device_Interface_ExA", "CM_Register_Device_Interface_ExW",
        "CM_Remove_SubTree", "CM_Remove_SubTree_Ex", "CM_Request_Eject_PC", "CM_Request_Eject_PC_Ex",
        "CM_RestoreAll_DefaultPowerSchemes", "CM_Restore_DefaultPowerScheme", "CM_Set_ActiveScheme",
        "CM_Set_Class_PropertyW", "CM_Set_Class_Property_ExW", "CM_Set_DevNode_PropertyW",
        "CM_Set_DevNode_Property_ExW", "CM_Set_Device_Interface_PropertyW",
        "CM_Set_Device_Interface_Property_ExW", "CM_Set_HW_Prof", "CM_Set_HW_Prof_Ex",
        "CM_Uninstall_DevNode", "CM_Uninstall_DevNode_Ex",
        "CM_Unregister_Device_InterfaceA", "CM_Unregister_Device_InterfaceW",
        "CM_Unregister_Device_Interface_ExA", "CM_Unregister_Device_Interface_ExW",
        "CM_Write_UserPowerKey",
        "DevCloseObjectQuery", "DevCreateObjectQuery", "DevCreateObjectQueryEx",
        "DevCreateObjectQueryFromId", "DevCreateObjectQueryFromIdEx",
        "DevCreateObjectQueryFromIds", "DevCreateObjectQueryFromIdsEx",
        "DevFindProperty", "DevFreeObjectProperties", "DevFreeObjects",
        "DevGetObjectProperties", "DevGetObjectPropertiesEx",
        "DevGetObjects", "DevGetObjectsEx", "DevSetObjectProperties",
        "SwDeviceClose", "SwDeviceCreate", "SwDeviceGetLifetime",
        "SwDeviceInterfacePropertySet", "SwDeviceInterfaceRegister",
        "SwDeviceInterfaceSetState", "SwDevicePropertySet",
        "SwDeviceSetLifetime", "SwMemFree"
    };
    check_exports_list("cfgmgr32.dll", syms, sizeof(syms) / sizeof(syms[0]));

    HMODULE h = LoadLibraryA("cfgmgr32.dll");
    if (!h) return;

    typedef DWORD (WINAPI *mapcr_t)(DWORD, DWORD);
    mapcr_t pMapCr = (mapcr_t)GetProcAddress(h, "CM_MapCrToSpErr");
    CHECK(pMapCr(0, 999) == ERROR_SUCCESS, "CM_MapCrToSpErr(CR_SUCCESS)");
    CHECK(pMapCr(0x1A, 999) == ERROR_INSUFFICIENT_BUFFER, "CM_MapCrToSpErr(CR_BUFFER_SMALL)");
    CHECK(pMapCr(0x999, 12345) == 12345, "CM_MapCrToSpErr default fallback");

    /* DevSetObjectProperties + DevGetObjectProperties + DevFindProperty + DevGetObjects + DevCreateObjectQuery */
    typedef HRESULT (WINAPI *setp_t)(DWORD, const WCHAR *, ULONG, const DQ_PROPERTY *);
    typedef HRESULT (WINAPI *getp_t)(DWORD, const WCHAR *, ULONG, ULONG, const DQ_COMPKEY *, ULONG *, const DQ_PROPERTY **);
    typedef void (WINAPI *freep_t)(ULONG, const DQ_PROPERTY *);
    typedef const DQ_PROPERTY *(WINAPI *findp_t)(const DQ_PROPKEY *, DWORD, const WCHAR *, ULONG, const DQ_PROPERTY *);
    typedef HRESULT (WINAPI *geto_t)(DWORD, ULONG, ULONG, const DQ_COMPKEY *, ULONG, const DQ_FILTER *, ULONG *, const DQ_OBJECT **);
    typedef void (WINAPI *freeo_t)(ULONG, const DQ_OBJECT *);
    typedef HRESULT (WINAPI *createq_t)(DWORD, ULONG, ULONG, const DQ_COMPKEY *, ULONG, const DQ_FILTER *, DQ_CB, void *, HANDLE *);
    typedef HRESULT (WINAPI *createqid_t)(DWORD, const WCHAR *, ULONG, ULONG, const DQ_COMPKEY *, ULONG, const DQ_FILTER *, DQ_CB, void *, HANDLE *);
    typedef void (WINAPI *closeq_t)(HANDLE);

    setp_t pSetP = (setp_t)GetProcAddress(h, "DevSetObjectProperties");
    getp_t pGetP = (getp_t)GetProcAddress(h, "DevGetObjectProperties");
    freep_t pFreeP = (freep_t)GetProcAddress(h, "DevFreeObjectProperties");
    findp_t pFindP = (findp_t)GetProcAddress(h, "DevFindProperty");
    geto_t pGetO = (geto_t)GetProcAddress(h, "DevGetObjects");
    freeo_t pFreeO = (freeo_t)GetProcAddress(h, "DevFreeObjects");
    createq_t pCreateQ = (createq_t)GetProcAddress(h, "DevCreateObjectQuery");
    createqid_t pCreateQId = (createqid_t)GetProcAddress(h, "DevCreateObjectQueryFromId");
    closeq_t pCloseQ = (closeq_t)GetProcAddress(h, "DevCloseObjectQuery");

    static const WCHAR obj_id[] = L"ROOT\\TT_TEST_OBJ_467\\0001";
    static const WCHAR val_str[] = L"TitaniaDev467";
    DQ_PROPKEY test_key = { { 0x12345678, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } }, 42 };
    DQ_PROPERTY prop = {};
    prop.CompKey.Key = test_key;
    prop.CompKey.Store = 0;
    prop.Type = 18; /* DEVPROP_TYPE_STRING */
    prop.BufferSize = sizeof(val_str);
    prop.Buffer = (void *)val_str;

    CHECK(pSetP(3, obj_id, 1, &prop) == S_OK, "DevSetObjectProperties");
    CHECK(pSetP(0, obj_id, 1, &prop) == E_INVALIDARG, "DevSetObjectProperties bad type");

    ULONG plen = 0;
    const DQ_PROPERTY *pout = NULL;
    CHECK(pGetP(3, obj_id, 2 /* AllProperties */, 0, NULL, &plen, &pout) == S_OK && plen >= 1 && pout != NULL,
          "DevGetObjectProperties hr/len=%lu", plen);
    const DQ_PROPERTY *found = pFindP(&test_key, 0, NULL, plen, pout);
    CHECK(found != NULL && found->Type == 18 && found->BufferSize == sizeof(val_str) &&
          wcscmp((const WCHAR *)found->Buffer, val_str) == 0, "DevFindProperty roundtrip");
    pFreeP(plen, pout);

    /* Filter evaluation with DevGetObjects */
    DQ_FILTER flt = {};
    flt.Operator = 0x00020002u; /* EQUALS | IGNORE_CASE */
    flt.Property = prop;
    ULONG olen = 0;
    const DQ_OBJECT *objs = NULL;
    CHECK(pGetO(3, 2, 0, NULL, 1, &flt, &olen, &objs) == S_OK && olen >= 1 && objs != NULL,
          "DevGetObjects filtered olen=%lu", olen);
    if (objs) pFreeO(olen, objs);

    /* Bad pointer / invalid arg check */
    CHECK(pGetO(3, 2, 1, NULL, 0, NULL, &olen, &objs) == E_INVALIDARG, "DevGetObjects mismatched props");

    /* H6: DevFindProperty i386 multiplication overflow guard */
    CHECK(pFindP(&test_key, 0, NULL, 0x06666667u, &prop) == NULL, "H6: DevFindProperty overflow count");

    /* M1: Typed little-endian numeric filter comparisons (UINT32 256 > 1, INT32 -5 < 1) */
    DQ_PROPKEY u32_key = { { 0x46701111, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } }, 10 };
    DQ_PROPKEY i32_key = { { 0x46701111, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } }, 11 };
    DWORD u32_256 = 256u, u32_1 = 1u;
    INT32 i32_neg5 = -5, i32_pos1 = 1;
    DQ_PROPERTY num_props[2] = {};
    num_props[0].CompKey.Key = u32_key; num_props[0].Type = 7 /* UINT32 */; num_props[0].BufferSize = 4; num_props[0].Buffer = &u32_256;
    num_props[1].CompKey.Key = i32_key; num_props[1].Type = 6 /* INT32 */;  num_props[1].BufferSize = 4; num_props[1].Buffer = &i32_neg5;
    CHECK(pSetP(3, obj_id, 2, num_props) == S_OK, "M1: DevSetObjectProperties numeric");

    /* M2: Logical AND_OPEN/AND_CLOSE with uninitialized/poison Property pointers */
    DQ_FILTER num_flts[4] = {};
    num_flts[0].Operator = 0x00100000u; /* AND_OPEN */
    num_flts[0].Property.CompKey.LocaleName = (const WCHAR *)(uintptr_t)0xDEAD;
    num_flts[0].Property.BufferSize = 99999;
    num_flts[0].Property.Buffer = (void *)(uintptr_t)0xBEEF;
    num_flts[1].Operator = 0x00000003u; /* GREATER_THAN */
    num_flts[1].Property.CompKey.Key = u32_key; num_flts[1].Property.Type = 7; num_flts[1].Property.BufferSize = 4; num_flts[1].Property.Buffer = &u32_1;
    num_flts[2].Operator = 0x00000004u; /* LESS_THAN */
    num_flts[2].Property.CompKey.Key = i32_key; num_flts[2].Property.Type = 6; num_flts[2].Property.BufferSize = 4; num_flts[2].Property.Buffer = &i32_pos1;
    num_flts[3].Operator = 0x00200000u; /* AND_CLOSE */
    num_flts[3].Property.Buffer = (void *)(uintptr_t)0xCAFE;
    num_flts[3].Property.BufferSize = 12345;
    olen = 0; objs = NULL;
    CHECK(pGetO(3, 2, 0, NULL, 4, num_flts, &olen, &objs) == S_OK && olen >= 1 && objs != NULL,
          "M1+M2: numeric compare + logical poison-field filter olen=%lu", olen);
    if (objs) {
        pFreeO(olen, objs);
        /* M3: double-free & forged pointer safety */
        pFreeO(olen, objs);
        pFreeO(999, (const DQ_OBJECT *)(uintptr_t)0x1234);
        pFreeP(999, (const DQ_PROPERTY *)(uintptr_t)0x1234);
    }

    /* Async DevCreateObjectQueryFromId + DevCloseObjectQuery */
    struct dq_cb_state st = {};
    st.done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hq = NULL;
    HRESULT hr = pCreateQId(3, obj_id, 2 /* AllProperties */, 0, NULL, 0, NULL, test_dq_callback, &st, &hq);
    CHECK(hr == S_OK && hq != NULL, "DevCreateObjectQueryFromId hr=0x%08lx", (unsigned long)hr);
    if (hq) {
        DWORD wr = WaitForSingleObject(st.done_ev, 5000);
        CHECK(wr == WAIT_OBJECT_0 && st.enum_completed == 1 && st.saw_expected_id == 1,
              "DevQuery callback wr=%lu done=%ld saw=%ld adds=%ld", wr, st.enum_completed, st.saw_expected_id, st.adds);
        pCloseQ(hq);
    }
    CloseHandle(st.done_ev);
    CHECK(pCreateQ(3, 0, 0, NULL, 0, NULL, NULL, NULL, &hq) == E_INVALIDARG, "DevCreateObjectQuery null cb");

    /* H1: DevQueryFlagAsyncClose (0x8) called directly from inside EnumCompleted must deliver Closed exactly once */
    struct dq_async_close_state ac = {};
    ac.closed_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ac.pCloseQ = pCloseQ;
    hq = NULL;
    hr = pCreateQId(3, obj_id, 2 | 8 /* AllProperties | AsyncClose */, 0, NULL, 0, NULL, test_dq_async_close_cb, &ac, &hq);
    CHECK(hr == S_OK && hq != NULL, "H1: DevCreateObjectQueryFromId AsyncClose hr=0x%08lx", (unsigned long)hr);
    if (hq) {
        DWORD wr = WaitForSingleObject(ac.closed_ev, 5000);
        CHECK(wr == WAIT_OBJECT_0 && ac.enum_completed == 1 && ac.closed_count == 1,
              "H1: AsyncClose from EnumCompleted wr=%lu enum=%ld closed=%ld", wr, ac.enum_completed, ac.closed_count);
    }
    CloseHandle(ac.closed_ev);

    /* L2: DevCreateObjectQueryFromId early invalid-id zeroes *devquery */
    hq = (HANDLE)(uintptr_t)0x1;
    CHECK(pCreateQId(3, NULL, 0, 0, NULL, 0, NULL, test_dq_callback, &st, &hq) == E_INVALIDARG && hq == NULL,
          "L2: DevCreateObjectQueryFromId null id zeroes out");

    /* SwDevice* lifecycle + M5 initial props & bad interface prop rollback */
    typedef HRESULT (WINAPI *sw_create_t)(const WCHAR *, const WCHAR *, const void *, ULONG, const DQ_PROPERTY *, void *, void *, HANDLE *);
    typedef void (WINAPI *sw_close_t)(HANDLE);
    typedef HRESULT (WINAPI *sw_getl_t)(HANDLE, DWORD *);
    typedef HRESULT (WINAPI *sw_setl_t)(HANDLE, DWORD);
    typedef HRESULT (WINAPI *sw_reg_t)(HANDLE, const GUID *, const WCHAR *, ULONG, const DQ_PROPERTY *, BOOL, WCHAR **);
    typedef void (WINAPI *sw_free_t)(void *);
    sw_create_t pSwCreate = (sw_create_t)GetProcAddress(h, "SwDeviceCreate");
    sw_close_t pSwClose = (sw_close_t)GetProcAddress(h, "SwDeviceClose");
    sw_getl_t pSwGetL = (sw_getl_t)GetProcAddress(h, "SwDeviceGetLifetime");
    sw_setl_t pSwSetL = (sw_setl_t)GetProcAddress(h, "SwDeviceSetLifetime");
    sw_reg_t pSwReg = (sw_reg_t)GetProcAddress(h, "SwDeviceInterfaceRegister");
    sw_free_t pSwFree = (sw_free_t)GetProcAddress(h, "SwMemFree");

    DWORD fake_ci = 64;
    HANDLE hsw = NULL;
    struct sw_cb_cap swcap = {};
    CHECK(pSwCreate(L"TTENUM", L"HTREE\\ROOT\\0", &fake_ci, 1, &prop, (void *)test_sw_create_cb, &swcap, &hsw) == S_OK && hsw != NULL, "SwDeviceCreate with initial prop");
    if (hsw) {
        ULONG swplen = 0; const DQ_PROPERTY *swpout = NULL;
        CHECK(swcap.inst_id[0] != 0 && pGetP(3, swcap.inst_id, 2, 0, NULL, &swplen, &swpout) == S_OK &&
              pFindP(&test_key, 0, NULL, swplen, swpout) != NULL, "M5: SwDeviceCreate stored initial prop");
        if (swpout) pFreeP(swplen, swpout);
        DWORD lt = 99;
        CHECK(pSwGetL(hsw, &lt) == S_OK && lt == 0, "SwDeviceGetLifetime default");
        CHECK(pSwSetL(hsw, 1) == S_OK && pSwGetL(hsw, &lt) == S_OK && lt == 1, "SwDeviceSetLifetime roundtrip");
        /* M5: Bad property pointer on SwDeviceInterfaceRegister must fail cleanly */
        DQ_PROPERTY bad_prop = prop;
        bad_prop.Buffer = (void *)(uintptr_t)0x1234;
        bad_prop.BufferSize = 16;
        WCHAR *bad_ifid = (WCHAR *)(uintptr_t)0x1;
        CHECK(pSwReg(hsw, &test_key.fmtid, L"badref", 1, &bad_prop, TRUE, &bad_ifid) == E_INVALIDARG && bad_ifid == NULL,
              "M5: SwDeviceInterfaceRegister rejects bad prop");
        WCHAR *ifid = NULL;
        CHECK(pSwReg(hsw, &test_key.fmtid, L"ref1", 0, NULL, TRUE, &ifid) == S_OK && ifid != NULL, "SwDeviceInterfaceRegister");
        if (ifid) pSwFree(ifid);
        pSwClose(hsw);
    }
}

/* ---- 2. coml2.dll ---- */
static void test_coml2(void)
{
    static const char *const syms[] = {
        "Coml2DllGetClassObject", "CreateILockBytesOnHGlobal", "FmtIdToPropStgName",
        "GetConvertStg", "GetHGlobalFromILockBytes", "PropStgNameToFmtId",
        "ReadClassStg", "ReadClassStm", "StgCreateDocfile",
        "StgCreateDocfileOnILockBytes", "StgCreatePropSetStg", "StgCreatePropStg",
        "StgCreateStorageEx", "StgIsStorageFile", "StgIsStorageILockBytes",
        "StgOpenPropStg", "StgOpenStorage", "StgOpenStorageEx",
        "StgOpenStorageOnILockBytes", "StgSetTimes", "WriteClassStg", "WriteClassStm"
    };
    check_exports_list("coml2.dll", syms, sizeof(syms) / sizeof(syms[0]));

    HMODULE h = LoadLibraryA("coml2.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *cr_lb_t)(HGLOBAL, BOOL, void **);
    typedef HRESULT (WINAPI *cr_doc_lb_t)(void *, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *is_lb_t)(void *);
    typedef HRESULT (WINAPI *gco_t)(const GUID *, const GUID *, void **);
    cr_lb_t pCrLb = (cr_lb_t)GetProcAddress(h, "CreateILockBytesOnHGlobal");
    cr_doc_lb_t pCrDocLb = (cr_doc_lb_t)GetProcAddress(h, "StgCreateDocfileOnILockBytes");
    is_lb_t pIsLb = (is_lb_t)GetProcAddress(h, "StgIsStorageILockBytes");
    gco_t pGco = (gco_t)GetProcAddress(h, "Coml2DllGetClassObject");

    void *lb = NULL, *stg = NULL;
    CHECK(pCrLb(NULL, TRUE, &lb) == S_OK && lb != NULL, "coml2!CreateILockBytesOnHGlobal");
    if (lb) {
        HRESULT hr = pCrDocLb(lb, 0x00001012u /* CREATE|READWRITE|SHARE_EXCLUSIVE */, 0, &stg);
        CHECK(hr == S_OK && stg != NULL, "coml2!StgCreateDocfileOnILockBytes hr=0x%08lx", (unsigned long)hr);
        CHECK(pIsLb(lb) == S_OK, "coml2!StgIsStorageILockBytes");
        if (stg) ((IUnknown *)stg)->lpVtbl->Release((IUnknown *)stg);
        ((IUnknown *)lb)->lpVtbl->Release((IUnknown *)lb);
    }
    void *dummy = (void *)0x1;
    CHECK(pGco(NULL, NULL, &dummy) == E_INVALIDARG && dummy == NULL, "Coml2DllGetClassObject null IIDs");
}

/* ---- 3. oleacc.dll ---- */
static void test_oleacc(void)
{
    static const char *const syms[] = {
        "AccessibleChildren", "AccessibleObjectFromEvent", "AccessibleObjectFromPoint",
        "AccessibleObjectFromWindow", "CreateStdAccessibleObject",
        "CreateStdAccessibleProxyA", "CreateStdAccessibleProxyW",
        "GetOleaccVersionInfo", "GetProcessHandleFromHwnd",
        "GetRoleTextA", "GetRoleTextW", "GetStateTextA", "GetStateTextW",
        "LresultFromObject", "ObjectFromLresult", "WindowFromAccessibleObject",
        "AccSetRunningUtilityState", "AccGetRunningUtilityState", "AccNotifyTouchInteraction"
    };
    check_exports_list("oleacc.dll", syms, sizeof(syms) / sizeof(syms[0]));

    HMODULE h = LoadLibraryA("oleacc.dll");
    if (!h) return;
    const GUID *iid_acc = (const GUID *)GetProcAddress(h, "IID_IAccessible");
    const GUID *iid_hdl = (const GUID *)GetProcAddress(h, "IID_IAccessibleHandler");
    const GUID *lib_acc = (const GUID *)GetProcAddress(h, "LIBID_Accessibility");
    static const GUID exp_acc = { 0x618736e0u, 0x3c3du, 0x11cfu, { 0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    static const GUID exp_hdl = { 0x03022430u, 0xabc4u, 0x11d0u, { 0xbd, 0xe2, 0x00, 0xaa, 0x00, 0x1a, 0x19, 0x53 } };
    static const GUID exp_lib = { 0x1ea4dbf0u, 0x3c3bu, 0x11cfu, { 0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    CHECK(iid_acc && memcmp(iid_acc, &exp_acc, sizeof(GUID)) == 0, "IID_IAccessible value");
    CHECK(iid_hdl && memcmp(iid_hdl, &exp_hdl, sizeof(GUID)) == 0, "IID_IAccessibleHandler value");
    CHECK(lib_acc && memcmp(lib_acc, &exp_lib, sizeof(GUID)) == 0, "LIBID_Accessibility value");

    HWND hwnd = CreateWindowExA(0, "STATIC", "acc467", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExA for oleacc");
    if (hwnd) {
        typedef HRESULT (WINAPI *proxy_w_t)(HWND, LPCWSTR, LONG, const GUID *, void **);
        typedef HRESULT (WINAPI *setu_t)(HWND, DWORD, DWORD);
        typedef HRESULT (WINAPI *getu_t)(HWND, DWORD, DWORD *);
        typedef HRESULT (WINAPI *touch_t)(HWND, HWND, POINT);
        proxy_w_t pProxyW = (proxy_w_t)GetProcAddress(h, "CreateStdAccessibleProxyW");
        setu_t pSetU = (setu_t)GetProcAddress(h, "AccSetRunningUtilityState");
        getu_t pGetU = (getu_t)GetProcAddress(h, "AccGetRunningUtilityState");
        touch_t pTouch = (touch_t)GetProcAddress(h, "AccNotifyTouchInteraction");
        void *obj = NULL;
        CHECK(pProxyW(hwnd, L"STATIC", -4 /* OBJID_CLIENT */, &exp_acc, &obj) == S_OK && obj != NULL, "CreateStdAccessibleProxyW");
        if (obj) ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);
        DWORD st = 0;
        CHECK(pSetU(hwnd, 3, 2) == S_OK && pGetU(hwnd, 3, &st) == S_OK && st == 2, "AccSet/GetRunningUtilityState");
        POINT pt = { 10, 20 };
        CHECK(pTouch(hwnd, hwnd, pt) == S_OK, "AccNotifyTouchInteraction");
        DestroyWindow(hwnd);
    }
}

/* ---- 4. mpr.dll ---- */
static int g_mpr_enum_hits = 0;
static BOOL WINAPI mpr_enum_cb(void *pce, DWORD param)
{
    if (pce && param == 0x467u) g_mpr_enum_hits++;
    return TRUE;
}

static void test_mpr(void)
{
    static const char *const syms[] = {
        "WNetEnumCachedPasswords", "WNetFMXEditPerm", "WNetFMXGetPermCaps", "WNetFMXGetPermHelp",
        "WNetFormatNetworkNameA", "WNetFormatNetworkNameW", "WNetGetCachedPassword",
        "WNetGetDirectoryTypeA", "WNetGetHomeDirectoryA", "WNetGetHomeDirectoryW",
        "WNetGetPropertyTextA", "WNetLogonNotify", "WNetPasswordChangeNotify",
        "WNetPropertyDialogA", "WNetRemoveCachedPassword", "WNetRestoreConnection"
    };
    check_exports_list("mpr.dll", syms, sizeof(syms) / sizeof(syms[0]));

    HMODULE h = LoadLibraryA("mpr.dll");
    if (!h) return;
    typedef DWORD (WINAPI *cache_t)(LPSTR, WORD, LPSTR, WORD, BYTE, WORD);
    typedef DWORD (WINAPI *getp_t)(LPSTR, WORD, LPSTR, WORD *, BYTE);
    typedef UINT (WINAPI *remp_t)(LPSTR, WORD, BYTE);
    typedef UINT (WINAPI *enump_t)(LPSTR, WORD, BYTE, BOOL (WINAPI *)(void *, DWORD), DWORD);
    typedef DWORD (WINAPI *fmtw_t)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *, DWORD, DWORD);
    cache_t pCache = (cache_t)GetProcAddress(h, "WNetCachePassword");
    getp_t pGet = (getp_t)GetProcAddress(h, "WNetGetCachedPassword");
    remp_t pRem = (remp_t)GetProcAddress(h, "WNetRemoveCachedPassword");
    enump_t pEnum = (enump_t)GetProcAddress(h, "WNetEnumCachedPasswords");
    fmtw_t pFmtW = (fmtw_t)GetProcAddress(h, "WNetFormatNetworkNameW");

    char res[] = "RES467", pw[] = "SEC467";
    CHECK(pCache(res, 6, pw, 6, 4, 0) == 0, "WNetCachePassword");
    char out[16] = {};
    WORD olen = 2;
    CHECK(pGet(res, 6, out, &olen, 4) == ERROR_MORE_DATA && olen == 6, "WNetGetCachedPassword size query");
    olen = sizeof(out);
    CHECK(pGet(res, 6, out, &olen, 4) == 0 && olen == 6 && memcmp(out, "SEC467", 6) == 0, "WNetGetCachedPassword read");
    g_mpr_enum_hits = 0;
    CHECK(pEnum("RES", 3, 4, mpr_enum_cb, 0x467u) == 0 && g_mpr_enum_hits >= 1, "WNetEnumCachedPasswords");
    CHECK(pRem(res, 6, 4) == 0, "WNetRemoveCachedPassword");
    olen = sizeof(out);
    CHECK(pGet(res, 6, out, &olen, 4) != 0, "WNetGetCachedPassword after remove");

    DWORD cch = 0;
    WCHAR fbuf[64] = {};
    CHECK(pFmtW(L"Microsoft Windows Network", L"\\\\srv\\share", NULL, &cch, 0, 0) == ERROR_MORE_DATA && cch == 12,
          "WNetFormatNetworkNameW size query cch=%lu", cch);
    CHECK(pFmtW(L"Microsoft Windows Network", L"\\\\srv\\share", fbuf, &cch, 0, 0) == 0 &&
          wcscmp(fbuf, L"\\\\srv\\share") == 0, "WNetFormatNetworkNameW copy");
}

/* ---- 5. dbgeng.dll ---- */
static void test_dbgeng(void)
{
    static const char *const syms[] = {
        "DebugConnect", "DebugConnectWide", "DebugCreate", "DebugCreateEx", "DebugExtensionInitialize"
    };
    check_exports_list("dbgeng.dll", syms, sizeof(syms) / sizeof(syms[0]));

    HMODULE h = LoadLibraryA("dbgeng.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *dcw_t)(LPCWSTR, const GUID *, void **);
    dcw_t pDcw = (dcw_t)GetProcAddress(h, "DebugConnectWide");
    GUID dummy = {};
    void *out = (void *)0x1;
    CHECK(pDcw(L"tcp:port=5005,server=127.0.0.1", &dummy, &out) == E_NOTIMPL && out == NULL, "DebugConnectWide");
    CHECK(pDcw(NULL, &dummy, &out) == E_INVALIDARG, "DebugConnectWide null options");
}

/* ---- 6. amsi.dll ---- */
static void test_amsi(void)
{
    static const char *const syms[] = {
        "AmsiCloseSession", "AmsiInitialize", "AmsiNotifyOperation", "AmsiOpenSession",
        "AmsiScanBuffer", "AmsiScanString", "AmsiUacInitialize", "AmsiUacScan",
        "AmsiUacUninitialize", "AmsiUninitialize"
    };
    check_exports_list("amsi.dll", syms, sizeof(syms) / sizeof(syms[0]));

    HMODULE h = LoadLibraryA("amsi.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *uac_init_t)(LPCWSTR, HANDLE *);
    typedef HRESULT (WINAPI *uac_scan_t)(HANDLE, const void *, DWORD *);
    typedef void (WINAPI *uac_uninit_t)(HANDLE);
    uac_init_t pInit = (uac_init_t)GetProcAddress(h, "AmsiUacInitialize");
    uac_scan_t pScan = (uac_scan_t)GetProcAddress(h, "AmsiUacScan");
    uac_uninit_t pUninit = (uac_uninit_t)GetProcAddress(h, "AmsiUacUninitialize");

    HANDLE ctx = NULL;
    CHECK(pInit(L"TestApp467", &ctx) == S_OK && ctx != NULL, "AmsiUacInitialize");
    if (ctx) {
        ULONG req[4] = { sizeof(req), 0, 0, 0 };
        DWORD res = 0xFFFF;
        CHECK(pScan(ctx, req, &res) == S_OK && res == 1 /* AMSI_RESULT_NOT_DETECTED */, "AmsiUacScan");
        CHECK(pScan(ctx, NULL, &res) == E_INVALIDARG, "AmsiUacScan null req");
        pUninit(ctx);
        CHECK(pScan(ctx, req, &res) == E_INVALIDARG, "AmsiUacScan after uninit");
    }
}

/* ---- 7. slc.dll & sppc.dll ---- */
static void test_slc_sppc(void)
{
    static const char *const slc_syms[] = {
        "SLGetInstalledSAMLicenseApplications", "SLGetSAMLicense", "SLInstallSAMLicense",
        "SLUninstallSAMLicense", "SLpAuthenticateGenuineTicketResponse",
        "SLpBeginGenuineTicketTransaction", "SLpCheckProductKey", "SLpGetGenuineBlob",
        "SLpGetGenuineLocal", "SLpGetLicenseAcquisitionInfo", "SLpGetMachineUGUID",
        "SLpVLActivateProduct"
    };
    static const char *const sppc_syms[] = {
        "SLpAuthenticateGenuineTicketResponse", "SLpBeginGenuineTicketTransaction",
        "SLpClearActivationInProgress", "SLpDepositDownlevelGenuineTicket",
        "SLpDepositTokenActivationResponse", "SLpGenerateTokenActivationChallenge",
        "SLpGetGenuineBlob", "SLpGetGenuineLocal", "SLpGetLicenseAcquisitionInfo",
        "SLpGetMSPidInformation", "SLpGetMachineUGUID", "SLpGetTokenActivationGrantInfo",
        "SLpIAActivateProduct", "SLpIsCurrentInstalledProductKeyDefaultKey",
        "SLpProcessVMPipeMessage", "SLpSetActivationInProgress",
        "SLpTriggerServiceWorker", "SLpVLActivateProduct"
    };
    check_exports_list("slc.dll", slc_syms, sizeof(slc_syms) / sizeof(slc_syms[0]));
    check_exports_list("sppc.dll", sppc_syms, sizeof(sppc_syms) / sizeof(sppc_syms[0]));

    HMODULE hslc = LoadLibraryA("slc.dll");
    HMODULE hsppc = LoadLibraryA("sppc.dll");
    if (!hslc || !hsppc) return;

    typedef HRESULT (WINAPI *inst_sam_t)(const GUID *, UINT, const BYTE *);
    typedef HRESULT (WINAPI *get_sam_t)(const GUID *, UINT *, BYTE **);
    typedef HRESULT (WINAPI *enum_sam_t)(UINT *, GUID **);
    typedef HRESULT (WINAPI *uninst_sam_t)(const GUID *);
    typedef HRESULT (WINAPI *uguid_t)(GUID *);
    typedef HRESULT (WINAPI *gen_loc_t)(const GUID *, DWORD *, void *);
    inst_sam_t pInst = (inst_sam_t)GetProcAddress(hslc, "SLInstallSAMLicense");
    get_sam_t pGet = (get_sam_t)GetProcAddress(hslc, "SLGetSAMLicense");
    enum_sam_t pEnum = (enum_sam_t)GetProcAddress(hslc, "SLGetInstalledSAMLicenseApplications");
    uninst_sam_t pUninst = (uninst_sam_t)GetProcAddress(hslc, "SLUninstallSAMLicense");
    uguid_t pUguid = (uguid_t)GetProcAddress(hslc, "SLpGetMachineUGUID");
    gen_loc_t pGenLoc = (gen_loc_t)GetProcAddress(hsppc, "SLpGetGenuineLocal");

    GUID sam_id = { 0x46700001u, 0x1111u, 0x2222u, { 1,2,3,4,5,6,7,8 } };
    const BYTE xml[] = "<SAMLicense>ok</SAMLicense>";
    CHECK(pInst(&sam_id, sizeof(xml), xml) == S_OK, "SLInstallSAMLicense");
    UINT cnt = 0; GUID *ids = NULL;
    CHECK(pEnum(&cnt, &ids) == S_OK && cnt >= 1 && ids != NULL, "SLGetInstalledSAMLicenseApplications");
    if (ids) LocalFree(ids);
    UINT cb = 0; BYTE *out = NULL;
    CHECK(pGet(&sam_id, &cb, &out) == S_OK && cb == sizeof(xml) && memcmp(out, xml, sizeof(xml)) == 0, "SLGetSAMLicense");
    if (out) LocalFree(out);
    CHECK(pUninst(&sam_id) == S_OK, "SLUninstallSAMLicense");

    GUID mg = {};
    CHECK(pUguid(&mg) == S_OK && (mg.Data1 != 0 || mg.Data2 != 0), "SLpGetMachineUGUID");
    static const GUID win_app = { 0x55c92734u, 0xd682u, 0x4d71u, { 0x98, 0x3e, 0xd6, 0xec, 0x3f, 0x16, 0x05, 0x9f } };
    DWORD gs = 99;
    CHECK(pGenLoc(&win_app, &gs, NULL) == S_OK && gs == 0 /* IS_GENUINE */, "SLpGetGenuineLocal");

    /* H2: SLpGetGenuineBlob with non-NULL unmapped pbChallenge and cbChallenge == 0 must not dereference pbChallenge */
    typedef HRESULT (WINAPI *gen_blob_t)(const GUID *, DWORD, const BYTE *, UINT, UINT *, BYTE **);
    gen_blob_t pGenBlob = (gen_blob_t)GetProcAddress(hslc, "SLpGetGenuineBlob");
    UINT bcb = 0; BYTE *bptr = NULL;
    CHECK(pGenBlob(&win_app, 0, (const BYTE *)(uintptr_t)0x1234, 0, &bcb, &bptr) == S_OK && bcb == 32 && bptr != NULL,
          "H2: SLpGetGenuineBlob cbChallenge==0 safe with bad pointer");
    if (bptr) LocalFree(bptr);
}

/* ---- 8. wintrust.dll ---- */
static void test_wintrust(void)
{
    static const char *const syms[] = {
        "CatalogCompactHashDatabase", "ComputeFirstPageHash", "ConfigCiFinalPolicy",
        "ConfigCiPackageFamilyNameCheck", "CryptSIPGetInfo", "CryptSIPGetRegWorkingFlags",
        "CryptSIPGetSealedDigest", "GetAuthenticodeSha256Hash", "MsCatConstructHashTag",
        "MsCatFreeHashTag", "SrpCheckSmartlockerEAandProcessToken", "TrustDecode",
        "TrustFindIssuerCertificate", "TrustFreeDecode", "TrustOpenStores",
        "WTGetBioSignatureInfo", "WTGetPluginSignatureInfo", "WTGetSignatureInfo",
        "WTHelperCertFindIssuerCertificate", "WTHelperCheckCertUsage", "WTHelperGetAgencyInfo",
        "WTHelperGetFileHash", "WTHelperIsChainedToMicrosoft",
        "WTHelperIsChainedToMicrosoftFromStateData", "WTHelperIsInRootStore",
        "WTHelperOpenKnownStores", "WTIsFirstConfigCiResultPreferred",
        "WTLogConfigCiScriptEvent", "WTLogConfigCiSignerEvent", "WTValidateBioSignaturePolicy",
        "WVTAsn1CatMemberInfo2Decode", "WVTAsn1CatMemberInfo2Encode",
        "WVTAsn1IntentToSealAttributeDecode", "WVTAsn1IntentToSealAttributeEncode",
        "WVTAsn1SealingSignatureAttributeDecode", "WVTAsn1SealingSignatureAttributeEncode",
        "WVTAsn1SealingTimestampAttributeDecode", "WVTAsn1SealingTimestampAttributeEncode",
        "WVTAsn1SpcMinimalCriteriaInfoDecode", "WVTAsn1SpcMinimalCriteriaInfoEncode",
        "WVTAsn1SpcSigInfoDecode", "WVTAsn1SpcSigInfoEncode",
        "WVTAsn1SpcSpAgencyInfoDecode", "WVTAsn1SpcSpAgencyInfoEncode",
        "WVTAsn1SpcStatementTypeDecode", "WVTAsn1SpcStatementTypeEncode"
    };
    check_exports_list("wintrust.dll", syms, sizeof(syms) / sizeof(syms[0]));

    HMODULE h = LoadLibraryA("wintrust.dll");
    if (!h) return;

    typedef BOOL (WINAPI *mktag_t)(DWORD, BYTE *, WCHAR **);
    typedef void (WINAPI *frtag_t)(WCHAR *);
    typedef BOOL (WINAPI *enc_t)(DWORD, const char *, const void *, BYTE *, DWORD *);
    typedef BOOL (WINAPI *dec_t)(DWORD, const char *, const BYTE *, DWORD, DWORD, void *, DWORD *);
    typedef BOOL (WINAPI *sipw_t)(DWORD *);
    typedef HRESULT (WINAPI *sigi_t)(LPCWSTR, HANDLE, DWORD, void *, void **, HANDLE *);
    typedef HRESULT (WINAPI *pref_t)(DWORD, DWORD, BOOL *);
    mktag_t pMkTag = (mktag_t)GetProcAddress(h, "MsCatConstructHashTag");
    frtag_t pFrTag = (frtag_t)GetProcAddress(h, "MsCatFreeHashTag");
    enc_t pEnc2 = (enc_t)GetProcAddress(h, "WVTAsn1CatMemberInfo2Encode");
    dec_t pDec2 = (dec_t)GetProcAddress(h, "WVTAsn1CatMemberInfo2Decode");
    sipw_t pSipW = (sipw_t)GetProcAddress(h, "CryptSIPGetRegWorkingFlags");
    sigi_t pSigI = (sigi_t)GetProcAddress(h, "WTGetSignatureInfo");
    pref_t pPref = (pref_t)GetProcAddress(h, "WTIsFirstConfigCiResultPreferred");

    BYTE dig[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    WCHAR *tag = NULL;
    CHECK(pMkTag(4, dig, &tag) && tag != NULL && wcscmp(tag, L"DEADBEEF") == 0, "MsCatConstructHashTag");
    if (tag) pFrTag(tag);

    struct { DWORD v1, v2; } cm2_in = { 1, 2 }, cm2_out = { 0, 0 };
    BYTE der[64] = {};
    DWORD dlen = sizeof(der);
    CHECK(pEnc2(1 /* X509_ASN_ENCODING */, NULL, &cm2_in, der, &dlen) && dlen > 0, "WVTAsn1CatMemberInfo2Encode");
    DWORD olen = sizeof(cm2_out);
    CHECK(pDec2(1, NULL, der, dlen, 0, &cm2_out, &olen) && cm2_out.v1 == 1 && cm2_out.v2 == 2, "WVTAsn1CatMemberInfo2Decode");

    /* M4: trailing element inside SEQUENCE must fail CatMemberInfo2Decode */
    BYTE bad_cm2[] = { 0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03 };
    olen = sizeof(cm2_out);
    CHECK(!pDec2(1, NULL, bad_cm2, sizeof(bad_cm2), 0, &cm2_out, &olen), "M4: CatMemberInfo2Decode rejects extra element");

    /* H5: WVTAsn1SpcStatementTypeEncode/Decode real DER OIDs */
    enc_t pEncSt = (enc_t)GetProcAddress(h, "WVTAsn1SpcStatementTypeEncode");
    dec_t pDecSt = (dec_t)GetProcAddress(h, "WVTAsn1SpcStatementTypeDecode");
    char *st_oids[1] = { "1.3.6.1.4.1.311.2.1.21" };
    struct { DWORD cKeyPurposeId; char **rgpszQuotedPurposeId; } st_in = { 1, st_oids };
    BYTE st_der[64] = {}; DWORD st_dlen = sizeof(st_der);
    CHECK(pEncSt(1, NULL, &st_in, st_der, &st_dlen) && st_dlen > 4 && st_der[0] == 0x30 && st_der[2] == 0x06 && st_der[4] == 0x2B,
          "H5: SpcStatementTypeEncode real DER OID (tag=0x%02x first=0x%02x)", st_der[2], st_der[4]);
    BYTE st_out_buf[128] = {}; DWORD st_olen = sizeof(st_out_buf);
    CHECK(pDecSt(1, NULL, st_der, st_dlen, 0, st_out_buf, &st_olen), "H5: SpcStatementTypeDecode");
    {
        struct { DWORD cKeyPurposeId; char **rgpszQuotedPurposeId; } *st_out = (void *)st_out_buf;
        CHECK(st_out->cKeyPurposeId == 1 && st_out->rgpszQuotedPurposeId &&
              strcmp(st_out->rgpszQuotedPurposeId[0], "1.3.6.1.4.1.311.2.1.21") == 0,
              "H5: SpcStatementTypeDecode OID roundtrip");
    }

    /* M4: SEALING_SIGNATURE_ATTRIBUTE & SEALING_TIMESTAMP_ATTRIBUTE roundtrip */
    enc_t pEncSealSig = (enc_t)GetProcAddress(h, "WVTAsn1SealingSignatureAttributeEncode");
    dec_t pDecSealSig = (dec_t)GetProcAddress(h, "WVTAsn1SealingSignatureAttributeDecode");
    enc_t pEncSealTs = (enc_t)GetProcAddress(h, "WVTAsn1SealingTimestampAttributeEncode");
    dec_t pDecSealTs = (dec_t)GetProcAddress(h, "WVTAsn1SealingTimestampAttributeDecode");
    typedef struct { DWORD cbData; BYTE *pbData; } TT_BLOB;
    typedef struct { ULONG version; ULONG signerIndex; struct { char *pszObjId; TT_BLOB Parameters; } signatureAlgorithm; TT_BLOB encryptedDigest; } TT_SEAL_SIG;
    typedef struct { ULONG version; ULONG signerIndex; TT_BLOB sealTimeStampToken; } TT_SEAL_TS;
    BYTE seal_dig[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
    TT_SEAL_SIG ssig_in = { 1, 2, { "1.2.840.113549.1.1.11", { 0, NULL } }, { 4, seal_dig } };
    BYTE ssig_der[128] = {}; DWORD ssig_dlen = sizeof(ssig_der);
    CHECK(pEncSealSig(1, NULL, &ssig_in, ssig_der, &ssig_dlen) && ssig_dlen > 8, "M4: SealingSignatureEncode");
    BYTE ssig_out_buf[256] = {}; DWORD ssig_olen = sizeof(ssig_out_buf);
    CHECK(pDecSealSig(1, NULL, ssig_der, ssig_dlen, 0, ssig_out_buf, &ssig_olen), "M4: SealingSignatureDecode");
    {
        TT_SEAL_SIG *so = (TT_SEAL_SIG *)ssig_out_buf;
        CHECK(so->version == 1 && so->signerIndex == 2 && so->signatureAlgorithm.pszObjId &&
              strcmp(so->signatureAlgorithm.pszObjId, "1.2.840.113549.1.1.11") == 0 &&
              so->encryptedDigest.cbData == 4 && memcmp(so->encryptedDigest.pbData, seal_dig, 4) == 0,
              "M4: SealingSignature roundtrip");
    }
    BYTE seal_tok[3] = { 0x11, 0x22, 0x33 };
    TT_SEAL_TS sts_in = { 1, 3, { 3, seal_tok } };
    BYTE sts_der[64] = {}; DWORD sts_dlen = sizeof(sts_der);
    CHECK(pEncSealTs(1, NULL, &sts_in, sts_der, &sts_dlen) && sts_dlen > 4, "M4: SealingTimestampEncode");
    BYTE sts_out_buf[128] = {}; DWORD sts_olen = sizeof(sts_out_buf);
    CHECK(pDecSealTs(1, NULL, sts_der, sts_dlen, 0, sts_out_buf, &sts_olen), "M4: SealingTimestampDecode");
    {
        TT_SEAL_TS *to = (TT_SEAL_TS *)sts_out_buf;
        CHECK(to->version == 1 && to->signerIndex == 3 && to->sealTimeStampToken.cbData == 3 &&
              memcmp(to->sealTimeStampToken.pbData, seal_tok, 3) == 0, "M4: SealingTimestamp roundtrip");
    }

    /* H6: TrustOpenStores i386 multiplication overflow check */
    typedef BOOL (WINAPI *open_st_t)(void *, DWORD *, void **, DWORD);
    open_st_t pOpenSt = (open_st_t)GetProcAddress(h, "TrustOpenStores");
    void *dummy_store_slot = NULL;
    DWORD huge_stores = 0x40000001u;
    CHECK(!pOpenSt(NULL, &huge_stores, &dummy_store_slot, 0), "H6: TrustOpenStores rejects wrapped store count");

    DWORD wf = 99;
    CHECK(pSipW(&wf) && wf == 0, "CryptSIPGetRegWorkingFlags");
    DWORD dummy_si = 32;
    CHECK(pSigI(L"C:\\nonexistent.exe", NULL, 0, &dummy_si, NULL, NULL) == (HRESULT)0x800B0100u, "WTGetSignatureInfo");
    BOOL pr = FALSE;
    CHECK(pPref(0, 1, &pr) == S_OK && pr == TRUE, "WTIsFirstConfigCiResultPreferred");
}

/* ---- 9. tdh.dll ---- */
static void test_tdh(void)
{
    static const char *const syms[] = {
        "TdhApplyPayloadFilter", "TdhCloseDecodingHandle", "TdhEnumerateManifestProviderEvents",
        "TdhEnumerateProviderFilters", "TdhEnumerateRemoteWBEMProviderFieldInformation",
        "TdhEnumerateRemoteWBEMProviders", "TdhGetAllEventsInformation", "TdhGetDecodingParameter",
        "TdhGetManifestEventInformation", "TdhGetPropertyOffsetAndSize", "TdhGetWppMessage",
        "TdhGetWppProperty", "TdhOpenDecodingHandle", "TdhQueryRemoteWBEMProviderFieldInformation",
        "TdhSetDecodingParameter", "TdhValidatePayloadFilter", "TdhpFindMatchClassFromWBEM",
        "TdhpGetBestTraceEventInfoWBEM", "TdhpGetEventMapInfoWBEM"
    };
    check_exports_list("tdh.dll", syms, sizeof(syms) / sizeof(syms[0]));

    HMODULE h = LoadLibraryA("tdh.dll");
    if (!h) return;
    typedef ULONG (WINAPI *open_t)(HANDLE *);
    typedef ULONG (WINAPI *close_t)(HANDLE);
    typedef ULONG (WINAPI *setp_t)(HANDLE, const void *);
    typedef ULONG (WINAPI *getp_t)(HANDLE, void *);
    open_t pOpen = (open_t)GetProcAddress(h, "TdhOpenDecodingHandle");
    close_t pClose = (close_t)GetProcAddress(h, "TdhCloseDecodingHandle");
    setp_t pSetP = (setp_t)GetProcAddress(h, "TdhSetDecodingParameter");
    getp_t pGetP = (getp_t)GetProcAddress(h, "TdhGetDecodingParameter");

    HANDLE dh = NULL;
    CHECK(pOpen(&dh) == ERROR_SUCCESS && dh != NULL, "TdhOpenDecodingHandle");
    if (dh) {
        struct { ULONGLONG val; DWORD type; DWORD sz; } p = { 8, 4 /* POINTERSIZE */, 8 }, q = { 0, 4, 0 };
        CHECK(pSetP(dh, &p) == ERROR_SUCCESS, "TdhSetDecodingParameter");
        CHECK(pGetP(dh, &q) == ERROR_SUCCESS && q.val == 8 && q.sz == 8, "TdhGetDecodingParameter");
        CHECK(pClose(dh) == ERROR_SUCCESS, "TdhCloseDecodingHandle");
        CHECK(pClose(dh) == ERROR_INVALID_HANDLE, "TdhCloseDecodingHandle double close");
    }
}

/* ---- 10. wevtapi.dll ---- */
static void test_wevtapi(void)
{
    static const char *const syms[] = {
        "EvtGetEventMetadataProperty", "EvtIntAssertConfig", "EvtIntCreateBinXMLFromCustomXML",
        "EvtIntCreateLocalLogfile", "EvtIntGetClassicLogDisplayName",
        "EvtIntRenderResourceEventTemplate", "EvtIntReportAuthzEventAndSourceAsync",
        "EvtIntReportEventAndSourceAsync", "EvtIntRetractConfig", "EvtIntSysprepCleanup",
        "EvtIntWriteXmlEventToLocalLogfile", "EvtNextEventMetadata",
        "EvtOpenEventMetadataEnum", "EvtSetObjectArrayProperty"
    };
    check_exports_list("wevtapi.dll", syms, sizeof(syms) / sizeof(syms[0]));

    HMODULE h = LoadLibraryA("wevtapi.dll");
    if (!h) return;
    typedef HANDLE (WINAPI *open_pm_t)(HANDLE, LPCWSTR, LPCWSTR, LCID, DWORD);
    typedef HANDLE (WINAPI *open_em_t)(HANDLE, DWORD);
    typedef HANDLE (WINAPI *next_em_t)(HANDLE, DWORD);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    typedef BOOL (WINAPI *disp_t)(HANDLE, LPCWSTR, DWORD, DWORD, DWORD, LPWSTR, DWORD *);
    typedef DWORD (WINAPI *sysprep_t)(void);
    open_pm_t pOpenPm = (open_pm_t)GetProcAddress(h, "EvtOpenPublisherMetadata");
    open_em_t pOpenEm = (open_em_t)GetProcAddress(h, "EvtOpenEventMetadataEnum");
    next_em_t pNextEm = (next_em_t)GetProcAddress(h, "EvtNextEventMetadata");
    close_t pClose = (close_t)GetProcAddress(h, "EvtClose");
    disp_t pDisp = (disp_t)GetProcAddress(h, "EvtIntGetClassicLogDisplayName");
    sysprep_t pSys = (sysprep_t)GetProcAddress(h, "EvtIntSysprepCleanup");

    HANDLE pm = pOpenPm(NULL, L"Microsoft-Windows-Eventlog", NULL, 0, 0);
    CHECK(pm != NULL, "EvtOpenPublisherMetadata");
    if (pm) {
        HANDLE em = pOpenEm(pm, 0);
        CHECK(em != NULL, "EvtOpenEventMetadataEnum");
        if (em) {
            SetLastError(0);
            CHECK(pNextEm(em, 0) == NULL && GetLastError() == ERROR_NO_MORE_ITEMS, "EvtNextEventMetadata empty");
            CHECK(pClose(em), "EvtClose metadata enum");
        }
        CHECK(pClose(pm), "EvtClose pub metadata");
    }
    DWORD used = 0;
    WCHAR dbuf[32] = {};
    CHECK(!pDisp(NULL, L"Application", 0, 0, 0, NULL, &used) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used == 12,
          "EvtIntGetClassicLogDisplayName size query");
    CHECK(pDisp(NULL, L"Application", 0, 0, 32, dbuf, &used) && wcscmp(dbuf, L"Application") == 0,
          "EvtIntGetClassicLogDisplayName copy");
    CHECK(pSys() == ERROR_SUCCESS, "EvtIntSysprepCleanup");
}

/* ---- 11. authz.dll ---- */
static void test_authz(void)
{
    static const char *const syms[] = {
        "AuthzAccessCheck", "AuthzAddSidsToContext", "AuthzCachedAccessCheck",
        "AuthzEnumerateSecurityEventSources", "AuthzEvaluateSacl", "AuthzFreeAuditEvent",
        "AuthzFreeContext", "AuthzFreeHandle", "AuthzFreeResourceManager",
        "AuthzGetInformationFromContext", "AuthzInitializeContextFromAuthzContext",
        "AuthzInitializeContextFromSid", "AuthzInitializeContextFromToken",
        "AuthzInitializeObjectAccessAuditEvent", "AuthzInitializeObjectAccessAuditEvent2",
        "AuthzInitializeResourceManager", "AuthzInstallSecurityEventSource",
        "AuthzOpenObjectAudit", "AuthzRegisterSecurityEventSource",
        "AuthzReportSecurityEvent", "AuthzReportSecurityEventFromParams",
        "AuthzUninstallSecurityEventSource", "AuthzUnregisterSecurityEventSource",
        "AuthziAllocateAuditParams", "AuthziCheckContextMembership",
        "AuthziFreeAuditEventType", "AuthziFreeAuditParams", "AuthziFreeAuditQueue",
        "AuthziGenerateAdminAlertAuditW", "AuthziInitializeAuditEvent",
        "AuthziInitializeAuditEventType", "AuthziInitializeAuditParams",
        "AuthziInitializeAuditParamsFromArray", "AuthziInitializeAuditParamsWithRM",
        "AuthziInitializeAuditQueue", "AuthziInitializeContextFromSid",
        "AuthziLogAuditEvent", "AuthziModifyAuditEvent", "AuthziModifyAuditEvent2",
        "AuthziModifyAuditEventType", "AuthziModifyAuditQueue", "AuthziSourceAudit"
    };
    check_exports_list("authz.dll", syms, sizeof(syms) / sizeof(syms[0]));

    HMODULE h = LoadLibraryA("authz.dll");
    if (!h) return;

    typedef BOOL (WINAPI *init_rm_t)(DWORD, void *, void *, void *, LPCWSTR, HANDLE *);
    typedef BOOL (WINAPI *free_rm_t)(HANDLE);
    typedef BOOL (WINAPI *init_sid_t)(DWORD, PSID, HANDLE, PLARGE_INTEGER, LUID, void *, HANDLE *);
    typedef BOOL (WINAPI *init_ctx_t)(DWORD, HANDLE, PLARGE_INTEGER, LUID, void *, HANDLE *);
    typedef BOOL (WINAPI *add_sids_t)(HANDLE, PSID_AND_ATTRIBUTES, DWORD, PSID_AND_ATTRIBUTES, DWORD, HANDLE *);
    typedef BOOL (WINAPI *get_info_t)(HANDLE, DWORD, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *free_ctx_t)(HANDLE);
    typedef BOOL (WINAPI *chk_mem_t)(HANDLE, PSID, DWORD, BOOL *);
    typedef BOOL (__cdecl *init_aud_t)(DWORD, HANDLE, LPWSTR, LPWSTR, LPWSTR, LPWSTR, HANDLE *, DWORD, ...);
    typedef BOOL (WINAPI *free_aud_t)(HANDLE);
    typedef BOOL (WINAPI *reg_src_t)(DWORD, LPCWSTR, HANDLE *);
    typedef BOOL (__cdecl *rep_evt_t)(DWORD, HANDLE, DWORD, PSID, DWORD, ...);
    typedef BOOL (WINAPI *unreg_src_t)(DWORD, HANDLE *);
    typedef BOOL (WINAPI *alloc_ap_t)(void **, USHORT);
    typedef BOOL (WINAPI *free_ap_t)(void *);

    init_rm_t pInitRM = (init_rm_t)GetProcAddress(h, "AuthzInitializeResourceManager");
    free_rm_t pFreeRM = (free_rm_t)GetProcAddress(h, "AuthzFreeResourceManager");
    init_sid_t pInitSid = (init_sid_t)GetProcAddress(h, "AuthzInitializeContextFromSid");
    init_ctx_t pInitCtx = (init_ctx_t)GetProcAddress(h, "AuthzInitializeContextFromAuthzContext");
    add_sids_t pAddSids = (add_sids_t)GetProcAddress(h, "AuthzAddSidsToContext");
    get_info_t pGetInfo = (get_info_t)GetProcAddress(h, "AuthzGetInformationFromContext");
    free_ctx_t pFreeCtx = (free_ctx_t)GetProcAddress(h, "AuthzFreeContext");
    chk_mem_t pChkMem = (chk_mem_t)GetProcAddress(h, "AuthziCheckContextMembership");
    init_aud_t pInitAud = (init_aud_t)GetProcAddress(h, "AuthzInitializeObjectAccessAuditEvent");
    free_aud_t pFreeAud = (free_aud_t)GetProcAddress(h, "AuthzFreeAuditEvent");
    reg_src_t pRegSrc = (reg_src_t)GetProcAddress(h, "AuthzRegisterSecurityEventSource");
    rep_evt_t pRepEvt = (rep_evt_t)GetProcAddress(h, "AuthzReportSecurityEvent");
    unreg_src_t pUnregSrc = (unreg_src_t)GetProcAddress(h, "AuthzUnregisterSecurityEventSource");
    alloc_ap_t pAllocAp = (alloc_ap_t)GetProcAddress(h, "AuthziAllocateAuditParams");
    free_ap_t pFreeAp = (free_ap_t)GetProcAddress(h, "AuthziFreeAuditParams");

    HANDLE rm = NULL;
    CHECK(pInitRM(1 /* NO_AUDIT */, NULL, NULL, NULL, L"RM467", &rm) && rm != NULL, "AuthzInitializeResourceManager");
    if (rm) {
        BYTE user_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }; /* S-1-5-18 */
        BYTE extra_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0 }; /* S-1-5-32 */
        LUID id1 = { 0x467, 0 };
        HANDLE ctx = NULL, ctx2 = NULL, ctx3 = NULL;
        CHECK(pInitSid(0, user_sid, rm, NULL, id1, NULL, &ctx) && ctx != NULL, "AuthzInitializeContextFromSid");
        if (ctx) {
            BYTE restr_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0 }; /* S-1-5-12 */
            SID_AND_ATTRIBUTES sa = { extra_sid, 4 /* SE_GROUP_ENABLED */ };
            SID_AND_ATTRIBUTES rsa = { restr_sid, 4 /* SE_GROUP_ENABLED */ };
            CHECK(pAddSids(ctx, &sa, 1, &rsa, 1, &ctx2) && ctx2 != NULL, "AuthzAddSidsToContext");
            if (ctx2) {
                BOOL member = FALSE;
                CHECK(pChkMem(ctx2, extra_sid, 0, &member) && member == TRUE, "AuthziCheckContextMembership");
                /* M6: RestrictedSids (class 3) tracked separately from GroupsSids (class 2) */
                DWORD rsz = 0; BYTE rbuf[128] = {};
                CHECK(pGetInfo(ctx2, 3 /* RestrictedSids */, sizeof(rbuf), &rsz, rbuf) && *(DWORD *)rbuf == 1,
                      "M6: AuthzContextInfoRestrictedSids count=%lu", *(DWORD *)rbuf);
                DWORD gsz = 0; BYTE gbuf[256] = {};
                CHECK(pGetInfo(ctx2, 2 /* GroupsSids */, sizeof(gbuf), &gsz, gbuf), "M6: AuthzContextInfoGroupsSids");
                {
                    TOKEN_GROUPS *tg = (TOKEN_GROUPS *)gbuf;
                    int has_restr_in_groups = 0;
                    for (DWORD gi = 0; gi < tg->GroupCount; gi++) {
                        if (EqualSid(tg->Groups[gi].Sid, restr_sid)) has_restr_in_groups = 1;
                    }
                    CHECK(has_restr_in_groups == 0, "M6: restricted SID not mixed into GroupsSids");
                }
                DWORD req_sz = 0;
                CHECK(!pGetInfo(ctx2, 1 /* UserSid */, 0, &req_sz, NULL) &&
                      GetLastError() == ERROR_INSUFFICIENT_BUFFER && req_sz >= sizeof(SID_AND_ATTRIBUTES) + 12,
                      "AuthzGetInformationFromContext size query");
                BYTE ibuf[128] = {};
                CHECK(pGetInfo(ctx2, 1, sizeof(ibuf), &req_sz, ibuf), "AuthzGetInformationFromContext UserSid");
                LUID id2 = { 0x468, 0 };
                CHECK(pInitCtx(0, ctx2, NULL, id2, NULL, &ctx3) && ctx3 != NULL, "AuthzInitializeContextFromAuthzContext");
                if (ctx3) {
                    LUID got_id = {};
                    CHECK(pGetInfo(ctx3, 7 /* Identifier */, sizeof(got_id), &req_sz, &got_id) && got_id.LowPart == 0x468,
                          "AuthzGetInformationFromContext Identifier");
                    pFreeCtx(ctx3);
                }
                pFreeCtx(ctx2);
            }
            pFreeCtx(ctx);
        }
        pFreeRM(rm);
    }

    HANDLE aud = NULL;
    CHECK(pInitAud(0, NULL, L"Op", L"Obj", L"Name", L"Info", &aud, 0) && aud != NULL, "AuthzInitializeObjectAccessAuditEvent");
    if (aud) CHECK(pFreeAud(aud), "AuthzFreeAuditEvent");

    HANDLE prov = NULL;
    CHECK(pRegSrc(0, L"Src467", &prov) && prov != NULL, "AuthzRegisterSecurityEventSource");
    if (prov) {
        CHECK(pRepEvt(0, prov, 100, NULL, 0), "AuthzReportSecurityEvent");
        CHECK(pUnregSrc(0, &prov) && prov == NULL, "AuthzUnregisterSecurityEventSource");
    }

    void *ap = NULL;
    CHECK(pAllocAp(&ap, 2) && ap != NULL, "AuthziAllocateAuditParams");
    if (ap) CHECK(pFreeAp(ap), "AuthziFreeAuditParams");

    /* H3 + H4: AUTHZ_SOURCE_SCHEMA_REGISTRATION stride (80B x64 / 40B i386) + case-insensitive Uninstall */
    typedef struct { WCHAR *szObjectTypeName; DWORD dwOffset; } TT_OBJ_TYPE_OFF;
    typedef struct {
        DWORD dwFlags;
        WCHAR *szEventSourceName;
        WCHAR *szEventMessageFile;
        WCHAR *szEventSourceXmlSchemaFile;
        WCHAR *szEventAccessStringsFile;
        WCHAR *szExecutableImagePath;
        void  *pProviderGuid;
        DWORD  dwObjectTypeNameCount;
        TT_OBJ_TYPE_OFF ObjectTypeNames[1];
    } TT_AUTHZ_SRC_REG;
    typedef BOOL (WINAPI *inst_src_t)(DWORD, TT_AUTHZ_SRC_REG *);
    typedef BOOL (WINAPI *uninst_src_t)(DWORD, LPCWSTR);
    typedef BOOL (WINAPI *enum_src_t)(DWORD, TT_AUTHZ_SRC_REG *, DWORD *, DWORD *);
    inst_src_t pInstSrc = (inst_src_t)GetProcAddress(h, "AuthzInstallSecurityEventSource");
    uninst_src_t pUninstSrc = (uninst_src_t)GetProcAddress(h, "AuthzUninstallSecurityEventSource");
    enum_src_t pEnumSrc = (enum_src_t)GetProcAddress(h, "AuthzEnumerateSecurityEventSources");
    TT_AUTHZ_SRC_REG reg1 = {}, reg2 = {};
    reg1.szEventSourceName = L"MyAppAuditOne";
    reg2.szEventSourceName = L"MyAppAuditTwo";
    CHECK(pInstSrc(0, &reg1) && pInstSrc(0, &reg2), "H3+H4: Install mixed-case event sources");
    DWORD scnt = 0, slen = 0;
    CHECK(!pEnumSrc(0, NULL, &scnt, &slen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && scnt >= 2 && slen >= 2 * sizeof(TT_AUTHZ_SRC_REG),
          "H3: EnumerateSecurityEventSources size query cnt=%lu len=%lu", scnt, slen);
    BYTE *ebuf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, slen);
    if (ebuf) {
        CHECK(pEnumSrc(0, (TT_AUTHZ_SRC_REG *)ebuf, &scnt, &slen) && scnt >= 2, "H3: EnumerateSecurityEventSources fill");
        TT_AUTHZ_SRC_REG *arr = (TT_AUTHZ_SRC_REG *)ebuf;
        int saw1 = 0, saw2 = 0;
        for (DWORD i = 0; i < scnt; i++) {
            if (arr[i].szEventSourceName && wcscmp(arr[i].szEventSourceName, L"MyAppAuditOne") == 0) saw1 = 1;
            if (arr[i].szEventSourceName && wcscmp(arr[i].szEventSourceName, L"MyAppAuditTwo") == 0) saw2 = 1;
        }
        CHECK(saw1 && saw2, "H3: EnumerateSecurityEventSources stride & strings intact (saw1=%d saw2=%d)", saw1, saw2);
        HeapFree(GetProcessHeap(), 0, ebuf);
    }
    CHECK(pUninstSrc(0, L"myappauditone") && pUninstSrc(0, L"MyAppAuditTwo"), "H4: case-insensitive UninstallSecurityEventSource");
}

int main(void)
{
    test_cfgmgr32();
    test_coml2();
    test_oleacc();
    test_mpr();
    test_dbgeng();
    test_amsi();
    test_slc_sppc();
    test_wintrust();
    test_tdh();
    test_wevtapi();
    test_authz();

    printf("eat_sparse_p0_467: pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("EAT_SPARSE_P0_467 OK\n");
        return 0;
    }
    return 1;
}

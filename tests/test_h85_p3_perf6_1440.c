/*
 * Focused dual-arch regression test for Hunt 85 P3 Perf6 high-volume SysvScoped{,Rd,Wr}Lock sweep:
 *   1. d3drm.dll (src/d3drm.cpp): Direct3DRMCreate, frames, names, AppData 0-spill fast path,
 *      lights, mesh builder Scale/Translate/GetBox, materials, Clone aggregation guard
 *   2. taskschd.dll (src/taskschd.cpp): ITaskService::Connect/NewTask, RegistrationInfo,
 *      Settings (Enabled/Compatibility), Triggers (Create/get_Type/Id/Clear), XmlText round-trip
 *   3. snmpapi/ndfapi/query/wsdapi (src/snmp_net_ext.cpp): SnmpUtilMem/Oid, SnmpSvcSetLog*,
 *      NdfCancelIncident 0-spill fast path, QueryAbortMerges/QueryForceMasterMerge ICF pair,
 *      WSDCreateDeviceHost2 0-spill fast path
 *   4. hnetcfg.dll (src/hnetcfg.cpp): INetFwRule (mutate/read<true> strings & 0-spill Enabled/Protocol),
 *      INetFwPolicy2 (Rules/Count/_NewEnum, DefaultInboundAction, FirewallEnabled)
 *   5. esent.dll (src/esent.cpp): JetCreateInstanceW/Init/Session/Database/Table/Column/Tx/Insert/Read/Term,
 *      JetOSSnapshotAbort/JetOSSnapshotEnd ICF pair, JetGetVersion 0-spill fast path
 *   6. p123_com_classes (src/p123_com_classes.cpp): SharedPropertyGroupManager, XMLDocument
 *   7. p4_com_classes (src/p4_com_classes.cpp): ISpVoice (Set/Get Rate/Volume/Priority/SyncSpeakTimeout)
 *   8. p2_web_mshtml_classes (src/p2_web_mshtml_classes.cpp): HTMLDocument (title, Doc3 GetIDsOfNames),
 *      PersistentZoneIdentifier (SetId/GetId/Remove), CDwnBindInfo (IPersist/IObjectWithSite QI thunks)
 *   9. p4_satellites (src/p4_satellites.cpp) & p3_nobuiltin_a (src/p3_nobuiltin_a.cpp):
 *      wnaspi32 RegisterWOWPost (CDECL 0-spill), ctl3d32 Ctl3dIsAutoSubclass, wdscore Wds*
 *  10. 4-thread concurrency smoke under SysvScoped{,Rd,Wr}Lock with x64 XMM6-15 canaries
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <d3drm.h>
#ifndef D3DCOLORVALUE_DEFINED
#define D3DCOLORVALUE_DEFINED
#endif
#include <mshtml.h>
#include <urlmon.h>
#include <taskschd.h>
#include <netfw.h>
#include <sapi.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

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
static __thread xmm128_t g_xmm_s[10];
#define XMM_GUARD_BEGIN() load_xmm_canary(g_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(g_xmm_s), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

/* Local GUIDs */
static const GUID MY_CLSID_NetFwRule = { 0x2c5bc43e, 0x3369, 0x4c33, { 0xab,0x0c,0xbe,0x94,0x69,0x67,0x7a,0xf4 } };
static const GUID MY_CLSID_NetFwPolicy2 = { 0xe2b3c97f, 0x6ae1, 0x41ac, { 0x81,0x7a,0xf6,0xf9,0x21,0x66,0xd7,0xdd } };
static const GUID MY_IID_INetFwRule = { 0xaf230d27, 0xbaba, 0x4e42, { 0xac,0xed,0xf5,0x24,0xf2,0x2c,0xfc,0xe2 } };
static const GUID MY_IID_INetFwPolicy2 = { 0x98325047, 0xc671, 0x4174, { 0x8d,0x81,0xde,0xfc,0xd3,0xf0,0x31,0x86 } };
static const GUID MY_CLSID_SharedPropertyGroupManager = { 0x2a005c11, 0xa5de, 0x11cf, { 0x9e,0x66,0x00,0xaa,0x00,0xa3,0xf4,0x64 } };
static const GUID MY_IID_ISharedPropertyGroupManager = { 0x2a005c0d, 0xa5de, 0x11cf, { 0x9e,0x66,0x00,0xaa,0x00,0xa3,0xf4,0x64 } };
static const GUID MY_CLSID_XMLDocument = { 0xcfc399af, 0xd876, 0x11d0, { 0x9c,0x10,0x00,0xc0,0x4f,0xc9,0x9c,0x8e } };
static const GUID MY_CLSID_HTMLDocument = { 0x25336920, 0x03f9, 0x11cf, { 0x8f,0xd0,0x00,0xaa,0x00,0x68,0x6f,0x13 } };
static const GUID MY_CLSID_PersistentZoneIdentifier = { 0x0968e258, 0x16c7, 0x4dba, { 0xaa,0x86,0x46,0x2d,0xd6,0x1e,0x31,0xa3 } };
static const GUID MY_CLSID_CDwnBindInfo = { 0x3050f3c2, 0x98b5, 0x11cf, { 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b } };
static const GUID MY_CLSID_SpVoice = { 0x96749377, 0x3391, 0x11d2, { 0x9e,0xe3,0x00,0xc0,0x4f,0x79,0x73,0x96 } };
static const GUID MY_IID_ISpVoice = { 0x6c44df74, 0x72b9, 0x4992, { 0xa1,0xec,0xef,0x99,0x6e,0x04,0x22,0xd4 } };

/* Minimal C vtables for SharedPropertyGroupManager/Group/Property */
typedef struct IShProp_C IShProp_C;
typedef struct IShPropGroup_C IShPropGroup_C;
typedef struct IShPropGroupMgr_C IShPropGroupMgr_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IShProp_C *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IShProp_C *);
    ULONG (WINAPI *Release)(IShProp_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IShProp_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IShProp_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IShProp_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IShProp_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Value)(IShProp_C *, VARIANT *);
    HRESULT (WINAPI *put_Value)(IShProp_C *, VARIANT);
} IShProp_Vtbl;
struct IShProp_C { const IShProp_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IShPropGroup_C *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IShPropGroup_C *);
    ULONG (WINAPI *Release)(IShPropGroup_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IShPropGroup_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IShPropGroup_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IShPropGroup_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IShPropGroup_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *CreatePropertyByPosition)(IShPropGroup_C *, int, VARIANT_BOOL *, IShProp_C **);
    HRESULT (WINAPI *get_PropertyByPosition)(IShPropGroup_C *, int, IShProp_C **);
    HRESULT (WINAPI *CreateProperty)(IShPropGroup_C *, BSTR, VARIANT_BOOL *, IShProp_C **);
    HRESULT (WINAPI *get_Property)(IShPropGroup_C *, BSTR, IShProp_C **);
} IShPropGroup_Vtbl;
struct IShPropGroup_C { const IShPropGroup_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IShPropGroupMgr_C *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IShPropGroupMgr_C *);
    ULONG (WINAPI *Release)(IShPropGroupMgr_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IShPropGroupMgr_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IShPropGroupMgr_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IShPropGroupMgr_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IShPropGroupMgr_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *CreatePropertyGroup)(IShPropGroupMgr_C *, BSTR, LONG *, LONG *, VARIANT_BOOL *, IShPropGroup_C **);
    HRESULT (WINAPI *get_Group)(IShPropGroupMgr_C *, BSTR, IShPropGroup_C **);
    HRESULT (WINAPI *get__NewEnum)(IShPropGroupMgr_C *, IUnknown **);
} IShPropGroupMgr_Vtbl;
struct IShPropGroupMgr_C { const IShPropGroupMgr_Vtbl *lpVtbl; };

/* ------------------------------------------------------------------ 1. d3drm.dll */
static void test_d3drm(void)
{
    HMODULE h = LoadLibraryA("d3drm.dll");
    CHECK(h != NULL, "LoadLibrary(d3drm.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_create_t)(IDirect3DRM **);
    fn_create_t pCreate = (fn_create_t)(void *)GetProcAddress(h, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate export");
    if (!pCreate) return;

    IDirect3DRM *rm = NULL;
    XMM_GUARD_BEGIN();
    HRESULT hr = pCreate(&rm);
    XMM_GUARD_END("Direct3DRMCreate");
    CHECK(hr == D3DRM_OK && rm != NULL, "Direct3DRMCreate hr=%#lx", (unsigned long)hr);
    if (!rm) return;

    IDirect3DRMFrame *scene = NULL, *child = NULL;
    XMM_GUARD_BEGIN();
    hr = IDirect3DRM_CreateFrame(rm, NULL, &scene);
    XMM_GUARD_END("CreateFrame(scene)");
    CHECK(hr == D3DRM_OK && scene != NULL, "CreateFrame(scene) hr=%#lx", (unsigned long)hr);

    if (scene) {
        XMM_GUARD_BEGIN();
        hr = IDirect3DRM_CreateFrame(rm, scene, &child);
        XMM_GUARD_END("CreateFrame(child)");
        CHECK(hr == D3DRM_OK && child != NULL, "CreateFrame(child) hr=%#lx", (unsigned long)hr);

        XMM_GUARD_BEGIN();
        hr = IDirect3DRMFrame_SetName(scene, "perf6_scene");
        XMM_GUARD_END("Frame::SetName");
        CHECK(hr == D3DRM_OK, "Frame::SetName hr=%#lx", (unsigned long)hr);

        char nbuf[64] = {0};
        DWORD nlen = sizeof(nbuf);
        XMM_GUARD_BEGIN();
        hr = IDirect3DRMFrame_GetName(scene, &nlen, nbuf);
        XMM_GUARD_END("Frame::GetName");
        CHECK(hr == D3DRM_OK && strcmp(nbuf, "perf6_scene") == 0, "Frame::GetName '%s'", nbuf);

        XMM_GUARD_BEGIN();
        hr = IDirect3DRMFrame_SetAppData(scene, 0x12345678u);
        DWORD ad = IDirect3DRMFrame_GetAppData(scene);
        XMM_GUARD_END("Frame::Set/GetAppData");
        CHECK(hr == D3DRM_OK && ad == 0x12345678u, "Frame::AppData %#lx", (unsigned long)ad);

        if (child) {
            IDirect3DRMFrame *par = NULL, *sc = NULL;
            XMM_GUARD_BEGIN();
            hr = IDirect3DRMFrame_GetParent(child, &par);
            XMM_GUARD_END("Frame::GetParent");
            CHECK(hr == D3DRM_OK && par != NULL, "Frame::GetParent hr=%#lx", (unsigned long)hr);
            if (par) IDirect3DRMFrame_Release(par);

            XMM_GUARD_BEGIN();
            hr = IDirect3DRMFrame_GetScene(child, &sc);
            XMM_GUARD_END("Frame::GetScene");
            CHECK(hr == D3DRM_OK && sc != NULL, "Frame::GetScene hr=%#lx", (unsigned long)hr);
            if (sc) IDirect3DRMFrame_Release(sc);
            IDirect3DRMFrame_Release(child);
        }

        IDirect3DRMLight *lt = NULL;
        XMM_GUARD_BEGIN();
        hr = IDirect3DRM_CreateLightRGB(rm, D3DRMLIGHT_DIRECTIONAL, 1.0f, 0.5f, 0.25f, &lt);
        XMM_GUARD_END("CreateLightRGB");
        CHECK(hr == D3DRM_OK && lt != NULL, "CreateLightRGB hr=%#lx", (unsigned long)hr);
        if (lt) {
            XMM_GUARD_BEGIN();
            hr = IDirect3DRMFrame_AddLight(scene, lt);
            HRESULT hr2 = IDirect3DRMFrame_DeleteLight(scene, lt);
            XMM_GUARD_END("Frame::Add/DeleteLight");
            CHECK(hr == D3DRM_OK && hr2 == D3DRM_OK, "Add/DeleteLight %#lx %#lx", (unsigned long)hr, (unsigned long)hr2);
            IDirect3DRMLight_Release(lt);
        }

        IDirect3DRMMeshBuilder *mb = NULL;
        XMM_GUARD_BEGIN();
        hr = IDirect3DRM_CreateMeshBuilder(rm, &mb);
        XMM_GUARD_END("CreateMeshBuilder");
        CHECK(hr == D3DRM_OK && mb != NULL, "CreateMeshBuilder hr=%#lx", (unsigned long)hr);
        if (mb) {
            IDirect3DRMMeshBuilder_AddVertex(mb, 1.0f, 2.0f, 3.0f);
            D3DRMBOX box;
            memset(&box, 0, sizeof(box));
            XMM_GUARD_BEGIN();
            hr = mb->lpVtbl->Scale(mb, 2.0f, 2.0f, 2.0f);
            HRESULT hr2 = mb->lpVtbl->Translate(mb, 1.0f, -1.0f, 0.5f);
            HRESULT hr3 = mb->lpVtbl->GetBox(mb, &box);
            XMM_GUARD_END("MeshBuilder::Scale/Translate/GetBox");
            CHECK(hr == D3DRM_OK && hr2 == D3DRM_OK && hr3 == D3DRM_OK, "MB ops %#lx %#lx %#lx", (unsigned long)hr, (unsigned long)hr2, (unsigned long)hr3);
            CHECK(fabsf(box.min.x - 3.0f) < 0.01f && fabsf(box.min.y - 3.0f) < 0.01f && fabsf(box.min.z - 6.5f) < 0.01f,
                  "MB box (%f,%f,%f)", box.min.x, box.min.y, box.min.z);
            IDirect3DRMMeshBuilder_Release(mb);
        }

        IDirect3DRMMaterial *mat = NULL;
        XMM_GUARD_BEGIN();
        hr = IDirect3DRM_CreateMaterial(rm, 4.0f, &mat);
        XMM_GUARD_END("CreateMaterial");
        CHECK(hr == D3DRM_OK && mat != NULL, "CreateMaterial hr=%#lx", (unsigned long)hr);
        if (mat) {
            void *bad_clone = NULL;
            XMM_GUARD_BEGIN();
            hr = IDirect3DRMMaterial_Clone(mat, (IUnknown *)mat, &IID_IUnknown, &bad_clone);
            XMM_GUARD_END("Material::Clone(noagg)");
            CHECK(hr == CLASS_E_NOAGGREGATION, "Material::Clone(outer) hr=%#lx", (unsigned long)hr);
            IDirect3DRMMaterial_Release(mat);
        }

        IDirect3DRMFrame_Release(scene);
    }
    IDirect3DRM_Release(rm);
}

/* ------------------------------------------------------------------ 2. taskschd.dll */
static void test_taskschd(void)
{
    ITaskService *svc = NULL;
    XMM_GUARD_BEGIN();
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    XMM_GUARD_END("CoCreateInstance(TaskScheduler)");
    CHECK(hr == S_OK && svc != NULL, "CoCreateInstance(TaskScheduler) hr=%#lx", (unsigned long)hr);
    if (!svc) return;

    VARIANT vnull;
    VariantInit(&vnull);
    XMM_GUARD_BEGIN();
    hr = ITaskService_Connect(svc, vnull, vnull, vnull, vnull);
    XMM_GUARD_END("ITaskService::Connect");
    CHECK(hr == S_OK, "ITaskService::Connect hr=%#lx", (unsigned long)hr);

    ITaskDefinition *def = NULL;
    XMM_GUARD_BEGIN();
    hr = ITaskService_NewTask(svc, 0, &def);
    XMM_GUARD_END("ITaskService::NewTask");
    CHECK(hr == S_OK && def != NULL, "ITaskService::NewTask hr=%#lx", (unsigned long)hr);

    if (def) {
        IRegistrationInfo *ri = NULL;
        XMM_GUARD_BEGIN();
        hr = ITaskDefinition_get_RegistrationInfo(def, &ri);
        XMM_GUARD_END("TaskDef::get_RegistrationInfo");
        CHECK(hr == S_OK && ri != NULL, "get_RegistrationInfo hr=%#lx", (unsigned long)hr);
        if (ri) {
            BSTR bdesc = SysAllocString(L"perf6 description");
            BSTR gout = NULL;
            XMM_GUARD_BEGIN();
            hr = IRegistrationInfo_put_Description(ri, bdesc);
            HRESULT hr2 = IRegistrationInfo_get_Description(ri, &gout);
            XMM_GUARD_END("RegInfo::put/get_Description");
            CHECK(hr == S_OK && hr2 == S_OK && gout && wcscmp(gout, L"perf6 description") == 0, "RegInfo desc");
            SysFreeString(bdesc);
            SysFreeString(gout);
            IRegistrationInfo_Release(ri);
        }

        ITaskSettings *st = NULL;
        XMM_GUARD_BEGIN();
        hr = ITaskDefinition_get_Settings(def, &st);
        XMM_GUARD_END("TaskDef::get_Settings");
        CHECK(hr == S_OK && st != NULL, "get_Settings hr=%#lx", (unsigned long)hr);
        if (st) {
            VARIANT_BOOL en = VARIANT_FALSE;
            TASK_COMPATIBILITY comp = TASK_COMPATIBILITY_AT;
            XMM_GUARD_BEGIN();
            hr = ITaskSettings_put_Enabled(st, VARIANT_TRUE);
            HRESULT hr2 = ITaskSettings_get_Enabled(st, &en);
            HRESULT hr3 = ITaskSettings_put_Compatibility(st, TASK_COMPATIBILITY_V2_1);
            HRESULT hr4 = ITaskSettings_get_Compatibility(st, &comp);
            XMM_GUARD_END("TaskSettings::Enabled/Compatibility");
            CHECK(hr == S_OK && hr2 == S_OK && en == VARIANT_TRUE, "Settings Enabled");
            CHECK(hr3 == S_OK && hr4 == S_OK && comp == TASK_COMPATIBILITY_V2_1, "Settings Compatibility=%d", (int)comp);
            ITaskSettings_Release(st);
        }

        ITriggerCollection *trigs = NULL;
        XMM_GUARD_BEGIN();
        hr = ITaskDefinition_get_Triggers(def, &trigs);
        XMM_GUARD_END("TaskDef::get_Triggers");
        CHECK(hr == S_OK && trigs != NULL, "get_Triggers hr=%#lx", (unsigned long)hr);
        if (trigs) {
            ITrigger *tr = NULL;
            XMM_GUARD_BEGIN();
            hr = ITriggerCollection_Create(trigs, TASK_TRIGGER_TIME, &tr);
            XMM_GUARD_END("TriggerCollection::Create");
            CHECK(hr == S_OK && tr != NULL, "TriggerCollection::Create hr=%#lx", (unsigned long)hr);
            if (tr) {
                TASK_TRIGGER_TYPE2 tt = TASK_TRIGGER_EVENT;
                BSTR bid = SysAllocString(L"trig_perf6");
                BSTR gid = NULL;
                XMM_GUARD_BEGIN();
                hr = ITrigger_get_Type(tr, &tt);
                HRESULT hr2 = ITrigger_put_Id(tr, bid);
                HRESULT hr3 = ITrigger_get_Id(tr, &gid);
                XMM_GUARD_END("Trigger::get_Type/put/get_Id");
                CHECK(hr == S_OK && tt == TASK_TRIGGER_TIME, "Trigger type=%d", (int)tt);
                CHECK(hr2 == S_OK && hr3 == S_OK && gid && wcscmp(gid, L"trig_perf6") == 0, "Trigger Id");
                SysFreeString(bid);
                SysFreeString(gid);
                ITrigger_Release(tr);
            }
            LONG cnt = -1;
            XMM_GUARD_BEGIN();
            hr = ITriggerCollection_get_Count(trigs, &cnt);
            HRESULT hr2 = ITriggerCollection_Clear(trigs);
            XMM_GUARD_END("TriggerCollection::get_Count/Clear");
            CHECK(hr == S_OK && cnt == 1 && hr2 == S_OK, "TriggerCollection count=%ld", (long)cnt);
            ITriggerCollection_Release(trigs);
        }

        BSTR xml = NULL;
        XMM_GUARD_BEGIN();
        hr = ITaskDefinition_get_XmlText(def, &xml);
        XMM_GUARD_END("TaskDef::get_XmlText");
        CHECK(hr == S_OK && xml != NULL && wcsstr(xml, L"perf6 description") != NULL, "TaskDef XmlText");
        SysFreeString(xml);
        ITaskDefinition_Release(def);
    }
    ITaskService_Release(svc);
}

/* ------------------------------------------------------------------ 3. snmp_net_ext */
#pragma pack(push, 4)
typedef struct { UINT idLength; UINT *ids; } MY_OID;
#pragma pack(pop)
static void test_snmp_net_ext(void)
{
    HMODULE hSnmp = LoadLibraryA("snmpapi.dll");
    CHECK(hSnmp != NULL, "LoadLibrary(snmpapi.dll)");
    if (hSnmp) {
        typedef void *(WINAPI *fn_alloc_t)(UINT);
        typedef void (WINAPI *fn_free_t)(void *);
        typedef INT (WINAPI *fn_oid_cpy_t)(MY_OID *, MY_OID *);
        typedef INT (WINAPI *fn_oid_cmp_t)(MY_OID *, MY_OID *);
        typedef void (WINAPI *fn_oid_free_t)(MY_OID *);
        typedef void (WINAPI *fn_log_t)(INT);
        fn_alloc_t pAlloc = (fn_alloc_t)(void *)GetProcAddress(hSnmp, "SnmpUtilMemAlloc");
        fn_free_t pFree = (fn_free_t)(void *)GetProcAddress(hSnmp, "SnmpUtilMemFree");
        fn_oid_cpy_t pCpy = (fn_oid_cpy_t)(void *)GetProcAddress(hSnmp, "SnmpUtilOidCpy");
        fn_oid_cmp_t pCmp = (fn_oid_cmp_t)(void *)GetProcAddress(hSnmp, "SnmpUtilOidCmp");
        fn_oid_free_t pOFree = (fn_oid_free_t)(void *)GetProcAddress(hSnmp, "SnmpUtilOidFree");
        fn_log_t pLogLvl = (fn_log_t)(void *)GetProcAddress(hSnmp, "SnmpSvcSetLogLevel");
        fn_log_t pLogType = (fn_log_t)(void *)GetProcAddress(hSnmp, "SnmpSvcSetLogType");
        CHECK(pAlloc && pFree && pCpy && pCmp && pOFree && pLogLvl && pLogType, "snmpapi exports");
        if (pAlloc && pFree && pCpy && pCmp && pOFree && pLogLvl && pLogType) {
            UINT raw_ids[4] = { 1, 3, 6, 1 };
            MY_OID src = { 4, raw_ids }, dst = { 0, NULL };
            XMM_GUARD_BEGIN();
            void *p = pAlloc(64);
            pFree(p);
            INT ok = pCpy(&dst, &src);
            INT cmp = pCmp(&dst, &src);
            pOFree(&dst);
            pLogLvl(0);
            pLogType(0);
            XMM_GUARD_END("snmpapi ops");
            CHECK(p != NULL && ok != 0 && cmp == 0, "snmpapi ok=%d cmp=%d", ok, cmp);
        }
    }

    HMODULE hNdf = LoadLibraryA("ndfapi.dll");
    CHECK(hNdf != NULL, "LoadLibrary(ndfapi.dll)");
    if (hNdf) {
        typedef HRESULT (WINAPI *fn_ndf_cancel_t)(HANDLE);
        fn_ndf_cancel_t pCancel = (fn_ndf_cancel_t)(void *)GetProcAddress(hNdf, "NdfCancelIncident");
        CHECK(pCancel != NULL, "NdfCancelIncident export");
        if (pCancel) {
            XMM_GUARD_BEGIN();
            HRESULT hr = pCancel(NULL);
            XMM_GUARD_END("NdfCancelIncident(NULL)");
            CHECK(hr == E_INVALIDARG, "NdfCancelIncident(NULL) hr=%#lx", (unsigned long)hr);
        }
    }

    HMODULE hQ = LoadLibraryA("query.dll");
    CHECK(hQ != NULL, "LoadLibrary(query.dll)");
    if (hQ) {
        typedef HRESULT (WINAPI *fn_qmerge_t)(const WCHAR *, const WCHAR *, DWORD, DWORD);
        fn_qmerge_t pAbort = (fn_qmerge_t)(void *)GetProcAddress(hQ, "_AbortMerges@16");
        fn_qmerge_t pForce = (fn_qmerge_t)(void *)GetProcAddress(hQ, "_ForceMasterMerge@16");
        CHECK(pAbort && pForce, "query.dll merge exports");
        if (pAbort && pForce) {
            XMM_GUARD_BEGIN();
            HRESULT hr1 = pAbort(NULL, L".", 0, 0);
            HRESULT hr2 = pForce(NULL, L".", 0, 0);
            XMM_GUARD_END("query Abort/ForceMasterMerge");
            CHECK(hr1 == E_INVALIDARG && hr2 == E_INVALIDARG, "query merge %#lx %#lx", (unsigned long)hr1, (unsigned long)hr2);
        }
    }

    HMODULE hWsd = LoadLibraryA("wsdapi.dll");
    CHECK(hWsd != NULL, "LoadLibrary(wsdapi.dll)");
    if (hWsd) {
        typedef HRESULT (WINAPI *fn_wsd2_t)(const WCHAR *, void *, void *, DWORD, void **);
        fn_wsd2_t pHost2 = (fn_wsd2_t)(void *)GetProcAddress(hWsd, "WSDCreateDeviceHost2");
        CHECK(pHost2 != NULL, "WSDCreateDeviceHost2 export");
        if (pHost2) {
            void *out = (void *)(uintptr_t)0xdeadbeef;
            XMM_GUARD_BEGIN();
            HRESULT hr = pHost2(L"urn:uuid:perf6", NULL, NULL, 1, &out);
            XMM_GUARD_END("WSDCreateDeviceHost2(bad cfg)");
            CHECK(hr == E_INVALIDARG && out == NULL, "WSDCreateDeviceHost2 hr=%#lx out=%p", (unsigned long)hr, out);
        }
    }
}

/* ------------------------------------------------------------------ 4. hnetcfg.dll */
static void test_hnetcfg(void)
{
    INetFwRule *rule = NULL;
    XMM_GUARD_BEGIN();
    HRESULT hr = CoCreateInstance(&MY_CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &MY_IID_INetFwRule, (void **)&rule);
    XMM_GUARD_END("CoCreateInstance(NetFwRule)");
    CHECK(hr == S_OK && rule != NULL, "CoCreateInstance(NetFwRule) hr=%#lx", (unsigned long)hr);
    if (rule) {
        BSTR bname = SysAllocString(L"Perf6Rule");
        BSTR gname = NULL;
        VARIANT_BOOL en = VARIANT_FALSE;
        LONG proto = 0;
        NET_FW_ACTION act = NET_FW_ACTION_BLOCK;
        XMM_GUARD_BEGIN();
        hr = INetFwRule_put_Name(rule, bname);
        HRESULT hr2 = INetFwRule_get_Name(rule, &gname);
        HRESULT hr3 = INetFwRule_put_Enabled(rule, VARIANT_TRUE);
        HRESULT hr4 = INetFwRule_get_Enabled(rule, &en);
        HRESULT hr5 = INetFwRule_put_Protocol(rule, 6);
        HRESULT hr6 = INetFwRule_get_Protocol(rule, &proto);
        HRESULT hr7 = INetFwRule_put_Action(rule, NET_FW_ACTION_ALLOW);
        HRESULT hr8 = INetFwRule_get_Action(rule, &act);
        XMM_GUARD_END("INetFwRule get/put ops");
        CHECK(hr == S_OK && hr2 == S_OK && gname && wcscmp(gname, L"Perf6Rule") == 0, "FwRule Name");
        CHECK(hr3 == S_OK && hr4 == S_OK && en == VARIANT_TRUE, "FwRule Enabled");
        CHECK(hr5 == S_OK && hr6 == S_OK && proto == 6, "FwRule Protocol=%ld", (long)proto);
        CHECK(hr7 == S_OK && hr8 == S_OK && act == NET_FW_ACTION_ALLOW, "FwRule Action=%d", (int)act);
        SysFreeString(bname);
        SysFreeString(gname);
        INetFwRule_Release(rule);
    }

    INetFwPolicy2 *pol = NULL;
    XMM_GUARD_BEGIN();
    hr = CoCreateInstance(&MY_CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &MY_IID_INetFwPolicy2, (void **)&pol);
    XMM_GUARD_END("CoCreateInstance(NetFwPolicy2)");
    CHECK(hr == S_OK && pol != NULL, "CoCreateInstance(NetFwPolicy2) hr=%#lx", (unsigned long)hr);
    if (pol) {
        INetFwRules *rules = NULL;
        XMM_GUARD_BEGIN();
        hr = INetFwPolicy2_get_Rules(pol, &rules);
        XMM_GUARD_END("FwPolicy2::get_Rules");
        CHECK(hr == S_OK && rules != NULL, "FwPolicy2::get_Rules hr=%#lx", (unsigned long)hr);
        if (rules) {
            LONG cnt = -1;
            IUnknown *enu = NULL;
            XMM_GUARD_BEGIN();
            hr = INetFwRules_get_Count(rules, &cnt);
            HRESULT hr2 = INetFwRules_get__NewEnum(rules, &enu);
            XMM_GUARD_END("FwRules::get_Count/_NewEnum");
            CHECK(hr == S_OK && cnt >= 0 && hr2 == S_OK && enu != NULL, "FwRules cnt=%ld", (long)cnt);
            if (enu) IUnknown_Release(enu);
            INetFwRules_Release(rules);
        }
        NET_FW_ACTION def_in = NET_FW_ACTION_MAX;
        XMM_GUARD_BEGIN();
        hr = INetFwPolicy2_get_DefaultInboundAction(pol, NET_FW_PROFILE2_PRIVATE, &def_in);
        XMM_GUARD_END("FwPolicy2::get_DefaultInboundAction");
        CHECK(hr == S_OK && (def_in == NET_FW_ACTION_BLOCK || def_in == NET_FW_ACTION_ALLOW), "DefaultInboundAction=%d", (int)def_in);
        INetFwPolicy2_Release(pol);
    }
}

/* ------------------------------------------------------------------ 5. esent.dll */
typedef struct {
    ULONG cbStruct, columnid, coltyp;
    USHORT wCountry, langid, cp, wCollate;
    ULONG cbMax, grbit;
} MY_JCOLDEF;

static void test_esent(void)
{
    HMODULE m = LoadLibraryA("esent.dll");
    CHECK(m != NULL, "LoadLibrary(esent.dll)");
    if (!m) return;

    typedef LONG (WINAPI *fn_ci_t)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *fn_init_t)(ULONG_PTR *);
    typedef LONG (WINAPI *fn_term_t)(ULONG_PTR);
    typedef LONG (WINAPI *fn_bs_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *fn_es_t)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_cdb_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *fn_cldb_t)(ULONG_PTR, ULONG, ULONG);
    typedef LONG (WINAPI *fn_ctbl_t)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *fn_acol_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, const MY_JCOLDEF *, const void *, ULONG, ULONG *);
    typedef LONG (WINAPI *fn_cltbl_t)(ULONG_PTR, ULONG_PTR);
    typedef LONG (WINAPI *fn_tx_t)(ULONG_PTR);
    typedef LONG (WINAPI *fn_com_t)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_prep_t)(ULONG_PTR, ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_setc_t)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const void *);
    typedef LONG (WINAPI *fn_upd_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *fn_mov_t)(ULONG_PTR, ULONG_PTR, LONG, ULONG);
    typedef LONG (WINAPI *fn_ret_t)(ULONG_PTR, ULONG_PTR, ULONG, void *, ULONG, ULONG *, ULONG, void *);
    typedef LONG (WINAPI *fn_ver_t)(ULONG_PTR, ULONG *);
    typedef LONG (WINAPI *fn_snap_t)(ULONG_PTR, ULONG);

    fn_ci_t pCI = (fn_ci_t)(void *)GetProcAddress(m, "JetCreateInstanceW");
    fn_init_t pInit = (fn_init_t)(void *)GetProcAddress(m, "JetInit");
    fn_term_t pTerm = (fn_term_t)(void *)GetProcAddress(m, "JetTerm");
    fn_bs_t pBS = (fn_bs_t)(void *)GetProcAddress(m, "JetBeginSessionW");
    fn_es_t pES = (fn_es_t)(void *)GetProcAddress(m, "JetEndSession");
    fn_cdb_t pCDB = (fn_cdb_t)(void *)GetProcAddress(m, "JetCreateDatabaseW");
    fn_cldb_t pClDB = (fn_cldb_t)(void *)GetProcAddress(m, "JetCloseDatabase");
    fn_ctbl_t pCTbl = (fn_ctbl_t)(void *)GetProcAddress(m, "JetCreateTableW");
    fn_acol_t pACol = (fn_acol_t)(void *)GetProcAddress(m, "JetAddColumnW");
    fn_cltbl_t pClTbl = (fn_cltbl_t)(void *)GetProcAddress(m, "JetCloseTable");
    fn_tx_t pTx = (fn_tx_t)(void *)GetProcAddress(m, "JetBeginTransaction");
    fn_com_t pCom = (fn_com_t)(void *)GetProcAddress(m, "JetCommitTransaction");
    fn_prep_t pPrep = (fn_prep_t)(void *)GetProcAddress(m, "JetPrepareUpdate");
    fn_setc_t pSetC = (fn_setc_t)(void *)GetProcAddress(m, "JetSetColumn");
    fn_upd_t pUpd = (fn_upd_t)(void *)GetProcAddress(m, "JetUpdate");
    fn_mov_t pMov = (fn_mov_t)(void *)GetProcAddress(m, "JetMove");
    fn_ret_t pRet = (fn_ret_t)(void *)GetProcAddress(m, "JetRetrieveColumn");
    fn_ver_t pVer = (fn_ver_t)(void *)GetProcAddress(m, "JetGetVersion");
    fn_snap_t pSnapAbort = (fn_snap_t)(void *)GetProcAddress(m, "JetOSSnapshotAbort");
    fn_snap_t pSnapEnd = (fn_snap_t)(void *)GetProcAddress(m, "JetOSSnapshotEnd");
    CHECK(pCI && pInit && pTerm && pBS && pES && pCDB && pClDB && pCTbl && pACol && pClTbl &&
          pTx && pCom && pPrep && pSetC && pUpd && pMov && pRet && pVer && pSnapAbort && pSnapEnd, "esent exports");
    if (!pCI || !pInit || !pTerm || !pBS || !pES || !pCDB || !pClDB || !pCTbl || !pACol ||
        !pClTbl || !pTx || !pCom || !pPrep || !pSetC || !pUpd || !pMov || !pRet || !pVer ||
        !pSnapAbort || !pSnapEnd) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], db[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%stt_perf6_ese_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    wsprintfW(db, L"%s\\p6.edb", dir);

    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0, colid = 0, ver = 0;
    XMM_GUARD_BEGIN();
    LONG e1 = pCI(&inst, L"perf6_ese");
    LONG e2 = pInit(&inst);
    LONG e3 = pBS(inst, &ses, NULL, NULL);
    LONG e4 = pVer(ses, &ver);
    LONG e5 = pSnapAbort(0xdeadbeefu, 0);
    LONG e6 = pSnapEnd(0xdeadbeefu, 0);
    XMM_GUARD_END("esent init/ver/snapshot");
    CHECK(e1 == 0 && e2 == 0 && e3 == 0 && e4 == 0 && ver != 0, "esent init %ld %ld %ld %ld ver=%lu", e1, e2, e3, e4, (unsigned long)ver);
    CHECK(e5 != 0 && e5 == e6, "esent snapshot abort/end parity %ld vs %ld", e5, e6);

    if (e3 == 0) {
        MY_JCOLDEF cd;
        memset(&cd, 0, sizeof(cd));
        cd.cbStruct = sizeof(cd);
        cd.coltyp = 4; /* JET_coltypLong */
        cd.cbMax = 4;
        DWORD val_in = 0x55aa1234u, val_out = 0;
        ULONG actual = 0;
        XMM_GUARD_BEGIN();
        LONG r1 = pCDB(ses, db, NULL, &dbid, 0);
        LONG r2 = (r1 == 0) ? pCTbl(ses, dbid, L"t1", 1, 100, &tbl) : r1;
        LONG r3 = (r2 == 0) ? pACol(ses, tbl, L"c1", &cd, NULL, 0, &colid) : r2;
        LONG r4 = (r3 == 0) ? pTx(ses) : r3;
        LONG r5 = (r4 == 0) ? pPrep(ses, tbl, 0) : r4;
        LONG r6 = (r5 == 0) ? pSetC(ses, tbl, colid, &val_in, sizeof(val_in), 0, NULL) : r5;
        LONG r7 = (r6 == 0) ? pUpd(ses, tbl, NULL, 0, NULL) : r6;
        LONG r8 = (r7 == 0) ? pCom(ses, 0) : r7;
        LONG r9 = (r8 == 0) ? pMov(ses, tbl, -2147483647 - 1 /* JET_MoveFirst */, 0) : r8;
        LONG r10 = (r9 == 0) ? pRet(ses, tbl, colid, &val_out, sizeof(val_out), &actual, 0, NULL) : r9;
        XMM_GUARD_END("esent db/tbl/tx/read");
        CHECK(r1 == 0 && r2 == 0 && r3 == 0 && r8 == 0 && r9 == 0 && r10 == 0 &&
              actual == 4 && val_out == val_in,
              "esent roundtrip %ld/%ld/%ld/%ld/%ld/%ld val=%#lx", r1, r2, r3, r8, r9, r10, (unsigned long)val_out);
        if (tbl) pClTbl(ses, tbl);
        if (dbid) pClDB(ses, dbid, 0);
        pES(ses, 0);
    }
    if (inst) pTerm(inst);
    DeleteFileW(db);
    RemoveDirectoryW(dir);
}

/* ------------------------------------------------------------------ 6. p123_com_classes */
static void test_p123_com(void)
{
    IShPropGroupMgr_C *mgr = NULL;
    XMM_GUARD_BEGIN();
    HRESULT hr = CoCreateInstance(&MY_CLSID_SharedPropertyGroupManager, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_ISharedPropertyGroupManager, (void **)&mgr);
    XMM_GUARD_END("CoCreateInstance(SharedPropertyGroupManager)");
    CHECK(hr == S_OK && mgr != NULL, "SharedPropertyGroupManager hr=%#lx", (unsigned long)hr);
    if (mgr) {
        BSTR gname = SysAllocString(L"perf6_grp");
        BSTR pname = SysAllocString(L"perf6_prop");
        LONG iso = 0, rel = 0;
        VARIANT_BOOL existed = VARIANT_TRUE;
        IShPropGroup_C *grp = NULL;
        XMM_GUARD_BEGIN();
        hr = mgr->lpVtbl->CreatePropertyGroup(mgr, gname, &iso, &rel, &existed, &grp);
        XMM_GUARD_END("CreatePropertyGroup");
        CHECK(hr == S_OK && grp != NULL, "CreatePropertyGroup hr=%#lx", (unsigned long)hr);
        if (grp) {
            IShProp_C *prop = NULL;
            VARIANT_BOOL pex = VARIANT_TRUE;
            XMM_GUARD_BEGIN();
            hr = grp->lpVtbl->CreateProperty(grp, pname, &pex, &prop);
            XMM_GUARD_END("CreateProperty");
            CHECK(hr == S_OK && prop != NULL, "CreateProperty hr=%#lx", (unsigned long)hr);
            if (prop) {
                VARIANT vin, vout;
                VariantInit(&vin); VariantInit(&vout);
                vin.vt = VT_I4; vin.lVal = 4242;
                XMM_GUARD_BEGIN();
                hr = prop->lpVtbl->put_Value(prop, vin);
                HRESULT hr2 = prop->lpVtbl->get_Value(prop, &vout);
                XMM_GUARD_END("SharedProperty put/get_Value");
                CHECK(hr == S_OK && hr2 == S_OK && vout.vt == VT_I4 && vout.lVal == 4242, "SharedProp val=%ld", (long)vout.lVal);
                VariantClear(&vout);
                prop->lpVtbl->Release(prop);
            }
            grp->lpVtbl->Release(grp);
        }
        SysFreeString(gname);
        SysFreeString(pname);
        mgr->lpVtbl->Release(mgr);
    }

    IUnknown *xdoc = NULL;
    XMM_GUARD_BEGIN();
    hr = CoCreateInstance(&MY_CLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&xdoc);
    XMM_GUARD_END("CoCreateInstance(XMLDocument)");
    CHECK(hr == S_OK && xdoc != NULL, "XMLDocument hr=%#lx", (unsigned long)hr);
    if (xdoc) IUnknown_Release(xdoc);
}

/* ------------------------------------------------------------------ 7. p4_com_classes */
static void test_p4_com(void)
{
    ISpVoice *voice = NULL;
    XMM_GUARD_BEGIN();
    HRESULT hr = CoCreateInstance(&MY_CLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISpVoice, (void **)&voice);
    XMM_GUARD_END("CoCreateInstance(SpVoice)");
    CHECK(hr == S_OK && voice != NULL, "CoCreateInstance(SpVoice) hr=%#lx", (unsigned long)hr);
    if (voice) {
        LONG rate = 0;
        USHORT vol = 0;
        SPVPRIORITY prio = SPVPRI_NORMAL;
        ULONG tmo = 0;
        XMM_GUARD_BEGIN();
        hr = ISpVoice_SetRate(voice, 3);
        HRESULT hr2 = ISpVoice_GetRate(voice, &rate);
        HRESULT hr3 = ISpVoice_SetVolume(voice, 77);
        HRESULT hr4 = ISpVoice_GetVolume(voice, &vol);
        HRESULT hr5 = ISpVoice_SetPriority(voice, SPVPRI_ALERT);
        HRESULT hr6 = ISpVoice_GetPriority(voice, &prio);
        HRESULT hr7 = ISpVoice_SetSyncSpeakTimeout(voice, 2500);
        HRESULT hr8 = ISpVoice_GetSyncSpeakTimeout(voice, &tmo);
        XMM_GUARD_END("ISpVoice getters/setters");
        CHECK(hr == S_OK && hr2 == S_OK && rate == 3, "SpVoice rate=%ld", (long)rate);
        CHECK(hr3 == S_OK && hr4 == S_OK && vol == 77, "SpVoice vol=%u", (unsigned)vol);
        CHECK(hr5 == S_OK && hr6 == S_OK && prio == SPVPRI_ALERT, "SpVoice prio=%d", (int)prio);
        CHECK(hr7 == S_OK && hr8 == S_OK && tmo == 2500, "SpVoice tmo=%lu", (unsigned long)tmo);
        ISpVoice_Release(voice);
    }
}

/* ------------------------------------------------------------------ 8. p2_web_mshtml_classes */
static void test_p2_web_mshtml(void)
{
    IHTMLDocument2 *doc2 = NULL;
    XMM_GUARD_BEGIN();
    HRESULT hr = CoCreateInstance(&MY_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc2);
    XMM_GUARD_END("CoCreateInstance(HTMLDocument)");
    CHECK(hr == S_OK && doc2 != NULL, "HTMLDocument hr=%#lx", (unsigned long)hr);
    if (doc2) {
        BSTR bt = SysAllocString(L"Perf6 Title");
        BSTR gt = NULL;
        XMM_GUARD_BEGIN();
        hr = IHTMLDocument2_put_title(doc2, bt);
        HRESULT hr2 = IHTMLDocument2_get_title(doc2, &gt);
        XMM_GUARD_END("HTMLDocument::put/get_title");
        CHECK(hr == S_OK && hr2 == S_OK && gt && wcscmp(gt, L"Perf6 Title") == 0, "HTMLDocument title");
        SysFreeString(bt);
        SysFreeString(gt);

        IHTMLDocument3 *doc3 = NULL;
        XMM_GUARD_BEGIN();
        hr = IHTMLDocument2_QueryInterface(doc2, &IID_IHTMLDocument3, (void **)&doc3);
        XMM_GUARD_END("HTMLDocument::QI(Doc3)");
        CHECK(hr == S_OK && doc3 != NULL, "QI(IHTMLDocument3) hr=%#lx", (unsigned long)hr);
        if (doc3) {
            LPOLESTR nm = (LPOLESTR)L"title";
            DISPID did = -1;
            static const GUID kNullGuid = { 0 };
            XMM_GUARD_BEGIN();
            hr = IHTMLDocument3_GetIDsOfNames(doc3, &kNullGuid, &nm, 1, LOCALE_USER_DEFAULT, &did);
            XMM_GUARD_END("Doc3Sub::GetIDsOfNames");
            CHECK(hr == S_OK || hr == DISP_E_UNKNOWNNAME, "Doc3Sub::GetIDsOfNames hr=%#lx", (unsigned long)hr);
            IHTMLDocument3_Release(doc3);
        }
        IHTMLDocument2_Release(doc2);
    }

    IZoneIdentifier *zi = NULL;
    XMM_GUARD_BEGIN();
    hr = CoCreateInstance(&MY_CLSID_PersistentZoneIdentifier, NULL, CLSCTX_INPROC_SERVER, &IID_IZoneIdentifier, (void **)&zi);
    XMM_GUARD_END("CoCreateInstance(PersistentZoneIdentifier)");
    CHECK(hr == S_OK && zi != NULL, "PersistentZoneIdentifier hr=%#lx", (unsigned long)hr);
    if (zi) {
        DWORD id = 0;
        XMM_GUARD_BEGIN();
        hr = IZoneIdentifier_SetId(zi, URLZONE_INTERNET);
        HRESULT hr2 = IZoneIdentifier_GetId(zi, &id);
        HRESULT hr3 = IZoneIdentifier_Remove(zi);
        XMM_GUARD_END("IZoneIdentifier Set/Get/Remove");
        CHECK(hr == S_OK && hr2 == S_OK && id == URLZONE_INTERNET && hr3 == S_OK, "ZoneId=%lu", (unsigned long)id);
        IZoneIdentifier_Release(zi);
    }

    IInternetBindInfo *bi = NULL;
    XMM_GUARD_BEGIN();
    hr = CoCreateInstance(&MY_CLSID_CDwnBindInfo, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetBindInfo, (void **)&bi);
    XMM_GUARD_END("CoCreateInstance(CDwnBindInfo)");
    CHECK(hr == S_OK && bi != NULL, "CDwnBindInfo hr=%#lx", (unsigned long)hr);
    if (bi) {
        IPersist *per = NULL;
        IObjectWithSite *ows = NULL;
        IUnknown *back = NULL;
        XMM_GUARD_BEGIN();
        hr = IInternetBindInfo_QueryInterface(bi, &IID_IPersist, (void **)&per);
        HRESULT hr2 = per ? IPersist_QueryInterface(per, &IID_IObjectWithSite, (void **)&ows) : E_FAIL;
        HRESULT hr3 = ows ? IObjectWithSite_QueryInterface(ows, &IID_IUnknown, (void **)&back) : E_FAIL;
        XMM_GUARD_END("CDwnBindInfo SiteSub/PersistSub QI thunks");
        CHECK(hr == S_OK && hr2 == S_OK && hr3 == S_OK && back != NULL, "CDwnBindInfo QI %#lx %#lx %#lx", (unsigned long)hr, (unsigned long)hr2, (unsigned long)hr3);
        if (back) IUnknown_Release(back);
        if (ows) IObjectWithSite_Release(ows);
        if (per) IPersist_Release(per);
        IInternetBindInfo_Release(bi);
    }
}

/* ------------------------------------------------------------------ 9. p4_satellites & p3_nobuiltin_a */
static void test_satellites_and_nobuiltin(void)
{
    HMODULE hAspi = LoadLibraryA("wnaspi32.dll");
    CHECK(hAspi != NULL, "LoadLibrary(wnaspi32.dll)");
    if (hAspi) {
        typedef DWORD (__cdecl *fn_regwow_t)(HANDLE);
        fn_regwow_t pReg = (fn_regwow_t)(void *)GetProcAddress(hAspi, "RegisterWOWPost");
        CHECK(pReg != NULL, "RegisterWOWPost export");
        if (pReg) {
            XMM_GUARD_BEGIN();
            DWORD r0 = pReg(NULL);
            DWORD r1 = pReg((HANDLE)(uintptr_t)0x1234);
            XMM_GUARD_END("RegisterWOWPost");
            CHECK(r0 == 0xE0u && r1 == 0x01u, "RegisterWOWPost r0=%#lx r1=%#lx", (unsigned long)r0, (unsigned long)r1);
        }
    }

    HMODULE hCtl = LoadLibraryA("ctl3d32.dll");
    CHECK(hCtl != NULL, "LoadLibrary(ctl3d32.dll)");
    if (hCtl) {
        typedef BOOL (WINAPI *fn_auto_t)(void);
        fn_auto_t pAuto = (fn_auto_t)(void *)GetProcAddress(hCtl, "Ctl3dIsAutoSubclass");
        CHECK(pAuto != NULL, "Ctl3dIsAutoSubclass export");
        if (pAuto) {
            XMM_GUARD_BEGIN();
            (void)pAuto();
            XMM_GUARD_END("Ctl3dIsAutoSubclass");
        }
    }

    HMODULE hWds = LoadLibraryA("wdscore.dll");
    CHECK(hWds != NULL, "LoadLibrary(wdscore.dll)");
    if (hWds) {
        typedef BOOL (WINAPI *fn_en_t)(BOOL);
        typedef BOOL (WINAPI *fn_is_t)(void);
        typedef void (WINAPI *fn_grp_t)(DWORD);
        fn_en_t pEn = (fn_en_t)(void *)GetProcAddress(hWds, "WdsEnableDiagnosticMode");
        fn_is_t pIs = (fn_is_t)(void *)GetProcAddress(hWds, "WdsIsDiagnosticModeEnabled");
        fn_grp_t pGrp = (fn_grp_t)(void *)GetProcAddress(hWds, "WdsSetNextExecutionGroup");
        CHECK(pEn && pIs && pGrp, "wdscore exports");
        if (pEn && pIs && pGrp) {
            XMM_GUARD_BEGIN();
            pEn(TRUE);
            BOOL b1 = pIs();
            pEn(FALSE);
            BOOL b0 = pIs();
            pGrp(1);
            XMM_GUARD_END("wdscore ops");
            CHECK(b1 == TRUE && b0 == FALSE, "wdscore diag b1=%d b0=%d", b1, b0);
        }
    }
}

/* ------------------------------------------------------------------ 10. 4-thread concurrency smoke */
static DWORD WINAPI worker_thread(void *arg)
{
    int tid = (int)(intptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int i = 0; i < 16; i++) {
        INetFwRule *rule = NULL;
        XMM_GUARD_BEGIN();
        HRESULT hr = CoCreateInstance(&MY_CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &MY_IID_INetFwRule, (void **)&rule);
        XMM_GUARD_END("mt NetFwRule");
        CHECK(hr == S_OK && rule != NULL, "mt[%d] NetFwRule", tid);
        if (rule) {
            BSTR s = SysAllocString(L"mt_rule");
            BSTR out = NULL;
            XMM_GUARD_BEGIN();
            INetFwRule_put_Name(rule, s);
            INetFwRule_get_Name(rule, &out);
            INetFwRule_put_Enabled(rule, VARIANT_TRUE);
            XMM_GUARD_END("mt NetFwRule ops");
            CHECK(out && wcscmp(out, L"mt_rule") == 0, "mt[%d] rule name", tid);
            SysFreeString(s);
            SysFreeString(out);
            INetFwRule_Release(rule);
        }
    }
    CoUninitialize();
    return 0;
}

static void test_concurrency(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, worker_thread, (void *)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            WaitForSingleObject(th[i], 15000);
            CloseHandle(th[i]);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_d3drm();
    test_taskschd();
    test_snmp_net_ext();
    test_hnetcfg();
    test_esent();
    test_p123_com();
    test_p4_com();
    test_p2_web_mshtml();
    test_satellites_and_nobuiltin();
    test_concurrency();

    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_PERF6_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P3_PERF6_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}

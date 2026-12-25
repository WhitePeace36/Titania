/*
 * Hunt-11 Wave 3A (H11O-8 [msi/ole32], H11O-12 [ole32_comcat] + immediate siblings):
 *   - CategoryMgr (ICatRegister / ICatInformation) & ResetEvent (ISynchronize / ISynchronizeHandle)
 *     guest GUID, array, and out-pointer probes (PAGE_NOACCESS, PAGE_READONLY, page-boundary straddle,
 *     count*sizeof overflow) without faulting, while preserving exact NULL error codes and roundtrips.
 *   - Sibling probes in CreateClassMoniker, OleRegEnumVerbs, and VerbEnum::Next/Clone.
 *   - Functional coverage of all H11O-8 nothrow allocation paths across ole32_comcat, ole32_ext,
 *     ole32_ole, msi_api, msi_db, msi_ext, and msi_patch.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <comcat.h>
#include <oleidl.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define CHECK_HR(got, exp, msg) do { \
    HRESULT _hr = (got); \
    if (_hr != (exp)) { \
        fprintf(stderr, "FAIL %s:%d: %s: got 0x%08lx expected 0x%08lx\n", \
                __FILE__, __LINE__, (msg), (unsigned long)_hr, (unsigned long)(exp)); \
        g_fails++; \
    } \
} while (0)

static const GUID kCLSID_StdComponentCategoriesMgr =
    { 0x0002E005, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kCLSID_ManualResetEvent =
    { 0x0000032C, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ICatRegister =
    { 0x0002E012, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ICatInformation =
    { 0x0002E013, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ISynchronize =
    { 0x00000030, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ISynchronizeHandle =
    { 0x00000031, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

/* Unique test GUIDs for registry operations */
static const GUID kTestCat =
    { 0x1440A001, 0x3A11, 0x4B22, { 0x9C, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x01 } };
static const GUID kTestReq =
    { 0x1440A002, 0x3A11, 0x4B22, { 0x9C, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x02 } };
static const GUID kTestCls =
    { 0x1440B001, 0x3A11, 0x4B22, { 0x9C, 0x03, 0x11, 0x22, 0x33, 0x44, 0x55, 0x03 } };
static const GUID kTestVerbCls =
    { 0x1440C001, 0x3A11, 0x4B22, { 0x9C, 0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x04 } };

struct BadMem {
    BYTE *guard_pair;   /* page 0: RW, page 1: NOACCESS */
    BYTE *noaccess;     /* guard_pair + 4096 */
    BYTE *ro_page;      /* PAGE_READONLY */
};

static int init_bad_mem(struct BadMem *m)
{
    DWORD old = 0;
    m->guard_pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    m->ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!m->guard_pair || !m->ro_page) return 0;
    m->noaccess = m->guard_pair + 4096;
    if (!VirtualProtect(m->noaccess, 4096, PAGE_NOACCESS, &old)) return 0;
    if (!VirtualProtect(m->ro_page, 4096, PAGE_READONLY, &old)) return 0;
    return 1;
}

static void free_bad_mem(struct BadMem *m)
{
    if (m->guard_pair) VirtualFree(m->guard_pair, 0, MEM_RELEASE);
    if (m->ro_page) VirtualFree(m->ro_page, 0, MEM_RELEASE);
}

static void test_comcat_probes(const struct BadMem *m)
{
    ICatRegister *cr = NULL;
    ICatInformation *ci = NULL;
    HRESULT hr;

    hr = CoCreateInstance(&kCLSID_StdComponentCategoriesMgr, NULL, CLSCTX_INPROC_SERVER,
                          &kIID_ICatRegister, (void **)&cr);
    CHECK_HR(hr, S_OK, "CoCreateInstance StdComponentCategoriesMgr");
    if (!cr) return;

    /* QueryInterface bad out & bad iid probes */
    CHECK_HR(ICatRegister_QueryInterface(cr, &kIID_ICatInformation, (void **)m->ro_page),
             E_POINTER, "CategoryMgr::QI ro out");
    CHECK_HR(ICatRegister_QueryInterface(cr, &kIID_ICatInformation, (void **)m->noaccess),
             E_POINTER, "CategoryMgr::QI noaccess out");
    {
        void *out_p = (void *)(uintptr_t)0xdeadbeef;
        CHECK_HR(ICatRegister_QueryInterface(cr, (const GUID *)m->noaccess, &out_p),
                 E_POINTER, "CategoryMgr::QI noaccess iid");
        CHECK(out_p == NULL, "CategoryMgr::QI must zero *out on bad iid");

        out_p = (void *)(uintptr_t)0xdeadbeef;
        CHECK_HR(ICatRegister_QueryInterface(cr, (const GUID *)(m->noaccess - 8), &out_p),
                 E_POINTER, "CategoryMgr::QI straddling iid");
        CHECK(out_p == NULL, "CategoryMgr::QI must zero *out on straddling iid");
    }

    CHECK_HR(ICatRegister_QueryInterface(cr, &kIID_ICatInformation, (void **)&ci),
             S_OK, "CategoryMgr::QI ICatInformation");
    if (!ci) { ICatRegister_Release(cr); return; }

    /* RegisterCategories probes */
    CHECK_HR(ICatRegister_RegisterCategories(cr, 1, NULL),
             E_INVALIDARG, "RegisterCategories(1, NULL)");
    CHECK_HR(ICatRegister_RegisterCategories(cr, 0, (CATEGORYINFO *)m->noaccess),
             S_OK, "RegisterCategories(0, noaccess)");
    CHECK_HR(ICatRegister_RegisterCategories(cr, 1, (CATEGORYINFO *)m->noaccess),
             E_POINTER, "RegisterCategories(1, noaccess)");
    CHECK_HR(ICatRegister_RegisterCategories(cr, 1, (CATEGORYINFO *)(m->noaccess - 16)),
             E_POINTER, "RegisterCategories(1, straddle)");
    {
        CATEGORYINFO valid_ci;
        memset(&valid_ci, 0, sizeof(valid_ci));
        valid_ci.catid = kTestCat;
        valid_ci.lcid = 0x0409;
        lstrcpyW(valid_ci.szDescription, L"Hunt11 W3A Test Category");
        /* Count overflow on checked_mul(n, sizeof(CATEGORYINFO)) */
        CHECK_HR(ICatRegister_RegisterCategories(cr, 0x10000000u, &valid_ci),
                 E_POINTER, "RegisterCategories huge count overflow");
        CHECK_HR(ICatRegister_RegisterCategories(cr, 1, &valid_ci),
                 S_OK, "RegisterCategories valid");
    }

    /* UnRegisterCategories probes */
    CHECK_HR(ICatRegister_UnRegisterCategories(cr, 1, NULL),
             E_INVALIDARG, "UnRegisterCategories(1, NULL)");
    CHECK_HR(ICatRegister_UnRegisterCategories(cr, 0, (GUID *)m->noaccess),
             S_OK, "UnRegisterCategories(0, noaccess)");
    CHECK_HR(ICatRegister_UnRegisterCategories(cr, 1, (GUID *)m->noaccess),
             E_POINTER, "UnRegisterCategories(1, noaccess)");
    CHECK_HR(ICatRegister_UnRegisterCategories(cr, 2, (GUID *)(m->noaccess - sizeof(GUID))),
             E_POINTER, "UnRegisterCategories(2, straddle)");

    /* Register/UnRegister Class Impl/Req Categories probes */
    CHECK_HR(ICatRegister_RegisterClassImplCategories(cr, (const GUID *)m->noaccess, 1, (GUID *)&kTestCat),
             E_POINTER, "RegisterClassImplCategories noaccess clsid");
    CHECK_HR(ICatRegister_RegisterClassImplCategories(cr, (const GUID *)(m->noaccess - 8), 1, (GUID *)&kTestCat),
             E_POINTER, "RegisterClassImplCategories straddle clsid");
    CHECK_HR(ICatRegister_RegisterClassImplCategories(cr, &kTestCls, 1, NULL),
             E_INVALIDARG, "RegisterClassImplCategories(1, NULL)");
    CHECK_HR(ICatRegister_RegisterClassImplCategories(cr, &kTestCls, 1, (GUID *)m->noaccess),
             E_POINTER, "RegisterClassImplCategories noaccess ids");
    CHECK_HR(ICatRegister_RegisterClassImplCategories(cr, &kTestCls, 2, (GUID *)(m->noaccess - sizeof(GUID))),
             E_POINTER, "RegisterClassImplCategories straddle ids");
    CHECK_HR(ICatRegister_RegisterClassImplCategories(cr, &kTestCls, 1, (GUID *)&kTestCat),
             S_OK, "RegisterClassImplCategories valid");

    CHECK_HR(ICatRegister_RegisterClassReqCategories(cr, (const GUID *)m->noaccess, 1, (GUID *)&kTestReq),
             E_POINTER, "RegisterClassReqCategories noaccess clsid");
    CHECK_HR(ICatRegister_RegisterClassReqCategories(cr, &kTestCls, 1, (GUID *)m->noaccess),
             E_POINTER, "RegisterClassReqCategories noaccess ids");
    CHECK_HR(ICatRegister_RegisterClassReqCategories(cr, &kTestCls, 1, (GUID *)&kTestReq),
             S_OK, "RegisterClassReqCategories valid");

    /* ICatInformation::EnumCategories probes */
    CHECK_HR(ICatInformation_EnumCategories(ci, 0x0409, NULL),
             E_POINTER, "EnumCategories NULL out");
    CHECK_HR(ICatInformation_EnumCategories(ci, 0x0409, (IEnumCATEGORYINFO **)m->ro_page),
             E_POINTER, "EnumCategories ro out");
    CHECK_HR(ICatInformation_EnumCategories(ci, 0x0409, (IEnumCATEGORYINFO **)m->noaccess),
             E_POINTER, "EnumCategories noaccess out");
    {
        IEnumCATEGORYINFO *ec = NULL;
        CHECK_HR(ICatInformation_EnumCategories(ci, 0x0409, &ec), S_OK, "EnumCategories valid");
        CHECK(ec != NULL, "EnumCategories returned non-null");
        if (ec) IEnumCATEGORYINFO_Release(ec);
    }

    /* ICatInformation::GetCategoryDesc probes */
    CHECK_HR(ICatInformation_GetCategoryDesc(ci, &kTestCat, 0x0409, NULL),
             E_INVALIDARG, "GetCategoryDesc NULL desc");
    CHECK_HR(ICatInformation_GetCategoryDesc(ci, &kTestCat, 0x0409, (WCHAR **)m->ro_page),
             E_POINTER, "GetCategoryDesc ro desc");
    CHECK_HR(ICatInformation_GetCategoryDesc(ci, &kTestCat, 0x0409, (WCHAR **)m->noaccess),
             E_POINTER, "GetCategoryDesc noaccess desc");
    {
        WCHAR *desc = (WCHAR *)(uintptr_t)0xdeadbeef;
        CHECK_HR(ICatInformation_GetCategoryDesc(ci, (const GUID *)m->noaccess, 0x0409, &desc),
                 E_POINTER, "GetCategoryDesc noaccess id");
        CHECK(desc == NULL, "GetCategoryDesc must zero *desc on bad id");

        desc = (WCHAR *)(uintptr_t)0xdeadbeef;
        CHECK_HR(ICatInformation_GetCategoryDesc(ci, (const GUID *)(m->noaccess - 8), 0x0409, &desc),
                 E_POINTER, "GetCategoryDesc straddle id");
        CHECK(desc == NULL, "GetCategoryDesc must zero *desc on straddle id");

        CHECK_HR(ICatInformation_GetCategoryDesc(ci, &kTestCat, 0x0409, &desc),
                 S_OK, "GetCategoryDesc valid");
        CHECK(desc && lstrcmpW(desc, L"Hunt11 W3A Test Category") == 0, "GetCategoryDesc text");
        if (desc) CoTaskMemFree(desc);
    }

    /* ICatInformation::EnumClassesOfCategories probes */
    {
        IEnumGUID *eg = (IEnumGUID *)(uintptr_t)0xdeadbeef;
        CHECK_HR(ICatInformation_EnumClassesOfCategories(ci, 0, NULL, 0, NULL, &eg),
                 E_INVALIDARG, "EnumClassesOfCategories nimpl=0");
        CHECK_HR(ICatInformation_EnumClassesOfCategories(ci, 1, &kTestCat, 0, NULL, (IEnumGUID **)m->ro_page),
                 E_POINTER, "EnumClassesOfCategories ro out");
        CHECK_HR(ICatInformation_EnumClassesOfCategories(ci, 1, &kTestCat, 0, NULL, (IEnumGUID **)m->noaccess),
                 E_POINTER, "EnumClassesOfCategories noaccess out");

        eg = (IEnumGUID *)(uintptr_t)0xdeadbeef;
        CHECK_HR(ICatInformation_EnumClassesOfCategories(ci, 1, (const GUID *)m->noaccess, 0, NULL, &eg),
                 E_POINTER, "EnumClassesOfCategories noaccess impl");
        CHECK(eg == NULL, "EnumClassesOfCategories must zero *out on bad impl");

        eg = (IEnumGUID *)(uintptr_t)0xdeadbeef;
        CHECK_HR(ICatInformation_EnumClassesOfCategories(ci, 2, (const GUID *)(m->noaccess - sizeof(GUID)), 0, NULL, &eg),
                 E_POINTER, "EnumClassesOfCategories straddle impl");
        CHECK(eg == NULL, "EnumClassesOfCategories must zero *out on straddle impl");

        eg = (IEnumGUID *)(uintptr_t)0xdeadbeef;
        CHECK_HR(ICatInformation_EnumClassesOfCategories(ci, 1, &kTestCat, 1, (const GUID *)m->noaccess, &eg),
                 E_POINTER, "EnumClassesOfCategories noaccess req");
        CHECK(eg == NULL, "EnumClassesOfCategories must zero *out on bad req");

        eg = (IEnumGUID *)(uintptr_t)0xdeadbeef;
        CHECK_HR(ICatInformation_EnumClassesOfCategories(ci, 1, &kTestCat, 2, (const GUID *)(m->noaccess - sizeof(GUID)), &eg),
                 E_POINTER, "EnumClassesOfCategories straddle req");
        CHECK(eg == NULL, "EnumClassesOfCategories must zero *out on straddle req");

        CHECK_HR(ICatInformation_EnumClassesOfCategories(ci, 1, &kTestCat, 1, &kTestReq, &eg),
                 S_OK, "EnumClassesOfCategories valid");
        CHECK(eg != NULL, "EnumClassesOfCategories valid non-null");
        if (eg) {
            GUID g;
            ULONG got = 0;
            CHECK_HR(IEnumGUID_Next(eg, 1, &g, &got), S_OK, "EnumClassesOfCategories Next");
            CHECK(got == 1 && IsEqualGUID(&g, &kTestCls), "EnumClassesOfCategories matched kTestCls");
            IEnumGUID_Release(eg);
        }
    }

    /* ICatInformation::IsClassOfCategories probes */
    CHECK_HR(ICatInformation_IsClassOfCategories(ci, &kTestCls, 0, NULL, 0, NULL),
             E_INVALIDARG, "IsClassOfCategories nimpl=0");
    CHECK_HR(ICatInformation_IsClassOfCategories(ci, (const GUID *)m->noaccess, 1, &kTestCat, 0, NULL),
             E_POINTER, "IsClassOfCategories noaccess clsid");
    CHECK_HR(ICatInformation_IsClassOfCategories(ci, (const GUID *)(m->noaccess - 8), 1, &kTestCat, 0, NULL),
             E_POINTER, "IsClassOfCategories straddle clsid");
    CHECK_HR(ICatInformation_IsClassOfCategories(ci, &kTestCls, 1, (const GUID *)m->noaccess, 0, NULL),
             E_POINTER, "IsClassOfCategories noaccess impl");
    CHECK_HR(ICatInformation_IsClassOfCategories(ci, &kTestCls, 2, (const GUID *)(m->noaccess - sizeof(GUID)), 0, NULL),
             E_POINTER, "IsClassOfCategories straddle impl");
    CHECK_HR(ICatInformation_IsClassOfCategories(ci, &kTestCls, 1, &kTestCat, 1, (const GUID *)m->noaccess),
             E_POINTER, "IsClassOfCategories noaccess req");
    CHECK_HR(ICatInformation_IsClassOfCategories(ci, &kTestCls, 1, &kTestCat, 2, (const GUID *)(m->noaccess - sizeof(GUID))),
             E_POINTER, "IsClassOfCategories straddle req");
    CHECK_HR(ICatInformation_IsClassOfCategories(ci, &kTestCls, 1, &kTestCat, 1, &kTestReq),
             S_OK, "IsClassOfCategories valid match");

    /* EnumImplCategoriesOfClass / EnumReqCategoriesOfClass probes */
    {
        IEnumGUID *eg = (IEnumGUID *)(uintptr_t)0xdeadbeef;
        CHECK_HR(ICatInformation_EnumImplCategoriesOfClass(ci, &kTestCls, (IEnumGUID **)m->ro_page),
                 E_POINTER, "EnumImplCategoriesOfClass ro out");
        CHECK_HR(ICatInformation_EnumImplCategoriesOfClass(ci, (const GUID *)m->noaccess, &eg),
                 E_POINTER, "EnumImplCategoriesOfClass noaccess clsid");
        CHECK(eg == NULL, "EnumImplCategoriesOfClass zero *out");
        eg = (IEnumGUID *)(uintptr_t)0xdeadbeef;
        CHECK_HR(ICatInformation_EnumReqCategoriesOfClass(ci, (const GUID *)(m->noaccess - 8), &eg),
                 E_POINTER, "EnumReqCategoriesOfClass straddle clsid");
        CHECK(eg == NULL, "EnumReqCategoriesOfClass zero *out");

        CHECK_HR(ICatInformation_EnumImplCategoriesOfClass(ci, &kTestCls, &eg),
                 S_OK, "EnumImplCategoriesOfClass valid");
        if (eg) IEnumGUID_Release(eg);
        CHECK_HR(ICatInformation_EnumReqCategoriesOfClass(ci, &kTestCls, &eg),
                 S_OK, "EnumReqCategoriesOfClass valid");
        if (eg) IEnumGUID_Release(eg);
    }

    /* Cleanup registry entries */
    CHECK_HR(ICatRegister_UnRegisterClassReqCategories(cr, &kTestCls, 1, (GUID *)&kTestReq), S_OK, "UnRegClassReq");
    CHECK_HR(ICatRegister_UnRegisterClassImplCategories(cr, &kTestCls, 1, (GUID *)&kTestCat), S_OK, "UnRegClassImpl");
    CHECK_HR(ICatRegister_UnRegisterCategories(cr, 1, (GUID *)&kTestCat), S_OK, "UnRegCat");
    RegDeleteTreeW(HKEY_CLASSES_ROOT, L"CLSID\\{1440B001-3A11-4B22-9C03-112233445503}");

    ICatInformation_Release(ci);
    ICatRegister_Release(cr);
}

static void test_reset_event(const struct BadMem *m)
{
    ISynchronize *sync = NULL;
    ISynchronizeHandle *sh = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ManualResetEvent, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_ISynchronize, (void **)&sync);
    CHECK_HR(hr, S_OK, "CoCreateInstance ManualResetEvent");
    if (!sync) return;

    CHECK_HR(ISynchronize_QueryInterface(sync, &kIID_ISynchronizeHandle, (void **)m->ro_page),
             E_POINTER, "ResetEvent::QI ro out");
    {
        void *out_p = (void *)(uintptr_t)0xdeadbeef;
        CHECK_HR(ISynchronize_QueryInterface(sync, (const GUID *)m->noaccess, &out_p),
                 E_POINTER, "ResetEvent::QI noaccess iid");
        CHECK(out_p == NULL, "ResetEvent::QI zero *out");
    }
    CHECK_HR(ISynchronize_QueryInterface(sync, &kIID_ISynchronizeHandle, (void **)&sh),
             S_OK, "ResetEvent::QI ISynchronizeHandle");
    if (sh) {
        HANDLE h = NULL;
        CHECK_HR(ISynchronizeHandle_GetHandle(sh, NULL), E_POINTER, "GetHandle NULL");
        CHECK_HR(ISynchronizeHandle_GetHandle(sh, (HANDLE *)m->ro_page), E_POINTER, "GetHandle ro");
        CHECK_HR(ISynchronizeHandle_GetHandle(sh, (HANDLE *)m->noaccess), E_POINTER, "GetHandle noaccess");
        CHECK_HR(ISynchronizeHandle_GetHandle(sh, &h), S_OK, "GetHandle valid");
        CHECK(h != NULL, "GetHandle returned non-null event handle");
        ISynchronizeHandle_Release(sh);
    }
    CHECK_HR(ISynchronize_Signal(sync), S_OK, "ResetEvent Signal");
    CHECK_HR(ISynchronize_Wait(sync, 0, 0), S_OK, "ResetEvent Wait signaled");
    CHECK_HR(ISynchronize_Reset(sync), S_OK, "ResetEvent Reset");
    CHECK_HR(ISynchronize_Wait(sync, 0, 0), (HRESULT)0x80010115 /* RPC_S_CALLPENDING */,
             "ResetEvent Wait unsignaled");
    ISynchronize_Release(sync);
}

static void test_ole32_siblings(const struct BadMem *m)
{
    /* CreateClassMoniker probes + MkParseDisplayName "clsid:" (ole32_ext.cpp) */
    {
        IMoniker *mk = (IMoniker *)(uintptr_t)0xdeadbeef;
        CHECK_HR(CreateClassMoniker(NULL, &mk), E_INVALIDARG, "CreateClassMoniker NULL clsid");
        CHECK_HR(CreateClassMoniker(&kTestCls, NULL), E_INVALIDARG, "CreateClassMoniker NULL out");
        CHECK_HR(CreateClassMoniker(&kTestCls, (IMoniker **)m->ro_page), E_POINTER, "CreateClassMoniker ro out");
        CHECK_HR(CreateClassMoniker(&kTestCls, (IMoniker **)m->noaccess), E_POINTER, "CreateClassMoniker noaccess out");

        mk = (IMoniker *)(uintptr_t)0xdeadbeef;
        CHECK_HR(CreateClassMoniker((const GUID *)m->noaccess, &mk), E_POINTER, "CreateClassMoniker noaccess clsid");
        CHECK(mk == NULL, "CreateClassMoniker zero *out on bad clsid");

        mk = (IMoniker *)(uintptr_t)0xdeadbeef;
        CHECK_HR(CreateClassMoniker((const GUID *)(m->noaccess - 8), &mk), E_POINTER, "CreateClassMoniker straddle clsid");
        CHECK(mk == NULL, "CreateClassMoniker zero *out on straddle clsid");

        CHECK_HR(CreateClassMoniker(&kTestCls, &mk), S_OK, "CreateClassMoniker valid");
        if (mk) IMoniker_Release(mk);

        IBindCtx *bc = NULL;
        ULONG eaten = 0;
        mk = NULL;
        CHECK_HR(CreateBindCtx(0, &bc), S_OK, "CreateBindCtx");
        if (bc) {
            CHECK_HR(MkParseDisplayName(bc, L"clsid:{1440B001-3A11-4B22-9C03-112233445503}:", &eaten, &mk),
                     S_OK, "MkParseDisplayName clsid:");
            CHECK(mk != NULL && eaten > 0, "MkParseDisplayName clsid: result");
            if (mk) IMoniker_Release(mk);
            IBindCtx_Release(bc);
        }
    }

    /* OleRegEnumVerbs + VerbEnum probes (ole32_ole.cpp) */
    {
        IEnumOLEVERB *ev = (IEnumOLEVERB *)(uintptr_t)0xdeadbeef;
        CHECK_HR(OleRegEnumVerbs(NULL, &ev), E_INVALIDARG, "OleRegEnumVerbs NULL clsid");
        CHECK_HR(OleRegEnumVerbs(&kTestVerbCls, NULL), E_INVALIDARG, "OleRegEnumVerbs NULL out");
        CHECK_HR(OleRegEnumVerbs(&kTestVerbCls, (IEnumOLEVERB **)m->ro_page), E_POINTER, "OleRegEnumVerbs ro out");
        CHECK_HR(OleRegEnumVerbs(&kTestVerbCls, (IEnumOLEVERB **)m->noaccess), E_POINTER, "OleRegEnumVerbs noaccess out");

        ev = (IEnumOLEVERB *)(uintptr_t)0xdeadbeef;
        CHECK_HR(OleRegEnumVerbs((const GUID *)m->noaccess, &ev), E_POINTER, "OleRegEnumVerbs noaccess clsid");
        CHECK(ev == NULL, "OleRegEnumVerbs zero *out on bad clsid");

        ev = (IEnumOLEVERB *)(uintptr_t)0xdeadbeef;
        CHECK_HR(OleRegEnumVerbs((const GUID *)(m->noaccess - 8), &ev), E_POINTER, "OleRegEnumVerbs straddle clsid");
        CHECK(ev == NULL, "OleRegEnumVerbs zero *out on straddle clsid");

        HKEY hk = NULL;
        LONG rc = RegCreateKeyExW(HKEY_CLASSES_ROOT,
                                  L"CLSID\\{1440C001-3A11-4B22-9C04-112233445504}\\Verb\\0",
                                  0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
        CHECK(rc == ERROR_SUCCESS, "create temp Verb key rc=%ld", rc);
        if (rc == ERROR_SUCCESS) {
            const WCHAR v[] = L"&Open,0,2";
            RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)v, sizeof(v));
            RegCloseKey(hk);

            CHECK_HR(OleRegEnumVerbs(&kTestVerbCls, &ev), S_OK, "OleRegEnumVerbs valid");
            if (ev) {
                OLEVERB verb;
                ULONG got = 0;
                CHECK_HR(IEnumOLEVERB_Next(ev, 1, (OLEVERB *)m->ro_page, &got),
                         E_POINTER, "VerbEnum::Next ro out");
                CHECK_HR(IEnumOLEVERB_Next(ev, 1, (OLEVERB *)m->noaccess, &got),
                         E_POINTER, "VerbEnum::Next noaccess out");
                CHECK_HR(IEnumOLEVERB_Next(ev, 1, &verb, (ULONG *)m->ro_page),
                         E_POINTER, "VerbEnum::Next ro fetched");
                CHECK_HR(IEnumOLEVERB_Clone(ev, (IEnumOLEVERB **)m->ro_page),
                         E_POINTER, "VerbEnum::Clone ro out");
                CHECK_HR(IEnumOLEVERB_Clone(ev, (IEnumOLEVERB **)m->noaccess),
                         E_POINTER, "VerbEnum::Clone noaccess out");

                memset(&verb, 0, sizeof(verb));
                CHECK_HR(IEnumOLEVERB_Next(ev, 1, &verb, &got), S_OK, "VerbEnum::Next valid");
                CHECK(got == 1 && verb.lVerb == 0 && verb.lpszVerbName && lstrcmpW(verb.lpszVerbName, L"&Open") == 0,
                      "VerbEnum::Next value");
                if (verb.lpszVerbName) CoTaskMemFree(verb.lpszVerbName);

                IEnumOLEVERB *ev2 = NULL;
                CHECK_HR(IEnumOLEVERB_Clone(ev, &ev2), S_OK, "VerbEnum::Clone valid");
                if (ev2) IEnumOLEVERB_Release(ev2);
                IEnumOLEVERB_Release(ev);
            }
            RegDeleteTreeW(HKEY_CLASSES_ROOT, L"CLSID\\{1440C001-3A11-4B22-9C04-112233445504}");
        }
    }
}

typedef UINT (WINAPI *pMsiOpenDatabaseW)(const WCHAR *, const WCHAR *, DWORD *);
typedef UINT (WINAPI *pMsiDatabaseOpenViewW)(DWORD, const WCHAR *, DWORD *);
typedef UINT (WINAPI *pMsiViewExecute)(DWORD, DWORD);
typedef UINT (WINAPI *pMsiViewFetch)(DWORD, DWORD *);
typedef UINT (WINAPI *pMsiDatabaseGetPrimaryKeysW)(DWORD, const WCHAR *, DWORD *);
typedef UINT (WINAPI *pMsiDatabaseCommit)(DWORD);
typedef UINT (WINAPI *pMsiCloseHandle)(DWORD);
typedef DWORD (WINAPI *pMsiGetLastErrorRecord)(void);
typedef UINT (WINAPI *pMsiRecordGetStringW)(DWORD, UINT, WCHAR *, DWORD *);
typedef UINT (WINAPI *pMsiGetSummaryInformationW)(DWORD, const WCHAR *, UINT, DWORD *);
typedef UINT (WINAPI *pMsiSummaryInfoSetPropertyW)(DWORD, UINT, UINT, INT, const FILETIME *, const WCHAR *);
typedef UINT (WINAPI *pMsiSummaryInfoGetPropertyW)(DWORD, UINT, UINT *, INT *, FILETIME *, WCHAR *, DWORD *);
typedef UINT (WINAPI *pMsiSummaryInfoPersist)(DWORD);
typedef UINT (WINAPI *pMsiBeginTransactionW)(const WCHAR *, DWORD, DWORD *, HANDLE *);
typedef UINT (WINAPI *pMsiEndTransaction)(DWORD);

static void test_msi_paths(void)
{
    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL, "LoadLibraryA(msi.dll)");
    if (!msi) return;

    pMsiOpenDatabaseW fnOpenDb = (pMsiOpenDatabaseW)GetProcAddress(msi, "MsiOpenDatabaseW");
    pMsiDatabaseOpenViewW fnOpenView = (pMsiDatabaseOpenViewW)GetProcAddress(msi, "MsiDatabaseOpenViewW");
    pMsiViewExecute fnExec = (pMsiViewExecute)GetProcAddress(msi, "MsiViewExecute");
    pMsiViewFetch fnFetch = (pMsiViewFetch)GetProcAddress(msi, "MsiViewFetch");
    pMsiDatabaseGetPrimaryKeysW fnPKeys = (pMsiDatabaseGetPrimaryKeysW)GetProcAddress(msi, "MsiDatabaseGetPrimaryKeysW");
    pMsiDatabaseCommit fnCommit = (pMsiDatabaseCommit)GetProcAddress(msi, "MsiDatabaseCommit");
    pMsiCloseHandle fnClose = (pMsiCloseHandle)GetProcAddress(msi, "MsiCloseHandle");
    pMsiGetLastErrorRecord fnLastErr = (pMsiGetLastErrorRecord)GetProcAddress(msi, "MsiGetLastErrorRecord");
    pMsiRecordGetStringW fnRecStr = (pMsiRecordGetStringW)GetProcAddress(msi, "MsiRecordGetStringW");
    pMsiGetSummaryInformationW fnGetSi = (pMsiGetSummaryInformationW)GetProcAddress(msi, "MsiGetSummaryInformationW");
    pMsiSummaryInfoSetPropertyW fnSetSi = (pMsiSummaryInfoSetPropertyW)GetProcAddress(msi, "MsiSummaryInfoSetPropertyW");
    pMsiSummaryInfoGetPropertyW fnGetSiProp = (pMsiSummaryInfoGetPropertyW)GetProcAddress(msi, "MsiSummaryInfoGetPropertyW");
    pMsiSummaryInfoPersist fnPersistSi = (pMsiSummaryInfoPersist)GetProcAddress(msi, "MsiSummaryInfoPersist");
    pMsiBeginTransactionW fnBeginTx = (pMsiBeginTransactionW)GetProcAddress(msi, "MsiBeginTransactionW");
    pMsiEndTransaction fnEndTx = (pMsiEndTransaction)GetProcAddress(msi, "MsiEndTransaction");

    CHECK(fnOpenDb && fnOpenView && fnExec && fnFetch && fnPKeys && fnCommit && fnClose &&
          fnLastErr && fnRecStr && fnGetSi && fnSetSi && fnGetSiProp && fnPersistSi &&
          fnBeginTx && fnEndTx, "msi exports resolved");
    if (!fnOpenDb || !fnOpenView || !fnExec || !fnFetch || !fnPKeys || !fnCommit || !fnClose ||
        !fnLastErr || !fnRecStr || !fnGetSi || !fnSetSi || !fnGetSiProp || !fnPersistSi ||
        !fnBeginTx || !fnEndTx) {
        FreeLibrary(msi);
        return;
    }

    WCHAR tmp[MAX_PATH], db_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(db_path, L"%sh11_w3a_%lu.msi", tmp, GetCurrentProcessId());
    DeleteFileW(db_path);

    DWORD hdb = 0, hv = 0, hrec = 0, hpk = 0, hsi = 0;
    CHECK(fnOpenDb(db_path, (const WCHAR *)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &hdb) == ERROR_SUCCESS && hdb,
          "MsiOpenDatabaseW CREATE");
    if (hdb) {
        CHECK(fnOpenView(hdb, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)", &hv) == ERROR_SUCCESS,
              "open CREATE TABLE view");
        if (hv) {
            CHECK(fnExec(hv, 0) == ERROR_SUCCESS, "exec CREATE TABLE");
            fnClose(hv); hv = 0;
        }
        CHECK(fnOpenView(hdb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{1440A000-0000-0000-0000-000000000001}')", &hv) == ERROR_SUCCESS,
              "open INSERT view");
        if (hv) {
            CHECK(fnExec(hv, 0) == ERROR_SUCCESS, "exec INSERT");
            fnClose(hv); hv = 0;
        }
        CHECK(fnOpenView(hdb, L"SELECT `Value` FROM `Property` WHERE `Property`='ProductCode'", &hv) == ERROR_SUCCESS,
              "open SELECT view");
        if (hv) {
            CHECK(fnExec(hv, 0) == ERROR_SUCCESS, "exec SELECT");
            CHECK(fnFetch(hv, &hrec) == ERROR_SUCCESS && hrec, "fetch SELECT row");
            if (hrec) {
                WCHAR val[64] = {0};
                DWORD len = 64;
                CHECK(fnRecStr(hrec, 1, val, &len) == ERROR_SUCCESS &&
                      lstrcmpW(val, L"{1440A000-0000-0000-0000-000000000001}") == 0, "SELECT value match");
                fnClose(hrec); hrec = 0;
            }
            fnClose(hv); hv = 0;
        }
        CHECK(fnPKeys(hdb, L"Property", &hpk) == ERROR_SUCCESS && hpk, "MsiDatabaseGetPrimaryKeysW");
        if (hpk) {
            WCHAR pk[64] = {0};
            DWORD len = 64;
            CHECK(fnRecStr(hpk, 1, pk, &len) == ERROR_SUCCESS && lstrcmpW(pk, L"Property") == 0, "primary key name");
            fnClose(hpk); hpk = 0;
        }
        /* Trigger set_last_error_record via invalid SQL */
        CHECK(fnOpenView(hdb, L"SELECT * FROM `NoSuchTable`", &hv) != ERROR_SUCCESS, "bad SQL fails");
        {
            DWORD herr = fnLastErr();
            if (herr) fnClose(herr);
        }
        /* Summary info via hdb */
        CHECK(fnGetSi(hdb, NULL, 4, &hsi) == ERROR_SUCCESS && hsi, "MsiGetSummaryInformationW by hdb");
        if (hsi) {
            CHECK(fnSetSi(hsi, 2 /* PID_TITLE */, 30 /* VT_LPSTR */, 0, NULL, L"Hunt11W3A") == ERROR_SUCCESS,
                  "MsiSummaryInfoSetPropertyW");
            CHECK(fnPersistSi(hsi) == ERROR_SUCCESS, "MsiSummaryInfoPersist");
            fnClose(hsi); hsi = 0;
        }
        CHECK(fnCommit(hdb) == ERROR_SUCCESS, "MsiDatabaseCommit");
        fnClose(hdb); hdb = 0;
    }

    /* Summary info via path (msi_api.cpp:755) */
    CHECK(fnGetSi(0, db_path, 0, &hsi) == ERROR_SUCCESS && hsi, "MsiGetSummaryInformationW by path");
    if (hsi) {
        UINT vt = 0;
        WCHAR title[64] = {0};
        DWORD len = 64;
        CHECK(fnGetSiProp(hsi, 2, &vt, NULL, NULL, title, &len) == ERROR_SUCCESS &&
              lstrcmpW(title, L"Hunt11W3A") == 0, "SummaryInfo title readback");
        fnClose(hsi); hsi = 0;
    }
    DeleteFileW(db_path);

    /* MsiBeginTransactionW / MsiEndTransaction (msi_ext.cpp:1115) */
    {
        DWORD htx = 0;
        HANDLE hev = NULL;
        CHECK(fnBeginTx(L"H11W3ATx", 0, &htx, &hev) == ERROR_SUCCESS && htx && hev, "MsiBeginTransactionW");
        if (htx) {
            CHECK(fnEndTx(0) == ERROR_SUCCESS, "MsiEndTransaction");
            fnClose(htx);
        }
        if (hev) CloseHandle(hev);
    }

    FreeLibrary(msi);
}

int main(void)
{
    struct BadMem m = {0};
    if (!init_bad_mem(&m)) {
        fprintf(stderr, "FAIL: init_bad_mem failed\n");
        return 1;
    }
    CHECK_HR(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED), S_OK, "CoInitializeEx");

    test_comcat_probes(&m);
    test_reset_event(&m);
    test_ole32_siblings(&m);
    test_msi_paths();

    CoUninitialize();
    free_bad_mem(&m);

    if (g_fails) {
        fprintf(stderr, "TEST_H11_W3A_MSI_OLE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H11_W3A_MSI_OLE_1440 OK\n");
    return 0;
}

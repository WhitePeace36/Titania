/* Regression test for Bug Hunt 88 P3 COM33 (H84-AV-12 Part 33 + H87-PRF-06):
 * Fault-safe COM/export out-parameter clears & publishes, guest input probing,
 * multi-out non-clobber, zero COM/BSTR/PIDL leaks on write faults, collection
 * & folder creation rollback, SysvScopedLock conversions, happy-path round-trips,
 * and x64 XMM6-15 preservation across:
 *   1. src/taskschd.cpp
 *   2. src/taskschd_engine.cpp
 *   3. src/taskschd_model.cpp
 *   4. src/shell32_pidl.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <propkey.h>
#include <taskschd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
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
    __asm__ __volatile__ (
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
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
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
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_CHECK(tag) ((void)(tag))
#endif

static uint8_t *g_ro_page;
static uint8_t *g_na_page;
static uint8_t g_ro_ref[4096];

static void check_ro_untouched(const char *tag)
{
    CHECK(memcmp(g_ro_page, g_ro_ref, 4096) == 0, "PAGE_READONLY mutated in %s", tag);
}

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static const GUID kIID_Null         = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
static const GUID kIID_UnknownBogus = { 0xdeadbeef, 0x1234, 0x5678, { 0x90, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };
static const GUID kBHID_Transfer    = { 0xd5e346a1, 0xf753, 0x4932, { 0xb4, 0x03, 0x45, 0x74, 0x80, 0x0e, 0x24, 0x98 } };
static const GUID kBHID_EnumItems   = { 0x94f60519, 0x2850, 0x4924, { 0xaa, 0x5a, 0xd1, 0x5e, 0x84, 0x86, 0x80, 0x39 } };
static const GUID kIID_ITransferDestination = { 0x48addd32, 0x3ca5, 0x4124, { 0xab, 0xe3, 0xb5, 0xa7, 0x25, 0x31, 0xb2, 0x07 } };
static const GUID kFOLDERID_Desktop = { 0xb4bfcc3a, 0xdb2c, 0x424c, { 0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87, 0xc6, 0x41 } };
static const GUID kFOLDERID_Windows = { 0xf38bf404, 0x1d43, 0x42f2, { 0x93, 0x05, 0x67, 0xde, 0x0b, 0x28, 0xfc, 0x23 } };

#define VCALL(obj, idx, fn_t, ...) (((fn_t *)((*(void ***)(obj))))[(idx)]((obj), ##__VA_ARGS__))

/* ================================================================ 1. taskschd */

static void test_taskschd(void)
{
    HMODULE hm = LoadLibraryA("taskschd.dll");
    CHECK(hm != NULL, "LoadLibraryA(taskschd.dll) failed");
    if (!hm) return;

    typedef HRESULT (WINAPI *fn_gco)(const GUID *, const GUID *, void **);
    fn_gco pGCO = (fn_gco)GetProcAddress(hm, "DllGetClassObject");
    CHECK(pGCO != NULL, "taskschd DllGetClassObject missing");
    if (!pGCO) return;

    void *pv = (void *)(uintptr_t)0xdeadbeefULL;
    XMM_BEGIN();
    CHECK(FAILED(pGCO(&CLSID_TaskScheduler, &IID_IClassFactory, NULL)), "GCO NULL ppv");
    CHECK(FAILED(pGCO(&CLSID_TaskScheduler, &IID_IClassFactory, (void **)g_ro_page)), "GCO RO ppv");
    CHECK(FAILED(pGCO(&CLSID_TaskScheduler, &IID_IClassFactory, (void **)g_na_page)), "GCO NA ppv");
    CHECK(FAILED(pGCO((const GUID *)g_na_page, &IID_IClassFactory, &pv)) && pv == NULL, "GCO NA clsid");
    pv = (void *)(uintptr_t)0xdeadbeefULL;
    CHECK(FAILED(pGCO(&CLSID_TaskScheduler, (const GUID *)g_na_page, &pv)) && pv == NULL, "GCO NA iid");
    pv = (void *)(uintptr_t)0xdeadbeefULL;
    CHECK(pGCO(&kIID_UnknownBogus, &IID_IClassFactory, &pv) == CLASS_E_CLASSNOTAVAILABLE && pv == NULL, "GCO bogus clsid");
    IClassFactory *cf = NULL;
    CHECK(pGCO(&CLSID_TaskScheduler, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL, "GCO happy");
    XMM_CHECK("taskschd DllGetClassObject");
    check_ro_untouched("taskschd DllGetClassObject");
    if (!cf) return;

    /* IClassFactory::CreateInstance fault-safety & refcount */
    ULONG cf_rc0 = com_refcount((IUnknown *)cf);
    XMM_BEGIN();
    CHECK(FAILED(IClassFactory_CreateInstance(cf, NULL, &IID_ITaskService, NULL)), "CF CI NULL");
    CHECK(FAILED(IClassFactory_CreateInstance(cf, NULL, &IID_ITaskService, (void **)g_ro_page)), "CF CI RO");
    CHECK(FAILED(IClassFactory_CreateInstance(cf, NULL, &IID_ITaskService, (void **)g_na_page)), "CF CI NA");
    pv = (void *)(uintptr_t)0xdeadbeefULL;
    CHECK(FAILED(IClassFactory_CreateInstance(cf, NULL, (const GUID *)g_na_page, &pv)) && pv == NULL, "CF CI NA iid");
    pv = (void *)(uintptr_t)0xdeadbeefULL;
    CHECK(IClassFactory_CreateInstance(cf, NULL, &kIID_UnknownBogus, &pv) == E_NOINTERFACE && pv == NULL, "CF CI E_NOINTERFACE");
    ITaskService *svc = NULL;
    CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_ITaskService, (void **)&svc) == S_OK && svc != NULL, "CF CI happy");
    XMM_CHECK("taskschd IClassFactory::CreateInstance");
    CHECK(com_refcount((IUnknown *)cf) == cf_rc0, "CF refcount leaked");
    IClassFactory_Release(cf);
    check_ro_untouched("taskschd IClassFactory");
    if (!svc) return;

    /* ITaskService QI + IDispatch + getters fault-safety */
    ULONG svc_rc0 = com_refcount((IUnknown *)svc);
    XMM_BEGIN();
    CHECK(FAILED(ITaskService_QueryInterface(svc, &IID_ITaskService, NULL)), "svc QI NULL");
    CHECK(FAILED(ITaskService_QueryInterface(svc, &IID_ITaskService, (void **)g_ro_page)), "svc QI RO");
    CHECK(FAILED(ITaskService_QueryInterface(svc, &IID_ITaskService, (void **)g_na_page)), "svc QI NA");
    pv = (void *)(uintptr_t)0xdeadbeefULL;
    CHECK(FAILED(ITaskService_QueryInterface(svc, (const GUID *)g_na_page, &pv)) && pv == NULL, "svc QI NA iid");
    pv = (void *)(uintptr_t)0xdeadbeefULL;
    CHECK(ITaskService_QueryInterface(svc, &kIID_UnknownBogus, &pv) == E_NOINTERFACE && pv == NULL, "svc QI bogus");
    CHECK(com_refcount((IUnknown *)svc) == svc_rc0, "svc QI refcount leaked");

    CHECK(FAILED(ITaskService_GetTypeInfoCount(svc, NULL)), "disp GTIC NULL");
    CHECK(FAILED(ITaskService_GetTypeInfoCount(svc, (UINT *)g_ro_page)), "disp GTIC RO");
    CHECK(FAILED(ITaskService_GetTypeInfoCount(svc, (UINT *)g_na_page)), "disp GTIC NA");
    CHECK(FAILED(ITaskService_GetTypeInfo(svc, 0, 0, (ITypeInfo **)g_ro_page)), "disp GTI RO");
    CHECK(FAILED(ITaskService_GetIDsOfNames(svc, &kIID_Null, (LPOLESTR *)g_na_page, 1, 0, (DISPID *)g_ro_page)), "disp GION RO/NA");
    CHECK(FAILED(ITaskService_Invoke(svc, 0, &kIID_Null, 0, DISPATCH_METHOD, (DISPPARAMS *)g_na_page, (VARIANT *)g_ro_page, NULL, NULL)), "disp Invoke RO/NA");

    CHECK(FAILED(ITaskService_get_Connected(svc, NULL)), "get_Connected NULL");
    CHECK(FAILED(ITaskService_get_Connected(svc, (VARIANT_BOOL *)g_ro_page)), "get_Connected RO");
    CHECK(FAILED(ITaskService_get_Connected(svc, (VARIANT_BOOL *)g_na_page)), "get_Connected NA");
    CHECK(FAILED(ITaskService_get_HighestVersion(svc, (DWORD *)g_ro_page)), "get_HighestVersion RO");
    CHECK(FAILED(ITaskService_get_HighestVersion(svc, (DWORD *)g_na_page)), "get_HighestVersion NA");
    CHECK(FAILED(ITaskService_NewTask(svc, 0, NULL)), "NewTask NULL");
    CHECK(FAILED(ITaskService_NewTask(svc, 0, (ITaskDefinition **)g_ro_page)), "NewTask RO");
    CHECK(FAILED(ITaskService_NewTask(svc, 0, (ITaskDefinition **)g_na_page)), "NewTask NA");
    XMM_CHECK("taskschd ITaskService pre-connect");
    check_ro_untouched("taskschd ITaskService pre-connect");

    VARIANT vnull;
    VariantInit(&vnull);
    XMM_BEGIN();
    CHECK(ITaskService_Connect(svc, vnull, vnull, vnull, vnull) == S_OK, "svc Connect");
    VARIANT_BOOL conn = VARIANT_FALSE;
    CHECK(ITaskService_get_Connected(svc, &conn) == S_OK && conn == VARIANT_TRUE, "svc Connected");
    CHECK(FAILED(ITaskService_get_TargetServer(svc, (BSTR *)g_ro_page)), "get_TargetServer RO");
    CHECK(FAILED(ITaskService_get_ConnectedUser(svc, (BSTR *)g_ro_page)), "get_ConnectedUser RO");
    CHECK(FAILED(ITaskService_get_ConnectedDomain(svc, (BSTR *)g_ro_page)), "get_ConnectedDomain RO");
    CHECK(FAILED(ITaskService_GetRunningTasks(svc, 0, (IRunningTaskCollection **)g_ro_page)), "GetRunningTasks RO");
    BSTR b_srv = NULL, b_usr = NULL;
    DWORD hver = 0;
    CHECK(ITaskService_get_TargetServer(svc, &b_srv) == S_OK && b_srv != NULL, "get_TargetServer happy");
    CHECK(ITaskService_get_ConnectedUser(svc, &b_usr) == S_OK && b_usr != NULL, "get_ConnectedUser happy");
    CHECK(ITaskService_get_HighestVersion(svc, &hver) == S_OK && hver >= 0x10002, "get_HighestVersion happy");
    SysFreeString(b_srv);
    SysFreeString(b_usr);
    XMM_CHECK("taskschd ITaskService connected");
    check_ro_untouched("taskschd ITaskService connected");

    /* ITaskDefinition + parts + SysvScopedLock sites + rollback checks */
    ITaskDefinition *def = NULL;
    CHECK(ITaskService_NewTask(svc, 0, &def) == S_OK && def != NULL, "NewTask happy");
    if (def) {
        ULONG def_rc0 = com_refcount((IUnknown *)def);
        XMM_BEGIN();
        CHECK(FAILED(ITaskDefinition_get_RegistrationInfo(def, (IRegistrationInfo **)g_ro_page)), "def get_RegInfo RO");
        CHECK(FAILED(ITaskDefinition_get_Triggers(def, (ITriggerCollection **)g_ro_page)), "def get_Triggers RO");
        CHECK(FAILED(ITaskDefinition_get_Settings(def, (ITaskSettings **)g_ro_page)), "def get_Settings RO");
        CHECK(FAILED(ITaskDefinition_get_Principal(def, (IPrincipal **)g_ro_page)), "def get_Principal RO");
        CHECK(FAILED(ITaskDefinition_get_Actions(def, (IActionCollection **)g_ro_page)), "def get_Actions RO");
        CHECK(FAILED(ITaskDefinition_get_XmlText(def, (BSTR *)g_ro_page)), "def get_XmlText RO");
        CHECK(FAILED(ITaskDefinition_get_Data(def, (BSTR *)g_ro_page)), "def get_Data RO");
        XMM_CHECK("taskschd ITaskDefinition bad out");
        CHECK(com_refcount((IUnknown *)def) == def_rc0, "def refcount leaked on bad out");

        IRegistrationInfo *ri = NULL;
        ITaskSettings *st = NULL;
        ITriggerCollection *tc = NULL;
        IActionCollection *ac = NULL;
        CHECK(ITaskDefinition_get_RegistrationInfo(def, &ri) == S_OK && ri != NULL, "get_RegistrationInfo");
        CHECK(ITaskDefinition_get_Settings(def, &st) == S_OK && st != NULL, "get_Settings");
        CHECK(ITaskDefinition_get_Triggers(def, &tc) == S_OK && tc != NULL, "get_Triggers");
        CHECK(ITaskDefinition_get_Actions(def, &ac) == S_OK && ac != NULL, "get_Actions");

        if (ri) {
            BSTR d = SysAllocString(L"Com33 desc");
            CHECK(IRegistrationInfo_put_Description(ri, d) == S_OK, "put_Description");
            SysFreeString(d);
            CHECK(FAILED(IRegistrationInfo_get_Description(ri, (BSTR *)g_ro_page)), "get_Description RO");
            CHECK(FAILED(IRegistrationInfo_get_SecurityDescriptor(ri, (VARIANT *)g_ro_page)), "get_SD RO");
            BSTR got = NULL;
            CHECK(IRegistrationInfo_get_Description(ri, &got) == S_OK && got && !wcscmp(got, L"Com33 desc"), "get_Description happy");
            SysFreeString(got);
            IRegistrationInfo_Release(ri);
        }

        if (st) {
            /* Exercises TaskSettings::get_Compatibility (SysvScopedLock) + IdleSettings + NetworkSettings */
            TASK_COMPATIBILITY compat = TASK_COMPATIBILITY_AT;
            XMM_BEGIN();
            CHECK(FAILED(ITaskSettings_get_Compatibility(st, (TASK_COMPATIBILITY *)g_ro_page)), "get_Compatibility RO");
            CHECK(FAILED(ITaskSettings_get_Compatibility(st, (TASK_COMPATIBILITY *)g_na_page)), "get_Compatibility NA");
            CHECK(ITaskSettings_get_Compatibility(st, &compat) == S_OK, "get_Compatibility happy");
            CHECK(FAILED(ITaskSettings_get_IdleSettings(st, (IIdleSettings **)g_ro_page)), "get_IdleSettings RO");
            CHECK(FAILED(ITaskSettings_get_NetworkSettings(st, (INetworkSettings **)g_ro_page)), "get_NetworkSettings RO");
            IIdleSettings *idle = NULL;
            CHECK(ITaskSettings_get_IdleSettings(st, &idle) == S_OK && idle != NULL, "get_IdleSettings happy");
            if (idle) {
                CHECK(FAILED(IIdleSettings_get_IdleDuration(idle, (BSTR *)g_ro_page)), "get_IdleDuration RO");
                BSTR idur = NULL;
                CHECK(IIdleSettings_get_IdleDuration(idle, &idur) == S_OK && idur != NULL, "get_IdleDuration happy");
                SysFreeString(idur);
                IIdleSettings_Release(idle);
            }
            XMM_CHECK("taskschd ITaskSettings");
            ITaskSettings_Release(st);
        }

        if (tc) {
            LONG cnt0 = -1, cnt1 = -1;
            CHECK(FAILED(ITriggerCollection_get_Count(tc, (LONG *)g_ro_page)), "tc get_Count RO");
            CHECK(ITriggerCollection_get_Count(tc, &cnt0) == S_OK && cnt0 == 0, "tc count 0");
            /* TriggerCollection::Create rollback on RO out-ptr */
            CHECK(FAILED(ITriggerCollection_Create(tc, TASK_TRIGGER_EVENT, (ITrigger **)g_ro_page)), "tc Create RO");
            CHECK(ITriggerCollection_get_Count(tc, &cnt1) == S_OK && cnt1 == 0, "tc count unchanged after RO");

            ITrigger *ev_tr = NULL, *mo_tr = NULL, *md_tr = NULL, *tm_tr = NULL;
            CHECK(ITriggerCollection_Create(tc, TASK_TRIGGER_EVENT, &ev_tr) == S_OK && ev_tr != NULL, "tc Create EVENT");
            CHECK(ITriggerCollection_Create(tc, TASK_TRIGGER_MONTHLY, &mo_tr) == S_OK && mo_tr != NULL, "tc Create MONTHLY");
            CHECK(ITriggerCollection_Create(tc, TASK_TRIGGER_MONTHLYDOW, &md_tr) == S_OK && md_tr != NULL, "tc Create MONTHLYDOW");
            CHECK(ITriggerCollection_Create(tc, TASK_TRIGGER_TIME, &tm_tr) == S_OK && tm_tr != NULL, "tc Create TIME");
            if (tm_tr) {
                BSTR sb = SysAllocString(L"2026-01-01T12:00:00");
                CHECK(ITrigger_put_StartBoundary(tm_tr, sb) == S_OK, "tm_tr put_StartBoundary");
                SysFreeString(sb);
                ITrigger_Release(tm_tr);
            }

            if (ev_tr) {
                /* Exercises TriggerT::get_Type (SysvScopedLock) + get_Repetition + ValueQueries rollback */
                TASK_TRIGGER_TYPE2 tt = TASK_TRIGGER_EVENT;
                XMM_BEGIN();
                CHECK(FAILED(ITrigger_get_Type(ev_tr, (TASK_TRIGGER_TYPE2 *)g_ro_page)), "tr get_Type RO");
                CHECK(ITrigger_get_Type(ev_tr, &tt) == S_OK && tt == TASK_TRIGGER_EVENT, "tr get_Type happy");
                CHECK(FAILED(ITrigger_get_Repetition(ev_tr, NULL)), "tr get_Repetition NULL");
                CHECK(FAILED(ITrigger_get_Repetition(ev_tr, (IRepetitionPattern **)g_ro_page)), "tr get_Repetition RO");
                IRepetitionPattern *rep = NULL;
                CHECK(ITrigger_get_Repetition(ev_tr, &rep) == S_OK && rep != NULL, "tr get_Repetition happy");
                if (rep) {
                    CHECK(FAILED(IRepetitionPattern_get_Interval(rep, (BSTR *)g_ro_page)), "rep get_Interval RO");
                    IRepetitionPattern_Release(rep);
                }
                IEventTrigger *et = NULL;
                CHECK(ITrigger_QueryInterface(ev_tr, &IID_IEventTrigger, (void **)&et) == S_OK && et != NULL, "QI IEventTrigger");
                if (et) {
                    CHECK(FAILED(IEventTrigger_get_ValueQueries(et, (ITaskNamedValueCollection **)g_ro_page)), "get_ValueQueries RO");
                    ITaskNamedValueCollection *nvc = NULL;
                    CHECK(IEventTrigger_get_ValueQueries(et, &nvc) == S_OK && nvc != NULL, "get_ValueQueries happy");
                    if (nvc) {
                        BSTR k = SysAllocString(L"k1"), v = SysAllocString(L"v1");
                        LONG nvc_cnt = -1;
                        CHECK(FAILED(ITaskNamedValueCollection_Create(nvc, k, v, (ITaskNamedValuePair **)g_ro_page)), "nvc Create RO");
                        CHECK(ITaskNamedValueCollection_get_Count(nvc, &nvc_cnt) == S_OK && nvc_cnt == 0, "nvc Create RO rollback");
                        ITaskNamedValuePair *nvp = NULL;
                        CHECK(ITaskNamedValueCollection_Create(nvc, k, v, &nvp) == S_OK && nvp != NULL, "nvc Create happy");
                        if (nvp) {
                            CHECK(FAILED(ITaskNamedValuePair_get_Name(nvp, (BSTR *)g_ro_page)), "nvp get_Name RO");
                            CHECK(FAILED(ITaskNamedValuePair_get_Value(nvp, (BSTR *)g_ro_page)), "nvp get_Value RO");
                            BSTR gn = NULL, gv = NULL;
                            CHECK(ITaskNamedValuePair_get_Name(nvp, &gn) == S_OK && gn && !wcscmp(gn, L"k1"), "nvp get_Name happy");
                            CHECK(ITaskNamedValuePair_get_Value(nvp, &gv) == S_OK && gv && !wcscmp(gv, L"v1"), "nvp get_Value happy");
                            SysFreeString(gn); SysFreeString(gv);
                            ITaskNamedValuePair_Release(nvp);
                        }
                        SysFreeString(k); SysFreeString(v);
                        ITaskNamedValueCollection_Release(nvc);
                    }
                    IEventTrigger_Release(et);
                }
                XMM_CHECK("taskschd EventTrigger");
                ITrigger_Release(ev_tr);
            }

            if (mo_tr) {
                IMonthlyTrigger *mt = NULL;
                CHECK(ITrigger_QueryInterface(mo_tr, &IID_IMonthlyTrigger, (void **)&mt) == S_OK && mt != NULL, "QI IMonthlyTrigger");
                if (mt) {
                    typedef HRESULT (WINAPI *fn_get_dom)(IMonthlyTrigger *, LONG *);
                    fn_get_dom pGetDom = (fn_get_dom)(void *)mt->lpVtbl->get_DaysOfMonth;
                    CHECK(FAILED(pGetDom(mt, (LONG *)g_ro_page)), "mt get_DaysOfMonth RO");
                    CHECK(FAILED(IMonthlyTrigger_get_MonthsOfYear(mt, (short *)g_ro_page)), "mt get_MonthsOfYear RO");
                    LONG dom = 0; short moy = 0;
                    CHECK(pGetDom(mt, &dom) == S_OK, "mt get_DaysOfMonth happy");
                    CHECK(IMonthlyTrigger_get_MonthsOfYear(mt, &moy) == S_OK, "mt get_MonthsOfYear happy");
                    IMonthlyTrigger_Release(mt);
                }
                ITrigger_Release(mo_tr);
            }

            if (md_tr) {
                IMonthlyDOWTrigger *mdt = NULL;
                CHECK(ITrigger_QueryInterface(md_tr, &IID_IMonthlyDOWTrigger, (void **)&mdt) == S_OK && mdt != NULL, "QI IMonthlyDOWTrigger");
                if (mdt) {
                    CHECK(FAILED(IMonthlyDOWTrigger_get_DaysOfWeek(mdt, (short *)g_ro_page)), "mdt get_DaysOfWeek RO");
                    CHECK(FAILED(IMonthlyDOWTrigger_get_WeeksOfMonth(mdt, (short *)g_ro_page)), "mdt get_WeeksOfMonth RO");
                    CHECK(FAILED(IMonthlyDOWTrigger_get_MonthsOfYear(mdt, (short *)g_ro_page)), "mdt get_MonthsOfYear RO");
                    IMonthlyDOWTrigger_Release(mdt);
                }
                ITrigger_Release(md_tr);
            }

            /* IEnumVARIANT multi-out non-clobber & Clone fault-safety */
            IUnknown *eu = NULL;
            CHECK(FAILED(ITriggerCollection_get__NewEnum(tc, (IUnknown **)g_ro_page)), "tc get__NewEnum RO");
            CHECK(ITriggerCollection_get__NewEnum(tc, &eu) == S_OK && eu != NULL, "tc get__NewEnum happy");
            if (eu) {
                IEnumVARIANT *ev = NULL;
                CHECK(IUnknown_QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev != NULL, "QI IEnumVARIANT");
                IUnknown_Release(eu);
                if (ev) {
                    ULONG ev_rc0 = com_refcount((IUnknown *)ev);
                    VARIANT v_sent;
                    v_sent.vt = VT_I4; v_sent.lVal = 0x13572468;
                    ULONG f_sent = 0x76543210u;
                    CHECK(FAILED(IEnumVARIANT_Next(ev, 1, &v_sent, (ULONG *)g_ro_page)), "EnumVar Next RO fetched");
                    CHECK(v_sent.vt == VT_I4 && v_sent.lVal == 0x13572468, "EnumVar Next RO fetched clobbered rgVar");
                    CHECK(FAILED(IEnumVARIANT_Next(ev, 1, (VARIANT *)g_ro_page, &f_sent)), "EnumVar Next RO rgVar");
                    CHECK(f_sent == 0x76543210u, "EnumVar Next RO rgVar clobbered fetched");
                    CHECK(FAILED(IEnumVARIANT_Clone(ev, NULL)), "EnumVar Clone NULL");
                    CHECK(FAILED(IEnumVARIANT_Clone(ev, (IEnumVARIANT **)g_ro_page)), "EnumVar Clone RO");
                    CHECK(com_refcount((IUnknown *)ev) == ev_rc0, "EnumVar refcount leaked");
                    VARIANT v_out;
                    VariantInit(&v_out);
                    ULONG got = 0;
                    CHECK(IEnumVARIANT_Next(ev, 1, &v_out, &got) == S_OK && got == 1 && v_out.vt == VT_DISPATCH, "EnumVar Next happy");
                    VariantClear(&v_out);
                    IEnumVARIANT *ev2 = NULL;
                    CHECK(IEnumVARIANT_Clone(ev, &ev2) == S_OK && ev2 != NULL, "EnumVar Clone happy");
                    if (ev2) IEnumVARIANT_Release(ev2);
                    IEnumVARIANT_Release(ev);
                }
            }
            ITriggerCollection_Release(tc);
        }

        if (ac) {
            LONG ac_cnt = -1;
            CHECK(FAILED(IActionCollection_Create(ac, TASK_ACTION_EXEC, (IAction **)g_ro_page)), "ac Create RO");
            CHECK(IActionCollection_get_Count(ac, &ac_cnt) == S_OK && ac_cnt == 0, "ac Create RO rollback");
            IAction *act = NULL;
            CHECK(IActionCollection_Create(ac, TASK_ACTION_EXEC, &act) == S_OK && act != NULL, "ac Create EXEC");
            if (act) {
                IExecAction *ea = NULL;
                CHECK(IAction_QueryInterface(act, &IID_IExecAction, (void **)&ea) == S_OK && ea != NULL, "QI IExecAction");
                if (ea) {
                    BSTR p = SysAllocString(L"cmd.exe");
                    CHECK(IExecAction_put_Path(ea, p) == S_OK, "put_Path");
                    SysFreeString(p);
                    CHECK(FAILED(IExecAction_get_Path(ea, (BSTR *)g_ro_page)), "get_Path RO");
                    BSTR gp = NULL;
                    CHECK(IExecAction_get_Path(ea, &gp) == S_OK && gp && !wcscmp(gp, L"cmd.exe"), "get_Path happy");
                    SysFreeString(gp);
                    IExecAction_Release(ea);
                }
                IAction_Release(act);
            }
            IActionCollection_Release(ac);
        }

        /* ITaskFolder::CreateFolder rollback + IRegisteredTask::GetRunTimes multi-out non-clobber */
        BSTR b_root = SysAllocString(L"\\");
        ITaskFolder *root = NULL;
        CHECK(FAILED(ITaskService_GetFolder(svc, b_root, (ITaskFolder **)g_ro_page)), "GetFolder RO");
        CHECK(ITaskService_GetFolder(svc, b_root, &root) == S_OK && root != NULL, "GetFolder root");
        SysFreeString(b_root);
        if (root) {
            BSTR b_rb = SysAllocString(L"TitaniaH88Com33Rollback");
            CHECK(FAILED(ITaskFolder_CreateFolder(root, b_rb, vnull, (ITaskFolder **)g_ro_page)), "CreateFolder RO");
            ITaskFolder *probe_f = NULL;
            CHECK(FAILED(ITaskFolder_GetFolder(root, b_rb, &probe_f)) && probe_f == NULL, "CreateFolder RO rolled back");
            SysFreeString(b_rb);

            BSTR b_sub = SysAllocString(L"TitaniaH88Com33");
            ITaskFolder_DeleteFolder(root, b_sub, 0);
            ITaskFolder *sub = NULL;
            CHECK(ITaskFolder_CreateFolder(root, b_sub, vnull, &sub) == S_OK && sub != NULL, "CreateFolder happy");
            if (sub) {
                BSTR b_tn = SysAllocString(L"Com33Task");
                CHECK(FAILED(ITaskFolder_RegisterTaskDefinition(sub, b_tn, def, TASK_CREATE_OR_UPDATE,
                    vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vnull, (IRegisteredTask **)g_ro_page)), "RegTaskDef RO");
                IRegisteredTask *rt = NULL;
                CHECK(ITaskFolder_RegisterTaskDefinition(sub, b_tn, def, TASK_CREATE_OR_UPDATE,
                    vnull, vnull, TASK_LOGON_INTERACTIVE_TOKEN, vnull, &rt) == S_OK && rt != NULL, "RegTaskDef happy");
                if (rt) {
                    ULONG rt_rc0 = com_refcount((IUnknown *)rt);
                    CHECK(FAILED(IRegisteredTask_get_Name(rt, (BSTR *)g_ro_page)), "rt get_Name RO");
                    CHECK(FAILED(IRegisteredTask_get_Xml(rt, (BSTR *)g_ro_page)), "rt get_Xml RO");
                    CHECK(FAILED(IRegisteredTask_get_Definition(rt, (ITaskDefinition **)g_ro_page)), "rt get_Def RO");
                    CHECK(FAILED(IRegisteredTask_get_State(rt, (TASK_STATE *)g_ro_page)), "rt get_State RO");
                    CHECK(com_refcount((IUnknown *)rt) == rt_rc0, "rt refcount leaked");

                    /* GetRunTimes multi-out non-clobber & bad SYSTEMTIME input */
                    SYSTEMTIME st0 = { 2026, 1, 0, 1, 0, 0, 0, 0 };
                    SYSTEMTIME st1 = { 2026, 1, 0, 2, 0, 0, 0, 0 };
                    DWORD cnt_s = 0x12345678u;
                    LPSYSTEMTIME times_s = (LPSYSTEMTIME)(uintptr_t)0xdeadbeefULL;
                    XMM_BEGIN();
                    CHECK(FAILED(IRegisteredTask_GetRunTimes(rt, &st0, &st1, (DWORD *)g_ro_page, &times_s)), "GetRunTimes RO pCount");
                    CHECK(times_s == (LPSYSTEMTIME)(uintptr_t)0xdeadbeefULL, "GetRunTimes RO pCount clobbered pRunTimes");
                    CHECK(FAILED(IRegisteredTask_GetRunTimes(rt, &st0, &st1, &cnt_s, (LPSYSTEMTIME *)g_ro_page)), "GetRunTimes RO pRunTimes");
                    CHECK(cnt_s == 0x12345678u, "GetRunTimes RO pRunTimes clobbered pCount");
                    CHECK(FAILED(IRegisteredTask_GetRunTimes(rt, (LPSYSTEMTIME)g_na_page, &st1, &cnt_s, &times_s)), "GetRunTimes NA pstStart");
                    DWORD got_cnt = 10;
                    LPSYSTEMTIME got_times = NULL;
                    CHECK(IRegisteredTask_GetRunTimes(rt, &st0, &st1, &got_cnt, &got_times) == S_OK && got_cnt == 1 && got_times != NULL, "GetRunTimes happy");
                    if (got_times) CoTaskMemFree(got_times);
                    XMM_CHECK("taskschd IRegisteredTask::GetRunTimes");

                    IRegisteredTask_Release(rt);
                    ITaskFolder_DeleteTask(sub, b_tn, 0);
                }
                SysFreeString(b_tn);
                ITaskFolder_Release(sub);
                ITaskFolder_DeleteFolder(root, b_sub, 0);
            }
            SysFreeString(b_sub);
            ITaskFolder_Release(root);
        }

        ITaskDefinition_Release(def);
    }

    check_ro_untouched("taskschd end");
    ITaskService_Release(svc);
}

/* ============================================================ 2. shell32_pidl */

typedef HRESULT (WINAPI *fn_SHGetAttributesFromDataObject)(IDataObject *, DWORD, DWORD *, UINT *);
typedef HRESULT (WINAPI *fn_SHGetTemporaryPropertyForItem)(IShellItem *, const PROPERTYKEY *, PROPVARIANT *);
typedef HRESULT (WINAPI *fn_SHSetTemporaryPropertyForItem)(IShellItem *, const PROPERTYKEY *, const PROPVARIANT *);
typedef HRESULT (WINAPI *fn_SHBindToFolderIDListParent)(IShellFolder *, LPCITEMIDLIST, REFIID, void **, LPCITEMIDLIST *);
typedef HRESULT (WINAPI *fn_SHBindToFolderIDListParentEx)(IShellFolder *, LPCITEMIDLIST, IBindCtx *, REFIID, void **, LPCITEMIDLIST *);
typedef HRESULT (WINAPI *fn_SHGetKnownFolderIDList)(const GUID *, DWORD, HANDLE, LPITEMIDLIST *);
typedef HRESULT (WINAPI *fn_SHCreateItemInKnownFolder)(const GUID *, DWORD, LPCWSTR, REFIID, void **);
typedef HRESULT (WINAPI *fn_SHCreateItemFromRelativeName)(IShellItem *, LPCWSTR, IBindCtx *, REFIID, void **);
typedef HRESULT (WINAPI *fn_SHCreateItemWithParent)(LPCITEMIDLIST, IShellFolder *, LPCITEMIDLIST, REFIID, void **);
typedef HRESULT (WINAPI *fn_SHCreateShellItemArrayFromIDLists)(UINT, LPCITEMIDLIST *, IShellItemArray **);
typedef HRESULT (WINAPI *fn_SHCreateDataObject)(LPCITEMIDLIST, UINT, LPCITEMIDLIST *, IDataObject *, REFIID, void **);
typedef HRESULT (WINAPI *fn_SHCreateStdEnumFmtEtc)(UINT, const FORMATETC *, IEnumFORMATETC **);
typedef HRESULT (WINAPI *fn_SHGetIDListFromObject)(IUnknown *, LPITEMIDLIST *);
typedef HRESULT (WINAPI *fn_SHGetItemFromObject)(IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *fn_SHGetNameFromIDList)(LPCITEMIDLIST, SIGDN, PWSTR *);
typedef HRESULT (WINAPI *fn_SHCreateItemFromIDList)(LPCITEMIDLIST, REFIID, void **);
typedef HRESULT (WINAPI *fn_SHCreateItemFromParsingName)(PCWSTR, IBindCtx *, REFIID, void **);
typedef HRESULT (WINAPI *fn_SHGetRealIDL)(IShellFolder *, LPCITEMIDLIST, LPITEMIDLIST *);

static void test_shell32_pidl(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "LoadLibraryA(shell32.dll) failed");
    if (!sh) return;

    fn_SHGetKnownFolderIDList pGetKFIDList = (fn_SHGetKnownFolderIDList)GetProcAddress(sh, "SHGetKnownFolderIDList");
    fn_SHCreateItemFromParsingName pCreateItemParse = (fn_SHCreateItemFromParsingName)GetProcAddress(sh, "SHCreateItemFromParsingName");
    fn_SHCreateItemFromIDList pCreateItemIDL = (fn_SHCreateItemFromIDList)GetProcAddress(sh, "SHCreateItemFromIDList");
    fn_SHCreateItemWithParent pCreateItemParent = (fn_SHCreateItemWithParent)GetProcAddress(sh, "SHCreateItemWithParent");
    fn_SHCreateItemFromRelativeName pCreateItemRel = (fn_SHCreateItemFromRelativeName)GetProcAddress(sh, "SHCreateItemFromRelativeName");
    fn_SHCreateItemInKnownFolder pCreateItemKF = (fn_SHCreateItemInKnownFolder)GetProcAddress(sh, "SHCreateItemInKnownFolder");
    fn_SHGetIDListFromObject pGetIDLObj = (fn_SHGetIDListFromObject)GetProcAddress(sh, "SHGetIDListFromObject");
    fn_SHGetItemFromObject pGetItemObj = (fn_SHGetItemFromObject)GetProcAddress(sh, "SHGetItemFromObject");
    fn_SHGetNameFromIDList pGetNameIDL = (fn_SHGetNameFromIDList)GetProcAddress(sh, "SHGetNameFromIDList");
    fn_SHBindToFolderIDListParent pBindParent = (fn_SHBindToFolderIDListParent)GetProcAddress(sh, "SHBindToFolderIDListParent");
    fn_SHBindToFolderIDListParentEx pBindParentEx = (fn_SHBindToFolderIDListParentEx)GetProcAddress(sh, "SHBindToFolderIDListParentEx");
    fn_SHCreateShellItemArrayFromIDLists pCreateArr = (fn_SHCreateShellItemArrayFromIDLists)GetProcAddress(sh, "SHCreateShellItemArrayFromIDLists");
    fn_SHCreateDataObject pCreateDO = (fn_SHCreateDataObject)GetProcAddress(sh, "SHCreateDataObject");
    fn_SHCreateStdEnumFmtEtc pCreateStdFmt = (fn_SHCreateStdEnumFmtEtc)GetProcAddress(sh, "SHCreateStdEnumFmtEtc");
    fn_SHGetAttributesFromDataObject pGetAttrDO = (fn_SHGetAttributesFromDataObject)GetProcAddress(sh, "SHGetAttributesFromDataObject");
    fn_SHGetTemporaryPropertyForItem pGetTmpProp = (fn_SHGetTemporaryPropertyForItem)GetProcAddress(sh, "SHGetTemporaryPropertyForItem");
    fn_SHSetTemporaryPropertyForItem pSetTmpProp = (fn_SHSetTemporaryPropertyForItem)GetProcAddress(sh, "SHSetTemporaryPropertyForItem");
    fn_SHGetRealIDL pGetRealIDL = (fn_SHGetRealIDL)GetProcAddress(sh, "SHGetRealIDL");
    CHECK(pGetKFIDList && pCreateItemParse && pCreateItemIDL && pCreateItemParent && pCreateItemRel &&
          pCreateItemKF && pGetIDLObj && pGetItemObj && pGetNameIDL && pBindParent && pBindParentEx &&
          pCreateArr && pCreateDO && pCreateStdFmt && pGetAttrDO && pGetTmpProp && pSetTmpProp && pGetRealIDL,
          "shell32_pidl exports missing");
    if (!pGetKFIDList || !pCreateItemParse || !pCreateItemIDL || !pCreateArr || !pCreateDO) return;

    /* Create a temp dir + temp file for real filesystem PIDL/IShellItem round-trips */
    WCHAR tmp_dir[MAX_PATH], sub_dir[MAX_PATH], file_path[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(tlen > 0 && tlen < MAX_PATH - 40, "GetTempPathW");
    swprintf(sub_dir, MAX_PATH, L"%lsh88_com33_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sub_dir, NULL);
    swprintf(file_path, MAX_PATH, L"%ls\\sample.txt", sub_dir);
    HANDLE hf = CreateFileW(file_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "hello-com33", 11, &wr, NULL);
        CloseHandle(hf);
    }

    /* 1) PIDL helper exports: fault-safety + happy path + XMM6-15 */
    LPITEMIDLIST pidl_file = NULL, pidl_dir = NULL;
    ULONG sfgao_sent = 0x55aa3311u;
    LPITEMIDLIST pidl_sent = (LPITEMIDLIST)(uintptr_t)0xdeadbeefULL;
    XMM_BEGIN();
    CHECK(ILGetNext(NULL) == NULL, "ILGetNext NULL");
    CHECK(ILGetNext((LPCITEMIDLIST)g_na_page) == NULL, "ILGetNext NA");
    CHECK(ILRemoveLastID(NULL) == FALSE, "ILRemoveLastID NULL");
    CHECK(ILRemoveLastID((LPITEMIDLIST)g_ro_page) == FALSE, "ILRemoveLastID RO");
    CHECK(ILRemoveLastID((LPITEMIDLIST)g_na_page) == FALSE, "ILRemoveLastID NA");
    CHECK(ILCloneFirst(NULL) == NULL, "ILCloneFirst NULL");
    CHECK(ILCloneFirst((LPCITEMIDLIST)g_na_page) == NULL, "ILCloneFirst NA");
    CHECK(ILCombine(NULL, NULL) == NULL, "ILCombine NULL/NULL");
    CHECK(ILCombine((LPCITEMIDLIST)g_na_page, NULL) == NULL, "ILCombine NA/NULL");
    CHECK(ILCombine(NULL, (LPCITEMIDLIST)g_na_page) == NULL, "ILCombine NULL/NA");
    CHECK(ILAppendID(NULL, (const SHITEMID *)g_na_page, TRUE) == NULL, "ILAppendID NA");

    /* SHParseDisplayName multi-out non-clobber */
    CHECK(FAILED(SHParseDisplayName(file_path, NULL, (LPITEMIDLIST *)g_ro_page, SFGAO_FILESYSTEM, &sfgao_sent)), "SHParseDisplayName RO ppidl");
    CHECK(sfgao_sent == 0x55aa3311u, "SHParseDisplayName RO ppidl clobbered psfgaoOut");
    CHECK(FAILED(SHParseDisplayName(file_path, NULL, &pidl_sent, SFGAO_FILESYSTEM, (ULONG *)g_ro_page)), "SHParseDisplayName RO sfgao");
    CHECK(pidl_sent == (LPITEMIDLIST)(uintptr_t)0xdeadbeefULL, "SHParseDisplayName RO sfgao clobbered ppidl");
    CHECK(FAILED(SHParseDisplayName((LPCWSTR)g_na_page, NULL, &pidl_sent, 0, NULL)) && pidl_sent == NULL, "SHParseDisplayName NA name");

    ULONG sfgao_out = 0;
    CHECK(SHParseDisplayName(file_path, NULL, &pidl_file, SFGAO_FILESYSTEM, &sfgao_out) == S_OK && pidl_file != NULL, "SHParseDisplayName file");
    CHECK(SHParseDisplayName(sub_dir, NULL, &pidl_dir, 0, NULL) == S_OK && pidl_dir != NULL, "SHParseDisplayName dir");
    XMM_CHECK("shell32_pidl IL* & SHParseDisplayName");
    check_ro_untouched("shell32_pidl IL* & SHParseDisplayName");

    if (pidl_file && pidl_dir) {
        CHECK(ILIsParent((LPCITEMIDLIST)g_na_page, pidl_file, FALSE) == FALSE, "ILIsParent NA");
        CHECK(ILFindChild((LPITEMIDLIST)g_na_page, pidl_file) == NULL, "ILFindChild NA");
        CHECK(ILIsEqual((LPCITEMIDLIST)g_na_page, pidl_file) == FALSE, "ILIsEqual NA");
        LPITEMIDLIST dup = ILClone(pidl_file);
        CHECK(dup != NULL && ILIsEqual(dup, pidl_file), "ILClone/ILIsEqual happy");
        CHECK(ILRemoveLastID(dup) == TRUE && ILIsEqual(dup, pidl_dir), "ILRemoveLastID happy");
        ILFree(dup);
    }

    /* 2) SHGetKnownFolderIDList / SHGetNameFromIDList / SHBindToFolderIDListParent(Ex) */
    XMM_BEGIN();
    CHECK(FAILED(pGetKFIDList(&kFOLDERID_Desktop, 0, NULL, NULL)), "GetKFIDList NULL");
    CHECK(FAILED(pGetKFIDList(&kFOLDERID_Desktop, 0, NULL, (LPITEMIDLIST *)g_ro_page)), "GetKFIDList RO");
    CHECK(FAILED(pGetKFIDList(&kFOLDERID_Desktop, 0, NULL, (LPITEMIDLIST *)g_na_page)), "GetKFIDList NA");
    pidl_sent = (LPITEMIDLIST)(uintptr_t)0xdeadbeefULL;
    CHECK(FAILED(pGetKFIDList((const GUID *)g_na_page, 0, NULL, &pidl_sent)) && pidl_sent == NULL, "GetKFIDList NA rfid");
    LPITEMIDLIST kf_desk = NULL, kf_win = NULL;
    CHECK(pGetKFIDList(&kFOLDERID_Desktop, 0, NULL, &kf_desk) == S_OK && kf_desk != NULL, "GetKFIDList Desktop");
    CHECK(pGetKFIDList(&kFOLDERID_Windows, 0, NULL, &kf_win) == S_OK && kf_win != NULL, "GetKFIDList Windows");
    if (kf_desk) CoTaskMemFree(kf_desk);
    if (kf_win) CoTaskMemFree(kf_win);

    CHECK(FAILED(pGetNameIDL(pidl_file, SIGDN_FILESYSPATH, (PWSTR *)g_ro_page)), "GetNameIDL RO");
    CHECK(FAILED(pGetNameIDL((LPCITEMIDLIST)g_na_page, SIGDN_FILESYSPATH, (PWSTR *)g_ro_page)), "GetNameIDL NA/RO");
    PWSTR nm = NULL;
    CHECK(pGetNameIDL(pidl_file, SIGDN_FILESYSPATH, &nm) == S_OK && nm != NULL, "GetNameIDL happy");
    if (nm) CoTaskMemFree(nm);

    void *pv_sent = (void *)(uintptr_t)0xdeadbeefULL;
    LPCITEMIDLIST last_sent = (LPCITEMIDLIST)(uintptr_t)0xcafebabeULL;
    CHECK(FAILED(pBindParent(NULL, pidl_file, &IID_IShellFolder, (void **)g_ro_page, &last_sent)), "BindParent RO ppv");
    CHECK(last_sent == (LPCITEMIDLIST)(uintptr_t)0xcafebabeULL, "BindParent RO ppv clobbered ppidlLast");
    CHECK(FAILED(pBindParent(NULL, pidl_file, &IID_IShellFolder, &pv_sent, (LPCITEMIDLIST *)g_ro_page)), "BindParent RO ppidlLast");
    CHECK(pv_sent == (void *)(uintptr_t)0xdeadbeefULL, "BindParent RO ppidlLast clobbered ppv");
    CHECK(FAILED(pBindParentEx(NULL, pidl_file, NULL, &IID_IShellFolder, (void **)g_ro_page, &last_sent)), "BindParentEx RO ppv");
    CHECK(last_sent == (LPCITEMIDLIST)(uintptr_t)0xcafebabeULL, "BindParentEx RO ppv clobbered ppidlLast");
    IShellFolder *psf_parent = NULL;
    LPCITEMIDLIST pidl_last = NULL;
    CHECK(pBindParent(NULL, pidl_file, &IID_IShellFolder, (void **)&psf_parent, &pidl_last) == S_OK && psf_parent && pidl_last, "BindParent happy");
    if (psf_parent) {
        CHECK(FAILED(pGetRealIDL(psf_parent, pidl_last, (LPITEMIDLIST *)g_ro_page)), "SHGetRealIDL RO");
        CHECK(FAILED(pGetRealIDL(psf_parent, pidl_last, NULL)), "SHGetRealIDL NULL");
        LPITEMIDLIST real_idl = NULL;
        CHECK(pGetRealIDL(psf_parent, pidl_last, &real_idl) == S_OK && real_idl != NULL, "SHGetRealIDL happy");
        if (real_idl) CoTaskMemFree(real_idl);
        IShellFolder_Release(psf_parent);
    }
    XMM_CHECK("shell32_pidl KF/BindParent/RealIDL");
    check_ro_untouched("shell32_pidl KF/BindParent/RealIDL");

    /* 3) IShellItem / IShellItem2 / IPersistIDList / IPropertyStore / ITransferDestination / IEnumShellItems */
    XMM_BEGIN();
    CHECK(FAILED(pCreateItemParse(file_path, NULL, &IID_IShellItem2, (void **)g_ro_page)), "CreateItemParse RO");
    CHECK(FAILED(pCreateItemParse((PCWSTR)g_na_page, NULL, &IID_IShellItem2, &pv_sent)) && pv_sent == NULL, "CreateItemParse NA path");
    CHECK(FAILED(pCreateItemIDL(pidl_file, &IID_IShellItem2, (void **)g_ro_page)), "CreateItemIDL RO");
    CHECK(FAILED(pCreateItemParent(pidl_dir, NULL, pidl_file, &IID_IShellItem2, (void **)g_ro_page)), "CreateItemParent RO");
    CHECK(FAILED(pCreateItemKF(&kFOLDERID_Desktop, 0, NULL, &IID_IShellItem, (void **)g_ro_page)), "CreateItemKF RO");
    XMM_CHECK("shell32_pidl CreateItem bad outs");

    IShellItem2 *si_dir = NULL, *si_file = NULL;
    CHECK(pCreateItemParse(sub_dir, NULL, &IID_IShellItem2, (void **)&si_dir) == S_OK && si_dir != NULL, "CreateItemParse dir");
    CHECK(pCreateItemParse(file_path, NULL, &IID_IShellItem2, (void **)&si_file) == S_OK && si_file != NULL, "CreateItemParse file");

    if (si_dir && si_file) {
        ULONG si_rc0 = com_refcount((IUnknown *)si_file);
        XMM_BEGIN();
        CHECK(FAILED(IShellItem2_QueryInterface(si_file, &IID_IShellItem, (void **)g_ro_page)), "si QI RO");
        CHECK(FAILED(IShellItem2_QueryInterface(si_file, &IID_IShellItem, (void **)g_na_page)), "si QI NA");
        pv_sent = (void *)(uintptr_t)0xdeadbeefULL;
        CHECK(IShellItem2_QueryInterface(si_file, &kIID_UnknownBogus, &pv_sent) == E_NOINTERFACE && pv_sent == NULL, "si QI bogus");
        CHECK(com_refcount((IUnknown *)si_file) == si_rc0, "si QI refcount leaked");

        CHECK(FAILED(pCreateItemRel((IShellItem *)si_dir, L"sample.txt", NULL, &IID_IShellItem, (void **)g_ro_page)), "CreateItemRel RO");
        IShellItem *si_rel = NULL;
        CHECK(pCreateItemRel((IShellItem *)si_dir, L"sample.txt", NULL, &IID_IShellItem, (void **)&si_rel) == S_OK && si_rel != NULL, "CreateItemRel happy");
        if (si_rel) IShellItem_Release(si_rel);

        /* SHGetIDListFromObject / SHGetItemFromObject */
        CHECK(FAILED(pGetIDLObj((IUnknown *)si_file, (LPITEMIDLIST *)g_ro_page)), "GetIDLObj RO");
        CHECK(FAILED(pGetIDLObj((IUnknown *)g_na_page, &pidl_sent)) && pidl_sent == NULL, "GetIDLObj NA obj");
        LPITEMIDLIST idl_back = NULL;
        CHECK(pGetIDLObj((IUnknown *)si_file, &idl_back) == S_OK && idl_back != NULL, "GetIDLObj happy");
        if (idl_back) CoTaskMemFree(idl_back);
        CHECK(FAILED(pGetItemObj((IUnknown *)si_file, &IID_IShellItem, (void **)g_ro_page)), "GetItemObj RO");
        IShellItem *si_back = NULL;
        CHECK(pGetItemObj((IUnknown *)si_file, &IID_IShellItem, (void **)&si_back) == S_OK && si_back != NULL, "GetItemObj happy");
        if (si_back) IShellItem_Release(si_back);

        /* IShellItem2 methods */
        CHECK(FAILED(IShellItem2_GetDisplayName(si_file, SIGDN_FILESYSPATH, (LPWSTR *)g_ro_page)), "si GetDisplayName RO");
        CHECK(FAILED(IShellItem2_GetParent(si_file, (IShellItem **)g_ro_page)), "si GetParent RO");
        CHECK(FAILED(IShellItem2_GetAttributes(si_file, SFGAO_FILESYSTEM, (SFGAOF *)g_ro_page)), "si GetAttributes RO");
        CHECK(FAILED(IShellItem2_Compare(si_file, (IShellItem *)si_dir, SICHINT_DISPLAY, (int *)g_ro_page)), "si Compare RO");
        CHECK(FAILED(IShellItem2_GetString(si_file, &PKEY_ItemNameDisplay, (LPWSTR *)g_ro_page)), "si GetString RO");
        CHECK(FAILED(IShellItem2_GetUInt64(si_file, &PKEY_Size, (ULONGLONG *)g_ro_page)), "si GetUInt64 RO");
        CHECK(FAILED(IShellItem2_GetFileTime(si_file, &PKEY_DateModified, (FILETIME *)g_ro_page)), "si GetFileTime RO");
        CHECK(FAILED(IShellItem2_GetPropertyStore(si_file, GPS_DEFAULT, &IID_IPropertyStore, (void **)g_ro_page)), "si GetPropertyStore RO");
        CHECK(FAILED(IShellItem2_BindToHandler(si_dir, NULL, &kBHID_Transfer, &kIID_ITransferDestination, (void **)g_ro_page)), "si BindToHandler RO");
        CHECK(com_refcount((IUnknown *)si_file) == si_rc0, "si refcount leaked");

        /* IPropertyStore happy path + RO fault-safety */
        IPropertyStore *ps = NULL;
        CHECK(IShellItem2_GetPropertyStore(si_file, GPS_DEFAULT, &IID_IPropertyStore, (void **)&ps) == S_OK && ps != NULL, "GetPropertyStore happy");
        if (ps) {
            CHECK(FAILED(IPropertyStore_GetCount(ps, (DWORD *)g_ro_page)), "ps GetCount RO");
            CHECK(FAILED(IPropertyStore_GetAt(ps, 0, (PROPERTYKEY *)g_ro_page)), "ps GetAt RO");
            CHECK(FAILED(IPropertyStore_GetValue(ps, &PKEY_ItemNameDisplay, (PROPVARIANT *)g_ro_page)), "ps GetValue RO");
            DWORD pcnt = 0;
            CHECK(IPropertyStore_GetCount(ps, &pcnt) == S_OK && pcnt > 0, "ps GetCount happy");
            IPropertyStore_Release(ps);
        }

        /* Temporary property store round-trip + RO fault-safety */
        PROPVARIANT pv_set, pv_get;
        PropVariantInit(&pv_set);
        PropVariantInit(&pv_get);
        pv_set.vt = VT_UI4;
        pv_set.ulVal = 42u;
        CHECK(pSetTmpProp((IShellItem *)si_file, &PKEY_ItemNameDisplay, &pv_set) == S_OK, "SetTmpProp happy");
        CHECK(FAILED(pGetTmpProp((IShellItem *)si_file, &PKEY_ItemNameDisplay, (PROPVARIANT *)g_ro_page)), "GetTmpProp RO");
        CHECK(pGetTmpProp((IShellItem *)si_file, &PKEY_ItemNameDisplay, &pv_get) == S_OK && pv_get.vt == VT_UI4 && pv_get.ulVal == 42u, "GetTmpProp happy");
        PropVariantClear(&pv_get);

        /* TransferStub_s32 (BHID_Transfer -> ITransferDestination) QI + non-virtual thunk + CreateItem multi-out */
        IUnknown *td = NULL;
        CHECK(IShellItem2_BindToHandler(si_dir, NULL, &kBHID_Transfer, &kIID_ITransferDestination, (void **)&td) == S_OK && td != NULL, "BindToHandler Transfer");
        if (td) {
            ULONG td_rc0 = com_refcount(td);
            CHECK(FAILED(IUnknown_QueryInterface(td, &kIID_ITransferDestination, (void **)g_ro_page)), "td QI RO");
            pv_sent = (void *)(uintptr_t)0xdeadbeefULL;
            CHECK(IUnknown_QueryInterface(td, &kIID_UnknownBogus, &pv_sent) == E_NOINTERFACE && pv_sent == NULL, "td QI bogus");
            CHECK(com_refcount(td) == td_rc0, "td QI refcount leaked");
            /* Advise (slot 3) & Unadvise (slot 4) + CreateItem (slot 5) */
            typedef HRESULT (WINAPI *fn_Advise)(void *, void *, DWORD *);
            typedef HRESULT (WINAPI *fn_Unadvise)(void *, DWORD);
            typedef HRESULT (WINAPI *fn_CreateItem)(void *, LPCWSTR, DWORD, ULONGLONG, DWORD, REFIID, void **, REFIID, void **);
            CHECK(FAILED(VCALL(td, 3, fn_Advise, NULL, (DWORD *)g_ro_page)), "td Advise RO");
            DWORD cookie = 0;
            CHECK(VCALL(td, 3, fn_Advise, td, &cookie) == S_OK && cookie != 0, "td Advise happy");
            CHECK(VCALL(td, 4, fn_Unadvise, cookie) == S_OK, "td Unadvise happy");
            void *r1 = (void *)(uintptr_t)0x11112222ULL, *r2 = (void *)(uintptr_t)0x33334444ULL;
            CHECK(FAILED(VCALL(td, 5, fn_CreateItem, L"x.bin", FILE_ATTRIBUTE_NORMAL, 0, 0,
                &IID_IShellItem, (void **)g_ro_page, &IID_IUnknown, &r2)), "td CreateItem RO ppvItem");
            CHECK(r2 == (void *)(uintptr_t)0x33334444ULL, "td CreateItem RO ppvItem clobbered ppvResources");
            CHECK(FAILED(VCALL(td, 5, fn_CreateItem, L"x.bin", FILE_ATTRIBUTE_NORMAL, 0, 0,
                &IID_IShellItem, &r1, &IID_IUnknown, (void **)g_ro_page)), "td CreateItem RO ppvResources");
            CHECK(r1 == (void *)(uintptr_t)0x11112222ULL, "td CreateItem RO ppvResources clobbered ppvItem");
            IUnknown_Release(td);
        }

        /* EnumShellItemsImpl::Next (0-spill WINAPI!) multi-out non-clobber & Clone */
        IEnumShellItems *esi = NULL;
        CHECK(IShellItem2_BindToHandler(si_dir, NULL, &kBHID_EnumItems, &IID_IEnumShellItems, (void **)&esi) == S_OK && esi != NULL, "BindToHandler EnumItems");
        if (esi) {
            IShellItem *elt_sent = (IShellItem *)(uintptr_t)0xdeadbeefULL;
            ULONG fet_sent = 0x99887766u;
            CHECK(FAILED(IEnumShellItems_Next(esi, 1, &elt_sent, (ULONG *)g_ro_page)), "esi Next RO fetched");
            CHECK(elt_sent == (IShellItem *)(uintptr_t)0xdeadbeefULL, "esi Next RO fetched clobbered rgelt");
            CHECK(FAILED(IEnumShellItems_Next(esi, 1, (IShellItem **)g_ro_page, &fet_sent)), "esi Next RO rgelt");
            CHECK(fet_sent == 0x99887766u, "esi Next RO rgelt clobbered fetched");
            CHECK(FAILED(IEnumShellItems_Clone(esi, (IEnumShellItems **)g_ro_page)), "esi Clone RO");
            IShellItem *got_it = NULL;
            ULONG got_n = 0;
            CHECK(IEnumShellItems_Next(esi, 1, &got_it, &got_n) == S_OK && got_n == 1 && got_it != NULL, "esi Next happy");
            if (got_it) IShellItem_Release(got_it);
            IEnumShellItems_Release(esi);
        }
        XMM_CHECK("shell32_pidl IShellItem2/PropStore/Transfer/EnumItems");
        check_ro_untouched("shell32_pidl IShellItem2");
    }

    /* 4) IShellItemArray + CIDLDataObject + SHGetAttributesFromDataObject + SHCreateStdEnumFmtEtc */
    if (pidl_file) {
        LPCITEMIDLIST list[1] = { pidl_file };
        XMM_BEGIN();
        CHECK(FAILED(pCreateArr(1, list, (IShellItemArray **)g_ro_page)), "CreateArr RO");
        IShellItemArray *arr = NULL;
        CHECK(pCreateArr(1, list, &arr) == S_OK && arr != NULL, "CreateArr happy");
        if (arr) {
            CHECK(FAILED(IShellItemArray_GetCount(arr, (DWORD *)g_ro_page)), "arr GetCount RO");
            CHECK(FAILED(IShellItemArray_GetItemAt(arr, 0, (IShellItem **)g_ro_page)), "arr GetItemAt RO");
            CHECK(FAILED(IShellItemArray_EnumItems(arr, (IEnumShellItems **)g_ro_page)), "arr EnumItems RO");
            DWORD cnt = 0;
            IShellItem *it0 = NULL;
            CHECK(IShellItemArray_GetCount(arr, &cnt) == S_OK && cnt == 1, "arr GetCount happy");
            CHECK(IShellItemArray_GetItemAt(arr, 0, &it0) == S_OK && it0 != NULL, "arr GetItemAt happy");
            if (it0) IShellItem_Release(it0);
            IShellItemArray_Release(arr);
        }

        CHECK(FAILED(pCreateDO(NULL, 1, list, NULL, &IID_IDataObject, (void **)g_ro_page)), "CreateDO RO");
        IDataObject *pdo = NULL;
        CHECK(pCreateDO(NULL, 1, list, NULL, &IID_IDataObject, (void **)&pdo) == S_OK && pdo != NULL, "CreateDO happy");
        if (pdo) {
            FORMATETC f_hdrop = { CF_HDROP, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            CHECK(FAILED(IDataObject_GetData(pdo, &f_hdrop, (STGMEDIUM *)g_ro_page)), "DO GetData RO");
            CHECK(FAILED(IDataObject_GetData(pdo, (FORMATETC *)g_na_page, (STGMEDIUM *)g_ro_page)), "DO GetData NA/RO");
            CHECK(FAILED(IDataObject_QueryGetData(pdo, (FORMATETC *)g_na_page)), "DO QueryGetData NA");
            CHECK(FAILED(IDataObject_EnumFormatEtc(pdo, DATADIR_GET, (IEnumFORMATETC **)g_ro_page)), "DO EnumFormatEtc RO");
            STGMEDIUM med = { 0 };
            CHECK(IDataObject_GetData(pdo, &f_hdrop, &med) == S_OK && med.tymed == TYMED_HGLOBAL && med.hGlobal != NULL, "DO GetData CF_HDROP happy");
            if (med.hGlobal) GlobalFree(med.hGlobal);

            /* SHGetAttributesFromDataObject multi-out non-clobber */
            DWORD attr_s = 0x11223344u;
            UINT cnt_s = 0x55667788u;
            CHECK(FAILED(pGetAttrDO(pdo, SFGAO_FILESYSTEM, (DWORD *)g_ro_page, &cnt_s)), "GetAttrDO RO attrs");
            CHECK(cnt_s == 0x55667788u, "GetAttrDO RO attrs clobbered pcItems");
            CHECK(FAILED(pGetAttrDO(pdo, SFGAO_FILESYSTEM, &attr_s, (UINT *)g_ro_page)), "GetAttrDO RO pcItems");
            CHECK(attr_s == 0x11223344u, "GetAttrDO RO pcItems clobbered attrs");
            DWORD a_out = 0; UINT c_out = 0;
            CHECK(pGetAttrDO(pdo, SFGAO_FILESYSTEM, &a_out, &c_out) == S_OK && c_out == 1, "GetAttrDO happy");

            /* CIDLDataObject::EnumFormatEtc -> verify FORMATETC padding bytes are zeroed (no host heap leak) */
            IEnumFORMATETC *do_ef = NULL;
            CHECK(IDataObject_EnumFormatEtc(pdo, DATADIR_GET, &do_ef) == S_OK && do_ef != NULL, "DO EnumFormatEtc happy");
            if (do_ef) {
                FORMATETC fe_pad;
                memset(&fe_pad, 0xCC, sizeof(fe_pad));
                ULONG nf_pad = 0;
                CHECK(IEnumFORMATETC_Next(do_ef, 1, &fe_pad, &nf_pad) == S_OK && nf_pad == 1, "DO ef Next happy");
                const uint8_t *raw = (const uint8_t *)&fe_pad;
                size_t pad_bad = 0;
                for (size_t b = sizeof(CLIPFORMAT); b < offsetof(FORMATETC, ptd); b++)
                    if (raw[b] != 0) pad_bad++;
                for (size_t b = offsetof(FORMATETC, tymed) + sizeof(DWORD); b < sizeof(FORMATETC); b++)
                    if (raw[b] != 0) pad_bad++;
                CHECK(pad_bad == 0, "DO ef Next leaked %lu non-zero FORMATETC padding bytes", (unsigned long)pad_bad);
                IEnumFORMATETC_Release(do_ef);
            }

            /* IEnumFORMATETC multi-out non-clobber + SHCreateStdEnumFmtEtc */
            IEnumFORMATETC *ef = NULL;
            CHECK(FAILED(pCreateStdFmt(1, &f_hdrop, (IEnumFORMATETC **)g_ro_page)), "CreateStdFmt RO");
            CHECK(pCreateStdFmt(1, &f_hdrop, &ef) == S_OK && ef != NULL, "CreateStdFmt happy");
            if (ef) {
                FORMATETC fe_s;
                memset(&fe_s, 0x3c, sizeof(fe_s));
                ULONG nf_s = 0x44332211u;
                CHECK(FAILED(IEnumFORMATETC_Next(ef, 1, &fe_s, (ULONG *)g_ro_page)), "ef Next RO fetched");
                CHECK(fe_s.cfFormat == 0x3c3cu, "ef Next RO fetched clobbered rgelt");
                CHECK(FAILED(IEnumFORMATETC_Next(ef, 1, (FORMATETC *)g_ro_page, &nf_s)), "ef Next RO rgelt");
                CHECK(nf_s == 0x44332211u, "ef Next RO rgelt clobbered fetched");
                CHECK(FAILED(IEnumFORMATETC_Clone(ef, (IEnumFORMATETC **)g_ro_page)), "ef Clone RO");
                FORMATETC fe_out = { 0 };
                ULONG nf_out = 0;
                CHECK(IEnumFORMATETC_Next(ef, 1, &fe_out, &nf_out) == S_OK && nf_out == 1 && fe_out.cfFormat == CF_HDROP, "ef Next happy");
                IEnumFORMATETC_Release(ef);
            }
            IDataObject_Release(pdo);
        }
        XMM_CHECK("shell32_pidl Array/DataObject/StdEnumFmtEtc");
        check_ro_untouched("shell32_pidl Array/DataObject");
    }

    if (si_file) IShellItem2_Release(si_file);
    if (si_dir) IShellItem2_Release(si_dir);
    if (pidl_file) ILFree(pidl_file);
    if (pidl_dir) ILFree(pidl_dir);
    DeleteFileW(file_path);
    RemoveDirectoryW(sub_dir);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: %#lx", (unsigned long)hr);

    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc pages");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0x5A, 4096);
    memcpy(g_ro_ref, g_ro_page, 4096);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    test_taskschd();
    test_shell32_pidl();

    check_ro_untouched("final");
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H88_P3_COM33_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H88_P3_COM33_1440 OK\n");
    return 0;
}

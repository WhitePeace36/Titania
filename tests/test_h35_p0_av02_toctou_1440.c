/*
 * Bug Hunt 35 P0 H35-AV-02 regression test:
 * Post-writeback guest *out TOCTOU arbitrary write & fake-vtable dereference across:
 *   1. shlwapi.cpp      (SHStrDupW / SHStrDupA)
 *   2. misc.cpp         (ProgIDFromCLSID)
 *   3. ole32_comcat.cpp (CategoryMgr::GetCategoryDesc + EnumCategories)
 *   4. taskschd.cpp     (RegisteredTask::GetRunTimes)
 *   5. resutils.cpp     (ResUtilGetProperty / ResUtilGetPropertySize)
 *   6. shell32_pidl.cpp (TransferDest::CreateItem + GetDisplayName / GetAttributes)
 */
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <shobjidl.h>
#include <comcat.h>
#include <taskschd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d (%s): ", __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

static BYTE *g_noaccess;
static BYTE *g_ro_page;
static BYTE g_sentinel[4096];

static void check_sentinel_clean(const char *tag)
{
    for (size_t i = 0; i < sizeof(g_sentinel); i++) {
        if (g_sentinel[i] != 0xA5) {
            CHECK(0, "%s: sentinel corrupted at byte %zu (0x%02x)", tag, i, g_sentinel[i]);
            memset(g_sentinel, 0xA5, sizeof(g_sentinel));
            return;
        }
    }
}

typedef struct {
    void *volatile *slot;
    void *poison_a;
    void *poison_b;
    volatile LONG stop;
} PtrRacer;

static DWORD WINAPI ptr_racer_proc(void *arg)
{
    PtrRacer *r = (PtrRacer *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        InterlockedExchangePointer(r->slot, (k++ & 1u) ? r->poison_a : r->poison_b);
    }
    return 0;
}

/* ---- 1. shlwapi: SHStrDupW / SHStrDupA ---- */
static void test_shlwapi_shstrdup(void)
{
    WCHAR *out = (WCHAR *)(ULONG_PTR)0x1234;
    CHECK(SHStrDupW(L"abc", NULL) == E_INVALIDARG, "SHStrDupW(NULL out)");
    CHECK(SHStrDupA("abc", NULL) == E_INVALIDARG, "SHStrDupA(NULL out)");
    CHECK(SHStrDupW(L"abc", (WCHAR **)g_noaccess) == E_POINTER, "SHStrDupW(noaccess out)");
    CHECK(SHStrDupW(L"abc", (WCHAR **)g_ro_page) == E_POINTER, "SHStrDupW(ro out)");
    CHECK(SHStrDupA("abc", (WCHAR **)g_noaccess) == E_POINTER, "SHStrDupA(noaccess out)");
    CHECK(SHStrDupW(NULL, &out) == E_INVALIDARG && out == NULL, "SHStrDupW(NULL s)");
    out = (WCHAR *)(ULONG_PTR)0x1234;
    CHECK(SHStrDupA(NULL, &out) == E_INVALIDARG && out == NULL, "SHStrDupA(NULL s)");
    out = (WCHAR *)(ULONG_PTR)0x1234;
    CHECK(SHStrDupW((const WCHAR *)g_noaccess, &out) == E_INVALIDARG && out == NULL, "SHStrDupW(noaccess s)");
    out = (WCHAR *)(ULONG_PTR)0x1234;
    CHECK(SHStrDupA((const char *)g_noaccess, &out) == E_INVALIDARG && out == NULL, "SHStrDupA(noaccess s)");

    CHECK(SHStrDupW(L"hello-av02", &out) == S_OK && out && wcscmp(out, L"hello-av02") == 0, "SHStrDupW ok");
    CoTaskMemFree(out); out = NULL;
    CHECK(SHStrDupA("hello-av02-a", &out) == S_OK && out && wcscmp(out, L"hello-av02-a") == 0, "SHStrDupA ok");
    CoTaskMemFree(out); out = NULL;
    CHECK(SHStrDupA("", &out) == S_OK && out && out[0] == 0, "SHStrDupA empty");
    CoTaskMemFree(out); out = NULL;

    /* Active TOCTOU race on *out */
    void *volatile shared_out = NULL;
    PtrRacer r = { &shared_out, g_sentinel, g_ro_page, 0 };
    HANDLE th = CreateThread(NULL, 0, ptr_racer_proc, &r, 0, NULL);
    CHECK(th != NULL, "SHStrDup racer thread");
    for (int i = 0; i < 400; i++) {
        HRESULT hr = (i & 1) ? SHStrDupW(L"race_payload_shlwapi_wide_0123456789", (WCHAR **)&shared_out)
                             : SHStrDupA("race_payload_shlwapi_ansi_0123456789", (WCHAR **)&shared_out);
        CHECK(hr == S_OK, "SHStrDup race hr=0x%08lx", (unsigned long)hr);
        void *got = InterlockedExchangePointer(&shared_out, NULL);
        if (got && got != g_sentinel && got != g_ro_page) CoTaskMemFree(got);
    }
    InterlockedExchange(&r.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    check_sentinel_clean("SHStrDupW/A");
}

/* ---- 2. misc: ProgIDFromCLSID ---- */
static void test_misc_progid(void)
{
    static const CLSID kTestClsid = { 0x35a20001, 0x1440, 0x4b02, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
    LPWSTR out = (LPWSTR)(ULONG_PTR)0x1234;
    CHECK(ProgIDFromCLSID(NULL, &out) == E_INVALIDARG, "ProgIDFromCLSID(NULL clsid)");
    CHECK(ProgIDFromCLSID(&kTestClsid, NULL) == E_INVALIDARG, "ProgIDFromCLSID(NULL out)");
    CHECK(ProgIDFromCLSID(&kTestClsid, (LPWSTR *)g_noaccess) == E_POINTER, "ProgIDFromCLSID(noaccess out)");
    CHECK(ProgIDFromCLSID(&kTestClsid, (LPWSTR *)g_ro_page) == E_POINTER, "ProgIDFromCLSID(ro out)");
    out = (LPWSTR)(ULONG_PTR)0x1234;
    CHECK(ProgIDFromCLSID((const CLSID *)g_noaccess, &out) == E_POINTER && out == NULL, "ProgIDFromCLSID(noaccess clsid)");

    /* Register temporary HKCU\Software\Classes\CLSID\{...}\ProgID to exercise registry path */
    const WCHAR *sub = L"Software\\Classes\\CLSID\\{35A20001-1440-4B02-9122-334455667788}\\ProgID";
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyEx ProgID rc=%ld", rc);
    if (hk) {
        const WCHAR *val = L"Titania.H35AV02.TestProgID";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }

    CHECK(ProgIDFromCLSID(&kTestClsid, &out) == S_OK && out && wcscmp(out, L"Titania.H35AV02.TestProgID") == 0,
          "ProgIDFromCLSID reg path");
    CoTaskMemFree(out); out = NULL;

    void *volatile shared_out = NULL;
    PtrRacer r = { &shared_out, g_sentinel, g_ro_page, 0 };
    HANDLE th = CreateThread(NULL, 0, ptr_racer_proc, &r, 0, NULL);
    CHECK(th != NULL, "ProgIDFromCLSID racer thread");
    for (int i = 0; i < 300; i++) {
        HRESULT hr = ProgIDFromCLSID(&kTestClsid, (LPWSTR *)&shared_out);
        CHECK(hr == S_OK, "ProgIDFromCLSID race hr=0x%08lx", (unsigned long)hr);
        void *got = InterlockedExchangePointer(&shared_out, NULL);
        if (got && got != g_sentinel && got != g_ro_page) CoTaskMemFree(got);
    }
    InterlockedExchange(&r.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    check_sentinel_clean("ProgIDFromCLSID");

    RegDeleteKeyW(HKEY_CURRENT_USER, sub);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\CLSID\\{35A20001-1440-4B02-9122-334455667788}");
}

/* ---- 3. ole32_comcat: CategoryMgr::GetCategoryDesc + EnumCategories ---- */
static void test_comcat_desc(void)
{
    static const CLSID clsid_mgr = { 0x0002E005, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID iid_reg = { 0x0002E012, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID iid_info = { 0x0002E013, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    CATID cat = { 0x35a20002, 0x1440, 0x4b02, { 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18 } };
    CATEGORYINFO ci = { cat, 0x409, L"H35-AV-02 Category Description" };
    ICatRegister *cr = NULL;
    ICatInformation *info = NULL;

    HRESULT hr = CoCreateInstance(&clsid_mgr, NULL, CLSCTX_INPROC_SERVER, &iid_reg, (void **)&cr);
    CHECK(hr == S_OK && cr != NULL, "CoCreateInstance StdComponentCategoriesMgr hr=0x%08lx", (unsigned long)hr);
    if (!cr) return;
    hr = ICatRegister_QueryInterface(cr, &iid_info, (void **)&info);
    CHECK(hr == S_OK && info != NULL, "QI ICatInformation hr=0x%08lx", (unsigned long)hr);
    if (!info) { ICatRegister_Release(cr); return; }

    CHECK(ICatRegister_RegisterCategories(cr, 1, &ci) == S_OK, "RegisterCategories");
    CHECK(ICatInformation_GetCategoryDesc(info, &cat, 0x409, NULL) == E_INVALIDARG, "GetCategoryDesc(NULL)");
    CHECK(ICatInformation_GetCategoryDesc(info, &cat, 0x409, (WCHAR **)g_noaccess) == E_POINTER, "GetCategoryDesc(noaccess)");
    CHECK(ICatInformation_GetCategoryDesc(info, &cat, 0x409, (WCHAR **)g_ro_page) == E_POINTER, "GetCategoryDesc(ro)");

    WCHAR *desc = NULL;
    CHECK(ICatInformation_GetCategoryDesc(info, &cat, 0x409, &desc) == S_OK && desc &&
          wcscmp(desc, L"H35-AV-02 Category Description") == 0, "GetCategoryDesc ok");
    CoTaskMemFree(desc);

    void *volatile shared_desc = NULL;
    PtrRacer r = { &shared_desc, g_sentinel, g_ro_page, 0 };
    HANDLE th = CreateThread(NULL, 0, ptr_racer_proc, &r, 0, NULL);
    CHECK(th != NULL, "GetCategoryDesc racer thread");
    for (int i = 0; i < 250; i++) {
        hr = ICatInformation_GetCategoryDesc(info, &cat, 0x409, (WCHAR **)&shared_desc);
        CHECK(hr == S_OK, "GetCategoryDesc race hr=0x%08lx", (unsigned long)hr);
        void *got = InterlockedExchangePointer(&shared_desc, NULL);
        if (got && got != g_sentinel && got != g_ro_page) CoTaskMemFree(got);
    }
    InterlockedExchange(&r.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    check_sentinel_clean("GetCategoryDesc");

    /* Sibling: EnumCategories must not re-read *out to decide S_OK vs E_OUTOFMEMORY */
    void *volatile shared_enum = NULL;
    PtrRacer re = { &shared_enum, NULL, NULL, 0 };
    HANDLE the = CreateThread(NULL, 0, ptr_racer_proc, &re, 0, NULL);
    for (int i = 0; i < 80; i++) {
        hr = ICatInformation_EnumCategories(info, 0x409, (IEnumCATEGORYINFO **)&shared_enum);
        CHECK(hr == S_OK, "EnumCategories race hr=0x%08lx", (unsigned long)hr);
        IEnumCATEGORYINFO *ec = (IEnumCATEGORYINFO *)InterlockedExchangePointer(&shared_enum, NULL);
        if (ec) IEnumCATEGORYINFO_Release(ec);
    }
    InterlockedExchange(&re.stop, 1);
    if (the) { WaitForSingleObject(the, 5000); CloseHandle(the); }

    ICatRegister_UnRegisterCategories(cr, 1, &cat);
    ICatInformation_Release(info);
    ICatRegister_Release(cr);
}

/* ---- 4. taskschd: RegisteredTask::GetRunTimes ---- */
static void test_taskschd_runtimes(void)
{
    ITaskService *svc = NULL;
    ITaskFolder *root = NULL;
    VARIANT none;
    memset(&none, 0, sizeof(none));
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&svc);
    if (hr == S_OK) hr = ITaskService_Connect(svc, none, none, none, none);
    BSTR bp = SysAllocString(L"\\");
    if (hr == S_OK) hr = ITaskService_GetFolder(svc, bp, &root);
    SysFreeString(bp);
    CHECK(hr == S_OK && root != NULL, "ITaskService connect/GetFolder hr=0x%08lx", (unsigned long)hr);
    if (!root) { if (svc) ITaskService_Release(svc); return; }

    WCHAR tname[64];
    swprintf(tname, 64, L"\\H35Av02RunTimes_%lu", (unsigned long)GetCurrentProcessId());
    const WCHAR *xml =
        L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
        L"<Triggers><CalendarTrigger><StartBoundary>2025-01-01T12:00:00</StartBoundary>"
        L"<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers>"
        L"<Settings><Enabled>true</Enabled></Settings>"
        L"<Actions><Exec><Command>cmd.exe</Command></Exec></Actions></Task>";
    BSTR bn = SysAllocString(tname), bx = SysAllocString(xml);
    IRegisteredTask *t = NULL;
    hr = ITaskFolder_RegisterTask(root, bn, bx, TASK_CREATE_OR_UPDATE, none, none, TASK_LOGON_NONE, none, &t);
    SysFreeString(bx);
    CHECK(hr == S_OK && t != NULL, "RegisterTask hr=0x%08lx", (unsigned long)hr);
    if (t) {
        SYSTEMTIME from = { 2025, 1, 0, 1, 0, 0, 0, 0 };
        SYSTEMTIME to   = { 2025, 1, 0, 5, 23, 59, 0, 0 };
        DWORD cnt = 10;
        SYSTEMTIME *times = NULL;
        CHECK(IRegisteredTask_GetRunTimes(t, &from, &to, (DWORD *)g_noaccess, &times) == E_POINTER, "GetRunTimes(noaccess count)");
        CHECK(IRegisteredTask_GetRunTimes(t, &from, &to, &cnt, (SYSTEMTIME **)g_ro_page) == E_POINTER, "GetRunTimes(ro times)");

        cnt = 10; times = NULL;
        hr = IRegisteredTask_GetRunTimes(t, &from, &to, &cnt, &times);
        CHECK(hr == S_OK && cnt == 5 && times != NULL && times[0].wYear == 2025 && times[0].wDay == 1,
              "GetRunTimes ok hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
        if (times) CoTaskMemFree(times);

        void *volatile shared_times = NULL;
        PtrRacer r = { &shared_times, g_sentinel, g_ro_page, 0 };
        HANDLE th = CreateThread(NULL, 0, ptr_racer_proc, &r, 0, NULL);
        CHECK(th != NULL, "GetRunTimes racer thread");
        for (int i = 0; i < 200; i++) {
            DWORD c = 5;
            hr = IRegisteredTask_GetRunTimes(t, &from, &to, &c, (SYSTEMTIME **)&shared_times);
            CHECK(hr == S_OK && c == 5, "GetRunTimes race hr=0x%08lx c=%lu", (unsigned long)hr, (unsigned long)c);
            void *got = InterlockedExchangePointer(&shared_times, NULL);
            if (got && got != g_sentinel && got != g_ro_page) CoTaskMemFree(got);
        }
        InterlockedExchange(&r.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        check_sentinel_clean("GetRunTimes");

        IRegisteredTask_Release(t);
        ITaskFolder_DeleteTask(root, bn, 0);
    }
    SysFreeString(bn);
    ITaskFolder_Release(root);
    ITaskService_Release(svc);
}

/* ---- 5. resutils: ResUtilGetProperty & ResUtilGetPropertySize ---- */
typedef struct {
    WCHAR *Name;
    WCHAR *KeyName;
    DWORD Format;
    ULONG_PTR DefaultPtr;
    DWORD Minimum;
    DWORD Maximum;
    DWORD Flags;
    DWORD Offset;
} RESUTIL_ITEM_T;

typedef struct {
    RESUTIL_ITEM_T *item;
    void *volatile *out_slot;
    void *valid_buf;
    WCHAR *good_name;
    volatile LONG stop;
} ResutilRacer;

static DWORD WINAPI resutil_racer_proc(void *arg)
{
    ResutilRacer *r = (ResutilRacer *)arg;
    unsigned k = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        k++;
        InterlockedExchangePointer(r->out_slot, (k & 1u) ? (void *)g_noaccess : r->valid_buf);
        InterlockedExchangePointer((void *volatile *)&r->item->Name, (k & 2u) ? (void *)g_noaccess : (void *)r->good_name);
        r->item->Format = (k & 4u) ? 2u /* DWORD */ : 3u /* SZ */;
    }
    return 0;
}

static void test_resutils_get_property(void)
{
    HMODULE hres = LoadLibraryA("resutils.dll");
    CHECK(hres != NULL, "LoadLibraryA(resutils.dll)");
    if (!hres) return;
    typedef DWORD (WINAPI *FnGetProp)(HKEY, const RESUTIL_ITEM_T *, void **, DWORD *);
    typedef DWORD (WINAPI *FnGetPropSz)(HKEY, const RESUTIL_ITEM_T *, DWORD *, DWORD *);
    FnGetProp fn_get = (FnGetProp)GetProcAddress(hres, "ResUtilGetProperty");
    FnGetPropSz fn_sz = (FnGetPropSz)GetProcAddress(hres, "ResUtilGetPropertySize");
    CHECK(fn_get && fn_sz, "GetProcAddress ResUtilGetProperty/Size");
    if (!fn_get || !fn_sz) { FreeLibrary(hres); return; }

    WCHAR keypath[128];
    swprintf(keypath, 128, L"Software\\TitaniaTest_H35_AV02_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, keypath, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyEx resutils rc=%ld", rc);
    if (!hk) { FreeLibrary(hres); return; }

    const WCHAR *val = L"ResUtilPayloadValue";
    RegSetValueExW(hk, L"TestProp", 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));

    WCHAR pname[] = L"TestProp";
    RESUTIL_ITEM_T item = { pname, NULL, 3 /* CLUSPROP_FORMAT_SZ */, 0, 0, 0, 0, 0 };
    BYTE buf[512];
    void *at = buf;
    DWORD avail = sizeof(buf), need_sz = 0, prop_cnt = 0;

    CHECK(fn_sz(hk, &item, &need_sz, &prop_cnt) == ERROR_SUCCESS && need_sz > 0 && prop_cnt == 1,
          "ResUtilGetPropertySize ok sz=%lu cnt=%lu", (unsigned long)need_sz, (unsigned long)prop_cnt);
    CHECK(fn_get(hk, &item, &at, &avail) == ERROR_SUCCESS && (BYTE *)at == buf + need_sz && avail == sizeof(buf) - need_sz,
          "ResUtilGetProperty ok delta=%ld avail=%lu", (long)((BYTE *)at - buf), (unsigned long)avail);

    /* Bad pointer checks */
    at = g_noaccess; avail = sizeof(buf);
    CHECK(fn_get(hk, &item, &at, &avail) == ERROR_INVALID_PARAMETER, "ResUtilGetProperty(noaccess *out)");
    CHECK(fn_get(hk, (const RESUTIL_ITEM_T *)g_noaccess, &at, &avail) == ERROR_INVALID_PARAMETER, "ResUtilGetProperty(noaccess item)");
    at = buf; avail = 4;
    CHECK(fn_get(hk, &item, &at, &avail) == ERROR_MORE_DATA, "ResUtilGetProperty(small avail)");

    /* Active TOCTOU race on *pOutPropertyItem and pPropertyTableItem->{Name,Format} */
    void *volatile shared_at = buf;
    ResutilRacer rr = { &item, &shared_at, buf, pname, 0 };
    HANDLE th = CreateThread(NULL, 0, resutil_racer_proc, &rr, 0, NULL);
    CHECK(th != NULL, "ResUtilGetProperty racer thread");
    for (int i = 0; i < 400; i++) {
        InterlockedExchangePointer(&shared_at, buf);
        DWORD rem = sizeof(buf);
        DWORD e = fn_get(hk, &item, (void **)&shared_at, &rem);
        CHECK(e == ERROR_SUCCESS || e == ERROR_INVALID_PARAMETER, "ResUtilGetProperty race err=%lu", (unsigned long)e);
        DWORD sz = 0, cnt = 0;
        e = fn_sz(hk, &item, &sz, &cnt);
        CHECK(e == ERROR_SUCCESS || e == ERROR_INVALID_PARAMETER, "ResUtilGetPropertySize race err=%lu", (unsigned long)e);
    }
    InterlockedExchange(&rr.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, keypath);
    FreeLibrary(hres);
}

/* ---- 6. shell32_pidl: TransferDest::CreateItem fake-vtable TOCTOU + siblings ---- */
static volatile LONG g_fake_release_hits;

typedef struct FakeUnk FakeUnk;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeUnk *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeUnk *);
    ULONG   (WINAPI *Release)(FakeUnk *);
} FakeUnkVtbl;
struct FakeUnk { const FakeUnkVtbl *lpVtbl; };

static HRESULT WINAPI fake_qi(FakeUnk *self, REFIID riid, void **ppv) { (void)self; (void)riid; if (ppv) *ppv = NULL; InterlockedIncrement(&g_fake_release_hits); return E_NOINTERFACE; }
static ULONG   WINAPI fake_addref(FakeUnk *self) { (void)self; InterlockedIncrement(&g_fake_release_hits); return 2; }
static ULONG   WINAPI fake_release(FakeUnk *self) { (void)self; InterlockedIncrement(&g_fake_release_hits); return 1; }
static const FakeUnkVtbl g_fake_vtbl = { fake_qi, fake_addref, fake_release };
static FakeUnk g_fake_obj = { &g_fake_vtbl };

static void test_shell32_transfer_dest(void)
{
    static const GUID kBHID_Transfer = { 0xd5e346a1, 0xf753, 0x4932, { 0xb4, 0x03, 0x45, 0x74, 0x80, 0x0e, 0x24, 0x98 } };
    static const GUID kIID_ITransferSource = { 0x00adb003, 0xbde9, 0x45c6, { 0x8e, 0x29, 0xd0, 0x9f, 0x93, 0x53, 0xe1, 0x08 } };
    static const GUID kIID_ITransferDest   = { 0x48addd32, 0x3ca5, 0x4124, { 0xab, 0xe3, 0xb5, 0xa7, 0x25, 0x31, 0xb2, 0x07 } };
    static const GUID kIID_Bogus           = { 0x35a2ffff, 0x1440, 0x4b02, { 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03 } };

    WCHAR tmp_dir[MAX_PATH], work[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(work, L"%sh35_av02_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(work, NULL);

    IShellItem2 *dir_item = NULL;
    HRESULT hr = SHCreateItemFromParsingName(work, NULL, &IID_IShellItem2, (void **)&dir_item);
    CHECK(hr == S_OK && dir_item != NULL, "SHCreateItemFromParsingName(work) hr=0x%08lx", (unsigned long)hr);
    if (!dir_item) { RemoveDirectoryW(work); return; }

    /* Sibling check: GetDisplayName / GetAttributes with racing *out */
    {
        WCHAR *dn = NULL;
        CHECK(IShellItem2_GetDisplayName(dir_item, SIGDN_FILESYSPATH, &dn) == S_OK && dn != NULL, "GetDisplayName ok");
        CoTaskMemFree(dn);
        DWORD attr = 0;
        hr = IShellItem2_GetAttributes(dir_item, SFGAO_FOLDER, &attr);
        CHECK(hr == S_OK && (attr & SFGAO_FOLDER), "GetAttributes ok hr=0x%08lx attr=0x%lx", (unsigned long)hr, (unsigned long)attr);
    }

    IUnknown *ts = NULL, *td = NULL;
    hr = IShellItem2_BindToHandler(dir_item, NULL, &kBHID_Transfer, &kIID_ITransferSource, (void **)&ts);
    CHECK(hr == S_OK && ts != NULL, "BindToHandler BHID_Transfer hr=0x%08lx", (unsigned long)hr);
    if (ts) {
        hr = IUnknown_QueryInterface(ts, &kIID_ITransferDest, (void **)&td);
        CHECK(hr == S_OK && td != NULL, "QI ITransferDestination hr=0x%08lx", (unsigned long)hr);
        if (td) {
            typedef HRESULT (WINAPI *FnCreateItem)(void *, LPCWSTR, DWORD, ULONGLONG, DWORD,
                                                   const GUID *, void **, const GUID *, void **);
            FnCreateItem fn_create = ((FnCreateItem *)(*(void ***)td))[5];

            /* Happy path with both p1 (IShellItem) and p2 (IStream) */
            IShellItem *it = NULL;
            IStream *stm = NULL;
            hr = fn_create(td, L"both_ok.bin", FILE_ATTRIBUTE_NORMAL, 0, 2 /* TSF_OVERWRITE_EXIST */,
                           &IID_IShellItem, (void **)&it, &IID_IStream, (void **)&stm);
            CHECK(hr == S_OK && it != NULL && stm != NULL, "CreateItem(p1+p2) ok hr=0x%08lx", (unsigned long)hr);
            if (it) IShellItem_Release(it);
            if (stm) IStream_Release(stm);
            wsprintfW(fpath, L"%s\\both_ok.bin", work);
            DeleteFileW(fpath);

            /* Bad pointer checks */
            CHECK(fn_create(td, L"bad.bin", FILE_ATTRIBUTE_NORMAL, 0, 2,
                            &IID_IShellItem, (void **)g_noaccess, &IID_IStream, NULL) == E_POINTER,
                  "CreateItem(noaccess p1)");
            CHECK(fn_create(td, L"bad.bin", FILE_ATTRIBUTE_NORMAL, 0, 2,
                            &IID_IShellItem, NULL, &IID_IStream, (void **)g_ro_page) == E_POINTER,
                  "CreateItem(ro p2)");

            /* Active TOCTOU race: p2 fails with E_NOINTERFACE while racer hammers *p1 with &g_fake_obj */
            void *volatile shared_p1 = NULL;
            void *p2_out = NULL;
            g_fake_release_hits = 0;
            PtrRacer r = { &shared_p1, &g_fake_obj, g_noaccess, 0 };
            HANDLE th = CreateThread(NULL, 0, ptr_racer_proc, &r, 0, NULL);
            CHECK(th != NULL, "CreateItem racer thread");
            for (int i = 0; i < 150; i++) {
                p2_out = NULL;
                hr = fn_create(td, L"race_fail.bin", FILE_ATTRIBUTE_NORMAL, 0, 2 /* TSF_OVERWRITE_EXIST */,
                               &IID_IShellItem, (void **)&shared_p1, &kIID_Bogus, &p2_out);
                CHECK(hr == E_NOINTERFACE && p2_out == NULL, "CreateItem(p2 fail) hr=0x%08lx", (unsigned long)hr);
            }
            InterlockedExchange(&r.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHECK(g_fake_release_hits == 0, "CreateItem called fake vtable %ld times!", (long)g_fake_release_hits);

            wsprintfW(fpath, L"%s\\race_fail.bin", work);
            DeleteFileW(fpath);
            IUnknown_Release(td);
        }
        IUnknown_Release(ts);
    }
    IShellItem2_Release(dir_item);
    RemoveDirectoryW(work);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    g_noaccess = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page  = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    memset(g_sentinel, 0xA5, sizeof(g_sentinel));
    CHECK(g_noaccess && g_ro_page, "VirtualAlloc poison pages");

    test_shlwapi_shstrdup();
    test_misc_progid();
    test_comcat_desc();
    test_taskschd_runtimes();
    test_resutils_get_property();
    test_shell32_transfer_dest();

    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_ro_page)  VirtualFree(g_ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails) {
        printf("FAIL: test_h35_p0_av02_toctou_1440 (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P0_AV02_TOCTOU_1440 OK\n");
    return 0;
}

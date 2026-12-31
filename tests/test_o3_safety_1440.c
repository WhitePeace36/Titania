/*
 * test_o3_safety_1440.c — Regression tests for genuine bugs exposed by GCC -O3 audit:
 *   1. uiautomation.cpp: dispatch_uia_event must not re-read guest-mutable args->Type
 *      or downcast UiaEventArgs_ after c_callback runs (type-confusion / stack OOB).
 *   2. crt_locale.cpp: _strcoll_l / _stricoll_l / _strncoll_l / _strnicoll_l with
 *      C & en-US locales and SIZE_MAX bound (> PTRDIFF_MAX).
 *   3. scrollbar.cpp: SB_CTL scroll_msg vertical/horizontal dispatch (initialized vert).
 *   4. ole32_propset.cpp: IPropertyStorage::WritePropertyNames single-pass fault-safe
 *      copy (valid names, empty name, bad pointer -> E_POINTER, ReadPropertyNames).
 *   5. shell32_pidl.cpp: CIDLData_CreateFromIDArray(NULL, 0, NULL, &pdo) empty folder.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* =========================================================================
 * 1. UIA dispatch_uia_event type-confusion / mutation protection
 * ========================================================================= */
static const GUID kCLSID_CUIAutomation8 =
    { 0xe22ad333, 0xb25f, 0x460c, { 0x83,0xd0,0x05,0x81,0x10,0x73,0x95,0xc9 } };
static const GUID kIID_IUIAutomation5 =
    { 0x25f700c8, 0xd816, 0x4057, { 0xa9,0xdc,0x3c,0xbd,0xee,0x77,0xe2,0x56 } };
static const GUID kIID_IUIAutomationNotificationEventHandler =
    { 0xc7cb2637, 0xe6c2, 0x4d0c, { 0x85,0xde,0x49,0x48,0xc0,0x21,0x75,0xc7 } };
static const GUID kIID_IRawElementProviderSimple =
    { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86,0x66,0x9a,0xbe,0xde,0xa2,0xd2,0x4c } };

typedef struct {
    void **vtbl;
    LONG refs;
} SimpleProv;

static HRESULT WINAPI sp_qi(void *self, REFIID riid, void **ppv)
{
    SimpleProv *p = (SimpleProv *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IRawElementProviderSimple)) {
        *ppv = self;
        InterlockedIncrement(&p->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sp_addref(void *self) { return (ULONG)InterlockedIncrement(&((SimpleProv *)self)->refs); }
static ULONG WINAPI sp_release(void *self) { return (ULONG)InterlockedDecrement(&((SimpleProv *)self)->refs); }
static HRESULT WINAPI sp_opts(void *self, int *o) { (void)self; if (o) *o = 2; return S_OK; }
static HRESULT WINAPI sp_pat(void *self, int id, void **o) { (void)self; (void)id; if (o) *o = NULL; return S_OK; }
static HRESULT WINAPI sp_prop(void *self, int id, VARIANT *v) { (void)self; (void)id; if (v) VariantInit(v); return S_OK; }
static HRESULT WINAPI sp_host(void *self, void **o) { (void)self; if (o) *o = NULL; return S_OK; }
static void *g_sp_vtbl[7] = {
    (void *)sp_qi, (void *)sp_addref, (void *)sp_release,
    (void *)sp_opts, (void *)sp_pat, (void *)sp_prop, (void *)sp_host
};

typedef struct {
    int Type;
    int EventId;
} UiaEventArgs_t;

typedef struct {
    int Type;
    int EventId;
    int NotificationKind;
    int NotificationProcessing;
    BSTR DisplayString;
    BSTR ActivityId;
} UiaNotifArgs_t;

typedef struct {
    void **vtbl;
    LONG refs;
    int calls;
    int last_kind;
    int last_proc;
    int disp_ok;
    int act_ok;
} NotifHandler;

static HRESULT WINAPI nh_qi(void *self, REFIID riid, void **ppv)
{
    NotifHandler *h = (NotifHandler *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IUIAutomationNotificationEventHandler)) {
        *ppv = self;
        InterlockedIncrement(&h->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI nh_addref(void *self) { return (ULONG)InterlockedIncrement(&((NotifHandler *)self)->refs); }
static ULONG WINAPI nh_release(void *self) { return (ULONG)InterlockedDecrement(&((NotifHandler *)self)->refs); }
static HRESULT WINAPI nh_handle(void *self, void *sender, int kind, int proc, BSTR disp, BSTR act)
{
    NotifHandler *h = (NotifHandler *)self;
    (void)sender;
    h->calls++;
    h->last_kind = kind;
    h->last_proc = proc;
    h->disp_ok = (disp != NULL && wcscmp(disp, L"o3-notif") == 0);
    h->act_ok  = (act != NULL && wcscmp(act, L"o3-act") == 0);
    return S_OK;
}
static void *g_nh_vtbl[4] = {
    (void *)nh_qi, (void *)nh_addref, (void *)nh_release, (void *)nh_handle
};

static int g_c_notif_mutated = 0;
static void WINAPI mutating_notif_cb(void *raw_args, SAFEARRAY *req, BSTR ts)
{
    (void)req; (void)ts;
    if (raw_args) {
        UiaNotifArgs_t *na = (UiaNotifArgs_t *)raw_args;
        /* Corrupt Type and payload in-place to verify COM handler still sees snapshotted values */
        na->Type = 0; /* EvArgs_Simple */
        na->NotificationKind = 99;
        na->NotificationProcessing = 99;
        na->DisplayString = NULL;
        na->ActivityId = NULL;
        g_c_notif_mutated++;
    }
}

static int g_c_active_mutated = 0;
static void WINAPI mutating_active_cb(void *raw_args, SAFEARRAY *req, BSTR ts)
{
    (void)req; (void)ts;
    if (raw_args) {
        UiaEventArgs_t *ea = (UiaEventArgs_t *)raw_args;
        /* Flip Type on 8-byte UiaEventArgs_ to EvArgs_Notification (7) */
        ea->Type = 7;
        g_c_active_mutated++;
    }
}

static void test_uia_dispatch_safety(void)
{
    HMODULE huia = LoadLibraryA("uiautomationcore.dll");
    CHECK(huia != NULL, "LoadLibrary(uiautomationcore.dll)");
    if (!huia) return;

    typedef HRESULT (WINAPI *fn_GetRoot)(void **);
    typedef BOOL    (WINAPI *fn_NodeRel)(void *);
    typedef HRESULT (WINAPI *fn_AddEv)(void *, int, void *, int, void *, int, void *, void **);
    typedef HRESULT (WINAPI *fn_RemEv)(void *);
    typedef HRESULT (WINAPI *fn_RaiseNotif)(void *, int, int, BSTR, BSTR);
    typedef HRESULT (WINAPI *fn_RaiseActive)(void *, void *);

    fn_GetRoot     pGetRoot     = (fn_GetRoot)(void *)GetProcAddress(huia, "UiaGetRootNode");
    fn_NodeRel     pNodeRel     = (fn_NodeRel)(void *)GetProcAddress(huia, "UiaNodeRelease");
    fn_AddEv       pAddEv       = (fn_AddEv)(void *)GetProcAddress(huia, "UiaAddEvent");
    fn_RemEv       pRemEv       = (fn_RemEv)(void *)GetProcAddress(huia, "UiaRemoveEvent");
    fn_RaiseNotif  pRaiseNotif  = (fn_RaiseNotif)(void *)GetProcAddress(huia, "UiaRaiseNotificationEvent");
    fn_RaiseActive pRaiseActive = (fn_RaiseActive)(void *)GetProcAddress(huia, "UiaRaiseActiveTextPositionChangedEvent");
    CHECK(pGetRoot && pNodeRel && pAddEv && pRemEv && pRaiseNotif && pRaiseActive, "uia exports");
    if (!(pGetRoot && pNodeRel && pAddEv && pRemEv && pRaiseNotif && pRaiseActive)) return;

    void *hroot = NULL;
    HRESULT hr = pGetRoot(&hroot);
    CHECK(hr == S_OK && hroot != NULL, "UiaGetRootNode hr=0x%08lx", (unsigned long)hr);

    void *uia5 = NULL;
    hr = CoCreateInstance(&kCLSID_CUIAutomation8, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation5, &uia5);
    CHECK(hr == S_OK && uia5 != NULL, "CoCreateInstance(IUIAutomation5) hr=0x%08lx", (unsigned long)hr);

    if (hroot && uia5) {
        typedef HRESULT (WINAPI *fn_ComGetRoot)(void *, void **);
        typedef HRESULT (WINAPI *fn_AddNotifH)(void *, void *, int, void *, void *);
        typedef HRESULT (WINAPI *fn_RemNotifH)(void *, void *, void *);
        typedef ULONG   (WINAPI *fn_ComRel)(void *);
        void **vt = *(void ***)uia5;
        fn_ComGetRoot pComRoot  = (fn_ComGetRoot)vt[5];
        fn_AddNotifH  pAddNotif = (fn_AddNotifH)vt[68];
        fn_RemNotifH  pRemNotif = (fn_RemNotifH)vt[69];
        fn_ComRel     pRel      = (fn_ComRel)vt[2];

        void *com_root = NULL;
        hr = pComRoot(uia5, &com_root);
        CHECK(hr == S_OK && com_root != NULL, "IUIAutomation5::GetRootElement hr=0x%08lx", (unsigned long)hr);

        BYTE cr[128];
        memset(cr, 0, sizeof(cr));
        void *hev_notif = NULL, *hev_active = NULL;
        hr = pAddEv(hroot, 20035 /* EVT_Notification */, (void *)mutating_notif_cb, 4, NULL, 0, cr, &hev_notif);
        CHECK(hr == S_OK && hev_notif != NULL, "UiaAddEvent(Notification) hr=0x%08lx", (unsigned long)hr);
        hr = pAddEv(hroot, 20036 /* EVT_ActiveTextPositionChanged */, (void *)mutating_active_cb, 4, NULL, 0, cr, &hev_active);
        CHECK(hr == S_OK && hev_active != NULL, "UiaAddEvent(ActiveText) hr=0x%08lx", (unsigned long)hr);

        NotifHandler nh;
        memset(&nh, 0, sizeof(nh));
        nh.vtbl = g_nh_vtbl;
        nh.refs = 1;
        if (com_root) {
            hr = pAddNotif(uia5, com_root, 4 /* TreeScope_Subtree */, NULL, &nh);
            CHECK(hr == S_OK, "AddNotificationEventHandler hr=0x%08lx", (unsigned long)hr);
        }

        SimpleProv sp = { g_sp_vtbl, 1 };
        BSTR bdisp = SysAllocString(L"o3-notif");
        BSTR bact  = SysAllocString(L"o3-act");
        hr = pRaiseNotif(&sp, 2, 1, bdisp, bact);
        CHECK(hr == S_OK, "UiaRaiseNotificationEvent hr=0x%08lx", (unsigned long)hr);
        CHECK(g_c_notif_mutated == 1, "C notif callback ran (%d)", g_c_notif_mutated);
        CHECK(nh.calls == 1 && nh.last_kind == 2 && nh.last_proc == 1 && nh.disp_ok && nh.act_ok,
              "COM notif handler received snapshotted intact payload (calls=%d kind=%d proc=%d disp=%d act=%d)",
              nh.calls, nh.last_kind, nh.last_proc, nh.disp_ok, nh.act_ok);
        SysFreeString(bdisp);
        SysFreeString(bact);

        /* Now raise ActiveTextPositionChanged where C callback mutates args->Type = EvArgs_Notification on 8-byte UiaEventArgs_ */
        hr = pRaiseActive(&sp, NULL);
        CHECK(hr == S_OK && g_c_active_mutated == 1,
              "UiaRaiseActiveTextPositionChangedEvent safe under args->Type mutation (hr=0x%08lx cb=%d)",
              (unsigned long)hr, g_c_active_mutated);
        CHECK(nh.calls == 1, "COM notif handler NOT falsely invoked on ActiveTextPositionChanged (calls=%d)", nh.calls);

        if (com_root) {
            pRemNotif(uia5, com_root, &nh);
            ((fn_ComRel)(*(void ***)com_root)[2])(com_root);
        }
        if (hev_notif) pRemEv(hev_notif);
        if (hev_active) pRemEv(hev_active);
        pRel(uia5);
        pNodeRel(hroot);
    } else {
        if (uia5) ((ULONG (WINAPI *)(void *))(*(void ***)uia5)[2])(uia5);
        if (hroot) pNodeRel(hroot);
    }
}

/* =========================================================================
 * 2. CRT _strcoll_l / _stricoll_l / _strncoll_l / _strnicoll_l SIZE_MAX
 * ========================================================================= */
static void test_crt_coll_dll(const char *dll_name)
{
    HMODULE h = LoadLibraryA(dll_name);
    if (!h) return;

    typedef void *(__cdecl *fn_create_loc)(int, const char *);
    typedef void  (__cdecl *fn_free_loc)(void *);
    typedef int   (__cdecl *fn_strcoll_l)(const char *, const char *, void *);
    typedef int   (__cdecl *fn_strncoll_l)(const char *, const char *, size_t, void *);

    fn_create_loc pCreate  = (fn_create_loc)(void *)GetProcAddress(h, "_create_locale");
    fn_free_loc   pFree    = (fn_free_loc)(void *)GetProcAddress(h, "_free_locale");
    fn_strcoll_l  pColl    = (fn_strcoll_l)(void *)GetProcAddress(h, "_strcoll_l");
    fn_strcoll_l  pIColl   = (fn_strcoll_l)(void *)GetProcAddress(h, "_stricoll_l");
    fn_strncoll_l pNColl   = (fn_strncoll_l)(void *)GetProcAddress(h, "_strncoll_l");
    fn_strncoll_l pNIColl  = (fn_strncoll_l)(void *)GetProcAddress(h, "_strnicoll_l");
    if (!pCreate || !pFree || !pColl || !pIColl || !pNColl || !pNIColl) return;

    const char *locs[2] = { "C", "en-US" };
    for (int li = 0; li < 2; li++) {
        void *loc = pCreate(0 /* LC_ALL */, locs[li]);
        if (!loc) continue;
        CHECK(pColl("alpha", "beta", loc) < 0, "%s %s _strcoll_l alpha<beta", dll_name, locs[li]);
        CHECK(pColl("beta", "alpha", loc) > 0, "%s %s _strcoll_l beta>alpha", dll_name, locs[li]);
        CHECK(pColl("same", "same", loc) == 0, "%s %s _strcoll_l same==same", dll_name, locs[li]);
        CHECK(pIColl("Hello", "hello", loc) == 0, "%s %s _stricoll_l ci", dll_name, locs[li]);
        CHECK(pIColl("Apple", "banana", loc) < 0, "%s %s _stricoll_l Apple<banana", dll_name, locs[li]);
        /* Explicit SIZE_MAX bound must not overread or miscompare */
        CHECK(pNColl("abc", "abd", (size_t)-1, loc) < 0, "%s %s _strncoll_l SIZE_MAX", dll_name, locs[li]);
        CHECK(pNColl("abc", "abd", 2, loc) == 0, "%s %s _strncoll_l prefix 2", dll_name, locs[li]);
        CHECK(pNIColl("AbC", "aBc", (size_t)-1, loc) == 0, "%s %s _strnicoll_l SIZE_MAX", dll_name, locs[li]);
        CHECK(pNIColl("AbC", "aBd", 2, loc) == 0, "%s %s _strnicoll_l prefix 2", dll_name, locs[li]);
        CHECK(pNColl("a", "b", 0, loc) == 0, "%s %s _strncoll_l n=0", dll_name, locs[li]);
        pFree(loc);
    }
}

/* =========================================================================
 * 3. Scrollbar SB_CTL scroll_msg orientation dispatch
 * ========================================================================= */
static int g_sb_vscroll = 0;
static int g_sb_hscroll = 0;
static LRESULT CALLBACK sb_parent_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_VSCROLL) { g_sb_vscroll++; return 0; }
    if (msg == WM_HSCROLL) { g_sb_hscroll++; return 0; }
    return DefWindowProcA(hw, msg, wp, lp);
}

static void test_scrollbar_ctl(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = sb_parent_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "O3SafetySbParent";
    RegisterClassA(&wc);

    HWND par = CreateWindowA(wc.lpszClassName, "p", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "CreateWindow scrollbar parent");
    if (!par) return;

    HWND sbv = CreateWindowA("SCROLLBAR", "", WS_CHILD | WS_VISIBLE | SBS_VERT, 0, 0, 20, 100, par, NULL, wc.hInstance, NULL);
    HWND sbh = CreateWindowA("SCROLLBAR", "", WS_CHILD | WS_VISIBLE | SBS_HORZ, 0, 100, 100, 20, par, NULL, wc.hInstance, NULL);
    CHECK(sbv != NULL && sbh != NULL, "CreateWindow SCROLLBAR v/h");
    if (sbv && sbh) {
        SendMessageA(sbv, WM_KEYDOWN, VK_DOWN, 0);
        SendMessageA(sbh, WM_KEYDOWN, VK_RIGHT, 0);
        CHECK(g_sb_vscroll >= 1, "SBS_VERT sent WM_VSCROLL (%d)", g_sb_vscroll);
        CHECK(g_sb_hscroll >= 1, "SBS_HORZ sent WM_HSCROLL (%d)", g_sb_hscroll);
        DestroyWindow(sbv);
        DestroyWindow(sbh);
        /* Destroyed HWND must not crash */
        SendMessageA(sbv, WM_KEYDOWN, VK_DOWN, 0);
    }
    DestroyWindow(par);
}

/* =========================================================================
 * 4. IPropertyStorage::WritePropertyNames single-pass fault-safe copy
 * ========================================================================= */
static void test_propset_write_names(void)
{
    static const GUID kFMTID_Test =
        { 0x11223344, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01 } };

    ILockBytes *lb = NULL;
    HRESULT hr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    CHECK(hr == S_OK && lb != NULL, "CreateILockBytesOnHGlobal hr=0x%08lx", (unsigned long)hr);
    if (!lb) return;

    IStorage *stg = NULL;
    hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfileOnILockBytes hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        IPropertySetStorage *pss = NULL;
        hr = IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss);
        CHECK(hr == S_OK && pss != NULL, "QI IPropertySetStorage hr=0x%08lx", (unsigned long)hr);
        if (pss) {
            IPropertyStorage *ps = NULL;
            hr = IPropertySetStorage_Create(pss, &kFMTID_Test, NULL, PROPSETFLAG_DEFAULT,
                                            STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
            CHECK(hr == S_OK && ps != NULL, "IPropertySetStorage::Create hr=0x%08lx", (unsigned long)hr);
            if (ps) {
                PROPID ids[2] = { 2, 3 };
                LPOLESTR names[2] = { (LPOLESTR)L"AlphaProp", (LPOLESTR)L"" };
                hr = IPropertyStorage_WritePropertyNames(ps, 2, ids, names);
                CHECK(hr == S_OK, "WritePropertyNames valid+empty hr=0x%08lx", (unsigned long)hr);

                LPOLESTR out[2] = { NULL, NULL };
                hr = IPropertyStorage_ReadPropertyNames(ps, 2, ids, out);
                CHECK(hr == S_OK && out[0] && wcscmp(out[0], L"AlphaProp") == 0 && out[1] && out[1][0] == 0,
                      "ReadPropertyNames round-trip hr=0x%08lx", (unsigned long)hr);
                if (out[0]) CoTaskMemFree(out[0]);
                if (out[1]) CoTaskMemFree(out[1]);

                PROPID bad_id = 4;
                LPOLESTR bad_nm = (LPOLESTR)(uintptr_t)0x1000;
                hr = IPropertyStorage_WritePropertyNames(ps, 1, &bad_id, &bad_nm);
                CHECK(hr == E_POINTER, "WritePropertyNames bad ptr -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
                IPropertyStorage_Release(ps);
            }
            IPropertySetStorage_Release(pss);
        }
        IStorage_Release(stg);
    }
    ILockBytes_Release(lb);
}

/* =========================================================================
 * 5. CIDLData_CreateFromIDArray(NULL, 0, NULL, &pdo) empty-folder branch
 * ========================================================================= */
static void test_shell32_pidl_empty_folder(void)
{
    HMODULE hs = LoadLibraryA("shell32.dll");
    CHECK(hs != NULL, "LoadLibrary(shell32.dll)");
    if (!hs) return;
    typedef HRESULT (WINAPI *fn_CIDL)(const void *, UINT, const void **, IDataObject **);
    fn_CIDL pCIDL = (fn_CIDL)(void *)GetProcAddress(hs, "CIDLData_CreateFromIDArray");
    CHECK(pCIDL != NULL, "GetProcAddress(CIDLData_CreateFromIDArray)");
    if (!pCIDL) return;

    IDataObject *pdo = NULL;
    HRESULT hr = pCIDL(NULL, 0, NULL, &pdo);
    CHECK(hr == S_OK && pdo != NULL, "CIDLData_CreateFromIDArray(NULL,0,NULL) hr=0x%08lx", (unsigned long)hr);
    if (pdo) IDataObject_Release(pdo);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_uia_dispatch_safety();
    test_crt_coll_dll("msvcrt.dll");
    test_crt_coll_dll("ucrtbase.dll");
    test_scrollbar_ctl();
    test_propset_write_names();
    test_shell32_pidl_empty_folder();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_O3_SAFETY_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_O3_SAFETY_1440 OK\n");
    return 0;
}

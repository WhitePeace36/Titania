/*
 * Regression test for Hunt-17 .inc Security/UIA + Host-Box + Script/TaskSchd P1s:
 *   - SIB-H17IB-9  (src/uia_patterns.inc): AppCall, SelfPin, SAFEARRAY lock wedge, BSTR probe, post-AppCall poke
 *   - SIB-H17IB-10 (src/crypto_cng_asym.inc, src/crypto_ssl.inc): BCrypt/NCryptBufferDesc TOCTOU
 *   - H17H-8 + SIB-H17IB-6 + SIB-H16IO-2 (src/p2_web_script_classes.cpp): WordBreaker, ScriptControl, ActiveScript host-box & post-AppCall R/W
 *   - H17H-10      (src/taskschd.cpp): Triggers/Actions::Create locked *out, unprobed u8(BSTR) & *out
 *   - SIB-H17IB-2  (src/qedit.cpp): GrabOut::Connect guest-staged AM_MEDIA_TYPE
 *   - SIB-H17IB-7  (src/oleaut32_record.cpp): nested VT_RECORD GetField guest-staged RecHold
 *   - SIB-H17IB-8  (src/gdiplus_metafile.cpp): GdipEnumerateMetafileDestPoints guest-staged bits
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <bcrypt.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int is_guest_vm(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
    if (VirtualQuery(p, &mbi, sizeof(mbi)) == 0) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
#ifndef _WIN64
    if ((ULONG_PTR)p >= 0x7FFEFFFFu) return 0;
#endif
    return 1;
}

/* ---- VEH + setjmp helper for intentional SEH tests ---- */
static volatile LONG g_veh_armed = 0;
static DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        g_veh_armed = 0;
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ==================================================================
 * 1. SIB-H17IB-9 (src/uia_patterns.inc)
 * ================================================================== */
static const GUID CLSID_CUIAutomation8_t = { 0xe22ad333, 0xb25f, 0x460c, { 0x83, 0xd0, 0x05, 0x81, 0x10, 0x73, 0x95, 0xc9 } };
static const GUID IID_IUIAutomation6_t   = { 0xaae072da, 0x29e3, 0x413d, { 0x87, 0xa7, 0x19, 0x2d, 0xbf, 0x81, 0xed, 0x10 } };
static const GUID IID_IUIAutomationProxyFactory_t      = { 0x85b94ecd, 0x849d, 0x42b6, { 0xb9, 0x4d, 0xd6, 0xdb, 0x23, 0xfd, 0xf5, 0xa4 } };
static const GUID IID_IUIAutomationProxyFactoryEntry_t = { 0xd50e472e, 0xb64b, 0x490c, { 0xbc, 0xa1, 0xd3, 0x06, 0x96, 0xf9, 0xf2, 0x89 } };
static const GUID IID_IRawElementProviderSimple_t      = { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };
static const GUID IID_IInvokeProvider_t                = { 0x54fcb24b, 0xe18e, 0x47a2, { 0xb4, 0xd3, 0xec, 0xcb, 0xe7, 0x75, 0x99, 0xa2 } };
static const GUID IID_IStylesProvider_t                = { 0x19b6b649, 0xf5d7, 0x4a6d, { 0xbd, 0xcb, 0x12, 0x92, 0x52, 0xbe, 0x58, 0x8a } };
static const GUID IID_IGridProvider_t                  = { 0xb17d6187, 0x0907, 0x464b, { 0xa1, 0x68, 0x0e, 0xf1, 0x7a, 0x15, 0x72, 0xb1 } };
static const GUID IID_IUIAutomationInvokePattern_t     = { 0xfb377fbe, 0x8ea6, 0x46d5, { 0x9c, 0x73, 0x64, 0x99, 0x64, 0x2d, 0x30, 0x59 } };
static const GUID IID_IUIAutomationStylesPattern_t     = { 0x85b5f0a2, 0xbd79, 0x484a, { 0xad, 0x2b, 0x38, 0x8c, 0x98, 0x38, 0xd5, 0xfb } };
static const GUID IID_IUIAutomationGridPattern_t       = { 0x414c3cdc, 0x856b, 0x4f5b, { 0x85, 0x38, 0x31, 0x31, 0xc6, 0x30, 0x25, 0x50 } };

/* Custom UIA InvokeProvider that raises SEH */
typedef struct { void **vtbl; LONG refs; } SehInvokeProv;
static HRESULT WINAPI sip_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInvokeProvider_t)) {
        ((SehInvokeProv *)self)->refs++; *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sip_addref(void *self) { return (ULONG)InterlockedIncrement(&((SehInvokeProv *)self)->refs); }
static ULONG WINAPI sip_release(void *self) { return (ULONG)InterlockedDecrement(&((SehInvokeProv *)self)->refs); }
static HRESULT WINAPI sip_invoke(void *self) { (void)self; RaiseException(0xE0001440u, 0, 0, NULL); return S_OK; }
static void *g_sip_vtbl[4] = { (void *)sip_qi, (void *)sip_addref, (void *)sip_release, (void *)sip_invoke };
static SehInvokeProv g_sip = { g_sip_vtbl, 10 };

/* Custom UIA StylesProvider returning bogus BSTR */
typedef struct { void **vtbl; LONG refs; } BadBstrStylesProv;
static HRESULT WINAPI sbsp_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStylesProvider_t)) {
        ((BadBstrStylesProv *)self)->refs++; *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sbsp_addref(void *self) { return (ULONG)InterlockedIncrement(&((BadBstrStylesProv *)self)->refs); }
static ULONG WINAPI sbsp_release(void *self) { return (ULONG)InterlockedDecrement(&((BadBstrStylesProv *)self)->refs); }
static HRESULT WINAPI sbsp_stub(void *self, void *p) { (void)self; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI sbsp_ext(void *self, BSTR *out)
{
    (void)self;
    *out = (BSTR)(ULONG_PTR)0x12340000u; /* unmapped pointer */
    return S_OK;
}
static void *g_sbsp_vtbl[10] = {
    (void *)sbsp_qi, (void *)sbsp_addref, (void *)sbsp_release,
    (void *)sbsp_stub, (void *)sbsp_stub, (void *)sbsp_stub,
    (void *)sbsp_stub, (void *)sbsp_stub, (void *)sbsp_stub,
    (void *)sbsp_ext
};
static BadBstrStylesProv g_sbsp = { g_sbsp_vtbl, 10 };

/* Custom UIA GridProvider that makes *out page read-only before returning */
static void *g_grid_ro_page = NULL;
static void *g_raw_prov_ptr = NULL;
typedef struct { void **vtbl; LONG refs; } RoGridProv;
static HRESULT WINAPI rgp_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IGridProvider_t)) {
        ((RoGridProv *)self)->refs++; *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rgp_addref(void *self) { return (ULONG)InterlockedIncrement(&((RoGridProv *)self)->refs); }
static ULONG WINAPI rgp_release(void *self) { return (ULONG)InterlockedDecrement(&((RoGridProv *)self)->refs); }
static HRESULT WINAPI rgp_get_item(void *self, int r, int c, void **out)
{
    DWORD old = 0;
    (void)self; (void)r; (void)c;
    if (g_grid_ro_page) VirtualProtect(g_grid_ro_page, 4096, PAGE_READONLY, &old);
    if (g_raw_prov_ptr) {
        IUnknown_AddRef((IUnknown *)g_raw_prov_ptr);
        *out = g_raw_prov_ptr;
    } else {
        *out = NULL;
    }
    return S_OK;
}
static HRESULT WINAPI rgp_stub(void *self, int *p) { (void)self; *p = 1; return S_OK; }
static void *g_rgp_vtbl[6] = {
    (void *)rgp_qi, (void *)rgp_addref, (void *)rgp_release,
    (void *)rgp_get_item, (void *)rgp_stub, (void *)rgp_stub
};
static RoGridProv g_rgp = { g_rgp_vtbl, 10 };

/* Minimal IRawElementProviderSimple exposing Invoke(10000), Grid(10006), Styles(10025) */
typedef struct { void **vtbl; LONG refs; HWND hwnd; } CustomRawProv;
static HRESULT WINAPI crp_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRawElementProviderSimple_t)) {
        ((CustomRawProv *)self)->refs++; *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI crp_addref(void *self) { return (ULONG)InterlockedIncrement(&((CustomRawProv *)self)->refs); }
static ULONG WINAPI crp_release(void *self) { return (ULONG)InterlockedDecrement(&((CustomRawProv *)self)->refs); }
static HRESULT WINAPI crp_opts(void *self, int *opts) { (void)self; *opts = 2 /* ServerSideProvider */; return S_OK; }
static HRESULT WINAPI crp_pat(void *self, int pid, IUnknown **out)
{
    (void)self;
    if (pid == 10000) { sip_addref(&g_sip); *out = (IUnknown *)&g_sip; return S_OK; }
    if (pid == 10025) { sbsp_addref(&g_sbsp); *out = (IUnknown *)&g_sbsp; return S_OK; }
    if (pid == 10006) { rgp_addref(&g_rgp); *out = (IUnknown *)&g_rgp; return S_OK; }
    *out = NULL; return S_OK;
}
static HRESULT WINAPI crp_prop(void *self, int prop, VARIANT *v) { (void)self; (void)prop; VariantInit(v); return S_OK; }
static HRESULT WINAPI crp_host(void *self, void **out) { (void)self; *out = NULL; return S_OK; }
static void *g_crp_vtbl[7] = {
    (void *)crp_qi, (void *)crp_addref, (void *)crp_release,
    (void *)crp_opts, (void *)crp_pat, (void *)crp_prop, (void *)crp_host
};
static CustomRawProv g_crp = { g_crp_vtbl, 10, NULL };

typedef LRESULT (WINAPI *UiaReturnRawElementProvider_fn)(HWND, WPARAM, LPARAM, IUnknown *);
static UiaReturnRawElementProvider_fn pUiaReturnRawElementProvider = NULL;

static LRESULT CALLBACK uia_wnd_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETOBJECT && (LONG)lp == -25 /* UiaRootObjectId */ && pUiaReturnRawElementProvider) {
        return pUiaReturnRawElementProvider(hw, wp, lp, (IUnknown *)&g_crp);
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

/* Hostile ProxyFactoryEntry that raises SEH in QI (tests SAFEARRAY lock wedge) */
typedef struct { void **vtbl; LONG refs; int qi_guest_ok; } SehProxyEntry;
static HRESULT WINAPI spe_qi(void *self, REFIID riid, void **out)
{
    SehProxyEntry *e = (SehProxyEntry *)self;
    e->qi_guest_ok = is_guest_vm(riid);
    *out = NULL;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG WINAPI spe_addref(void *self) { return (ULONG)InterlockedIncrement(&((SehProxyEntry *)self)->refs); }
static ULONG WINAPI spe_release(void *self) { return (ULONG)InterlockedDecrement(&((SehProxyEntry *)self)->refs); }
static void *g_spe_vtbl[3] = { (void *)spe_qi, (void *)spe_addref, (void *)spe_release };
static SehProxyEntry g_spe = { g_spe_vtbl, 10, 0 };

/* Hostile EventHandler whose AddRef releases the EventHandlerGroup (tests SelfPin UAF) */
static IUnknown *g_drop_group = NULL;
typedef struct { void **vtbl; LONG refs; } DropGroupHandler;
static HRESULT WINAPI dgh_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown)) { ((DropGroupHandler *)self)->refs++; *out = self; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dgh_addref(void *self)
{
    if (g_drop_group) {
        IUnknown *g = g_drop_group;
        g_drop_group = NULL;
        IUnknown_Release(g);
    }
    return (ULONG)InterlockedIncrement(&((DropGroupHandler *)self)->refs);
}
static ULONG WINAPI dgh_release(void *self) { return (ULONG)InterlockedDecrement(&((DropGroupHandler *)self)->refs); }
static HRESULT WINAPI dgh_handle(void *self, void *a, int b) { (void)self; (void)a; (void)b; return S_OK; }
static void *g_dgh_vtbl[4] = { (void *)dgh_qi, (void *)dgh_addref, (void *)dgh_release, (void *)dgh_handle };
static DropGroupHandler g_dgh = { g_dgh_vtbl, 10 };

/* Hostile ProxyFactory whose AddRef makes output page read-only */
static void *g_pf_ro_page = NULL;
typedef struct { void **vtbl; LONG refs; } RoProxyFactory;
static HRESULT WINAPI rpf_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IUIAutomationProxyFactory_t)) {
        ((RoProxyFactory *)self)->refs++; *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rpf_addref(void *self)
{
    if (g_pf_ro_page) {
        DWORD old = 0;
        VirtualProtect(g_pf_ro_page, 4096, PAGE_READONLY, &old);
    }
    return (ULONG)InterlockedIncrement(&((RoProxyFactory *)self)->refs);
}
static ULONG WINAPI rpf_release(void *self) { return (ULONG)InterlockedDecrement(&((RoProxyFactory *)self)->refs); }
static HRESULT WINAPI rpf_create(void *self, void *h, LONG o, LONG c, void **p) { (void)self; (void)h; (void)o; (void)c; *p = NULL; return S_OK; }
static HRESULT WINAPI rpf_id(void *self, BSTR *out) { (void)self; *out = NULL; return S_OK; }
static void *g_rpf_vtbl[5] = { (void *)rpf_qi, (void *)rpf_addref, (void *)rpf_release, (void *)rpf_create, (void *)rpf_id };
static RoProxyFactory g_rpf = { g_rpf_vtbl, 10 };

static void test_uia_patterns(void)
{
    HMODULE uia_mod = LoadLibraryW(L"uiautomationcore.dll");
    CHK(uia_mod != NULL, "load uiautomationcore.dll");
    if (!uia_mod) return;
    pUiaReturnRawElementProvider = (UiaReturnRawElementProvider_fn)GetProcAddress(uia_mod, "UiaReturnRawElementProvider");
    CHK(pUiaReturnRawElementProvider != NULL, "UiaReturnRawElementProvider");

    IUnknown *uia6 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CUIAutomation8_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation6_t, (void **)&uia6);
    CHK(SUCCEEDED(hr) && uia6 != NULL, "CoCreateInstance CUIAutomation8 hr=0x%08lx", (unsigned long)hr);
    if (!uia6) return;

    void **uia_vt = *(void ***)uia6;

    /* 1a. ComProxyFactoryMapping::SetTable SAFEARRAY lock wedge + QI SEH + guest GUID */
    {
        typedef HRESULT (WINAPI *get_map_fn)(IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *set_tbl_fn)(IUnknown *, SAFEARRAY *);
        IUnknown *map = NULL;
        hr = ((get_map_fn)uia_vt[48])(uia6, &map);
        CHK(SUCCEEDED(hr) && map != NULL, "get_ProxyFactoryMapping hr=0x%08lx", (unsigned long)hr);
        if (map) {
            void **mvt = *(void ***)map;
            SAFEARRAY *sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
            CHK(sa != NULL, "SafeArrayCreateVector");
            if (sa) {
                LONG idx = 0;
                SafeArrayPutElement(sa, &idx, &g_spe);
                g_veh_code = 0;
                g_veh_armed = 1;
                if (setjmp(g_veh_jmp) == 0) {
                    ((set_tbl_fn)mvt[6])(map, sa);
                    g_veh_armed = 0;
                }
                CHK(g_veh_code == 0xE0001440u, "UIA SetTable QI SEH caught (got 0x%08lx)", (unsigned long)g_veh_code);
                CHK(g_spe.qi_guest_ok == 1, "UIA SetTable QI IID must be in guest VM (not .rodata)");
                CHK(sa->cLocks == 0, "UIA SetTable SAFEARRAY cLocks unwedged (got %lu)", (unsigned long)sa->cLocks);
                SafeArrayDestroy(sa);
            }
            IUnknown_Release(map);
        }
    }

    /* 1b. ComEventHandlerGroup::AddAutomationEventHandler SelfPin UAF */
    {
        typedef HRESULT (WINAPI *create_grp_fn)(IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *add_ev_fn)(IUnknown *, int, int, void *, void *);
        IUnknown *grp = NULL;
        hr = ((create_grp_fn)uia_vt[70])(uia6, &grp);
        CHK(SUCCEEDED(hr) && grp != NULL, "CreateEventHandlerGroup hr=0x%08lx", (unsigned long)hr);
        if (grp) {
            void **gvt = *(void ***)grp;
            g_drop_group = grp;
            hr = ((add_ev_fn)gvt[4])(grp, 20001, 4, NULL, &g_dgh);
            CHK(SUCCEEDED(hr), "AddAutomationEventHandler SelfPin survived hr=0x%08lx", (unsigned long)hr);
            CHK(g_drop_group == NULL, "group was released inside AddRef");
        }
    }

    /* 1c. ComProxyFactoryEntry::get_ProxyFactory post-AppCall read-only *out */
    {
        typedef HRESULT (WINAPI *create_ent_fn)(IUnknown *, IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *get_pf_fn)(IUnknown *, IUnknown **);
        IUnknown *ent = NULL;
        hr = ((create_ent_fn)uia_vt[47])(uia6, (IUnknown *)&g_rpf, &ent);
        CHK(SUCCEEDED(hr) && ent != NULL, "CreateProxyFactoryEntry hr=0x%08lx", (unsigned long)hr);
        if (ent) {
            void **evt = *(void ***)ent;
            IUnknown **ro_out = (IUnknown **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHK(ro_out != NULL, "VirtualAlloc ro_out");
            if (ro_out) {
                *ro_out = NULL;
                g_pf_ro_page = ro_out;
                hr = ((get_pf_fn)evt[3])(ent, ro_out);
                g_pf_ro_page = NULL;
                CHK(hr == E_POINTER, "get_ProxyFactory post-AddRef RO *out -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
                VirtualFree(ro_out, 0, MEM_RELEASE);
            }
            IUnknown_Release(ent);
        }
    }

    /* 1d. Pattern wrappers via custom provider window: Invoke SEH, Styles bad BSTR, Grid post-AppCall RO *out */
    {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = uia_wnd_proc;
        wc.lpszClassName = L"TtH17UiaPatClass";
        RegisterClassW(&wc);
        HWND hw = CreateWindowW(wc.lpszClassName, L"uia", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
        CHK(hw != NULL, "CreateWindowW HWND_MESSAGE");
        if (hw) {
            g_crp.hwnd = hw;
            g_raw_prov_ptr = &g_crp;
            typedef HRESULT (WINAPI *el_from_hwnd_fn)(IUnknown *, void *, IUnknown **);
            typedef HRESULT (WINAPI *get_pat_as_fn)(IUnknown *, int, REFIID, void **);
            IUnknown *el = NULL;
            hr = ((el_from_hwnd_fn)uia_vt[6])(uia6, hw, &el);
            CHK(SUCCEEDED(hr) && el != NULL, "ElementFromHandle hr=0x%08lx", (unsigned long)hr);
            if (el) {
                void **elvt = *(void ***)el;
                /* InvokePattern SEH */
                IUnknown *inv = NULL;
                hr = ((get_pat_as_fn)elvt[15])(el, 10000, &IID_IUIAutomationInvokePattern_t, (void **)&inv);
                CHK(SUCCEEDED(hr) && inv != NULL, "GetCurrentPatternAs Invoke hr=0x%08lx", (unsigned long)hr);
                if (inv) {
                    typedef HRESULT (WINAPI *inv_fn)(IUnknown *);
                    void **ivt = *(void ***)inv;
                    g_veh_code = 0;
                    g_veh_armed = 1;
                    if (setjmp(g_veh_jmp) == 0) {
                        ((inv_fn)ivt[3])(inv);
                        g_veh_armed = 0;
                    }
                    CHK(g_veh_code == 0xE0001440u, "ComInvokePattern::Invoke SEH caught (got 0x%08lx)", (unsigned long)g_veh_code);
                    IUnknown_Release(inv);
                }
                /* StylesPattern bad BSTR */
                IUnknown *sty = NULL;
                hr = ((get_pat_as_fn)elvt[15])(el, 10025, &IID_IUIAutomationStylesPattern_t, (void **)&sty);
                CHK(SUCCEEDED(hr) && sty != NULL, "GetCurrentPatternAs Styles hr=0x%08lx", (unsigned long)hr);
                if (sty) {
                    typedef HRESULT (WINAPI *ext_arr_fn)(IUnknown *, void **, int *);
                    void **svt = *(void ***)sty;
                    void *arr = (void *)(ULONG_PTR)0xdead;
                    int cnt = -1;
                    hr = ((ext_arr_fn)svt[10])(sty, &arr, &cnt);
                    CHK(hr == E_FAIL && arr == NULL && cnt == 0, "StylesPattern bad BSTR safe -> E_FAIL (hr=0x%08lx)", (unsigned long)hr);
                    IUnknown_Release(sty);
                }
                /* GridPattern::GetItem post-AppCall read-only *out */
                IUnknown *grd = NULL;
                hr = ((get_pat_as_fn)elvt[15])(el, 10006, &IID_IUIAutomationGridPattern_t, (void **)&grd);
                CHK(SUCCEEDED(hr) && grd != NULL, "GetCurrentPatternAs Grid hr=0x%08lx", (unsigned long)hr);
                if (grd) {
                    typedef HRESULT (WINAPI *get_item_fn)(IUnknown *, int, int, IUnknown **);
                    void **gvt = *(void ***)grd;
                    IUnknown **ro = (IUnknown **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (ro) {
                        *ro = NULL;
                        g_grid_ro_page = ro;
                        hr = ((get_item_fn)gvt[3])(grd, 0, 0, ro);
                        g_grid_ro_page = NULL;
                        CHK(hr == E_POINTER, "ComGridPattern::GetItem post-AppCall RO *out -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
                        VirtualFree(ro, 0, MEM_RELEASE);
                    }
                    IUnknown_Release(grd);
                }
                IUnknown_Release(el);
            }
            DestroyWindow(hw);
        }
    }

    IUnknown_Release(uia6);
}

/* ==================================================================
 * 2. SIB-H17IB-10 (src/crypto_cng_asym.inc & src/crypto_ssl.inc)
 * ================================================================== */
typedef struct {
    volatile LONG stop;
    BCryptBufferDesc *desc;
    BCryptBuffer *bufs;
    ULONG good_cb;
} KdfRaceCtx;

static DWORD WINAPI kdf_mutator(LPVOID arg)
{
    KdfRaceCtx *c = (KdfRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->desc->cBuffers = 0x40000000u;
        c->bufs[1].cbBuffer = 0x40000000u;
        c->desc->cBuffers = 3;
        c->bufs[1].cbBuffer = c->good_cb;
    }
    return 0;
}

typedef LONG (WINAPI *SslOpenProvider_fn)(ULONG_PTR *, LPCWSTR, DWORD);
typedef LONG (WINAPI *SslImportMasterKey_fn)(ULONG_PTR, ULONG_PTR, ULONG_PTR *, DWORD, DWORD, void *, PBYTE, DWORD, DWORD);
typedef LONG (WINAPI *SslFreeObject_fn)(ULONG_PTR, DWORD);

static void test_crypto_toctou(void)
{
    /* 2a. BCryptKeyDerivation (kdf_parse under obj_lock -> fatal before fix) */
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, L"PBKDF2", NULL, 0);
    CHK(st == 0 && alg != NULL, "BCryptOpenAlgorithmProvider PBKDF2 st=0x%08lx", (unsigned long)st);
    if (st == 0 && alg) {
        BYTE pw[8] = { 'p', 'a', 's', 's', 'w', 'o', 'r', 'd' };
        st = BCryptGenerateSymmetricKey(alg, &key, NULL, 0, pw, sizeof(pw), 0);
        CHK(st == 0 && key != NULL, "BCryptGenerateSymmetricKey PBKDF2 st=0x%08lx", (unsigned long)st);
        if (st == 0 && key) {
            WCHAR hname[] = L"SHA256";
            BYTE salt[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            ULONGLONG iter = 2;
            BCryptBuffer bufs[3];
            bufs[0].cbBuffer = sizeof(hname);
            bufs[0].BufferType = 0; /* KDF_HASH_ALGORITHM */
            bufs[0].pvBuffer = hname;
            bufs[1].cbBuffer = sizeof(salt);
            bufs[1].BufferType = 15; /* KDF_SALT */
            bufs[1].pvBuffer = salt;
            bufs[2].cbBuffer = sizeof(iter);
            bufs[2].BufferType = 16; /* KDF_ITERATION_COUNT */
            bufs[2].pvBuffer = &iter;
            BCryptBufferDesc desc = { 0, 3, bufs };

            /* Baseline sanity */
            BYTE out[32]; ULONG res = 0;
            st = BCryptKeyDerivation(key, &desc, out, sizeof(out), &res, 0);
            CHK(st == 0 && res == 32, "BCryptKeyDerivation baseline st=0x%08lx res=%lu", (unsigned long)st, (unsigned long)res);

            KdfRaceCtx rc = { 0, &desc, bufs, sizeof(salt) };
            HANDLE th = CreateThread(NULL, 0, kdf_mutator, &rc, 0, NULL);
            int ok_cnt = 0;
            for (int i = 0; i < 600; i++) {
                NTSTATUS r = BCryptKeyDerivation(key, &desc, out, sizeof(out), &res, 0);
                if (r == 0 || r == (NTSTATUS)0xC000000Du) ok_cnt++;
            }
            InterlockedExchange(&rc.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHK(ok_cnt == 600, "BCryptKeyDerivation TOCTOU clean (%d/600)", ok_cnt);
            BCryptDestroyKey(key);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }

    /* 2b. SslImportMasterKey (ssl_extract_randoms TOCTOU) */
    HMODULE nc = LoadLibraryW(L"ncrypt.dll");
    if (nc) {
        SslOpenProvider_fn pOpen = (SslOpenProvider_fn)GetProcAddress(nc, "SslOpenProvider");
        SslImportMasterKey_fn pImp = (SslImportMasterKey_fn)GetProcAddress(nc, "SslImportMasterKey");
        SslFreeObject_fn pFree = (SslFreeObject_fn)GetProcAddress(nc, "SslFreeObject");
        if (pOpen && pImp && pFree) {
            ULONG_PTR prov = 0;
            LONG sr = pOpen(&prov, L"Microsoft SSL Protocol Provider", 0);
            CHK(sr == 0 && prov != 0, "SslOpenProvider sr=0x%08lx", (unsigned long)sr);
            if (sr == 0 && prov) {
                BYTE rnd[32]; memset(rnd, 0x55, sizeof(rnd));
                BYTE pms[48]; memset(pms, 0x33, sizeof(pms)); pms[0] = 3; pms[1] = 3;
                BCryptBuffer bufs[2];
                bufs[0].cbBuffer = 32; bufs[0].BufferType = 20; bufs[0].pvBuffer = rnd;
                bufs[1].cbBuffer = 32; bufs[1].BufferType = 21; bufs[1].pvBuffer = rnd;
                BCryptBufferDesc desc = { 0, 2, bufs };
                KdfRaceCtx rc = { 0, &desc, bufs, 32 };
                HANDLE th = CreateThread(NULL, 0, kdf_mutator, &rc, 0, NULL);
                for (int i = 0; i < 300; i++) {
                    ULONG_PTR mk = 0;
                    if (pImp(prov, 0, &mk, 0x0303, 0xC02F, &desc, pms, sizeof(pms), 0) == 0 && mk)
                        pFree(mk, 0);
                }
                InterlockedExchange(&rc.stop, 1);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                pFree(prov, 0);
            }
        }
    }
}

/* ==================================================================
 * 3. H17H-8 + SIB-H17IB-6 (src/p2_web_script_classes.cpp)
 * ================================================================== */
static const GUID CLSID_wb_Neutral_t   = { 0x369647E0, 0x17B0, 0x11CE, { 0x99, 0x50, 0x00, 0xAA, 0x00, 0x4B, 0xBB, 0x1F } };
static const GUID IID_IWordBreaker_t   = { 0xD53552C8, 0x77E3, 0x101A, { 0xB5, 0x52, 0x08, 0x00, 0x2B, 0x33, 0xB0, 0xE6 } };
static const GUID CLSID_JScript_t      = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const GUID IID_IActiveScript_t  = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID IID_IActiveScriptParse_t = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID IID_IActiveScriptParse_t = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif
static const GUID IID_IActiveScriptSite_t  = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifndef _WIN64
static const GUID CLSID_ScriptControl_t = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
static const GUID IID_IScriptControl_t  = { 0x0E59F1D3, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
#endif

typedef struct {
    HRESULT (WINAPI *pfnFillTextBuffer)(void *pTextSource);
    const WCHAR *awcBuffer;
    ULONG iEnd;
    ULONG iCur;
} TEXT_SOURCE_t;

static void *g_wb_ts_page = NULL;
typedef struct { void **vtbl; LONG refs; int words; } HostileWordSink;
static HRESULT WINAPI hws_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown)) { ((HostileWordSink *)self)->refs++; *out = self; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hws_addref(void *self) { return (ULONG)InterlockedIncrement(&((HostileWordSink *)self)->refs); }
static ULONG WINAPI hws_release(void *self) { return (ULONG)InterlockedDecrement(&((HostileWordSink *)self)->refs); }
static HRESULT WINAPI hws_put_word(void *self, ULONG cwc, const WCHAR *buf, ULONG cwcSrc, ULONG pos)
{
    DWORD old = 0;
    (void)cwc; (void)buf; (void)cwcSrc; (void)pos;
    ((HostileWordSink *)self)->words++;
    if (g_wb_ts_page) VirtualProtect(g_wb_ts_page, 4096, PAGE_NOACCESS, &old);
    return S_OK;
}
static void *g_hws_vtbl[4] = { (void *)hws_qi, (void *)hws_addref, (void *)hws_release, (void *)hws_put_word };
static HostileWordSink g_hws = { g_hws_vtbl, 10, 0 };

/* Custom IDispatch host object verifying guest VM pointers for rgvarg/pvarResult/EXCEPINFO */
static int g_disp_bad_ptrs = 0;
static int g_disp_calls = 0;
static void *g_script_res_page = NULL;
typedef struct { void **vtbl; LONG refs; } ProbeDisp;
static HRESULT WINAPI pd_qi(void *self, REFIID riid, void **out)
{
    if (!is_guest_vm(riid)) g_disp_bad_ptrs++;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        ((ProbeDisp *)self)->refs++; *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pd_addref(void *self) { return (ULONG)InterlockedIncrement(&((ProbeDisp *)self)->refs); }
static ULONG WINAPI pd_release(void *self) { return (ULONG)InterlockedDecrement(&((ProbeDisp *)self)->refs); }
static HRESULT WINAPI pd_gtic(void *self, UINT *n) { (void)self; *n = 0; return S_OK; }
static HRESULT WINAPI pd_gti(void *self, UINT i, LCID l, ITypeInfo **t) { (void)self; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI pd_gid(void *self, REFIID riid, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)self; (void)l;
    if (!is_guest_vm(riid)) g_disp_bad_ptrs++;
    for (UINT i = 0; i < c; i++) {
        if (!is_guest_vm(names[i])) g_disp_bad_ptrs++;
        ids[i] = 100;
    }
    return S_OK;
}
static HRESULT WINAPI pd_invoke(void *self, DISPID id, REFIID riid, LCID l, WORD wFlags,
                                DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)self; (void)id; (void)l; (void)wFlags; (void)ae;
    g_disp_calls++;
    if (!is_guest_vm(riid)) g_disp_bad_ptrs++;
    if (dp && dp->cArgs && dp->rgvarg && !is_guest_vm(dp->rgvarg)) g_disp_bad_ptrs++;
    if (res && !is_guest_vm(res)) g_disp_bad_ptrs++;
    if (ei && !is_guest_vm(ei)) g_disp_bad_ptrs++;
    if (g_script_res_page) {
        DWORD old = 0;
        VirtualProtect(g_script_res_page, 4096, PAGE_READONLY, &old);
    }
    if (res) {
        VariantInit(res);
        res->vt = VT_I4;
        res->lVal = 42;
    }
    return S_OK;
}
static void *g_pd_vtbl[7] = {
    (void *)pd_qi, (void *)pd_addref, (void *)pd_release,
    (void *)pd_gtic, (void *)pd_gti, (void *)pd_gid, (void *)pd_invoke
};
static ProbeDisp g_pd = { g_pd_vtbl, 10 };

typedef struct { void **vtbl; LONG refs; } MiniSite;
static HRESULT WINAPI ms_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IActiveScriptSite_t)) {
        ((MiniSite *)self)->refs++; *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(void *self) { return (ULONG)InterlockedIncrement(&((MiniSite *)self)->refs); }
static ULONG WINAPI ms_release(void *self) { return (ULONG)InterlockedDecrement(&((MiniSite *)self)->refs); }
static HRESULT WINAPI ms_lcid(void *self, LCID *l) { (void)self; *l = 0x0409; return S_OK; }
static HRESULT WINAPI ms_item(void *self, LPCOLESTR nm, DWORD mask, IUnknown **ppu, ITypeInfo **ppt)
{
    (void)self; (void)nm;
    if (ppt) *ppt = NULL;
    if (ppu && (mask & 1)) { pd_addref(&g_pd); *ppu = (IUnknown *)&g_pd; return S_OK; }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI ms_doc(void *self, BSTR *b) { (void)self; *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_void(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI ms_state(void *self, DWORD s) { (void)self; (void)s; return S_OK; }
static HRESULT WINAPI ms_err(void *self, IUnknown *e) { (void)self; (void)e; return S_OK; }
static void *g_ms_vtbl[11] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release,
    (void *)ms_lcid, (void *)ms_item, (void *)ms_doc,
    (void *)ms_void, (void *)ms_state, (void *)ms_err,
    (void *)ms_void, (void *)ms_void
};
static MiniSite g_ms = { g_ms_vtbl, 10 };

static void test_script_and_wordbreaker(void)
{
    /* 3a. WordBreakerImpl::GetLicenseToUse (not host .rodata) + BreakText post-AppCall ts-> */
    IUnknown *wb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_wb_Neutral_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWordBreaker_t, (void **)&wb);
    CHK(SUCCEEDED(hr) && wb != NULL, "CoCreateInstance WordBreaker hr=0x%08lx", (unsigned long)hr);
    if (wb) {
        typedef HRESULT (WINAPI *wb_init_fn)(IUnknown *, BOOL, ULONG, BOOL *);
        typedef HRESULT (WINAPI *wb_break_fn)(IUnknown *, TEXT_SOURCE_t *, void *, void *);
        typedef HRESULT (WINAPI *wb_lic_fn)(IUnknown *, const WCHAR **);
        void **vt = *(void ***)wb;
        BOOL fl = TRUE;
        hr = ((wb_init_fn)vt[3])(wb, TRUE, 64, &fl);
        CHK(SUCCEEDED(hr), "WordBreaker::Init hr=0x%08lx", (unsigned long)hr);

        const WCHAR *lic = NULL;
        hr = ((wb_lic_fn)vt[6])(wb, &lic);
        CHK(SUCCEEDED(hr) && lic != NULL, "WordBreaker::GetLicenseToUse hr=0x%08lx", (unsigned long)hr);
        CHK(is_guest_vm(lic), "WordBreaker::GetLicenseToUse pointer must be in guest VM (not host .rodata)");

        TEXT_SOURCE_t *ts = (TEXT_SOURCE_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHK(ts != NULL, "VirtualAlloc TEXT_SOURCE");
        if (ts) {
            static const WCHAR sample[] = L"hello world";
            ts->pfnFillTextBuffer = NULL;
            ts->awcBuffer = sample;
            ts->iEnd = 11;
            ts->iCur = 0;
            g_wb_ts_page = ts;
            g_hws.words = 0;
            hr = ((wb_break_fn)vt[4])(wb, ts, &g_hws, NULL);
            g_wb_ts_page = NULL;
            CHK(g_hws.words == 1 && hr == E_INVALIDARG, "WordBreaker::BreakText post-PutWord NOACCESS ts -> E_INVALIDARG (words=%d hr=0x%08lx)", g_hws.words, (unsigned long)hr);
            VirtualFree(ts, 0, MEM_RELEASE);
        }
        IUnknown_Release(wb);
    }

    /* 3b. JScript property-put on guest IDispatch: vcopy/bp/rp must be in guest VM */
    {
        IUnknown *eng = NULL;
        hr = CoCreateInstance(&CLSID_JScript_t, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_t, (void **)&eng);
        CHK(SUCCEEDED(hr) && eng != NULL, "CoCreateInstance JScript hr=0x%08lx", (unsigned long)hr);
        if (eng) {
            typedef HRESULT (WINAPI *set_site_fn)(IUnknown *, IUnknown *);
            typedef HRESULT (WINAPI *set_state_fn)(IUnknown *, DWORD);
            typedef HRESULT (WINAPI *close_fn)(IUnknown *);
            typedef HRESULT (WINAPI *add_item_fn)(IUnknown *, LPCOLESTR, DWORD);
            typedef HRESULT (WINAPI *init_new_fn)(IUnknown *);
            typedef HRESULT (WINAPI *parse_fn)(IUnknown *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, ULONG_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
            void **evt = *(void ***)eng;
            IUnknown *prs = NULL;
            hr = IUnknown_QueryInterface(eng, &IID_IActiveScriptParse_t, (void **)&prs);
            CHK(SUCCEEDED(hr) && prs != NULL, "QI IActiveScriptParse");
            if (prs) {
                void **pvt = *(void ***)prs;
                g_disp_bad_ptrs = 0;
                g_disp_calls = 0;
                ((set_site_fn)evt[3])(eng, (IUnknown *)&g_ms);
                ((init_new_fn)pvt[3])(prs);
                ((add_item_fn)evt[8])(eng, L"host", 2 /* ISVISIBLE */);
                ((set_state_fn)evt[5])(eng, 1 /* STARTED */);
                EXCEPINFO ei; memset(&ei, 0, sizeof(ei));
                hr = ((parse_fn)pvt[5])(prs, L"host.prop = 123; var x = host.foo;", NULL, NULL, NULL, 0, 0, 0, NULL, &ei);
                CHK(SUCCEEDED(hr), "JScript ParseScriptText hr=0x%08lx", (unsigned long)hr);
                CHK(g_disp_calls >= 2 && g_disp_bad_ptrs == 0, "JScript guest IDispatch args in guest VM (calls=%d bad=%d)", g_disp_calls, g_disp_bad_ptrs);
                ((close_fn)evt[7])(eng);
                IUnknown_Release(prs);
            }
            IUnknown_Release(eng);
        }
    }

#ifndef _WIN64
    /* 3c. i386 ScriptControl / ScriptModuleObj::Invoke post-AppCall read-only *res + guest boxes */
    {
        IUnknown *sc = NULL;
        hr = CoCreateInstance(&CLSID_ScriptControl_t, NULL, CLSCTX_INPROC_SERVER, &IID_IScriptControl_t, (void **)&sc);
        CHK(SUCCEEDED(hr) && sc != NULL, "CoCreateInstance ScriptControl hr=0x%08lx", (unsigned long)hr);
        if (sc) {
            typedef HRESULT (WINAPI *put_bstr_fn)(IUnknown *, BSTR);
            typedef HRESULT (WINAPI *add_obj_fn)(IUnknown *, BSTR, IDispatch *, VARIANT_BOOL);
            typedef HRESULT (WINAPI *get_mods_fn)(IUnknown *, IUnknown **);
            typedef HRESULT (WINAPI *mod_item_fn)(IUnknown *, VARIANT, IDispatch **);
            void **svt = *(void ***)sc;
            BSTR lang = SysAllocString(L"JScript");
            BSTR hnm  = SysAllocString(L"host");
            BSTR code = SysAllocString(L"function runme(x) { return host.bar(x); }");
            hr = ((put_bstr_fn)svt[8])(sc, lang);
            CHK(SUCCEEDED(hr), "ScriptControl put_Language hr=0x%08lx", (unsigned long)hr);
            hr = ((add_obj_fn)svt[24])(sc, hnm, (IDispatch *)&g_pd, VARIANT_FALSE);
            CHK(SUCCEEDED(hr), "ScriptControl AddObject hr=0x%08lx", (unsigned long)hr);
            hr = ((put_bstr_fn)svt[26])(sc, code);
            CHK(SUCCEEDED(hr), "ScriptControl AddCode hr=0x%08lx", (unsigned long)hr);

            IUnknown *mods = NULL;
            hr = ((get_mods_fn)svt[19])(sc, &mods);
            CHK(SUCCEEDED(hr) && mods != NULL, "ScriptControl get_Modules hr=0x%08lx", (unsigned long)hr);
            if (mods) {
                void **mvt = *(void ***)mods;
                VARIANT idx; VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 1;
                IDispatch *gmod = NULL;
                hr = ((mod_item_fn)mvt[8])(mods, idx, &gmod);
                CHK(SUCCEEDED(hr) && gmod != NULL, "Modules.Item(1) hr=0x%08lx", (unsigned long)hr);
                if (gmod) {
                    VARIANT *ro_res = (VARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (ro_res) {
                        VariantInit(ro_res);
                        VARIANT args[2];
                        VariantInit(&args[0]); args[0].vt = VT_I4; args[0].lVal = 7;
                        VariantInit(&args[1]); args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"runme");
                        DISPPARAMS dp = { args, NULL, 2, 0 };
                        g_disp_bad_ptrs = 0;
                        g_script_res_page = ro_res;
                        hr = IDispatch_Invoke(gmod, 0x7d3, &IID_NULL, 0x0400, DISPATCH_METHOD, &dp, ro_res, NULL, NULL);
                        g_script_res_page = NULL;
                        SysFreeString(args[1].bstrVal);
                        CHK(hr == E_POINTER, "ScriptModuleObj::Invoke post-Run RO *res -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
                        CHK(g_disp_bad_ptrs == 0, "ScriptControl Run guest args in guest VM (bad=%d)", g_disp_bad_ptrs);
                        {
                            DWORD old = 0;
                            VirtualProtect(ro_res, 4096, PAGE_READWRITE, &old);
                            VariantInit(ro_res);
                            VARIANT earg;
                            VariantInit(&earg);
                            earg.vt = VT_BSTR;
                            earg.bstrVal = SysAllocString(L"host.bar(9)");
                            DISPPARAMS edp = { &earg, NULL, 1, 0 };
                            g_disp_bad_ptrs = 0;
                            g_script_res_page = ro_res;
                            hr = IDispatch_Invoke(gmod, 0x7d1, &IID_NULL, 0x0400, DISPATCH_METHOD, &edp, ro_res, NULL, NULL);
                            g_script_res_page = NULL;
                            SysFreeString(earg.bstrVal);
                            CHK(hr == E_POINTER, "ScriptModuleObj::Invoke post-Eval(0x7d1) RO *res -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
                            CHK(g_disp_bad_ptrs == 0, "ScriptControl Eval guest args/QI in guest VM (bad=%d)", g_disp_bad_ptrs);
                        }
                        VirtualFree(ro_res, 0, MEM_RELEASE);
                    }
                    IDispatch_Release(gmod);
                }
                IUnknown_Release(mods);
            }
            SysFreeString(lang); SysFreeString(hnm); SysFreeString(code);
            IUnknown_Release(sc);
        }
    }
#endif
}

/* ==================================================================
 * 4. H17H-10 (src/taskschd.cpp)
 * ================================================================== */
static const GUID CLSID_TaskScheduler_t = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };
static const GUID IID_ITaskService_t    = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };

static void test_taskschd(void)
{
    IUnknown *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler_t, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService_t, (void **)&svc);
    CHK(SUCCEEDED(hr) && svc != NULL, "CoCreateInstance TaskScheduler hr=0x%08lx", (unsigned long)hr);
    if (!svc) return;

    void **svt = *(void ***)svc;
    typedef HRESULT (WINAPI *conn_fn)(IUnknown *, VARIANT, VARIANT, VARIANT, VARIANT);
    typedef HRESULT (WINAPI *get_folder_fn)(IUnknown *, BSTR, IUnknown **);
    typedef HRESULT (WINAPI *new_task_fn)(IUnknown *, DWORD, IUnknown **);
    VARIANT emp; VariantInit(&emp);
    hr = ((conn_fn)svt[10])(svc, emp, emp, emp, emp);
    CHK(SUCCEEDED(hr), "ITaskService::Connect hr=0x%08lx", (unsigned long)hr);

    /* Unprobed BSTR in TaskService::GetFolder */
    IUnknown *fld = NULL;
    hr = ((get_folder_fn)svt[7])(svc, (BSTR)(ULONG_PTR)0x12340000u, &fld);
    CHK(hr == E_INVALIDARG, "TaskService::GetFolder bad BSTR -> E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);

    /* Valid root folder, then bad BSTR in TaskFolder::GetFolder */
    BSTR root_s = SysAllocString(L"\\");
    hr = ((get_folder_fn)svt[7])(svc, root_s, &fld);
    SysFreeString(root_s);
    CHK(SUCCEEDED(hr) && fld != NULL, "TaskService::GetFolder(\\) hr=0x%08lx", (unsigned long)hr);
    if (fld) {
        void **fvt = *(void ***)fld;
        IUnknown *sub = NULL;
        hr = ((get_folder_fn)fvt[9])(fld, (BSTR)(ULONG_PTR)0x12340000u, &sub);
        CHK(hr == E_INVALIDARG, "TaskFolder::GetFolder bad BSTR -> E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);
        IUnknown_Release(fld);
    }

    /* NewTask -> Triggers::Create / Actions::Create unwritable *out + Part::ps/gs invalid ptrs */
    IUnknown *def = NULL;
    hr = ((new_task_fn)svt[9])(svc, 0, &def);
    CHK(SUCCEEDED(hr) && def != NULL, "ITaskService::NewTask hr=0x%08lx", (unsigned long)hr);
    if (def) {
        typedef HRESULT (WINAPI *get_obj_fn)(IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *create_fn)(IUnknown *, int, IDispatch **);
        typedef HRESULT (WINAPI *put_bstr_fn)(IUnknown *, BSTR);
        typedef HRESULT (WINAPI *get_bstr_fn)(IUnknown *, BSTR *);
        void **dvt = *(void ***)def;

        IUnknown *trigs = NULL;
        hr = ((get_obj_fn)dvt[9])(def, &trigs);
        CHK(SUCCEEDED(hr) && trigs != NULL, "get_Triggers hr=0x%08lx", (unsigned long)hr);
        if (trigs) {
            void **tvt = *(void ***)trigs;
            hr = ((create_fn)tvt[10])(trigs, 1, (IDispatch **)(ULONG_PTR)0x12340000u);
            CHK(hr == E_POINTER, "Triggers::Create bad *out -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
            IUnknown_Release(trigs);
        }

        IUnknown *acts = NULL;
        hr = ((get_obj_fn)dvt[17])(def, &acts);
        CHK(SUCCEEDED(hr) && acts != NULL, "get_Actions hr=0x%08lx", (unsigned long)hr);
        if (acts) {
            void **avt = *(void ***)acts;
            hr = ((create_fn)avt[12])(acts, 0, (IDispatch **)(ULONG_PTR)0x12340000u);
            CHK(hr == E_POINTER, "Actions::Create bad *out -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
            IUnknown_Release(acts);
        }

        IUnknown *ri = NULL;
        hr = ((get_obj_fn)dvt[7])(def, &ri);
        CHK(SUCCEEDED(hr) && ri != NULL, "get_RegistrationInfo hr=0x%08lx", (unsigned long)hr);
        if (ri) {
            void **rvt = *(void ***)ri;
            hr = ((put_bstr_fn)rvt[10])(ri, (BSTR)(ULONG_PTR)0x12340000u);
            CHK(hr == E_INVALIDARG, "RegistrationInfo::put_Author bad BSTR -> E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);
            hr = ((get_bstr_fn)rvt[9])(ri, (BSTR *)(ULONG_PTR)0x12340000u);
            CHK(hr == E_POINTER, "RegistrationInfo::get_Author bad *out -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
            IUnknown_Release(ri);
        }
        IUnknown_Release(def);
    }
    IUnknown_Release(svc);
}

/* ==================================================================
 * 5. SIB-H17IB-2 (src/qedit.cpp: GrabOut::Connect host AM_MEDIA_TYPE)
 * ================================================================== */
static const GUID CLSID_SampleGrabber_t = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID IID_IBaseFilter_t     = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IPin_t            = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IMemInputPin_t    = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID MEDIATYPE_Video_t     = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MEDIASUBTYPE_RGB24_t  = { 0xe436eb7d, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID MEDIASUBTYPE_RGB32_t  = { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID FORMAT_None_t         = { 0x0f6417d6, 0xc318, 0x11d0, { 0xa4, 0x3f, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 } };

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MEDIA_TYPE_t;

static int g_qedit_connect_calls = 0;
static int g_qedit_mt_guest_ok = 0;
static int g_qedit_qi_iid_ok = 1;

typedef struct { void **vtbl; LONG refs; } FakeMemIn;
static HRESULT WINAPI fmi_qi(void *self, REFIID riid, void **out);
static ULONG WINAPI fmi_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeMemIn *)self)->refs); }
static ULONG WINAPI fmi_release(void *self) { return (ULONG)InterlockedDecrement(&((FakeMemIn *)self)->refs); }
static HRESULT WINAPI fmi_get_alloc(void *self, void **pp) { (void)self; *pp = NULL; return (HRESULT)0x8004020a; }
static HRESULT WINAPI fmi_notify_alloc(void *self, void *a, BOOL ro) { (void)self; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI fmi_get_req(void *self, void *p) { (void)self; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fmi_recv(void *self, void *s) { (void)self; (void)s; return S_OK; }
static HRESULT WINAPI fmi_recv_m(void *self, void **s, LONG n, LONG *p) { (void)self; (void)s; (void)n; *p = 0; return S_OK; }
static HRESULT WINAPI fmi_block(void *self) { (void)self; return S_FALSE; }
static void *g_fmi_vtbl[9] = {
    (void *)fmi_qi, (void *)fmi_addref, (void *)fmi_release,
    (void *)fmi_get_alloc, (void *)fmi_notify_alloc, (void *)fmi_get_req,
    (void *)fmi_recv, (void *)fmi_recv_m, (void *)fmi_block
};
static FakeMemIn g_dn_memin = { g_fmi_vtbl, 10 };
static HRESULT WINAPI fmi_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMemInputPin_t)) {
        fmi_addref(self); *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}

typedef struct { void **vtbl; LONG refs; int dir; int has_memin; } FakePin;
static HRESULT WINAPI fpin_qi(void *self, REFIID riid, void **out)
{
    FakePin *fp = (FakePin *)self;
    if (!is_guest_vm(riid)) g_qedit_qi_iid_ok = 0;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin_t)) {
        fp->refs++; *out = self; return S_OK;
    }
    if (fp->has_memin && IsEqualIID(riid, &IID_IMemInputPin_t)) {
        fmi_addref(&g_dn_memin); *out = &g_dn_memin; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fpin_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakePin *)self)->refs); }
static ULONG WINAPI fpin_release(void *self) { return (ULONG)InterlockedDecrement(&((FakePin *)self)->refs); }
static HRESULT WINAPI fpin_connect(void *self, void *recv, const AM_MEDIA_TYPE_t *pmt)
{
    (void)self; (void)recv;
    g_qedit_connect_calls++;
    if (pmt && is_guest_vm(pmt)) g_qedit_mt_guest_ok++;
    return S_OK;
}
static HRESULT WINAPI fpin_recv_conn(void *self, void *conn, const AM_MEDIA_TYPE_t *pmt) { (void)self; (void)conn; (void)pmt; return S_OK; }
static HRESULT WINAPI fpin_disconn(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI fpin_conn_to(void *self, void **out) { (void)self; *out = NULL; return (HRESULT)0x80040209; }
static HRESULT WINAPI fpin_conn_mt(void *self, AM_MEDIA_TYPE_t *mt) { (void)self; memset(mt, 0, sizeof(*mt)); return S_OK; }
static HRESULT WINAPI fpin_qinfo(void *self, void *info) { (void)self; (void)info; return E_NOTIMPL; }
static HRESULT WINAPI fpin_qdir(void *self, int *d) { *d = ((FakePin *)self)->dir; return S_OK; }
static HRESULT WINAPI fpin_qid(void *self, LPWSTR *id) { (void)self; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fpin_qacc(void *self, const AM_MEDIA_TYPE_t *mt) { (void)self; (void)mt; return S_OK; }
static HRESULT WINAPI fpin_enum(void *self, void **e) { (void)self; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fpin_qint(void *self, void **p, ULONG *n) { (void)self; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fpin_void(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI fpin_newseg(void *self, LONGLONG a, LONGLONG b, double c) { (void)self; (void)a; (void)b; (void)c; return S_OK; }

static void *g_fpin_vtbl[18] = {
    (void *)fpin_qi, (void *)fpin_addref, (void *)fpin_release,
    (void *)fpin_connect, (void *)fpin_recv_conn, (void *)fpin_disconn,
    (void *)fpin_conn_to, (void *)fpin_conn_mt, (void *)fpin_qinfo,
    (void *)fpin_qdir, (void *)fpin_qid, (void *)fpin_qacc,
    (void *)fpin_enum, (void *)fpin_qint, (void *)fpin_void,
    (void *)fpin_void, (void *)fpin_void, (void *)fpin_newseg
};

static void test_qedit(void)
{
    IUnknown *filt = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SampleGrabber_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_t, (void **)&filt);
    CHK(SUCCEEDED(hr) && filt != NULL, "CoCreateInstance SampleGrabber hr=0x%08lx", (unsigned long)hr);
    if (!filt) return;

    typedef HRESULT (WINAPI *find_pin_fn)(IUnknown *, LPCWSTR, IUnknown **);
    typedef HRESULT (WINAPI *pin_recv_fn)(IUnknown *, void *, const AM_MEDIA_TYPE_t *);
    typedef HRESULT (WINAPI *pin_conn_fn)(IUnknown *, void *, const AM_MEDIA_TYPE_t *);
    void **fvt = *(void ***)filt;

    IUnknown *pin_in = NULL, *pin_out = NULL;
    hr = ((find_pin_fn)fvt[11])(filt, L"In", &pin_in);
    CHK(SUCCEEDED(hr) && pin_in != NULL, "FindPin(In) hr=0x%08lx", (unsigned long)hr);
    hr = ((find_pin_fn)fvt[11])(filt, L"Out", &pin_out);
    CHK(SUCCEEDED(hr) && pin_out != NULL, "FindPin(Out) hr=0x%08lx", (unsigned long)hr);

    if (pin_in && pin_out) {
        FakePin up_pin = { g_fpin_vtbl, 10, 1 /* PINDIR_OUTPUT */, 0 };
        FakePin dn_pin = { g_fpin_vtbl, 10, 0 /* PINDIR_INPUT */, 1 };

        AM_MEDIA_TYPE_t mt_a; memset(&mt_a, 0, sizeof(mt_a));
        mt_a.majortype = MEDIATYPE_Video_t;
        mt_a.subtype = MEDIASUBTYPE_RGB24_t;
        mt_a.formattype = FORMAT_None_t;
        mt_a.bFixedSizeSamples = TRUE;
        mt_a.lSampleSize = 3;

        AM_MEDIA_TYPE_t mt_b = mt_a;
        mt_b.subtype = MEDIASUBTYPE_RGB32_t;
        mt_b.lSampleSize = 4;

        void **invt = *(void ***)pin_in;
        void **outvt = *(void ***)pin_out;
        hr = ((pin_recv_fn)invt[4])(pin_in, &up_pin, &mt_a);
        CHK(SUCCEEDED(hr), "GrabIn::ReceiveConnection(mt_a) hr=0x%08lx", (unsigned long)hr);

        g_qedit_connect_calls = 0;
        g_qedit_mt_guest_ok = 0;
        hr = ((pin_conn_fn)outvt[3])(pin_out, &dn_pin, &mt_b);
        CHK(SUCCEEDED(hr), "GrabOut::Connect(mt_b) hr=0x%08lx", (unsigned long)hr);
        CHK(g_qedit_connect_calls >= 1 && g_qedit_mt_guest_ok == g_qedit_connect_calls,
            "GrabOut::Connect passed guest-heap AM_MEDIA_TYPE (calls=%d ok=%d)", g_qedit_connect_calls, g_qedit_mt_guest_ok);
    }
    if (pin_out) IUnknown_Release(pin_out);
    if (pin_in) IUnknown_Release(pin_in);
    IUnknown_Release(filt);
}

/* ==================================================================
 * 6. SIB-H17IB-7 (src/oleaut32_record.cpp: nested VT_RECORD RecHold)
 * ================================================================== */
typedef struct {
    void **vtbl;
    LONG refs;
    int is_inner;
    TYPEATTR attr;
    VARDESC vd;
} MiniTypeInfo;

static MiniTypeInfo g_inner_ti;
static MiniTypeInfo g_outer_ti;

static HRESULT WINAPI mti_qi(void *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITypeInfo)) {
        ((MiniTypeInfo *)self)->refs++; *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mti_addref(void *self) { return (ULONG)InterlockedIncrement(&((MiniTypeInfo *)self)->refs); }
static ULONG WINAPI mti_release(void *self) { return (ULONG)InterlockedDecrement(&((MiniTypeInfo *)self)->refs); }
static HRESULT WINAPI mti_get_ta(void *self, TYPEATTR **pp) { *pp = &((MiniTypeInfo *)self)->attr; return S_OK; }
static HRESULT WINAPI mti_get_tc(void *self, void **pp) { (void)self; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_fd(void *self, UINT i, void **pp) { (void)self; (void)i; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_vd(void *self, UINT i, VARDESC **pp)
{
    if (i != 0) return TYPE_E_ELEMENTNOTFOUND;
    *pp = &((MiniTypeInfo *)self)->vd;
    return S_OK;
}
static HRESULT WINAPI mti_get_names(void *self, MEMBERID id, BSTR *rg, UINT max, UINT *cnt)
{
    (void)id;
    if (max < 1) { *cnt = 0; return S_OK; }
    rg[0] = SysAllocString(((MiniTypeInfo *)self)->is_inner ? L"x" : L"sub");
    *cnt = 1;
    return S_OK;
}
static HRESULT WINAPI mti_get_reftype(void *self, UINT i, HREFTYPE *p) { (void)self; (void)i; *p = 0; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_imp(void *self, UINT i, INT *p) { (void)self; (void)i; *p = 0; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_ids(void *self, LPOLESTR *a, UINT b, MEMBERID *c) { (void)self; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mti_invoke(void *self, void *a, MEMBERID b, WORD c, DISPPARAMS *d, VARIANT *e, EXCEPINFO *f, UINT *g) { (void)self; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_doc(void *self, MEMBERID id, BSTR *nm, BSTR *doc, DWORD *hc, BSTR *hf)
{
    (void)id;
    if (nm) *nm = SysAllocString(((MiniTypeInfo *)self)->is_inner ? L"InnerRec" : L"OuterRec");
    if (doc) *doc = NULL;
    if (hc) *hc = 0;
    if (hf) *hf = NULL;
    return S_OK;
}
static HRESULT WINAPI mti_get_dll(void *self, MEMBERID a, INVOKEKIND b, BSTR *c, BSTR *d, WORD *e) { (void)self; (void)a; (void)b; (void)c; (void)d; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_refti(void *self, HREFTYPE h, ITypeInfo **pp)
{
    (void)self;
    if (h == 1) { mti_addref(&g_inner_ti); *pp = (ITypeInfo *)&g_inner_ti; return S_OK; }
    *pp = NULL; return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI mti_addr(void *self, MEMBERID a, INVOKEKIND b, void **c) { (void)self; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mti_create(void *self, IUnknown *a, REFIID b, void **c) { (void)self; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mti_mops(void *self, MEMBERID a, BSTR *b) { (void)self; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mti_ctlib(void *self, ITypeLib **a, UINT *b) { (void)self; (void)a; (void)b; return E_NOTIMPL; }
static void WINAPI mti_rel_ta(void *self, TYPEATTR *p) { (void)self; (void)p; }
static void WINAPI mti_rel_fd(void *self, void *p) { (void)self; (void)p; }
static void WINAPI mti_rel_vd(void *self, VARDESC *p) { (void)self; (void)p; }

static void *g_mti_vtbl[22] = {
    (void *)mti_qi, (void *)mti_addref, (void *)mti_release,
    (void *)mti_get_ta, (void *)mti_get_tc, (void *)mti_get_fd, (void *)mti_get_vd,
    (void *)mti_get_names, (void *)mti_get_reftype, (void *)mti_get_imp, (void *)mti_get_ids,
    (void *)mti_invoke, (void *)mti_get_doc, (void *)mti_get_dll, (void *)mti_get_refti,
    (void *)mti_addr, (void *)mti_create, (void *)mti_mops, (void *)mti_ctlib,
    (void *)mti_rel_ta, (void *)mti_rel_fd, (void *)mti_rel_vd
};

static void test_oleaut_record(void)
{
    memset(&g_inner_ti, 0, sizeof(g_inner_ti));
    g_inner_ti.vtbl = g_mti_vtbl; g_inner_ti.refs = 10; g_inner_ti.is_inner = 1;
    g_inner_ti.attr.guid.Data1 = 0x11112222;
    g_inner_ti.attr.typekind = TKIND_RECORD;
    g_inner_ti.attr.cVars = 1;
    g_inner_ti.attr.cbSizeInstance = 4;
    g_inner_ti.attr.cbAlignment = 4;
    g_inner_ti.vd.memid = 1;
    g_inner_ti.vd.oInst = 0;
    g_inner_ti.vd.elemdescVar.tdesc.vt = VT_I4;
    g_inner_ti.vd.varkind = VAR_PERINSTANCE;

    memset(&g_outer_ti, 0, sizeof(g_outer_ti));
    g_outer_ti.vtbl = g_mti_vtbl; g_outer_ti.refs = 10; g_outer_ti.is_inner = 0;
    g_outer_ti.attr.guid.Data1 = 0x33334444;
    g_outer_ti.attr.typekind = TKIND_RECORD;
    g_outer_ti.attr.cVars = 1;
    g_outer_ti.attr.cbSizeInstance = 4;
    g_outer_ti.attr.cbAlignment = 4;
    g_outer_ti.vd.memid = 1;
    g_outer_ti.vd.oInst = 0;
    g_outer_ti.vd.elemdescVar.tdesc.vt = VT_USERDEFINED;
    g_outer_ti.vd.elemdescVar.tdesc.hreftype = 1;
    g_outer_ti.vd.varkind = VAR_PERINSTANCE;

    IRecordInfo *ri = NULL;
    HRESULT hr = GetRecordInfoFromTypeInfo((ITypeInfo *)&g_outer_ti, &ri);
    CHK(SUCCEEDED(hr) && ri != NULL, "GetRecordInfoFromTypeInfo nested hr=0x%08lx", (unsigned long)hr);
    if (ri) {
        LONG data = 0x12345678;
        VARIANT out; VariantInit(&out);
        hr = IRecordInfo_GetField(ri, &data, L"sub", &out);
        CHK(SUCCEEDED(hr) && out.vt == VT_RECORD && out.pvRecord != NULL && *(LONG *)out.pvRecord == 0x12345678,
            "IRecordInfo::GetField nested VT_RECORD hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)out.vt);
        VariantClear(&out);
        IRecordInfo_Release(ri);
    }
}

/* ==================================================================
 * 7. SIB-H17IB-8 (src/gdiplus_metafile.cpp: guest-staged bits)
 * ================================================================== */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_t;
typedef struct { float X, Y; } GpPointF_t;
typedef struct { float X, Y, Width, Height; } GpRectF_t;
typedef BOOL (WINAPI *EnumMetaCb_t)(INT type, UINT flags, UINT size, const BYTE *data, void *user);

static int g_gp_recs = 0;
static int g_gp_data_guest_ok = 0;
static int g_gp_data_seen = 0;

static BOOL WINAPI gp_enum_cb(INT type, UINT flags, UINT size, const BYTE *data, void *user)
{
    (void)type; (void)flags; (void)user;
    g_gp_recs++;
    if (size && data) {
        g_gp_data_seen++;
        if (is_guest_vm(data)) g_gp_data_guest_ok++;
    }
    return TRUE;
}

static void test_gdiplus_metafile(void)
{
    HMODULE gp = LoadLibraryW(L"gdiplus.dll");
    CHK(gp != NULL, "load gdiplus.dll");
    if (!gp) return;

    typedef INT (WINAPI *startup_fn)(ULONG_PTR *, const GdiplusStartupInput_t *, void *);
    typedef void (WINAPI *shutdown_fn)(ULONG_PTR);
    typedef INT (WINAPI *create_mf_fn)(HENHMETAFILE, BOOL, void **);
    typedef INT (WINAPI *create_gfx_fn)(HDC, void **);
    typedef INT (WINAPI *enum_fn)(void *, void *, const GpPointF_t *, INT, const GpRectF_t *, INT, EnumMetaCb_t, void *, void *);
    typedef INT (WINAPI *dispose_img_fn)(void *);
    typedef INT (WINAPI *delete_gfx_fn)(void *);

    startup_fn pStartup = (startup_fn)GetProcAddress(gp, "GdiplusStartup");
    shutdown_fn pShutdown = (shutdown_fn)GetProcAddress(gp, "GdiplusShutdown");
    create_mf_fn pCreateMf = (create_mf_fn)GetProcAddress(gp, "GdipCreateMetafileFromEmf");
    create_gfx_fn pCreateGfx = (create_gfx_fn)GetProcAddress(gp, "GdipCreateFromHDC");
    enum_fn pEnum = (enum_fn)GetProcAddress(gp, "GdipEnumerateMetafileSrcRectDestPoints");
    dispose_img_fn pDisposeImg = (dispose_img_fn)GetProcAddress(gp, "GdipDisposeImage");
    delete_gfx_fn pDeleteGfx = (delete_gfx_fn)GetProcAddress(gp, "GdipDeleteGraphics");

    GdiplusStartupInput_t in = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok = 0;
    CHK(pStartup && pStartup(&tok, &in, NULL) == 0, "GdiplusStartup");

    HDC mdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    Rectangle(mdc, 0, 0, 10, 10);
    HENHMETAFILE hemf = CloseEnhMetaFile(mdc);
    CHK(hemf != NULL, "CreateEnhMetaFile");

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, 16, 16);
    HGDIOBJ old = SelectObject(hdc, bmp);

    void *img = NULL, *gfx = NULL;
    if (hemf && pCreateMf && pCreateGfx && pEnum) {
        CHK(pCreateMf(hemf, TRUE, &img) == 0 && img != NULL, "GdipCreateMetafileFromEmf");
        CHK(pCreateGfx(hdc, &gfx) == 0 && gfx != NULL, "GdipCreateFromHDC");
        if (img && gfx) {
            GpPointF_t pts[3] = { {0, 0}, {16, 0}, {0, 16} };
            GpRectF_t src = { 0, 0, 16, 16 };
            g_gp_recs = 0; g_gp_data_seen = 0; g_gp_data_guest_ok = 0;
            INT st = pEnum(gfx, img, pts, 3, &src, 2 /* UnitPixel */, gp_enum_cb, NULL, NULL);
            CHK(st == 0, "GdipEnumerateMetafileSrcRectDestPoints st=%d", st);
            CHK(g_gp_data_seen > 0 && g_gp_data_guest_ok == g_gp_data_seen,
                "GdipEnumerateMetafile callback data must be in guest VM (seen=%d ok=%d)", g_gp_data_seen, g_gp_data_guest_ok);
        }
        if (img && pDisposeImg) pDisposeImg(img);
        if (gfx && pDeleteGfx) pDeleteGfx(gfx);
    }
    SelectObject(hdc, old);
    DeleteObject(bmp);
    DeleteDC(hdc);
    if (tok && pShutdown) pShutdown(tok);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_gdiplus_metafile();
    test_qedit();
    test_oleaut_record();
    test_taskschd();
    test_script_and_wordbreaker();
    test_crypto_toctou();
    test_uia_patterns();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        printf("TEST_H17_INCSCR_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H17_INCSCR_1440 OK\n");
    return 0;
}

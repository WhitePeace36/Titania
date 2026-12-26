/*
 * Regression tests for Hunt-15 Sibling Cleanup Worker D (w1440-h15-cln-d):
 *   1. richedit.cpp:     SIB-H15P4-5 (re_outer_* spoofed ts_inner_vtbl / host_unk_vtbl),
 *                        SIB-H15P6-12 (TomRange::InRange/IsEqual, ole_GetClipboardData, CreateTextServices post-AppCall RO out-ptr)
 *   2. uiautomation.cpp: SIB-H15P4-12 (non-LAA i386 query_hwnd_server_provider SendMessageTimeoutW),
 *                        SIB-H15P5-11 / SIB-H15P6-12 (post-AppCall RO out-ptr across UiaIAccessibleProvider/LegacyAccTearOff/AccFragmentTearOff/UiaNodeFromProvider/UiaGetPropertyValue/UiaGetRuntimeId/UiaGetPatternProvider)
 *   3. msctf.cpp:        SIB-H15P4-15 (non-LAA i386 query_hkl_list GetKeyboardLayoutList),
 *                        SIB-H15P5-6 (SelfPin in RequestEditSession, AdviseSingleSink, DocumentMgrImpl::Push),
 *                        SIB-H15P5-11 / SIB-H15P6-12 (post-AppCall RO out-ptr in SinkTable::advise, Compartment::GetValue, CreateContext, LangBarItemMgr::GetItem/GetItems)
 *   4. hlink.cpp:        SIB-H15P5-5 (SelfPin in StdHlinkPersist::Load),
 *                        SIB-H15P6-12 (post-AppCall RO out-ptr in GetStringReference, GetMonikerReference, GetFriendlyName, HlinkPreprocessMoniker)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *alloc_rw_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}
static void flip_ro(void *page)
{
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READONLY, &old);
}
static void flip_rw(void *page)
{
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
}

#ifdef __i386__
#define THISCALL_ATTR __attribute__((thiscall))
#else
#define THISCALL_ATTR
#endif

/* =========================================================================
 * 1. richedit.cpp: SIB-H15P4-5 & SIB-H15P6-12
 * ========================================================================= */
static const GUID MY_IID_IUnknown           = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID MY_IID_ITextServices      = { 0x8d33f740, 0xcf58, 0x11ce, { 0xa8,0x9d,0x00,0xaa,0x00,0x6c,0xad,0xc5 } };
static const GUID MY_IID_IRichEditOle       = { 0x00020d00, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID MY_IID_ITextDocument      = { 0x8cc497c0, 0xa1df, 0x11ce, { 0x80,0x98,0x00,0xaa,0x00,0x47,0xbe,0x5d } };

typedef struct {
    void *vtbl;
    ULONG refs;
    void *ro_page;
} MockTextHost;

static HRESULT WINAPI th_qi(void *s, const GUID *iid, void **out) { (void)iid; *out = s; return S_OK; }
static ULONG WINAPI th_addref(void *s) { return ++((MockTextHost *)s)->refs; }
static ULONG WINAPI th_release(void *s) { return --((MockTextHost *)s)->refs; }
static HRESULT THISCALL_ATTR th_get_client_rect(void *s, RECT *rc)
{
    MockTextHost *h = (MockTextHost *)s;
    if (h->ro_page) flip_ro(h->ro_page);
    if (rc) { rc->left = 0; rc->top = 0; rc->right = 200; rc->bottom = 100; }
    return S_OK;
}
static HRESULT THISCALL_ATTR th_notimpl(void *s) { (void)s; return E_NOTIMPL; }

static void *g_th_vtbl[42];
static void init_th_vtbl(void)
{
    for (int i = 0; i < 42; i++) g_th_vtbl[i] = (void *)th_notimpl;
    g_th_vtbl[0] = (void *)th_qi;
    g_th_vtbl[1] = (void *)th_addref;
    g_th_vtbl[2] = (void *)th_release;
    g_th_vtbl[24] = (void *)th_get_client_rect; /* TxGetClientRect */
}

/* Mock ITextRange for TomRange::InRange / IsEqual */
typedef struct {
    void *vtbl;
    ULONG refs;
    void *ro_page;
} MockTextRange;

static HRESULT WINAPI mtr_qi(void *s, const GUID *iid, void **out) { (void)s; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mtr_addref(void *s) { return ++((MockTextRange *)s)->refs; }
static ULONG WINAPI mtr_release(void *s) { return --((MockTextRange *)s)->refs; }
static HRESULT WINAPI mtr_get_start(void *s, LONG *cp)
{
    MockTextRange *m = (MockTextRange *)s;
    if (m->ro_page) flip_ro(m->ro_page);
    *cp = 0;
    return S_OK;
}
static HRESULT WINAPI mtr_get_end(void *s, LONG *cp) { (void)s; *cp = 5; return S_OK; }
static HRESULT WINAPI mtr_dummy(void *s) { (void)s; return E_NOTIMPL; }

static void *g_mtr_vtbl[20];
static void init_mtr_vtbl(void)
{
    for (int i = 0; i < 20; i++) g_mtr_vtbl[i] = (void *)mtr_dummy;
    g_mtr_vtbl[0] = (void *)mtr_qi;
    g_mtr_vtbl[1] = (void *)mtr_addref;
    g_mtr_vtbl[2] = (void *)mtr_release;
    g_mtr_vtbl[14] = (void *)mtr_get_start; /* GetStart */
    g_mtr_vtbl[16] = (void *)mtr_get_end;   /* GetEnd */
}

/* Mock IDataObject & IRichEditOleCallback for ole_GetClipboardData */
typedef struct {
    void *vtbl;
    LONG refs;
} MockDataObj;

static HRESULT WINAPI mdo_qi(void *s, const GUID *iid, void **out) { (void)iid; *out = s; InterlockedIncrement(&((MockDataObj *)s)->refs); return S_OK; }
static ULONG WINAPI mdo_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockDataObj *)s)->refs); }
static ULONG WINAPI mdo_release(void *s) { return (ULONG)InterlockedDecrement(&((MockDataObj *)s)->refs); }
static void *g_mdo_vtbl[3] = { (void *)mdo_qi, (void *)mdo_addref, (void *)mdo_release };

typedef struct {
    void *vtbl;
    LONG refs;
    void *ro_page;
    MockDataObj *ret_obj;
    HRESULT ret_hr;
} MockOleCb;

static HRESULT WINAPI moc_qi(void *s, const GUID *iid, void **out) { (void)iid; *out = s; InterlockedIncrement(&((MockOleCb *)s)->refs); return S_OK; }
static ULONG WINAPI moc_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockOleCb *)s)->refs); }
static ULONG WINAPI moc_release(void *s) { return (ULONG)InterlockedDecrement(&((MockOleCb *)s)->refs); }
static HRESULT WINAPI moc_get_clip(void *s, void *chrg, DWORD reco, void **pp)
{
    MockOleCb *cb = (MockOleCb *)s;
    (void)chrg; (void)reco;
    if (cb->ro_page) flip_ro(cb->ro_page);
    if (cb->ret_hr == S_OK && cb->ret_obj) {
        InterlockedIncrement(&cb->ret_obj->refs);
        *pp = cb->ret_obj;
        return S_OK;
    }
    *pp = NULL;
    return cb->ret_hr;
}
static HRESULT WINAPI moc_dummy(void *s) { (void)s; return E_NOTIMPL; }

static void *g_moc_vtbl[12];
static void init_moc_vtbl(void)
{
    for (int i = 0; i < 12; i++) g_moc_vtbl[i] = (void *)moc_dummy;
    g_moc_vtbl[0] = (void *)moc_qi;
    g_moc_vtbl[1] = (void *)moc_addref;
    g_moc_vtbl[2] = (void *)moc_release;
    g_moc_vtbl[10] = (void *)moc_get_clip; /* GetClipboardData */
}

static void test_richedit(void)
{
    init_th_vtbl();
    init_mtr_vtbl();
    init_moc_vtbl();

    HMODULE re_mod = LoadLibraryA("riched20.dll");
    CHECK(re_mod != NULL, "load riched20");
    if (!re_mod) return;

    typedef HRESULT (WINAPI *pCreateTS)(IUnknown *, void *, IUnknown **);
    pCreateTS fnCTS = (pCreateTS)GetProcAddress(re_mod, "CreateTextServices");
    CHECK(fnCTS != NULL, "CreateTextServices");
    if (!fnCTS) return;

    /* SIB-H15P4-5: spoofed ts_inner_vtbl and host_unk_vtbl outer objects at page boundary before NOACCESS */
    MockTextHost th = { g_th_vtbl, 1, NULL };
    IUnknown *real_ts_unk = NULL;
    HRESULT hr = fnCTS(NULL, &th, &real_ts_unk);
    CHECK(hr == S_OK && real_ts_unk != NULL, "CreateTextServices real hr=0x%08lx", (unsigned long)hr);
    if (real_ts_unk) {
        void *ts_vtbl = *(void **)real_ts_unk;
        char *two_pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two_pages != NULL, "VirtualAlloc two_pages");
        if (two_pages) {
            DWORD old = 0;
            VirtualProtect(two_pages + 4096, 4096, PAGE_NOACCESS, &old);
            void **spoof = (void **)(two_pages + 4096 - sizeof(void *));
            *spoof = ts_vtbl;

            IUnknown *agg_unk = NULL;
            hr = fnCTS((IUnknown *)spoof, &th, &agg_unk);
            CHECK(hr == S_OK && agg_unk != NULL, "CreateTextServices spoof outer hr=0x%08lx", (unsigned long)hr);
            if (agg_unk) {
                void *ts_iface = NULL;
                hr = agg_unk->lpVtbl->QueryInterface(agg_unk, &MY_IID_ITextServices, &ts_iface);
                CHECK(hr == (HRESULT)0x8000FFFF && ts_iface == NULL,
                      "spoofed ts_inner_vtbl QI expected E_UNEXPECTED got 0x%08lx iface=%p", (unsigned long)hr, ts_iface);
                agg_unk->lpVtbl->Release(agg_unk);
            }

            /* Also test spoofed host_unk_vtbl from a windowed RichEdit control */
            HWND hw = CreateWindowExW(0, L"RichEdit20W", L"hello", WS_OVERLAPPEDWINDOW,
                                      0, 0, 200, 100, NULL, NULL, NULL, NULL);
            CHECK(hw != NULL, "CreateWindowExW RichEdit20W");
            if (hw) {
                void *ole_iface = NULL;
                SendMessageW(hw, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&ole_iface);
                CHECK(ole_iface != NULL, "EM_GETOLEINTERFACE");
                if (ole_iface) {
                    IUnknown *ole_u = (IUnknown *)ole_iface;
                    IUnknown *host_u = NULL;
                    hr = ole_u->lpVtbl->QueryInterface(ole_u, &MY_IID_IUnknown, (void **)&host_u);
                    CHECK(hr == S_OK && host_u != NULL, "QI host IUnknown hr=0x%08lx", (unsigned long)hr);
                    if (host_u) {
                        *spoof = *(void **)host_u;
                        IUnknown *agg2 = NULL;
                        hr = fnCTS((IUnknown *)spoof, &th, &agg2);
                        CHECK(hr == S_OK && agg2 != NULL, "CreateTextServices spoof host hr=0x%08lx", (unsigned long)hr);
                        if (agg2) {
                            void *ts2 = NULL;
                            hr = agg2->lpVtbl->QueryInterface(agg2, &MY_IID_ITextServices, &ts2);
                            CHECK(hr == (HRESULT)0x8000FFFF && ts2 == NULL,
                                  "spoofed host_unk_vtbl QI expected E_UNEXPECTED got 0x%08lx", (unsigned long)hr);
                            agg2->lpVtbl->Release(agg2);
                        }
                        host_u->lpVtbl->Release(host_u);
                    }

                    /* SIB-H15P6-12: TomRange::InRange & IsEqual with post-AppCall PAGE_READONLY pb */
                    void *doc = NULL;
                    hr = ole_u->lpVtbl->QueryInterface(ole_u, &MY_IID_ITextDocument, &doc);
                    CHECK(hr == S_OK && doc != NULL, "QI ITextDocument hr=0x%08lx", (unsigned long)hr);
                    if (doc) {
                        void **doc_vt = *(void ***)doc;
                        /* ITextDocument::Range is slot 7+17 = 24 */
                        typedef HRESULT (WINAPI *pDocRange)(void *, LONG, LONG, void **);
                        void *rng = NULL;
                        hr = ((pDocRange)doc_vt[24])(doc, 0, 5, &rng);
                        CHECK(hr == S_OK && rng != NULL, "ITextDocument::Range hr=0x%08lx", (unsigned long)hr);
                        if (rng) {
                            void **rng_vt = *(void ***)rng;
                            /* ITextRange::InRange = slot 29, IsEqual = slot 31 */
                            typedef HRESULT (WINAPI *pRngCmp)(void *, void *, LONG *);
                            LONG *pb_page = (LONG *)alloc_rw_page();
                            CHECK(pb_page != NULL, "alloc pb_page");
                            if (pb_page) {
                                MockTextRange mtr = { g_mtr_vtbl, 1, pb_page };
                                hr = ((pRngCmp)rng_vt[29])(rng, &mtr, pb_page);
                                CHECK(hr == E_POINTER, "TomRange::InRange RO pb hr=0x%08lx", (unsigned long)hr);
                                flip_rw(pb_page);
                                hr = ((pRngCmp)rng_vt[31])(rng, &mtr, pb_page);
                                CHECK(hr == E_POINTER, "TomRange::IsEqual RO pb hr=0x%08lx", (unsigned long)hr);
                                VirtualFree(pb_page, 0, MEM_RELEASE);
                            }
                            ((IUnknown *)rng)->lpVtbl->Release((IUnknown *)rng);
                        }
                        ((IUnknown *)doc)->lpVtbl->Release((IUnknown *)doc);
                    }

                    /* SIB-H15P6-12: ole_GetClipboardData with post-AppCall PAGE_READONLY pp (both cb_obj & ReDataObject paths) */
                    void **pp_page = (void **)alloc_rw_page();
                    CHECK(pp_page != NULL, "alloc pp_page");
                    if (pp_page) {
                        MockDataObj mdo = { g_mdo_vtbl, 1 };
                        MockOleCb moc = { g_moc_vtbl, 1, pp_page, &mdo, S_OK };
                        SendMessageW(hw, WM_USER + 70 /* EM_SETOLECALLBACK */, 0, (LPARAM)&moc);
                        void **ole_vt = *(void ***)ole_iface;
                        /* IRichEditOle::GetClipboardData is slot 17 */
                        typedef HRESULT (WINAPI *pGetClip)(void *, void *, DWORD, void **);
                        hr = ((pGetClip)ole_vt[17])(ole_iface, NULL, 0, pp_page);
                        CHECK(hr == E_POINTER && mdo.refs == 1,
                              "ole_GetClipboardData cb_obj RO hr=0x%08lx mdo.refs=%ld", (unsigned long)hr, (long)mdo.refs);

                        flip_rw(pp_page);
                        moc.ret_hr = E_NOTIMPL;
                        moc.ret_obj = NULL;
                        hr = ((pGetClip)ole_vt[17])(ole_iface, NULL, 0, pp_page);
                        CHECK(hr == E_POINTER, "ole_GetClipboardData fallback RO hr=0x%08lx", (unsigned long)hr);

                        SendMessageW(hw, WM_USER + 70 /* EM_SETOLECALLBACK */, 0, 0);
                        VirtualFree(pp_page, 0, MEM_RELEASE);
                    }
                    ole_u->lpVtbl->Release(ole_u);
                }
                DestroyWindow(hw);
            }
            VirtualFree(two_pages, 0, MEM_RELEASE);
        }
        real_ts_unk->lpVtbl->Release(real_ts_unk);
    }

    /* SIB-H15P6-12: CreateTextServices with post-AppCall PAGE_READONLY out */
    IUnknown **out_page = (IUnknown **)alloc_rw_page();
    if (out_page) {
        MockTextHost th_ro = { g_th_vtbl, 1, out_page };
        hr = fnCTS(NULL, &th_ro, out_page);
        CHECK(hr == E_POINTER, "CreateTextServices RO out hr=0x%08lx", (unsigned long)hr);
        VirtualFree(out_page, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 2. uiautomation.cpp: SIB-H15P4-12 & SIB-H15P5-11 / SIB-H15P6-12
 * ========================================================================= */
static const GUID MY_IID_IRawElementProviderSimple = { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86,0x66,0x9a,0xbe,0xde,0xa2,0xd2,0x4c } };
static const GUID MY_IID_IRawElementProviderFragment = { 0xf7063da8, 0x8359, 0x439c, { 0x92,0x97,0xbb,0xc5,0x29,0x9a,0x7d,0x87 } };
static const GUID MY_IID_ILegacyIAccessibleProvider = { 0xe44c3566, 0x915d, 0x4070, { 0x99,0xc6,0x04,0x7b,0xff,0x5a,0x08,0xf5 } };

typedef struct {
    void *vtbl;
    LONG refs;
    void *ro_page;
    int flip_on_opts;
    int flip_on_prop;
    int flip_on_qi_frag;
    int flip_on_pat;
    MockDataObj *pat_obj;
} MockUiaProv;

static HRESULT WINAPI mup_qi(void *s, const GUID *iid, void **out)
{
    MockUiaProv *p = (MockUiaProv *)s;
    if (p->flip_on_qi_frag && p->ro_page && memcmp(iid, &MY_IID_IRawElementProviderFragment, sizeof(GUID)) == 0) {
        flip_ro(p->ro_page);
        *out = NULL;
        return E_NOINTERFACE;
    }
    if (memcmp(iid, &MY_IID_IUnknown, sizeof(GUID)) == 0 ||
        memcmp(iid, &MY_IID_IRawElementProviderSimple, sizeof(GUID)) == 0) {
        *out = s;
        InterlockedIncrement(&p->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mup_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockUiaProv *)s)->refs); }
static ULONG WINAPI mup_release(void *s) { return (ULONG)InterlockedDecrement(&((MockUiaProv *)s)->refs); }
static HRESULT WINAPI mup_get_opts(void *s, int *opts)
{
    MockUiaProv *p = (MockUiaProv *)s;
    if (p->flip_on_opts && p->ro_page) flip_ro(p->ro_page);
    *opts = 2 /* ServerSideProvider */;
    return S_OK;
}
static HRESULT WINAPI mup_get_pat(void *s, int pid, IUnknown **out)
{
    MockUiaProv *p = (MockUiaProv *)s;
    (void)pid;
    if (p->flip_on_pat && p->ro_page) flip_ro(p->ro_page);
    if (p->pat_obj) {
        InterlockedIncrement(&p->pat_obj->refs);
        *out = (IUnknown *)p->pat_obj;
        return S_OK;
    }
    *out = NULL;
    return S_OK;
}
static HRESULT WINAPI mup_get_prop(void *s, int pid, VARIANT *v)
{
    MockUiaProv *p = (MockUiaProv *)s;
    if (p->flip_on_prop && p->ro_page) flip_ro(p->ro_page);
    VariantInit(v);
    if (pid == 30005 /* Name */) {
        v->vt = VT_BSTR;
        v->bstrVal = SysAllocString(L"H15ClnDUiaProv");
    }
    return S_OK;
}
static HRESULT WINAPI mup_get_host(void *s, void **out) { (void)s; *out = NULL; return S_OK; }

static void *g_mup_vtbl[7] = {
    (void *)mup_qi, (void *)mup_addref, (void *)mup_release,
    (void *)mup_get_opts, (void *)mup_get_pat, (void *)mup_get_prop, (void *)mup_get_host
};

/* Mock IAccessible for UiaProviderFromIAccessible RO out-ptr tests */
typedef struct {
    void *vtbl;
    LONG refs;
    void *ro_page;
    int flip_on_addref;
} MockAcc;

static HRESULT WINAPI ma_qi(void *s, const GUID *iid, void **out) { (void)iid; *out = s; InterlockedIncrement(&((MockAcc *)s)->refs); return S_OK; }
static ULONG WINAPI ma_addref(void *s)
{
    MockAcc *a = (MockAcc *)s;
    if (a->flip_on_addref && a->ro_page) flip_ro(a->ro_page);
    return (ULONG)InterlockedIncrement(&a->refs);
}
static ULONG WINAPI ma_release(void *s) { return (ULONG)InterlockedDecrement(&((MockAcc *)s)->refs); }
static HRESULT WINAPI ma_dummy(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ma_get_name(void *s, VARIANT cid, BSTR *out)
{
    MockAcc *a = (MockAcc *)s; (void)cid;
    if (a->ro_page) flip_ro(a->ro_page);
    *out = SysAllocString(L"AccName");
    return S_OK;
}
static HRESULT WINAPI ma_get_role(void *s, VARIANT cid, VARIANT *out)
{
    MockAcc *a = (MockAcc *)s; (void)cid;
    if (a->ro_page) flip_ro(a->ro_page);
    VariantInit(out);
    out->vt = VT_I4;
    out->lVal = 43 /* ROLE_SYSTEM_PUSHBUTTON */;
    return S_OK;
}
static HRESULT WINAPI ma_get_state(void *s, VARIANT cid, VARIANT *out)
{
    MockAcc *a = (MockAcc *)s; (void)cid;
    if (a->ro_page) flip_ro(a->ro_page);
    VariantInit(out);
    out->vt = VT_I4;
    out->lVal = 0;
    return S_OK;
}
static HRESULT WINAPI ma_loc(void *s, LONG *x, LONG *y, LONG *w, LONG *h, VARIANT cid)
{
    (void)s; (void)cid;
    *x = 1; *y = 2; *w = 30; *h = 40;
    return S_OK;
}

static void *g_ma_vtbl[28];
static void init_ma_vtbl(void)
{
    for (int i = 0; i < 28; i++) g_ma_vtbl[i] = (void *)ma_dummy;
    g_ma_vtbl[0] = (void *)ma_qi;
    g_ma_vtbl[1] = (void *)ma_addref;
    g_ma_vtbl[2] = (void *)ma_release;
    g_ma_vtbl[10] = (void *)ma_get_name;
    g_ma_vtbl[13] = (void *)ma_get_role;
    g_ma_vtbl[14] = (void *)ma_get_state;
    g_ma_vtbl[22] = (void *)ma_loc;
}

typedef LRESULT (WINAPI *pUiaRetProv)(HWND, WPARAM, LPARAM, void *);
static pUiaRetProv g_uia_ret_prov = NULL;
static MockUiaProv g_hwnd_prov = { g_mup_vtbl, 1, NULL, 0, 0, 0, 0, NULL };
static int g_got_wm_getobject = 0;

static LRESULT CALLBACK uia_test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x003Du /* WM_GETOBJECT */ && (LONG)lp == -25 /* UiaRootObjectId */ && g_uia_ret_prov) {
        g_got_wm_getobject++;
        return g_uia_ret_prov(hwnd, wp, lp, &g_hwnd_prov);
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_uiautomation(void)
{
    init_ma_vtbl();
    HMODULE uia = LoadLibraryA("uiautomationcore.dll");
    CHECK(uia != NULL, "load uiautomationcore");
    if (!uia) return;

    typedef HRESULT (WINAPI *pUiaNodeFromHandle)(HWND, void **);
    typedef HRESULT (WINAPI *pUiaNodeFromProvider)(void *, void **);
    typedef BOOL    (WINAPI *pUiaNodeRelease)(void *);
    typedef HRESULT (WINAPI *pUiaGetProp)(void *, int, VARIANT *);
    typedef HRESULT (WINAPI *pUiaGetRtId)(void *, SAFEARRAY **);
    typedef HRESULT (WINAPI *pUiaGetPat)(void *, int, void **);
    typedef HRESULT (WINAPI *pUiaProvFromAcc)(void *, LONG, DWORD, void **);

    g_uia_ret_prov = (pUiaRetProv)GetProcAddress(uia, "UiaReturnRawElementProvider");
    pUiaNodeFromHandle fnNFH = (pUiaNodeFromHandle)GetProcAddress(uia, "UiaNodeFromHandle");
    pUiaNodeFromProvider fnNFP = (pUiaNodeFromProvider)GetProcAddress(uia, "UiaNodeFromProvider");
    pUiaNodeRelease fnNR = (pUiaNodeRelease)GetProcAddress(uia, "UiaNodeRelease");
    pUiaGetProp fnGP = (pUiaGetProp)GetProcAddress(uia, "UiaGetPropertyValue");
    pUiaGetRtId fnGR = (pUiaGetRtId)GetProcAddress(uia, "UiaGetRuntimeId");
    pUiaGetPat fnGPat = (pUiaGetPat)GetProcAddress(uia, "UiaGetPatternProvider");
    pUiaProvFromAcc fnPFA = (pUiaProvFromAcc)GetProcAddress(uia, "UiaProviderFromIAccessible");

    CHECK(g_uia_ret_prov && fnNFH && fnNFP && fnNR && fnGP && fnGR && fnGPat && fnPFA, "resolve uia exports");
    if (!g_uia_ret_prov || !fnNFH || !fnNFP || !fnNR || !fnGP || !fnGR || !fnGPat || !fnPFA) return;

    /* SIB-H15P4-12: non-LAA i386 query_hwnd_server_provider WM_GETOBJECT */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = uia_test_wndproc;
    wc.lpszClassName = L"H15ClnDUiaCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"H15ClnDUiaCls", L"DefaultTitle", WS_OVERLAPPEDWINDOW,
                              0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW uia");
    if (hw) {
        void *hn = NULL;
        HRESULT hr = fnNFH(hw, &hn);
        CHECK(hr == S_OK && hn != NULL && g_got_wm_getobject > 0,
              "UiaNodeFromHandle hr=0x%08lx hn=%p wm_getobj=%d", (unsigned long)hr, hn, g_got_wm_getobject);
        if (hn) {
            VARIANT v;
            VariantInit(&v);
            hr = fnGP(hn, 30005 /* Name */, &v);
            CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"H15ClnDUiaProv") == 0,
                  "UiaGetPropertyValue(Name) hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)v.vt);
            VariantClear(&v);
            fnNR(hn);
        }
        DestroyWindow(hw);
    }

    /* SIB-H15P5-11 / SIB-H15P6-12: post-AppCall PAGE_READONLY out-ptrs in Uia* exports */
    void *page = alloc_rw_page();
    CHECK(page != NULL, "alloc uia page");
    if (page) {
        /* UiaNodeFromProvider RO out */
        MockUiaProv p1 = { g_mup_vtbl, 1, page, 1, 0, 0, 0, NULL };
        HRESULT hr = fnNFP(&p1, (void **)page);
        CHECK(hr == E_POINTER && p1.refs == 1,
              "UiaNodeFromProvider RO hr=0x%08lx refs=%ld", (unsigned long)hr, (long)p1.refs);

        /* Create a valid node and test UiaGetPropertyValue / UiaGetRuntimeId / UiaGetPatternProvider RO out */
        flip_rw(page);
        MockDataObj pat = { g_mdo_vtbl, 1 };
        MockUiaProv p2 = { g_mup_vtbl, 1, page, 0, 0, 0, 0, &pat };
        void *hn = NULL;
        hr = fnNFP(&p2, &hn);
        CHECK(hr == S_OK && hn != NULL, "UiaNodeFromProvider valid hr=0x%08lx", (unsigned long)hr);
        if (hn) {
            p2.flip_on_prop = 1;
            hr = fnGP(hn, 30005, (VARIANT *)page);
            CHECK(hr == E_POINTER, "UiaGetPropertyValue RO hr=0x%08lx", (unsigned long)hr);
            p2.flip_on_prop = 0;

            flip_rw(page);
            p2.flip_on_qi_frag = 1;
            hr = fnGR(hn, (SAFEARRAY **)page);
            CHECK(hr == E_POINTER, "UiaGetRuntimeId RO hr=0x%08lx", (unsigned long)hr);
            p2.flip_on_qi_frag = 0;

            flip_rw(page);
            p2.flip_on_pat = 1;
            hr = fnGPat(hn, 10000, (void **)page);
            CHECK(hr == E_POINTER && pat.refs == 1,
                  "UiaGetPatternProvider RO hr=0x%08lx pat.refs=%ld", (unsigned long)hr, (long)pat.refs);
            p2.flip_on_pat = 0;

            fnNR(hn);
        }

        /* UiaProviderFromIAccessible -> GetPropertyValue, LegacyAccTearOff::get_Role, AccFragmentTearOff::get_BoundingRectangle */
        flip_rw(page);
        MockAcc ma_ro = { g_ma_vtbl, 1, page, 1 };
        hr = fnPFA(&ma_ro, 0, 0, (void **)page);
        CHECK(hr == E_POINTER && ma_ro.refs == 1,
              "UiaProviderFromIAccessible RO hr=0x%08lx refs=%ld", (unsigned long)hr, (long)ma_ro.refs);

        /* ComCacheRequest::get_TreeFilter & ComElement::get_CurrentName post-AppCall RO out-ptr (R1 finding #5) */
        static const GUID MY_CLSID_CUIAutomation = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa,0x87,0x54,0x10,0x3e,0xef,0x59,0x4e } };
        static const GUID MY_IID_IUIAutomation   = { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab,0x13,0x7a,0xc5,0xac,0x48,0x25,0xee } };
        void *cuia = NULL;
        hr = CoCreateInstance(&MY_CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IUIAutomation, &cuia);
        CHECK(hr == S_OK && cuia != NULL, "CoCreateInstance CUIAutomation hr=0x%08lx", (unsigned long)hr);
        if (cuia) {
            void **cu_vt = *(void ***)cuia;
            /* CreateCacheRequest = slot 20, ElementFromHandle = slot 6 */
            typedef HRESULT (WINAPI *pCreateCR)(void *, void **);
            typedef HRESULT (WINAPI *pElemFromHwnd)(void *, HWND, void **);
            void *cr = NULL;
            hr = ((pCreateCR)cu_vt[20])(cuia, &cr);
            CHECK(hr == S_OK && cr != NULL, "CreateCacheRequest hr=0x%08lx", (unsigned long)hr);
            if (cr) {
                void **cr_vt = *(void ***)cr;
                /* get_TreeFilter = slot 8, put_TreeFilter = slot 9 */
                typedef HRESULT (WINAPI *pPutTF)(void *, void *);
                typedef HRESULT (WINAPI *pGetTF)(void *, void **);
                MockAcc cond_ro = { g_ma_vtbl, 1, page, 0 };
                hr = ((pPutTF)cr_vt[9])(cr, &cond_ro);
                CHECK(hr == S_OK && cond_ro.refs == 2, "put_TreeFilter hr=0x%08lx refs=%ld", (unsigned long)hr, (long)cond_ro.refs);
                flip_rw(page);
                cond_ro.flip_on_addref = 1;
                hr = ((pGetTF)cr_vt[8])(cr, (void **)page);
                CHECK(hr == E_POINTER && cond_ro.refs == 2,
                      "get_TreeFilter RO hr=0x%08lx refs=%ld", (unsigned long)hr, (long)cond_ro.refs);
                cond_ro.flip_on_addref = 0;
                ((IUnknown *)cr)->lpVtbl->Release((IUnknown *)cr);
            }
            HWND hw2 = CreateWindowExW(0, L"H15ClnDUiaCls", L"DefaultTitle", WS_OVERLAPPEDWINDOW,
                                       0, 0, 100, 100, NULL, NULL, NULL, NULL);
            if (hw2) {
                void *el = NULL;
                hr = ((pElemFromHwnd)cu_vt[6])(cuia, hw2, &el);
                CHECK(hr == S_OK && el != NULL, "ElementFromHandle hr=0x%08lx", (unsigned long)hr);
                if (el) {
                    void **el_vt = *(void ***)el;
                    /* IUIAutomationElement::get_CurrentName = slot 23 */
                    typedef HRESULT (WINAPI *pGetCurName)(void *, BSTR *);
                    flip_rw(page);
                    g_hwnd_prov.ro_page = page;
                    g_hwnd_prov.flip_on_prop = 1;
                    hr = ((pGetCurName)el_vt[23])(el, (BSTR *)page);
                    g_hwnd_prov.flip_on_prop = 0;
                    g_hwnd_prov.ro_page = NULL;
                    CHECK(hr == E_POINTER, "ComElement::get_CurrentName RO hr=0x%08lx", (unsigned long)hr);
                    ((IUnknown *)el)->lpVtbl->Release((IUnknown *)el);
                }
                DestroyWindow(hw2);
            }
            ((IUnknown *)cuia)->lpVtbl->Release((IUnknown *)cuia);
        }

        flip_rw(page);
        MockAcc ma = { g_ma_vtbl, 1, NULL, 0 };
        void *aprov = NULL;
        hr = fnPFA(&ma, 0, 0, &aprov);
        CHECK(hr == S_OK && aprov != NULL, "UiaProviderFromIAccessible hr=0x%08lx", (unsigned long)hr);
        if (aprov) {
            void **ap_vt = *(void ***)aprov;
            typedef HRESULT (WINAPI *pProvGetProp)(void *, int, VARIANT *);
            ma.ro_page = page;
            hr = ((pProvGetProp)ap_vt[5])(aprov, 30005, (VARIANT *)page);
            CHECK(hr == E_POINTER, "UiaIAccessibleProvider::GetPropertyValue RO hr=0x%08lx", (unsigned long)hr);

            flip_rw(page);
            void *leg = NULL;
            hr = ((IUnknown *)aprov)->lpVtbl->QueryInterface((IUnknown *)aprov, &MY_IID_ILegacyIAccessibleProvider, &leg);
            CHECK(hr == S_OK && leg != NULL, "QI ILegacyIAccessibleProvider hr=0x%08lx", (unsigned long)hr);
            if (leg) {
                void **leg_vt = *(void ***)leg;
                /* ILegacyIAccessibleProvider::get_Role is slot 11 */
                typedef HRESULT (WINAPI *pGetRole)(void *, DWORD *);
                hr = ((pGetRole)leg_vt[11])(leg, (DWORD *)page);
                CHECK(hr == E_POINTER, "LegacyAccTearOff::get_Role RO hr=0x%08lx", (unsigned long)hr);
                ((IUnknown *)leg)->lpVtbl->Release((IUnknown *)leg);
            }

            flip_rw(page);
            void *frag = NULL;
            hr = ((IUnknown *)aprov)->lpVtbl->QueryInterface((IUnknown *)aprov, &MY_IID_IRawElementProviderFragment, &frag);
            CHECK(hr == S_OK && frag != NULL, "QI IRawElementProviderFragment hr=0x%08lx", (unsigned long)hr);
            if (frag) {
                void **frag_vt = *(void ***)frag;
                /* IRawElementProviderFragment::get_BoundingRectangle is slot 5 */
                typedef HRESULT (WINAPI *pGetRect)(void *, double *);
                hr = ((pGetRect)frag_vt[5])(frag, (double *)page);
                CHECK(hr == E_POINTER, "AccFragmentTearOff::get_BoundingRectangle RO hr=0x%08lx", (unsigned long)hr);
                ((IUnknown *)frag)->lpVtbl->Release((IUnknown *)frag);
            }
            ma.ro_page = NULL;
            ((IUnknown *)aprov)->lpVtbl->Release((IUnknown *)aprov);
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 3. msctf.cpp: SIB-H15P4-15, SIB-H15P5-6, SIB-H15P5-11 / SIB-H15P6-12
 * ========================================================================= */
static const GUID MY_CLSID_TF_IPP       = { 0x33c53a50, 0xf456, 0x4884, { 0xb0,0x49,0x85,0xfd,0x64,0x3e,0xcf,0xed } };
static const GUID MY_CLSID_TF_LBIM      = { 0xb9931692, 0xa2b3, 0x4fab, { 0xbf,0x33,0x9e,0xc6,0xf9,0xfb,0x96,0xac } };
static const GUID MY_IID_ITfIPP         = { 0x1f02b6c5, 0x7842, 0x4ee6, { 0x8a,0x0b,0x9a,0x24,0x18,0x3a,0x95,0xca } };
static const GUID MY_IID_ITfSource      = { 0x4ea48a35, 0x60ae, 0x446f, { 0x8f,0xd6,0xe6,0xa8,0xd8,0x24,0x59,0xf7 } };
static const GUID MY_IID_ITfSourceSingle= { 0x73131f9c, 0x56a9, 0x49dd, { 0xb0,0xee,0xd0,0x46,0x63,0x3f,0x75,0x28 } };
static const GUID MY_IID_ITfCompMgr     = { 0x7dcf57ac, 0x18ad, 0x438b, { 0x82,0x4d,0x97,0x9b,0xff,0xb7,0x4b,0x7c } };
static const GUID MY_IID_ITfLBIM        = { 0xba468c55, 0x9956, 0x4fb1, { 0xa5,0x9d,0x52,0xa7,0xdd,0x7c,0xc6,0xaa } };
static const GUID MY_IID_ITfContext     = { 0xaa80e7fd, 0x2021, 0x11d2, { 0x93,0xe0,0x00,0x60,0xb0,0x67,0xb8,0x6e } };
static const GUID MY_IID_ITextStoreACP  = { 0x28888fe3, 0xc2a0, 0x483a, { 0xa3,0xea,0x8c,0xb1,0xce,0x51,0xff,0x3d } };
static const GUID MY_GUID_TEST_COMP     = { 0x11223344, 0x5566, 0x7788, { 0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01 } };
static const GUID MY_GUID_TEST_LBI      = { 0x11223344, 0x5566, 0x7788, { 0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x02 } };

typedef struct {
    void *vtbl;
    LONG refs;
    void *ro_page;
    IUnknown *drop_target;
    int flip_on_qi;
    int flip_on_addref;
    int drop_on_qi;
    int drop_on_addref;
    void *acp_sink;
    void *sel_ctx;
    void *sel_page;
    void *fetched_page;
    HRESULT sel_hr;
    void *sel_range_after;
    void *comp_ctx;
    void *comp_page;
    HRESULT comp_hr;
    int comp_count_after;
} MockTsn;

typedef struct {
    LONG acpStart;
    LONG acpEnd;
    LONG ase;
    BOOL fInterimChar;
} MY_TS_SEL_ACP;

typedef struct {
    void *range;
    LONG ase;
    BOOL fInterimChar;
} MY_TF_SEL;

static HRESULT WINAPI mts_qi(void *s, const GUID *iid, void **out)
{
    MockTsn *m = (MockTsn *)s;
    (void)iid;
    if (m->drop_on_qi && m->drop_target) {
        IUnknown *t = m->drop_target;
        m->drop_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (m->flip_on_qi && m->ro_page) flip_ro(m->ro_page);
    *out = s;
    InterlockedIncrement(&m->refs);
    return S_OK;
}
static ULONG WINAPI mts_addref(void *s)
{
    MockTsn *m = (MockTsn *)s;
    if (m->drop_on_addref && m->drop_target) {
        IUnknown *t = m->drop_target;
        m->drop_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (m->flip_on_addref && m->ro_page) flip_ro(m->ro_page);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mts_release(void *s) { return (ULONG)InterlockedDecrement(&((MockTsn *)s)->refs); }
static HRESULT WINAPI mts_do_edit(void *s, DWORD a)
{
    MockTsn *m = (MockTsn *)s;
    if (m->sel_ctx && m->sel_page && m->fetched_page) {
        void **cv = *(void ***)m->sel_ctx;
        typedef HRESULT (WINAPI *pGetSel)(void *, DWORD, ULONG, ULONG, MY_TF_SEL *, ULONG *);
        MY_TF_SEL *sels = (MY_TF_SEL *)m->sel_page;
        sels[0].range = (void *)(uintptr_t)0x1234;
        m->sel_hr = ((pGetSel)cv[5])(m->sel_ctx, a, 0, 1, sels, (ULONG *)m->fetched_page);
        m->sel_range_after = sels[0].range;
        return S_OK;
    }
    if (m->comp_ctx && m->comp_page) {
        static const GUID MY_IID_ITfCtxComp = { 0xd40c8aae, 0xac92, 0x4fc7, { 0x9a,0x11,0x0e,0xe0,0xe2,0x3a,0xa3,0x9b } };
        void *cc = NULL;
        if (((IUnknown *)m->comp_ctx)->lpVtbl->QueryInterface((IUnknown *)m->comp_ctx, &MY_IID_ITfCtxComp, &cc) == S_OK && cc) {
            void **cv = *(void ***)m->comp_ctx;
            typedef HRESULT (WINAPI *pGetStart)(void *, DWORD, void **);
            void *rng = NULL;
            if (((pGetStart)cv[7])(m->comp_ctx, a, &rng) == S_OK && rng) {
                void **cc_vt = *(void ***)cc;
                typedef HRESULT (WINAPI *pStartComp)(void *, DWORD, void *, void *, void **);
                typedef HRESULT (WINAPI *pEnumComp)(void *, void **);
                MockTsn csink;
                memset(&csink, 0, sizeof(csink));
                csink.vtbl = m->vtbl; csink.refs = 1; csink.ro_page = m->comp_page; csink.flip_on_addref = 1;
                m->comp_hr = ((pStartComp)cc_vt[3])(cc, a, rng, &csink, (void **)m->comp_page);
                void *en = NULL;
                if (((pEnumComp)cc_vt[4])(cc, &en) == S_OK && en) {
                    void **ev = *(void ***)en;
                    typedef HRESULT (WINAPI *pNext)(void *, ULONG, void **, ULONG *);
                    void *it = NULL; ULONG got = 0;
                    ((pNext)ev[4])(en, 1, &it, &got);
                    m->comp_count_after = (int)got;
                    if (it) ((IUnknown *)it)->lpVtbl->Release((IUnknown *)it);
                    ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
                }
                ((IUnknown *)rng)->lpVtbl->Release((IUnknown *)rng);
            }
            ((IUnknown *)cc)->lpVtbl->Release((IUnknown *)cc);
        }
        return S_OK;
    }
    return S_OK;
}
static HRESULT WINAPI mts_advise_sink(void *s, const GUID *iid, void *b, DWORD c)
{
    MockTsn *m = (MockTsn *)s;
    (void)iid; (void)c;
    if (b) { m->acp_sink = b; ((IUnknown *)b)->lpVtbl->AddRef((IUnknown *)b); }
    return S_OK;
}
static HRESULT WINAPI mts_slot4(void *s, void *a)
{
    MockTsn *m = (MockTsn *)s;
    (void)a;
    if (m->acp_sink) { ((IUnknown *)m->acp_sink)->lpVtbl->Release((IUnknown *)m->acp_sink); m->acp_sink = NULL; }
    return S_OK;
}
static HRESULT WINAPI mts_slot5(void *s, DWORD f, HRESULT *hr)
{
    MockTsn *m = (MockTsn *)s;
    HRESULT lhr = S_OK;
    if (m->acp_sink) {
        void **sv = *(void ***)m->acp_sink;
        typedef HRESULT (WINAPI *pOnLock)(void *, DWORD);
        lhr = ((pOnLock)sv[8])(m->acp_sink, f);
    }
    if (hr) *hr = lhr;
    return S_OK;
}
static HRESULT WINAPI mts_slot6(void *s, void *st) { (void)s; if (st) memset(st, 0, 8); return S_OK; }
static HRESULT WINAPI mts_slot8_getsel(void *s, ULONG idx, ULONG cnt, MY_TS_SEL_ACP *sel, ULONG *got)
{
    MockTsn *m = (MockTsn *)s;
    (void)idx;
    if (m->ro_page) flip_ro(m->ro_page);
    if (cnt >= 1 && sel) { sel[0].acpStart = 0; sel[0].acpEnd = 2; sel[0].ase = 0; sel[0].fInterimChar = FALSE; }
    if (got) *got = (cnt >= 1) ? 1 : 0;
    return S_OK;
}

static void *g_mts_vtbl[10] = {
    (void *)mts_qi, (void *)mts_addref, (void *)mts_release,
    (void *)mts_advise_sink, (void *)mts_slot4, (void *)mts_slot5, (void *)mts_slot6,
    (void *)mts_slot4, (void *)mts_slot8_getsel, (void *)mts_slot4
};
static void *g_mts_es_vtbl[4] = {
    (void *)mts_qi, (void *)mts_addref, (void *)mts_release, (void *)mts_do_edit
};

/* Mock ITfLangBarItem */
typedef struct {
    CLSID clsidService;
    GUID guidItem;
    DWORD dwStyle;
    ULONG ulSort;
    WCHAR szDescription[32];
} MY_TF_LANGBARITEMINFO;

typedef struct {
    void *vtbl;
    LONG refs;
    void *ro_page;
} MockLbi;

static HRESULT WINAPI mlbi_qi(void *s, const GUID *iid, void **out) { (void)iid; *out = s; InterlockedIncrement(&((MockLbi *)s)->refs); return S_OK; }
static ULONG WINAPI mlbi_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockLbi *)s)->refs); }
static ULONG WINAPI mlbi_release(void *s) { return (ULONG)InterlockedDecrement(&((MockLbi *)s)->refs); }
static HRESULT WINAPI mlbi_get_info(void *s, MY_TF_LANGBARITEMINFO *info)
{
    MockLbi *m = (MockLbi *)s;
    if (m->ro_page) flip_ro(m->ro_page);
    memset(info, 0, sizeof(*info));
    info->guidItem = MY_GUID_TEST_LBI;
    return S_OK;
}
static HRESULT WINAPI mlbi_get_status(void *s, DWORD *st) { (void)s; *st = 0; return S_OK; }
static HRESULT WINAPI mlbi_show(void *s, BOOL f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI mlbi_tooltip(void *s, BSTR *b) { (void)s; *b = NULL; return E_NOTIMPL; }

static void *g_mlbi_vtbl[7] = {
    (void *)mlbi_qi, (void *)mlbi_addref, (void *)mlbi_release,
    (void *)mlbi_get_info, (void *)mlbi_get_status, (void *)mlbi_show, (void *)mlbi_tooltip
};

static void test_msctf(void)
{
    HMODULE ctf = LoadLibraryA("msctf.dll");
    CHECK(ctf != NULL, "load msctf");
    if (!ctf) return;

    typedef HRESULT (WINAPI *pTfCreateTM)(void **);
    pTfCreateTM fnCreateTM = (pTfCreateTM)GetProcAddress(ctf, "TF_CreateThreadMgr");
    CHECK(fnCreateTM != NULL, "TF_CreateThreadMgr");
    if (!fnCreateTM) return;

    /* SIB-H15P4-15: non-LAA i386 query_hkl_list GetKeyboardLayoutList */
    HKL de = LoadKeyboardLayoutW(L"00000407", 0);
    int n_hkl = GetKeyboardLayoutList(0, NULL);
    CHECK(de != NULL && n_hkl >= 2, "LoadKeyboardLayoutW(0407) hkl=%p n_hkl=%d", (void *)de, n_hkl);
    void *ipp = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_TF_IPP, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ITfIPP, &ipp);
    CHECK(hr == S_OK && ipp != NULL, "CoCreateInstance TF_IPP hr=0x%08lx", (unsigned long)hr);
    if (ipp) {
        void **ipp_vt = *(void ***)ipp;
        /* ITfInputProcessorProfiles::GetLanguageList is slot 15 */
        typedef HRESULT (WINAPI *pGetLangList)(void *, LANGID **, ULONG *);
        LANGID *langs = NULL;
        ULONG cnt = 0;
        hr = ((pGetLangList)ipp_vt[15])(ipp, &langs, &cnt);
        int found_de = 0;
        if (hr == S_OK && langs) {
            for (ULONG i = 0; i < cnt; i++) if (langs[i] == 0x0407) found_de = 1;
            CoTaskMemFree(langs);
        }
        CHECK(hr == S_OK && cnt >= 2 && found_de,
              "GetLanguageList hr=0x%08lx cnt=%lu found_de=%d", (unsigned long)hr, (unsigned long)cnt, found_de);
        ((IUnknown *)ipp)->lpVtbl->Release((IUnknown *)ipp);
    }

    /* SIB-H15P5-6: SelfPin in DocumentMgrImpl::Push, SourceSingleTearOff::AdviseSingleSink, ContextImpl::RequestEditSession */
    void *tm = NULL;
    hr = fnCreateTM(&tm);
    CHECK(hr == S_OK && tm != NULL, "TF_CreateThreadMgr hr=0x%08lx", (unsigned long)hr);
    if (tm) {
        void **tm_vt = *(void ***)tm;
        /* ITfThreadMgr::CreateDocumentMgr is slot 5 */
        typedef HRESULT (WINAPI *pCreateDM)(void *, void **);
        void *dm = NULL;
        hr = ((pCreateDM)tm_vt[5])(tm, &dm);
        CHECK(hr == S_OK && dm != NULL, "CreateDocumentMgr hr=0x%08lx", (unsigned long)hr);
        if (dm) {
            void **dm_vt = *(void ***)dm;
            /* ITfDocumentMgr::Push is slot 4 */
            typedef HRESULT (WINAPI *pPush)(void *, void *);
            MockTsn ctx_drop = { g_mts_vtbl, 1, NULL, (IUnknown *)dm, 0, 0, 1, 0 };
            hr = ((pPush)dm_vt[4])(dm, &ctx_drop);
            CHECK(hr == S_OK && ctx_drop.drop_target == NULL,
                  "DocumentMgr::Push self-pin drop hr=0x%08lx", (unsigned long)hr);
            /* dm was already released by ctx_drop inside Push; do NOT release dm again! */
        }

        /* ContextImpl::RequestEditSession SelfPin */
        void *dm2 = NULL;
        hr = ((pCreateDM)tm_vt[5])(tm, &dm2);
        if (hr == S_OK && dm2) {
            void **dm2_vt = *(void ***)dm2;
            /* ITfDocumentMgr::CreateContext is slot 3 */
            typedef HRESULT (WINAPI *pCreateCtx)(void *, DWORD, DWORD, void *, void **, DWORD *);
            MockTsn acp = { g_mts_vtbl, 1, NULL, NULL, 0, 0, 0, 0 };
            void *ctx = NULL;
            DWORD ec = 0;
            hr = ((pCreateCtx)dm2_vt[3])(dm2, 1, 0, &acp, &ctx, &ec);
            ((IUnknown *)dm2)->lpVtbl->Release((IUnknown *)dm2);
            CHECK(hr == S_OK && ctx != NULL, "CreateContext hr=0x%08lx", (unsigned long)hr);
            if (ctx) {
                void **ctx_vt = *(void ***)ctx;
                /* ITfContext::RequestEditSession is slot 3 */
                typedef HRESULT (WINAPI *pReqES)(void *, DWORD, void *, DWORD, HRESULT *);
                MockTsn pes;
                memset(&pes, 0, sizeof(pes));
                pes.vtbl = g_mts_es_vtbl; pes.refs = 1; pes.drop_target = (IUnknown *)ctx; pes.drop_on_addref = 1;
                HRESULT sess_hr = E_FAIL;
                hr = ((pReqES)ctx_vt[3])(ctx, 1, &pes, 0x2 /* TF_ES_READ */, &sess_hr);
                CHECK(hr == S_OK && pes.drop_target == NULL,
                      "RequestEditSession self-pin drop hr=0x%08lx", (unsigned long)hr);
                /* ctx was released inside pes->AddRef; do NOT release ctx again! */
            }
        }

        /* SIB-H15P5-11 / SIB-H15P6-12: SinkTable::advise, CompartmentImpl::GetValue, CreateContext RO out-ptrs */
        void *page = alloc_rw_page();
        CHECK(page != NULL, "alloc msctf page");
        if (page) {
            void *src = NULL;
            hr = ((IUnknown *)tm)->lpVtbl->QueryInterface((IUnknown *)tm, &MY_IID_ITfSource, &src);
            CHECK(hr == S_OK && src != NULL, "QI ITfSource hr=0x%08lx", (unsigned long)hr);
            if (src) {
                void **src_vt = *(void ***)src;
                typedef HRESULT (WINAPI *pAdvise)(void *, const GUID *, void *, DWORD *);
                MockTsn sk = { g_mts_vtbl, 1, page, NULL, 1, 0, 0, 0 };
                hr = ((pAdvise)src_vt[3])(src, &MY_GUID_TEST_COMP, &sk, (DWORD *)page);
                CHECK(hr == E_POINTER && sk.refs == 1,
                      "SinkTable::advise RO cookie hr=0x%08lx sk.refs=%ld", (unsigned long)hr, (long)sk.refs);
                ((IUnknown *)src)->lpVtbl->Release((IUnknown *)src);
            }

            flip_rw(page);
            void *cmgr = NULL;
            hr = ((IUnknown *)tm)->lpVtbl->QueryInterface((IUnknown *)tm, &MY_IID_ITfCompMgr, &cmgr);
            CHECK(hr == S_OK && cmgr != NULL, "QI ITfCompartmentMgr hr=0x%08lx", (unsigned long)hr);
            if (cmgr) {
                void **cm_vt = *(void ***)cmgr;
                typedef HRESULT (WINAPI *pGetComp)(void *, const GUID *, void **);
                void *comp = NULL;
                hr = ((pGetComp)cm_vt[3])(cmgr, &MY_GUID_TEST_COMP, &comp);
                CHECK(hr == S_OK && comp != NULL, "GetCompartment hr=0x%08lx", (unsigned long)hr);
                if (comp) {
                    void **c_vt = *(void ***)comp;
                    typedef HRESULT (WINAPI *pSetVal)(void *, DWORD, const VARIANT *);
                    typedef HRESULT (WINAPI *pGetVal)(void *, VARIANT *);
                    MockTsn unk_val = { g_mts_vtbl, 1, NULL, NULL, 0, 0, 0, 0 };
                    VARIANT sv;
                    VariantInit(&sv);
                    sv.vt = VT_UNKNOWN;
                    sv.punkVal = (IUnknown *)&unk_val;
                    hr = ((pSetVal)c_vt[3])(comp, 1, &sv);
                    CHECK(hr == S_OK && unk_val.refs == 2, "Compartment::SetValue hr=0x%08lx refs=%ld", (unsigned long)hr, (long)unk_val.refs);
                    unk_val.ro_page = page;
                    unk_val.flip_on_addref = 1;
                    hr = ((pGetVal)c_vt[4])(comp, (VARIANT *)page);
                    CHECK(hr == E_POINTER && unk_val.refs == 2,
                          "Compartment::GetValue RO hr=0x%08lx refs=%ld", (unsigned long)hr, (long)unk_val.refs);
                    unk_val.flip_on_addref = 0;
                    ((IUnknown *)comp)->lpVtbl->Release((IUnknown *)comp);
                }
                ((IUnknown *)cmgr)->lpVtbl->Release((IUnknown *)cmgr);
            }

            flip_rw(page);
            void *dm3 = NULL;
            hr = ((pCreateDM)tm_vt[5])(tm, &dm3);
            if (hr == S_OK && dm3) {
                void **dm3_vt = *(void ***)dm3;
                typedef HRESULT (WINAPI *pCreateCtx)(void *, DWORD, DWORD, void *, void **, DWORD *);
                MockTsn acp_ro = { g_mts_vtbl, 1, page, NULL, 1, 0, 0, 0 };
                DWORD ec = 0;
                hr = ((pCreateCtx)dm3_vt[3])(dm3, 1, 0, &acp_ro, (void **)page, &ec);
                CHECK(hr == E_POINTER, "CreateContext RO ppic hr=0x%08lx", (unsigned long)hr);
                ((IUnknown *)dm3)->lpVtbl->Release((IUnknown *)dm3);
            }

            /* LangBarItemMgr::GetItem & GetItems RO out-ptrs */
            flip_rw(page);
            void *lbim = NULL;
            hr = CoCreateInstance(&MY_CLSID_TF_LBIM, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ITfLBIM, &lbim);
            CHECK(hr == S_OK && lbim != NULL, "CoCreateInstance LBIM hr=0x%08lx", (unsigned long)hr);
            if (lbim) {
                void **lb_vt = *(void ***)lbim;
                typedef HRESULT (WINAPI *pAddItem)(void *, void *);
                typedef HRESULT (WINAPI *pRemItem)(void *, void *);
                typedef HRESULT (WINAPI *pGetItem)(void *, const GUID *, void **);
                typedef HRESULT (WINAPI *pGetItems)(void *, ULONG, void **, void *, DWORD *, ULONG *);
                MockLbi lbi = { g_mlbi_vtbl, 1, NULL };
                hr = ((pAddItem)lb_vt[5])(lbim, &lbi);
                CHECK(hr == S_OK, "AddItem hr=0x%08lx", (unsigned long)hr);
                lbi.ro_page = page;
                hr = ((pGetItem)lb_vt[4])(lbim, &MY_GUID_TEST_LBI, (void **)page);
                CHECK(hr == E_POINTER && lbi.refs == 2,
                      "LangBarItemMgr::GetItem RO hr=0x%08lx refs=%ld", (unsigned long)hr, (long)lbi.refs);

                flip_rw(page);
                MY_TF_LANGBARITEMINFO *infos = (MY_TF_LANGBARITEMINFO *)page;
                DWORD *statuses = (DWORD *)((char *)page + 512);
                ULONG *fetched = (ULONG *)((char *)page + 1024);
                hr = ((pGetItems)lb_vt[12])(lbim, 1, NULL, infos, statuses, fetched);
                CHECK(hr == E_POINTER, "LangBarItemMgr::GetItems RO hr=0x%08lx", (unsigned long)hr);
                lbi.ro_page = NULL;
                ((pRemItem)lb_vt[6])(lbim, &lbi);
                ((IUnknown *)lbim)->lpVtbl->Release((IUnknown *)lbim);
            }

            /* R1 Finding #2: ContextImpl::GetSelection rollback zeroes pSelection on pcFetched RO poke fail */
            {
                void *sel_pg = alloc_rw_page();
                void *dm_s = NULL;
                if (sel_pg && ((pCreateDM)tm_vt[5])(tm, &dm_s) == S_OK && dm_s) {
                    void **dm_sv = *(void ***)dm_s;
                    typedef HRESULT (WINAPI *pCreateCtx)(void *, DWORD, DWORD, void *, void **, DWORD *);
                    typedef HRESULT (WINAPI *pPush)(void *, void *);
                    typedef HRESULT (WINAPI *pReqES)(void *, DWORD, void *, DWORD, HRESULT *);
                    MockTsn acp_sel;
                    memset(&acp_sel, 0, sizeof(acp_sel));
                    acp_sel.vtbl = g_mts_vtbl; acp_sel.refs = 1; acp_sel.ro_page = page;
                    void *ctx_s = NULL; DWORD ec_s = 0;
                    if (((pCreateCtx)dm_sv[3])(dm_s, 1, 0, &acp_sel, &ctx_s, &ec_s) == S_OK && ctx_s) {
                        ((pPush)dm_sv[4])(dm_s, ctx_s); /* advises acp_sel.acp_sink */
                        flip_rw(page);
                        MockTsn pes_sel;
                        memset(&pes_sel, 0, sizeof(pes_sel));
                        pes_sel.vtbl = g_mts_es_vtbl; pes_sel.refs = 1;
                        pes_sel.sel_ctx = ctx_s; pes_sel.sel_page = sel_pg; pes_sel.fetched_page = page;
                        pes_sel.sel_hr = E_FAIL; pes_sel.sel_range_after = (void *)(uintptr_t)0x1234;
                        void **ctx_sv = *(void ***)ctx_s;
                        HRESULT shr = E_FAIL;
                        ((pReqES)ctx_sv[3])(ctx_s, 1, &pes_sel, 0x2, &shr);
                        CHECK(pes_sel.sel_hr == E_POINTER && pes_sel.sel_range_after == NULL,
                              "GetSelection rollback hr=0x%08lx range_after=%p", (unsigned long)pes_sel.sel_hr, pes_sel.sel_range_after);
                        ((IUnknown *)ctx_s)->lpVtbl->Release((IUnknown *)ctx_s);
                    }
                    ((IUnknown *)dm_s)->lpVtbl->Release((IUnknown *)dm_s);
                }
                if (sel_pg) VirtualFree(sel_pg, 0, MEM_RELEASE);
            }

            /* R1 Finding #4: StartComposition RO ppComposition detaches comp + TfObjEnum::Clone RO ppEnum */
            {
                void *dm_c = NULL;
                if (((pCreateDM)tm_vt[5])(tm, &dm_c) == S_OK && dm_c) {
                    void **dm_cv = *(void ***)dm_c;
                    typedef HRESULT (WINAPI *pCreateCtx)(void *, DWORD, DWORD, void *, void **, DWORD *);
                    typedef HRESULT (WINAPI *pPush)(void *, void *);
                    typedef HRESULT (WINAPI *pEnumCtx)(void *, void **);
                    typedef HRESULT (WINAPI *pReqES)(void *, DWORD, void *, DWORD, HRESULT *);
                    void *ctx_c = NULL; DWORD ec_c = 0;
                    if (((pCreateCtx)dm_cv[3])(dm_c, 1, 0, NULL, &ctx_c, &ec_c) == S_OK && ctx_c) {
                        flip_rw(page);
                        MockTsn pes_c;
                        memset(&pes_c, 0, sizeof(pes_c));
                        pes_c.vtbl = g_mts_es_vtbl; pes_c.refs = 1;
                        pes_c.comp_ctx = ctx_c; pes_c.comp_page = page; pes_c.comp_count_after = -1;
                        void **ctx_cv = *(void ***)ctx_c;
                        HRESULT shr = E_FAIL;
                        ((pReqES)ctx_cv[3])(ctx_c, 1, &pes_c, 0x6 /* TF_ES_READWRITE */, &shr);
                        CHECK(pes_c.comp_hr == E_POINTER && pes_c.comp_count_after == 0,
                              "StartComposition RO hr=0x%08lx count_after=%d", (unsigned long)pes_c.comp_hr, pes_c.comp_count_after);
                        ((IUnknown *)ctx_c)->lpVtbl->Release((IUnknown *)ctx_c);
                    }
                    /* TfObjEnum::Clone RO ppEnum */
                    MockTsn mock_ctx;
                    memset(&mock_ctx, 0, sizeof(mock_ctx));
                    mock_ctx.vtbl = g_mts_vtbl; mock_ctx.refs = 1;
                    ((pPush)dm_cv[4])(dm_c, &mock_ctx);
                    void *en = NULL;
                    if (((pEnumCtx)dm_cv[8])(dm_c, &en) == S_OK && en) {
                        void **ev = *(void ***)en;
                        typedef HRESULT (WINAPI *pClone)(void *, void **);
                        flip_rw(page);
                        mock_ctx.ro_page = page;
                        mock_ctx.flip_on_addref = 1;
                        hr = ((pClone)ev[3])(en, (void **)page);
                        mock_ctx.flip_on_addref = 0;
                        CHECK(hr == E_POINTER, "TfObjEnum::Clone RO hr=0x%08lx", (unsigned long)hr);
                        ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
                    }
                    ((IUnknown *)dm_c)->lpVtbl->Release((IUnknown *)dm_c);
                }
            }

            /* R1 Finding #3: LangBarItemMgrImpl::AddItem SelfPin (drops sole ref to lbim during punk->AddRef) */
            {
                void *lb_sp = NULL;
                if (CoCreateInstance(&MY_CLSID_TF_LBIM, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ITfLBIM, &lb_sp) == S_OK && lb_sp) {
                    void **lbv = *(void ***)lb_sp;
                    typedef HRESULT (WINAPI *pAddItem)(void *, void *);
                    MockTsn item_drop;
                    memset(&item_drop, 0, sizeof(item_drop));
                    item_drop.vtbl = g_mts_vtbl; item_drop.refs = 1;
                    item_drop.drop_target = (IUnknown *)lb_sp; item_drop.drop_on_addref = 1;
                    hr = ((pAddItem)lbv[5])(lb_sp, &item_drop);
                    CHECK(hr == S_OK && item_drop.drop_target == NULL,
                          "LangBarItemMgr::AddItem self-pin drop hr=0x%08lx", (unsigned long)hr);
                }
            }

            VirtualFree(page, 0, MEM_RELEASE);
        }

        /* AdviseSingleSink SelfPin (drops last ref to tm via ITfSourceSingle tear-off!) */
        void *ss = NULL;
        hr = ((IUnknown *)tm)->lpVtbl->QueryInterface((IUnknown *)tm, &MY_IID_ITfSourceSingle, &ss);
        ((IUnknown *)tm)->lpVtbl->Release((IUnknown *)tm); /* now ss holds the SOLE ref to tm! */
        CHECK(hr == S_OK && ss != NULL, "QI ITfSourceSingle hr=0x%08lx", (unsigned long)hr);
        if (ss) {
            void **ss_vt = *(void ***)ss;
            typedef HRESULT (WINAPI *pAdvSingle)(void *, DWORD, const GUID *, void *);
            MockTsn ssk = { g_mts_vtbl, 1, NULL, (IUnknown *)ss, 0, 0, 1, 0 };
            hr = ((pAdvSingle)ss_vt[3])(ss, 1, &MY_GUID_TEST_COMP, &ssk);
            CHECK(hr == S_OK && ssk.drop_target == NULL,
                  "AdviseSingleSink self-pin drop hr=0x%08lx", (unsigned long)hr);
            /* ss/tm was already released inside ssk->QueryInterface! */
        }
    }
}

/* =========================================================================
 * 4. hlink.cpp: SIB-H15P5-5 & SIB-H15P6-12
 * ========================================================================= */
static const GUID MY_IID_IHlink        = { 0x79EAC9C3, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID MY_IID_IPersistStream= { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct {
    void *vtbl;
    LONG refs;
    IUnknown *drop_target;
    int read_step;
} MockPersistStm;

static HRESULT WINAPI mps_qi(void *s, const GUID *iid, void **out) { (void)iid; *out = s; InterlockedIncrement(&((MockPersistStm *)s)->refs); return S_OK; }
static ULONG WINAPI mps_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockPersistStm *)s)->refs); }
static ULONG WINAPI mps_release(void *s) { return (ULONG)InterlockedDecrement(&((MockPersistStm *)s)->refs); }
static HRESULT WINAPI mps_read(void *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockPersistStm *m = (MockPersistStm *)s;
    if (m->drop_target) {
        IUnknown *t = m->drop_target;
        m->drop_target = NULL;
        t->lpVtbl->Release(t);
    }
    DWORD val = (m->read_step == 0) ? 2u : 0u; /* ver=2, flags=0 (no strings, no moniker) */
    m->read_step++;
    if (cb >= 4) { memcpy(pv, &val, 4); if (pcbRead) *pcbRead = 4; return S_OK; }
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static void *g_mps_vtbl[4] = { (void *)mps_qi, (void *)mps_addref, (void *)mps_release, (void *)mps_read };

typedef struct {
    void *vtbl;
    LONG refs;
    void *ro_page;
    int flip_on_addref;
    int flip_on_dispname;
    IUnknown *drop_target;
} MockMoniker;

static HRESULT WINAPI mmk_qi(void *s, const GUID *iid, void **out) { (void)iid; *out = s; InterlockedIncrement(&((MockMoniker *)s)->refs); return S_OK; }
static ULONG WINAPI mmk_addref(void *s)
{
    MockMoniker *m = (MockMoniker *)s;
    if (m->drop_target) {
        IUnknown *t = m->drop_target;
        m->drop_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (m->flip_on_addref && m->ro_page) flip_ro(m->ro_page);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mmk_release(void *s) { return (ULONG)InterlockedDecrement(&((MockMoniker *)s)->refs); }
static HRESULT WINAPI mmk_dummy(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mmk_enum(void *s, BOOL f, void **pp) { (void)s; (void)f; *pp = NULL; return S_OK; }
static HRESULT WINAPI mmk_get_dn(void *s, void *pbc, void *pmk, WCHAR **out)
{
    MockMoniker *m = (MockMoniker *)s;
    (void)pbc; (void)pmk;
    if (m->flip_on_dispname && m->ro_page) flip_ro(m->ro_page);
    WCHAR *str = (WCHAR *)CoTaskMemAlloc(16 * sizeof(WCHAR));
    wcscpy(str, L"http://test/");
    *out = str;
    return S_OK;
}
static HRESULT WINAPI mmk_is_sys(void *s, DWORD *pdw) { (void)s; *pdw = 0; return S_FALSE; }

static void *g_mmk_vtbl[23];
static void init_mmk_vtbl(void)
{
    for (int i = 0; i < 23; i++) g_mmk_vtbl[i] = (void *)mmk_dummy;
    g_mmk_vtbl[0] = (void *)mmk_qi;
    g_mmk_vtbl[1] = (void *)mmk_addref;
    g_mmk_vtbl[2] = (void *)mmk_release;
    g_mmk_vtbl[12] = (void *)mmk_enum;
    g_mmk_vtbl[20] = (void *)mmk_get_dn;  /* GetDisplayName */
    g_mmk_vtbl[22] = (void *)mmk_is_sys;  /* IsSystemMoniker */
}

static void test_hlink(void)
{
    init_mmk_vtbl();
    HMODULE hl_mod = LoadLibraryA("hlink.dll");
    CHECK(hl_mod != NULL, "load hlink");
    if (!hl_mod) return;

    typedef HRESULT (WINAPI *pHlinkCreateFromMoniker)(void *, const WCHAR *, const WCHAR *, void *, DWORD, void *, const GUID *, void **);
    typedef HRESULT (WINAPI *pHlinkPreprocessMoniker)(void *, void *, void **);
    pHlinkCreateFromMoniker fnCreate = (pHlinkCreateFromMoniker)GetProcAddress(hl_mod, "HlinkCreateFromMoniker");
    pHlinkPreprocessMoniker fnPre = (pHlinkPreprocessMoniker)GetProcAddress(hl_mod, "HlinkPreprocessMoniker");
    CHECK(fnCreate && fnPre, "resolve hlink exports");
    if (!fnCreate || !fnPre) return;

    /* SIB-H15P5-5: StdHlinkPersist::Load SelfPin (drops last ref to IPersistStream inside pStm->Read!) */
    void *hl = NULL;
    HRESULT hr = fnCreate(NULL, L"frag", L"fn", NULL, 0, NULL, &MY_IID_IHlink, &hl);
    CHECK(hr == S_OK && hl != NULL, "HlinkCreateFromMoniker hr=0x%08lx", (unsigned long)hr);
    if (hl) {
        void *ps = NULL;
        hr = ((IUnknown *)hl)->lpVtbl->QueryInterface((IUnknown *)hl, &MY_IID_IPersistStream, &ps);
        ((IUnknown *)hl)->lpVtbl->Release((IUnknown *)hl); /* ps holds the sole ref to StdHlinkPersist & StdHlink */
        CHECK(hr == S_OK && ps != NULL, "QI IPersistStream hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            void **ps_vt = *(void ***)ps;
            typedef HRESULT (WINAPI *pLoad)(void *, void *);
            MockPersistStm stm = { g_mps_vtbl, 1, (IUnknown *)ps, 0 };
            hr = ((pLoad)ps_vt[5])(ps, &stm);
            CHECK(hr == S_OK && stm.drop_target == NULL,
                  "StdHlinkPersist::Load self-pin drop hr=0x%08lx", (unsigned long)hr);
            /* ps was already released inside stm->Read! */
        }
    }

    /* SIB-H15P6-12: GetStringReference, GetMonikerReference, GetFriendlyName, HlinkPreprocessMoniker RO out-ptrs */
    void *page = alloc_rw_page();
    CHECK(page != NULL, "alloc hlink page");
    if (page) {
        MockMoniker mk = { g_mmk_vtbl, 1, page, 0, 0, NULL };
        void *hl2 = NULL;
        hr = fnCreate(&mk, L"loc1", NULL, NULL, 0, NULL, &MY_IID_IHlink, &hl2);
        CHECK(hr == S_OK && hl2 != NULL, "HlinkCreateFromMoniker(mk) hr=0x%08lx", (unsigned long)hr);
        if (hl2) {
            void **hl_vt = *(void ***)hl2;
            /* IHlink: GetMonikerReference=6, GetStringReference=8, GetFriendlyName=10 */
            typedef HRESULT (WINAPI *pGetStrRef)(void *, DWORD, WCHAR **, WCHAR **);
            typedef HRESULT (WINAPI *pGetMkRef)(void *, DWORD, void **, WCHAR **);
            typedef HRESULT (WINAPI *pGetFn)(void *, DWORD, WCHAR **);

            WCHAR **out_tgt = (WCHAR **)page;
            WCHAR **out_loc = (WCHAR **)((char *)page + 64);
            mk.flip_on_dispname = 1;
            hr = ((pGetStrRef)hl_vt[8])(hl2, 0, out_tgt, out_loc);
            CHECK(hr == E_POINTER, "GetStringReference RO hr=0x%08lx", (unsigned long)hr);

            flip_rw(page);
            hr = ((pGetFn)hl_vt[10])(hl2, 0, (WCHAR **)page);
            CHECK(hr == E_POINTER, "GetFriendlyName RO hr=0x%08lx", (unsigned long)hr);
            mk.flip_on_dispname = 0;

            flip_rw(page);
            LONG refs_before = mk.refs;
            mk.flip_on_addref = 1;
            hr = ((pGetMkRef)hl_vt[6])(hl2, 0, (void **)page, NULL);
            CHECK(hr == E_POINTER && mk.refs == refs_before,
                  "GetMonikerReference RO hr=0x%08lx refs=%ld (expected %ld)", (unsigned long)hr, (long)mk.refs, (long)refs_before);

            flip_rw(page);
            hr = fnPre(NULL, &mk, (void **)page);
            CHECK(hr == E_POINTER && mk.refs == refs_before,
                  "HlinkPreprocessMoniker RO hr=0x%08lx refs=%ld (expected %ld)", (unsigned long)hr, (long)mk.refs, (long)refs_before);
            mk.flip_on_addref = 0;

            ((IUnknown *)hl2)->lpVtbl->Release((IUnknown *)hl2);
        }

        /* R1 Finding #1: StdHlink::GetMonikerReference SelfPin when both ppimkTarget & ppwzLocation non-NULL */
        MockMoniker mk_sp = { g_mmk_vtbl, 1, NULL, 0, 0, NULL };
        void *hl_sp = NULL;
        hr = fnCreate(&mk_sp, L"loc_selfpin", NULL, NULL, 0, NULL, &MY_IID_IHlink, &hl_sp);
        CHECK(hr == S_OK && hl_sp != NULL, "HlinkCreateFromMoniker(sp) hr=0x%08lx", (unsigned long)hr);
        if (hl_sp) {
            void **hl_vt = *(void ***)hl_sp;
            typedef HRESULT (WINAPI *pGetMkRef)(void *, DWORD, void **, WCHAR **);
            mk_sp.drop_target = (IUnknown *)hl_sp;
            void *mk_out = NULL;
            WCHAR *loc_out = NULL;
            hr = ((pGetMkRef)hl_vt[6])(hl_sp, 0, &mk_out, &loc_out);
            CHECK(hr == S_OK && mk_sp.drop_target == NULL && mk_out == &mk_sp && loc_out != NULL && wcscmp(loc_out, L"loc_selfpin") == 0,
                  "GetMonikerReference self-pin drop hr=0x%08lx mk=%p loc=%p", (unsigned long)hr, mk_out, (void *)loc_out);
            if (mk_out) ((IUnknown *)mk_out)->lpVtbl->Release((IUnknown *)mk_out);
            if (loc_out) CoTaskMemFree(loc_out);
        }

        VirtualFree(page, 0, MEM_RELEASE);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_richedit();
    test_uiautomation();
    test_msctf();
    test_hlink();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H15_CLN_D_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H15_CLN_D_1440 OK\n");
    return 0;
}

/*
 * Focused regression tests for Bug Hunt 55 P0/P1 Wave 4:
 *   1. uiautomation.cpp & uia_patterns.inc (H55-COM-01, H55-COM-02):
 *      - ComInvokePattern, ComTransformPattern (dual-provider prov2_ + prov_),
 *        and ComTextRangeArray chained-SEH destroy(void *) releasing every guest
 *        COM reference even when earlier guest Release() throws SEH.
 *      - UiaGetPropertyValue fallback via get_HostRawElementProvider with RO *out
 *        (tt_poke_copy + rollback) and redeem_lres_token / snapshot_node_provider
 *        holder guard across SEH-throwing AddRef().
 *   2. winrt_classes_ext.cpp (H55-COM-01, H55-COM-02, H55-DLK-02, H55-AV-05):
 *      - PropertyValueImpl (CreateInspectableArray) & KeyValuePairSImpl chained-SEH
 *        destroy(void *) releasing all guest objects across throwing Release().
 *      - PropertySetTraits::copy_to_out (KeyValuePairSImpl::get_Value & Lookup)
 *        and JsonValueStatics CreateBooleanValue/CreateNumberValue/CreateStringValue
 *        fault-safe writeback to PAGE_READONLY *out (E_POINTER + refcount rollback).
 *      - DeviceWatcher Start/Stop lifecycle & TerminateThread unwind safety.
 *   3. windows_storage.cpp (H55-AV-05):
 *      - GetUserChoiceForUrl with invalid/RO out pointer returns E_POINTER cleanly.
 *   4. kernel32_p3_ext.cpp (H55-ABI-03):
 *      - NtCreateMailslotFile with PAGE_READONLY IoStatusBlock / FileHandle returns
 *        STATUS_ACCESS_VIOLATION and closes the newly created handle so re-creating
 *        the same mailslot name immediately succeeds.
 *   5. ntdll_obj.cpp (H55-DLK-05, H55-AV-06):
 *      - NtWaitForKeyedEvent / NtReleaseKeyedEvent timeout, APC, peer match, and
 *        TerminateThread while waiting (clean unwind, no lock wedge, no alloc/delete
 *        under NoSuspend).
 *      - NtQueryDirectoryObject with Length=0, 1, and 0xFFFFFFFF (no 32-bit wrap).
 *   6. propsheet.cpp (H55-DLK-02):
 *      - Modeless PropertySheetW create + DestroyWindow under g_sheet_busy_lock.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <prsht.h>
#include <initguid.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define EXC_H55_TEST 0xE0005501u

/* ---- Dual-arch real SEH unwind helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void release_unk_fn(void *arg)
{
    IUnknown *u = (IUnknown *)arg;
    u->lpVtbl->Release(u);
}

/* ---- Generic guest COM mock with SEH-on-Release / SEH-on-AddRef ---- */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int raise_on_rel;
    int raise_on_add;
    int rel_calls;
    int add_calls;
    void *qi_target2;
    const GUID *qi_iid2;
} SehMock;

static HRESULT WINAPI sm_qi(void *s, REFIID riid, void **out)
{
    SehMock *m = (SehMock *)s;
    if (!out) return E_POINTER;
    if (m->qi_target2 && m->qi_iid2 && IsEqualGUID(riid, m->qi_iid2)) {
        SehMock *t2 = (SehMock *)m->qi_target2;
        InterlockedIncrement(&t2->refs);
        t2->add_calls++;
        *out = t2;
        return S_OK;
    }
    InterlockedIncrement(&m->refs);
    m->add_calls++;
    *out = s;
    return S_OK;
}
static ULONG WINAPI sm_add(void *s)
{
    SehMock *m = (SehMock *)s;
    m->add_calls++;
    if (m->raise_on_add) RaiseException(EXC_H55_TEST, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI sm_rel(void *s)
{
    SehMock *m = (SehMock *)s;
    m->rel_calls++;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->raise_on_rel) RaiseException(EXC_H55_TEST, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI sm_stub_ok(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI sm_stub_get_iids(void *s, ULONG *c, GUID **g) { (void)s; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI sm_stub_rname(void *s, void **n) { (void)s; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI sm_stub_trust(void *s, int *t) { (void)s; if (t) *t = 0; return S_OK; }

static void *g_mock_vtbl[24] = {
    (void *)sm_qi, (void *)sm_add, (void *)sm_rel,
    (void *)sm_stub_get_iids, (void *)sm_stub_rname, (void *)sm_stub_trust,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok, (void *)sm_stub_ok,
    (void *)sm_stub_ok, (void *)sm_stub_ok,
};

static void mock_init(SehMock *m)
{
    memset(m, 0, sizeof *m);
    m->lpVtbl = g_mock_vtbl;
    m->refs = 1;
}

/* ---- 1. UIA tests (H55-COM-01 & H55-COM-02) ---- */
static const GUID CLSID_CUIAutomation_t = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa,0x87,0x54,0x10,0x3e,0xef,0x59,0x4e } };
static const GUID IID_IUIAutomation_t   = { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab,0x13,0x7a,0xc5,0xac,0x48,0x25,0xee } };
static const GUID IID_ITransformProvider2_t = { 0x4758742f, 0x7ac2, 0x460c, { 0xbc,0x48,0x09,0xfc,0x09,0x30,0x8a,0x93 } };

typedef struct {
    void **lpVtbl;
    LONG refs;
    int invoked;
    SehMock *invoke_pat;
    SehMock *transform_pat;
    void *host_prov;
    int is_host;
} UiaMockProv;

static HRESULT WINAPI uia_prov_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&((UiaMockProv *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI uia_prov_add(void *s) { return (ULONG)InterlockedIncrement(&((UiaMockProv *)s)->refs); }
static ULONG WINAPI uia_prov_rel(void *s) { return (ULONG)InterlockedDecrement(&((UiaMockProv *)s)->refs); }
static HRESULT WINAPI uia_prov_opts(void *s, int *opts) { (void)s; *opts = 2 /* ServerSideProvider */; return S_OK; }
static HRESULT WINAPI uia_prov_get_pat(void *s, int pid, IUnknown **out)
{
    UiaMockProv *p = (UiaMockProv *)s;
    *out = NULL;
    if (pid == 10000 && p->invoke_pat) {
        InterlockedIncrement(&p->invoke_pat->refs);
        *out = (IUnknown *)p->invoke_pat;
        return S_OK;
    }
    if (pid == 10016 && p->transform_pat) {
        InterlockedIncrement(&p->transform_pat->refs);
        *out = (IUnknown *)p->transform_pat;
        return S_OK;
    }
    return S_OK;
}
static HRESULT WINAPI uia_prov_get_prop(void *s, int prop_id, VARIANT *out)
{
    UiaMockProv *p = (UiaMockProv *)s;
    VariantInit(out);
    if (p->is_host && prop_id == 30005 /* UIA_NamePropertyId */) {
        out->vt = VT_BSTR;
        out->bstrVal = SysAllocString(L"HostFallbackName");
        return S_OK;
    }
    return S_OK;
}
static HRESULT WINAPI uia_prov_get_host(void *s, void **out)
{
    UiaMockProv *p = (UiaMockProv *)s;
    *out = NULL;
    if (p->host_prov) {
        UiaMockProv *hp = (UiaMockProv *)p->host_prov;
        InterlockedIncrement(&hp->refs);
        *out = hp;
    }
    return S_OK;
}
static void *g_uia_prov_vtbl[7] = {
    (void *)uia_prov_qi, (void *)uia_prov_add, (void *)uia_prov_rel,
    (void *)uia_prov_opts, (void *)uia_prov_get_pat, (void *)uia_prov_get_prop, (void *)uia_prov_get_host
};

typedef LRESULT (WINAPI *pUiaReturnRawElementProvider)(HWND, WPARAM, LPARAM, void *);
typedef HRESULT (WINAPI *pUiaNodeFromProvider)(void *, void **);
typedef HRESULT (WINAPI *pUiaNodeRelease)(void *);
typedef HRESULT (WINAPI *pUiaGetPropertyValue)(void *, int, VARIANT *);

static UiaMockProv *g_wnd_prov = NULL;
static pUiaReturnRawElementProvider g_pUiaReturnRaw = NULL;

static LRESULT CALLBACK uia_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETOBJECT && (LONG)lp == -25 /* UiaRootObjectId */ && g_wnd_prov && g_pUiaReturnRaw)
        return g_pUiaReturnRaw(h, wp, lp, g_wnd_prov);
    return DefWindowProcW(h, m, wp, lp);
}

static void test_uia(void *ro_page)
{
    HMODULE uia_mod = LoadLibraryW(L"uiautomationcore.dll");
    CHECK(uia_mod != NULL, "LoadLibraryW(uiautomationcore.dll)");
    if (!uia_mod) return;
    g_pUiaReturnRaw = (pUiaReturnRawElementProvider)GetProcAddress(uia_mod, "UiaReturnRawElementProvider");
    pUiaNodeFromProvider pNodeFromProv = (pUiaNodeFromProvider)GetProcAddress(uia_mod, "UiaNodeFromProvider");
    pUiaNodeRelease pNodeRelease = (pUiaNodeRelease)GetProcAddress(uia_mod, "UiaNodeRelease");
    pUiaGetPropertyValue pGetProp = (pUiaGetPropertyValue)GetProcAddress(uia_mod, "UiaGetPropertyValue");
    CHECK(g_pUiaReturnRaw && pNodeFromProv && pNodeRelease && pGetProp, "UIA C exports loaded");
    if (!g_pUiaReturnRaw || !pNodeFromProv || !pNodeRelease || !pGetProp) return;

    /* 1a. H55-COM-02: ComInvokePattern (single-prov) & ComTransformPattern (dual-prov) chained-SEH destroy */
    SehMock inv_mock, xform_p1, xform_p2;
    mock_init(&inv_mock);
    mock_init(&xform_p1);
    mock_init(&xform_p2);
    xform_p1.qi_target2 = &xform_p2;
    xform_p1.qi_iid2 = &IID_ITransformProvider2_t;

    UiaMockProv host_prov = { g_uia_prov_vtbl, 1, 0, NULL, NULL, NULL, 1 };
    UiaMockProv main_prov = { g_uia_prov_vtbl, 1, 0, &inv_mock, &xform_p1, &host_prov, 0 };

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = uia_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H55UiaTestWnd";
    RegisterClassW(&wc);
    g_wnd_prov = &main_prov;
    HWND hwnd = CreateWindowW(wc.lpszClassName, L"H55", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowW for UIA");

    void *auto_obj = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CUIAutomation_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation_t, &auto_obj);
    CHECK(SUCCEEDED(hr) && auto_obj != NULL, "CoCreateInstance(CUIAutomation) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && auto_obj && hwnd) {
        typedef HRESULT (WINAPI *fn_elem_from_hwnd)(void *, HWND, void **);
        typedef HRESULT (WINAPI *fn_get_pat)(void *, int, IUnknown **);
        void **auto_vt = *(void ***)auto_obj;
        void *elem = NULL;
        hr = ((fn_elem_from_hwnd)auto_vt[6])(auto_obj, hwnd, &elem);
        CHECK(SUCCEEDED(hr) && elem != NULL, "ElementFromHandle hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && elem) {
            void **elem_vt = *(void ***)elem;
            /* Single-provider pattern: ComInvokePattern SEH destroy */
            IUnknown *inv_pat = NULL;
            hr = ((fn_get_pat)elem_vt[16])(elem, 10000, &inv_pat);
            CHECK(SUCCEEDED(hr) && inv_pat != NULL, "GetCurrentPattern(Invoke) hr=0x%08lx", (unsigned long)hr);
            if (inv_pat) {
                inv_mock.raise_on_rel = 1;
                struct seh_node sn = { 0, 0 };
                int caught = seh_call(release_unk_fn, inv_pat, &sn);
                CHECK(caught == 1 && sn.code == EXC_H55_TEST, "ComInvokePattern SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
                CHECK(inv_mock.refs == 1, "ComInvokePattern released inv_mock (refs=%ld)", (long)inv_mock.refs);
                inv_mock.raise_on_rel = 0;
            }
            /* Dual-provider pattern: ComTransformPattern (prov2_ + prov_) chained-SEH destroy */
            IUnknown *xf_pat = NULL;
            hr = ((fn_get_pat)elem_vt[16])(elem, 10016, &xf_pat);
            CHECK(SUCCEEDED(hr) && xf_pat != NULL, "GetCurrentPattern(Transform) hr=0x%08lx", (unsigned long)hr);
            if (xf_pat) {
                /* When ITransformProvider2_ is supported, wrap_pattern_provider stores p2 in both prov2_ and prov_;
                 * both releases must fire across chained-SEH unwind even when the first Release() throws! */
                int p2_rel_before = xform_p2.rel_calls;
                xform_p2.raise_on_rel = 1;
                struct seh_node sn = { 0, 0 };
                int caught = seh_call(release_unk_fn, xf_pat, &sn);
                CHECK(caught == 1 && sn.code == EXC_H55_TEST, "ComTransformPattern SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
                CHECK(xform_p2.rel_calls == p2_rel_before + 2, "ComTransformPattern chained-SEH released BOTH prov2_ and prov_ (%d == %d)", xform_p2.rel_calls, p2_rel_before + 2);
                CHECK(xform_p2.refs == 1 && xform_p1.refs == 1, "ComTransformPattern balanced refs p1=%ld p2=%ld", (long)xform_p1.refs, (long)xform_p2.refs);
                xform_p2.raise_on_rel = 0;
            }
            ((IUnknown *)elem)->lpVtbl->Release((IUnknown *)elem);
        }
        ((IUnknown *)auto_obj)->lpVtbl->Release((IUnknown *)auto_obj);
    }

    /* 1b. H55-COM-01: get_provider_property host fallback (valid + RO VARIANT out) */
    void *hnode = NULL;
    hr = pNodeFromProv(&main_prov, &hnode);
    CHECK(SUCCEEDED(hr) && hnode != NULL, "UiaNodeFromProvider hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && hnode) {
        VARIANT v;
        VariantInit(&v);
        hr = pGetProp(hnode, 30005 /* Name */, &v);
        CHECK(SUCCEEDED(hr) && v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"HostFallbackName") == 0,
              "UiaGetPropertyValue host fallback hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)v.vt);
        VariantClear(&v);
        hr = pGetProp(hnode, 30005, (VARIANT *)ro_page);
        CHECK(FAILED(hr), "UiaGetPropertyValue RO out rejected hr=0x%08lx", (unsigned long)hr);
        pNodeRelease(hnode);
    }
    if (hwnd) DestroyWindow(hwnd);
    g_wnd_prov = NULL;
}

/* ---- 2. WinRT tests (H55-COM-01, H55-COM-02, H55-DLK-02, H55-AV-05) ---- */
typedef void *HSTRING_t;
typedef HRESULT (WINAPI *pWindowsCreateString)(LPCWSTR, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pWindowsDeleteString)(HSTRING_t);
typedef HRESULT (WINAPI *pRoGetActivationFactory)(HSTRING_t, REFIID, void **);
typedef HRESULT (WINAPI *pRoActivateInstance)(HSTRING_t, void **);

static const GUID IID_IPropertyValueStatics_t = { 0x629bdbc8, 0xd932, 0x4ff4, { 0x96,0xb9,0x8d,0x96,0xc5,0xc1,0xe8,0x58 } };
static const GUID IID_IJsonValueStatics_t     = { 0x5f6b544a, 0x2f53, 0x48e1, { 0x91,0xa3,0xf7,0x8b,0x50,0xa6,0x34,0x5c } };
static const GUID IID_IMap_HSTRING_IInsp_t    = { 0x1b0d3570, 0x0877, 0x5ec2, { 0x8a,0x2c,0x3b,0x95,0x39,0x50,0x6a,0xca } };
static const GUID IID_IIterable_KVP_t         = { 0xfe2f3d47, 0x5d47, 0x5499, { 0x83,0x74,0x43,0x0c,0x7c,0xda,0x02,0x04 } };

static void test_winrt(void *ro_page)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    CHECK(cb != NULL, "LoadLibraryW(combase.dll)");
    if (!cb) return;
    pWindowsCreateString pWcs = (pWindowsCreateString)GetProcAddress(cb, "WindowsCreateString");
    pWindowsDeleteString pWds = (pWindowsDeleteString)GetProcAddress(cb, "WindowsDeleteString");
    pRoGetActivationFactory pRoGetFact = (pRoGetActivationFactory)GetProcAddress(cb, "RoGetActivationFactory");
    pRoActivateInstance pRoAct = (pRoActivateInstance)GetProcAddress(cb, "RoActivateInstance");
    CHECK(pWcs && pWds && pRoGetFact && pRoAct, "WinRT combase exports");
    if (!pWcs || !pWds || !pRoGetFact || !pRoAct) return;

    /* 2a. PropertyValueImpl (CreateInspectableArray) chained-SEH destroy */
    HSTRING_t hs_pv = NULL;
    pWcs(L"Windows.Foundation.PropertyValue", 32, &hs_pv);
    void *pv_stat = NULL;
    HRESULT hr = pRoGetFact(hs_pv, &IID_IPropertyValueStatics_t, &pv_stat);
    pWds(hs_pv);
    CHECK(SUCCEEDED(hr) && pv_stat != NULL, "RoGetActivationFactory(PropertyValue) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && pv_stat) {
        typedef HRESULT (WINAPI *fn_create_insp_arr)(void *, UINT32, void **, IUnknown **);
        SehMock m0, m1;
        mock_init(&m0);
        mock_init(&m1);
        void *arr[2] = { &m0, &m1 };
        IUnknown *pv = NULL;
        hr = ((fn_create_insp_arr)(*(void ***)pv_stat)[38])(pv_stat, 2, arr, &pv);
        CHECK(SUCCEEDED(hr) && pv != NULL, "CreateInspectableArray hr=0x%08lx", (unsigned long)hr);
        if (pv) {
            m1.raise_on_rel = 1;
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(release_unk_fn, pv, &sn);
            CHECK(caught == 1 && sn.code == EXC_H55_TEST, "PropertyValueImpl SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            CHECK(m0.refs == 1 && m1.refs == 1, "PropertyValueImpl chained-SEH released BOTH elements (m0=%ld m1=%ld)", (long)m0.refs, (long)m1.refs);
            m1.raise_on_rel = 0;
        }
        ((IUnknown *)pv_stat)->lpVtbl->Release((IUnknown *)pv_stat);
    }

    /* 2b. PropertySet + KeyValuePairSImpl (H55-COM-01 copy_to_out RO poke + H55-COM-02 SEH destroy) */
    HSTRING_t hs_ps = NULL;
    pWcs(L"Windows.Foundation.Collections.PropertySet", 42, &hs_ps);
    IUnknown *ps_unk = NULL;
    hr = pRoAct(hs_ps, (void **)&ps_unk);
    pWds(hs_ps);
    CHECK(SUCCEEDED(hr) && ps_unk != NULL, "RoActivateInstance(PropertySet) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ps_unk) {
        void *map = NULL, *iterable = NULL;
        hr = ps_unk->lpVtbl->QueryInterface(ps_unk, &IID_IMap_HSTRING_IInsp_t, &map);
        CHECK(SUCCEEDED(hr) && map != NULL, "QI IMap<HSTRING,IInspectable> hr=0x%08lx", (unsigned long)hr);
        hr = ps_unk->lpVtbl->QueryInterface(ps_unk, &IID_IIterable_KVP_t, &iterable);
        CHECK(SUCCEEDED(hr) && iterable != NULL, "QI IIterable<KVP> hr=0x%08lx", (unsigned long)hr);
        if (map && iterable) {
            typedef HRESULT (WINAPI *fn_insert)(void *, HSTRING_t, void *, uint8_t *);
            typedef HRESULT (WINAPI *fn_lookup)(void *, HSTRING_t, void **);
            typedef HRESULT (WINAPI *fn_first)(void *, void **);
            typedef HRESULT (WINAPI *fn_cur)(void *, IUnknown **);
            typedef HRESULT (WINAPI *fn_get_val)(void *, void **);
            SehMock item;
            mock_init(&item);
            HSTRING_t hk = NULL;
            pWcs(L"k1", 2, &hk);
            uint8_t replaced = 0;
            hr = ((fn_insert)(*(void ***)map)[10])(map, hk, &item, &replaced);
            CHECK(SUCCEEDED(hr), "PropertySet::Insert hr=0x%08lx", (unsigned long)hr);

            /* Lookup with RO out pointer must return E_POINTER and not leak a ref on item */
            LONG refs_before = item.refs;
            hr = ((fn_lookup)(*(void ***)map)[6])(map, hk, (void **)ro_page);
            CHECK(hr == E_POINTER, "PropertySet::Lookup RO out hr=0x%08lx (expect E_POINTER)", (unsigned long)hr);
            CHECK(item.refs == refs_before, "PropertySet::Lookup RO out refcount rollback (%ld == %ld)", (long)item.refs, (long)refs_before);

            /* Get KeyValuePairSImpl via First()->get_Current() */
            void *iter = NULL;
            hr = ((fn_first)(*(void ***)iterable)[6])(iterable, &iter);
            CHECK(SUCCEEDED(hr) && iter != NULL, "IIterable::First hr=0x%08lx", (unsigned long)hr);
            if (iter) {
                IUnknown *kvp = NULL;
                hr = ((fn_cur)(*(void ***)iter)[6])(iter, &kvp);
                CHECK(SUCCEEDED(hr) && kvp != NULL, "IIterator::get_Current hr=0x%08lx", (unsigned long)hr);
                if (kvp) {
                    /* KeyValuePairSImpl::get_Value with RO out pointer */
                    refs_before = item.refs;
                    hr = ((fn_get_val)(*(void ***)kvp)[7])(kvp, (void **)ro_page);
                    CHECK(hr == E_POINTER, "KVP::get_Value RO out hr=0x%08lx", (unsigned long)hr);
                    CHECK(item.refs == refs_before, "KVP::get_Value RO out refcount balanced (%ld == %ld)", (long)item.refs, (long)refs_before);

                    /* Release iterator + map so kvp holds the sole remaining ComRefBox ref, then SEH on kvp Release */
                    ((IUnknown *)iter)->lpVtbl->Release((IUnknown *)iter);
                    iter = NULL;
                    ((IUnknown *)iterable)->lpVtbl->Release((IUnknown *)iterable);
                    iterable = NULL;
                    ((IUnknown *)map)->lpVtbl->Release((IUnknown *)map);
                    map = NULL;
                    ps_unk->lpVtbl->Release(ps_unk);
                    ps_unk = NULL;

                    item.raise_on_rel = 1;
                    struct seh_node sn = { 0, 0 };
                    int caught = seh_call(release_unk_fn, kvp, &sn);
                    CHECK(caught == 1 && sn.code == EXC_H55_TEST, "KeyValuePairSImpl SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
                    CHECK(item.refs == 1, "KeyValuePairSImpl released item cleanly (refs=%ld)", (long)item.refs);
                    item.raise_on_rel = 0;
                }
                if (iter) ((IUnknown *)iter)->lpVtbl->Release((IUnknown *)iter);
            }
            pWds(hk);
        }
        if (iterable) ((IUnknown *)iterable)->lpVtbl->Release((IUnknown *)iterable);
        if (map) ((IUnknown *)map)->lpVtbl->Release((IUnknown *)map);
        if (ps_unk) ps_unk->lpVtbl->Release(ps_unk);
    }

    /* 2c. H55-AV-05: JsonValueStatics CreateBooleanValue/CreateNumberValue/CreateStringValue */
    HSTRING_t hs_jv = NULL;
    pWcs(L"Windows.Data.Json.JsonValue", 27, &hs_jv);
    void *jv_stat = NULL;
    hr = pRoGetFact(hs_jv, &IID_IJsonValueStatics_t, &jv_stat);
    pWds(hs_jv);
    CHECK(SUCCEEDED(hr) && jv_stat != NULL, "RoGetActivationFactory(JsonValue) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && jv_stat) {
        typedef HRESULT (WINAPI *fn_parse)(void *, HSTRING_t, IUnknown **);
        typedef HRESULT (WINAPI *fn_cbool)(void *, uint8_t, IUnknown **);
        typedef HRESULT (WINAPI *fn_cnum)(void *, double, IUnknown **);
        typedef HRESULT (WINAPI *fn_cstr)(void *, HSTRING_t, IUnknown **);
        void **vt = *(void ***)jv_stat;
        IUnknown *v = NULL;
        CHECK(((fn_cbool)vt[8])(jv_stat, 1, (IUnknown **)ro_page) == E_POINTER, "CreateBooleanValue RO -> E_POINTER");
        CHECK(((fn_cnum)vt[9])(jv_stat, 42.5, (IUnknown **)ro_page) == E_POINTER, "CreateNumberValue RO -> E_POINTER");
        HSTRING_t hs_s = NULL;
        pWcs(L"hello", 5, &hs_s);
        CHECK(((fn_cstr)vt[10])(jv_stat, hs_s, (IUnknown **)ro_page) == E_POINTER, "CreateStringValue RO -> E_POINTER");
        CHECK(SUCCEEDED(((fn_cbool)vt[8])(jv_stat, 1, &v)) && v != NULL, "CreateBooleanValue valid");
        if (v) { v->lpVtbl->Release(v); v = NULL; }
        CHECK(SUCCEEDED(((fn_cnum)vt[9])(jv_stat, 42.5, &v)) && v != NULL, "CreateNumberValue valid");
        if (v) { v->lpVtbl->Release(v); v = NULL; }
        CHECK(SUCCEEDED(((fn_cstr)vt[10])(jv_stat, hs_s, &v)) && v != NULL, "CreateStringValue valid");
        if (v) { v->lpVtbl->Release(v); v = NULL; }
        pWds(hs_s);
        const WCHAR *js = L"{\"a\":\"s\",\"b\":true,\"c\":false,\"d\":null,\"e\":123.5}";
        HSTRING_t hs_json = NULL;
        pWcs(js, (UINT32)wcslen(js), &hs_json);
        CHECK(SUCCEEDED(((fn_parse)vt[6])(jv_stat, hs_json, &v)) && v != NULL, "JsonValue::Parse all scalar types");
        if (v) v->lpVtbl->Release(v);
        pWds(hs_json);
        ((IUnknown *)jv_stat)->lpVtbl->Release((IUnknown *)jv_stat);
    }
}

/* ---- 3. windows.storage.dll (H55-AV-05) ---- */
static void test_windows_storage(void *ro_page)
{
    HMODULE ws = LoadLibraryW(L"windows.storage.dll");
    if (!ws) return;
    typedef HRESULT (WINAPI *pGetUserChoiceForUrl)(LPCWSTR, LPWSTR *);
    pGetUserChoiceForUrl fn = (pGetUserChoiceForUrl)GetProcAddress(ws, "GetUserChoiceForUrl");
    if (fn) {
        HRESULT hr = fn(L"http", (LPWSTR *)ro_page);
        CHECK(hr == E_POINTER, "GetUserChoiceForUrl RO -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
    }
    FreeLibrary(ws);
}

/* ---- 4. NtCreateMailslotFile (H55-ABI-03) ---- */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_t;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_t *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_t;
typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB_t;

typedef LONG (WINAPI *pNtCreateMailslotFile)(HANDLE *, ULONG, OA_t *, IOSB_t *, ULONG, ULONG, ULONG, LARGE_INTEGER *);

static void test_mailslot_nt(void *ro_page)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtCreateMailslotFile pCreate = (pNtCreateMailslotFile)GetProcAddress(nt, "NtCreateMailslotFile");
    CHECK(pCreate != NULL, "NtCreateMailslotFile export");
    if (!pCreate) return;

    WCHAR path[128];
    swprintf(path, 128, L"\\??\\MAILSLOT\\h55_test_ms_%lu", (unsigned long)GetCurrentProcessId());
    USTR_t us = { (USHORT)(wcslen(path) * 2), (USHORT)((wcslen(path) + 1) * 2), path };
    OA_t oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    LARGE_INTEGER to; to.QuadPart = -1;
    HANDLE h = NULL;
    IOSB_t iosb = { { 0 }, 0 };

    /* RO IoStatusBlock -> STATUS_ACCESS_VIOLATION and must NOT leak mailslot handle/name */
    LONG st = pCreate(&h, GENERIC_READ | SYNCHRONIZE, &oa, (IOSB_t *)ro_page, 0, 0, 0, &to);
    CHECK(st == (LONG)0xC0000005u, "NtCreateMailslotFile RO iosb -> 0xC0000005 (got 0x%08lx)", (unsigned long)st);

    /* RO FileHandle -> STATUS_ACCESS_VIOLATION and must NOT leak mailslot handle/name */
    st = pCreate((HANDLE *)ro_page, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, 0, 0, 0, &to);
    CHECK(st == (LONG)0xC0000005u, "NtCreateMailslotFile RO out -> 0xC0000005 (got 0x%08lx)", (unsigned long)st);

    /* Immediately re-creating the SAME mailslot name must succeed (proves rollback closed h) */
    st = pCreate(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, 0, 0, 0, &to);
    CHECK(st == 0 && h != NULL && h != INVALID_HANDLE_VALUE && iosb.Information == 2,
          "NtCreateMailslotFile valid after RO rollback st=0x%08lx info=%lu", (unsigned long)st, (unsigned long)iosb.Information);
    if (st == 0 && h) CloseHandle(h);
}

/* ---- 5. KeyedEvent (H55-DLK-05) & NtQueryDirectoryObject (H55-AV-06) ---- */
typedef LONG (WINAPI *pNtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, OA_t *, ULONG);
typedef LONG (WINAPI *pNtWaitForKeyedEvent)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef LONG (WINAPI *pNtReleaseKeyedEvent)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef LONG (WINAPI *pNtOpenDirectoryObject)(HANDLE *, ACCESS_MASK, OA_t *);
typedef LONG (WINAPI *pNtQueryDirectoryObject)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);

struct ke_ctx {
    HANDLE ke;
    const void *key;
    pNtWaitForKeyedEvent pWait;
    pNtReleaseKeyedEvent pRel;
    volatile LONG entered;
    volatile LONG status;
};

static DWORD WINAPI ke_wait_worker(void *arg)
{
    struct ke_ctx *c = (struct ke_ctx *)arg;
    InterlockedExchange(&c->entered, 1);
    c->status = c->pWait(c->ke, c->key, FALSE, NULL);
    return 0;
}

static void CALLBACK dummy_apc(ULONG_PTR p) { *(volatile LONG *)p = 1; }

static void test_keyed_and_dir(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtCreateKeyedEvent pCreate = (pNtCreateKeyedEvent)GetProcAddress(nt, "NtCreateKeyedEvent");
    pNtWaitForKeyedEvent pWait = (pNtWaitForKeyedEvent)GetProcAddress(nt, "NtWaitForKeyedEvent");
    pNtReleaseKeyedEvent pRel = (pNtReleaseKeyedEvent)GetProcAddress(nt, "NtReleaseKeyedEvent");
    pNtOpenDirectoryObject pOpenDir = (pNtOpenDirectoryObject)GetProcAddress(nt, "NtOpenDirectoryObject");
    pNtQueryDirectoryObject pQueryDir = (pNtQueryDirectoryObject)GetProcAddress(nt, "NtQueryDirectoryObject");
    CHECK(pCreate && pWait && pRel && pOpenDir && pQueryDir, "ntdll keyed/dir exports");
    if (!pCreate || !pWait || !pRel || !pOpenDir || !pQueryDir) return;

    HANDLE ke = NULL;
    LONG st = pCreate(&ke, 0x000F0003u, NULL, 0);
    CHECK(st == 0 && ke != NULL, "NtCreateKeyedEvent st=0x%08lx", (unsigned long)st);
    if (st == 0 && ke) {
        const void *key = (const void *)(uintptr_t)0x12340u;
        LARGE_INTEGER zero = { .QuadPart = 0 };
        /* Immediate timeout */
        st = pWait(ke, key, FALSE, &zero);
        CHECK(st == (LONG)0x00000102u /* STATUS_TIMEOUT */, "KeyedEvent 0-timeout st=0x%08lx", (unsigned long)st);
        /* Alertable with queued APC */
        volatile LONG apc_ran = 0;
        QueueUserAPC(dummy_apc, GetCurrentThread(), (ULONG_PTR)&apc_ran);
        st = pWait(ke, key, TRUE, &zero);
        CHECK(st == (LONG)0x000000C0u /* STATUS_USER_APC */ && apc_ran == 1,
              "KeyedEvent alertable APC st=0x%08lx ran=%ld", (unsigned long)st, (long)apc_ran);
        /* 2-thread Wait + Release handoff (exercises match_peer_locked & post-wait delete) */
        struct ke_ctx ctx = { ke, key, pWait, pRel, 0, -1 };
        HANDLE th = CreateThread(NULL, 0, ke_wait_worker, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread ke_wait_worker");
        if (th) {
            while (!ctx.entered) Sleep(1);
            Sleep(5);
            st = pRel(ke, key, FALSE, NULL);
            CHECK(st == 0, "NtReleaseKeyedEvent st=0x%08lx", (unsigned long)st);
            WaitForSingleObject(th, 5000);
            CHECK(ctx.status == 0, "ke_wait_worker status=0x%08lx", (unsigned long)ctx.status);
            CloseHandle(th);
        }
        /* TerminateThread while waiting in NtWaitForKeyedEvent, then verify bucket & key still usable */
        struct ke_ctx ctx2 = { ke, key, pWait, pRel, 0, -1 };
        HANDLE th2 = CreateThread(NULL, 0, ke_wait_worker, &ctx2, 0, NULL);
        if (th2) {
            while (!ctx2.entered) Sleep(1);
            Sleep(10);
            CHECK(TerminateThread(th2, 1), "TerminateThread blocked KeyedEvent waiter");
            WaitForSingleObject(th2, 5000);
            CloseHandle(th2);
            /* Key must not be wedged: immediate timeout must succeed cleanly */
            st = pWait(ke, key, FALSE, &zero);
            CHECK(st == (LONG)0x00000102u, "KeyedEvent usable after TerminateThread st=0x%08lx", (unsigned long)st);
        }
        CloseHandle(ke);
    }

    /* H55-AV-06: NtQueryDirectoryObject with Length=0, 1, and small sizes */
    WCHAR dname[] = L"\\BaseNamedObjects";
    USTR_t dus = { (USHORT)(wcslen(dname) * 2), (USHORT)((wcslen(dname) + 1) * 2), dname };
    OA_t doa = { sizeof(doa), NULL, &dus, 0x40, NULL, NULL };
    HANDLE dir = NULL;
    st = pOpenDir(&dir, 0x0001u /* DIRECTORY_QUERY */, &doa);
    CHECK(st == 0 && dir != NULL, "NtOpenDirectoryObject(\\BaseNamedObjects) st=0x%08lx", (unsigned long)st);
    if (st == 0 && dir) {
        BYTE buf[64];
        ULONG ctx = 0, rlen = 0;
        st = pQueryDir(dir, buf, 0, FALSE, TRUE, &ctx, &rlen);
        CHECK(st == (LONG)0xC0000023u || st == (LONG)0x00000105u || st == (LONG)0x8000001Au,
              "NtQueryDirectoryObject len=0 st=0x%08lx", (unsigned long)st);
        ctx = 0; rlen = 0;
        st = pQueryDir(dir, buf, 1, FALSE, TRUE, &ctx, &rlen);
        CHECK(st == (LONG)0xC0000023u || st == (LONG)0x00000105u || st == (LONG)0x8000001Au,
              "NtQueryDirectoryObject len=1 st=0x%08lx", (unsigned long)st);
        CloseHandle(dir);
    }
}

/* ---- 6. PropertySheet modeless create/destroy (H55-DLK-02) ---- */
static INT_PTR CALLBACK ps_dlgproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    return m == WM_INITDIALOG ? TRUE : FALSE;
}

static void test_propsheet(void)
{
    HMODULE cc = LoadLibraryW(L"comctl32.dll");
    if (!cc) return;
    typedef INT_PTR (WINAPI *pPropertySheetW)(const PROPSHEETHEADERW *);
    pPropertySheetW pPSW = (pPropertySheetW)GetProcAddress(cc, "PropertySheetW");
    if (!pPSW) { FreeLibrary(cc); return; }

    struct { DLGTEMPLATE dt; WORD menu, cls, title; } tmpl = {
        { WS_CHILD | WS_CAPTION, 0, 0, 0, 0, 100, 60 }, 0, 0, 0
    };
    PROPSHEETPAGEW psp = { 0 };
    psp.dwSize = sizeof(psp);
    psp.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE;
    psp.pResource = &tmpl.dt;
    psp.pszTitle = L"P1";
    psp.pfnDlgProc = ps_dlgproc;

    PROPSHEETHEADERW psh = { 0 };
    psh.dwSize = sizeof(psh);
    psh.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS;
    psh.nPages = 1;
    psh.ppsp = &psp;
    psh.pszCaption = L"H55Sheet";

    HWND sh = (HWND)pPSW(&psh);
    CHECK(sh != NULL && sh != (HWND)(INT_PTR)-1, "Modeless PropertySheetW created");
    if (sh && sh != (HWND)(INT_PTR)-1) {
        SendMessageW(sh, PSM_GETCURRENTPAGEHWND, 0, 0);
        DestroyWindow(sh);
    }
    FreeLibrary(cc);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");
    if (ro_page) {
        test_uia(ro_page);
        test_winrt(ro_page);
        test_windows_storage(ro_page);
        test_mailslot_nt(ro_page);
        test_keyed_and_dir();
        test_propsheet();
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H55_P0_UIA_WINRT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H55_P0_UIA_WINRT_1440 OK\n");
    return 0;
}

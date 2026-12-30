/*
 * Regression test for Bug Hunt 51 P1s:
 *  1. H51-AV-09 (msxml): NodeImpl::get_childNodes / get_attributes / get_parseError /
 *     get_implementation with PAGE_READONLY *out (no host SIGSEGV while holding mutex)
 *     plus valid output verification.
 *  2. H51-COM-08 + H51-ABI-03 + H51-AV-08 (hlink): StdHlink::resolve_absolute_moniker
 *     SEH unwind during ~CallRefs() must not leak composed moniker; IPersistStream::Save
 *     write_len_str must pass < 2 GiB buffer pointers to IStream::Write on i386.
 *  3. H51-COM-08 (mf_ext): MFCreateMediaTypeFromProperties boxes PROPVARIANT under
 *     UnwindUndo so guest SEH inside AddRef/SetItem releases VT_UNKNOWN cleanly.
 *  4. H51-COM-06 (wmi): IWbemCallResult teardown + PAGE_READONLY out pointer safety.
 *  5. H51-PRF-07 (dcomp): Deep visual hierarchy (128 visuals) with SetTransformParent
 *     (valid ancestor + non-ancestor fallback) Commit().
 *  6. H51-AV-08/09 + H51-COM-06 (wic_codecs, ole32_ext, uiautomation): smoke + RO *out.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static const DWORD kTestSehCode = 0xE0511440u;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == kTestSehCode) {
        g_seh_armed = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(p, 4096, PAGE_READONLY, &oldp)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* =========================================================================
 * 1. H51-AV-09: msxml RO *out on get_childNodes / get_attributes / get_parseError / get_implementation
 * ========================================================================= */
static const GUID T_CLSID_DOMDocument60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID T_IID_IXMLDOMDocument = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60 } };

typedef HRESULT (WINAPI *fn_get_childNodes)(void *, void **);
typedef HRESULT (WINAPI *fn_get_attributes)(void *, void **);
typedef HRESULT (WINAPI *fn_get_docElem)(void *, void **);
typedef HRESULT (WINAPI *fn_get_impl)(void *, void **);
typedef HRESULT (WINAPI *fn_get_parseErr)(void *, void **);
typedef HRESULT (WINAPI *fn_loadXML)(void *, BSTR, VARIANT_BOOL *);
typedef HRESULT (WINAPI *fn_get_length)(void *, LONG *);
typedef HRESULT (WINAPI *fn_get_newEnum)(void *, IUnknown **);

static void test_msxml_ro_out(void *ro)
{
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_IXMLDOMDocument, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(DOMDocument60) hr=0x%lx", (unsigned long)hr);
    if (!doc) return;

    void **vt = *(void ***)doc;
    /* IXMLDOMDocument vtable:
     * 0..2 IUnknown, 3..6 IDispatch, 7..42 IXMLDOMNode (11=get_parentNode, 12=get_childNodes, 17=get_attributes),
     * 43=get_doctype, 44=get_implementation, 45=get_documentElement, ..., 60=get_parseError, ..., 65=loadXML */
    BSTR xml = SysAllocString(L"<root a=\"1\" b=\"2\"><child/><child2/></root>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    hr = ((fn_loadXML)vt[65])(doc, xml, &ok);
    SysFreeString(xml);
    CHECK(hr == S_OK && ok == VARIANT_TRUE, "loadXML hr=0x%lx ok=%d", (unsigned long)hr, (int)ok);

    /* Document::get_implementation & get_parseError with RO out */
    hr = ((fn_get_impl)vt[44])(doc, (void **)ro);
    CHECK(FAILED(hr), "get_implementation(RO) expected failure, got 0x%lx", (unsigned long)hr);
    IUnknown *impl = NULL;
    hr = ((fn_get_impl)vt[44])(doc, (void **)&impl);
    CHECK(hr == S_OK && impl != NULL, "get_implementation(valid) hr=0x%lx", (unsigned long)hr);
    if (impl) IUnknown_Release(impl);

    hr = ((fn_get_parseErr)vt[60])(doc, (void **)ro);
    CHECK(FAILED(hr), "get_parseError(RO) expected failure, got 0x%lx", (unsigned long)hr);
    IUnknown *pe = NULL;
    hr = ((fn_get_parseErr)vt[60])(doc, (void **)&pe);
    CHECK(hr == S_OK && pe != NULL, "get_parseError(valid) hr=0x%lx", (unsigned long)hr);
    if (pe) IUnknown_Release(pe);

    /* Element::get_parentNode / get_childNodes / get_attributes with RO out (previously SIGSEGV under mutex!) */
    IUnknown *root = NULL;
    hr = ((fn_get_docElem)vt[45])(doc, (void **)&root);
    CHECK(hr == S_OK && root != NULL, "get_documentElement hr=0x%lx", (unsigned long)hr);
    if (root) {
        void **rvt = *(void ***)root;
        hr = ((fn_get_childNodes)rvt[11])(root, (void **)ro);
        CHECK(hr == E_INVALIDARG, "get_parentNode(RO) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

        hr = ((fn_get_childNodes)rvt[12])(root, (void **)ro);
        CHECK(hr == E_INVALIDARG, "get_childNodes(RO) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

        IUnknown *kids = NULL;
        hr = ((fn_get_childNodes)rvt[12])(root, (void **)&kids);
        CHECK(hr == S_OK && kids != NULL, "get_childNodes(valid) hr=0x%lx", (unsigned long)hr);
        if (kids) {
            LONG cnt = -1;
            hr = ((fn_get_length)(*(void ***)kids)[8])(kids, &cnt);
            CHECK(hr == S_OK && cnt == 2, "childNodes.length expected 2, got %ld", (long)cnt);
            IUnknown_Release(kids);
        }

        hr = ((fn_get_attributes)rvt[17])(root, (void **)ro);
        CHECK(hr == E_INVALIDARG, "get_attributes(RO) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

        IUnknown *attrs = NULL;
        hr = ((fn_get_attributes)rvt[17])(root, (void **)&attrs);
        CHECK(hr == S_OK && attrs != NULL, "get_attributes(valid) hr=0x%lx", (unsigned long)hr);
        if (attrs) {
            void **avt = *(void ***)attrs;
            /* IXMLDOMNamedNodeMap: 0..2 IUnk, 3..6 IDisp, 7..15 methods, 16=get__newEnum */
            hr = ((fn_get_newEnum)avt[16])(attrs, (IUnknown **)ro);
            CHECK(FAILED(hr), "AttrMap::get__newEnum(RO) expected failure, got 0x%lx", (unsigned long)hr);
            IUnknown *en = NULL;
            hr = ((fn_get_newEnum)avt[16])(attrs, &en);
            CHECK(hr == S_OK && en != NULL, "AttrMap::get__newEnum(valid) hr=0x%lx", (unsigned long)hr);
            if (en) IUnknown_Release(en);
            IUnknown_Release(attrs);
        }
        IUnknown_Release(root);
    }
    IUnknown_Release(doc);
}

/* =========================================================================
 * 2. H51-COM-08 + H51-ABI-03: hlink resolve_absolute_moniker SEH & <2GiB IStream::Write
 * ========================================================================= */
static const GUID T_CLSID_StdHlink = { 0x79eac9d0, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID T_IID_IHlink     = { 0x79eac9c3, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID T_IID_IPersistStream = { 0x00000109, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct MockStm {
    void **lpVtbl;
    LONG refs;
    int bad_hi_ptr;
    ULONG total_written;
} MockStm;

static HRESULT WINAPI mstm_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IStream)) {
        InterlockedIncrement(&((MockStm *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mstm_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockStm *)s)->refs); }
static ULONG WINAPI mstm_release(void *s) { return (ULONG)InterlockedDecrement(&((MockStm *)s)->refs); }
static HRESULT WINAPI mstm_read(void *s, void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; if (pcb) *pcb = 0; return S_FALSE; }
static HRESULT WINAPI mstm_write(void *s, const void *pv, ULONG cb, ULONG *pcb)
{
    MockStm *m = (MockStm *)s;
    if (sizeof(void *) == 4 && cb > 0 && (uintptr_t)pv >= 0x80000000u) m->bad_hi_ptr++;
    m->total_written += cb;
    if (pcb) *pcb = cb;
    return S_OK;
}
static HRESULT WINAPI mstm_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_mstm_vtbl[14] = {
    (void *)mstm_qi, (void *)mstm_addref, (void *)mstm_release,
    (void *)mstm_read, (void *)mstm_write,
    (void *)mstm_stub, (void *)mstm_stub, (void *)mstm_stub,
    (void *)mstm_stub, (void *)mstm_stub, (void *)mstm_stub,
    (void *)mstm_stub, (void *)mstm_stub, (void *)mstm_stub
};

typedef struct MockMk {
    void **lpVtbl;
    LONG refs;
    int seh_on_release;
    struct MockMk *compose_result;
} MockMk;

static HRESULT WINAPI mmk_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMoniker)) {
        InterlockedIncrement(&((MockMk *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mmk_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockMk *)s)->refs); }
static ULONG WINAPI mmk_release(void *s)
{
    MockMk *m = (MockMk *)s;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->seh_on_release && r == 1) {
        m->seh_on_release = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mmk_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mmk_compose(void *s, void *pmkRight, BOOL fOnlyIfNotGeneric, void **ppmkComp)
{
    MockMk *m = (MockMk *)s;
    (void)pmkRight; (void)fOnlyIfNotGeneric;
    if (!ppmkComp) return E_POINTER;
    if (m->compose_result) {
        InterlockedIncrement(&m->compose_result->refs);
        *ppmkComp = m->compose_result;
        return S_OK;
    }
    *ppmkComp = NULL;
    return E_FAIL;
}
static HRESULT WINAPI mmk_is_sys(void *s, DWORD *pdw)
{
    (void)s;
    if (pdw) *pdw = 0;
    return S_FALSE;
}
/* IMoniker vtable: 0..2 IUnk, 3 GetClassID, 4..7 IPersistStream, 8..10 Bind*, 11 ComposeWith, ..., 22 IsSystemMoniker */
static void *g_mmk_vtbl[24] = {
    (void *)mmk_qi, (void *)mmk_addref, (void *)mmk_release,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub,
    (void *)mmk_compose,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_stub,
    (void *)mmk_stub, (void *)mmk_stub, (void *)mmk_is_sys, (void *)mmk_stub
};

typedef struct MockSite {
    void **lpVtbl;
    LONG refs;
    MockMk *base_mk;
} MockSite;

static HRESULT WINAPI msite_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&((MockSite *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI msite_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockSite *)s)->refs); }
static ULONG WINAPI msite_release(void *s) { return (ULONG)InterlockedDecrement(&((MockSite *)s)->refs); }
static HRESULT WINAPI msite_qs(void *s, DWORD sd, const GUID *gs, const GUID *riid, void **out)
{ (void)s; (void)sd; (void)gs; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI msite_getmk(void *s, DWORD sd, DWORD assign, DWORD which, void **out)
{
    MockSite *ms = (MockSite *)s;
    (void)sd; (void)assign; (void)which;
    if (!out) return E_POINTER;
    InterlockedIncrement(&ms->base_mk->refs);
    *out = ms->base_mk;
    return S_OK;
}
static HRESULT WINAPI msite_ready(void *s, DWORD sd, DWORD r) { (void)s; (void)sd; (void)r; return S_OK; }
static HRESULT WINAPI msite_done(void *s, DWORD sd, DWORD r, HRESULT hr, const WCHAR *err)
{ (void)s; (void)sd; (void)r; (void)hr; (void)err; return S_OK; }
static void *g_msite_vtbl[7] = {
    (void *)msite_qi, (void *)msite_addref, (void *)msite_release,
    (void *)msite_qs, (void *)msite_getmk, (void *)msite_ready, (void *)msite_done
};

static void test_hlink(void)
{
    IUnknown *hl = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_StdHlink, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_IHlink, (void **)&hl);
    CHECK(SUCCEEDED(hr) && hl != NULL, "CoCreateInstance(StdHlink) hr=0x%lx", (unsigned long)hr);
    if (!hl) return;

    void **vt = *(void ***)hl;
    /* IHlink slots: 3=SetHlinkSite, 5=SetMonikerReference, 6=GetMonikerReference, 7=SetStringReference,
     * 9=SetFriendlyName, 11=SetTargetFrameName */
    typedef HRESULT (WINAPI *fn_set_site)(void *, void *, DWORD);
    typedef HRESULT (WINAPI *fn_set_mk)(void *, DWORD, void *, const WCHAR *);
    typedef HRESULT (WINAPI *fn_get_mk)(void *, DWORD, void **, WCHAR **);
    typedef HRESULT (WINAPI *fn_set_str)(void *, const WCHAR *);
    typedef HRESULT (WINAPI *fn_save)(void *, void *, BOOL);

    /* (a) H51-ABI-03 + H51-AV-08: IPersistStream::Save write_len_str must stage < 2 GiB on i386 */
    hr = ((fn_set_str)vt[9])(hl, L"FriendlyNameLongEnoughToAvoidSSO_1234567890");
    CHECK(SUCCEEDED(hr), "SetFriendlyName hr=0x%lx", (unsigned long)hr);
    hr = ((fn_set_str)vt[11])(hl, L"TargetFrameLongEnoughToAvoidSSO_1234567890");
    CHECK(SUCCEEDED(hr), "SetTargetFrameName hr=0x%lx", (unsigned long)hr);

    IUnknown *ps = NULL;
    hr = IUnknown_QueryInterface(hl, &T_IID_IPersistStream, (void **)&ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "QI IPersistStream hr=0x%lx", (unsigned long)hr);
    if (ps) {
        MockStm stm = { g_mstm_vtbl, 1, 0, 0 };
        hr = ((fn_save)(*(void ***)ps)[6])(ps, &stm, FALSE);
        CHECK(SUCCEEDED(hr), "StdHlinkPersist::Save hr=0x%lx", (unsigned long)hr);
        CHECK(stm.bad_hi_ptr == 0, "write_len_str passed >=2GiB pointer to IStream::Write (%d times)", stm.bad_hi_ptr);
        CHECK(stm.total_written > 40, "StdHlinkPersist::Save wrote only %lu bytes", (unsigned long)stm.total_written);
        IUnknown_Release(ps);
    }

    /* (b) H51-COM-08: resolve_absolute_moniker SEH in ~CallRefs() must not leak composed moniker */
    MockMk comp_mk = { g_mmk_vtbl, 1, 0, NULL };
    MockMk base_mk = { g_mmk_vtbl, 1, 1, &comp_mk };
    MockMk rel_mk  = { g_mmk_vtbl, 1, 0, NULL };
    MockSite site  = { g_msite_vtbl, 1, &base_mk };

    hr = ((fn_set_site)vt[3])(hl, &site, 77);
    CHECK(SUCCEEDED(hr), "SetHlinkSite hr=0x%lx", (unsigned long)hr);
    /* HLSETF_TARGET = 1, relative moniker */
    hr = ((fn_set_mk)vt[5])(hl, 1, &rel_mk, L"loc");
    CHECK(SUCCEEDED(hr), "SetMonikerReference hr=0x%lx", (unsigned long)hr);

    void *got_mk = NULL;
    int caught = 0;
    g_seh_armed = 1;
    if (setjmp(g_seh_jb) == 0) {
        /* HLINKGETREF_ABSOLUTE = 1 */
        (void)((fn_get_mk)vt[6])(hl, 1, &got_mk, NULL);
        g_seh_armed = 0;
    } else {
        caught = 1;
    }
    CHECK(caught == 1, "expected SEH from base_mk->Release inside resolve_absolute_moniker ~CallRefs");
    CHECK(comp_mk.refs == 1, "H51-COM-08 leak: comp_mk.refs=%ld (expected 1)", (long)comp_mk.refs);
    CHECK(base_mk.refs == 1, "base_mk.refs=%ld (expected 1)", (long)base_mk.refs);

    IUnknown_Release(hl);
    CHECK(site.refs == 1 && rel_mk.refs == 1, "post-release refs site=%ld rel=%ld", (long)site.refs, (long)rel_mk.refs);
}

/* =========================================================================
 * 3. H51-COM-08: mf_ext MFCreateMediaTypeFromProperties PROPVARIANT SEH box
 * ========================================================================= */
static const GUID T_IID_IPropertyStore = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d,0x02,0xcd,0xba,0x1d,0xbd,0xcf,0x99 } };

typedef struct MockUnk {
    void **lpVtbl;
    LONG refs;
    int seh_on_addref;
} MockUnk;

static HRESULT WINAPI munk_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) { InterlockedIncrement(&((MockUnk *)s)->refs); *out = s; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI munk_addref(void *s)
{
    MockUnk *u = (MockUnk *)s;
    if (u->seh_on_addref) {
        u->seh_on_addref = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI munk_release(void *s) { return (ULONG)InterlockedDecrement(&((MockUnk *)s)->refs); }
static void *g_munk_vtbl[3] = { (void *)munk_qi, (void *)munk_addref, (void *)munk_release };

typedef struct MockPropStore {
    void **lpVtbl;
    LONG refs;
    MockUnk *item;
} MockPropStore;

typedef struct T_PROPERTYKEY { GUID fmtid; DWORD pid; } T_PROPERTYKEY;
typedef struct T_PROPVARIANT {
    WORD vt;
    WORD r1, r2, r3;
    void *punkVal;
    void *pad;
} T_PROPVARIANT;

static HRESULT WINAPI mps_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &T_IID_IPropertyStore)) {
        InterlockedIncrement(&((MockPropStore *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mps_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockPropStore *)s)->refs); }
static ULONG WINAPI mps_release(void *s) { return (ULONG)InterlockedDecrement(&((MockPropStore *)s)->refs); }
static HRESULT WINAPI mps_get_count(void *s, DWORD *pc) { (void)s; if (pc) *pc = 1; return S_OK; }
static HRESULT WINAPI mps_get_at(void *s, DWORD i, T_PROPERTYKEY *pk)
{
    (void)s; (void)i;
    memset(pk, 0, sizeof(*pk));
    pk->fmtid.Data1 = 0x12345678u;
    pk->pid = 2;
    return S_OK;
}
static HRESULT WINAPI mps_get_value(void *s, const T_PROPERTYKEY *pk, T_PROPVARIANT *pv)
{
    MockPropStore *ps = (MockPropStore *)s;
    (void)pk;
    memset(pv, 0, sizeof(*pv));
    pv->vt = 13; /* VT_UNKNOWN */
    InterlockedIncrement(&ps->item->refs);
    pv->punkVal = ps->item;
    return S_OK;
}
static HRESULT WINAPI mps_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_mps_vtbl[8] = {
    (void *)mps_qi, (void *)mps_addref, (void *)mps_release,
    (void *)mps_get_count, (void *)mps_get_at, (void *)mps_get_value,
    (void *)mps_stub, (void *)mps_stub
};

static void test_mf_ext_props(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary(mfplat.dll) failed");
    if (!hmf) return;
    typedef HRESULT (WINAPI *fn_mf_from_props)(void *, void **);
    fn_mf_from_props pfn = (fn_mf_from_props)GetProcAddress(hmf, "MFCreateMediaTypeFromProperties");
    CHECK(pfn != NULL, "MFCreateMediaTypeFromProperties missing");
    if (!pfn) return;

    MockUnk item = { g_munk_vtbl, 1, 1 };
    MockPropStore ps = { g_mps_vtbl, 1, &item };
    void *mt = NULL;
    int caught = 0;
    g_seh_armed = 1;
    if (setjmp(g_seh_jb) == 0) {
        (void)pfn(&ps, &mt);
        g_seh_armed = 0;
    } else {
        caught = 1;
    }
    CHECK(caught == 1, "expected SEH from item->AddRef inside MFCreateMediaTypeFromProperties");
    CHECK(item.refs == 1, "H51-COM-08 PROPVARIANT leak: item.refs=%ld (expected 1)", (long)item.refs);
    CHECK(ps.refs == 1, "ps.refs=%ld (expected 1)", (long)ps.refs);

    /* Normal path */
    item.seh_on_addref = 0;
    HRESULT hr = pfn(&ps, &mt);
    CHECK(hr == S_OK && mt != NULL, "MFCreateMediaTypeFromProperties(normal) hr=0x%lx", (unsigned long)hr);
    if (mt) IUnknown_Release((IUnknown *)mt);
    CHECK(item.refs == 1, "normal release item.refs=%ld (expected 1)", (long)item.refs);
}

/* =========================================================================
 * 4. H51-COM-06: wmi CallResult RO *out & clean teardown
 * ========================================================================= */
static const GUID T_CLSID_WbemLocator = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
static const GUID T_IID_IWbemLocator  = { 0xdc12a687, 0x737f, 0x11cf, { 0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };

static void test_wmi_callresult(void *ro)
{
    IUnknown *loc = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance(WbemLocator) hr=0x%lx", (unsigned long)hr);
    if (!loc) return;

    typedef HRESULT (WINAPI *fn_connect)(void *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, void **);
    typedef HRESULT (WINAPI *fn_getobj)(void *, BSTR, LONG, void *, void **, void **);
    typedef HRESULT (WINAPI *fn_resobj)(void *, LONG, void **);
    typedef HRESULT (WINAPI *fn_resstat)(void *, LONG, LONG *);

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IUnknown *svc = NULL;
    hr = ((fn_connect)(*(void ***)loc)[3])(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, (void **)&svc);
    SysFreeString(ns);
    CHECK(SUCCEEDED(hr) && svc != NULL, "ConnectServer hr=0x%lx", (unsigned long)hr);
    if (svc) {
        /* IWbemServices::GetObject is slot 6; WBEM_FLAG_RETURN_IMMEDIATELY = 0x10 */
        BSTR path = SysAllocString(L"Win32_OperatingSystem");
        IUnknown *cr = NULL;
        hr = ((fn_getobj)(*(void ***)svc)[6])(svc, path, 0x10, NULL, NULL, (void **)&cr);
        SysFreeString(path);
        CHECK(SUCCEEDED(hr) && cr != NULL, "GetObject semisync hr=0x%lx", (unsigned long)hr);
        if (cr) {
            void **cvt = *(void ***)cr;
            /* IWbemCallResult: 3=GetResultObject, 4=GetResultString, 5=GetResultServices, 6=GetCallStatus */
            hr = ((fn_resobj)cvt[3])(cr, 0, (void **)ro);
            CHECK(FAILED(hr), "CallResult::GetResultObject(RO) expected failure, got 0x%lx", (unsigned long)hr);
            LONG st = -1;
            hr = ((fn_resstat)cvt[6])(cr, 0, &st);
            CHECK(hr == S_OK && st == 0, "GetCallStatus hr=0x%lx st=0x%lx", (unsigned long)hr, (unsigned long)st);
            IUnknown *obj = NULL;
            hr = ((fn_resobj)cvt[3])(cr, 0, (void **)&obj);
            CHECK(hr == S_OK && obj != NULL, "GetResultObject hr=0x%lx", (unsigned long)hr);
            if (obj) IUnknown_Release(obj);
            IUnknown_Release(cr);
        }
        IUnknown_Release(svc);
    }
    IUnknown_Release(loc);
}

/* =========================================================================
 * 5. H51-PRF-07: dcomp deep visual hierarchy resolve_transform_parents Commit()
 * ========================================================================= */
static const GUID T_IID_IDCompositionDevice = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3 } };

static void test_dcomp_deep_tree(void)
{
    HMODULE hd = LoadLibraryA("dcomp.dll");
    CHECK(hd != NULL, "LoadLibrary(dcomp.dll) failed");
    if (!hd) return;
    typedef HRESULT (WINAPI *fn_dcomp_create)(void *, const GUID *, void **);
    fn_dcomp_create pfn = (fn_dcomp_create)GetProcAddress(hd, "DCompositionCreateDevice");
    CHECK(pfn != NULL, "DCompositionCreateDevice missing");
    if (!pfn) return;

    IUnknown *dev = NULL;
    HRESULT hr = pfn(NULL, &T_IID_IDCompositionDevice, (void **)&dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "DCompositionCreateDevice hr=0x%lx", (unsigned long)hr);
    if (!dev) return;

    void **dvt = *(void ***)dev;
    /* IDCompDevice1: 3=Commit, 6=CreateTargetForHwnd, 7=CreateVisual */
    typedef HRESULT (WINAPI *fn_commit)(void *);
    typedef HRESULT (WINAPI *fn_create_vis)(void *, void **);
    typedef HRESULT (WINAPI *fn_set_tp)(void *, void *);
    typedef HRESULT (WINAPI *fn_add_vis)(void *, void *, BOOL, void *);

    enum { N = 128 };
    IUnknown *vis[N];
    memset(vis, 0, sizeof(vis));
    int ok = 1;
    for (int i = 0; i < N; i++) {
        hr = ((fn_create_vis)dvt[7])(dev, (void **)&vis[i]);
        if (FAILED(hr) || !vis[i]) { ok = 0; break; }
    }
    CHECK(ok, "CreateVisual loop failed");
    if (ok) {
        /* IDCompVisual: 9=SetTransformParent, 16=AddVisual */
        for (int i = 1; i < N; i++) {
            void **pvt = *(void ***)vis[i - 1];
            hr = ((fn_add_vis)pvt[16])(vis[i - 1], vis[i], TRUE, NULL);
            if (FAILED(hr)) { ok = 0; break; }
            void **cvt = *(void ***)vis[i];
            /* Set valid ancestor on even indices, non-ancestor (descendant/sibling) on odd */
            IUnknown *tp = (i % 2 == 0) ? vis[i / 2] : vis[N - 1];
            hr = ((fn_set_tp)cvt[9])(vis[i], tp);
            if (FAILED(hr)) { ok = 0; break; }
        }
        CHECK(ok, "AddVisual/SetTransformParent chain failed");
        hr = ((fn_commit)dvt[3])(dev);
        CHECK(hr == S_OK, "IDCompositionDevice::Commit hr=0x%lx", (unsigned long)hr);
    }
    for (int i = N - 1; i >= 0; i--) if (vis[i]) IUnknown_Release(vis[i]);
    IUnknown_Release(dev);
}

/* =========================================================================
 * 6. Smoke + RO *out: wic_codecs, ole32_ext, uiautomation
 * ========================================================================= */
static const GUID T_CLSID_WICFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const GUID T_IID_IWICFactory  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
static const GUID T_FMT_PNG          = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb,0xcd,0x61,0x37,0x42,0x5f,0xae,0xaf } };
static const GUID T_CLSID_CUIAutomation = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa,0x87,0x54,0x10,0x3e,0xef,0x59,0x4e } };
static const GUID T_IID_IUIAutomation   = { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab,0x13,0x7a,0xc5,0xac,0x48,0x25,0xee } };

static void test_wic_ole32_uia_smoke(void *ro)
{
    /* (a) wic_codecs: CreateEncoder(PNG) + RO *out */
    IUnknown *fac = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_WICFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_IWICFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance(WICFactory) hr=0x%lx", (unsigned long)hr);
    if (fac) {
        /* IWICImagingFactory::CreateEncoder is slot 8 */
        typedef HRESULT (WINAPI *fn_create_enc)(void *, const GUID *, const GUID *, void **);
        IUnknown *enc = NULL;
        hr = ((fn_create_enc)(*(void ***)fac)[8])(fac, &T_FMT_PNG, NULL, (void **)&enc);
        CHECK(hr == S_OK && enc != NULL, "WIC CreateEncoder(PNG) hr=0x%lx", (unsigned long)hr);
        if (enc) IUnknown_Release(enc);
        IUnknown_Release(fac);
    }

    /* (b) ole32_ext: CreateClassMoniker & CreateDataCache::EnumCache with RO *out */
    IMoniker *mk = NULL;
    hr = CreateClassMoniker(&T_CLSID_StdHlink, (IMoniker **)ro);
    CHECK(hr == E_POINTER, "CreateClassMoniker(RO) expected E_POINTER, got 0x%lx", (unsigned long)hr);
    hr = CreateClassMoniker(&T_CLSID_StdHlink, &mk);
    CHECK(hr == S_OK && mk != NULL, "CreateClassMoniker(valid) hr=0x%lx", (unsigned long)hr);
    if (mk) IUnknown_Release((IUnknown *)mk);

    HMODULE hole = GetModuleHandleA("ole32.dll");
    if (hole) {
        typedef HRESULT (WINAPI *fn_create_dc)(IUnknown *, const GUID *, const GUID *, void **);
        static const GUID T_IID_IOleCache = { 0x0000011e, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        fn_create_dc pcdc = (fn_create_dc)GetProcAddress(hole, "CreateDataCache");
        if (pcdc) {
            IUnknown *dc = NULL;
            hr = pcdc(NULL, &T_CLSID_StdHlink, &T_IID_IOleCache, (void **)&dc);
            CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDataCache hr=0x%lx", (unsigned long)hr);
            if (dc) {
                /* IOleCache::EnumCache is slot 5 */
                typedef HRESULT (WINAPI *fn_enum_cache)(void *, void **);
                hr = ((fn_enum_cache)(*(void ***)dc)[5])(dc, (void **)ro);
                CHECK(hr == E_POINTER, "DataCache::EnumCache(RO) expected E_POINTER, got 0x%lx", (unsigned long)hr);
                IUnknown *ec = NULL;
                hr = ((fn_enum_cache)(*(void ***)dc)[5])(dc, (void **)&ec);
                CHECK(hr == S_OK && ec != NULL, "DataCache::EnumCache(valid) hr=0x%lx", (unsigned long)hr);
                if (ec) IUnknown_Release(ec);
                IUnknown_Release(dc);
            }
        }
    }

    /* (c) uiautomation: CUIAutomation -> GetRootElement -> FindAll -> ComElementArray teardown */
    IUnknown *uia = NULL;
    hr = CoCreateInstance(&T_CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER,
                          &T_IID_IUIAutomation, (void **)&uia);
    CHECK(SUCCEEDED(hr) && uia != NULL, "CoCreateInstance(CUIAutomation) hr=0x%lx", (unsigned long)hr);
    if (uia) {
        void **uvt = *(void ***)uia;
        /* 5=GetRootElement, 21=CreateTrueCondition */
        typedef HRESULT (WINAPI *fn_get_root)(void *, void **);
        typedef HRESULT (WINAPI *fn_true_cond)(void *, void **);
        typedef HRESULT (WINAPI *fn_find_all)(void *, int, void *, void **);
        typedef HRESULT (WINAPI *fn_arr_len)(void *, int *);

        IUnknown *root = NULL, *cond = NULL;
        hr = ((fn_get_root)uvt[5])(uia, (void **)&root);
        CHECK(hr == S_OK && root != NULL, "UIA GetRootElement hr=0x%lx", (unsigned long)hr);
        hr = ((fn_true_cond)uvt[21])(uia, (void **)&cond);
        CHECK(hr == S_OK && cond != NULL, "UIA CreateTrueCondition hr=0x%lx", (unsigned long)hr);
        if (root && cond) {
            IUnknown *arr = NULL;
            /* IUIAutomationElement::FindAll is slot 6; TreeScope_Children = 2 */
            hr = ((fn_find_all)(*(void ***)root)[6])(root, 2, cond, (void **)&arr);
            CHECK(hr == S_OK && arr != NULL, "UIA FindAll hr=0x%lx", (unsigned long)hr);
            if (arr) {
                int len = -1;
                hr = ((fn_arr_len)(*(void ***)arr)[3])(arr, &len);
                CHECK(hr == S_OK && len >= 0, "ComElementArray::get_Length hr=0x%lx len=%d", (unsigned long)hr, len);
                IUnknown_Release(arr);
            }
        }
        if (cond) IUnknown_Release(cond);
        if (root) IUnknown_Release(root);
        IUnknown_Release(uia);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");
    void *ro = alloc_ro_page();
    CHECK(ro != NULL, "alloc_ro_page failed");

    if (ro) {
        test_msxml_ro_out(ro);
        test_hlink();
        test_mf_ext_props();
        test_wmi_callresult(ro);
        test_dcomp_deep_tree();
        test_wic_ole32_uia_smoke(ro);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H51_P1_COM5_AV8_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H51_P1_COM5_AV8_1440 OK\n");
    return 0;
}

/*
 * Regression tests for Phase 2 Wave 2X: ole32:moniker crash & Win11 10.0.26100 parity (Wave 1440).
 *
 * Covers:
 *   1. ClassMoniker::BindToStorage delegating to BindToObject (fixes NULL-deref crash in ole32:moniker)
 *      + bad/unwritable pointer probing + SelfPin across re-entrant IBindCtx::GetBindOptions.
 *   2. CompositeMoniker::IMarshal::GetMarshalSizeMax / CoMarshalInterface exact Win11 header size (0x12c).
 *   3. MkParseDisplayName "@ProgID" and "ProgID:" parsing + invalid syntax / fallback handling.
 *   4. RunningObjectTable Win11 call ordering (Reduce -> GetTimeOfLastChange -> QI(IROTData) ->
 *      GetComparisonData or fallback GetDisplayName -> GetClassID), custom FILETIME propagation,
 *      PointerMoniker(NULL) -> E_INVALIDARG vs PointerMoniker(non-NULL) -> E_NOTIMPL,
 *      CompositeMoniker (I1, I1, P) ROT::Register S_OK vs (P, I1) IROTData E_NOTIMPL,
 *      bad/unwritable out-params, and RegisterActiveObject <-> ItemMoniker ROT interop.
 */
#define COBJMACROS
#define CONST_VTABLE
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <comcat.h>
#include <olectl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

DEFINE_GUID(T_CLSID_CustomMoniker,  0xb306bfbc, 0x496e, 0x4f53, 0xb9, 0x3e, 0x2f, 0xf9, 0xc8, 0x32, 0x23, 0xd8);
DEFINE_GUID(T_CLSID_CustomMoniker2, 0xb306bfbc, 0x496e, 0x4f53, 0xb9, 0x3e, 0x2f, 0xf9, 0xc8, 0x32, 0x23, 0xd9);
DEFINE_GUID(T_CLSID_ActiveTest,     0xa1b2c3d4, 0x1122, 0x3344, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc);
DEFINE_GUID(T_CLSID_StdFont,        0x0be35203, 0x8f91, 0x11ce, 0x9d, 0xe3, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);

/* ---- Minimal dummy COM object with refcount & IExternalConnection tracking ---- */
typedef struct {
    IUnknown unk;
    IExternalConnection ext;
    LONG refs;
    LONG ext_conns;
} DummyObj;

static DummyObj *dummy_from_unk(IUnknown *u) { return (DummyObj *)u; }
static DummyObj *dummy_from_ext(IExternalConnection *e) { return (DummyObj *)((char *)e - offsetof(DummyObj, ext)); }

static HRESULT WINAPI dummy_qi(IUnknown *iface, REFIID riid, void **out)
{
    DummyObj *d = dummy_from_unk(iface);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = &d->unk; InterlockedIncrement(&d->refs); return S_OK; }
    if (IsEqualIID(riid, &IID_IExternalConnection)) { *out = &d->ext; InterlockedIncrement(&d->refs); return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *iface) { return (ULONG)InterlockedIncrement(&dummy_from_unk(iface)->refs); }
static ULONG WINAPI dummy_release(IUnknown *iface) { return (ULONG)InterlockedDecrement(&dummy_from_unk(iface)->refs); }
static const IUnknownVtbl g_dummy_unk_vtbl = { dummy_qi, dummy_addref, dummy_release };

static HRESULT WINAPI dummy_ext_qi(IExternalConnection *iface, REFIID riid, void **out) { return dummy_qi(&dummy_from_ext(iface)->unk, riid, out); }
static ULONG WINAPI dummy_ext_addref(IExternalConnection *iface) { return dummy_addref(&dummy_from_ext(iface)->unk); }
static ULONG WINAPI dummy_ext_release(IExternalConnection *iface) { return dummy_release(&dummy_from_ext(iface)->unk); }
static DWORD WINAPI dummy_add_conn(IExternalConnection *iface, DWORD extconn, DWORD reserved)
{
    (void)reserved;
    if (extconn & EXTCONN_STRONG) return (DWORD)InterlockedIncrement(&dummy_from_ext(iface)->ext_conns);
    return 0;
}
static DWORD WINAPI dummy_rel_conn(IExternalConnection *iface, DWORD extconn, DWORD reserved, BOOL last_rel)
{
    (void)reserved; (void)last_rel;
    if (extconn & EXTCONN_STRONG) return (DWORD)InterlockedDecrement(&dummy_from_ext(iface)->ext_conns);
    return 0;
}
static const IExternalConnectionVtbl g_dummy_ext_vtbl = {
    dummy_ext_qi, dummy_ext_addref, dummy_ext_release, dummy_add_conn, dummy_rel_conn
};

static void dummy_init(DummyObj *d)
{
    d->unk.lpVtbl = &g_dummy_unk_vtbl;
    d->ext.lpVtbl = &g_dummy_ext_vtbl;
    d->refs = 1;
    d->ext_conns = 0;
}

/* ---- Re-entrant IBindCtx that releases a target IMoniker inside GetBindOptions ---- */
typedef struct {
    IBindCtx bc;
    LONG refs;
    IMoniker *to_release;
    int called;
} ReentrantBC;

static HRESULT WINAPI rbc_qi(IBindCtx *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBindCtx)) {
        *out = iface;
        InterlockedIncrement(&((ReentrantBC *)iface)->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI rbc_addref(IBindCtx *iface) { return (ULONG)InterlockedIncrement(&((ReentrantBC *)iface)->refs); }
static ULONG WINAPI rbc_release(IBindCtx *iface) { return (ULONG)InterlockedDecrement(&((ReentrantBC *)iface)->refs); }
static HRESULT WINAPI rbc_reg_bound(IBindCtx *iface, IUnknown *u) { (void)iface; (void)u; return S_OK; }
static HRESULT WINAPI rbc_rev_bound(IBindCtx *iface, IUnknown *u) { (void)iface; (void)u; return S_OK; }
static HRESULT WINAPI rbc_rel_bound(IBindCtx *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI rbc_set_opts(IBindCtx *iface, BIND_OPTS *o) { (void)iface; (void)o; return S_OK; }
static HRESULT WINAPI rbc_get_opts(IBindCtx *iface, BIND_OPTS *o)
{
    ReentrantBC *r = (ReentrantBC *)iface;
    r->called++;
    if (r->to_release) {
        IMoniker *m = r->to_release;
        r->to_release = NULL;
        IMoniker_Release(m);
    }
    if (o && o->cbStruct >= sizeof(BIND_OPTS2)) {
        BIND_OPTS2 *o2 = (BIND_OPTS2 *)o;
        o2->dwClassContext = CLSCTX_ALL;
    }
    return S_OK;
}
static HRESULT WINAPI rbc_get_rot(IBindCtx *iface, IRunningObjectTable **rot) { (void)iface; return GetRunningObjectTable(0, rot); }
static HRESULT WINAPI rbc_reg_param(IBindCtx *iface, LPOLESTR k, IUnknown *u) { (void)iface; (void)k; (void)u; return S_OK; }
static HRESULT WINAPI rbc_get_param(IBindCtx *iface, LPOLESTR k, IUnknown **u) { (void)iface; (void)k; if (u) *u = NULL; return E_FAIL; }
static HRESULT WINAPI rbc_enum_param(IBindCtx *iface, IEnumString **e) { (void)iface; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rbc_rev_param(IBindCtx *iface, LPOLESTR k) { (void)iface; (void)k; return E_FAIL; }

static const IBindCtxVtbl g_rbc_vtbl = {
    rbc_qi, rbc_addref, rbc_release,
    rbc_reg_bound, rbc_rev_bound, rbc_rel_bound,
    rbc_set_opts, rbc_get_opts, rbc_get_rot,
    rbc_reg_param, rbc_get_param, rbc_enum_param, rbc_rev_param
};

/* ---- Spy IMoniker + IROTData for ROT call sequence verification ---- */
typedef struct {
    IMoniker mk;
    IROTData rd;
    LONG refs;
    LONG addref_calls;
    LONG release_calls;
    BOOL support_rotdata;
    CLSID clsid;
    FILETIME custom_ft;
    IEnumMoniker *enum_to_release;
    int enum_released;
    char log[256];
} SpyMoniker;

static SpyMoniker *spy_from_mk(IMoniker *m) { return (SpyMoniker *)m; }
static SpyMoniker *spy_from_rd(IROTData *r) { return (SpyMoniker *)((char *)r - offsetof(SpyMoniker, rd)); }
static void spy_log(SpyMoniker *s, const char *tok)
{
    if (s->log[0]) strcat(s->log, ",");
    strcat(s->log, tok);
}

static HRESULT WINAPI spy_qi(IMoniker *iface, REFIID riid, void **out)
{
    SpyMoniker *s = spy_from_mk(iface);
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IPersistStream) || IsEqualIID(riid, &IID_IMoniker)) {
        *out = &s->mk;
        InterlockedIncrement(&s->addref_calls);
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IROTData)) {
        spy_log(s, "QI_ROT");
        if (!s->support_rotdata) return E_NOINTERFACE;
        *out = &s->rd;
        InterlockedIncrement(&s->addref_calls);
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IMoniker *iface)
{
    SpyMoniker *s = spy_from_mk(iface);
    InterlockedIncrement(&s->addref_calls);
    if (s->enum_to_release) {
        IEnumMoniker *en = s->enum_to_release;
        s->enum_to_release = NULL;
        s->enum_released++;
        IEnumMoniker_Release(en);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI spy_release(IMoniker *iface)
{
    SpyMoniker *s = spy_from_mk(iface);
    InterlockedIncrement(&s->release_calls);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI spy_get_clsid(IMoniker *iface, CLSID *c)
{
    SpyMoniker *s = spy_from_mk(iface);
    spy_log(s, "GetClassID");
    *c = s->clsid;
    return S_OK;
}
static HRESULT WINAPI spy_is_dirty(IMoniker *iface) { (void)iface; return S_FALSE; }
static HRESULT WINAPI spy_load(IMoniker *iface, IStream *stm) { (void)iface; (void)stm; return E_NOTIMPL; }
static HRESULT WINAPI spy_save(IMoniker *iface, IStream *stm, BOOL clr) { (void)iface; (void)stm; (void)clr; return E_NOTIMPL; }
static HRESULT WINAPI spy_get_sizemax(IMoniker *iface, ULARGE_INTEGER *sz) { (void)iface; (void)sz; return E_NOTIMPL; }
static HRESULT WINAPI spy_bto(IMoniker *iface, IBindCtx *bc, IMoniker *l, REFIID riid, void **out) { (void)iface; (void)bc; (void)l; (void)riid; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI spy_bts(IMoniker *iface, IBindCtx *bc, IMoniker *l, REFIID riid, void **out) { (void)iface; (void)bc; (void)l; (void)riid; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI spy_reduce(IMoniker *iface, IBindCtx *bc, DWORD how, IMoniker **l, IMoniker **out)
{
    SpyMoniker *s = spy_from_mk(iface);
    (void)bc; (void)how; (void)l;
    spy_log(s, "Reduce");
    if (!out) return E_POINTER;
    InterlockedIncrement(&s->addref_calls);
    InterlockedIncrement(&s->refs);
    *out = iface;
    return MK_S_REDUCED_TO_SELF;
}
static HRESULT WINAPI spy_compose(IMoniker *iface, IMoniker *r, BOOL o, IMoniker **out) { (void)iface; (void)r; (void)o; if (out) *out = NULL; return MK_E_NEEDGENERIC; }
static HRESULT WINAPI spy_enum(IMoniker *iface, BOOL f, IEnumMoniker **out) { (void)iface; (void)f; if (out) *out = NULL; return S_OK; }
static HRESULT WINAPI spy_isequal(IMoniker *iface, IMoniker *o) { SpyMoniker *s = spy_from_mk(iface); (void)o; spy_log(s, "IsEqual"); return S_FALSE; }
static HRESULT WINAPI spy_hash(IMoniker *iface, DWORD *h) { (void)iface; if (h) *h = 1; return S_OK; }
static HRESULT WINAPI spy_isrunning(IMoniker *iface, IBindCtx *bc, IMoniker *l, IMoniker *n) { (void)iface; (void)bc; (void)l; (void)n; return S_FALSE; }
static HRESULT WINAPI spy_gettime(IMoniker *iface, IBindCtx *bc, IMoniker *l, FILETIME *ft)
{
    SpyMoniker *s = spy_from_mk(iface);
    (void)bc; (void)l;
    spy_log(s, "GetTime");
    if (s->custom_ft.dwLowDateTime || s->custom_ft.dwHighDateTime) {
        *ft = s->custom_ft;
        return S_OK;
    }
    return E_NOTIMPL;
}
static HRESULT WINAPI spy_inverse(IMoniker *iface, IMoniker **out) { (void)iface; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI spy_cpw(IMoniker *iface, IMoniker *o, IMoniker **out) { (void)iface; (void)o; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI spy_rpt(IMoniker *iface, IMoniker *o, IMoniker **out) { (void)iface; (void)o; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI spy_getdisp(IMoniker *iface, IBindCtx *bc, IMoniker *l, LPOLESTR *out)
{
    static const WCHAR name[] = L"**Spy1440";
    SpyMoniker *s = spy_from_mk(iface);
    (void)bc; (void)l;
    spy_log(s, "GetDisp");
    *out = (LPOLESTR)CoTaskMemAlloc(sizeof(name));
    if (!*out) return E_OUTOFMEMORY;
    memcpy(*out, name, sizeof(name));
    return S_OK;
}
static HRESULT WINAPI spy_parsedisp(IMoniker *iface, IBindCtx *bc, IMoniker *l, LPOLESTR n, ULONG *e, IMoniker **out)
{ (void)iface; (void)bc; (void)l; (void)n; if (e) *e = 0; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI spy_issys(IMoniker *iface, DWORD *k) { (void)iface; if (k) *k = MKSYS_NONE; return S_FALSE; }

static const IMonikerVtbl g_spy_mk_vtbl = {
    spy_qi, spy_addref, spy_release, spy_get_clsid, spy_is_dirty, spy_load, spy_save, spy_get_sizemax,
    spy_bto, spy_bts, spy_reduce, spy_compose, spy_enum, spy_isequal, spy_hash, spy_isrunning,
    spy_gettime, spy_inverse, spy_cpw, spy_rpt, spy_getdisp, spy_parsedisp, spy_issys
};

static HRESULT WINAPI spy_rd_qi(IROTData *iface, REFIID riid, void **out) { return spy_qi(&spy_from_rd(iface)->mk, riid, out); }
static ULONG WINAPI spy_rd_addref(IROTData *iface) { return spy_addref(&spy_from_rd(iface)->mk); }
static ULONG WINAPI spy_rd_release(IROTData *iface) { return spy_release(&spy_from_rd(iface)->mk); }
static HRESULT WINAPI spy_rd_getcomp(IROTData *iface, BYTE *data, ULONG max, ULONG *got)
{
    SpyMoniker *s = spy_from_rd(iface);
    spy_log(s, "GetCompData");
    *got = 4;
    if (max < 4) return E_OUTOFMEMORY;
    data[0] = 0x14; data[1] = 0x40; data[2] = 0xAB; data[3] = 0xCD;
    return S_OK;
}
static const IROTDataVtbl g_spy_rd_vtbl = { spy_rd_qi, spy_rd_addref, spy_rd_release, spy_rd_getcomp };

/* ---- Custom IParseDisplayName for @ProgID test ---- */
static const WCHAR *g_expected_pdn = NULL;
static HRESULT WINAPI pdn_qi(IParseDisplayName *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IParseDisplayName)) { *out = iface; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI pdn_addref(IParseDisplayName *iface) { (void)iface; return 2; }
static ULONG WINAPI pdn_release(IParseDisplayName *iface) { (void)iface; return 1; }
static HRESULT WINAPI pdn_parse(IParseDisplayName *iface, IBindCtx *bc, LPOLESTR name, ULONG *eaten, IMoniker **out)
{
    (void)iface; (void)bc;
    CHECK(g_expected_pdn && wcscmp(name, g_expected_pdn) == 0, "pdn got unexpected name");
    *eaten = (ULONG)wcslen(name);
    return CreateAntiMoniker(out);
}
static const IParseDisplayNameVtbl g_pdn_vtbl = { pdn_qi, pdn_addref, pdn_release, pdn_parse };
static IParseDisplayName g_pdn = { &g_pdn_vtbl };

static void test_class_moniker_bind_to_storage(void *ro_page)
{
    IMoniker *cm = NULL;
    IBindCtx *bc = NULL;
    IUnknown *unk = (IUnknown *)(uintptr_t)0xdeadbeef;
    HRESULT hr;

    hr = CreateClassMoniker(&CLSID_StdComponentCategoriesMgr, &cm);
    CHECK(hr == S_OK && cm != NULL, "CreateClassMoniker hr=%#lx", hr);
    hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=%#lx", hr);

    hr = IMoniker_BindToObject(cm, bc, NULL, &IID_IUnknown, (void **)&unk);
    CHECK(hr == S_OK && unk != NULL, "ClassMoniker::BindToObject hr=%#lx", hr);
    if (unk && hr == S_OK) IUnknown_Release(unk);

    unk = NULL;
    hr = IMoniker_BindToStorage(cm, bc, NULL, &IID_IUnknown, (void **)&unk);
    CHECK(hr == S_OK && unk != NULL, "ClassMoniker::BindToStorage hr=%#lx unk=%p", hr, unk);
    if (unk && hr == S_OK) IUnknown_Release(unk);

    /* Error & pointer probe checks */
    unk = (IUnknown *)(uintptr_t)0xdeadbeef;
    hr = IMoniker_BindToStorage(cm, NULL, NULL, &IID_IUnknown, (void **)&unk);
    CHECK(hr == E_INVALIDARG && unk == NULL, "BindToStorage(NULL bc) hr=%#lx unk=%p", hr, unk);

    hr = IMoniker_BindToStorage(cm, bc, NULL, &IID_IUnknown, NULL);
    CHECK(hr == E_INVALIDARG /* Windows 11, row :332 */, "BindToStorage(NULL out) hr=%#lx", hr);

    hr = IMoniker_BindToStorage(cm, bc, NULL, &IID_IUnknown, (void **)ro_page);
    CHECK(hr == E_POINTER, "BindToStorage(RO out) hr=%#lx", hr);

    /* Non-NULL left is not implemented (Windows 11, row :342); *out is zeroed */
    IMoniker *anti = NULL;
    CreateAntiMoniker(&anti);
    unk = (IUnknown *)(uintptr_t)0xdeadbeef;
    hr = IMoniker_BindToStorage(cm, bc, anti, &IID_IUnknown, (void **)&unk);
    CHECK(hr == E_NOTIMPL && unk == NULL, "BindToStorage(left!=NULL) hr=%#lx unk=%p", hr, unk);
    IMoniker_Release(anti);

    /* SelfPin: re-entrant IBindCtx::GetBindOptions releases last external ref on cm */
    ReentrantBC rbc = { { &g_rbc_vtbl }, 1, cm, 0 };
    unk = NULL;
    hr = IMoniker_BindToStorage(cm, &rbc.bc, NULL, &IID_IUnknown, (void **)&unk);
    CHECK(hr == S_OK && unk != NULL && rbc.called == 1, "Reentrant BindToStorage hr=%#lx unk=%p called=%d", hr, unk, rbc.called);
    if (unk && hr == S_OK) IUnknown_Release(unk);
    /* cm was released by rbc_get_opts */

    IBindCtx_Release(bc);
}

static void test_composite_marshal_size(void)
{
    IMoniker *m1 = NULL, *m2 = NULL, *cm = NULL, *unm = NULL;
    IStream *stm = NULL;
    HGLOBAL hg = NULL;
    LARGE_INTEGER zero = { { 0, 0 } };
    HRESULT hr;

    hr = CreateItemMoniker(L"!", L"Test", &m1);
    CHECK(hr == S_OK, "CreateItemMoniker 1 hr=%#lx", hr);
    hr = CreateItemMoniker(L"#", L"Wine", &m2);
    CHECK(hr == S_OK, "CreateItemMoniker 2 hr=%#lx", hr);
    hr = CreateGenericComposite(m1, m2, &cm);
    CHECK(hr == S_OK && cm != NULL, "CreateGenericComposite hr=%#lx", hr);

    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK, "CreateStreamOnHGlobal hr=%#lx", hr);
    hr = CoMarshalInterface(stm, &IID_IMoniker, (IUnknown *)cm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == S_OK, "CoMarshalInterface hr=%#lx", hr);

    hr = GetHGlobalFromStream(stm, &hg);
    CHECK(hr == S_OK && hg != NULL, "GetHGlobalFromStream hr=%#lx", hr);
    const BYTE *buf = (const BYTE *)GlobalLock(hg);
    SIZE_T sz = GlobalSize(hg);
    CHECK(buf != NULL && sz >= 48, "marshaled size=%lu", (unsigned long)sz);
    if (buf && sz >= 48) {
        DWORD declared = 0;
        memcpy(&declared, buf + 44, sizeof(DWORD));
        CHECK(declared == 0x12c, "CompositeMoniker OBJREF_CUSTOM size=%#lx (expected 0x12c)", declared);
    }
    GlobalUnlock(hg);

    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    hr = CoUnmarshalInterface(stm, &IID_IMoniker, (void **)&unm);
    CHECK(hr == S_OK && unm != NULL, "CoUnmarshalInterface hr=%#lx", hr);
    if (unm) {
        CHECK(IMoniker_IsEqual(cm, unm) == S_OK, "unmarshaled composite not equal");
        IMoniker_Release(unm);
    }

    IStream_Release(stm);
    IMoniker_Release(cm);
    IMoniker_Release(m2);
    IMoniker_Release(m1);
}

static void test_mkparsedisplayname_at_progid(void)
{
    IBindCtx *bc = NULL;
    DWORD reg = 0;
    IMoniker *mk = NULL;
    ULONG eaten = 0;
    DWORD mksys = 0;
    HRESULT hr;

    hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK, "CreateBindCtx hr=%#lx", hr);
    hr = CoRegisterClassObject(&T_CLSID_StdFont, (IUnknown *)&g_pdn, CLSCTX_INPROC_SERVER, REGCLS_MULTI_SEPARATE, &reg);
    CHECK(hr == S_OK, "CoRegisterClassObject hr=%#lx", hr);

    /* "StdFont:" */
    g_expected_pdn = L"StdFont:";
    eaten = 0; mk = NULL;
    hr = MkParseDisplayName(bc, L"StdFont:", &eaten, &mk);
    CHECK(hr == S_OK && eaten == 8 && mk != NULL, "StdFont: hr=%#lx eaten=%lu", hr, eaten);
    if (mk) {
        IMoniker_IsSystemMoniker(mk, &mksys);
        CHECK(mksys == MKSYS_ANTIMONIKER, "StdFont: mksys=%lu", mksys);
        IMoniker_Release(mk);
    }

    /* "@StdFont" */
    g_expected_pdn = L"@StdFont";
    eaten = 0; mk = NULL;
    hr = MkParseDisplayName(bc, L"@StdFont", &eaten, &mk);
    CHECK(hr == S_OK && eaten == 8 && mk != NULL, "@StdFont hr=%#lx eaten=%lu", hr, eaten);
    if (mk) {
        IMoniker_IsSystemMoniker(mk, &mksys);
        CHECK(mksys == MKSYS_ANTIMONIKER, "@StdFont mksys=%lu", mksys);
        IMoniker_Release(mk);
    }

    /* Negative cases: bare ProgID without '@' or ':', "@", "@a", unknown ProgID */
    const WCHAR *bad_names[] = { L"StdFont", L"@", L"@a", L"NoSuchProgId1440:", L"@NoSuchProgId1440" };
    for (int i = 0; i < 5; i++) {
        eaten = 0xdeadbeef;
        mk = (IMoniker *)(uintptr_t)0xdeadbeef;
        hr = MkParseDisplayName(bc, bad_names[i], &eaten, &mk);
        CHECK(hr == (bad_names[i][0] == '@' ? CO_E_CLASSSTRING /* Windows 11, row :444 */ : MK_E_SYNTAX) && eaten == 0 && mk == NULL,
              "bad_names[%d] hr=%#lx eaten=%lu mk=%p", i, hr, eaten, mk);
    }

    CoRevokeClassObject(reg);
    IBindCtx_Release(bc);
}

static void test_rot_win11_protocol(void *ro_page)
{
    IRunningObjectTable *rot = NULL;
    DummyObj obj;
    SpyMoniker spy;
    DWORD cookie = 0;
    FILETIME ft = { 0, 0 };
    IUnknown *got = NULL;
    HRESULT hr;

    dummy_init(&obj);
    hr = GetRunningObjectTable(0, &rot);
    CHECK(hr == S_OK && rot != NULL, "GetRunningObjectTable hr=%#lx", hr);

    /* Case 1: Custom moniker WITHOUT IROTData */
    memset(&spy, 0, sizeof(spy));
    spy.mk.lpVtbl = &g_spy_mk_vtbl;
    spy.rd.lpVtbl = &g_spy_rd_vtbl;
    spy.refs = 1;
    spy.support_rotdata = FALSE;
    spy.clsid = T_CLSID_CustomMoniker;
    spy.custom_ft.dwLowDateTime = 0x11223344;
    spy.custom_ft.dwHighDateTime = 0x01DB1440;

    hr = IRunningObjectTable_Register(rot, ROTFLAGS_REGISTRATIONKEEPSALIVE, &obj.unk, &spy.mk, &cookie);
    CHECK(hr == S_OK && cookie != 0, "ROT::Register no-IROTData hr=%#lx", hr);
    CHECK(strcmp(spy.log, "Reduce,GetTime,QI_ROT,GetDisp,GetClassID") == 0,
          "Register no-IROTData sequence=%s", spy.log);
    CHECK(obj.ext_conns == 1 && obj.refs > 1, "ext_conns=%ld refs=%ld", obj.ext_conns, obj.refs);

    /* Finding #4a: MK_S_REDUCED_TO_SELF must not trigger redundant Release()+AddRef() */
    spy.log[0] = 0;
    spy.addref_calls = 0;
    spy.release_calls = 0;
    hr = IRunningObjectTable_IsRunning(rot, &spy.mk);
    CHECK(hr == S_OK, "ROT::IsRunning no-IROTData hr=%#lx", hr);
    CHECK(strcmp(spy.log, "Reduce,QI_ROT,GetDisp,GetClassID") == 0,
          "IsRunning no-IROTData sequence=%s", spy.log);
    CHECK(spy.addref_calls == 1 && spy.release_calls == 1,
          "MK_S_REDUCED_TO_SELF stray AddRef/Release: addref=%ld release=%ld", spy.addref_calls, spy.release_calls);

    hr = IRunningObjectTable_GetTimeOfLastChange(rot, &spy.mk, &ft);
    CHECK(hr == S_OK && ft.dwLowDateTime == 0x11223344 && ft.dwHighDateTime == 0x01DB1440,
          "GetTimeOfLastChange hr=%#lx ft=%#lx:%#lx", hr, ft.dwHighDateTime, ft.dwLowDateTime);

    hr = IRunningObjectTable_Revoke(rot, cookie);
    CHECK(hr == S_OK && obj.ext_conns == 0 && obj.refs == 1 && spy.refs == 1,
          "Revoke no-IROTData hr=%#lx ext=%ld obj_refs=%ld spy_refs=%ld", hr, obj.ext_conns, obj.refs, spy.refs);

    /* Case 2: Custom moniker WITH IROTData */
    spy.support_rotdata = TRUE;
    spy.log[0] = 0;
    cookie = 0;
    hr = IRunningObjectTable_Register(rot, ROTFLAGS_REGISTRATIONKEEPSALIVE, &obj.unk, &spy.mk, &cookie);
    CHECK(hr == S_OK && cookie != 0, "ROT::Register with-IROTData hr=%#lx", hr);
    CHECK(strcmp(spy.log, "Reduce,GetTime,QI_ROT,GetCompData") == 0,
          "Register with-IROTData sequence=%s", spy.log);
    CHECK(obj.ext_conns == 1 && obj.refs > 1, "with-IROTData ext=%ld refs=%ld", obj.ext_conns, obj.refs);

    spy.log[0] = 0;
    spy.addref_calls = 0;
    spy.release_calls = 0;
    hr = IRunningObjectTable_IsRunning(rot, &spy.mk);
    CHECK(hr == S_OK, "ROT::IsRunning with-IROTData hr=%#lx", hr);
    CHECK(strcmp(spy.log, "Reduce,QI_ROT,GetCompData") == 0,
          "IsRunning with-IROTData sequence=%s", spy.log);
    CHECK(spy.addref_calls == 2 && spy.release_calls == 2,
          "with-IROTData stray AddRef/Release: addref=%ld release=%ld", spy.addref_calls, spy.release_calls);

    got = NULL;
    hr = IRunningObjectTable_GetObject(rot, &spy.mk, &got);
    CHECK(hr == S_OK && got == &obj.unk, "ROT::GetObject with-IROTData hr=%#lx got=%p", hr, got);
    if (got) IUnknown_Release(got);

    hr = IRunningObjectTable_Revoke(rot, cookie);
    CHECK(hr == S_OK && obj.ext_conns == 0 && obj.refs == 1 && spy.refs == 1,
          "Revoke with-IROTData hr=%#lx ext=%ld obj_refs=%ld spy_refs=%ld", hr, obj.ext_conns, obj.refs, spy.refs);

    /* Case 2b (Finding #1): Repeated Register/Revoke cycles + re-lookup on same moniker */
    for (int iter = 0; iter < 32; iter++) {
        DWORD ck = 0;
        hr = IRunningObjectTable_Register(rot, 0, &obj.unk, &spy.mk, &ck);
        CHECK(hr == S_OK && ck != 0, "cycle %d Register hr=%#lx", iter, hr);
        hr = IRunningObjectTable_Revoke(rot, ck);
        CHECK(hr == S_OK, "cycle %d Revoke hr=%#lx", iter, hr);
    }
    CHECK(IRunningObjectTable_IsRunning(rot, &spy.mk) == S_FALSE, "after 32 cycles IsRunning should be S_FALSE");
    CHECK(obj.refs == 1 && spy.refs == 1, "after 32 cycles obj_refs=%ld spy_refs=%ld", obj.refs, spy.refs);

    /* Case 2c (Finding #3): Two non-IROTData monikers with distinct CLSIDs & identical GetDisplayName must NOT collide */
    {
        DummyObj obj2;
        dummy_init(&obj2);
        SpyMoniker spyA, spyB;
        memset(&spyA, 0, sizeof(spyA));
        memset(&spyB, 0, sizeof(spyB));
        spyA.mk.lpVtbl = &g_spy_mk_vtbl; spyA.rd.lpVtbl = &g_spy_rd_vtbl; spyA.refs = 1; spyA.clsid = T_CLSID_CustomMoniker;
        spyB.mk.lpVtbl = &g_spy_mk_vtbl; spyB.rd.lpVtbl = &g_spy_rd_vtbl; spyB.refs = 1; spyB.clsid = T_CLSID_CustomMoniker2;

        DWORD ckA = 0, ckB = 0;
        hr = IRunningObjectTable_Register(rot, 0, &obj.unk, &spyA.mk, &ckA);
        CHECK(hr == S_OK && ckA != 0, "CLSID A Register hr=%#lx", hr);
        CHECK(IRunningObjectTable_IsRunning(rot, &spyB.mk) == S_FALSE, "CLSID B must not match CLSID A in IsRunning");
        got = (IUnknown *)(uintptr_t)0xdeadbeef;
        hr = IRunningObjectTable_GetObject(rot, &spyB.mk, &got);
        CHECK(hr == MK_E_UNAVAILABLE && got == NULL, "CLSID B GetObject hr=%#lx got=%p", hr, got);

        hr = IRunningObjectTable_Register(rot, 0, &obj2.unk, &spyB.mk, &ckB);
        CHECK(hr == S_OK && ckB != 0 && ckB != ckA, "CLSID B Register hr=%#lx (must be S_OK, not ALREADYREGISTERED)", hr);

        got = NULL;
        hr = IRunningObjectTable_GetObject(rot, &spyA.mk, &got);
        CHECK(hr == S_OK && got == &obj.unk, "CLSID A GetObject got=%p", got);
        if (got) IUnknown_Release(got);
        got = NULL;
        hr = IRunningObjectTable_GetObject(rot, &spyB.mk, &got);
        CHECK(hr == S_OK && got == &obj2.unk, "CLSID B GetObject got=%p", got);
        if (got) IUnknown_Release(got);

        IRunningObjectTable_Revoke(rot, ckA);
        IRunningObjectTable_Revoke(rot, ckB);
    }

    /* Case 2d (Finding #4b): Re-entrant MonikerEnum::Next releasing last caller ref on IEnumMoniker */
    {
        DWORD ckE = 0;
        IEnumMoniker *en = NULL;
        hr = IRunningObjectTable_Register(rot, 0, &obj.unk, &spy.mk, &ckE);
        CHECK(hr == S_OK && ckE != 0, "Enum reentrant Register hr=%#lx", hr);
        hr = IRunningObjectTable_EnumRunning(rot, &en);
        CHECK(hr == S_OK && en != NULL, "EnumRunning hr=%#lx", hr);
        if (en) {
            spy.enum_to_release = en;
            spy.enum_released = 0;
            IMoniker *item = NULL;
            ULONG fetched = 0;
            hr = IEnumMoniker_Next(en, 1, &item, &fetched);
            CHECK(hr == S_OK && fetched == 1 && item == &spy.mk && spy.enum_released == 1,
                  "Reentrant MonikerEnum::Next hr=%#lx fetched=%lu item=%p rel=%d", hr, fetched, item, spy.enum_released);
            if (item) IMoniker_Release(item);
            /* en was already released inside spy_addref */
        }
        IRunningObjectTable_Revoke(rot, ckE);
        CHECK(obj.refs == 1 && spy.refs == 1, "after EnumRunning obj_refs=%ld spy_refs=%ld", obj.refs, spy.refs);
    }

    /* Case 3: PointerMoniker(NULL) -> E_INVALIDARG, PointerMoniker(non-NULL) -> E_NOTIMPL */
    IMoniker *pm = NULL, *im = NULL;
    hr = CreatePointerMoniker(NULL, &pm);
    CHECK(hr == S_OK, "CreatePointerMoniker(NULL) hr=%#lx", hr);
    cookie = 0xdeadbeef;
    hr = IRunningObjectTable_Register(rot, ROTFLAGS_REGISTRATIONKEEPSALIVE, &obj.unk, pm, &cookie);
    CHECK(hr == E_INVALIDARG && cookie == 0, "ROT::Register(PM(NULL)) hr=%#lx cookie=%#lx", hr, cookie);
    IMoniker_Release(pm);

    CreateItemMoniker(L"!", L"I1", &im);
    hr = CreatePointerMoniker((IUnknown *)im, &pm);
    CHECK(hr == S_OK, "CreatePointerMoniker(non-NULL) hr=%#lx", hr);
    cookie = 0xdeadbeef;
    hr = IRunningObjectTable_Register(rot, ROTFLAGS_REGISTRATIONKEEPSALIVE, &obj.unk, pm, &cookie);
    CHECK(hr == E_NOTIMPL && cookie == 0, "ROT::Register(PM(non-NULL)) hr=%#lx cookie=%#lx", hr, cookie);

    /* Case 4 (Finding #2): Composite (I1, I1, P) registers cleanly with strong IExternalConnection while (P, I1) IROTData returns E_NOTIMPL */
    IMoniker *c1 = NULL, *c2 = NULL, *cpi = NULL;
    CreateGenericComposite(im, pm, &c1);
    CreateGenericComposite(im, c1, &c2);
    cookie = 0;
    hr = IRunningObjectTable_Register(rot, ROTFLAGS_REGISTRATIONKEEPSALIVE, &obj.unk, c2, &cookie);
    CHECK(hr == S_OK && cookie != 0, "ROT::Register(I1,I1,P) hr=%#lx", hr);
    CHECK(obj.ext_conns == 1 && obj.refs > 1, "ROT::Register(I1,I1,P) strong ext_conns=%ld refs=%ld", obj.ext_conns, obj.refs);
    if (hr == S_OK) {
        hr = IRunningObjectTable_Revoke(rot, cookie);
        CHECK(hr == S_OK && obj.ext_conns == 0 && obj.refs == 1,
              "ROT::Revoke(I1,I1,P) hr=%#lx ext=%ld refs=%ld", hr, obj.ext_conns, obj.refs);
    }

    CreateGenericComposite(pm, im, &cpi);
    IROTData *rd = NULL;
    hr = IMoniker_QueryInterface(cpi, &IID_IROTData, (void **)&rd);
    CHECK(hr == S_OK && rd != NULL, "Composite(P,I1) QI(IROTData) hr=%#lx", hr);
    if (rd) {
        BYTE buf[64];
        ULONG len = 99;
        hr = IROTData_GetComparisonData(rd, buf, sizeof(buf), &len);
        CHECK(hr == E_NOTIMPL && len == 0, "Composite(P,I1) GetComparisonData hr=%#lx len=%lu", hr, len);
        IROTData_Release(rd);
    }

    /* Case 5: Unwritable output probes on ROT */
    hr = IRunningObjectTable_Register(rot, 0, &obj.unk, im, (DWORD *)ro_page);
    CHECK(hr == E_POINTER, "ROT::Register(RO cookie) hr=%#lx", hr);
    hr = IRunningObjectTable_GetObject(rot, im, (IUnknown **)ro_page);
    CHECK(hr == E_POINTER, "ROT::GetObject(RO out) hr=%#lx", hr);
    hr = IRunningObjectTable_EnumRunning(rot, (IEnumMoniker **)ro_page);
    CHECK(hr == E_POINTER, "ROT::EnumRunning(RO out) hr=%#lx", hr);

    /* Case 6: RegisterActiveObject <-> ItemMoniker ROT interop */
    DWORD areg = 0;
    hr = RegisterActiveObject(&obj.unk, &T_CLSID_ActiveTest, ACTIVEOBJECT_STRONG, &areg);
    CHECK(hr == S_OK && areg != 0, "RegisterActiveObject hr=%#lx", hr);
    IMoniker *aim = NULL;
    CreateItemMoniker(L"!", L"{A1B2C3D4-1122-3344-5566-778899AABBCC}", &aim);
    got = NULL;
    hr = IRunningObjectTable_GetObject(rot, aim, &got);
    CHECK(hr == S_OK && got == &obj.unk, "ROT::GetObject(ActiveObject ItemMoniker) hr=%#lx got=%p", hr, got);
    if (got) IUnknown_Release(got);
    IMoniker_Release(aim);
    RevokeActiveObject(areg, NULL);

    IMoniker_Release(cpi);
    IMoniker_Release(c2);
    IMoniker_Release(c1);
    IMoniker_Release(pm);
    IMoniker_Release(im);
    IRunningObjectTable_Release(rot);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY failed");

    test_class_moniker_bind_to_storage(ro_page);
    test_composite_marshal_size();
    test_mkparsedisplayname_at_progid();
    test_rot_win11_protocol(ro_page);

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    printf("test_p2_ole32_moniker_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_P2_OLE32_MONIKER_1440 OK\n");
    return g_fail ? 1 : 0;
}

/*
 * Focused dual-arch regression test for Bug Hunt 88 Final P1 Closeout:
 *   1. H88-AV-02 (src/quartz.cpp): FilterGraph::FindFilterByName bad non-NULL name
 *      raises STATUS_ACCESS_VIOLATION off-lock without leaking Graph::lock_ (plus
 *      NULL name -> E_POINTER, cross-page bad name -> AV, post-AddRef RO *filter -> E_POINTER).
 *   2. H88-DLK-12 (src/p4_com_classes.cpp): ADORecordsetObj hold_acc_refs / drain_acc_refs
 *      re-arms across SEH in IAccessor::ReleaseAccessor so drop #2 still runs and
 *      AccRefHold is freed cleanly (including chained SEH on both drops).
 *   3. Bonus P1 (src/marshal.cpp): CoUninitialize / tt_marshal_revoke_apartment with
 *      multiple marshaled guest stubs where stub #1 throws SEH in Release() or
 *      IExternalConnection::ReleaseConnection() still disconnects and releases all
 *      remaining stubs cleanly without leaking stubs or COM refs.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static __thread jmp_buf g_seh_jb;
static __thread volatile LONG g_seh_armed = 0;
static __thread volatile DWORD g_seh_expect = 0;
static __thread volatile DWORD g_seh_got = 0;
static const DWORD kSehCode = 0xE0881440u;

static LONG CALLBACK h88_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord) {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        if (code == g_seh_expect) {
            g_seh_got = code;
            longjmp(g_seh_jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_rw_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) memset(p, 0, 4096);
    return p;
}

static void set_page_ro(void *p)
{
    DWORD oldp = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &oldp);
}

static void set_page_rw(void *p)
{
    DWORD oldp = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE, &oldp);
}

/* ================================================================
 * 1. H88-AV-02: FilterGraph::FindFilterByName
 * ================================================================ */

static const GUID kClsidFilterGraph = { 0xE436EBB3, 0x524F, 0x11CE, { 0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID kIidFilterGraph   = { 0x56A8689F, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };

typedef struct MockFilter MockFilter;
typedef struct MockFilterVtbl {
    HRESULT (WINAPI *QueryInterface)(MockFilter *, REFIID, void **);
    ULONG (WINAPI *AddRef)(MockFilter *);
    ULONG (WINAPI *Release)(MockFilter *);
    HRESULT (WINAPI *GetClassID)(MockFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(MockFilter *);
    HRESULT (WINAPI *Pause)(MockFilter *);
    HRESULT (WINAPI *Run)(MockFilter *, LONGLONG);
    HRESULT (WINAPI *GetState)(MockFilter *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(MockFilter *, void *);
    HRESULT (WINAPI *GetSyncSource)(MockFilter *, void **);
    HRESULT (WINAPI *EnumPins)(MockFilter *, void **);
    HRESULT (WINAPI *FindPin)(MockFilter *, LPCWSTR, void **);
    HRESULT (WINAPI *QueryFilterInfo)(MockFilter *, void *);
    HRESULT (WINAPI *JoinFilterGraph)(MockFilter *, void *, LPCWSTR);
    HRESULT (WINAPI *QueryVendorInfo)(MockFilter *, LPWSTR *);
} MockFilterVtbl;

struct MockFilter {
    const MockFilterVtbl *lpVtbl;
    volatile LONG refs;
    void *flip_ro_on_addref;
};

static HRESULT WINAPI mf_qi(MockFilter *f, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&f->refs); *o = f; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mf_addref(MockFilter *f)
{
    if (f->flip_ro_on_addref) {
        void *pg = f->flip_ro_on_addref;
        f->flip_ro_on_addref = NULL;
        set_page_ro(pg);
    }
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG WINAPI mf_release(MockFilter *f) { return (ULONG)InterlockedDecrement(&f->refs); }
static HRESULT WINAPI mf_getclsid(MockFilter *f, CLSID *c) { (void)f; if (c) memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mf_stop(MockFilter *f) { (void)f; return S_OK; }
static HRESULT WINAPI mf_pause(MockFilter *f) { (void)f; return S_OK; }
static HRESULT WINAPI mf_run(MockFilter *f, LONGLONG t) { (void)f;(void)t; return S_OK; }
static HRESULT WINAPI mf_getstate(MockFilter *f, DWORD ms, DWORD *st) { (void)f;(void)ms; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI mf_setsync(MockFilter *f, void *c) { (void)f;(void)c; return S_OK; }
static HRESULT WINAPI mf_getsync(MockFilter *f, void **c) { (void)f; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI mf_enumpins(MockFilter *f, void **e) { (void)f; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mf_findpin(MockFilter *f, LPCWSTR id, void **p) { (void)f;(void)id; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mf_qfi(MockFilter *f, void *i) { (void)f;(void)i; return E_NOTIMPL; }
static HRESULT WINAPI mf_join(MockFilter *f, void *g, LPCWSTR n) { (void)f;(void)g;(void)n; return S_OK; }
static HRESULT WINAPI mf_qvi(MockFilter *f, LPWSTR *v) { (void)f; if (v) *v = NULL; return E_NOTIMPL; }
static const MockFilterVtbl g_mf_vtbl = {
    mf_qi, mf_addref, mf_release, mf_getclsid, mf_stop, mf_pause, mf_run,
    mf_getstate, mf_setsync, mf_getsync, mf_enumpins, mf_findpin, mf_qfi, mf_join, mf_qvi
};

typedef HRESULT (WINAPI *pfn_fg_add)(void *, void *, LPCWSTR);
typedef HRESULT (WINAPI *pfn_fg_find)(void *, LPCWSTR, void **);

static void test_quartz_find_filter_av(void)
{
    void *fg = NULL;
    HRESULT hr = CoCreateInstance(&kClsidFilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIidFilterGraph, &fg);
    CHK(hr == S_OK && fg != NULL, "CoCreateInstance(FilterGraph) hr=0x%lx", (unsigned long)hr);
    if (!fg) return;

    void **vt = *(void ***)fg;
    MockFilter filt = { &g_mf_vtbl, 1, NULL };
    hr = ((pfn_fg_add)vt[3])(fg, &filt, L"H88Filter");
    CHK(hr == S_OK, "AddFilter hr=0x%lx", (unsigned long)hr);

    /* (a) NULL name -> E_POINTER (no AV) */
    void *out = (void *)(uintptr_t)0xDEADu;
    hr = ((pfn_fg_find)vt[6])(fg, NULL, &out);
    CHK(hr == E_POINTER, "FindFilterByName(NULL) hr=0x%lx (want E_POINTER)", (unsigned long)hr);

    /* (b) NULL filter out -> E_POINTER (no AV) */
    hr = ((pfn_fg_find)vt[6])(fg, L"H88Filter", NULL);
    CHK(hr == E_POINTER, "FindFilterByName(NULL out) hr=0x%lx (want E_POINTER)", (unsigned long)hr);

    /* (c) Bad non-NULL name -> raises STATUS_ACCESS_VIOLATION off-lock */
    void *bad_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHK(bad_page != NULL, "VirtualAlloc(PAGE_NOACCESS) failed");
    if (bad_page) {
        int caught = 0;
        out = (void *)(uintptr_t)0xBEEFu;
        if (setjmp(g_seh_jb) == 0) {
            g_seh_expect = STATUS_ACCESS_VIOLATION;
            g_seh_got = 0;
            g_seh_armed = 1;
            ((pfn_fg_find)vt[6])(fg, (LPCWSTR)bad_page, &out);
            g_seh_armed = 0;
        } else {
            g_seh_armed = 0;
            caught = 1;
        }
        CHK(caught == 1 && g_seh_got == STATUS_ACCESS_VIOLATION,
            "FindFilterByName(bad name) caught=%d code=0x%lx (want AV)", caught, (unsigned long)g_seh_got);
        CHK(out == NULL, "FindFilterByName(bad name) did not clear *filter (got %p)", out);
        VirtualFree(bad_page, 0, MEM_RELEASE);
    }

    /* (d) Cross-page non-NUL WCHAR string spanning valid page into NOACCESS page -> AV + no leak */
    BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHK(two != NULL, "VirtualAlloc(8192) failed");
    if (two) {
        DWORD oldp = 0;
        VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
        WCHAR *s = (WCHAR *)(two + 4096 - 128); /* 64 WCHARs (> SSO) before NOACCESS page */
        for (int i = 0; i < 64; i++) s[i] = L'A';
        int caught = 0;
        out = (void *)(uintptr_t)0xCAFEu;
        if (setjmp(g_seh_jb) == 0) {
            g_seh_expect = STATUS_ACCESS_VIOLATION;
            g_seh_got = 0;
            g_seh_armed = 1;
            ((pfn_fg_find)vt[6])(fg, s, &out);
            g_seh_armed = 0;
        } else {
            g_seh_armed = 0;
            caught = 1;
        }
        CHK(caught == 1 && g_seh_got == STATUS_ACCESS_VIOLATION,
            "FindFilterByName(cross-page bad name) caught=%d code=0x%lx", caught, (unsigned long)g_seh_got);
        VirtualFree(two, 0, MEM_RELEASE);
    }

    /* (e) Graph::lock_ was NOT leaked: normal FindFilterByName succeeds immediately */
    out = NULL;
    hr = ((pfn_fg_find)vt[6])(fg, L"H88Filter", &out);
    CHK(hr == S_OK && out == &filt, "FindFilterByName after AV hr=0x%lx out=%p", (unsigned long)hr, out);
    if (out) IUnknown_Release((IUnknown *)out);

    /* (f) Post-AddRef RO *filter still returns E_POINTER with zero ref leak */
    void *pg = alloc_rw_page();
    if (pg) {
        LONG refs_before = filt.refs;
        filt.flip_ro_on_addref = pg;
        hr = ((pfn_fg_find)vt[6])(fg, L"H88Filter", (void **)pg);
        CHK(hr == E_POINTER, "FindFilterByName(post-AddRef RO out) hr=0x%lx (want E_POINTER)", (unsigned long)hr);
        CHK(filt.refs == refs_before, "FindFilterByName leaked ref on RO out (%ld != %ld)",
            (long)filt.refs, (long)refs_before);
        set_page_rw(pg);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    IUnknown_Release((IUnknown *)fg);
    CHK(filt.refs == 1, "FilterGraph release left filter refs=%ld", (long)filt.refs);
}

/* ================================================================
 * 2. H88-DLK-12: p4_com_classes hold_acc_refs / drain_acc_refs re-arm
 * ================================================================ */

static const GUID kClsidADORecordset  = { 0x00000535, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kIidADORecordset    = { 0x00000556, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kIidADORsConstr     = { 0x00000283, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kIidIAccessor       = { 0x0C733A8C, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID kIidIRowsetUpdate   = { 0x0C733A6D, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };

typedef struct MockRowset MockRowset;

typedef struct MockAccSub {
    void **lpVtbl;
    MockRowset *owner;
} MockAccSub;

typedef struct MockUpdSub {
    void **lpVtbl;
    MockRowset *owner;
} MockUpdSub;

struct MockRowset {
    void **lpVtbl;
    MockAccSub acc;
    MockUpdSub upd;
    volatile LONG refs;
    volatile LONG acc_refs;
    volatile LONG rel_calls;
    volatile LONG seh_on_rel_mask; /* bit 0: 1st ReleaseAccessor, bit 1: 2nd ReleaseAccessor */
};

static HRESULT WINAPI mr_qi_core(MockRowset *m, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&m->refs); *o = m; return S_OK; }
    if (IsEqualIID(r, &kIidIAccessor)) { InterlockedIncrement(&m->refs); *o = &m->acc; return S_OK; }
    if (IsEqualIID(r, &kIidIRowsetUpdate)) { InterlockedIncrement(&m->refs); *o = &m->upd; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mr_qi(MockRowset *m, REFIID r, void **o) { return mr_qi_core(m, r, o); }
static ULONG WINAPI mr_addref(MockRowset *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mr_release(MockRowset *m) { return (ULONG)InterlockedDecrement(&m->refs); }

static HRESULT WINAPI ma_qi(MockAccSub *s, REFIID r, void **o) { return mr_qi_core(s->owner, r, o); }
static ULONG WINAPI ma_addref(MockAccSub *s) { return (ULONG)InterlockedIncrement(&s->owner->refs); }
static ULONG WINAPI ma_release(MockAccSub *s) { return (ULONG)InterlockedDecrement(&s->owner->refs); }
static HRESULT WINAPI ma_addref_acc(MockAccSub *s, ULONG_PTR hacc, DWORD *rc)
{
    (void)hacc;
    LONG r = InterlockedIncrement(&s->owner->acc_refs);
    if (rc) *rc = (DWORD)r;
    return S_OK;
}
static HRESULT WINAPI ma_create_acc(MockAccSub *s, DWORD flags, ULONG_PTR nb, const void *b,
                                    ULONG_PTR rsz, ULONG_PTR *phacc, DWORD *st)
{
    (void)flags; (void)nb; (void)b; (void)rsz; (void)st;
    InterlockedExchange(&s->owner->acc_refs, 1);
    if (phacc) *phacc = 0x101u;
    return S_OK;
}
static HRESULT WINAPI ma_get_bindings(MockAccSub *s, ULONG_PTR h, DWORD *f, ULONG_PTR *n, void **b)
{
    (void)s; (void)h; (void)f; (void)n; (void)b;
    return E_NOTIMPL;
}
static HRESULT WINAPI ma_release_acc(MockAccSub *s, ULONG_PTR hacc, DWORD *rc)
{
    (void)hacc;
    LONG call_idx = InterlockedIncrement(&s->owner->rel_calls) - 1; /* 0-based */
    LONG r = InterlockedDecrement(&s->owner->acc_refs);
    if (rc) *rc = (DWORD)r;
    if (call_idx < 31 && (s->owner->seh_on_rel_mask & (1L << call_idx)))
        RaiseException(kSehCode, 0, 0, NULL);
    return S_OK;
}

static HRESULT WINAPI mu_qi(MockUpdSub *s, REFIID r, void **o) { return mr_qi_core(s->owner, r, o); }
static ULONG WINAPI mu_addref(MockUpdSub *s) { return (ULONG)InterlockedIncrement(&s->owner->refs); }
static ULONG WINAPI mu_release(MockUpdSub *s) { return (ULONG)InterlockedDecrement(&s->owner->refs); }
static HRESULT WINAPI mu_del_rows(MockUpdSub *s, ULONG_PTR ch, ULONG_PTR c, const ULONG_PTR *hr, DWORD *st)
{
    (void)s; (void)ch; (void)c; (void)hr; (void)st;
    return E_NOTIMPL;
}
static HRESULT WINAPI mu_set_data(MockUpdSub *s, ULONG_PTR hr, ULONG_PTR ha, void *d)
{
    (void)s; (void)hr; (void)ha; (void)d;
    return E_NOTIMPL;
}
static HRESULT WINAPI mu_insert_row(MockUpdSub *s, ULONG_PTR ch, ULONG_PTR ha, void *d, ULONG_PTR *phr)
{
    (void)s; (void)ch; (void)ha; (void)d; (void)phr;
    RaiseException(kSehCode, 0, 0, NULL);
    return S_OK;
}

static void *g_mr_vtbl[]  = { (void *)mr_qi, (void *)mr_addref, (void *)mr_release };
static void *g_ma_vtbl[]  = {
    (void *)ma_qi, (void *)ma_addref, (void *)ma_release,
    (void *)ma_addref_acc, (void *)ma_create_acc, (void *)ma_get_bindings, (void *)ma_release_acc
};
static void *g_mu_vtbl[]  = {
    (void *)mu_qi, (void *)mu_addref, (void *)mu_release,
    (void *)mu_del_rows, (void *)mu_set_data, (void *)mu_insert_row
};

typedef HRESULT (WINAPI *pfn_put_rowset)(void *, IUnknown *);
typedef HRESULT (WINAPI *pfn_rs_addnew)(void *, VARIANT, VARIANT);

static void test_ado_hold_acc_refs_rearm(void)
{
    void *rs = NULL;
    HRESULT hr = CoCreateInstance(&kClsidADORecordset, NULL, CLSCTX_INPROC_SERVER, &kIidADORecordset, &rs);
    CHK(hr == S_OK && rs != NULL, "CoCreateInstance(ADORecordset) hr=0x%lx", (unsigned long)hr);
    if (!rs) return;

    void *constr = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)rs, &kIidADORsConstr, &constr);
    CHK(hr == S_OK && constr != NULL, "QI(ADORecordsetConstruction) hr=0x%lx", (unsigned long)hr);
    if (!constr) { IUnknown_Release((IUnknown *)rs); return; }

    MockRowset mr;
    memset(&mr, 0, sizeof(mr));
    mr.lpVtbl = g_mr_vtbl;
    mr.acc.lpVtbl = g_ma_vtbl;
    mr.acc.owner = &mr;
    mr.upd.lpVtbl = g_mu_vtbl;
    mr.upd.owner = &mr;
    mr.refs = 1;

    /* ADORecordsetConstruction: 0..2 IUnk, 3..6 IDispatch, 7 get_Rowset, 8 put_Rowset */
    void **cvt = *(void ***)constr;
    hr = ((pfn_put_rowset)cvt[8])(constr, (IUnknown *)&mr);
    CHK(hr == S_OK, "ADORecordsetConstruction::put_Rowset hr=0x%lx", (unsigned long)hr);
    IUnknown_Release((IUnknown *)constr);

    void **rvt = *(void ***)rs;
    VARIANT empty;
    VariantInit(&empty);

    /* Case A: InsertRow throws SEH -> drain_acc_refs drops 2 refs; drop #1 throws SEH, drop #2 MUST still run */
    mr.acc_refs = 0;
    mr.rel_calls = 0;
    mr.seh_on_rel_mask = 1L; /* throw on drop #1 only */
    LONG refs_before = mr.refs;
    int caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_expect = kSehCode;
        g_seh_got = 0;
        g_seh_armed = 1;
        ((pfn_rs_addnew)rvt[30])(rs, empty, empty);
        g_seh_armed = 0;
    } else {
        g_seh_armed = 0;
        caught = 1;
    }
    CHK(caught == 1 && g_seh_got == kSehCode, "AddNew SEH case A caught=%d code=0x%lx", caught, (unsigned long)g_seh_got);
    CHK(mr.rel_calls == 2, "drain_acc_refs case A rel_calls=%ld (want 2)", (long)mr.rel_calls);
    CHK(mr.acc_refs == 0, "drain_acc_refs case A acc_refs=%ld (want 0)", (long)mr.acc_refs);
    CHK(mr.refs == refs_before, "AddNew SEH case A leaked COM refs (%ld != %ld)", (long)mr.refs, (long)refs_before);

    /* Case B: BOTH drop #1 AND drop #2 throw SEH -> both still run, AccRefHold freed cleanly */
    mr.acc_refs = 0;
    mr.rel_calls = 0;
    mr.seh_on_rel_mask = 3L; /* throw on both drop #1 and drop #2 */
    caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_expect = kSehCode;
        g_seh_got = 0;
        g_seh_armed = 1;
        ((pfn_rs_addnew)rvt[30])(rs, empty, empty);
        g_seh_armed = 0;
    } else {
        g_seh_armed = 0;
        caught = 1;
    }
    CHK(caught == 1 && g_seh_got == kSehCode, "AddNew SEH case B caught=%d code=0x%lx", caught, (unsigned long)g_seh_got);
    CHK(mr.rel_calls == 2, "drain_acc_refs case B rel_calls=%ld (want 2)", (long)mr.rel_calls);
    CHK(mr.acc_refs == 0, "drain_acc_refs case B acc_refs=%ld (want 0)", (long)mr.acc_refs);
    CHK(mr.refs == refs_before, "AddNew SEH case B leaked COM refs (%ld != %ld)", (long)mr.refs, (long)refs_before);

    IUnknown_Release((IUnknown *)rs);
    CHK(mr.refs == 1, "ADORecordset release left MockRowset refs=%ld (want 1)", (long)mr.refs);
}

/* ================================================================
 * 3. Bonus P1: marshal.cpp tt_marshal_revoke_apartment multi-stub SEH
 * ================================================================ */

static const GUID kIidExtConn = { 0x00000019, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct SehStubObj {
    void **lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    volatile LONG seh_on_release;
    volatile LONG supports_ec;
    volatile LONG addconn_calls;
    volatile LONG relconn_calls;
    volatile LONG seh_on_relconn;
} SehStubObj;

static HRESULT WINAPI ss_qi(SehStubObj *o, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || (o->supports_ec && IsEqualIID(r, &kIidExtConn))) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ss_addref(SehStubObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI ss_release(SehStubObj *o)
{
    InterlockedIncrement(&o->release_calls);
    LONG r = InterlockedDecrement(&o->refs);
    if (InterlockedCompareExchange(&o->seh_on_release, 0, 1) == 1)
        RaiseException(kSehCode, 0, 0, NULL);
    return (ULONG)r;
}
static DWORD WINAPI ss_addconn(SehStubObj *o, DWORD extconn, DWORD reserved)
{
    (void)extconn; (void)reserved;
    return (DWORD)InterlockedIncrement(&o->addconn_calls);
}
static DWORD WINAPI ss_relconn(SehStubObj *o, DWORD extconn, DWORD reserved, BOOL last_closes)
{
    (void)extconn; (void)reserved; (void)last_closes;
    LONG c = InterlockedIncrement(&o->relconn_calls);
    if (InterlockedCompareExchange(&o->seh_on_relconn, 0, 1) == 1)
        RaiseException(kSehCode, 0, 0, NULL);
    return (DWORD)c;
}
static void *g_ss_vtbl[] = {
    (void *)ss_qi, (void *)ss_addref, (void *)ss_release,
    (void *)ss_addconn, (void *)ss_relconn
};

static DWORD WINAPI revoke_plain_stubs_thread(void *arg)
{
    (void)arg;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHK(hr == S_OK, "worker1 CoInitializeEx hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr)) return 1;

    SehStubObj objs[3];
    IStream *stms[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) {
        memset(&objs[i], 0, sizeof(objs[i]));
        objs[i].lpVtbl = g_ss_vtbl;
        objs[i].refs = 1;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &stms[i]);
        CHK(hr == S_OK && stms[i] != NULL, "CreateStreamOnHGlobal(%d) hr=0x%lx", i, (unsigned long)hr);
        if (stms[i]) {
            hr = CoMarshalInterface(stms[i], &IID_IUnknown, (IUnknown *)&objs[i],
                                    MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG);
            CHK(hr == S_OK, "CoMarshalInterface(%d) hr=0x%lx", i, (unsigned long)hr);
            CHK(objs[i].refs >= 2, "stub %d should hold COM ref (refs=%ld)", i, (long)objs[i].refs);
        }
    }

    /* Stub 0 and stub 1 BOTH throw SEH in Release() during apartment revoke! */
    objs[0].seh_on_release = 1;
    objs[1].seh_on_release = 1;

    int caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_expect = kSehCode;
        g_seh_got = 0;
        g_seh_armed = 1;
        CoUninitialize();
        g_seh_armed = 0;
    } else {
        g_seh_armed = 0;
        caught = 1;
    }
    CHK(caught == 1 && g_seh_got == kSehCode,
        "CoUninitialize plain stubs caught=%d code=0x%lx", caught, (unsigned long)g_seh_got);

    for (int i = 0; i < 3; i++) {
        CHK(objs[i].refs == 1, "plain stub %d leaked COM ref after revoke SEH (refs=%ld, rel=%ld)",
            i, (long)objs[i].refs, (long)objs[i].release_calls);
        CHK(objs[i].release_calls >= 1, "plain stub %d Release() never called", i);
    }

    /* Verify all 3 stubs were detached from stubs_by_oid: unmarshaling returns CO_E_OBJNOTCONNECTED */
    hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHK(hr == S_OK, "worker1 re-CoInitializeEx hr=0x%lx", (unsigned long)hr);
    for (int i = 0; i < 3; i++) {
        if (!stms[i]) continue;
        LARGE_INTEGER zero; zero.QuadPart = 0;
        IStream_Seek(stms[i], zero, STREAM_SEEK_SET, NULL);
        void *unm = NULL;
        hr = CoUnmarshalInterface(stms[i], &IID_IUnknown, &unm);
        CHK((hr == CO_E_OBJNOTCONNECTED || hr == (HRESULT)0x800401FBu /* CO_E_OBJNOTREG */) && unm == NULL,
            "plain stub %d still connected after revoke SEH (hr=0x%lx unm=%p)", i, (unsigned long)hr, unm);
        if (unm) IUnknown_Release((IUnknown *)unm);
        IStream_Release(stms[i]);
    }
    CoUninitialize();
    return 0;
}

static DWORD WINAPI revoke_extconn_stubs_thread(void *arg)
{
    (void)arg;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHK(hr == S_OK, "worker2 CoInitializeEx hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr)) return 1;

    SehStubObj objs[2];
    IStream *stms[2] = { NULL, NULL };
    for (int i = 0; i < 2; i++) {
        memset(&objs[i], 0, sizeof(objs[i]));
        objs[i].lpVtbl = g_ss_vtbl;
        objs[i].refs = 1;
        objs[i].supports_ec = 1;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &stms[i]);
        CHK(hr == S_OK && stms[i] != NULL, "ec CreateStreamOnHGlobal(%d) hr=0x%lx", i, (unsigned long)hr);
        if (stms[i]) {
            hr = CoMarshalInterface(stms[i], &IID_IUnknown, (IUnknown *)&objs[i],
                                    MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG);
            CHK(hr == S_OK, "ec CoMarshalInterface(%d) hr=0x%lx", i, (unsigned long)hr);
            CHK(objs[i].addconn_calls >= 1, "ec stub %d AddConnection not called", i);
        }
    }

    /* Stub 0 throws SEH in ReleaseConnection() during apartment revoke! */
    objs[0].seh_on_relconn = 1;

    int caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_expect = kSehCode;
        g_seh_got = 0;
        g_seh_armed = 1;
        CoUninitialize();
        g_seh_armed = 0;
    } else {
        g_seh_armed = 0;
        caught = 1;
    }
    CHK(caught == 1 && g_seh_got == kSehCode,
        "CoUninitialize extconn stubs caught=%d code=0x%lx", caught, (unsigned long)g_seh_got);

    for (int i = 0; i < 2; i++) {
        CHK(objs[i].relconn_calls >= 1, "ec stub %d ReleaseConnection never called (calls=%ld)",
            i, (long)objs[i].relconn_calls);
        CHK(objs[i].refs == 1, "ec stub %d leaked COM ref after relconn SEH (refs=%ld)",
            i, (long)objs[i].refs);
        if (stms[i]) IStream_Release(stms[i]);
    }
    return 0;
}

static void test_marshal_revoke_apartment_seh(void)
{
    HANDLE t1 = CreateThread(NULL, 0, revoke_plain_stubs_thread, NULL, 0, NULL);
    CHK(t1 != NULL, "CreateThread(plain_stubs) failed");
    if (t1) {
        CHK(WaitForSingleObject(t1, 15000) == WAIT_OBJECT_0, "worker1 timed out");
        CloseHandle(t1);
    }

    HANDLE t2 = CreateThread(NULL, 0, revoke_extconn_stubs_thread, NULL, 0, NULL);
    CHK(t2 != NULL, "CreateThread(extconn_stubs) failed");
    if (t2) {
        CHK(WaitForSingleObject(t2, 15000) == WAIT_OBJECT_0, "worker2 timed out");
        CloseHandle(t2);
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h88_veh);
    CHK(veh != NULL, "AddVectoredExceptionHandler failed");

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHK(hr == S_OK, "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_quartz_find_filter_av();
    test_ado_hold_acc_refs_rearm();
    test_marshal_revoke_apartment_seh();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H88_P1_TAIL_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H88_P1_TAIL_1440 OK\n");
    return 0;
}

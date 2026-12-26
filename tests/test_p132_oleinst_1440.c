/*
 * Regression test for Push 132 OLE / Installers / Metadata / MSHTML pack:
 *  - H17G-3: ObjrefMoniker SelfPin, ctor AddRef SEH/tt_poke, IsEqual guest IID + SelfPin, GetDisplayName SelfPin + tt_poke
 *  - H17G-4: DataCache::{Cache,InitNew,Load} & DefaultHandler::Run SelfPin + DataCache::Load pwcsName guard-page OOB + SEH cleanup
 *  - SIB-ALIM-14: ole32_ext (>16 MiB VT_BLOB, >8M WCHAR StringStream) & oleclip (>64 MiB IStream clipboard)
 *  - SIB-FCAP-11: mspatcha GetFilePatchSignature{W,A,ByHandle} streaming >256 MiB sparse PE + PE normalization
 *  - SIB-FCAP-8: rometadata IMetaDataDispenser::OpenScope targeted pread on >64 MiB sparse PE
 *  - H17H-9 + SIB-ALIM-17: mshtml GetElementTagId post-AppCall tt_poke, LoadHistory guest staging, >4 MiB PersistStreamInit::Load
 *  - H17H-9 + art-limit: inetcomm HrSaveAttachToFile >16 MiB stream + post-AppCall tt_poke
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleidl.h>
#include <oaidl.h>
#include <ocidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int is_guest_ptr(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#endif
    return 1;
}

static void delete_temp_file_w(const WCHAR *path)
{
    if (path && path[0]) DeleteFileW(path);
}

/* ============================================================================
 * 1. H17G-3: ObjrefMoniker (CreateObjrefMoniker, ComposeWith, IsEqual, GetDisplayName)
 * ============================================================================ */

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    void *protect_page;
    int bad_qi_iid;
    int qi_calls;
} ObjrefTestUnk;

static HRESULT STDMETHODCALLTYPE ot_unk_qi(IUnknown *This, REFIID riid, void **ppv)
{
    ObjrefTestUnk *self = (ObjrefTestUnk *)This;
    self->qi_calls++;
    if (!is_guest_ptr(riid)) self->bad_qi_iid = 1;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&self->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE ot_unk_addref(IUnknown *This)
{
    ObjrefTestUnk *self = (ObjrefTestUnk *)This;
    if (self->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(self->protect_page, 4096, PAGE_READONLY, &oldp);
        self->protect_page = NULL;
    }
    return (ULONG)InterlockedIncrement(&self->refs);
}

static ULONG STDMETHODCALLTYPE ot_unk_release(IUnknown *This)
{
    ObjrefTestUnk *self = (ObjrefTestUnk *)This;
    return (ULONG)InterlockedDecrement(&self->refs);
}

static IUnknownVtbl g_ot_unk_vtbl = { ot_unk_qi, ot_unk_addref, ot_unk_release };

/* Custom IMarshal object whose MarshalInterface drops moniker ref and protects out page */
typedef struct {
    IMarshalVtbl *lpVtbl;
    LONG refs;
    IMoniker *release_mk;
    void *protect_page;
    int release_mdata_called;
} MarshalDropObj;

static HRESULT STDMETHODCALLTYPE md_qi(IMarshal *This, REFIID riid, void **ppv)
{
    MarshalDropObj *self = (MarshalDropObj *)This;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMarshal)) {
        InterlockedIncrement(&self->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE md_addref(IMarshal *This) { return (ULONG)InterlockedIncrement(&((MarshalDropObj *)This)->refs); }
static ULONG STDMETHODCALLTYPE md_release(IMarshal *This) { return (ULONG)InterlockedDecrement(&((MarshalDropObj *)This)->refs); }
static const GUID CLSID_P132_MDO = { 0x77132001, 0x1440, 0x4444, { 0x99,0x01,0x02,0x03,0x04,0x05,0x06,0x07 } };

static HRESULT STDMETHODCALLTYPE md_get_unmarshal_cls(IMarshal *This, REFIID r, void *pv, DWORD dw, void *pv2, DWORD mf, CLSID *pc)
{
    (void)This; (void)r; (void)pv; (void)dw; (void)pv2; (void)mf;
    if (pc) *pc = CLSID_P132_MDO;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE md_get_size_max(IMarshal *This, REFIID r, void *pv, DWORD dw, void *pv2, DWORD mf, DWORD *ps)
{
    (void)This; (void)r; (void)pv; (void)dw; (void)pv2; (void)mf;
    if (ps) *ps = 32;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE md_marshal_iface(IMarshal *This, IStream *pstm, REFIID r, void *pv, DWORD dw, void *pv2, DWORD mf)
{
    MarshalDropObj *self = (MarshalDropObj *)This;
    (void)r; (void)pv; (void)dw; (void)pv2; (void)mf;
    if (self->release_mk) {
        IMoniker *m = self->release_mk;
        self->release_mk = NULL;
        IMoniker_Release(m);
    }
    if (self->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(self->protect_page, 4096, PAGE_READONLY, &oldp);
        self->protect_page = NULL;
    }
    static const BYTE payload[8] = { 'M','A','R','S','H','A','L','1' };
    ULONG w = 0;
    return IStream_Write(pstm, payload, sizeof(payload), &w);
}
static HRESULT STDMETHODCALLTYPE md_unmarshal_iface(IMarshal *This, IStream *pstm, REFIID r, void **ppv)
{ (void)This; (void)pstm; (void)r; if (ppv) *ppv = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE md_release_data(IMarshal *This, IStream *pstm)
{
    (void)pstm;
    ((MarshalDropObj *)This)->release_mdata_called++;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE md_disconnect(IMarshal *This, DWORD dw) { (void)This; (void)dw; return S_OK; }

static IMarshalVtbl g_md_vtbl = {
    md_qi, md_addref, md_release,
    md_get_unmarshal_cls, md_get_size_max, md_marshal_iface,
    md_unmarshal_iface, md_release_data, md_disconnect
};

/* Custom IMoniker whose IsSystemMoniker drops caller's last ref on target ObjrefMoniker */
typedef struct {
    IMonikerVtbl *lpVtbl;
    LONG refs;
    IMoniker *release_mk;
} DropRightMoniker;

static HRESULT STDMETHODCALLTYPE dr_qi(IMoniker *This, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPersist) ||
        IsEqualIID(r, &IID_IPersistStream) || IsEqualIID(r, &IID_IMoniker)) {
        InterlockedIncrement(&((DropRightMoniker *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dr_addref(IMoniker *This) { return (ULONG)InterlockedIncrement(&((DropRightMoniker *)This)->refs); }
static ULONG STDMETHODCALLTYPE dr_release(IMoniker *This) { return (ULONG)InterlockedDecrement(&((DropRightMoniker *)This)->refs); }
static HRESULT STDMETHODCALLTYPE dr_get_clsid(IMoniker *This, CLSID *pc) { (void)This; if (pc) memset(pc, 0, sizeof(*pc)); return S_OK; }
static HRESULT STDMETHODCALLTYPE dr_is_dirty(IMoniker *This) { (void)This; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE dr_load(IMoniker *This, IStream *s) { (void)This; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE dr_save(IMoniker *This, IStream *s, BOOL b) { (void)This; (void)s; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE dr_get_sz(IMoniker *This, ULARGE_INTEGER *u) { (void)This; if (u) u->QuadPart = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE dr_bind_obj(IMoniker *This, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)This;(void)b;(void)l;(void)r; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dr_bind_stg(IMoniker *This, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)This;(void)b;(void)l;(void)r; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dr_reduce(IMoniker *This, IBindCtx *b, DWORD h, IMoniker **l, IMoniker **o) { (void)This;(void)b;(void)h;(void)l; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dr_compose(IMoniker *This, IMoniker *r, BOOL f, IMoniker **o) { (void)This;(void)r;(void)f; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dr_enum(IMoniker *This, BOOL f, IEnumMoniker **o) { (void)This;(void)f; if(o)*o=NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE dr_isequal(IMoniker *This, IMoniker *o) { (void)This;(void)o; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE dr_hash(IMoniker *This, DWORD *h) { (void)This; if(h)*h=1; return S_OK; }
static HRESULT STDMETHODCALLTYPE dr_isrun(IMoniker *This, IBindCtx *b, IMoniker *l, IMoniker *n) { (void)This;(void)b;(void)l;(void)n; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE dr_gettime(IMoniker *This, IBindCtx *b, IMoniker *l, FILETIME *f) { (void)This;(void)b;(void)l;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dr_inverse(IMoniker *This, IMoniker **o) { (void)This; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dr_common(IMoniker *This, IMoniker *o, IMoniker **p) { (void)This;(void)o; if(p)*p=NULL; return MK_E_NOPREFIX; }
static HRESULT STDMETHODCALLTYPE dr_relpath(IMoniker *This, IMoniker *o, IMoniker **p) { (void)This;(void)o; if(p)*p=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dr_getdisp(IMoniker *This, IBindCtx *b, IMoniker *l, LPOLESTR *o) { (void)This;(void)b;(void)l; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dr_parsedisp(IMoniker *This, IBindCtx *b, IMoniker *l, LPOLESTR s, ULONG *e, IMoniker **o) { (void)This;(void)b;(void)l;(void)s;(void)e; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dr_issys(IMoniker *This, DWORD *pdw)
{
    DropRightMoniker *self = (DropRightMoniker *)This;
    if (self->release_mk) {
        IMoniker *m = self->release_mk;
        self->release_mk = NULL;
        IMoniker_Release(m);
    }
    if (pdw) *pdw = MKSYS_NONE;
    return S_FALSE;
}

static IMonikerVtbl g_dr_vtbl = {
    dr_qi, dr_addref, dr_release, dr_get_clsid, dr_is_dirty, dr_load, dr_save, dr_get_sz,
    dr_bind_obj, dr_bind_stg, dr_reduce, dr_compose, dr_enum, dr_isequal, dr_hash,
    dr_isrun, dr_gettime, dr_inverse, dr_common, dr_relpath, dr_getdisp, dr_parsedisp, dr_issys
};

typedef struct { IClassFactoryVtbl *lpVtbl; LONG refs; IUnknown *target; } MdoCF;
static HRESULT STDMETHODCALLTYPE mcf_qi(IClassFactory *T, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) {
        InterlockedIncrement(&((MdoCF *)T)->refs);
        *ppv = T;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mcf_ar(IClassFactory *T) { return (ULONG)InterlockedIncrement(&((MdoCF *)T)->refs); }
static ULONG STDMETHODCALLTYPE mcf_rl(IClassFactory *T) { return (ULONG)InterlockedDecrement(&((MdoCF *)T)->refs); }
static HRESULT STDMETHODCALLTYPE mcf_create(IClassFactory *T, IUnknown *outer, REFIID r, void **ppv)
{
    if (outer) return CLASS_E_NOAGGREGATION;
    return IUnknown_QueryInterface(((MdoCF *)T)->target, r, ppv);
}
static HRESULT STDMETHODCALLTYPE mcf_lock(IClassFactory *T, BOOL f) { (void)T;(void)f; return S_OK; }
static IClassFactoryVtbl g_mdo_cf_vtbl = { mcf_qi, mcf_ar, mcf_rl, mcf_create, mcf_lock };

static void test_h17g3_objref_moniker(void)
{
    typedef HRESULT (WINAPI *comk_t)(IUnknown *, IMoniker **);
    HMODULE hole = GetModuleHandleA("ole32.dll");
    comk_t pCreateObjref = hole ? (comk_t)GetProcAddress(hole, "CreateObjrefMoniker") : NULL;
    CHECK(pCreateObjref != NULL, "GetProcAddress(CreateObjrefMoniker)");
    if (!pCreateObjref) return;

    /* 1a: CreateObjrefMoniker post-AppCall unwritable *out -> E_POINTER, no ref leak */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc page");
    if (page) {
        ObjrefTestUnk u = { &g_ot_unk_vtbl, 1, page, 0, 0 };
        HRESULT hr = pCreateObjref((IUnknown *)&u, (IMoniker **)page);
        CHECK(hr == E_POINTER, "CreateObjrefMoniker unwritable out hr=0x%08lx", (unsigned long)hr);
        CHECK(u.refs == 1, "CreateObjrefMoniker no ref leak refs=%ld", (long)u.refs);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* 1b: ObjrefMoniker::ComposeWith SelfPin across right->IsSystemMoniker */
    {
        ObjrefTestUnk u = { &g_ot_unk_vtbl, 1, NULL, 0, 0 };
        IMoniker *mk = NULL;
        HRESULT hr = pCreateObjref((IUnknown *)&u, &mk);
        CHECK(hr == S_OK && mk != NULL, "CreateObjrefMoniker for ComposeWith");
        if (mk) {
            DropRightMoniker right = { &g_dr_vtbl, 1, mk };
            IMoniker *comp = NULL;
            hr = IMoniker_ComposeWith(mk, (IMoniker *)&right, FALSE, &comp);
            CHECK(SUCCEEDED(hr) && comp != NULL, "ComposeWith SelfPin hr=0x%08lx", (unsigned long)hr);
            if (comp) IMoniker_Release(comp);
            CHECK(u.refs == 1, "ComposeWith cleanup refs=%ld", (long)u.refs);
        }
    }

    /* 1c: ObjrefMoniker::IsEqual SelfPin + guest-stack IID_IUnknown */
    {
        ObjrefTestUnk u1 = { &g_ot_unk_vtbl, 1, NULL, 0, 0 };
        ObjrefTestUnk u2 = { &g_ot_unk_vtbl, 1, NULL, 0, 0 };
        IMoniker *m1 = NULL, *m2 = NULL;
        CHECK(pCreateObjref((IUnknown *)&u1, &m1) == S_OK && m1, "CreateObjref m1");
        CHECK(pCreateObjref((IUnknown *)&u2, &m2) == S_OK && m2, "CreateObjref m2");
        if (m1 && m2) {
            HRESULT hr = IMoniker_IsEqual(m1, m2);
            CHECK(hr == S_FALSE, "IsEqual distinct objs hr=0x%08lx", (unsigned long)hr);
            CHECK(u1.qi_calls >= 1 && !u1.bad_qi_iid, "IsEqual u1 QI guest IID ok (calls=%d bad=%d)", u1.qi_calls, u1.bad_qi_iid);
            CHECK(u2.qi_calls >= 1 && !u2.bad_qi_iid, "IsEqual u2 QI guest IID ok (calls=%d bad=%d)", u2.qi_calls, u2.bad_qi_iid);
            DropRightMoniker other = { &g_dr_vtbl, 1, m1 };
            hr = IMoniker_IsEqual(m1, (IMoniker *)&other);
            CHECK(hr == S_FALSE, "IsEqual SelfPin hr=0x%08lx", (unsigned long)hr);
            IMoniker_Release(m2);
            CHECK(u1.refs == 1 && u2.refs == 1, "IsEqual refs clean u1=%ld u2=%ld", (long)u1.refs, (long)u2.refs);
        }
    }

    /* 1d: ObjrefMoniker::GetDisplayName SelfPin + post-AppCall unwritable *out */
    {
        void *out_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(out_page != NULL, "VirtualAlloc out_page");
        if (out_page) {
            MarshalDropObj mdo = { &g_md_vtbl, 1, NULL, NULL, 0 };
            /* Register factory so CoReleaseMarshalData resolves CLSID_P132_MDO */
            DWORD reg_cookie = 0;
            MdoCF mcf = { &g_mdo_cf_vtbl, 1, (IUnknown *)&mdo };
            CoRegisterClassObject(&CLSID_P132_MDO, (IUnknown *)&mcf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
            IMoniker *mk = NULL;
            HRESULT hr = pCreateObjref((IUnknown *)&mdo, &mk);
            CHECK(hr == S_OK && mk != NULL, "CreateObjrefMoniker for GetDisplayName");
            if (mk) {
                mdo.release_mk = mk;
                mdo.protect_page = out_page;
                hr = IMoniker_GetDisplayName(mk, NULL, NULL, (LPOLESTR *)out_page);
                CHECK(hr == E_POINTER, "GetDisplayName SelfPin + unwritable out hr=0x%08lx", (unsigned long)hr);
                CHECK(mdo.release_mdata_called >= 1, "GetDisplayName released marshal data on tt_poke failure (called=%d)", mdo.release_mdata_called);
                CHECK(mdo.refs == 1, "GetDisplayName refs clean=%ld", (long)mdo.refs);
            }
            if (reg_cookie) CoRevokeClassObject(reg_cookie);
            VirtualFree(out_page, 0, MEM_RELEASE);
        }
    }
}

/* ============================================================================
 * 2. H17G-4: DataCache::{Cache,InitNew,Load} & DefaultHandler::Run
 * ============================================================================ */

typedef struct {
    IEnumSTATSTGVtbl *lpVtbl;
    LONG refs;
    int idx;
    WCHAR *guard_name;
} GuardEnumStg;

static HRESULT STDMETHODCALLTYPE ge_qi(IEnumSTATSTG *This, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumSTATSTG)) {
        InterlockedIncrement(&((GuardEnumStg *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ge_addref(IEnumSTATSTG *This) { return (ULONG)InterlockedIncrement(&((GuardEnumStg *)This)->refs); }
static ULONG STDMETHODCALLTYPE ge_release(IEnumSTATSTG *This) { return (ULONG)InterlockedDecrement(&((GuardEnumStg *)This)->refs); }
static HRESULT STDMETHODCALLTYPE ge_next(IEnumSTATSTG *This, ULONG celt, STATSTG *rgelt, ULONG *pcelt)
{
    GuardEnumStg *self = (GuardEnumStg *)This;
    if (pcelt) *pcelt = 0;
    if (self->idx == 0 && celt >= 1) {
        self->idx = 1;
        memset(rgelt, 0, sizeof(*rgelt));
        rgelt->pwcsName = self->guard_name;
        rgelt->type = STGTY_STREAM;
        if (pcelt) *pcelt = 1;
        return S_OK;
    }
    return S_FALSE;
}
static HRESULT STDMETHODCALLTYPE ge_skip(IEnumSTATSTG *This, ULONG c) { (void)This;(void)c; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE ge_reset(IEnumSTATSTG *This) { ((GuardEnumStg *)This)->idx = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ge_clone(IEnumSTATSTG *This, IEnumSTATSTG **o) { (void)This; if(o)*o=NULL; return E_NOTIMPL; }

static IEnumSTATSTGVtbl g_ge_vtbl = { ge_qi, ge_addref, ge_release, ge_next, ge_skip, ge_reset, ge_clone };

typedef struct {
    IStorageVtbl *lpVtbl;
    LONG refs;
    IUnknown *release_target;
    GuardEnumStg *en;
} DropStg;

static HRESULT STDMETHODCALLTYPE ds_qi(IStorage *This, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStorage)) {
        InterlockedIncrement(&((DropStg *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ds_addref(IStorage *This) { return (ULONG)InterlockedIncrement(&((DropStg *)This)->refs); }
static ULONG STDMETHODCALLTYPE ds_release(IStorage *This) { return (ULONG)InterlockedDecrement(&((DropStg *)This)->refs); }
static HRESULT STDMETHODCALLTYPE ds_cstm(IStorage *T, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStream **o) { (void)T;(void)n;(void)m;(void)r1;(void)r2; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ds_ostm(IStorage *T, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **o) { (void)T;(void)n;(void)r1;(void)m;(void)r2; if(o)*o=NULL; return STG_E_FILENOTFOUND; }
static HRESULT STDMETHODCALLTYPE ds_cstg(IStorage *T, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **o) { (void)T;(void)n;(void)m;(void)r1;(void)r2; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ds_ostg(IStorage *T, const OLECHAR *n, IStorage *p, DWORD m, SNB s, DWORD r, IStorage **o) { (void)T;(void)n;(void)p;(void)m;(void)s;(void)r; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ds_copyto(IStorage *T, DWORD c, const IID *i, SNB s, IStorage *d) { (void)T;(void)c;(void)i;(void)s;(void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ds_move(IStorage *T, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f) { (void)T;(void)n;(void)d;(void)nn;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ds_commit(IStorage *T, DWORD f) { (void)T;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ds_revert(IStorage *T) { (void)T; return S_OK; }
static HRESULT STDMETHODCALLTYPE ds_enum(IStorage *This, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **pp)
{
    DropStg *self = (DropStg *)This;
    (void)r1;(void)r2;(void)r3;
    if (!pp) return E_POINTER;
    if (!self->en) { *pp = NULL; return E_NOTIMPL; }
    InterlockedIncrement(&self->en->refs);
    *pp = (IEnumSTATSTG *)self->en;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ds_destroy(IStorage *T, const OLECHAR *n) { (void)T;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ds_rename(IStorage *T, const OLECHAR *o, const OLECHAR *n) { (void)T;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ds_settimes(IStorage *T, const OLECHAR *n, const FILETIME *a, const FILETIME *b, const FILETIME *c) { (void)T;(void)n;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ds_setcls(IStorage *T, REFCLSID c) { (void)T;(void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE ds_setstate(IStorage *T, DWORD a, DWORD b) { (void)T;(void)a;(void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE ds_stat(IStorage *This, STATSTG *ps, DWORD f)
{
    DropStg *self = (DropStg *)This;
    (void)f;
    if (self->release_target) {
        IUnknown *t = self->release_target;
        self->release_target = NULL;
        IUnknown_Release(t);
    }
    if (ps) memset(ps, 0, sizeof(*ps));
    return S_OK;
}

static IStorageVtbl g_ds_vtbl = {
    ds_qi, ds_addref, ds_release, ds_cstm, ds_ostm, ds_cstg, ds_ostg, ds_copyto, ds_move,
    ds_commit, ds_revert, ds_enum, ds_destroy, ds_rename, ds_settimes, ds_setcls, ds_setstate, ds_stat
};

/* Mock IClassFactory for DefaultHandler::Run */
typedef struct {
    IClassFactoryVtbl *lpVtbl;
    LONG refs;
    IUnknown *release_handler;
    IUnknown *delegate_obj;
    int bad_iid;
} DropCF;

static HRESULT STDMETHODCALLTYPE dcf_qi(IClassFactory *This, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) {
        InterlockedIncrement(&((DropCF *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dcf_addref(IClassFactory *This) { return (ULONG)InterlockedIncrement(&((DropCF *)This)->refs); }
static ULONG STDMETHODCALLTYPE dcf_release(IClassFactory *This) { return (ULONG)InterlockedDecrement(&((DropCF *)This)->refs); }
static HRESULT STDMETHODCALLTYPE dcf_create(IClassFactory *This, IUnknown *outer, REFIID riid, void **ppv)
{
    DropCF *self = (DropCF *)This;
    (void)outer;
    if (!is_guest_ptr(riid)) self->bad_iid = 1;
    if (self->release_handler) {
        IUnknown *h = self->release_handler;
        self->release_handler = NULL;
        IUnknown_Release(h);
    }
    if (!ppv) return E_POINTER;
    IUnknown_AddRef(self->delegate_obj);
    *ppv = self->delegate_obj;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE dcf_lock(IClassFactory *This, BOOL f) { (void)This;(void)f; return S_OK; }

static IClassFactoryVtbl g_dcf_vtbl = { dcf_qi, dcf_addref, dcf_release, dcf_create, dcf_lock };

static void test_h17g4_datacache_defaulthandler(void)
{
    /* 2a: DataCache::InitNew SelfPin */
    {
        IPersistStorage *ps = NULL;
        HRESULT hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IPersistStorage, (void **)&ps);
        CHECK(hr == S_OK && ps != NULL, "CreateDataCache for InitNew");
        if (ps) {
            DropStg stg = { &g_ds_vtbl, 1, (IUnknown *)ps, NULL };
            hr = IPersistStorage_InitNew(ps, (IStorage *)&stg);
            CHECK(hr == S_OK, "DataCache::InitNew SelfPin hr=0x%08lx", (unsigned long)hr);
            CHECK(stg.refs == 1, "DataCache::InitNew stg released cleanly refs=%ld", (long)stg.refs);
        }
    }

    /* 2b: DataCache::Load SelfPin + guard-page pwcsName OOB */
    {
        BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two != NULL, "VirtualAlloc 2 pages");
        if (two) {
            DWORD oldp = 0;
            VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
            WCHAR *edge_name = (WCHAR *)(two + 4096 - 2 * sizeof(WCHAR));
            edge_name[0] = L'A';
            edge_name[1] = 0;

            IPersistStorage *ps = NULL;
            HRESULT hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IPersistStorage, (void **)&ps);
            CHECK(hr == S_OK && ps != NULL, "CreateDataCache for Load");
            if (ps) {
                GuardEnumStg en = { &g_ge_vtbl, 1, 0, edge_name };
                DropStg stg = { &g_ds_vtbl, 1, (IUnknown *)ps, &en };
                hr = IPersistStorage_Load(ps, (IStorage *)&stg);
                CHECK(hr == S_OK, "DataCache::Load guard-page pwcsName + SelfPin hr=0x%08lx", (unsigned long)hr);
                CHECK(en.refs == 1, "DataCache::Load en refs clean=%ld", (long)en.refs);
                CHECK(stg.refs == 1, "DataCache::Load stg refs clean=%ld", (long)stg.refs);
            }
            VirtualFree(two, 0, MEM_RELEASE);
        }
    }

    /* 2c: DefaultHandler::Run SelfPin + guest-stack IID */
    {
        ObjrefTestUnk del = { &g_ot_unk_vtbl, 1, NULL, 0, 0 };
        DropCF cf = { &g_dcf_vtbl, 1, NULL, (IUnknown *)&del, 0 };
        IRunnableObject *ro = NULL;
        HRESULT hr = OleCreateEmbeddingHelper(&CLSID_NULL, NULL, EMBDHLP_INPROC_HANDLER | EMBDHLP_DELAYCREATE,
                                              (IClassFactory *)&cf, &IID_IRunnableObject, (void **)&ro);
        CHECK(hr == S_OK && ro != NULL, "OleCreateEmbeddingHelper hr=0x%08lx", (unsigned long)hr);
        if (ro) {
            cf.release_handler = (IUnknown *)ro;
            hr = IRunnableObject_Run(ro, NULL);
            CHECK(hr == S_OK, "DefaultHandler::Run SelfPin hr=0x%08lx", (unsigned long)hr);
            CHECK(!cf.bad_iid, "DefaultHandler::Run passed guest-accessible IID");
            CHECK(cf.refs == 1 && del.refs == 1, "DefaultHandler::Run refs clean cf=%ld del=%ld", (long)cf.refs, (long)del.refs);
        }
    }
}

/* ============================================================================
 * 3. SIB-ALIM-14: ole32_ext (>16 MiB VT_BLOB, >8M WCHAR StringStream) & oleclip (>64 MiB stream)
 * ============================================================================ */

/* Synthetic 65 MiB IStream for oleclip MAX_CLIP_STREAM test */
typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    ULONGLONG size;
    ULONGLONG pos;
} BigClipStream;

static HRESULT STDMETHODCALLTYPE bcs_qi(IStream *This, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&((BigClipStream *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE bcs_addref(IStream *This) { return (ULONG)InterlockedIncrement(&((BigClipStream *)This)->refs); }
static ULONG STDMETHODCALLTYPE bcs_release(IStream *This) { return (ULONG)InterlockedDecrement(&((BigClipStream *)This)->refs); }
static HRESULT STDMETHODCALLTYPE bcs_read(IStream *This, void *pv, ULONG cb, ULONG *pcbRead)
{
    BigClipStream *self = (BigClipStream *)This;
    if (pcbRead) *pcbRead = 0;
    if (!pv && cb) return STG_E_INVALIDPOINTER;
    if (self->pos >= self->size) return S_FALSE;
    ULONGLONG rem = self->size - self->pos;
    ULONG take = (cb < rem) ? cb : (ULONG)rem;
    memset(pv, 0x41, take);
    if (self->pos == 0 && take >= 2) { ((WCHAR *)pv)[0] = L'X'; }
    if (self->pos + take == self->size && take >= 2) {
        ((BYTE *)pv)[take - 2] = 0;
        ((BYTE *)pv)[take - 1] = 0;
    }
    self->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE bcs_write(IStream *T, const void *p, ULONG c, ULONG *w) { (void)T;(void)p;(void)c;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bcs_seek(IStream *This, LARGE_INTEGER dlib, DWORD org, ULARGE_INTEGER *np)
{
    BigClipStream *self = (BigClipStream *)This;
    LONGLONG base = (org == STREAM_SEEK_SET) ? 0 : (org == STREAM_SEEK_CUR) ? (LONGLONG)self->pos : (LONGLONG)self->size;
    LONGLONG n = base + dlib.QuadPart;
    if (n < 0) return STG_E_INVALIDFUNCTION;
    self->pos = (ULONGLONG)n;
    if (np) np->QuadPart = self->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE bcs_setsize(IStream *T, ULARGE_INTEGER u) { (void)T;(void)u; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bcs_copyto(IStream *T, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)T;(void)d;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bcs_commit(IStream *T, DWORD f) { (void)T;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE bcs_revert(IStream *T) { (void)T; return S_OK; }
static HRESULT STDMETHODCALLTYPE bcs_lock(IStream *T, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)T;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bcs_unlock(IStream *T, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)T;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bcs_stat(IStream *This, STATSTG *ps, DWORD f)
{
    BigClipStream *self = (BigClipStream *)This;
    (void)f;
    if (!ps) return E_POINTER;
    memset(ps, 0, sizeof(*ps));
    ps->type = STGTY_STREAM;
    ps->cbSize.QuadPart = self->size;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE bcs_clone(IStream *T, IStream **o) { (void)T; if(o)*o=NULL; return E_NOTIMPL; }

static IStreamVtbl g_bcs_vtbl = {
    bcs_qi, bcs_addref, bcs_release, bcs_read, bcs_write, bcs_seek,
    bcs_setsize, bcs_copyto, bcs_commit, bcs_revert, bcs_lock, bcs_unlock, bcs_stat, bcs_clone
};

typedef struct {
    IEnumFORMATETCVtbl *lpVtbl;
    LONG refs;
    int pos;
    FORMATETC fmt;
} SingleFmtEnum;

static HRESULT STDMETHODCALLTYPE sfe_qi(IEnumFORMATETC *This, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumFORMATETC)) {
        InterlockedIncrement(&((SingleFmtEnum *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE sfe_addref(IEnumFORMATETC *This) { return (ULONG)InterlockedIncrement(&((SingleFmtEnum *)This)->refs); }
static ULONG STDMETHODCALLTYPE sfe_release(IEnumFORMATETC *This) { return (ULONG)InterlockedDecrement(&((SingleFmtEnum *)This)->refs); }
static HRESULT STDMETHODCALLTYPE sfe_next(IEnumFORMATETC *This, ULONG n, FORMATETC *out, ULONG *got)
{
    SingleFmtEnum *self = (SingleFmtEnum *)This;
    if (got) *got = 0;
    if (self->pos == 0 && n >= 1) {
        self->pos = 1;
        out[0] = self->fmt;
        if (got) *got = 1;
        return S_OK;
    }
    return S_FALSE;
}
static HRESULT STDMETHODCALLTYPE sfe_skip(IEnumFORMATETC *This, ULONG n) { ((SingleFmtEnum *)This)->pos += (int)n; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE sfe_reset(IEnumFORMATETC *This) { ((SingleFmtEnum *)This)->pos = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE sfe_clone(IEnumFORMATETC *This, IEnumFORMATETC **o) { (void)This; if(o)*o=NULL; return E_NOTIMPL; }
static IEnumFORMATETCVtbl g_sfe_vtbl = { sfe_qi, sfe_addref, sfe_release, sfe_next, sfe_skip, sfe_reset, sfe_clone };

typedef struct {
    IDataObjectVtbl *lpVtbl;
    LONG refs;
    BigClipStream *stm;
    SingleFmtEnum *en;
} BigClipDataObj;

static HRESULT STDMETHODCALLTYPE bcdo_qi(IDataObject *This, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) {
        InterlockedIncrement(&((BigClipDataObj *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE bcdo_addref(IDataObject *This) { return (ULONG)InterlockedIncrement(&((BigClipDataObj *)This)->refs); }
static ULONG STDMETHODCALLTYPE bcdo_release(IDataObject *This) { return (ULONG)InterlockedDecrement(&((BigClipDataObj *)This)->refs); }
static HRESULT STDMETHODCALLTYPE bcdo_getdata(IDataObject *This, FORMATETC *f, STGMEDIUM *m)
{
    BigClipDataObj *self = (BigClipDataObj *)This;
    if (!f || !m) return E_INVALIDARG;
    if (f->cfFormat != CF_UNICODETEXT || !(f->tymed & TYMED_ISTREAM)) return DV_E_FORMATETC;
    self->stm->pos = 0;
    IStream_AddRef((IStream *)self->stm);
    m->tymed = TYMED_ISTREAM;
    m->pstm = (IStream *)self->stm;
    m->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE bcdo_getdatahere(IDataObject *T, FORMATETC *f, STGMEDIUM *m) { (void)T;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bcdo_qgd(IDataObject *T, FORMATETC *f) { (void)T; return (f && f->cfFormat == CF_UNICODETEXT) ? S_OK : DV_E_FORMATETC; }
static HRESULT STDMETHODCALLTYPE bcdo_canon(IDataObject *T, FORMATETC *a, FORMATETC *b) { (void)T; if(b&&a)*b=*a; return DATA_S_SAMEFORMATETC; }
static HRESULT STDMETHODCALLTYPE bcdo_setdata(IDataObject *T, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)T;(void)f;(void)m;(void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bcdo_enum(IDataObject *This, DWORD dir, IEnumFORMATETC **pp)
{
    BigClipDataObj *self = (BigClipDataObj *)This;
    if (dir != DATADIR_GET || !pp) return E_NOTIMPL;
    self->en->pos = 0;
    InterlockedIncrement(&self->en->refs);
    *pp = (IEnumFORMATETC *)self->en;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE bcdo_dadv(IDataObject *T, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)T;(void)f;(void)a;(void)s;(void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE bcdo_dunadv(IDataObject *T, DWORD c) { (void)T;(void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE bcdo_edadv(IDataObject *T, IEnumSTATDATA **o) { (void)T; if(o)*o=NULL; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl g_bcdo_vtbl = {
    bcdo_qi, bcdo_addref, bcdo_release, bcdo_getdata, bcdo_getdatahere, bcdo_qgd,
    bcdo_canon, bcdo_setdata, bcdo_enum, bcdo_dadv, bcdo_dunadv, bcdo_edadv
};

static void test_sib_alim14_ole32_oleclip(void)
{
    HMODULE hole = GetModuleHandleA("ole32.dll");
    CHECK(hole != NULL, "ole32.dll handle");
    if (!hole) return;

    /* 3a: StgConvertVariantToProperty / StgConvertPropertyToVariant >16 MiB VT_BLOB */
    {
        typedef void *(WINAPI *v2p_t)(const PROPVARIANT *, USHORT, void *, ULONG *, DWORD, BOOLEAN, ULONG *);
        typedef BOOLEAN (WINAPI *p2v_t)(const void *, USHORT, PROPVARIANT *, void *);
        v2p_t pV2P = (v2p_t)GetProcAddress(hole, "StgConvertVariantToProperty");
        p2v_t pP2V = (p2v_t)GetProcAddress(hole, "StgConvertPropertyToVariant");
        CHECK(pV2P && pP2V, "StgConvert* procs");
        if (pV2P && pP2V) {
            const ULONG blob_sz = 17u * 1024u * 1024u;
            BYTE *src = (BYTE *)VirtualAlloc(NULL, blob_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(src != NULL, "alloc 17 MiB blob");
            if (src) {
                src[0] = 0x5A;
                src[blob_sz - 1] = 0xA5;
                PROPVARIANT in;
                PropVariantInit(&in);
                in.vt = VT_BLOB;
                in.blob.cbSize = blob_sz;
                in.blob.pBlobData = src;
                ULONG cb = 0;
                void *r = pV2P(&in, 1200, NULL, &cb, 2, FALSE, NULL);
                CHECK(r == NULL && cb >= blob_sz + 8, "V2P(17MiB) query cb=%lu", (unsigned long)cb);
                if (cb >= blob_sz + 8) {
                    BYTE *wire = (BYTE *)VirtualAlloc(NULL, cb, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    CHECK(wire != NULL, "alloc wire");
                    if (wire) {
                        r = pV2P(&in, 1200, wire, &cb, 2, FALSE, NULL);
                        CHECK(r == wire, "V2P(17MiB) encode");
                        PROPVARIANT out;
                        PropVariantInit(&out);
                        pP2V(wire, 1200, &out, NULL);
                        CHECK(out.vt == VT_BLOB && out.blob.cbSize == blob_sz && out.blob.pBlobData &&
                              out.blob.pBlobData[0] == 0x5A && out.blob.pBlobData[blob_sz - 1] == 0xA5,
                              "P2V(17MiB) decode vt=%u cb=%lu", (unsigned)out.vt, (unsigned long)out.blob.cbSize);
                        PropVariantClear(&out);
                        VirtualFree(wire, 0, MEM_RELEASE);
                    }
                }
                VirtualFree(src, 0, MEM_RELEASE);
            }
        }
    }

    /* 3b: WriteStringStream / ReadStringStream >8M WCHAR (18 MiB) */
    {
        typedef HRESULT (WINAPI *wss_t)(IStream *, const WCHAR *);
        typedef HRESULT (WINAPI *rss_t)(IStream *, WCHAR **);
        wss_t pWSS = (wss_t)GetProcAddress(hole, "WriteStringStream");
        rss_t pRSS = (rss_t)GetProcAddress(hole, "ReadStringStream");
        CHECK(pWSS && pRSS, "WriteStringStream/ReadStringStream procs");
        if (pWSS && pRSS) {
            const size_t nchars = 9u * 1024u * 1024u;
            WCHAR *big = (WCHAR *)VirtualAlloc(NULL, (nchars + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(big != NULL, "alloc 9M WCHAR");
            if (big) {
                for (size_t i = 0; i < nchars; i++) big[i] = L'Z';
                big[0] = L'H';
                big[nchars - 1] = L'T';
                big[nchars] = 0;
                IStream *stm = NULL;
                CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
                if (stm) {
                    HRESULT hr = pWSS(stm, big);
                    CHECK(hr == S_OK, "WriteStringStream(9M WCHAR) hr=0x%08lx", (unsigned long)hr);
                    LARGE_INTEGER z = { { 0, 0 } };
                    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                    WCHAR *got = NULL;
                    hr = pRSS(stm, &got);
                    CHECK(hr == S_OK && got && got[0] == L'H' && got[nchars - 1] == L'T' && got[nchars] == 0,
                          "ReadStringStream(9M WCHAR) hr=0x%08lx got=%p", (unsigned long)hr, (void *)got);
                    if (got) CoTaskMemFree(got);
                    IStream_Release(stm);
                }
                VirtualFree(big, 0, MEM_RELEASE);
            }
        }
    }

    /* 3c: oleclip MAX_CLIP_STREAM > 64 MiB (65 MiB TYMED_ISTREAM) */
    {
        BigClipStream bcs = { &g_bcs_vtbl, 1, 65ULL * 1024ULL * 1024ULL, 0 };
        SingleFmtEnum sfe = { &g_sfe_vtbl, 1, 0, { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM } };
        BigClipDataObj dobj = { &g_bcdo_vtbl, 1, &bcs, &sfe };
        HRESULT hr = OleSetClipboard((IDataObject *)&dobj);
        CHECK(hr == S_OK, "OleSetClipboard(65MiB stream) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) {
            hr = OleFlushClipboard();
            CHECK(hr == S_OK, "OleFlushClipboard(65MiB stream) hr=0x%08lx", (unsigned long)hr);
            if (OpenClipboard(NULL)) {
                HANDLE h = GetClipboardData(CF_UNICODETEXT);
                SIZE_T sz = h ? GlobalSize(h) : 0;
                CHECK(h != NULL && sz >= 65u * 1024u * 1024u, "Clipboard 65MiB stream h=%p sz=%lu", h, (unsigned long)sz);
                EmptyClipboard();
                CloseClipboard();
            } else {
                CHECK(0, "OpenClipboard failed");
            }
        }
        OleSetClipboard(NULL);
    }
}

/* ============================================================================
 * 4. SIB-FCAP-11: mspatcha GetFilePatchSignature{W,A,ByHandle} on >256 MiB sparse PE
 * ============================================================================ */

static void test_sib_fcap11_mspatcha(void)
{
    HMODULE hmp = LoadLibraryA("mspatcha.dll");
    CHECK(hmp != NULL, "LoadLibrary(mspatcha.dll)");
    if (!hmp) return;

    typedef BOOL (WINAPI *gfps_w_t)(const WCHAR *, ULONG, void *, ULONG, void *, ULONG, void *, ULONG, WCHAR *);
    typedef BOOL (WINAPI *gfps_a_t)(const char *, ULONG, void *, ULONG, void *, ULONG, void *, ULONG, char *);
    typedef BOOL (WINAPI *gfps_h_t)(HANDLE, ULONG, void *, ULONG, void *, ULONG, void *, ULONG, char *);
    gfps_w_t pW = (gfps_w_t)GetProcAddress(hmp, "GetFilePatchSignatureW");
    gfps_a_t pA = (gfps_a_t)GetProcAddress(hmp, "GetFilePatchSignatureA");
    gfps_h_t pH = (gfps_h_t)GetProcAddress(hmp, "GetFilePatchSignatureByHandle");
    CHECK(pW && pA && pH, "mspatcha GetFilePatchSignature exports");
    if (!pW || !pA || !pH) return;

    WCHAR tdir[MAX_PATH], path_w[MAX_PATH];
    char path_a[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    swprintf(path_w, MAX_PATH, L"%sp132_bigpe_%lu.exe", tdir, (unsigned long)GetCurrentProcessId());
    WideCharToMultiByte(CP_ACP, 0, path_w, -1, path_a, MAX_PATH, NULL, NULL);

    /* Build a minimal valid PE header + sparse body totaling 260 MiB */
    BYTE hdr[512];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 'M'; hdr[1] = 'Z';
    uint32_t lfanew = 0x80;
    memcpy(hdr + 0x3C, &lfanew, 4);
    memcpy(hdr + 0x80, "PE\0\0", 4);
    uint16_t machine = 0x014C; memcpy(hdr + 0x84, &machine, 2);
    uint32_t ts1 = 0x11223344u; memcpy(hdr + 0x88, &ts1, 4);
    uint16_t opt_sz = 224; memcpy(hdr + 0x94, &opt_sz, 2);
    uint16_t magic = 0x010B; memcpy(hdr + 0x98, &magic, 2);
    uint32_t csum1 = 0x55667788u; memcpy(hdr + 0x98 + 64, &csum1, 4);

    HANDLE hf = CreateFileW(path_w, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW 260MiB sparse PE");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, hdr, sizeof(hdr), &wr, NULL);
        LARGE_INTEGER tail_pos;
        tail_pos.QuadPart = 260LL * 1024LL * 1024LL - 16LL;
        SetFilePointerEx(hf, tail_pos, NULL, FILE_BEGIN);
        static const BYTE tail[16] = "P132_BIGPE_TAIL";
        WriteFile(hf, tail, 16, &wr, NULL);
        SetEndOfFile(hf);

        char sig_h[64] = { 0 }, sig_a[64] = { 0 };
        WCHAR sig_w[64] = { 0 };
        BOOL ok_h = pH(hf, 0, NULL, 0, NULL, 0, NULL, sizeof(sig_h), sig_h);
        CHECK(ok_h && strlen(sig_h) == 32, "GetFilePatchSignatureByHandle(260MiB) ok=%d gle=%lu sig=%s",
              ok_h, (unsigned long)GetLastError(), sig_h);
        BOOL ok_a = pA(path_a, 0, NULL, 0, NULL, 0, NULL, sizeof(sig_a), sig_a);
        CHECK(ok_a && strcmp(sig_a, sig_h) == 0, "GetFilePatchSignatureA(260MiB) ok=%d gle=%lu",
              ok_a, (unsigned long)GetLastError());
        BOOL ok_w = pW(path_w, 0, NULL, 0, NULL, 0, NULL, sizeof(sig_w), sig_w);
        char sig_w_a[64] = { 0 };
        WideCharToMultiByte(CP_ACP, 0, sig_w, -1, sig_w_a, sizeof(sig_w_a), NULL, NULL);
        CHECK(ok_w && strcmp(sig_w_a, sig_h) == 0, "GetFilePatchSignatureW(260MiB) ok=%d gle=%lu",
              ok_w, (unsigned long)GetLastError());

        /* Mutate PE timestamp & checksum -> normalized signature MUST remain identical */
        uint32_t ts2 = 0xAABBCCDDu, csum2 = 0x99887766u;
        LARGE_INTEGER z = { { 0, 0 } };
        memcpy(hdr + 0x88, &ts2, 4);
        memcpy(hdr + 0x98 + 64, &csum2, 4);
        SetFilePointerEx(hf, z, NULL, FILE_BEGIN);
        WriteFile(hf, hdr, sizeof(hdr), &wr, NULL);
        char sig_h2[64] = { 0 };
        BOOL ok_h2 = pH(hf, 0, NULL, 0, NULL, 0, NULL, sizeof(sig_h2), sig_h2);
        CHECK(ok_h2 && strcmp(sig_h2, sig_h) == 0, "Normalized 260MiB PE sig invariant (%s vs %s)", sig_h2, sig_h);

        CloseHandle(hf);
    }
    delete_temp_file_w(path_w);
}

/* ============================================================================
 * 5. SIB-FCAP-8: rometadata IMetaDataDispenser::OpenScope on >64 MiB sparse PE
 * ============================================================================ */

static void test_sib_fcap8_openscope(void)
{
    HMODULE hrm = LoadLibraryA("rometadata.dll");
    CHECK(hrm != NULL, "LoadLibrary(rometadata.dll)");
    if (!hrm) return;

    typedef HRESULT (WINAPI *mdgd_t)(REFCLSID, REFIID, void **);
    mdgd_t mdgd = (mdgd_t)GetProcAddress(hrm, "MetaDataGetDispenser");
    CHECK(mdgd != NULL, "MetaDataGetDispenser");
    if (!mdgd) return;

    static const GUID CLSID_CMD = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89,0xCE,0x00,0x80,0xC7,0x92,0xE5,0xD8 } };
    static const GUID IID_MDDEx = { 0x31BCFCE2, 0xDAFB, 0x11D2, { 0x9F,0x81,0x00,0xC0,0x4F,0x79,0xA0,0xA3 } };
    static const GUID IID_MDImp = { 0x7DAC8207, 0xD3AE, 0x4C75, { 0x9B,0x67,0x92,0x80,0x1A,0x49,0x7D,0x44 } };

    typedef struct {
        HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
        ULONG   (STDMETHODCALLTYPE *Release)(void *);
        HRESULT (STDMETHODCALLTYPE *DefineScope)(void *, REFCLSID, DWORD, REFIID, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *OpenScope)(void *, const WCHAR *, DWORD, REFIID, IUnknown **);
        HRESULT (STDMETHODCALLTYPE *OpenScopeOnMemory)(void *, const void *, ULONG, DWORD, REFIID, IUnknown **);
    } IMDDVtbl;

    IUnknown *disp = NULL;
    HRESULT hr = mdgd(&CLSID_CMD, &IID_MDDEx, (void **)&disp);
    CHECK(hr == S_OK && disp != NULL, "MetaDataGetDispenser hr=0x%08lx", (unsigned long)hr);
    if (!disp) return;

    /* Build a minimal valid ECMA-335 BSJB metadata blob containing Module + TypeDef "BigScope.TestType" */
    /* #Strings: \0 "Big.winmd"\0 "BigScope"\0 "TestType"\0 */
    static const char kStrHeap[] = "\0Big.winmd\0BigScope\0TestType\0\0\0"; /* 32 bytes */
    BYTE guid_heap[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    BYTE blob_heap[4] = { 0, 0, 0, 0 };
    /* #~ stream: 24-byte header + 2 row-counts (8 B) + Module row (10 B) + TypeDef row (14 B) = 56 B */
    BYTE tilde[56];
    memset(tilde, 0, sizeof(tilde));
    tilde[4] = 2; tilde[5] = 0; /* major/minor */
    tilde[6] = 0; /* heap_sizes: all 2-byte indices */
    uint64_t valid = (1ULL << 0) | (1ULL << 2); /* Module(0) + TypeDef(2) */
    memcpy(tilde + 8, &valid, 8);
    uint32_t rc0 = 1, rc2 = 1;
    memcpy(tilde + 24, &rc0, 4);
    memcpy(tilde + 28, &rc2, 4);
    /* Module row at +32: Generation(2)=0, Name(2)=1, Mvid(2)=1, EncId(2)=0, EncBaseId(2)=0 */
    uint16_t m_name = 1, m_mvid = 1;
    memcpy(tilde + 34, &m_name, 2);
    memcpy(tilde + 36, &m_mvid, 2);
    /* TypeDef row at +42: Flags(4)=1, Name(2)=20 ("TestType"), Namespace(2)=11 ("BigScope"), Extends(2)=0, FieldList(2)=1, MethodList(2)=1 */
    uint32_t td_flags = 1;
    uint16_t td_name = 20, td_ns = 11, td_fl = 1, td_ml = 1;
    memcpy(tilde + 42, &td_flags, 4);
    memcpy(tilde + 46, &td_name, 2);
    memcpy(tilde + 48, &td_ns, 2);
    memcpy(tilde + 52, &td_fl, 2);
    memcpy(tilde + 54, &td_ml, 2);

    BYTE bsjb[512];
    memset(bsjb, 0, sizeof(bsjb));
    uint32_t sig = 0x424A5342u; memcpy(bsjb + 0, &sig, 4);
    uint16_t maj = 1, min = 1; memcpy(bsjb + 4, &maj, 2); memcpy(bsjb + 6, &min, 2);
    uint32_t vlen = 12; memcpy(bsjb + 12, &vlen, 4);
    memcpy(bsjb + 16, "v4.0.30319\0", 12);
    uint16_t nstms = 4; memcpy(bsjb + 30, &nstms, 2);
    uint32_t sh_pos = 32;
    /* Stream headers: #~ (12B), #Strings (20B), #GUID (16B), #Blob (16B) => total headers end at 32+64 = 96 */
    uint32_t off_tilde = 96, sz_tilde = sizeof(tilde);
    uint32_t off_str   = off_tilde + sz_tilde, sz_str = 32;
    uint32_t off_guid  = off_str + sz_str, sz_guid = sizeof(guid_heap);
    uint32_t off_blob  = off_guid + sz_guid, sz_blob = sizeof(blob_heap);
    uint32_t bsjb_total = off_blob + sz_blob;

    memcpy(bsjb + sh_pos, &off_tilde, 4); memcpy(bsjb + sh_pos + 4, &sz_tilde, 4); memcpy(bsjb + sh_pos + 8, "#~", 3); sh_pos += 12;
    memcpy(bsjb + sh_pos, &off_str, 4);   memcpy(bsjb + sh_pos + 4, &sz_str, 4);   memcpy(bsjb + sh_pos + 8, "#Strings", 9); sh_pos += 20;
    memcpy(bsjb + sh_pos, &off_guid, 4);  memcpy(bsjb + sh_pos + 4, &sz_guid, 4);  memcpy(bsjb + sh_pos + 8, "#GUID", 6); sh_pos += 16;
    memcpy(bsjb + sh_pos, &off_blob, 4);  memcpy(bsjb + sh_pos + 4, &sz_blob, 4);  memcpy(bsjb + sh_pos + 8, "#Blob", 6); sh_pos += 16;
    memcpy(bsjb + off_tilde, tilde, sz_tilde);
    memcpy(bsjb + off_str, kStrHeap, sz_str);
    memcpy(bsjb + off_guid, guid_heap, sz_guid);
    memcpy(bsjb + off_blob, blob_heap, sz_blob);

    /* Place CLR header + BSJB inside a 70 MiB sparse PE at raw offset 68 MiB (0x04400000) */
    WCHAR tdir[MAX_PATH], pe_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    swprintf(pe_path, MAX_PATH, L"%sp132_bigmd_%lu.dll", tdir, (unsigned long)GetCurrentProcessId());

    const uint32_t sec_va  = 0x00002000u;
    const uint32_t sec_raw = 0x04400000u; /* 68 MiB */
    const uint32_t sec_sz  = 0x00001000u;
    BYTE pe_hdr[512];
    memset(pe_hdr, 0, sizeof(pe_hdr));
    pe_hdr[0] = 'M'; pe_hdr[1] = 'Z';
    uint32_t lfanew = 0x80; memcpy(pe_hdr + 0x3C, &lfanew, 4);
    memcpy(pe_hdr + 0x80, "PE\0\0", 4);
    uint16_t mach = 0x014C, nsec = 1, opt_sz = 224;
    memcpy(pe_hdr + 0x84, &mach, 2);
    memcpy(pe_hdr + 0x86, &nsec, 2);
    memcpy(pe_hdr + 0x94, &opt_sz, 2);
    uint16_t magic = 0x010B; memcpy(pe_hdr + 0x98, &magic, 2);
    uint32_t sohdr = 0x200, ndirs = 16;
    memcpy(pe_hdr + 0x98 + 60, &sohdr, 4);
    memcpy(pe_hdr + 0x98 + 92, &ndirs, 4);
    /* DataDirectory[14] (CLR header) at opt_off + 96 + 14*8 */
    uint32_t clr_rva = sec_va, clr_sz = 72;
    memcpy(pe_hdr + 0x98 + 96 + 14 * 8, &clr_rva, 4);
    memcpy(pe_hdr + 0x98 + 96 + 14 * 8 + 4, &clr_sz, 4);
    /* Section header 0 at 0x98 + 224 = 0x178 */
    BYTE *sh = pe_hdr + 0x98 + 224;
    memcpy(sh, ".text\0\0\0", 8);
    memcpy(sh + 8, &sec_sz, 4);
    memcpy(sh + 12, &sec_va, 4);
    memcpy(sh + 16, &sec_sz, 4);
    memcpy(sh + 20, &sec_raw, 4);

    BYTE sec_data[4096];
    memset(sec_data, 0, sizeof(sec_data));
    uint32_t cb_clr = 72, md_rva = sec_va + 0x100u;
    memcpy(sec_data + 0, &cb_clr, 4);
    memcpy(sec_data + 8, &md_rva, 4);
    memcpy(sec_data + 12, &bsjb_total, 4);
    memcpy(sec_data + 0x100u, bsjb, bsjb_total);

    HANDLE hf = CreateFileW(pe_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW 70MiB PE");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, pe_hdr, sizeof(pe_hdr), &wr, NULL);
        LARGE_INTEGER pos; pos.QuadPart = (LONGLONG)sec_raw;
        SetFilePointerEx(hf, pos, NULL, FILE_BEGIN);
        WriteFile(hf, sec_data, sizeof(sec_data), &wr, NULL);
        pos.QuadPart = 70LL * 1024LL * 1024LL;
        SetFilePointerEx(hf, pos, NULL, FILE_BEGIN);
        SetEndOfFile(hf);
        CloseHandle(hf);

        IMDDVtbl *dv = *(IMDDVtbl **)disp;
        IUnknown *imp = NULL;
        hr = dv->OpenScope(disp, pe_path, 0, &IID_MDImp, &imp);
        CHECK(hr == S_OK && imp != NULL, "OpenScope(70MiB PE) hr=0x%08lx imp=%p", (unsigned long)hr, (void *)imp);
        if (imp) {
            void **vt = *(void ***)imp;
            typedef HRESULT (STDMETHODCALLTYPE *find_td_t)(void *, const WCHAR *, uint32_t, uint32_t *);
            uint32_t td = 0;
            hr = ((find_td_t)vt[9])(imp, L"BigScope.TestType", 0, &td);
            CHECK(hr == S_OK && td == 0x02000001u, "FindTypeDefByName(BigScope.TestType) hr=0x%08lx td=0x%08lx",
                  (unsigned long)hr, (unsigned long)td);
            IUnknown_Release(imp);
        }
    }
    delete_temp_file_w(pe_path);
    IUnknown_Release(disp);
}

/* ============================================================================
 * 6. H17H-9 + SIB-ALIM-17: mshtml (GetElementTagId, LoadHistory, >4 MiB Load)
 *    & inetcomm (HrSaveAttachToFile >16 MiB)
 * ============================================================================ */

static const GUID kCLSID_HTMLDocument    = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IMarkupServices   = { 0x3050F4A0, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IPersistHistory   = { 0x91A565C1, 0xE38F, 0x11D0, { 0x94,0xBF,0x00,0xA0,0xC9,0x05,0x5C,0xBF } };
static const GUID kIID_IHTMLDocument2    = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const GUID kIID_IHTMLDocument3    = { 0x3050F485, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

typedef struct {
    void **lpVtbl;
    LONG refs;
    void *protect_page;
} TagElemMock;

static HRESULT STDMETHODCALLTYPE te_qi(void *T, REFIID r, void **p) { (void)T;(void)r; if(p)*p=NULL; return E_NOINTERFACE; }
static ULONG   STDMETHODCALLTYPE te_ar(void *T) { return (ULONG)InterlockedIncrement(&((TagElemMock *)T)->refs); }
static ULONG   STDMETHODCALLTYPE te_rl(void *T) { return (ULONG)InterlockedDecrement(&((TagElemMock *)T)->refs); }
static HRESULT STDMETHODCALLTYPE te_stub(void *T) { (void)T; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE te_get_tag(void *T, BSTR *out)
{
    TagElemMock *self = (TagElemMock *)T;
    if (self->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(self->protect_page, 4096, PAGE_READONLY, &oldp);
        self->protect_page = NULL;
    }
    if (out) *out = SysAllocString(L"DIV");
    return S_OK;
}

typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    const BYTE *data;
    size_t size;
    size_t pos;
    int bad_ptr;
} HistStream;

static HRESULT STDMETHODCALLTYPE hs_qi(IStream *T, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&((HistStream *)T)->refs);
        *ppv = T;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE hs_ar(IStream *T) { return (ULONG)InterlockedIncrement(&((HistStream *)T)->refs); }
static ULONG STDMETHODCALLTYPE hs_rl(IStream *T) { return (ULONG)InterlockedDecrement(&((HistStream *)T)->refs); }
static HRESULT STDMETHODCALLTYPE hs_read(IStream *T, void *pv, ULONG cb, ULONG *got)
{
    HistStream *self = (HistStream *)T;
    if (!is_guest_ptr(pv) || (got && !is_guest_ptr(got))) self->bad_ptr = 1;
    if (got) *got = 0;
    if (self->pos >= self->size) return S_FALSE;
    size_t rem = self->size - self->pos;
    ULONG take = (cb < rem) ? cb : (ULONG)rem;
    memcpy(pv, self->data + self->pos, take);
    self->pos += take;
    if (got) *got = take;
    return take == cb ? S_OK : S_FALSE;
}
static IStreamVtbl g_hs_vtbl = {
    hs_qi, hs_ar, hs_rl, hs_read, bcs_write, bcs_seek,
    bcs_setsize, bcs_copyto, bcs_commit, bcs_revert, bcs_lock, bcs_unlock, bcs_stat, bcs_clone
};

static void test_h17h9_mshtml_and_attach(void)
{
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (doc) {
        /* 6a: MarkupServices::GetElementTagId post-AppCall unwritable ptagId */
        IUnknown *ms = NULL;
        hr = IUnknown_QueryInterface(doc, &kIID_IMarkupServices, (void **)&ms);
        CHECK(hr == S_OK && ms != NULL, "QI IMarkupServices");
        if (ms) {
            void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(pg != NULL, "VirtualAlloc tagId page");
            if (pg) {
                void *te_vtbl[20];
                for (int i = 0; i < 20; i++) te_vtbl[i] = (void *)te_stub;
                te_vtbl[0] = (void *)te_qi;
                te_vtbl[1] = (void *)te_ar;
                te_vtbl[2] = (void *)te_rl;
                te_vtbl[14] = (void *)te_get_tag; /* get_tagName is slot 14 */
                TagElemMock elem = { te_vtbl, 1, pg };
                void **ms_vt = *(void ***)ms;
                /* IMarkupServices::GetElementTagId is slot 16 */
                typedef HRESULT (STDMETHODCALLTYPE *get_tid_t)(void *, void *, DWORD *);
                hr = ((get_tid_t)ms_vt[16])(ms, &elem, (DWORD *)pg);
                CHECK(hr == E_POINTER, "GetElementTagId post-AppCall unwritable ptagId hr=0x%08lx", (unsigned long)hr);
                VirtualFree(pg, 0, MEM_RELEASE);
            }
            IUnknown_Release(ms);
        }

        /* 6b: PersistHistory::LoadHistory guest buffer staging */
        IUnknown *ph = NULL;
        hr = IUnknown_QueryInterface(doc, &kIID_IPersistHistory, (void **)&ph);
        CHECK(hr == S_OK && ph != NULL, "QI IPersistHistory");
        if (ph) {
            const WCHAR *url = L"https://example.test/p132_hist";
            uint32_t ulen = (uint32_t)wcslen(url);
            BYTE hbuf[128];
            memcpy(hbuf, &ulen, 4);
            memcpy(hbuf + 4, url, ulen * sizeof(WCHAR));
            HistStream hstm = { &g_hs_vtbl, 1, hbuf, 4 + ulen * sizeof(WCHAR), 0, 0 };
            void **ph_vt = *(void ***)ph;
            typedef HRESULT (STDMETHODCALLTYPE *load_hist_t)(void *, IStream *, IBindCtx *);
            hr = ((load_hist_t)ph_vt[4])(ph, (IStream *)&hstm, NULL);
            CHECK(hr == S_OK && !hstm.bad_ptr, "LoadHistory hr=0x%08lx bad_ptr=%d", (unsigned long)hr, hstm.bad_ptr);

            IUnknown *doc2 = NULL;
            if (IUnknown_QueryInterface(doc, &kIID_IHTMLDocument2, (void **)&doc2) == S_OK && doc2) {
                void **d2_vt = *(void ***)doc2;
                /* IHTMLDocument2::get_URL is slot 40 */
                typedef HRESULT (STDMETHODCALLTYPE *get_url_t)(void *, BSTR *);
                BSTR got_u = NULL;
                hr = ((get_url_t)d2_vt[40])(doc2, &got_u);
                CHECK(hr == S_OK && got_u && wcscmp(got_u, url) == 0, "LoadHistory applied URL");
                if (got_u) SysFreeString(got_u);
                IUnknown_Release(doc2);
            }
            IUnknown_Release(ph);
        }

        /* 6c: IPersistStreamInit::Load > 4 MiB (4.5 MiB HTML with tail element) */
        IPersistStreamInit *psi = NULL;
        hr = IUnknown_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi);
        CHECK(hr == S_OK && psi != NULL, "QI IPersistStreamInit");
        if (psi) {
            const size_t pad = 4u * 1024u * 1024u + 256u * 1024u;
            const char *head = "<html><body><!--";
            const char *tail = "--><div id=\"tail_45m\">ok</div></body></html>";
            size_t total = strlen(head) + pad + strlen(tail);
            BYTE *html = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(html != NULL, "alloc 4.5MiB HTML");
            if (html) {
                memcpy(html, head, strlen(head));
                memset(html + strlen(head), 'a', pad);
                memcpy(html + strlen(head) + pad, tail, strlen(tail));
                HistStream s = { &g_hs_vtbl, 1, html, total, 0, 0 };
                hr = IPersistStreamInit_Load(psi, (IStream *)&s);
                CHECK(hr == S_OK && !s.bad_ptr, "PersistStreamInit::Load(4.5MiB) hr=0x%08lx bad_ptr=%d", (unsigned long)hr, s.bad_ptr);
                IUnknown *doc3 = NULL;
                if (IUnknown_QueryInterface(doc, &kIID_IHTMLDocument3, (void **)&doc3) == S_OK && doc3) {
                    void **d3_vt = *(void ***)doc3;
                    /* IHTMLDocument3::getElementById is slot 46 */
                    typedef HRESULT (STDMETHODCALLTYPE *gebi_t)(void *, BSTR, IUnknown **);
                    BSTR bid = SysAllocString(L"tail_45m");
                    IUnknown *el = NULL;
                    hr = ((gebi_t)d3_vt[46])(doc3, bid, &el);
                    CHECK(hr == S_OK && el != NULL, "getElementById(tail_45m) past 4MiB hr=0x%08lx el=%p", (unsigned long)hr, (void *)el);
                    if (el) IUnknown_Release(el);
                    SysFreeString(bid);
                    IUnknown_Release(doc3);
                }
                VirtualFree(html, 0, MEM_RELEASE);
            }
            IPersistStreamInit_Release(psi);
        }
        IUnknown_Release(doc);
    }
}

/* File-scope mock helpers for HrSaveAttachToFile 17 MiB test */
static BigClipStream g_attach_17m = { &g_bcs_vtbl, 1, 17ULL * 1024ULL * 1024ULL, 0 };

typedef struct { void **lpVtbl; LONG refs; } AttachMockBody;
typedef struct { void **lpVtbl; LONG refs; AttachMockBody *body; } AttachMockTree;

static HRESULT STDMETHODCALLTYPE amb_get_disp(void *T, LPSTR *out)
{
    (void)T;
    if (!out) return E_POINTER;
    char *s = (char *)CoTaskMemAlloc(32);
    if (!s) return E_OUTOFMEMORY;
    snprintf(s, 32, "p132_att_%lu.bin", (unsigned long)GetCurrentProcessId());
    *out = s;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE amb_get_data(void *T, DWORD enc, IStream **ppstm)
{
    (void)T; (void)enc;
    if (!ppstm) return E_POINTER;
    g_attach_17m.pos = 0;
    IStream_AddRef((IStream *)&g_attach_17m);
    *ppstm = (IStream *)&g_attach_17m;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE amt_bind(void *T, HANDLE h, REFIID r, void **ppv)
{
    AttachMockTree *self = (AttachMockTree *)T;
    (void)h; (void)r;
    if (!ppv) return E_POINTER;
    InterlockedIncrement(&self->body->refs);
    *ppv = self->body;
    return S_OK;
}

static void test_hr_save_attach_17m(void)
{
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    if (!hic) return;
    typedef HRESULT (WINAPI *hsaf_t)(void *, HANDLE, LPWSTR *);
    hsaf_t pHSAF = (hsaf_t)GetProcAddress(hic, "HrSaveAttachToFile");
    if (!pHSAF) return;

    void *mb_vt[40], *mt_vt[24];
    for (int i = 0; i < 40; i++) mb_vt[i] = (void *)te_stub;
    for (int i = 0; i < 24; i++) mt_vt[i] = (void *)te_stub;
    mb_vt[0] = (void *)te_qi; mb_vt[1] = (void *)te_ar; mb_vt[2] = (void *)te_rl;
    mb_vt[30] = (void *)amb_get_disp;
    mb_vt[36] = (void *)amb_get_data;
    mt_vt[0] = (void *)te_qi; mt_vt[1] = (void *)te_ar; mt_vt[2] = (void *)te_rl;
    mt_vt[16] = (void *)amt_bind;

    AttachMockBody mb = { mb_vt, 1 };
    AttachMockTree mt = { mt_vt, 1, &mb };
    LPWSTR out_path = NULL;
    HRESULT hr = pHSAF(&mt, (HANDLE)(uintptr_t)1, &out_path);
    CHECK(hr == S_OK && out_path != NULL, "HrSaveAttachToFile(17MiB) hr=0x%08lx path=%p", (unsigned long)hr, (void *)out_path);
    if (out_path) {
        WIN32_FILE_ATTRIBUTE_DATA fad;
        BOOL ok = GetFileAttributesExW(out_path, GetFileExInfoStandard, &fad);
        ULONGLONG sz = ok ? (((ULONGLONG)fad.nFileSizeHigh << 32) | fad.nFileSizeLow) : 0;
        CHECK(ok && sz == 17ULL * 1024ULL * 1024ULL, "HrSaveAttachToFile(17MiB) file size=%llu", (unsigned long long)sz);
        DeleteFileW(out_path);
        CoTaskMemFree(out_path);
    }
    CHECK(mb.refs == 1 && g_attach_17m.refs == 1, "HrSaveAttachToFile refs clean mb=%ld stm=%ld", (long)mb.refs, (long)g_attach_17m.refs);
}

/* ============================================================================
 * 7. R1 Review Regression Pins (#2-#7):
 *    - #2 DataCache::read_stream_all chunked IStream::Read (<64 KiB, S_OK)
 *    - #3 DataCache::Save & UpdateCache SEH unwind (zero stm / MedBox leaks)
 *    - #4 OleConvertIStorageToOLESTREAM >4 GiB \1Ole10Native fails cleanly
 *    - #6 OpenScopeOnMemory E_POINTER on unreadable PE tail + non-BSJB huge meta_sz
 *    - #7 IHtmlLoadOptions::SetOption >1 MiB fallible TryBuf round-trip
 * ============================================================================ */

struct p132_seh_node { volatile DWORD code; };
#define P132_SEH_CODE 0xE0132440u

#ifdef __x86_64__
int p132_seh_call(void (*fn)(void *), void *arg, struct p132_seh_node *n);
extern char p132_seh_land[];
__asm__(
    ".text\n"
    ".globl p132_seh_call\n"
    ".def p132_seh_call; .scl 2; .type 32; .endef\n"
    ".seh_proc p132_seh_call\n"
    "p132_seh_call:\n"
    "\tsubq $56, %rsp\n"
    "\t.seh_stackalloc 56\n"
    "\t.seh_endprologue\n"
    "\t.seh_handler p132_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n"
    "\tmovq %rcx, %rax\n"
    "\tmovq %rdx, %rcx\n"
    "\tcall *%rax\n"
    "\txorl %eax, %eax\n"
    ".globl p132_seh_land\n"
    "p132_seh_land:\n"
    "\taddq $56, %rsp\n"
    "\tretq\n"
    ".seh_endproc\n");

__attribute__((used))
EXCEPTION_DISPOSITION p132_seh_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct p132_seh_node *n = *(struct p132_seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, p132_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct p132_seh_frame32 {
    struct p132_seh_frame32 *prev;
    void *handler;
    struct p132_seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl p132_seh_handler(EXCEPTION_RECORD *r, struct p132_seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int p132_seh_call(void (*fn)(void *), void *arg, struct p132_seh_node *n)
{
    volatile int caught = 0;
    volatile struct p132_seh_frame32 f;
    f.prev = (struct p132_seh_frame32 *)(uintptr_t)__readfsdword(0);
    f.handler = (void *)p132_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)(uintptr_t)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)(uintptr_t)f.prev);
    return caught;
}
#endif

/* Chunked IStream (returns <=16 bytes per S_OK read) + optional SEH on Write */
typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    const BYTE *data;
    size_t size;
    size_t pos;
    int throw_on_write;
    ULONGLONG fake_stat_sz;
} ChunkSehStream;

static HRESULT STDMETHODCALLTYPE css_qi(IStream *T, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&((ChunkSehStream *)T)->refs);
        *ppv = T;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE css_ar(IStream *T) { return (ULONG)InterlockedIncrement(&((ChunkSehStream *)T)->refs); }
static ULONG STDMETHODCALLTYPE css_rl(IStream *T) { return (ULONG)InterlockedDecrement(&((ChunkSehStream *)T)->refs); }
static HRESULT STDMETHODCALLTYPE css_read(IStream *T, void *pv, ULONG cb, ULONG *got)
{
    ChunkSehStream *self = (ChunkSehStream *)T;
    if (got) *got = 0;
    if (self->pos >= self->size) return S_FALSE;
    size_t rem = self->size - self->pos;
    ULONG take = cb < 16u ? cb : 16u;
    if (take > rem) take = (ULONG)rem;
    memcpy(pv, self->data + self->pos, take);
    self->pos += take;
    if (got) *got = take;
    return S_OK; /* Deliberately return S_OK with <cb bytes to test chunked reading! */
}
static HRESULT STDMETHODCALLTYPE css_write(IStream *T, const void *pv, ULONG cb, ULONG *put)
{
    ChunkSehStream *self = (ChunkSehStream *)T;
    (void)pv;
    if (self->throw_on_write) RaiseException(P132_SEH_CODE, 0, 0, NULL);
    if (put) *put = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE css_stat(IStream *T, STATSTG *ps, DWORD f)
{
    ChunkSehStream *self = (ChunkSehStream *)T;
    (void)f;
    if (!ps) return E_POINTER;
    memset(ps, 0, sizeof(*ps));
    ps->type = STGTY_STREAM;
    ps->cbSize.QuadPart = self->fake_stat_sz ? self->fake_stat_sz : (ULONGLONG)self->size;
    return S_OK;
}
static IStreamVtbl g_css_vtbl = {
    css_qi, css_ar, css_rl, css_read, css_write, bcs_seek,
    bcs_setsize, bcs_copyto, bcs_commit, bcs_revert, bcs_lock, bcs_unlock, css_stat, bcs_clone
};

typedef struct {
    IStorageVtbl *lpVtbl;
    LONG refs;
    ChunkSehStream *stm;
    GuardEnumStg *en;
} R1Stg;

static HRESULT STDMETHODCALLTYPE r1s_qi(IStorage *T, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStorage)) {
        InterlockedIncrement(&((R1Stg *)T)->refs);
        *ppv = T;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE r1s_ar(IStorage *T) { return (ULONG)InterlockedIncrement(&((R1Stg *)T)->refs); }
static ULONG STDMETHODCALLTYPE r1s_rl(IStorage *T) { return (ULONG)InterlockedDecrement(&((R1Stg *)T)->refs); }
static HRESULT STDMETHODCALLTYPE r1s_cstm(IStorage *T, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStream **o)
{
    R1Stg *self = (R1Stg *)T;
    (void)n;(void)m;(void)r1;(void)r2;
    if (!o || !self->stm) return E_NOTIMPL;
    InterlockedIncrement(&self->stm->refs);
    *o = (IStream *)self->stm;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE r1s_ostm(IStorage *T, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **o)
{
    R1Stg *self = (R1Stg *)T;
    (void)r1;(void)m;(void)r2;
    if (!o || !self->stm) return STG_E_FILENOTFOUND;
    if (n && (n[0] == 2 || n[0] == 1)) {
        self->stm->pos = 0;
        InterlockedIncrement(&self->stm->refs);
        *o = (IStream *)self->stm;
        return S_OK;
    }
    return STG_E_FILENOTFOUND;
}
static HRESULT STDMETHODCALLTYPE r1s_enum(IStorage *T, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **pp)
{
    R1Stg *self = (R1Stg *)T;
    (void)r1;(void)r2;(void)r3;
    if (!pp || !self->en) return E_NOTIMPL;
    InterlockedIncrement(&self->en->refs);
    *pp = (IEnumSTATSTG *)self->en;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE r1s_stat(IStorage *T, STATSTG *ps, DWORD f)
{
    (void)T; (void)f;
    if (ps) memset(ps, 0, sizeof(*ps));
    return S_OK;
}
static IStorageVtbl g_r1s_vtbl = {
    r1s_qi, r1s_ar, r1s_rl, r1s_cstm, r1s_ostm, ds_cstg, ds_ostg, ds_copyto, ds_move,
    ds_commit, ds_revert, r1s_enum, ds_destroy, ds_rename, ds_settimes, ds_setcls, ds_setstate, r1s_stat
};

typedef struct { IPersistStorage *ps; IStorage *stg; } SaveSehArg;
static void call_ps_save(void *arg)
{
    SaveSehArg *a = (SaveSehArg *)arg;
    IPersistStorage_Save(a->ps, a->stg, FALSE);
}

typedef struct {
    IDataObjectVtbl *lpVtbl;
    LONG refs;
    int call_no;
} ThrowDataObj;

static HRESULT STDMETHODCALLTYPE tdo_qi(IDataObject *T, REFIID r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) {
        InterlockedIncrement(&((ThrowDataObj *)T)->refs);
        *ppv = T;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tdo_ar(IDataObject *T) { return (ULONG)InterlockedIncrement(&((ThrowDataObj *)T)->refs); }
static ULONG STDMETHODCALLTYPE tdo_rl(IDataObject *T) { return (ULONG)InterlockedDecrement(&((ThrowDataObj *)T)->refs); }
static HRESULT STDMETHODCALLTYPE tdo_getdata(IDataObject *T, FORMATETC *f, STGMEDIUM *m)
{
    ThrowDataObj *self = (ThrowDataObj *)T;
    (void)f;
    self->call_no++;
    if (self->call_no == 1) {
        HGLOBAL hg = GlobalAlloc(GHND, 16);
        m->tymed = TYMED_HGLOBAL;
        m->hGlobal = hg;
        m->pUnkForRelease = NULL;
        return S_OK;
    }
    RaiseException(P132_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
static IDataObjectVtbl g_tdo_vtbl = {
    tdo_qi, tdo_ar, tdo_rl, tdo_getdata, bcdo_getdatahere, bcdo_qgd,
    bcdo_canon, bcdo_setdata, bcdo_enum, bcdo_dadv, bcdo_dunadv, bcdo_edadv
};

typedef struct { IOleCache2 *cache; IDataObject *dobj; } UpdSehArg;
static void call_update_cache(void *arg)
{
    UpdSehArg *a = (UpdSehArg *)arg;
    IOleCache2_UpdateCache(a->cache, a->dobj, UPDFCACHE_ALL, NULL);
}

static DWORD WINAPI dummy_olestm_put(void *s, const void *b, DWORD n) { (void)s; (void)b; return n; }

static void test_r1_review_pins(void)
{
    /* Pin #2: DataCache::Load chunked IStream::Read (<64 KiB S_OK chunks) */
    {
        BYTE pres[40 + 128];
        memset(pres, 0, sizeof(pres));
        uint32_t hdr[10] = { 0xFFFFFFFFu, CF_TEXT, 4u, DVASPECT_CONTENT, (uint32_t)-1, 0u, 0u, 100u, 100u, 128u };
        memcpy(pres, hdr, 40);
        for (int i = 0; i < 128; i++) pres[40 + i] = (BYTE)('A' + (i % 26));
        WCHAR pres_name[16] = { 2, 'O', 'l', 'e', 'P', 'r', 'e', 's', '0', '0', '0', 0 };
        WCHAR *co_nm = (WCHAR *)CoTaskMemAlloc(sizeof(pres_name));
        memcpy(co_nm, pres_name, sizeof(pres_name));
        ChunkSehStream cstm = { &g_css_vtbl, 1, pres, sizeof(pres), 0, 0, 0 };
        GuardEnumStg en = { &g_ge_vtbl, 1, 0, co_nm };
        R1Stg stg = { &g_r1s_vtbl, 1, &cstm, &en };

        IPersistStorage *ps = NULL;
        CHECK(CreateDataCache(NULL, &CLSID_NULL, &IID_IPersistStorage, (void **)&ps) == S_OK && ps, "R1#2 CreateDataCache");
        if (ps) {
            CHECK(IPersistStorage_Load(ps, (IStorage *)&stg) == S_OK, "R1#2 Load chunked pres");
            IDataObject *dobj = NULL;
            CHECK(IPersistStorage_QueryInterface(ps, &IID_IDataObject, (void **)&dobj) == S_OK && dobj, "R1#2 QI IDataObject");
            if (dobj) {
                FORMATETC f = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
                STGMEDIUM m; memset(&m, 0, sizeof(m));
                HRESULT hr = IDataObject_GetData(dobj, &f, &m);
                CHECK(hr == S_OK && m.tymed == TYMED_HGLOBAL && m.hGlobal && GlobalSize(m.hGlobal) >= 128,
                      "R1#2 chunked GetData hr=0x%08lx sz=%lu", (unsigned long)hr, m.hGlobal ? (unsigned long)GlobalSize(m.hGlobal) : 0ul);
                if (hr == S_OK && m.hGlobal) {
                    BYTE *p = (BYTE *)GlobalLock(m.hGlobal);
                    CHECK(p && p[0] == 'A' && p[127] == (BYTE)('A' + (127 % 26)), "R1#2 full 128B chunked payload intact");
                    if (p) GlobalUnlock(m.hGlobal);
                    ReleaseStgMedium(&m);
                }
                IDataObject_Release(dobj);
            }
            IPersistStorage_Release(ps);
            CHECK(cstm.refs == 1 && stg.refs == 1, "R1#2 refs clean stm=%ld stg=%ld", (long)cstm.refs, (long)stg.refs);
        }
    }

    /* Pin #3: DataCache::Save & UpdateCache SEH unwind clean up stm and MedBox refs */
    {
        IOleCache2 *cache = NULL;
        CHECK(CreateDataCache(NULL, &CLSID_NULL, &IID_IOleCache2, (void **)&cache) == S_OK && cache, "R1#3 CreateDataCache");
        if (cache) {
            FORMATETC f1 = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            FORMATETC f2 = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            DWORD c1 = 0, c2 = 0;
            CHECK(SUCCEEDED(IOleCache2_Cache(cache, &f1, 0, &c1)), "R1#3 Cache f1");
            CHECK(SUCCEEDED(IOleCache2_Cache(cache, &f2, 0, &c2)), "R1#3 Cache f2");

            ObjrefTestUnk rel_unk = { &g_ot_unk_vtbl, 1, NULL, 0, 0 };
            HGLOBAL hg = GlobalAlloc(GHND, 16);
            STGMEDIUM m; memset(&m, 0, sizeof(m));
            m.tymed = TYMED_HGLOBAL; m.hGlobal = hg; m.pUnkForRelease = (IUnknown *)&rel_unk;
            InterlockedIncrement(&rel_unk.refs); /* ownership transferred to cache */
            CHECK(IOleCache2_SetData(cache, &f1, &m, TRUE) == S_OK, "R1#3 SetData f1");

            /* Save throws SEH during stm->Write -> stm and MedBox must be released */
            IPersistStorage *ps = NULL;
            if (IOleCache2_QueryInterface(cache, &IID_IPersistStorage, (void **)&ps) == S_OK && ps) {
                ChunkSehStream wstm = { &g_css_vtbl, 1, NULL, 0, 0, 1, 0 };
                R1Stg sstg = { &g_r1s_vtbl, 1, &wstm, NULL };
                SaveSehArg sa = { ps, (IStorage *)&sstg };
                struct p132_seh_node sn = { 0 };
                int caught = p132_seh_call(call_ps_save, &sa, &sn);
                CHECK(caught && sn.code == P132_SEH_CODE, "R1#3 Save SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
                CHECK(wstm.refs == 1, "R1#3 Save SEH released stm (refs=%ld)", (long)wstm.refs);
                IPersistStorage_Release(ps);
            }

            /* UpdateCache replaces f1 (pushing old MedBox to drops) then throws SEH on f2 -> drops released! */
            ThrowDataObj tdo = { &g_tdo_vtbl, 1, 0 };
            UpdSehArg ua = { cache, (IDataObject *)&tdo };
            struct p132_seh_node sn2 = { 0 };
            int caught2 = p132_seh_call(call_update_cache, &ua, &sn2);
            CHECK(caught2 && sn2.code == P132_SEH_CODE, "R1#3 UpdateCache SEH caught=%d code=0x%08lx", caught2, (unsigned long)sn2.code);
            CHECK(rel_unk.refs == 1, "R1#3 UpdateCache SEH released old MedBox pUnkForRelease (refs=%ld)", (long)rel_unk.refs);

            IOleCache2_Release(cache);
            GlobalFree(hg);
        }
    }

    /* Pin #4: OleConvertIStorageToOLESTREAM >4 GiB \1Ole10Native returns STG_E_MEDIUMFULL */
    {
        struct { DWORD (WINAPI *Get)(void *, void *, DWORD); DWORD (WINAPI *Put)(void *, const void *, DWORD); } vtbl = { NULL, dummy_olestm_put };
        struct { void *lpstbl; } os = { &vtbl };
        ChunkSehStream huge_nat = { &g_css_vtbl, 1, NULL, 0, 0, 0, 5ULL * 1024ULL * 1024ULL * 1024ULL };
        R1Stg stg = { &g_r1s_vtbl, 1, &huge_nat, NULL };
        HRESULT hr = OleConvertIStorageToOLESTREAM((IStorage *)&stg, (OLESTREAM *)&os);
        CHECK(hr == STG_E_MEDIUMFULL, "R1#4 OleConvertIStorageToOLESTREAM(>4GiB) hr=0x%08lx", (unsigned long)hr);
        CHECK(huge_nat.refs == 1, "R1#4 huge_nat released refs=%ld", (long)huge_nat.refs);
    }

    /* Pin #6: OpenScopeOnMemory E_POINTER on unreadable PE tail + non-BSJB huge meta_sz */
    {
        HMODULE hrm = LoadLibraryA("rometadata.dll");
        typedef HRESULT (WINAPI *mdgd_t)(REFCLSID, REFIID, void **);
        mdgd_t mdgd = hrm ? (mdgd_t)GetProcAddress(hrm, "MetaDataGetDispenser") : NULL;
        static const GUID CLSID_CMD = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89,0xCE,0x00,0x80,0xC7,0x92,0xE5,0xD8 } };
        static const GUID IID_MDDEx = { 0x31BCFCE2, 0xDAFB, 0x11D2, { 0x9F,0x81,0x00,0xC0,0x4F,0x79,0xA0,0xA3 } };
        static const GUID IID_MDImp = { 0x7DAC8207, 0xD3AE, 0x4C75, { 0x9B,0x67,0x92,0x80,0x1A,0x49,0x7D,0x44 } };
        typedef struct {
            HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
            ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
            ULONG   (STDMETHODCALLTYPE *Release)(void *);
            HRESULT (STDMETHODCALLTYPE *DefineScope)(void *, REFCLSID, DWORD, REFIID, IUnknown **);
            HRESULT (STDMETHODCALLTYPE *OpenScope)(void *, const WCHAR *, DWORD, REFIID, IUnknown **);
            HRESULT (STDMETHODCALLTYPE *OpenScopeOnMemory)(void *, const void *, ULONG, DWORD, REFIID, IUnknown **);
        } IMDDVtbl;
        IUnknown *disp = NULL;
        if (mdgd && mdgd(&CLSID_CMD, &IID_MDDEx, (void **)&disp) == S_OK && disp) {
            IMDDVtbl *dv = *(IMDDVtbl **)disp;
            BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (two) {
                memset(two, 0, 4096);
                two[0] = 'M'; two[1] = 'Z';
                uint32_t lf = 0x1000u; memcpy(two + 0x3C, &lf, 4);
                DWORD oldp = 0;
                VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
                IUnknown *imp = NULL;
                HRESULT hr = dv->OpenScopeOnMemory(disp, two, 8192, 0, &IID_MDImp, &imp);
                CHECK(hr == E_POINTER && imp == NULL, "R1#6 OpenScopeOnMemory unreadable PE tail hr=0x%08lx", (unsigned long)hr);
                VirtualFree(two, 0, MEM_RELEASE);
            }
            /* Non-BSJB huge meta_sz in a sparse PE -> immediate CLDB_E_FILE_CORRUPT (no 2 GiB malloc) */
            WCHAR tdir[MAX_PATH], bad_pe[MAX_PATH];
            GetTempPathW(MAX_PATH, tdir);
            swprintf(bad_pe, MAX_PATH, L"%sp132_badmd_%lu.dll", tdir, (unsigned long)GetCurrentProcessId());
            BYTE pe_hdr[512]; memset(pe_hdr, 0, sizeof(pe_hdr));
            pe_hdr[0] = 'M'; pe_hdr[1] = 'Z';
            uint32_t lfanew = 0x80; memcpy(pe_hdr + 0x3C, &lfanew, 4);
            memcpy(pe_hdr + 0x80, "PE\0\0", 4);
            uint16_t mach = 0x014C, nsec = 1, opt_sz = 224, magic = 0x010B;
            memcpy(pe_hdr + 0x84, &mach, 2); memcpy(pe_hdr + 0x86, &nsec, 2);
            memcpy(pe_hdr + 0x94, &opt_sz, 2); memcpy(pe_hdr + 0x98, &magic, 2);
            uint32_t sohdr = 0x200, ndirs = 16, clr_rva = 0x2000u, clr_sz = 72u;
            memcpy(pe_hdr + 0x98 + 60, &sohdr, 4); memcpy(pe_hdr + 0x98 + 92, &ndirs, 4);
            memcpy(pe_hdr + 0x98 + 96 + 14 * 8, &clr_rva, 4); memcpy(pe_hdr + 0x98 + 96 + 14 * 8 + 4, &clr_sz, 4);
            uint32_t s_va = 0x2000u, s_raw = 0x200u, s_sz = 0x7F000000u;
            BYTE *sh = pe_hdr + 0x98 + 224;
            memcpy(sh, ".text\0\0\0", 8);
            memcpy(sh + 8, &s_sz, 4); memcpy(sh + 12, &s_va, 4);
            memcpy(sh + 16, &s_sz, 4); memcpy(sh + 20, &s_raw, 4);
            BYTE clr[256]; memset(clr, 0, sizeof(clr));
            uint32_t cb_clr = 72, md_rva = 0x2080u, md_sz = 0x7E000000u;
            memcpy(clr, &cb_clr, 4); memcpy(clr + 8, &md_rva, 4); memcpy(clr + 12, &md_sz, 4);
            memcpy(clr + 0x80, "NOPE", 4);
            HANDLE hf = CreateFileW(bad_pe, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, pe_hdr, sizeof(pe_hdr), &wr, NULL);
                WriteFile(hf, clr, sizeof(clr), &wr, NULL);
                LARGE_INTEGER eof; eof.QuadPart = 0x7F001000LL;
                SetFilePointerEx(hf, eof, NULL, FILE_BEGIN);
                SetEndOfFile(hf);
                CloseHandle(hf);
                IUnknown *imp = NULL;
                HRESULT hr = dv->OpenScope(disp, bad_pe, 0, &IID_MDImp, &imp);
                CHECK(hr == (HRESULT)0x8013110Eu && imp == NULL, "R1#6 non-BSJB huge meta_sz hr=0x%08lx", (unsigned long)hr);
            }
            delete_temp_file_w(bad_pe);
            IUnknown_Release(disp);
        }
    }

    /* Pin #7: IHtmlLoadOptions::SetOption > 1 MiB (2 MiB fallible TryBuf round-trip) */
    {
        static const GUID kCLSID_HTMLLoadOptions = { 0x18845040, 0x0FA5, 0x11D1, { 0xBA,0x19,0x00,0xC0,0x4F,0xD9,0x12,0xD0 } };
        static const GUID kIID_IHtmlLoadOptions  = { 0xA71A0808, 0x0F88, 0x11D1, { 0xBA,0x19,0x00,0xC0,0x4F,0xD9,0x12,0xD0 } };
        IUnknown *lo = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_HTMLLoadOptions, NULL, CLSCTX_INPROC_SERVER, &kIID_IHtmlLoadOptions, (void **)&lo);
        CHECK(hr == S_OK && lo != NULL, "R1#7 CoCreateInstance HTMLLoadOptions hr=0x%08lx", (unsigned long)hr);
        if (lo) {
            typedef HRESULT (STDMETHODCALLTYPE *qopt_t)(void *, DWORD, void *, ULONG *);
            typedef HRESULT (STDMETHODCALLTYPE *sopt_t)(void *, DWORD, void *, ULONG);
            void **vt = *(void ***)lo;
            const ULONG sz = 2u * 1024u * 1024u;
            BYTE *src = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            BYTE *dst = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (src && dst) {
                src[0] = 0x3C; src[sz - 1] = 0xC3;
                hr = ((sopt_t)vt[4])(lo, 99u, src, sz);
                CHECK(hr == S_OK, "R1#7 SetOption(2MiB) hr=0x%08lx", (unsigned long)hr);
                ULONG got = sz;
                hr = ((qopt_t)vt[3])(lo, 99u, dst, &got);
                CHECK(hr == S_OK && got == sz && dst[0] == 0x3C && dst[sz - 1] == 0xC3,
                      "R1#7 QueryOption(2MiB) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            }
            if (src) VirtualFree(src, 0, MEM_RELEASE);
            if (dst) VirtualFree(dst, 0, MEM_RELEASE);
            IUnknown_Release(lo);
        }
    }
}

int main(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=0x%08lx", (unsigned long)hr);

    test_h17g3_objref_moniker();
    test_h17g4_datacache_defaulthandler();
    test_sib_alim14_ole32_oleclip();
    test_sib_fcap11_mspatcha();
    test_sib_fcap8_openscope();
    test_h17h9_mshtml_and_attach();
    test_hr_save_attach_17m();
    test_r1_review_pins();

    OleUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_P132_OLEINST_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P132_OLEINST_1440 OK\n");
    return 0;
}

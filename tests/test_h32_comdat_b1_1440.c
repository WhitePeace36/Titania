/*
 * Hunt 32 P1 COMDAT tt_peek_table elimination regression test (w1440-h32-comdat-b1):
 * Verifies live fault-handling / tt_peek_resume recovery and normal operation across
 * the non-COMDAT probe/poke paths in:
 *   1. src/d3drm.cpp (SetSearchPath/AddSearchPath d3drm_peek_len, GetLights/GetElement/GetFaces d3drm_poke)
 *   2. src/p123_com_classes.cpp (SharedPropertyGroupManager/Group/EnumVARIANT p123_poke/p123_poke_copy_done/p123_poke_zero, NewMoniker::RelativePathTo)
 *   3. src/mshtml_doc.cpp (IMarkupContainer2::GetMasterElement, IOleDocument::CreateView, IOleDocumentView::GetInPlaceSite)
 *   4. src/mshtml_activex.cpp (AxPluginSite::InPlaceSiteSub::GetWindowContext & OnPosRectChange, ActiveXHostImpl::forward_get_dispid)
 *   5. src/combase_winrt_co_ext.cpp (probe_hstring via WindowsReplaceString/RoGetActivatableClassRegistration, AggStdMarshalInner::QI)
 *   6. src/d3d10.cpp (StateBlock::GetDevice)
 *   7. src/shell32_pidl.cpp (ShellItem2Impl::GetDisplayName, FsPropertyStoreImpl, TransferStub_s32, sh_vec_grow -> tt::try_vec_grow)
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlobj.h>
#include <d3drm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

static void *g_noaccess = NULL;
static void *g_ro = NULL;

/* ---- Minimal reusable dummy IUnknown (for D3D10CreateStateBlock & CoGetStdMarshalEx) ---- */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyUnk;

static HRESULT WINAPI dunk_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        IUnknown_AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dunk_addref(IUnknown *iface) { return (ULONG)InterlockedIncrement(&((DummyUnk *)iface)->refs); }
static ULONG WINAPI dunk_release(IUnknown *iface) { return (ULONG)InterlockedDecrement(&((DummyUnk *)iface)->refs); }
static const IUnknownVtbl g_dunk_vtbl = { dunk_qi, dunk_addref, dunk_release };

/* =========================================================================
 * 1. d3drm.cpp
 * ========================================================================= */
static void test_d3drm(void)
{
    HMODULE mod = LoadLibraryA("d3drm.dll");
    CHECK(mod != NULL, "load d3drm.dll");
    if (!mod) return;

    typedef HRESULT (WINAPI *create_fn)(IDirect3DRM **);
    create_fn pCreate = (create_fn)(void *)GetProcAddress(mod, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate export");
    if (!pCreate) return;

    IDirect3DRM *rm = NULL;
    HRESULT hr = pCreate(&rm);
    CHECK(hr == S_OK && rm != NULL, "Direct3DRMCreate hr=%#lx", (unsigned long)hr);
    if (!rm) return;

    /* SetSearchPath / AddSearchPath: d3drm_peek_len fault recovery + valid path */
    hr = IDirect3DRM_SetSearchPath(rm, (LPCSTR)g_noaccess);
    CHECK(hr == E_INVALIDARG, "D3DRM SetSearchPath(noaccess) hr=%#lx", (unsigned long)hr);
    hr = IDirect3DRM_SetSearchPath(rm, "C:\\d3drm_a");
    CHECK(hr == S_OK, "D3DRM SetSearchPath(valid) hr=%#lx", (unsigned long)hr);
    hr = IDirect3DRM_AddSearchPath(rm, (LPCSTR)g_noaccess);
    CHECK(hr == E_INVALIDARG, "D3DRM AddSearchPath(noaccess) hr=%#lx", (unsigned long)hr);
    hr = IDirect3DRM_AddSearchPath(rm, "C:\\d3drm_b");
    CHECK(hr == S_OK, "D3DRM AddSearchPath(valid) hr=%#lx", (unsigned long)hr);

    /* CreateFrame + AddLight + GetLights(RO) + GetElement(RO) */
    IDirect3DRMFrame *frame = NULL;
    IDirect3DRMLight *light = NULL;
    hr = IDirect3DRM_CreateFrame(rm, NULL, &frame);
    CHECK(hr == S_OK && frame != NULL, "D3DRM CreateFrame hr=%#lx", (unsigned long)hr);
    hr = IDirect3DRM_CreateLightRGB(rm, D3DRMLIGHT_AMBIENT, 1.0f, 1.0f, 1.0f, &light);
    CHECK(hr == S_OK && light != NULL, "D3DRM CreateLightRGB hr=%#lx", (unsigned long)hr);
    if (frame && light) {
        hr = IDirect3DRMFrame_AddLight(frame, light);
        CHECK(hr == S_OK, "D3DRM AddLight hr=%#lx", (unsigned long)hr);

        hr = IDirect3DRMFrame_GetLights(frame, (IDirect3DRMLightArray **)g_ro);
        CHECK(FAILED(hr), "D3DRM Frame::GetLights(RO) hr=%#lx", (unsigned long)hr);

        IDirect3DRMLightArray *larr = NULL;
        hr = IDirect3DRMFrame_GetLights(frame, &larr);
        CHECK(hr == S_OK && larr != NULL, "D3DRM Frame::GetLights(valid) hr=%#lx", (unsigned long)hr);
        if (larr) {
            hr = IDirect3DRMLightArray_GetElement(larr, 0, (IDirect3DRMLight **)g_ro);
            CHECK(FAILED(hr), "D3DRM Array::GetElement(RO) hr=%#lx", (unsigned long)hr);
            IDirect3DRMLight *got = NULL;
            hr = IDirect3DRMLightArray_GetElement(larr, 0, &got);
            CHECK(hr == S_OK && got != NULL, "D3DRM Array::GetElement(valid) hr=%#lx", (unsigned long)hr);
            if (got) IDirect3DRMLight_Release(got);
            IDirect3DRMLightArray_Release(larr);
        }
    }
    if (light) IDirect3DRMLight_Release(light);
    if (frame) IDirect3DRMFrame_Release(frame);

    /* MeshBuilder::GetFaces(RO) + valid */
    IDirect3DRMMeshBuilder *mb = NULL;
    hr = IDirect3DRM_CreateMeshBuilder(rm, &mb);
    CHECK(hr == S_OK && mb != NULL, "D3DRM CreateMeshBuilder hr=%#lx", (unsigned long)hr);
    if (mb) {
        IDirect3DRMMeshBuilder2 *mb2 = NULL;
        static const GUID kIID_MB2 = { 0x4516ec77, 0x8f20, 0x11d0, { 0x9b,0x6d,0x00,0x00,0xc0,0x78,0x1b,0xc3 } };
        hr = IDirect3DRMMeshBuilder_QueryInterface(mb, &kIID_MB2, (void **)&mb2);
        CHECK(hr == S_OK && mb2 != NULL, "D3DRM QI MeshBuilder2 hr=%#lx", (unsigned long)hr);
        if (mb2) {
            hr = IDirect3DRMMeshBuilder2_GetFaces(mb2, (IDirect3DRMFaceArray **)g_ro);
            CHECK(FAILED(hr), "D3DRM MeshBuilder2::GetFaces(RO) hr=%#lx", (unsigned long)hr);
            IDirect3DRMFaceArray *farr = NULL;
            hr = IDirect3DRMMeshBuilder2_GetFaces(mb2, &farr);
            CHECK(hr == S_OK && farr != NULL, "D3DRM MeshBuilder2::GetFaces(valid) hr=%#lx", (unsigned long)hr);
            if (farr) IDirect3DRMFaceArray_Release(farr);
            IDirect3DRMMeshBuilder2_Release(mb2);
        }
        IDirect3DRMMeshBuilder_Release(mb);
    }

    IDirect3DRM_Release(rm);
}

/* =========================================================================
 * 2. p123_com_classes.cpp
 * ========================================================================= */
static const GUID kCLSID_SPM_Mgr = { 0x2A005C11, 0xA5DE, 0x11CF, { 0x9E,0x66,0x00,0xAA,0x00,0xA3,0xF4,0x64 } };
static const GUID kIID_ISPM_Mgr   = { 0x2A005C0D, 0xA5DE, 0x11CF, { 0x9E,0x66,0x00,0xAA,0x00,0xA3,0xF4,0x64 } };
static const GUID kCLSID_NewMon   = { 0xECABAFC6, 0x7F19, 0x11D2, { 0x97,0x8E,0x00,0x00,0xF8,0x75,0x7E,0x2A } };

typedef struct ISPMGroup ISPMGroup;
typedef struct ISPMGroupVtbl {
    HRESULT (WINAPI *QI)(ISPMGroup *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISPMGroup *);
    ULONG   (WINAPI *Release)(ISPMGroup *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISPMGroup *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISPMGroup *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISPMGroup *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISPMGroup *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *CreatePropertyByPosition)(ISPMGroup *, INT, VARIANT_BOOL *, IUnknown **);
    HRESULT (WINAPI *get_PropertyByPosition)(ISPMGroup *, INT, IUnknown **);
    HRESULT (WINAPI *CreateProperty)(ISPMGroup *, BSTR, VARIANT_BOOL *, IUnknown **);
    HRESULT (WINAPI *get_Property)(ISPMGroup *, BSTR, IUnknown **);
} ISPMGroupVtbl;
struct ISPMGroup { const ISPMGroupVtbl *lpVtbl; };

typedef struct ISPMMgr ISPMMgr;
typedef struct ISPMMgrVtbl {
    HRESULT (WINAPI *QI)(ISPMMgr *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISPMMgr *);
    ULONG   (WINAPI *Release)(ISPMMgr *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISPMMgr *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISPMMgr *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISPMMgr *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISPMMgr *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *CreatePropertyGroup)(ISPMMgr *, BSTR, LONG *, LONG *, VARIANT_BOOL *, ISPMGroup **);
    HRESULT (WINAPI *get_Group)(ISPMMgr *, BSTR, ISPMGroup **);
    HRESULT (WINAPI *get__NewEnum)(ISPMMgr *, IUnknown **);
} ISPMMgrVtbl;
struct ISPMMgr { const ISPMMgrVtbl *lpVtbl; };

static void test_p123_com_classes(void)
{
    ISPMMgr *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SPM_Mgr, NULL, CLSCTX_INPROC_SERVER, &kIID_ISPM_Mgr, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreate SharedPropertyGroupManager hr=%#lx", (unsigned long)hr);
    if (mgr) {
        BSTR gname = SysAllocString(L"H32ComdatGrp");
        LONG iso = 0, rel = 0;
        VARIANT_BOOL ex = VARIANT_FALSE;
        hr = mgr->lpVtbl->CreatePropertyGroup(mgr, gname, &iso, &rel, &ex, (ISPMGroup **)g_ro);
        CHECK(hr == E_POINTER, "SPM::CreatePropertyGroup(RO) hr=%#lx", (unsigned long)hr);

        ISPMGroup *grp = NULL;
        hr = mgr->lpVtbl->CreatePropertyGroup(mgr, gname, &iso, &rel, &ex, &grp);
        CHECK(hr == S_OK && grp != NULL, "SPM::CreatePropertyGroup(valid) hr=%#lx", (unsigned long)hr);
        if (grp) {
            BSTR pname = SysAllocString(L"P1");
            hr = grp->lpVtbl->CreateProperty(grp, pname, &ex, (IUnknown **)g_ro);
            CHECK(hr == E_POINTER, "SPG::CreateProperty(RO) hr=%#lx", (unsigned long)hr);
            IUnknown *prop = NULL;
            hr = grp->lpVtbl->CreateProperty(grp, pname, &ex, &prop);
            CHECK(hr == S_OK && prop != NULL, "SPG::CreateProperty(valid) hr=%#lx", (unsigned long)hr);
            if (prop) IUnknown_Release(prop);
            SysFreeString(pname);
            grp->lpVtbl->Release(grp);
        }

        hr = mgr->lpVtbl->get__NewEnum(mgr, (IUnknown **)g_ro);
        CHECK(hr == E_POINTER, "SPM::get__NewEnum(RO) hr=%#lx", (unsigned long)hr);
        IUnknown *eunk = NULL;
        hr = mgr->lpVtbl->get__NewEnum(mgr, &eunk);
        CHECK(hr == S_OK && eunk != NULL, "SPM::get__NewEnum(valid) hr=%#lx", (unsigned long)hr);
        if (eunk) {
            IEnumVARIANT *ev = NULL;
            hr = IUnknown_QueryInterface(eunk, &IID_IEnumVARIANT, (void **)&ev);
            CHECK(hr == S_OK && ev != NULL, "SPM Enum QI IEnumVARIANT hr=%#lx", (unsigned long)hr);
            if (ev) {
                /* Exercises p123_poke_copy_done + p123_poke_zero + p123_poke */
                hr = IEnumVARIANT_Next(ev, 1, (VARIANT *)g_ro, NULL);
                CHECK(hr == E_POINTER, "VariantEnumObj::Next(RO rgVar) hr=%#lx", (unsigned long)hr);
                IEnumVARIANT_Reset(ev);
                VARIANT v; VariantInit(&v);
                hr = IEnumVARIANT_Next(ev, 1, &v, (ULONG *)g_ro);
                CHECK(hr == E_POINTER, "VariantEnumObj::Next(RO pFetched) hr=%#lx", (unsigned long)hr);
                VariantClear(&v);
                IEnumVARIANT_Reset(ev);
                ULONG got = 0;
                hr = IEnumVARIANT_Next(ev, 1, &v, &got);
                CHECK(hr == S_OK && got == 1, "VariantEnumObj::Next(valid) hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);
                VariantClear(&v);
                IEnumVARIANT_Release(ev);
            }
            IUnknown_Release(eunk);
        }
        SysFreeString(gname);
        mgr->lpVtbl->Release(mgr);
    }

    IMoniker *mk = NULL;
    hr = CoCreateInstance(&kCLSID_NewMon, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&mk);
    CHECK(hr == S_OK && mk != NULL, "CoCreate NewMoniker hr=%#lx", (unsigned long)hr);
    if (mk) {
        hr = IMoniker_RelativePathTo(mk, mk, (IMoniker **)g_ro);
        CHECK(hr == E_POINTER, "NewMoniker::RelativePathTo(RO) hr=%#lx", (unsigned long)hr);
        IMoniker *rel = NULL;
        hr = IMoniker_RelativePathTo(mk, mk, &rel);
        CHECK(hr == MK_S_HIM && rel != NULL, "NewMoniker::RelativePathTo(valid) hr=%#lx", (unsigned long)hr);
        if (rel) IMoniker_Release(rel);
        IMoniker_Release(mk);
    }
}

/* =========================================================================
 * 3 & 4. mshtml_doc.cpp + mshtml_activex.cpp
 * ========================================================================= */
static const GUID kCLSID_HTMLDocument  = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IMarkupCont2    = { 0x3050F648, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IOleDocument    = { 0xB722BCC5, 0x4E68, 0x101B, { 0xA2,0xBC,0x00,0xAA,0x00,0x40,0x47,0x70 } };
static const GUID kCLSID_H32MockAx     = { 0xA3201440, 0x4D53, 0x4854, { 0x81,0x32,0xC0,0xDA,0x00,0x14,0x40,0x01 } };

static IOleClientSite *g_ax_site = NULL;

typedef struct {
    const IDispatchVtbl *disp_vtbl;
    const IOleObjectVtbl *ole_vtbl;
    LONG refs;
} MockAxObj;

static MockAxObj *ax_from_ole(IOleObject *o) { return (MockAxObj *)((char *)o - offsetof(MockAxObj, ole_vtbl)); }
static HRESULT WINAPI ax_qi(IDispatch *i, REFIID r, void **pp)
{
    MockAxObj *m = (MockAxObj *)i;
    if (!pp) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { InterlockedIncrement(&m->refs); *pp = &m->disp_vtbl; return S_OK; }
    if (IsEqualIID(r, &IID_IOleObject)) { InterlockedIncrement(&m->refs); *pp = &m->ole_vtbl; return S_OK; }
    *pp = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ax_ar(IDispatch *i) { return (ULONG)InterlockedIncrement(&((MockAxObj *)i)->refs); }
static ULONG WINAPI ax_rel(IDispatch *i)
{
    MockAxObj *m = (MockAxObj *)i;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (r == 0) free(m);
    return r;
}
static HRESULT WINAPI ax_gtic(IDispatch *i, UINT *c) { (void)i; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI ax_gti(IDispatch *i, UINT u, LCID l, ITypeInfo **t) { (void)i;(void)u;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ax_gion(IDispatch *i, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)i;(void)r;(void)l;
    if (!names || !ids || !c) return E_INVALIDARG;
    if (wcscmp(names[0], L"ping") == 0) { ids[0] = 7; return S_OK; }
    ids[0] = DISPID_UNKNOWN;
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI ax_inv(IDispatch *i, DISPID id, REFIID r, LCID l, WORD w, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)i;(void)id;(void)r;(void)l;(void)w;(void)dp;(void)res;(void)ei;(void)ae;
    return S_OK;
}
static const IDispatchVtbl g_ax_disp_vtbl = { ax_qi, ax_ar, ax_rel, ax_gtic, ax_gti, ax_gion, ax_inv };

static HRESULT WINAPI axo_qi(IOleObject *o, REFIID r, void **pp) { return ax_qi((IDispatch *)ax_from_ole(o), r, pp); }
static ULONG WINAPI axo_ar(IOleObject *o) { return ax_ar((IDispatch *)ax_from_ole(o)); }
static ULONG WINAPI axo_rel(IOleObject *o) { return ax_rel((IDispatch *)ax_from_ole(o)); }
static HRESULT WINAPI axo_scs(IOleObject *o, IOleClientSite *site)
{
    (void)o;
    if (g_ax_site) { IOleClientSite_Release(g_ax_site); g_ax_site = NULL; }
    if (site) { IOleClientSite_AddRef(site); g_ax_site = site; }
    return S_OK;
}
static HRESULT WINAPI axo_gcs(IOleObject *o, IOleClientSite **s) { (void)o; if (s) *s = NULL; return E_NOTIMPL; }
static HRESULT WINAPI axo_ni0(IOleObject *o) { (void)o; return E_NOTIMPL; }
static HRESULT WINAPI axo_ni1(IOleObject *o, DWORD a) { (void)o;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI axo_ni2(IOleObject *o, void *a, void *b) { (void)o;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI axo_ni3(IOleObject *o, DWORD a, void *b) { (void)o;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI axo_dv(IOleObject *o, LONG v, LPMSG m, IOleClientSite *s, LONG l, HWND h, LPCRECT r)
{
    (void)o;(void)v;(void)m;(void)s;(void)l;(void)h;(void)r;
    return S_OK;
}
static HRESULT WINAPI axo_gms(IOleObject *o, DWORD a, DWORD *b) { (void)o;(void)a; if (b) *b = 0; return S_OK; }
static const IOleObjectVtbl g_ax_ole_vtbl = {
    .QueryInterface = axo_qi,
    .AddRef = axo_ar,
    .Release = axo_rel,
    .SetClientSite = axo_scs,
    .GetClientSite = axo_gcs,
    .SetHostNames = (void *)axo_ni2,
    .Close = (void *)axo_ni1,
    .SetMoniker = (void *)axo_ni3,
    .GetMoniker = (void *)axo_ni3,
    .InitFromData = (void *)axo_ni2,
    .GetClipboardData = (void *)axo_ni3,
    .DoVerb = axo_dv,
    .EnumVerbs = (void *)axo_ni1,
    .Update = axo_ni0,
    .IsUpToDate = axo_ni0,
    .GetUserClassID = (void *)axo_ni1,
    .GetUserType = (void *)axo_ni3,
    .SetExtent = (void *)axo_ni3,
    .GetExtent = (void *)axo_ni3,
    .Advise = (void *)axo_ni2,
    .Unadvise = (void *)axo_ni1,
    .EnumAdvise = (void *)axo_ni1,
    .GetMiscStatus = axo_gms,
    .SetColorScheme = (void *)axo_ni1
};

typedef struct { const IClassFactoryVtbl *lpVtbl; } MockAxCF;
static HRESULT WINAPI mcf_qi(IClassFactory *i, REFIID r, void **pp)
{
    if (!pp) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *pp = i; return S_OK; }
    *pp = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mcf_ar(IClassFactory *i) { (void)i; return 2; }
static ULONG WINAPI mcf_rel(IClassFactory *i) { (void)i; return 1; }
static HRESULT WINAPI mcf_lock(IClassFactory *i, BOOL f) { (void)i;(void)f; return S_OK; }
static HRESULT WINAPI mcf_create(IClassFactory *i, IUnknown *outer, REFIID r, void **pp)
{
    (void)i;
    if (!pp) return E_POINTER;
    *pp = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    MockAxObj *m = (MockAxObj *)calloc(1, sizeof(*m));
    if (!m) return E_OUTOFMEMORY;
    m->disp_vtbl = &g_ax_disp_vtbl;
    m->ole_vtbl = &g_ax_ole_vtbl;
    m->refs = 1;
    HRESULT hr = ax_qi((IDispatch *)m, r, pp);
    ax_rel((IDispatch *)m);
    return hr;
}
static const IClassFactoryVtbl g_mcf_vtbl = { mcf_qi, mcf_ar, mcf_rel, mcf_create, mcf_lock };
static MockAxCF g_mcf = { &g_mcf_vtbl };

static void test_mshtml(void)
{
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreate HTMLDocument hr=%#lx", (unsigned long)hr);
    if (!doc) return;

    /* mshtml_doc: MarkupContSub::GetMasterElement (slot 9 on IMarkupContainer2) */
    IUnknown *mc2 = NULL;
    hr = IUnknown_QueryInterface(doc, &kIID_IMarkupCont2, (void **)&mc2);
    CHECK(hr == S_OK && mc2 != NULL, "HTMLDoc QI IMarkupContainer2 hr=%#lx", (unsigned long)hr);
    if (mc2) {
        typedef HRESULT (WINAPI *gme_fn)(void *, void **);
        gme_fn pGME = (gme_fn)(*(void ***)mc2)[9];
        hr = pGME(mc2, (void **)g_ro);
        CHECK(hr == E_POINTER, "MarkupContSub::GetMasterElement(RO) hr=%#lx", (unsigned long)hr);
        void *master = (void *)(uintptr_t)0x1234;
        hr = pGME(mc2, &master);
        CHECK(hr == S_OK && master == NULL, "MarkupContSub::GetMasterElement(valid) hr=%#lx", (unsigned long)hr);
        IUnknown_Release(mc2);
    }

    /* mshtml_doc: OleDocSub::CreateView + OleDocViewSub::GetInPlaceSite */
    IUnknown *odoc = NULL;
    hr = IUnknown_QueryInterface(doc, &kIID_IOleDocument, (void **)&odoc);
    CHECK(hr == S_OK && odoc != NULL, "HTMLDoc QI IOleDocument hr=%#lx", (unsigned long)hr);
    if (odoc) {
        typedef HRESULT (WINAPI *cv_fn)(void *, IUnknown *, IUnknown *, DWORD, void **);
        typedef HRESULT (WINAPI *gips_fn)(void *, IUnknown **);
        cv_fn pCV = (cv_fn)(*(void ***)odoc)[3];
        hr = pCV(odoc, NULL, NULL, 0, (void **)g_ro);
        CHECK(hr == E_POINTER, "OleDocSub::CreateView(RO) hr=%#lx", (unsigned long)hr);
        IUnknown *view = NULL;
        hr = pCV(odoc, NULL, NULL, 0, (void **)&view);
        CHECK(hr == S_OK && view != NULL, "OleDocSub::CreateView(valid) hr=%#lx", (unsigned long)hr);
        if (view) {
            gips_fn pGIPS = (gips_fn)(*(void ***)view)[4];
            hr = pGIPS(view, (IUnknown **)g_ro);
            CHECK(hr == E_POINTER, "OleDocViewSub::GetInPlaceSite(RO) hr=%#lx", (unsigned long)hr);
            IUnknown_Release(view);
        }
        IUnknown_Release(odoc);
    }

    /* mshtml_activex: host mock ActiveX <object>, exercise AxPluginSite::InPlaceSiteSub */
    DWORD ck = 0;
    hr = CoRegisterClassObject(&kCLSID_H32MockAx, (IUnknown *)&g_mcf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck);
    CHECK(hr == S_OK, "CoRegisterClassObject mock ActiveX hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        IPersistStreamInit *psi = NULL;
        hr = IUnknown_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi);
        if (SUCCEEDED(hr) && psi) {
            const char *html = "<html><body><object id='ax1' classid='clsid:A3201440-4D53-4854-8132-C0DA00144001'></object></body></html>";
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, strlen(html));
            if (hg) {
                void *p = GlobalLock(hg);
                memcpy(p, html, strlen(html));
                GlobalUnlock(hg);
                IStream *stm = NULL;
                if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
                    IPersistStreamInit_Load(psi, stm);
                    IStream_Release(stm);
                } else {
                    GlobalFree(hg);
                }
            }
            IPersistStreamInit_Release(psi);
        }

        CHECK(g_ax_site != NULL, "AxPluginSite captured via SetClientSite");
        if (g_ax_site) {
            IOleInPlaceSite *ips = NULL;
            hr = IOleClientSite_QueryInterface(g_ax_site, &IID_IOleInPlaceSite, (void **)&ips);
            CHECK(hr == S_OK && ips != NULL, "AxPluginSite QI IOleInPlaceSite hr=%#lx", (unsigned long)hr);
            if (ips) {
                hr = IOleInPlaceSite_OnPosRectChange(ips, (const RECT *)g_noaccess);
                CHECK(hr == S_OK, "InPlaceSiteSub::OnPosRectChange(noaccess) hr=%#lx", (unsigned long)hr);

                RECT rc = { 1, 2, 30, 40 };
                hr = IOleInPlaceSite_OnPosRectChange(ips, &rc);
                CHECK(hr == S_OK, "InPlaceSiteSub::OnPosRectChange(valid) hr=%#lx", (unsigned long)hr);

                hr = IOleInPlaceSite_GetWindowContext(ips, (IOleInPlaceFrame **)g_ro, NULL, NULL, NULL, NULL);
                CHECK(hr == E_POINTER, "InPlaceSiteSub::GetWindowContext(RO frame) hr=%#lx", (unsigned long)hr);

                IOleInPlaceFrame *frm = NULL;
                hr = IOleInPlaceSite_GetWindowContext(ips, &frm, (IOleInPlaceUIWindow **)g_ro, NULL, NULL, NULL);
                CHECK(hr == E_POINTER && frm == NULL, "InPlaceSiteSub::GetWindowContext(RO doc rollback) hr=%#lx", (unsigned long)hr);

                IOleInPlaceUIWindow *docw = NULL;
                RECT pr = {0}, cr = {0};
                OLEINPLACEFRAMEINFO fi; memset(&fi, 0, sizeof(fi)); fi.cb = sizeof(fi);
                hr = IOleInPlaceSite_GetWindowContext(ips, &frm, &docw, &pr, &cr, &fi);
                CHECK(hr == S_OK && frm != NULL && docw != NULL && pr.right == 30,
                      "InPlaceSiteSub::GetWindowContext(valid) hr=%#lx right=%ld", (unsigned long)hr, (long)pr.right);
                if (frm) IOleInPlaceFrame_Release(frm);
                if (docw) IOleInPlaceUIWindow_Release(docw);
                IOleInPlaceSite_Release(ips);
            }
            IOleClientSite_Release(g_ax_site);
            g_ax_site = NULL;
        }
        CoRevokeClassObject(ck);
    }

    IUnknown_Release(doc);
}

/* =========================================================================
 * 5. combase_winrt_co_ext.cpp
 * ========================================================================= */
static void test_combase_winrt_co_ext(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "load combase.dll");
    if (!cb) return;

    typedef HRESULT (WINAPI *wcs_fn)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *wds_fn)(void *);
    typedef HRESULT (WINAPI *wrs_fn)(void *, void *, void *, void **);
    typedef HRESULT (WINAPI *roreg_fn)(void *, void **);
    typedef HRESULT (WINAPI *stdm_fn)(IUnknown *, DWORD, IUnknown **);

    wcs_fn   pWCS = (wcs_fn)(void *)GetProcAddress(cb, "WindowsCreateString");
    wds_fn   pWDS = (wds_fn)(void *)GetProcAddress(cb, "WindowsDeleteString");
    wrs_fn   pWRS = (wrs_fn)(void *)GetProcAddress(cb, "WindowsReplaceString");
    roreg_fn pRoR = (roreg_fn)(void *)GetProcAddress(cb, "RoGetActivatableClassRegistration");
    stdm_fn  pSMX = (stdm_fn)(void *)GetProcAddress(cb, "CoGetStdMarshalEx");
    CHECK(pWCS && pWDS && pWRS && pRoR && pSMX, "combase exports resolved");
    if (!pWCS || !pWDS || !pWRS || !pRoR || !pSMX) return;

    /* probe_hstring (moved out of COMDAT) fault recovery + valid call */
    void *hout = (void *)(uintptr_t)1;
    HRESULT hr = pWRS(g_noaccess, NULL, NULL, &hout);
    CHECK(hr == E_INVALIDARG && hout == NULL, "WindowsReplaceString(noaccess HSTRING) hr=%#lx", (unsigned long)hr);

    void *reg = (void *)(uintptr_t)1;
    hr = pRoR(g_noaccess, &reg);
    CHECK(hr == E_INVALIDARG && reg == NULL, "RoGetActivatableClassRegistration(noaccess) hr=%#lx", (unsigned long)hr);

    void *h1 = NULL, *h2 = NULL, *h3 = NULL;
    CHECK(pWCS(L"abc", 3, &h1) == S_OK && pWCS(L"b", 1, &h2) == S_OK && pWCS(L"Z", 1, &h3) == S_OK, "WindowsCreateString");
    hr = pWRS(h1, h2, h3, &hout);
    CHECK(hr == S_OK && hout != NULL, "WindowsReplaceString(valid) hr=%#lx", (unsigned long)hr);
    if (hout) pWDS(hout);
    if (h1) pWDS(h1);
    if (h2) pWDS(h2);
    if (h3) pWDS(h3);

    /* AggStdMarshalInner::QueryInterface(RO) + valid */
    DummyUnk outer = { &g_dunk_vtbl, 1 };
    IUnknown *inner = NULL;
    hr = pSMX((IUnknown *)&outer, 1 /* SMEXF_SERVER */, &inner);
    CHECK(hr == S_OK && inner != NULL, "CoGetStdMarshalEx hr=%#lx", (unsigned long)hr);
    if (inner) {
        hr = IUnknown_QueryInterface(inner, &IID_IMarshal, (void **)g_ro);
        CHECK(hr == E_POINTER, "AggStdMarshalInner::QI(RO) hr=%#lx", (unsigned long)hr);
        void *m = NULL;
        hr = IUnknown_QueryInterface(inner, &IID_IMarshal, &m);
        CHECK(hr == S_OK && m != NULL, "AggStdMarshalInner::QI(valid) hr=%#lx", (unsigned long)hr);
        if (m) IUnknown_Release((IUnknown *)&outer);
        IUnknown_Release(inner);
    }
}

/* =========================================================================
 * 6. d3d10.cpp
 * ========================================================================= */
static void test_d3d10(void)
{
    HMODULE d10 = LoadLibraryA("d3d10.dll");
    CHECK(d10 != NULL, "load d3d10.dll");
    if (!d10) return;

    typedef HRESULT (WINAPI *csb_fn)(IUnknown *, void *, IUnknown **);
    csb_fn pCSB = (csb_fn)(void *)GetProcAddress(d10, "D3D10CreateStateBlock");
    CHECK(pCSB != NULL, "D3D10CreateStateBlock export");
    if (!pCSB) return;

    DummyUnk dev = { &g_dunk_vtbl, 1 };
    BYTE mask[76]; memset(mask, 0, sizeof(mask));
    IUnknown *sb = NULL;
    HRESULT hr = pCSB((IUnknown *)&dev, mask, &sb);
    CHECK(hr == S_OK && sb != NULL, "D3D10CreateStateBlock hr=%#lx", (unsigned long)hr);
    if (sb) {
        typedef HRESULT (WINAPI *gd_fn)(IUnknown *, IUnknown **);
        gd_fn pGD = (gd_fn)(*(void ***)sb)[6];
        hr = pGD(sb, (IUnknown **)g_ro);
        CHECK(hr == E_POINTER, "StateBlock::GetDevice(RO) hr=%#lx", (unsigned long)hr);
        IUnknown *got = NULL;
        hr = pGD(sb, &got);
        CHECK(hr == S_OK && got == (IUnknown *)&dev, "StateBlock::GetDevice(valid) hr=%#lx", (unsigned long)hr);
        if (got) IUnknown_Release(got);
        IUnknown_Release(sb);
    }
    CHECK(dev.refs == 1, "StateBlock dev refcount balanced (%ld)", (long)dev.refs);
}

/* =========================================================================
 * 7. shell32_pidl.cpp
 * ========================================================================= */
static const GUID kIID_IShellItem2    = { 0x7e9fb0d3, 0x919f, 0x4307, { 0xab,0x2e,0x9b,0x18,0x60,0x31,0x0c,0x93 } };
static const GUID kIID_IPropertyStore = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d,0x02,0xcd,0xba,0x1d,0xbd,0xcf,0x99 } };
static const GUID kBHID_Transfer      = { 0xd5e346a1, 0xf753, 0x4932, { 0xb4,0x03,0x45,0x74,0x80,0x0e,0x24,0x98 } };
static const GUID kIID_ITransferSrc   = { 0x00adb003, 0xbde9, 0x45c6, { 0x8e,0x29,0xd0,0x9f,0x93,0x53,0xe1,0x08 } };

static void test_shell32_pidl(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "load shell32.dll");
    if (!sh) return;

    typedef HRESULT (WINAPI *sh_create_fn)(PCWSTR, IBindCtx *, REFIID, void **);
    typedef HRESULT (WINAPI *sh_arr_fn)(UINT, LPCITEMIDLIST *, void **);
    typedef LPITEMIDLIST (WINAPI *il_from_path_fn)(PCWSTR);
    sh_create_fn pCreateItem = (sh_create_fn)(void *)GetProcAddress(sh, "SHCreateItemFromParsingName");
    sh_arr_fn pCreateArr = (sh_arr_fn)(void *)GetProcAddress(sh, "SHCreateShellItemArrayFromIDLists");
    il_from_path_fn pILCreate = (il_from_path_fn)(void *)GetProcAddress(sh, "ILCreateFromPathW");
    CHECK(pCreateItem && pCreateArr && pILCreate, "shell32 exports resolved");
    if (!pCreateItem) return;

    WCHAR tmpdir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (!n) return;

    IUnknown *si2 = NULL;
    HRESULT hr = pCreateItem(tmpdir, NULL, &kIID_IShellItem2, (void **)&si2);
    CHECK(hr == S_OK && si2 != NULL, "SHCreateItemFromParsingName(IShellItem2) hr=%#lx", (unsigned long)hr);
    if (si2) {
        /* ShellItem2Impl::GetDisplayName (slot 5) */
        typedef HRESULT (WINAPI *gdn_fn)(void *, DWORD, WCHAR **);
        gdn_fn pGDN = (gdn_fn)(*(void ***)si2)[5];
        hr = pGDN(si2, 0x80058000u /* SIGDN_FILESYSPATH */, (WCHAR **)g_ro);
        CHECK(hr == E_POINTER, "ShellItem2::GetDisplayName(RO) hr=%#lx", (unsigned long)hr);
        WCHAR *dn = NULL;
        hr = pGDN(si2, 0x80058000u, &dn);
        CHECK(hr == S_OK && dn != NULL, "ShellItem2::GetDisplayName(valid) hr=%#lx", (unsigned long)hr);
        if (dn) CoTaskMemFree(dn);

        /* FsPropertyStoreImpl via IShellItem2::GetPropertyStore (slot 8) */
        typedef HRESULT (WINAPI *gps_fn)(void *, DWORD, REFIID, void **);
        gps_fn pGPS = (gps_fn)(*(void ***)si2)[8];
        IUnknown *ps = NULL;
        hr = pGPS(si2, 0, &kIID_IPropertyStore, (void **)&ps);
        CHECK(hr == S_OK && ps != NULL, "IShellItem2::GetPropertyStore hr=%#lx", (unsigned long)hr);
        if (ps) {
            typedef HRESULT (WINAPI *gc_fn)(void *, DWORD *);
            typedef HRESULT (WINAPI *ga_fn)(void *, DWORD, PROPERTYKEY *);
            typedef HRESULT (WINAPI *gv_fn)(void *, const PROPERTYKEY *, PROPVARIANT *);
            typedef HRESULT (WINAPI *sv_fn)(void *, const PROPERTYKEY *, const PROPVARIANT *);
            gc_fn pGC = (gc_fn)(*(void ***)ps)[3];
            ga_fn pGA = (ga_fn)(*(void ***)ps)[4];
            gv_fn pGV = (gv_fn)(*(void ***)ps)[5];
            sv_fn pSV = (sv_fn)(*(void ***)ps)[6];

            CHECK(pGC(ps, (DWORD *)g_ro) == E_POINTER, "FsPropertyStore::GetCount(RO)");
            DWORD cnt = 0;
            CHECK(pGC(ps, &cnt) == S_OK, "FsPropertyStore::GetCount(valid)");
            CHECK(pGA(ps, 0, (PROPERTYKEY *)g_ro) == E_POINTER, "FsPropertyStore::GetAt(RO)");
            PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
            PROPERTYKEY pk; memset(&pk, 0, sizeof(pk));
            CHECK(pGV(ps, (const PROPERTYKEY *)g_noaccess, &pv) == E_INVALIDARG, "FsPropertyStore::GetValue(noaccess key)");
            CHECK(pGV(ps, &pk, (PROPVARIANT *)g_ro) == E_POINTER, "FsPropertyStore::GetValue(RO pv)");
            CHECK(pSV(ps, (const PROPERTYKEY *)g_noaccess, &pv) == E_INVALIDARG, "FsPropertyStore::SetValue(noaccess key)");
            IUnknown_Release(ps);
        }

        /* TransferStub_s32 via IShellItem::BindToHandler(BHID_Transfer) (slot 3) */
        typedef HRESULT (WINAPI *bth_fn)(void *, IBindCtx *, REFGUID, REFIID, void **);
        bth_fn pBTH = (bth_fn)(*(void ***)si2)[3];
        IUnknown *ts = NULL;
        hr = pBTH(si2, NULL, &kBHID_Transfer, &kIID_ITransferSrc, (void **)&ts);
        CHECK(hr == S_OK && ts != NULL, "IShellItem::BindToHandler(BHID_Transfer) hr=%#lx", (unsigned long)hr);
        if (ts) {
            CHECK(IUnknown_QueryInterface(ts, &kIID_ITransferSrc, (void **)g_ro) == E_POINTER, "TransferStub::QI(RO)");
            typedef HRESULT (WINAPI *adv_fn)(void *, IUnknown *, DWORD *);
            typedef HRESULT (WINAPI *oi_fn)(void *, void *, DWORD, REFIID, void **);
            typedef HRESULT (WINAPI *gddn_fn)(void *, void *, void *, WCHAR **);
            adv_fn pAdv = (adv_fn)(*(void ***)ts)[3];
            oi_fn  pOI  = (oi_fn)(*(void ***)ts)[6];
            gddn_fn pGDDN = (gddn_fn)(*(void ***)ts)[13];

            DummyUnk sink = { &g_dunk_vtbl, 1 };
            CHECK(pAdv(ts, (IUnknown *)&sink, (DWORD *)g_ro) == E_POINTER, "TransferStub::Advise(RO cookie)");
            CHECK(pOI(ts, si2, 0, &kIID_IShellItem2, (void **)g_ro) == E_POINTER, "TransferStub::OpenItem(RO out)");
            void *out_obj = NULL;
            CHECK(pOI(ts, si2, 0, (const GUID *)g_noaccess, &out_obj) == E_INVALIDARG, "TransferStub::OpenItem(noaccess iid)");
            CHECK(pGDDN(ts, si2, NULL, (WCHAR **)g_ro) == E_POINTER, "TransferStub::GetDefaultDestinationName(RO)");
            WCHAR *dname = NULL;
            hr = pGDDN(ts, si2, NULL, &dname);
            CHECK(hr == S_OK && dname != NULL && dname[0] != 0,
                  "TransferStub::GetDefaultDestinationName(valid -> item_display_name) hr=%#lx", (unsigned long)hr);
            if (dname) CoTaskMemFree(dname);
            IUnknown_Release(ts);
        }
        IUnknown_Release(si2);
    }

    /* Exercise unified sh_vec_grow -> tt::try_vec_grow */
    if (pCreateArr && pILCreate) {
        LPITEMIDLIST pidl = pILCreate(tmpdir);
        CHECK(pidl != NULL, "ILCreateFromPathW(tmpdir)");
        if (pidl) {
            LPCITEMIDLIST arr[2] = { pidl, pidl };
            IUnknown *sia = NULL;
            hr = pCreateArr(2, arr, (void **)&sia);
            CHECK(hr == S_OK && sia != NULL, "SHCreateShellItemArrayFromIDLists(2) hr=%#lx", (unsigned long)hr);
            if (sia) IUnknown_Release(sia);
            CoTaskMemFree(pidl);
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noaccess != NULL && g_ro != NULL, "guard pages allocated");
    if (g_noaccess && g_ro) {
        test_d3drm();
        test_p123_com_classes();
        test_mshtml();
        test_combase_winrt_co_ext();
        test_d3d10();
        test_shell32_pidl();
    }
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_ro) VirtualFree(g_ro, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H32_COMDAT_B1_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H32_COMDAT_B1_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}

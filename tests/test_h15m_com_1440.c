/* Regression tests for Hunt-15 P5C COM classes & OLEAut32:
 *   H15G-19: SetOaNoCache disables BSTR caching in oleaut32.cpp
 *   H15M-18 (oleaut32 / oleaut32_var): unprobed VT_BYREF pointers in variant_resolve & VariantCopyInd
 *   H15M-16 / H15M-21 / H15M-31 (p123_com_classes):
 *     - DirectDrawClassFactory::CreateInstance unprobed riid
 *     - SharedPropertyObj::put_Value re-entrant self-Release in mock AddRef
 *     - NewMonikerObj::Save guest-addressable staging buffer (< 0x80000000 on i386)
 *     - DispenserManagerObj::RegisterDispenser post-AppCall PAGE_NOACCESS out-ptr
 *   H15M-17 / H15M-21 / H15M-31 (p2_launcher_ui_classes):
 *     - ExplorerBrowser CommDlgTearOff::GetCurrentFilter unprobed WCHAR*
 *     - UIAnimationVariable::SetTag re-entrant self-Release in mock AddRef
 *     - VirtualShellFolder PropBagTearOff::Load guest-addressable VARIANT* & non-BSTR VariantClear
 *     - UIAutomationRegistrar::RegisterPattern INT32_MAX overflow rejection
 *   H15M-18 / H15M-19 / H15M-21 / H15M-23 / H15M-35 (p4_com_classes):
 *     - ADORecordsetConstruction::put_Rowset hostile rowset returning PAGE_NOACCESS buffers
 *     - UpdateInstaller::put_Updates re-entrant self-Release in mock AddRef
 *     - UpdateInstaller::get_Updates post-AppCall PAGE_NOACCESS out-ptr + refcount balance
 *     - Dx8BufferObj::GetBufferPointer() & SpStream::CopyTo staging buffer (< 0x80000000 on i386)
 *     - SpRecoContextObj::SetNotifyWin32Event + guest CloseHandle + handle-slot reuse ABA safety
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL: " fmt "\n", ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *alloc_noaccess_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(p != NULL, "VirtualAlloc PAGE_NOACCESS failed");
    return p;
}

/* ============================================================================
 * 1. H15G-19: SetOaNoCache disables BSTR 32-byte bucket caching
 * ============================================================================ */
static void test_h15g19_set_oa_no_cache(void)
{
    typedef void (WINAPI *fn_SetOaNoCache)(void);
    HMODULE hOa = LoadLibraryA("oleaut32.dll");
    CHECK(hOa != NULL, "H15G-19: LoadLibraryA(oleaut32.dll)");
    if (!hOa) return;
    fn_SetOaNoCache pSetOaNoCache = (fn_SetOaNoCache)(void *)GetProcAddress(hOa, "SetOaNoCache");
    CHECK(pSetOaNoCache != NULL, "H15G-19: GetProcAddress(SetOaNoCache)");
    if (!pSetOaNoCache) return;

    HANDLE heap = GetProcessHeap();
    BSTR b1 = SysAllocString(L"a");
    CHECK(b1 != NULL, "H15G-19: b1 alloc");
    if (b1) {
        SIZE_T sz1 = HeapSize(heap, 0, (BYTE *)b1 - sizeof(void *));
        CHECK(sz1 >= 32, "H15G-19: pre-SetOaNoCache BSTR bucket size=%Iu (expected >= 32)", sz1);
        /* Free b1 into TLS cache, then disable cache so TLS cache is also flushed. */
        SysFreeString(b1);
    }

    pSetOaNoCache();

    BSTR b2 = SysAllocString(L"b");
    CHECK(b2 != NULL, "H15G-19: b2 alloc");
    if (b2) {
        SIZE_T sz2 = HeapSize(heap, 0, (BYTE *)b2 - sizeof(void *));
        CHECK(sz2 != (SIZE_T)-1 && sz2 < 32,
              "H15G-19: post-SetOaNoCache BSTR HeapSize=%Iu (expected < 32, cache still active!)", sz2);
        SysFreeString(b2);
    }

    /* Second alloc after freeing b2 must still bypass cache. */
    BSTR b3 = SysAllocString(L"c");
    CHECK(b3 != NULL, "H15G-19: b3 alloc");
    if (b3) {
        SIZE_T sz3 = HeapSize(heap, 0, (BYTE *)b3 - sizeof(void *));
        CHECK(sz3 != (SIZE_T)-1 && sz3 < 32,
              "H15G-19: second post-SetOaNoCache BSTR HeapSize=%Iu (expected < 32)", sz3);
        SysFreeString(b3);
    }
}

/* ============================================================================
 * 2. H15M-18 (oleaut32 / oleaut32_var): unprobed VT_BYREF pointers
 * ============================================================================ */
static void test_h15m18_oleaut_byref(void *noacc)
{
    VARIANT v1, v2, res;
    VariantInit(&v1);
    VariantInit(&v2);
    VariantInit(&res);

    /* VT_BYREF | VT_I4 -> PAGE_NOACCESS in VarAdd & VarCmp & VariantChangeType & VariantCopyInd */
    v1.vt = VT_BYREF | VT_I4;
    v1.plVal = (LONG *)noacc;
    v2.vt = VT_I4;
    v2.lVal = 1;

    HRESULT hr = VarAdd(&v1, &v2, &res);
    CHECK(FAILED(hr), "H15M-18: VarAdd(BYREF|I4 noacc) hr=0x%08lx", (unsigned long)hr);
    VariantClear(&res);

    hr = VarCmp(&v1, &v2, LOCALE_USER_DEFAULT, 0);
    CHECK(FAILED(hr), "H15M-18: VarCmp(BYREF|I4 noacc) hr=0x%08lx", (unsigned long)hr);

    hr = VariantChangeType(&res, &v1, 0, VT_I4);
    CHECK(FAILED(hr), "H15M-18: VariantChangeType(BYREF|I4 noacc) hr=0x%08lx", (unsigned long)hr);
    VariantClear(&res);

    hr = VariantCopyInd(&res, &v1);
    CHECK(FAILED(hr), "H15M-18: VariantCopyInd(BYREF|I4 noacc) hr=0x%08lx", (unsigned long)hr);
    VariantClear(&res);

    /* VT_BYREF | VT_VARIANT -> PAGE_NOACCESS */
    v1.vt = VT_BYREF | VT_VARIANT;
    v1.pvarVal = (VARIANT *)noacc;
    hr = VariantChangeType(&res, &v1, 0, VT_I4);
    CHECK(FAILED(hr), "H15M-18: VariantChangeType(BYREF|VARIANT noacc) hr=0x%08lx", (unsigned long)hr);
    VariantClear(&res);

    hr = VariantCopyInd(&res, &v1);
    CHECK(FAILED(hr), "H15M-18: VariantCopyInd(BYREF|VARIANT noacc) hr=0x%08lx", (unsigned long)hr);
    VariantClear(&res);

    /* VT_BYREF | VT_DECIMAL -> PAGE_NOACCESS */
    v1.vt = VT_BYREF | VT_DECIMAL;
    v1.pdecVal = (DECIMAL *)noacc;
    hr = VarAdd(&v1, &v2, &res);
    CHECK(FAILED(hr), "H15M-18: VarAdd(BYREF|DECIMAL noacc) hr=0x%08lx", (unsigned long)hr);
    VariantClear(&res);

    hr = VariantCopyInd(&res, &v1);
    CHECK(FAILED(hr), "H15M-18: VariantCopyInd(BYREF|DECIMAL noacc) hr=0x%08lx", (unsigned long)hr);
    VariantClear(&res);
}

/* ============================================================================
 * Shared helper: Re-entrant mock IUnknown that releases a target COM object
 * on AddRef (tests SelfPin UAF fixes in p123 / p2 / p4), or protects an out
 * pointer to PAGE_NOACCESS on AddRef (tests post-AppCall tt_poke + rollback).
 * ============================================================================ */
typedef struct ReentrantUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    IUnknown *release_target;
    void *protect_page;
    int addref_calls;
    int release_calls;
} ReentrantUnk;

static const IID DIID_ConnectionEvents_t =
    { 0x00000400, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };

static HRESULT WINAPI re_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) ||
        IsEqualIID(riid, &DIID_ConnectionEvents_t)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI re_addref(IUnknown *self)
{
    ReentrantUnk *u = (ReentrantUnk *)self;
    u->addref_calls++;
    ULONG r = (ULONG)InterlockedIncrement(&u->refs);
    if (u->release_target) {
        IUnknown *t = u->release_target;
        u->release_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (u->protect_page) {
        DWORD old = 0;
        VirtualProtect(u->protect_page, 4096, PAGE_NOACCESS, &old);
        u->protect_page = NULL;
    }
    return r;
}

static ULONG WINAPI re_release(IUnknown *self)
{
    ReentrantUnk *u = (ReentrantUnk *)self;
    u->release_calls++;
    return (ULONG)InterlockedDecrement(&u->refs);
}

static HRESULT WINAPI re_noop(void) { return S_OK; }

typedef struct ReentrantDrvVtbl {
    HRESULT (WINAPI *QueryInterface)(IUnknown *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUnknown *);
    ULONG   (WINAPI *Release)(IUnknown *);
    void *extra[6];
} ReentrantDrvVtbl;

static const IUnknownVtbl g_reentrant_vtbl = { re_qi, re_addref, re_release };
static const ReentrantDrvVtbl g_reentrant_drv_vtbl = {
    re_qi, re_addref, re_release,
    { (void *)re_noop, (void *)re_noop, (void *)re_noop, (void *)re_noop, (void *)re_noop, (void *)re_noop }
};

/* ============================================================================
 * 3. H15M-16 / H15M-21 / H15M-31 (src/p123_com_classes.cpp)
 * ============================================================================ */
static const CLSID CLSID_DirectDrawFactory_t =
    { 0x4FD2A832, 0x86C8, 0x11D0, { 0x8F, 0xCA, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0x9D } };
static const CLSID CLSID_DispenserManager_t =
    { 0xECABB0C0, 0x7F19, 0x11D2, { 0x97, 0x8E, 0x00, 0x00, 0xF8, 0x75, 0x7E, 0x2A } };
static const IID IID_IDispenserManager_t =
    { 0x5CB31E10, 0x2B5F, 0x11CF, { 0xBE, 0x10, 0x00, 0xAA, 0x00, 0xA2, 0xFA, 0x25 } };
static const CLSID CLSID_NewMoniker_t =
    { 0xECABAFC6, 0x7F19, 0x11D2, { 0x97, 0x8E, 0x00, 0x00, 0xF8, 0x75, 0x7E, 0x2A } };
static const CLSID CLSID_SharedPropGrpMgr_t =
    { 0x2A005C11, 0xA5DE, 0x11CF, { 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64 } };
static const IID IID_ISharedPropGrpMgr_t =
    { 0x2A005C0D, 0xA5DE, 0x11CF, { 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64 } };

typedef struct ISharedProp_t ISharedProp_t;
typedef struct ISharedProp_tVtbl {
    HRESULT (WINAPI *QueryInterface)(ISharedProp_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISharedProp_t *);
    ULONG   (WINAPI *Release)(ISharedProp_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISharedProp_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISharedProp_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISharedProp_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISharedProp_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Value)(ISharedProp_t *, VARIANT *);
    HRESULT (WINAPI *put_Value)(ISharedProp_t *, VARIANT);
} ISharedProp_tVtbl;
struct ISharedProp_t { const ISharedProp_tVtbl *lpVtbl; };

typedef struct ISharedPropGrp_t ISharedPropGrp_t;
typedef struct ISharedPropGrp_tVtbl {
    HRESULT (WINAPI *QueryInterface)(ISharedPropGrp_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISharedPropGrp_t *);
    ULONG   (WINAPI *Release)(ISharedPropGrp_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISharedPropGrp_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISharedPropGrp_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISharedPropGrp_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISharedPropGrp_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *CreatePropertyByPosition)(ISharedPropGrp_t *, INT, VARIANT_BOOL *, ISharedProp_t **);
    HRESULT (WINAPI *get_PropertyByPosition)(ISharedPropGrp_t *, INT, ISharedProp_t **);
    HRESULT (WINAPI *CreateProperty)(ISharedPropGrp_t *, BSTR, VARIANT_BOOL *, ISharedProp_t **);
    HRESULT (WINAPI *get_Property)(ISharedPropGrp_t *, BSTR, ISharedProp_t **);
} ISharedPropGrp_tVtbl;
struct ISharedPropGrp_t { const ISharedPropGrp_tVtbl *lpVtbl; };

typedef struct ISharedPropGrpMgr_t ISharedPropGrpMgr_t;
typedef struct ISharedPropGrpMgr_tVtbl {
    HRESULT (WINAPI *QueryInterface)(ISharedPropGrpMgr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISharedPropGrpMgr_t *);
    ULONG   (WINAPI *Release)(ISharedPropGrpMgr_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISharedPropGrpMgr_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISharedPropGrpMgr_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISharedPropGrpMgr_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISharedPropGrpMgr_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *CreatePropertyGroup)(ISharedPropGrpMgr_t *, BSTR, LONG *, LONG *, VARIANT_BOOL *, ISharedPropGrp_t **);
    HRESULT (WINAPI *get_Group)(ISharedPropGrpMgr_t *, BSTR, ISharedPropGrp_t **);
    HRESULT (WINAPI *get__NewEnum)(ISharedPropGrpMgr_t *, IUnknown **);
} ISharedPropGrpMgr_tVtbl;
struct ISharedPropGrpMgr_t { const ISharedPropGrpMgr_tVtbl *lpVtbl; };

typedef struct IDispenserManager_t IDispenserManager_t;
typedef struct IDispenserManager_tVtbl {
    HRESULT (WINAPI *QueryInterface)(IDispenserManager_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispenserManager_t *);
    ULONG   (WINAPI *Release)(IDispenserManager_t *);
    HRESULT (WINAPI *RegisterDispenser)(IDispenserManager_t *, IUnknown *, const WCHAR *, IUnknown **);
    HRESULT (WINAPI *GetContext)(IDispenserManager_t *, DWORD_PTR *, DWORD_PTR *);
} IDispenserManager_tVtbl;
struct IDispenserManager_t { const IDispenserManager_tVtbl *lpVtbl; };

/* Mock IStream that records the pointer address passed to Write (checks < 0x80000000 on i386) */
typedef struct SpyStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    uintptr_t last_write_ptr;
    ULONG write_calls;
} SpyStream;

static HRESULT WINAPI spy_stm_qi(IStream *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        s->lpVtbl->AddRef(s);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_stm_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((SpyStream *)s)->refs); }
static ULONG WINAPI spy_stm_release(IStream *s) { return (ULONG)InterlockedDecrement(&((SpyStream *)s)->refs); }
static HRESULT WINAPI spy_stm_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)s; (void)pv; (void)cb;
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI spy_stm_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    SpyStream *ss = (SpyStream *)s;
    ss->last_write_ptr = (uintptr_t)pv;
    ss->write_calls++;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI spy_stm_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s;(void)d;(void)o;(void)n; return S_OK; }
static HRESULT WINAPI spy_stm_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s;(void)sz; return S_OK; }
static HRESULT WINAPI spy_stm_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)p;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI spy_stm_commit(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI spy_stm_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI spy_stm_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s;(void)o;(void)c;(void)l; return S_OK; }
static HRESULT WINAPI spy_stm_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s;(void)o;(void)c;(void)l; return S_OK; }
static HRESULT WINAPI spy_stm_stat(IStream *s, STATSTG *st, DWORD f) { (void)s;(void)f; if (st) memset(st, 0, sizeof(*st)); return S_OK; }
static HRESULT WINAPI spy_stm_clone(IStream *s, IStream **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }

static const IStreamVtbl g_spy_stm_vtbl = {
    spy_stm_qi, spy_stm_addref, spy_stm_release,
    spy_stm_read, spy_stm_write, spy_stm_seek, spy_stm_setsize,
    spy_stm_copyto, spy_stm_commit, spy_stm_revert, spy_stm_lock,
    spy_stm_unlock, spy_stm_stat, spy_stm_clone
};

static void test_p123_com_fixes(void *noacc)
{
    /* H15M-16a: DirectDrawClassFactory::CreateInstance unprobed riid */
    HMODULE hDdex = LoadLibraryA("ddrawex.dll");
    CHECK(hDdex != NULL, "H15M-16: LoadLibraryA(ddrawex.dll)");
    if (hDdex) {
        typedef HRESULT (WINAPI *fn_Dgco)(REFCLSID, REFIID, void **);
        fn_Dgco pDgco = (fn_Dgco)(void *)GetProcAddress(hDdex, "DllGetClassObject");
        CHECK(pDgco != NULL, "H15M-16: ddrawex DllGetClassObject");
        if (pDgco) {
            IClassFactory *cf = NULL;
            HRESULT hr = pDgco(&CLSID_DirectDrawFactory_t, &IID_IClassFactory, (void **)&cf);
            CHECK(SUCCEEDED(hr) && cf != NULL, "H15M-16: DirectDrawClassFactory hr=0x%08lx", (unsigned long)hr);
            if (cf) {
                void *out = NULL;
                hr = cf->lpVtbl->CreateInstance(cf, NULL, (REFIID)noacc, &out);
                CHECK(hr == E_INVALIDARG && out == NULL,
                      "H15M-16: DirectDrawClassFactory::CreateInstance(noacc riid) hr=0x%08lx", (unsigned long)hr);
                cf->lpVtbl->Release(cf);
            }
        }
    }

    /* H15M-16b: SharedPropertyObj::put_Value re-entrant self-Release in AddRef */
    ISharedPropGrpMgr_t *mgr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SharedPropGrpMgr_t, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_ISharedPropGrpMgr_t, (void **)&mgr);
    CHECK(SUCCEEDED(hr) && mgr != NULL, "H15M-16: CoCreateInstance SharedPropGrpMgr hr=0x%08lx", (unsigned long)hr);
    if (mgr) {
        BSTR gname = SysAllocString(L"h15m_grp");
        BSTR pname = SysAllocString(L"h15m_prop");
        LONG iso = 0, rel = 0;
        VARIANT_BOOL ex = 0;
        ISharedPropGrp_t *grp = NULL;
        hr = mgr->lpVtbl->CreatePropertyGroup(mgr, gname, &iso, &rel, &ex, &grp);
        CHECK(SUCCEEDED(hr) && grp != NULL, "H15M-16: CreatePropertyGroup hr=0x%08lx", (unsigned long)hr);
        if (grp) {
            ISharedProp_t *prop = NULL;
            hr = grp->lpVtbl->CreateProperty(grp, pname, &ex, &prop);
            CHECK(SUCCEEDED(hr) && prop != NULL, "H15M-16: CreateProperty hr=0x%08lx", (unsigned long)hr);
            if (prop) {
                /* Drop group's ref? Group keeps a ref; give prop an extra caller ref that AddRef drops,
                 * AND also drop the group's map ref? Actually just release caller's ref inside AddRef. */
                ReentrantUnk ru = { &g_reentrant_vtbl, 1, (IUnknown *)prop, NULL, 0, 0 };
                VARIANT v;
                VariantInit(&v);
                v.vt = VT_UNKNOWN;
                v.punkVal = (IUnknown *)&ru;
                hr = prop->lpVtbl->put_Value(prop, v);
                CHECK(SUCCEEDED(hr), "H15M-16: SharedProperty::put_Value re-entrant hr=0x%08lx", (unsigned long)hr);
                CHECK(ru.addref_calls >= 1, "H15M-16: re-entrant AddRef fired");
                /* prop was already released inside ru.AddRef; reset value to empty before releasing grp */
                ISharedProp_t *prop2 = NULL;
                if (SUCCEEDED(grp->lpVtbl->get_Property(grp, pname, &prop2)) && prop2) {
                    VARIANT empty;
                    VariantInit(&empty);
                    prop2->lpVtbl->put_Value(prop2, empty);
                    prop2->lpVtbl->Release(prop2);
                }
            }
            grp->lpVtbl->Release(grp);
        }
        SysFreeString(gname);
        SysFreeString(pname);
        mgr->lpVtbl->Release(mgr);
    }

    /* H15M-21 (p123): NewMonikerObj::Save passes guest-addressable (< 0x80000000 on i386) pointer */
    IMoniker *mk = NULL;
    hr = CoCreateInstance(&CLSID_NewMoniker_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&mk);
    CHECK(SUCCEEDED(hr) && mk != NULL, "H15M-21(p123): CoCreateInstance NewMoniker hr=0x%08lx", (unsigned long)hr);
    if (mk) {
        SpyStream spy = { &g_spy_stm_vtbl, 1, 0, 0 };
        hr = mk->lpVtbl->Save(mk, (IStream *)&spy, FALSE);
        CHECK(SUCCEEDED(hr) && spy.write_calls >= 1, "H15M-21(p123): NewMoniker::Save hr=0x%08lx calls=%lu",
              (unsigned long)hr, (unsigned long)spy.write_calls);
#if !defined(_WIN64)
        CHECK(spy.last_write_ptr != 0 && spy.last_write_ptr < 0x80000000u,
              "H15M-21(p123): NewMoniker::Save i386 ptr=0x%08lx >= 0x80000000", (unsigned long)spy.last_write_ptr);
#endif
        mk->lpVtbl->Release(mk);
    }

    /* H15M-31 (p123): DispenserManagerObj::RegisterDispenser post-AppCall PAGE_NOACCESS out-ptr */
    IDispenserManager_t *dm = NULL;
    hr = CoCreateInstance(&CLSID_DispenserManager_t, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDispenserManager_t, (void **)&dm);
    CHECK(SUCCEEDED(hr) && dm != NULL, "H15M-31(p123): CoCreateInstance DispenserManager hr=0x%08lx", (unsigned long)hr);
    if (dm) {
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "H15M-31(p123): VirtualAlloc RW");
        if (page) {
            ReentrantUnk drv = { (const IUnknownVtbl *)&g_reentrant_drv_vtbl, 1, NULL, page, 0, 0 };
            hr = dm->lpVtbl->RegisterDispenser(dm, (IUnknown *)&drv, L"h15m_drv", (IUnknown **)page);
            CHECK(hr == E_POINTER, "H15M-31(p123): RegisterDispenser post-AppCall noacc hr=0x%08lx (expected E_POINTER)",
                  (unsigned long)hr);
            CHECK(drv.addref_calls >= 1 && drv.refs == 1,
                  "H15M-31(p123): driver refcount balanced after rollback (add=%d refs=%ld)",
                  drv.addref_calls, (long)drv.refs);
            VirtualFree(page, 0, MEM_RELEASE);
        }
        dm->lpVtbl->Release(dm);
    }
}

/* ============================================================================
 * 4. H15M-17 / H15M-21 / H15M-31 (src/p2_launcher_ui_classes.cpp)
 * ============================================================================ */
static const CLSID CLSID_ExplorerBrowser_t =
    { 0x71f96385, 0xddd6, 0x48d3, { 0xa0, 0xc1, 0xae, 0x06, 0xe8, 0xb0, 0x55, 0xfb } };
static const IID IID_ICommDlgBrowser3_t =
    { 0xc8ad25a1, 0x3294, 0x41ee, { 0x81, 0x65, 0x71, 0x17, 0x4b, 0xd0, 0x1c, 0x57 } };
static const CLSID CLSID_UIAnimationManager_t =
    { 0x4c1fc63a, 0x695c, 0x47e8, { 0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8 } };
static const IID IID_IUIAnimationManager_t =
    { 0x9169896c, 0xac8d, 0x4e7d, { 0x94, 0xe5, 0x67, 0xfa, 0x4d, 0xc2, 0xf2, 0xe8 } };
static const CLSID CLSID_CUIAutomationRegistrar_t =
    { 0x6e29fabf, 0x9977, 0x42d1, { 0x8d, 0x0e, 0xca, 0x7e, 0x61, 0xad, 0x87, 0xe6 } };
static const IID IID_IUIAutomationRegistrar_t =
    { 0x8609c4ec, 0x4a1a, 0x4d88, { 0xa3, 0x57, 0x5a, 0x66, 0xe0, 0x60, 0xe1, 0xcf } };
static const CLSID CLSID_FolderShortcut_t =
    { 0x0afaced1, 0xe828, 0x11d1, { 0x91, 0x87, 0xb5, 0x32, 0xf1, 0xe9, 0x57, 0x5d } };
static const IID IID_IPersistPropertyBag_t =
    { 0x37d84f60, 0x42cb, 0x11ce, { 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };

typedef struct ICommDlgBrowser3_t ICommDlgBrowser3_t;
typedef struct ICommDlgBrowser3_tVtbl {
    HRESULT (WINAPI *QueryInterface)(ICommDlgBrowser3_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ICommDlgBrowser3_t *);
    ULONG   (WINAPI *Release)(ICommDlgBrowser3_t *);
    HRESULT (WINAPI *OnDefaultCommand)(ICommDlgBrowser3_t *, IUnknown *);
    HRESULT (WINAPI *OnStateChange)(ICommDlgBrowser3_t *, IUnknown *, ULONG);
    HRESULT (WINAPI *IncludeObject)(ICommDlgBrowser3_t *, IUnknown *, const void *);
    HRESULT (WINAPI *Notify)(ICommDlgBrowser3_t *, IUnknown *, DWORD);
    HRESULT (WINAPI *GetDefaultMenuText)(ICommDlgBrowser3_t *, IUnknown *, WCHAR *, int);
    HRESULT (WINAPI *GetViewFlags)(ICommDlgBrowser3_t *, DWORD *);
    HRESULT (WINAPI *OnColumnClicked)(ICommDlgBrowser3_t *, IUnknown *, int);
    HRESULT (WINAPI *GetCurrentFilter)(ICommDlgBrowser3_t *, WCHAR *, int);
    HRESULT (WINAPI *OnPreviewCreated)(ICommDlgBrowser3_t *, IUnknown *);
} ICommDlgBrowser3_tVtbl;
struct ICommDlgBrowser3_t { const ICommDlgBrowser3_tVtbl *lpVtbl; };

typedef struct IUIAnimVar_t IUIAnimVar_t;
typedef struct IUIAnimVar_tVtbl {
    HRESULT (WINAPI *QueryInterface)(IUIAnimVar_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUIAnimVar_t *);
    ULONG   (WINAPI *Release)(IUIAnimVar_t *);
    HRESULT (WINAPI *GetValue)(IUIAnimVar_t *, double *);
    HRESULT (WINAPI *GetFinalValue)(IUIAnimVar_t *, double *);
    HRESULT (WINAPI *GetPreviousValue)(IUIAnimVar_t *, double *);
    HRESULT (WINAPI *GetIntegerValue)(IUIAnimVar_t *, int32_t *);
    HRESULT (WINAPI *GetFinalIntegerValue)(IUIAnimVar_t *, int32_t *);
    HRESULT (WINAPI *GetPreviousIntegerValue)(IUIAnimVar_t *, int32_t *);
    HRESULT (WINAPI *GetCurrentStoryboard)(IUIAnimVar_t *, void **);
    HRESULT (WINAPI *SetLowerBound)(IUIAnimVar_t *, double);
    HRESULT (WINAPI *SetUpperBound)(IUIAnimVar_t *, double);
    HRESULT (WINAPI *SetRoundingMode)(IUIAnimVar_t *, int32_t);
    HRESULT (WINAPI *SetTag)(IUIAnimVar_t *, IUnknown *, UINT);
    HRESULT (WINAPI *GetTag)(IUIAnimVar_t *, IUnknown **, UINT *);
} IUIAnimVar_tVtbl;
struct IUIAnimVar_t { const IUIAnimVar_tVtbl *lpVtbl; };

typedef struct IUIAnimMgr_t IUIAnimMgr_t;
typedef struct IUIAnimMgr_tVtbl {
    HRESULT (WINAPI *QueryInterface)(IUIAnimMgr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUIAnimMgr_t *);
    ULONG   (WINAPI *Release)(IUIAnimMgr_t *);
    HRESULT (WINAPI *CreateAnimationVariable)(IUIAnimMgr_t *, double, IUIAnimVar_t **);
} IUIAnimMgr_tVtbl;
struct IUIAnimMgr_t { const IUIAnimMgr_tVtbl *lpVtbl; };

typedef struct UIAPatternInfo_t {
    GUID guid;
    const WCHAR *pProgrammaticName;
    GUID providerInterfaceId;
    GUID clientInterfaceId;
    UINT cProperties;
    const void *pProperties;
    UINT cMethods;
    const void *pMethods;
    UINT cEvents;
    const void *pEvents;
    IUnknown *pPatternHandler;
} UIAPatternInfo_t;

typedef struct IUIAReg_t IUIAReg_t;
typedef struct IUIAReg_tVtbl {
    HRESULT (WINAPI *QueryInterface)(IUIAReg_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUIAReg_t *);
    ULONG   (WINAPI *Release)(IUIAReg_t *);
    HRESULT (WINAPI *RegisterProperty)(IUIAReg_t *, const void *, int32_t *);
    HRESULT (WINAPI *RegisterEvent)(IUIAReg_t *, const void *, int32_t *);
    HRESULT (WINAPI *RegisterPattern)(IUIAReg_t *, const UIAPatternInfo_t *, int32_t *, int32_t *,
                                      UINT, int32_t *, UINT, int32_t *);
} IUIAReg_tVtbl;
struct IUIAReg_t { const IUIAReg_tVtbl *lpVtbl; };

typedef struct IPersistPropBag_t IPersistPropBag_t;
typedef struct IPersistPropBag_tVtbl {
    HRESULT (WINAPI *QueryInterface)(IPersistPropBag_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPersistPropBag_t *);
    ULONG   (WINAPI *Release)(IPersistPropBag_t *);
    HRESULT (WINAPI *GetClassID)(IPersistPropBag_t *, CLSID *);
    HRESULT (WINAPI *InitNew)(IPersistPropBag_t *);
    HRESULT (WINAPI *Load)(IPersistPropBag_t *, void *, void *);
    HRESULT (WINAPI *Save)(IPersistPropBag_t *, void *, BOOL, BOOL);
} IPersistPropBag_tVtbl;
struct IPersistPropBag_t { const IPersistPropBag_tVtbl *lpVtbl; };

/* Mock IPropertyBag that checks VARIANT* address and returns a VT_UNKNOWN (tests H15M-21 + H15M-31) */
typedef struct SpyPropBag SpyPropBag;
typedef struct IPropBag_tVtbl {
    HRESULT (WINAPI *QueryInterface)(SpyPropBag *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(SpyPropBag *);
    ULONG   (WINAPI *Release)(SpyPropBag *);
    HRESULT (WINAPI *Read)(SpyPropBag *, const WCHAR *, VARIANT *, void *);
    HRESULT (WINAPI *Write)(SpyPropBag *, const WCHAR *, VARIANT *);
} IPropBag_tVtbl;
struct SpyPropBag {
    const IPropBag_tVtbl *lpVtbl;
    LONG refs;
    uintptr_t var_ptr;
    ReentrantUnk *payload;
};
static HRESULT WINAPI spb_qi(SpyPropBag *s, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { s->lpVtbl->AddRef(s); *p = s; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spb_addref(SpyPropBag *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI spb_release(SpyPropBag *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI spb_read(SpyPropBag *s, const WCHAR *name, VARIANT *pVar, void *pErr)
{
    (void)name; (void)pErr;
    s->var_ptr = (uintptr_t)pVar;
    /* Return a VT_UNKNOWN instead of VT_BSTR to test H15M-31 VariantClear */
    pVar->vt = VT_UNKNOWN;
    s->payload->lpVtbl->AddRef((IUnknown *)s->payload);
    pVar->punkVal = (IUnknown *)s->payload;
    return S_OK;
}
static HRESULT WINAPI spb_write(SpyPropBag *s, const WCHAR *n, VARIANT *v) { (void)s;(void)n;(void)v; return S_OK; }
static const IPropBag_tVtbl g_spy_pb_vtbl = { spb_qi, spb_addref, spb_release, spb_read, spb_write };

static void test_p2_com_fixes(void *noacc)
{
    /* H15M-17a: ExplorerBrowser CommDlgTearOff::GetCurrentFilter unprobed WCHAR* */
    ICommDlgBrowser3_t *cdb3 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ExplorerBrowser_t, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_ICommDlgBrowser3_t, (void **)&cdb3);
    CHECK(SUCCEEDED(hr) && cdb3 != NULL, "H15M-17: CoCreateInstance ExplorerBrowser CDB3 hr=0x%08lx", (unsigned long)hr);
    if (cdb3) {
        hr = cdb3->lpVtbl->GetCurrentFilter(cdb3, (WCHAR *)noacc, 16);
        CHECK(hr == E_POINTER, "H15M-17: GetCurrentFilter(noacc, 16) hr=0x%08lx (expected E_POINTER)", (unsigned long)hr);
        cdb3->lpVtbl->Release(cdb3);
    }

    /* H15M-17b: UIAnimationVariable::SetTag re-entrant self-Release */
    IUIAnimMgr_t *amgr = NULL;
    hr = CoCreateInstance(&CLSID_UIAnimationManager_t, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IUIAnimationManager_t, (void **)&amgr);
    CHECK(SUCCEEDED(hr) && amgr != NULL, "H15M-17: CoCreateInstance UIAnimationManager hr=0x%08lx", (unsigned long)hr);
    if (amgr) {
        IUIAnimVar_t *var = NULL;
        hr = amgr->lpVtbl->CreateAnimationVariable(amgr, 1.0, &var);
        CHECK(SUCCEEDED(hr) && var != NULL, "H15M-17: CreateAnimationVariable hr=0x%08lx", (unsigned long)hr);
        if (var) {
            /* Release var inside ru.AddRef so var hits refs==0 if not SelfPinned! */
            ReentrantUnk ru = { &g_reentrant_vtbl, 1, (IUnknown *)var, NULL, 0, 0 };
            hr = var->lpVtbl->SetTag(var, (IUnknown *)&ru, 42);
            CHECK(SUCCEEDED(hr), "H15M-17: UIAnimationVariable::SetTag re-entrant hr=0x%08lx", (unsigned long)hr);
            CHECK(ru.addref_calls >= 1, "H15M-17: SetTag re-entrant AddRef fired");
        }
        amgr->lpVtbl->Release(amgr);
    }

    /* H15M-21 + H15M-31 (p2): VirtualShellFolder PropBagTearOff::Load stages VARIANT* and clears non-BSTR */
    IPersistPropBag_t *ppb = NULL;
    hr = CoCreateInstance(&CLSID_FolderShortcut_t, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IPersistPropertyBag_t, (void **)&ppb);
    CHECK(SUCCEEDED(hr) && ppb != NULL, "H15M-21/31(p2): CoCreateInstance FolderShortcut IPersistPropertyBag hr=0x%08lx",
          (unsigned long)hr);
    if (ppb) {
        ReentrantUnk payload = { &g_reentrant_vtbl, 1, NULL, NULL, 0, 0 };
        SpyPropBag bag = { &g_spy_pb_vtbl, 1, 0, &payload };
        hr = ppb->lpVtbl->Load(ppb, &bag, NULL);
        CHECK(SUCCEEDED(hr), "H15M-21/31(p2): PropBag::Load hr=0x%08lx", (unsigned long)hr);
#if !defined(_WIN64)
        CHECK(bag.var_ptr != 0 && bag.var_ptr < 0x80000000u,
              "H15M-21(p2): PropBag::Load i386 VARIANT* ptr=0x%08lx >= 0x80000000", (unsigned long)bag.var_ptr);
#endif
        CHECK(payload.refs == 1 && payload.release_calls >= 1,
              "H15M-31(p2): PropBag::Load leaked VT_UNKNOWN (refs=%ld, rel=%d)", (long)payload.refs, payload.release_calls);
        ppb->lpVtbl->Release(ppb);
    }

    /* H15M-31 (p2): UIAutomationRegistrar::RegisterPattern overflow rejection */
    IUIAReg_t *reg = NULL;
    hr = CoCreateInstance(&CLSID_CUIAutomationRegistrar_t, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IUIAutomationRegistrar_t, (void **)&reg);
    CHECK(SUCCEEDED(hr) && reg != NULL, "H15M-31(p2): CoCreateInstance UIAutomationRegistrar hr=0x%08lx", (unsigned long)hr);
    if (reg) {
        UIAPatternInfo_t info;
        memset(&info, 0, sizeof(info));
        info.guid = CLSID_CUIAutomationRegistrar_t;
        int32_t pid = 0, avail = 0, dummy = 0;
        /* Count so large that checked_mul or tt_mem_writable rejects cleanly */
        hr = reg->lpVtbl->RegisterPattern(reg, &info, &pid, &avail, 0x7FFFFFFFu, &dummy, 0, NULL);
        CHECK(FAILED(hr), "H15M-31(p2): RegisterPattern(0x7FFFFFFF) hr=0x%08lx", (unsigned long)hr);
        hr = reg->lpVtbl->RegisterPattern(reg, &info, &pid, &avail, 0x40000000u, &dummy, 0, NULL);
        CHECK(FAILED(hr), "H15M-31(p2): RegisterPattern(0x40000000) hr=0x%08lx", (unsigned long)hr);
        /* Valid registration still succeeds */
        int32_t props[2] = { 0, 0 };
        hr = reg->lpVtbl->RegisterPattern(reg, &info, &pid, &avail, 2, props, 0, NULL);
        CHECK(SUCCEEDED(hr) && pid >= 70000 && props[0] >= 50000 && props[1] == props[0] + 1,
              "H15M-31(p2): valid RegisterPattern hr=0x%08lx pid=%d p0=%d p1=%d",
              (unsigned long)hr, (int)pid, (int)props[0], (int)props[1]);
        reg->lpVtbl->Release(reg);
    }
}

/* ============================================================================
 * 5. H15M-18 / H15M-19 / H15M-21 / H15M-23 / H15M-35 (src/p4_com_classes.cpp)
 * ============================================================================ */
static const CLSID CLSID_UpdateInstaller_t =
    { 0xD2E0FE7F, 0xD23E, 0x48E1, { 0x93, 0xC0, 0x6F, 0xA8, 0xCC, 0x34, 0x64, 0x74 } };
static const IID IID_IUpdateInstaller_t =
    { 0x7B929C68, 0xCCDC, 0x4226, { 0x96, 0xB1, 0x87, 0x24, 0x60, 0x0B, 0x54, 0xC2 } };
static const CLSID CLSID_ADORecordset_t =
    { 0x00000535, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const IID IID_ADORecordsetConstruction_t =
    { 0x00000283, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const IID IID_IRowset_t =
    { 0x0c733a7c, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const IID IID_IColumnsInfo_t =
    { 0x0c733a11, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const IID IID_IRowsetInfo_t =
    { 0x0c733a55, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const CLSID CLSID_D3DX8_t =
    { 0x58356C5D, 0x0BFD, 0x48ED, { 0x93, 0xC5, 0xF4, 0x52, 0x0B, 0x62, 0x33, 0xDE } };
static const IID IID_ID3DX8_t =
    { 0x3AC50043, 0xCF82, 0x4C44, { 0x86, 0x2E, 0xB2, 0x06, 0xB4, 0xF0, 0x33, 0x01 } };
static const CLSID CLSID_SpStream_t =
    { 0x715D9C59, 0x4442, 0x11D2, { 0x96, 0x05, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28 } };
static const IID IID_ISpStream_t =
    { 0x12E3CCA9, 0x7518, 0x44C5, { 0xA5, 0xE7, 0xBA, 0x5A, 0x79, 0xCB, 0x92, 0x9E } };
static const CLSID CLSID_SpSharedRecognizer_t =
    { 0x3BEE4890, 0x4FE9, 0x4A37, { 0x8C, 0x1E, 0x5E, 0x7E, 0x12, 0x79, 0x1C, 0x1F } };
static const IID IID_ISpRecognizer_t =
    { 0xC2B5F241, 0xDAA0, 0x4507, { 0x9E, 0x16, 0x5A, 0x1E, 0xAA, 0x2B, 0x7A, 0x5C } };
static const IID IID_ISpRecoContext_t =
    { 0xF740A62F, 0x7C15, 0x489E, { 0x82, 0x34, 0x94, 0x0A, 0x33, 0xD9, 0x27, 0x2D } };

typedef struct IUpdateInstaller_t IUpdateInstaller_t;
typedef struct IUpdateInstaller_tVtbl {
    HRESULT (WINAPI *QueryInterface)(IUpdateInstaller_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUpdateInstaller_t *);
    ULONG   (WINAPI *Release)(IUpdateInstaller_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUpdateInstaller_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUpdateInstaller_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IUpdateInstaller_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUpdateInstaller_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_ClientApplicationID)(IUpdateInstaller_t *, BSTR *);
    HRESULT (WINAPI *put_ClientApplicationID)(IUpdateInstaller_t *, BSTR);
    HRESULT (WINAPI *get_IsForced)(IUpdateInstaller_t *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_IsForced)(IUpdateInstaller_t *, VARIANT_BOOL);
    HRESULT (WINAPI *get_ParentHwnd)(IUpdateInstaller_t *, HANDLE *);
    HRESULT (WINAPI *put_ParentHwnd)(IUpdateInstaller_t *, HANDLE);
    HRESULT (WINAPI *put_ParentWindow)(IUpdateInstaller_t *, IUnknown *);
    HRESULT (WINAPI *get_ParentWindow)(IUpdateInstaller_t *, IUnknown **);
    HRESULT (WINAPI *get_Updates)(IUpdateInstaller_t *, IUnknown **);
    HRESULT (WINAPI *put_Updates)(IUpdateInstaller_t *, IUnknown *);
} IUpdateInstaller_tVtbl;
struct IUpdateInstaller_t { const IUpdateInstaller_tVtbl *lpVtbl; };

typedef struct IADORsConstr_t IADORsConstr_t;
typedef struct IADORsConstr_tVtbl {
    HRESULT (WINAPI *QueryInterface)(IADORsConstr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADORsConstr_t *);
    ULONG   (WINAPI *Release)(IADORsConstr_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADORsConstr_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADORsConstr_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADORsConstr_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADORsConstr_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Rowset)(IADORsConstr_t *, IUnknown **);
    HRESULT (WINAPI *put_Rowset)(IADORsConstr_t *, IUnknown *);
} IADORsConstr_tVtbl;
struct IADORsConstr_t { const IADORsConstr_tVtbl *lpVtbl; };

/* Hostile OLE DB Rowset returning PAGE_NOACCESS from GetColumnInfo / GetProperties / GetNextRows */
typedef struct HostileRowset HostileRowset;
typedef struct HostileColsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetColumnInfo)(void *, ULONG_PTR *, void **, WCHAR **);
    HRESULT (WINAPI *MapColumnIDs)(void *, ULONG_PTR, const void *, ULONG_PTR *);
} HostileColsVtbl;
typedef struct HostileRsInfoVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetProperties)(void *, ULONG, const void *, ULONG *, void **);
    HRESULT (WINAPI *GetReferencedRowset)(void *, ULONG_PTR, REFIID, IUnknown **);
    HRESULT (WINAPI *GetSpecification)(void *, REFIID, IUnknown **);
} HostileRsInfoVtbl;
typedef struct HostileRsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddRefRows)(void *, ULONG_PTR, const ULONG_PTR *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetData)(void *, ULONG_PTR, ULONG_PTR, void *);
    HRESULT (WINAPI *GetNextRows)(void *, ULONG_PTR, intptr_t, intptr_t, ULONG_PTR *, ULONG_PTR **);
    HRESULT (WINAPI *ReleaseRows)(void *, ULONG_PTR, const ULONG_PTR *, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *RestartPosition)(void *, ULONG_PTR);
} HostileRsVtbl;

struct HostileRowset {
    const HostileRsVtbl *rs_vtbl;
    const HostileColsVtbl *cols_vtbl;
    const HostileRsInfoVtbl *info_vtbl;
    LONG refs;
    void *noacc;
};

static HostileRowset *hr_from_cols(void *p) { return (HostileRowset *)((BYTE *)p - offsetof(HostileRowset, cols_vtbl)); }
static HostileRowset *hr_from_info(void *p) { return (HostileRowset *)((BYTE *)p - offsetof(HostileRowset, info_vtbl)); }

static HRESULT WINAPI hr_qi_impl(HostileRowset *h, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRowset_t)) {
        InterlockedIncrement(&h->refs); *ppv = &h->rs_vtbl; return S_OK;
    }
    if (IsEqualIID(riid, &IID_IColumnsInfo_t)) {
        InterlockedIncrement(&h->refs); *ppv = &h->cols_vtbl; return S_OK;
    }
    if (IsEqualIID(riid, &IID_IRowsetInfo_t)) {
        InterlockedIncrement(&h->refs); *ppv = &h->info_vtbl; return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI hr_rs_qi(void *p, REFIID r, void **o) { return hr_qi_impl((HostileRowset *)p, r, o); }
static ULONG WINAPI hr_rs_addref(void *p) { return (ULONG)InterlockedIncrement(&((HostileRowset *)p)->refs); }
static ULONG WINAPI hr_rs_release(void *p) { return (ULONG)InterlockedDecrement(&((HostileRowset *)p)->refs); }
static HRESULT WINAPI hr_rs_addref_rows(void *p, ULONG_PTR c, const ULONG_PTR *h, DWORD *rc, DWORD *st) { (void)p;(void)c;(void)h;(void)rc;(void)st; return S_OK; }
static HRESULT WINAPI hr_rs_getdata(void *p, ULONG_PTR h, ULONG_PTR a, void *d) { (void)p;(void)h;(void)a;(void)d; return E_FAIL; }
static HRESULT WINAPI hr_rs_getnext(void *p, ULONG_PTR h, intptr_t off, intptr_t c, ULONG_PTR *got, ULONG_PTR **rows)
{
    HostileRowset *hr = (HostileRowset *)p;
    (void)h; (void)off; (void)c;
    /* Hostile: claim 1 row obtained, point *rows at PAGE_NOACCESS! */
    if (got) *got = 1;
    if (rows) *rows = (ULONG_PTR *)hr->noacc;
    return S_OK;
}
static HRESULT WINAPI hr_rs_relrows(void *p, ULONG_PTR c, const ULONG_PTR *h, DWORD *o, DWORD *rc, DWORD *st) { (void)p;(void)c;(void)h;(void)o;(void)rc;(void)st; return S_OK; }
static HRESULT WINAPI hr_rs_restart(void *p, ULONG_PTR h) { (void)p;(void)h; return S_OK; }

static HRESULT WINAPI hr_cols_qi(void *p, REFIID r, void **o) { return hr_qi_impl(hr_from_cols(p), r, o); }
static ULONG WINAPI hr_cols_addref(void *p) { return (ULONG)InterlockedIncrement(&hr_from_cols(p)->refs); }
static ULONG WINAPI hr_cols_release(void *p) { return (ULONG)InterlockedDecrement(&hr_from_cols(p)->refs); }
static HRESULT WINAPI hr_cols_getinfo(void *p, ULONG_PTR *pc, void **prg, WCHAR **pstr)
{
    HostileRowset *hr = hr_from_cols(p);
    /* Hostile: claim 4 columns with PAGE_NOACCESS prgInfo! */
    if (pc) *pc = 4;
    if (prg) *prg = hr->noacc;
    if (pstr) *pstr = NULL;
    return S_OK;
}
static HRESULT WINAPI hr_cols_map(void *p, ULONG_PTR c, const void *ids, ULONG_PTR *cols) { (void)p;(void)c;(void)ids;(void)cols; return E_NOTIMPL; }

static HRESULT WINAPI hr_info_qi(void *p, REFIID r, void **o) { return hr_qi_impl(hr_from_info(p), r, o); }
static ULONG WINAPI hr_info_addref(void *p) { return (ULONG)InterlockedIncrement(&hr_from_info(p)->refs); }
static ULONG WINAPI hr_info_release(void *p) { return (ULONG)InterlockedDecrement(&hr_from_info(p)->refs); }
static HRESULT WINAPI hr_info_getprops(void *p, ULONG n, const void *ids, ULONG *pc, void **prg)
{
    HostileRowset *hr = hr_from_info(p);
    (void)n; (void)ids;
    /* Hostile: claim 2 property sets with PAGE_NOACCESS prgPropertySets! */
    if (pc) *pc = 2;
    if (prg) *prg = hr->noacc;
    return S_OK;
}
static HRESULT WINAPI hr_info_getref(void *p, ULONG_PTR o, REFIID r, IUnknown **pp) { (void)p;(void)o;(void)r; if (pp) *pp = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI hr_info_getspec(void *p, REFIID r, IUnknown **pp) { (void)p;(void)r; if (pp) *pp = NULL; return E_NOINTERFACE; }

static const HostileRsVtbl g_hr_rs_vtbl = {
    hr_rs_qi, hr_rs_addref, hr_rs_release, hr_rs_addref_rows, hr_rs_getdata, hr_rs_getnext, hr_rs_relrows, hr_rs_restart
};
static const HostileColsVtbl g_hr_cols_vtbl = {
    hr_cols_qi, hr_cols_addref, hr_cols_release, hr_cols_getinfo, hr_cols_map
};
static const HostileRsInfoVtbl g_hr_info_vtbl = {
    hr_info_qi, hr_info_addref, hr_info_release, hr_info_getprops, hr_info_getref, hr_info_getspec
};

typedef struct ID3DX8Buf_t ID3DX8Buf_t;
typedef struct ID3DX8Buf_tVtbl {
    HRESULT (WINAPI *QueryInterface)(ID3DX8Buf_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ID3DX8Buf_t *);
    ULONG   (WINAPI *Release)(ID3DX8Buf_t *);
    void *  (WINAPI *GetBufferPointer)(ID3DX8Buf_t *);
    DWORD   (WINAPI *GetBufferSize)(ID3DX8Buf_t *);
} ID3DX8Buf_tVtbl;
struct ID3DX8Buf_t { const ID3DX8Buf_tVtbl *lpVtbl; };

typedef struct ISpRecognizer_t ISpRecognizer_t;
typedef struct ISpRecognizer_tVtbl {
    HRESULT (WINAPI *QueryInterface)(ISpRecognizer_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISpRecognizer_t *);
    ULONG   (WINAPI *Release)(ISpRecognizer_t *);
    HRESULT (WINAPI *SetPropertyNum)(ISpRecognizer_t *, const WCHAR *, LONG);
    HRESULT (WINAPI *GetPropertyNum)(ISpRecognizer_t *, const WCHAR *, LONG *);
    HRESULT (WINAPI *SetPropertyString)(ISpRecognizer_t *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetPropertyString)(ISpRecognizer_t *, const WCHAR *, WCHAR **);
    HRESULT (WINAPI *SetRecognizer)(ISpRecognizer_t *, IUnknown *);
    HRESULT (WINAPI *GetRecognizer)(ISpRecognizer_t *, IUnknown **);
    HRESULT (WINAPI *SetInput)(ISpRecognizer_t *, IUnknown *, BOOL);
    HRESULT (WINAPI *GetInputObjectToken)(ISpRecognizer_t *, IUnknown **);
    HRESULT (WINAPI *GetInputStream)(ISpRecognizer_t *, IUnknown **);
    HRESULT (WINAPI *CreateRecoContext)(ISpRecognizer_t *, IUnknown **);
} ISpRecognizer_tVtbl;
struct ISpRecognizer_t { const ISpRecognizer_tVtbl *lpVtbl; };

typedef struct ISpRecoCtx_t ISpRecoCtx_t;
typedef struct ISpRecoCtx_tVtbl {
    HRESULT (WINAPI *QueryInterface)(ISpRecoCtx_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISpRecoCtx_t *);
    ULONG   (WINAPI *Release)(ISpRecoCtx_t *);
    HRESULT (WINAPI *SetNotifySink)(ISpRecoCtx_t *, IUnknown *);
    HRESULT (WINAPI *SetNotifyWindowMessage)(ISpRecoCtx_t *, HANDLE, UINT, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackFunction)(ISpRecoCtx_t *, void *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackInterface)(ISpRecoCtx_t *, IUnknown *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyWin32Event)(ISpRecoCtx_t *);
    HRESULT (WINAPI *WaitForNotifyEvent)(ISpRecoCtx_t *, DWORD);
    HANDLE  (WINAPI *GetNotifyEventHandle)(ISpRecoCtx_t *);
} ISpRecoCtx_tVtbl;
struct ISpRecoCtx_t { const ISpRecoCtx_tVtbl *lpVtbl; };

static void test_p4_com_fixes(void *noacc)
{
    /* H15M-18 (p4): ADORecordset::put_Rowset with hostile rowset returning PAGE_NOACCESS buffers */
    IADORsConstr_t *rsc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ADORecordset_t, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_ADORecordsetConstruction_t, (void **)&rsc);
    CHECK(SUCCEEDED(hr) && rsc != NULL, "H15M-18(p4): CoCreateInstance ADORecordsetConstruction hr=0x%08lx",
          (unsigned long)hr);
    if (rsc) {
        HostileRowset h = { &g_hr_rs_vtbl, &g_hr_cols_vtbl, &g_hr_info_vtbl, 1, noacc };
        hr = rsc->lpVtbl->put_Rowset(rsc, (IUnknown *)&h.rs_vtbl);
        /* Must not crash when GetColumnInfo/GetProperties/GetNextRows return PAGE_NOACCESS! */
        CHECK(hr == S_OK || FAILED(hr), "H15M-18(p4): put_Rowset survived hostile rowset hr=0x%08lx",
              (unsigned long)hr);
        rsc->lpVtbl->Release(rsc);
    }

    /* H15M-19 (p4): UpdateInstaller::put_Updates re-entrant self-Release in AddRef */
    IUpdateInstaller_t *inst = NULL;
    hr = CoCreateInstance(&CLSID_UpdateInstaller_t, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IUpdateInstaller_t, (void **)&inst);
    CHECK(SUCCEEDED(hr) && inst != NULL, "H15M-19(p4): CoCreateInstance UpdateInstaller hr=0x%08lx", (unsigned long)hr);
    if (inst) {
        ReentrantUnk ru = { &g_reentrant_vtbl, 1, (IUnknown *)inst, NULL, 0, 0 };
        hr = inst->lpVtbl->put_Updates(inst, (IUnknown *)&ru);
        CHECK(SUCCEEDED(hr), "H15M-19(p4): put_Updates re-entrant hr=0x%08lx", (unsigned long)hr);
        CHECK(ru.addref_calls >= 1 && ru.release_calls >= 1 && ru.refs == 1,
              "H15M-19(p4): re-entrant AddRef+final Release balanced (add=%d rel=%d refs=%ld)",
              ru.addref_calls, ru.release_calls, (long)ru.refs);
    }

    /* H15M-23 (p4): UpdateInstaller::get_Updates post-AppCall PAGE_NOACCESS out-ptr + refcount rollback */
    inst = NULL;
    hr = CoCreateInstance(&CLSID_UpdateInstaller_t, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IUpdateInstaller_t, (void **)&inst);
    CHECK(SUCCEEDED(hr) && inst != NULL, "H15M-23(p4): CoCreateInstance UpdateInstaller2 hr=0x%08lx", (unsigned long)hr);
    if (inst) {
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "H15M-23(p4): VirtualAlloc RW");
        if (page) {
            ReentrantUnk ru = { &g_reentrant_vtbl, 1, NULL, NULL, 0, 0 };
            hr = inst->lpVtbl->put_Updates(inst, (IUnknown *)&ru);
            CHECK(SUCCEEDED(hr) && ru.refs == 2, "H15M-23(p4): put_Updates refs=%ld", (long)ru.refs);
            /* Now arm protect_page so get_Updates' AddRef makes `page` PAGE_NOACCESS before *retval = u */
            ru.protect_page = page;
            hr = inst->lpVtbl->get_Updates(inst, (IUnknown **)page);
            CHECK(hr == E_POINTER, "H15M-23(p4): get_Updates post-AppCall noacc hr=0x%08lx (expected E_POINTER)",
                  (unsigned long)hr);
            CHECK(ru.refs == 2, "H15M-23(p4): get_Updates rolled back AddRef (refs=%ld, expected 2)", (long)ru.refs);
            VirtualFree(page, 0, MEM_RELEASE);
        }
        inst->lpVtbl->Release(inst);
    }

    /* H15M-23 (p4): SingleEnumConnections::Next post-AppCall PAGE_NOACCESS fetched rolls back refcount & zeros rg */
    {
        static const CLSID CLSID_ADOConnection_t =
            { 0x00000514, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
        IConnectionPointContainer *cpc = NULL;
        hr = CoCreateInstance(&CLSID_ADOConnection_t, NULL, CLSCTX_INPROC_SERVER,
                              &IID_IConnectionPointContainer, (void **)&cpc);
        CHECK(SUCCEEDED(hr) && cpc != NULL, "H15M-23(enum): CoCreateInstance ADOConnection CPC hr=0x%08lx", (unsigned long)hr);
        if (cpc) {
            IEnumConnectionPoints *ecp = NULL;
            hr = cpc->lpVtbl->EnumConnectionPoints(cpc, &ecp);
            CHECK(SUCCEEDED(hr) && ecp != NULL, "H15M-23(enum): EnumConnectionPoints hr=0x%08lx", (unsigned long)hr);
            if (ecp) {
                IConnectionPoint *cp = NULL;
                ULONG got_cp = 0;
                hr = ecp->lpVtbl->Next(ecp, 1, &cp, &got_cp);
                CHECK(SUCCEEDED(hr) && cp != NULL, "H15M-23(enum): EnumCP::Next hr=0x%08lx", (unsigned long)hr);
                if (cp) {
                    ReentrantUnk sink = { &g_reentrant_vtbl, 1, NULL, NULL, 0, 0 };
                    DWORD cookie = 0;
                    hr = cp->lpVtbl->Advise(cp, (IUnknown *)&sink, &cookie);
                    CHECK(SUCCEEDED(hr) && cookie != 0, "H15M-23(enum): Advise hr=0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr)) {
                        IEnumConnections *ec = NULL;
                        hr = cp->lpVtbl->EnumConnections(cp, &ec);
                        CHECK(SUCCEEDED(hr) && ec != NULL, "H15M-23(enum): EnumConnections hr=0x%08lx", (unsigned long)hr);
                        if (ec) {
                            void *fpage = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                            CHECK(fpage != NULL, "H15M-23(enum): VirtualAlloc fetched page");
                            if (fpage) {
                                CONNECTDATA cd;
                                memset(&cd, 0xCC, sizeof(cd));
                                LONG refs_before = sink.refs;
                                /* Arm sink.AddRef to protect fpage -> PAGE_NOACCESS before Next pokes *fetched */
                                sink.protect_page = fpage;
                                hr = ec->lpVtbl->Next(ec, 1, &cd, (ULONG *)fpage);
                                CHECK(hr == E_POINTER,
                                      "H15M-23(enum): Next post-AppCall noacc fetched hr=0x%08lx (expected E_POINTER)",
                                      (unsigned long)hr);
                                CHECK(sink.refs == refs_before,
                                      "H15M-23(enum): Next leaked sink refcount (before=%ld after=%ld)",
                                      (long)refs_before, (long)sink.refs);
                                CHECK(cd.pUnk == NULL,
                                      "H15M-23(enum): Next left dangling pUnk=%p in rg", (void *)cd.pUnk);
                                VirtualFree(fpage, 0, MEM_RELEASE);
                            }
                            ec->lpVtbl->Release(ec);
                        }
                        cp->lpVtbl->Unadvise(cp, cookie);
                    }
                    cp->lpVtbl->Release(cp);
                }
                ecp->lpVtbl->Release(ecp);
            }
            cpc->lpVtbl->Release(cpc);
        }
    }

    /* H15M-21 (p4): Dx8BufferObj::GetBufferPointer() & SpStream::CopyTo (< 0x80000000 on i386) */
    IUnknown *d3dx = NULL;
    hr = CoCreateInstance(&CLSID_D3DX8_t, NULL, CLSCTX_INPROC_SERVER, &IID_ID3DX8_t, (void **)&d3dx);
    CHECK(SUCCEEDED(hr) && d3dx != NULL, "H15M-21(p4): CoCreateInstance ID3DX8 hr=0x%08lx", (unsigned long)hr);
    if (d3dx) {
        /* ID3DX8::CreateBuffer is vtable slot 45 (IUnknown[0..2], methods 3..44, CreateBuffer=45) */
        typedef HRESULT (WINAPI *fn_CreateBuffer)(IUnknown *, LONG, ID3DX8Buf_t **);
        void **vtbl = *(void ***)d3dx;
        fn_CreateBuffer pCreateBuf = (fn_CreateBuffer)vtbl[45];
        ID3DX8Buf_t *buf = NULL;
        hr = pCreateBuf(d3dx, 64, &buf);
        CHECK(SUCCEEDED(hr) && buf != NULL, "H15M-21(p4): ID3DX8::CreateBuffer hr=0x%08lx", (unsigned long)hr);
        if (buf) {
            void *ptr = buf->lpVtbl->GetBufferPointer(buf);
            DWORD sz = buf->lpVtbl->GetBufferSize(buf);
            CHECK(ptr != NULL && sz == 64, "H15M-21(p4): Dx8Buffer ptr=%p sz=%lu", ptr, (unsigned long)sz);
#if !defined(_WIN64)
            CHECK((uintptr_t)ptr < 0x80000000u,
                  "H15M-21(p4): Dx8Buffer i386 GetBufferPointer=0x%08lx >= 0x80000000", (unsigned long)(uintptr_t)ptr);
#endif
            buf->lpVtbl->Release(buf);
        }
        d3dx->lpVtbl->Release(d3dx);
    }

    IStream *spstm = NULL;
    hr = CoCreateInstance(&CLSID_SpStream_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpStream_t, (void **)&spstm);
    CHECK(SUCCEEDED(hr) && spstm != NULL, "H15M-21(p4): CoCreateInstance SpStream hr=0x%08lx", (unsigned long)hr);
    if (spstm) {
        /* ISpStream::BindToFile is vtable slot 17 (IStream[0..13], GetFormat[14], SetBaseStream[15], GetBaseStream[16], BindToFile[17], Close[18]) */
        typedef HRESULT (WINAPI *fn_BindToFile)(IStream *, const WCHAR *, DWORD, const GUID *, const void *, ULONGLONG);
        typedef HRESULT (WINAPI *fn_SpClose)(IStream *);
        void **svtbl = *(void ***)spstm;
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        DWORD tdlen = GetTempPathW(MAX_PATH, tmpdir);
        CHECK(tdlen > 0 && tdlen < MAX_PATH, "H15M-21(p4): GetTempPathW");
        GetTempFileNameW(tmpdir, L"h15", 0, tmpfile);
        hr = ((fn_BindToFile)svtbl[17])(spstm, tmpfile, 3 /* SPFM_CREATE_ALWAYS */, &GUID_NULL, NULL, 0);
        CHECK(SUCCEEDED(hr), "H15M-21(p4): SpStream::BindToFile hr=0x%08lx", (unsigned long)hr);
        static const char msg[] = "hello-h15m-21";
        ULONG written = 0;
        hr = spstm->lpVtbl->Write(spstm, msg, (ULONG)sizeof(msg), &written);
        CHECK(SUCCEEDED(hr) && written == sizeof(msg), "H15M-21(p4): SpStream::Write hr=0x%08lx", (unsigned long)hr);
        LARGE_INTEGER zero;
        zero.QuadPart = 0;
        spstm->lpVtbl->Seek(spstm, zero, STREAM_SEEK_SET, NULL);
        SpyStream dst = { &g_spy_stm_vtbl, 1, 0, 0 };
        ULARGE_INTEGER cb, rd, wr;
        cb.QuadPart = sizeof(msg);
        rd.QuadPart = 0;
        wr.QuadPart = 0;
        hr = spstm->lpVtbl->CopyTo(spstm, (IStream *)&dst, cb, &rd, &wr);
        CHECK(SUCCEEDED(hr) && dst.write_calls >= 1 && wr.QuadPart == sizeof(msg),
              "H15M-21(p4): SpStream::CopyTo hr=0x%08lx calls=%lu", (unsigned long)hr, (unsigned long)dst.write_calls);
#if !defined(_WIN64)
        CHECK(dst.last_write_ptr != 0 && dst.last_write_ptr < 0x80000000u,
              "H15M-21(p4): SpStream::CopyTo i386 ptr=0x%08lx >= 0x80000000", (unsigned long)dst.last_write_ptr);
#endif
        ((fn_SpClose)svtbl[18])(spstm);
        spstm->lpVtbl->Release(spstm);
        DeleteFileW(tmpfile);
    }

    /* H15M-35 (p4): SpRecoContextObj::SetNotifyWin32Event handle-slot ABA safety */
    ISpRecognizer_t *reco = NULL;
    hr = CoCreateInstance(&CLSID_SpSharedRecognizer_t, NULL, CLSCTX_INPROC_SERVER,
                          &IID_ISpRecognizer_t, (void **)&reco);
    CHECK(SUCCEEDED(hr) && reco != NULL, "H15M-35: CoCreateInstance SpSharedRecognizer hr=0x%08lx", (unsigned long)hr);
    if (reco) {
        IUnknown *ctx_unk = NULL;
        hr = reco->lpVtbl->CreateRecoContext(reco, &ctx_unk);
        CHECK(SUCCEEDED(hr) && ctx_unk != NULL, "H15M-35: CreateRecoContext hr=0x%08lx", (unsigned long)hr);
        if (ctx_unk) {
            ISpRecoCtx_t *ctx = NULL;
            hr = ctx_unk->lpVtbl->QueryInterface(ctx_unk, &IID_ISpRecoContext_t, (void **)&ctx);
            ctx_unk->lpVtbl->Release(ctx_unk);
            CHECK(SUCCEEDED(hr) && ctx != NULL, "H15M-35: QI ISpRecoContext hr=0x%08lx", (unsigned long)hr);
            if (ctx) {
                hr = ctx->lpVtbl->SetNotifyWin32Event(ctx);
                CHECK(SUCCEEDED(hr), "H15M-35: SetNotifyWin32Event hr=0x%08lx", (unsigned long)hr);
                HANDLE hNotify = ctx->lpVtbl->GetNotifyEventHandle(ctx);
                CHECK(hNotify != NULL && hNotify != INVALID_HANDLE_VALUE,
                      "H15M-35: GetNotifyEventHandle=%p", hNotify);
                if (hNotify && hNotify != INVALID_HANDLE_VALUE) {
                    /* Guest closes the event handle and immediately creates a new event hoping to reuse the slot */
                    CHECK(CloseHandle(hNotify), "H15M-35: CloseHandle(hNotify)");
                    HANDLE hReused = NULL;
                    HANDLE extras[64];
                    int nextra = 0;
                    for (int i = 0; i < 64; i++) {
                        HANDLE h = CreateEventW(NULL, TRUE, FALSE, NULL);
                        if (h == hNotify) { hReused = h; break; }
                        extras[nextra++] = h;
                    }
                    /* Releasing ctx MUST NOT close hReused (or any unrelated handle on that slot)! */
                    ctx->lpVtbl->Release(ctx);
                    ctx = NULL;
                    if (hReused) {
                        BOOL ok_set = SetEvent(hReused);
                        DWORD wait_r = WaitForSingleObject(hReused, 0);
                        CHECK(ok_set && wait_r == WAIT_OBJECT_0,
                              "H15M-35: ~SpRecoContextObj closed guest's reused handle %p! (set=%d wait=%lu)",
                              hReused, (int)ok_set, (unsigned long)wait_r);
                        CloseHandle(hReused);
                    }
                    for (int i = 0; i < nextra; i++) CloseHandle(extras[i]);
                }
                if (ctx) ctx->lpVtbl->Release(ctx);
            }
        }
        reco->lpVtbl->Release(reco);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *noacc = alloc_noaccess_page();
    if (noacc) {
        test_h15g19_set_oa_no_cache();
        test_h15m18_oleaut_byref(noacc);
        test_p123_com_fixes(noacc);
        test_p2_com_fixes(noacc);
        test_p4_com_fixes(noacc);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H15M_COM_1440 OK\n");
        return 0;
    }
    printf("TEST_H15M_COM_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}

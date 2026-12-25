/* Hunt-12 Wave 1F regression test:
 *  - H12S-2:  p123_com_classes.cpp self-pin across guest COM callbacks (StdOleLink, Package, NewMoniker, XMLDocument, Holder)
 *  - H12S-3:  COM slot probes (tt_probe_com_slots sparse-mock parity) + tt::AppCall across shell_ext, propsys, windows_storage
 *  - H12S-5:  tt_ObjectFromLresult O_NONBLOCK + S_ISREG + EINTR (FIFO does not hang)
 *  - H12S-6:  propsys.cpp bounded vector allocations (no std::bad_alloc abort)
 *  - H12S-7:  off-lock guest/heap ops in shell_ext & windows_storage
 *  - H12S-9:  VirtualDesktopManager creation + methods
 *  - H12S-10: PSGetPropertyFromPropertyStorage / PSGetNamedPropertyFromPropertyStorage real 1SPS lookup
 *  - H12S-11: probes, i386 vector size overflow, SerializeLinkToText NUL termination
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <propsys.h>
#include <propvarutil.h>
#include <shobjidl.h>
#include <oleacc.h>
#include <initguid.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKHR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

static BYTE *g_noaccess;
static volatile int g_veh_armed;
static jmp_buf g_veh_jb;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_veh_armed = 0;
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void trigger_guest_av(void)
{
    volatile BYTE *p = (volatile BYTE *)g_noaccess;
    (void)*p;
}

/* GUIDs */
DEFINE_GUID(MY_CLSID_StdOleLink,          0x00000300,0x0000,0x0000,0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEFINE_GUID(MY_CLSID_Package,             0x0003000C,0x0000,0x0000,0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEFINE_GUID(MY_CLSID_NewMoniker,          0xECABAFC6,0x7F19,0x11D2,0x97,0x8E,0x00,0x00,0xF8,0x75,0x7E,0x2A);
DEFINE_GUID(MY_CLSID_XMLDocument,         0xCFC399AF,0xD876,0x11D0,0x9C,0x10,0x00,0xC0,0x4F,0xC9,0x9C,0x8E);
DEFINE_GUID(MY_CLSID_DispenserManager,    0xECABB0C0,0x7F19,0x11D2,0x97,0x8E,0x00,0x00,0xF8,0x75,0x7E,0x2A);
DEFINE_GUID(MY_IID_IDispenserManager,     0x5CB31E10,0x2B5F,0x11CF,0xBE,0x10,0x00,0xAA,0x00,0xA2,0xFA,0x25);
DEFINE_GUID(MY_IID_IHolder,               0xBF6A1850,0x2B45,0x11CF,0xBE,0x10,0x00,0xAA,0x00,0xA2,0xFA,0x25);
DEFINE_GUID(MY_IID_IDispenserDriver,      0x208B3651,0x2B48,0x11CF,0xBE,0x10,0x00,0xAA,0x00,0xA2,0xFA,0x25);
DEFINE_GUID(MY_IID_IPersistStreamInit,    0x7FD52380,0x4E07,0x101B,0xAE,0x2D,0x08,0x00,0x2B,0x2E,0xC7,0x13);
DEFINE_GUID(MY_IID_IForegroundTransfer,   0x00000145,0x0000,0x0000,0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEFINE_GUID(MY_IID_IPropertyStoreFactory, 0xBC110B6D,0x57E8,0x4148,0xA9,0xC6,0x91,0x01,0x5A,0xB2,0xF3,0xA5);
DEFINE_GUID(MY_IID_IInitializeWithStream, 0xB824B49D,0x22AC,0x4161,0xAC,0x8A,0x99,0x16,0xE8,0xFA,0x3F,0x7F);
DEFINE_GUID(MY_CLSID_VirtualDesktopMgr,   0xaa509086,0x5ca9,0x4c25,0x8f,0x95,0x58,0x9d,0x3c,0x07,0xb4,0x8a);
DEFINE_GUID(MY_IID_IVirtualDesktopMgr,    0xa5cd92ff,0x29be,0x454c,0x8d,0x04,0xd8,0x28,0x79,0xfb,0x3f,0x1b);
DEFINE_GUID(MY_IID_IShellLinkW,           0x000214F9,0x0000,0x0000,0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
DEFINE_GUID(MY_IID_IShellItem,            0x43826d1e,0xe718,0x42ee,0xbc,0x55,0xa1,0xe2,0x61,0xc3,0x7b,0xfe);

/* ================================================================== H12S-2: Re-entrant self-pin */

typedef struct ReentUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    IUnknown *target_to_release;
    int released_once;
} ReentUnk;

static HRESULT STDMETHODCALLTYPE runk_qi(IUnknown *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = s; IUnknown_AddRef(s); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE runk_ar(IUnknown *s)
{
    ReentUnk *r = (ReentUnk *)s;
    ULONG n = (ULONG)InterlockedIncrement(&r->refs);
    if (!r->released_once && r->target_to_release) {
        r->released_once = 1;
        IUnknown_Release(r->target_to_release);
    }
    return n;
}
static ULONG STDMETHODCALLTYPE runk_rel(IUnknown *s)
{
    ReentUnk *r = (ReentUnk *)s;
    return (ULONG)InterlockedDecrement(&r->refs);
}
static const IUnknownVtbl g_runk_vtbl = { runk_qi, runk_ar, runk_rel };

typedef struct ReentStream {
    const ISequentialStreamVtbl *lpVtbl;
    LONG refs;
    IUnknown *target_to_release;
    int released_once;
    int rel_in_qi;
    int av_in_write;
    ULONG written_total;
    const BYTE *data;
    ULONG len;
    ULONG pos;
} ReentStream;

static HRESULT STDMETHODCALLTYPE rstm_qi(ISequentialStream *s, REFIID riid, void **out)
{
    ReentStream *r = (ReentStream *)s;
    if (r->rel_in_qi && !r->released_once && r->target_to_release) {
        r->released_once = 1;
        IUnknown_Release(r->target_to_release);
    }
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *out = s;
        InterlockedIncrement(&r->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE rstm_ar(ISequentialStream *s) { return (ULONG)InterlockedIncrement(&((ReentStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE rstm_rel(ISequentialStream *s) { return (ULONG)InterlockedDecrement(&((ReentStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE rstm_read(ISequentialStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    ReentStream *r = (ReentStream *)s;
    if (!r->rel_in_qi && !r->released_once && r->target_to_release) {
        r->released_once = 1;
        IUnknown_Release(r->target_to_release);
    }
    ULONG avail = (r->pos < r->len) ? (r->len - r->pos) : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take) { memcpy(pv, r->data + r->pos, take); r->pos += take; }
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE rstm_write(ISequentialStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    ReentStream *r = (ReentStream *)s;
    (void)pv;
    if (r->av_in_write) trigger_guest_av();
    r->written_total += cb;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static const ISequentialStreamVtbl g_rstm_vtbl = { rstm_qi, rstm_ar, rstm_rel, rstm_read, rstm_write };

/* Minimal IDispenserDriver / IHolder / IDispenserManager */
typedef struct IDispDrv_t IDispDrv_t;
typedef struct IDispDrv_Vtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDispDrv_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDispDrv_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDispDrv_t *);
    HRESULT (STDMETHODCALLTYPE *CreateResource)(IDispDrv_t *, DWORD_PTR, DWORD_PTR *, LONG *);
    HRESULT (STDMETHODCALLTYPE *RateResource)(IDispDrv_t *, DWORD_PTR, DWORD_PTR, BOOL, DWORD *);
    HRESULT (STDMETHODCALLTYPE *EnlistResource)(IDispDrv_t *, DWORD_PTR, DWORD_PTR);
    HRESULT (STDMETHODCALLTYPE *ResetResource)(IDispDrv_t *, DWORD_PTR);
    HRESULT (STDMETHODCALLTYPE *DestroyResource)(IDispDrv_t *, DWORD_PTR);
    HRESULT (STDMETHODCALLTYPE *DestroyResourceS)(IDispDrv_t *, WCHAR *);
} IDispDrv_Vtbl;
struct IDispDrv_t { const IDispDrv_Vtbl *lpVtbl; LONG refs; IUnknown *target; int rel_on_create; int rel_on_reset; int destroyed; };

static HRESULT STDMETHODCALLTYPE drv_qi(IDispDrv_t *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &MY_IID_IDispenserDriver)) { *o = s; InterlockedIncrement(&s->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE drv_ar(IDispDrv_t *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE drv_rel(IDispDrv_t *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE drv_create(IDispDrv_t *s, DWORD_PTR t, DWORD_PTR *out, LONG *sec)
{
    (void)t;
    if (s->rel_on_create && s->target) { s->rel_on_create = 0; IUnknown_Release(s->target); }
    *out = 0x1111;
    *sec = 60;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE drv_rate(IDispDrv_t *s, DWORD_PTR t, DWORD_PTR r, BOOL f, DWORD *p) { (void)s; (void)t; (void)r; (void)f; *p = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE drv_enlist(IDispDrv_t *s, DWORD_PTR r, DWORD_PTR t) { (void)s; (void)r; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE drv_reset(IDispDrv_t *s, DWORD_PTR r)
{
    (void)r;
    if (s->rel_on_reset && s->target) { s->rel_on_reset = 0; IUnknown_Release(s->target); }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE drv_destroy(IDispDrv_t *s, DWORD_PTR r) { (void)r; s->destroyed++; return S_OK; }
static HRESULT STDMETHODCALLTYPE drv_destroy_s(IDispDrv_t *s, WCHAR *r) { (void)s; (void)r; return S_OK; }
static const IDispDrv_Vtbl g_drv_vtbl = { drv_qi, drv_ar, drv_rel, drv_create, drv_rate, drv_enlist, drv_reset, drv_destroy, drv_destroy_s };

typedef struct IHolder_t IHolder_t;
typedef struct IHolder_Vtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IHolder_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IHolder_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IHolder_t *);
    HRESULT (STDMETHODCALLTYPE *AllocResource)(IHolder_t *, DWORD_PTR, DWORD_PTR *);
    HRESULT (STDMETHODCALLTYPE *FreeResource)(IHolder_t *, DWORD_PTR);
    HRESULT (STDMETHODCALLTYPE *TrackResource)(IHolder_t *, DWORD_PTR);
    HRESULT (STDMETHODCALLTYPE *TrackResourceS)(IHolder_t *, WCHAR *);
    HRESULT (STDMETHODCALLTYPE *UntrackResource)(IHolder_t *, DWORD_PTR, BOOL);
    HRESULT (STDMETHODCALLTYPE *UntrackResourceS)(IHolder_t *, WCHAR *, BOOL);
    HRESULT (STDMETHODCALLTYPE *Close)(IHolder_t *);
    HRESULT (STDMETHODCALLTYPE *RequestDestroyResource)(IHolder_t *, DWORD_PTR);
} IHolder_Vtbl;
struct IHolder_t { const IHolder_Vtbl *lpVtbl; };

typedef struct IDispMgr_t IDispMgr_t;
typedef struct IDispMgr_Vtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDispMgr_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDispMgr_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDispMgr_t *);
    HRESULT (STDMETHODCALLTYPE *RegisterDispenser)(IDispMgr_t *, IDispDrv_t *, LPCWSTR, IHolder_t **);
} IDispMgr_Vtbl;
struct IDispMgr_t { const IDispMgr_Vtbl *lpVtbl; };

static void test_h12s_2_self_pin(void)
{
    /* 1. StdOleLink::SetClientSite re-entrant Release */
    IOleObject *ole = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_StdOleLink, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&ole);
    CHECKHR(hr, S_OK);
    if (ole) {
        ReentUnk site = { &g_runk_vtbl, 1, (IUnknown *)ole, 0 };
        hr = IOleObject_SetClientSite(ole, (IOleClientSite *)&site);
        CHECKHR(hr, S_OK);
        CHECK(site.released_once == 1);
        /* SelfPin drops final ref on StdOleLink which drops site -> refs back to 1 */
        CHECK(site.refs == 1);
    }

    /* 2. StdOleLink::OleLinkTearOff::SetSourceMoniker re-entrant Release */
    IOleLink *link = NULL;
    hr = CoCreateInstance(&MY_CLSID_StdOleLink, NULL, CLSCTX_INPROC_SERVER, &IID_IOleLink, (void **)&link);
    CHECKHR(hr, S_OK);
    if (link) {
        ReentUnk mk = { &g_runk_vtbl, 1, (IUnknown *)link, 0 };
        hr = IOleLink_SetSourceMoniker(link, (IMoniker *)&mk, &CLSID_NULL);
        CHECKHR(hr, S_OK);
        CHECK(mk.released_once == 1);
        CHECK(mk.refs == 1);
    }

    /* 3. Package::SetClientSite re-entrant Release */
    IOleObject *pkg = NULL;
    hr = CoCreateInstance(&MY_CLSID_Package, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&pkg);
    CHECKHR(hr, S_OK);
    if (pkg) {
        ReentUnk site = { &g_runk_vtbl, 1, (IUnknown *)pkg, 0 };
        hr = IOleObject_SetClientSite(pkg, (IOleClientSite *)&site);
        CHECKHR(hr, S_OK);
        CHECK(site.released_once == 1);
        CHECK(site.refs == 1);
    }

    /* 4. NewMoniker::Load re-entrant Release */
    IPersistStream *nmk = NULL;
    hr = CoCreateInstance(&MY_CLSID_NewMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&nmk);
    CHECKHR(hr, S_OK);
    if (nmk) {
        BYTE raw[sizeof(GUID) + 8];
        memset(raw, 0, sizeof(raw));
        ReentStream stm = { &g_rstm_vtbl, 1, (IUnknown *)nmk, 0, 0, 0, 0, raw, (ULONG)sizeof(raw), 0 };
        hr = IPersistStream_Load(nmk, (IStream *)&stm);
        CHECKHR(hr, S_OK);
        CHECK(stm.released_once == 1);
    }

    /* 5. XMLDocument::load_from_stream re-entrant Release */
    IPersistStreamInit *xdoc = NULL;
    hr = CoCreateInstance(&MY_CLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IPersistStreamInit, (void **)&xdoc);
    CHECKHR(hr, S_OK);
    if (xdoc) {
        static const char xml[] = "<root/>";
        ReentStream stm = { &g_rstm_vtbl, 1, (IUnknown *)xdoc, 0, 0, 0, 0, (const BYTE *)xml, (ULONG)(sizeof(xml) - 1), 0 };
        hr = IPersistStreamInit_Load(xdoc, (IStream *)&stm);
        CHECKHR(hr, S_OK);
        CHECK(stm.released_once == 1);
        CHECK(stm.refs == 1);
    }

    /* 5b. XMLDocument::save_to_stream re-entrant Release in QI + SEH unwind in Write (R1 finding #1) */
    IPersistStreamInit *xdoc_s = NULL;
    hr = CoCreateInstance(&MY_CLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IPersistStreamInit, (void **)&xdoc_s);
    CHECKHR(hr, S_OK);
    if (xdoc_s) {
        ReentStream sstm = { &g_rstm_vtbl, 1, (IUnknown *)xdoc_s, 0, 1, 0, 0, NULL, 0, 0 };
        hr = IPersistStreamInit_Save(xdoc_s, (IStream *)&sstm, FALSE);
        CHECKHR(hr, S_OK);
        CHECK(sstm.released_once == 1);
        CHECK(sstm.written_total > 0);
        CHECK(sstm.refs == 1);
    }
    IPersistStreamInit *xdoc_av = NULL;
    hr = CoCreateInstance(&MY_CLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IPersistStreamInit, (void **)&xdoc_av);
    CHECKHR(hr, S_OK);
    if (xdoc_av) {
        ReentStream avstm = { &g_rstm_vtbl, 1, NULL, 0, 0, 1, 0, NULL, 0, 0 };
        if (setjmp(g_veh_jb) == 0) {
            g_veh_armed = 1;
            IPersistStreamInit_Save(xdoc_av, (IStream *)&avstm, FALSE);
            g_veh_armed = 0;
            CHECK(0 && "expected guest AV from Write");
        } else {
            CHECK(avstm.refs == 1);
        }
        IPersistStreamInit_Release(xdoc_av);
    }

    /* 6. HolderObj::AllocResource & FreeResource re-entrant Release */
    IDispMgr_t *mgr = NULL;
    hr = CoCreateInstance(&MY_CLSID_DispenserManager, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDispenserManager, (void **)&mgr);
    CHECKHR(hr, S_OK);
    if (mgr) {
        IDispDrv_t drv = { &g_drv_vtbl, 1, NULL, 1, 0, 0 };
        IHolder_t *h1 = NULL;
        hr = mgr->lpVtbl->RegisterDispenser(mgr, &drv, L"TestDrv1", &h1);
        CHECKHR(hr, S_OK);
        if (h1) {
            drv.target = (IUnknown *)h1;
            DWORD_PTR res = 0;
            hr = h1->lpVtbl->AllocResource(h1, 1, &res);
            CHECKHR(hr, S_OK);
            CHECK(drv.rel_on_create == 0);
            CHECK(drv.refs == 1);
        }

        IDispDrv_t drv2 = { &g_drv_vtbl, 1, NULL, 0, 1, 0 };
        IHolder_t *h2 = NULL;
        hr = mgr->lpVtbl->RegisterDispenser(mgr, &drv2, L"TestDrv2", &h2);
        CHECKHR(hr, S_OK);
        if (h2) {
            DWORD_PTR res = 0;
            hr = h2->lpVtbl->AllocResource(h2, 1, &res);
            CHECKHR(hr, S_OK);
            drv2.target = (IUnknown *)h2;
            hr = h2->lpVtbl->FreeResource(h2, res);
            CHECKHR(hr, S_OK);
            CHECK(drv2.rel_on_reset == 0);
            CHECK(drv2.refs == 1);
        }
        mgr->lpVtbl->Release(mgr);
    }
}

/* ================================================================== H12S-10: PSGet*PropertyFromPropertyStorage */

typedef HRESULT (WINAPI *pPSGetPropFromStg)(const void *, DWORD, const PROPERTYKEY *, PROPVARIANT *);
typedef HRESULT (WINAPI *pPSGetNamedPropFromStg)(const void *, DWORD, LPCWSTR, PROPVARIANT *);

static void test_h12s_10_propstorage(HMODULE hPropsys)
{
    pPSGetPropFromStg fnGet = (pPSGetPropFromStg)GetProcAddress(hPropsys, "PSGetPropertyFromPropertyStorage");
    pPSGetNamedPropFromStg fnGetNamed = (pPSGetNamedPropFromStg)GetProcAddress(hPropsys, "PSGetNamedPropertyFromPropertyStorage");
    CHECK(fnGet != NULL);
    CHECK(fnGetNamed != NULL);
    if (!fnGet || !fnGetNamed) return;

    IPropertyStore *ps = NULL;
    CHECKHR(PSCreateMemoryPropertyStore(&IID_IPropertyStore, (void **)&ps), S_OK);
    if (!ps) return;

    PROPERTYKEY pk_u4 = { { 0x12345678,0x1111,0x2222,{0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA} }, 42 };
    PROPERTYKEY pk_str = { { 0x12345678,0x1111,0x2222,{0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA} }, 43 };
    PROPERTYKEY pk_miss = { { 0x12345678,0x1111,0x2222,{0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA} }, 99 };

    PROPVARIANT v;
    PropVariantInit(&v);
    v.vt = VT_UI4; v.ulVal = 0xCAFEBABEu;
    CHECKHR(IPropertyStore_SetValue(ps, &pk_u4, &v), S_OK);

    PropVariantInit(&v);
    v.vt = VT_LPWSTR; v.pwszVal = (LPWSTR)L"Hello1SPS";
    CHECKHR(IPropertyStore_SetValue(ps, &pk_str, &v), S_OK);

    INamedPropertyStore *nps = NULL;
    CHECKHR(IPropertyStore_QueryInterface(ps, &IID_INamedPropertyStore, (void **)&nps), S_OK);
    if (nps) {
        PropVariantInit(&v);
        v.vt = VT_LPWSTR; v.pwszVal = (LPWSTR)L"NamedValue123";
        CHECKHR(INamedPropertyStore_SetNamedValue(nps, L"MyNamedKey", &v), S_OK);
        INamedPropertyStore_Release(nps);
    }

    IPersistSerializedPropStorage *ser = NULL;
    CHECKHR(IPropertyStore_QueryInterface(ps, &IID_IPersistSerializedPropStorage, (void **)&ser), S_OK);
    void *blob = NULL;
    DWORD cb = 0;
    if (ser) {
        CHECKHR(IPersistSerializedPropStorage_GetPropertyStorage(ser, (SERIALIZEDPROPSTORAGE **)&blob, &cb), S_OK);
        IPersistSerializedPropStorage_Release(ser);
    }
    IPropertyStore_Release(ps);
    CHECK(blob != NULL && cb >= 24);
    if (!blob || cb < 24) return;

    PROPVARIANT out;
    PropVariantInit(&out);
    CHECKHR(fnGet(blob, cb, &pk_u4, &out), S_OK);
    CHECK(out.vt == VT_UI4 && out.ulVal == 0xCAFEBABEu);
    PropVariantClear(&out);

    CHECKHR(fnGet(blob, cb, &pk_str, &out), S_OK);
    CHECK(out.vt == VT_LPWSTR && out.pwszVal && wcscmp(out.pwszVal, L"Hello1SPS") == 0);
    PropVariantClear(&out);

    CHECKHR(fnGet(blob, cb, &pk_miss, &out), S_OK);
    CHECK(out.vt == VT_EMPTY);
    PropVariantClear(&out);

    CHECKHR(fnGetNamed(blob, cb, L"MyNamedKey", &out), S_OK);
    CHECK(out.vt == VT_LPWSTR && out.pwszVal && wcscmp(out.pwszVal, L"NamedValue123") == 0);
    PropVariantClear(&out);

    /* Case-insensitive named lookup */
    CHECKHR(fnGetNamed(blob, cb, L"mynamedkey", &out), S_OK);
    CHECK(out.vt == VT_LPWSTR && out.pwszVal && wcscmp(out.pwszVal, L"NamedValue123") == 0);
    PropVariantClear(&out);

    CHECKHR(fnGetNamed(blob, cb, L"NoSuchName", &out), S_OK);
    CHECK(out.vt == VT_EMPTY);
    PropVariantClear(&out);

    /* Corrupt 1SPS magic must fail (not return fake S_OK) */
    DWORD bad[8] = { 32, 0xDEADBEEFu, 0, 0, 0, 0, 0, 0 };
    CHECK(FAILED(fnGet(bad, sizeof(bad), &pk_u4, &out)));
    CHECK(out.vt == VT_EMPTY);
    CHECK(FAILED(fnGetNamed(bad, sizeof(bad), L"MyNamedKey", &out)));
    CHECK(out.vt == VT_EMPTY);

    CoTaskMemFree(blob);
}

/* ================================================================== H12S-3 + H12S-6 + H12S-11: propsys */

typedef struct SparsePS {
    const void *const *lpVtbl;
    LONG refs;
    DWORD fake_count;
} SparsePS;

static HRESULT STDMETHODCALLTYPE sps_qi(void *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPropertyStore)) { *o = s; InterlockedIncrement(&((SparsePS *)s)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE sps_ar(void *s) { return (ULONG)InterlockedIncrement(&((SparsePS *)s)->refs); }
static ULONG STDMETHODCALLTYPE sps_rel(void *s) { return (ULONG)InterlockedDecrement(&((SparsePS *)s)->refs); }
static HRESULT STDMETHODCALLTYPE sps_getcount(void *s, DWORD *c) { *c = ((SparsePS *)s)->fake_count; return S_OK; }
static HRESULT STDMETHODCALLTYPE sps_getat(void *s, DWORD i, PROPERTYKEY *k) { (void)s; (void)i; memset(k, 0, sizeof(*k)); return E_FAIL; }
static HRESULT STDMETHODCALLTYPE sps_getvalue(void *s, const PROPERTYKEY *k, PROPVARIANT *v) { (void)s; (void)k; PropVariantInit(v); return S_OK; }
static const void *const g_sps_vtbl[] = { (void *)sps_qi, (void *)sps_ar, (void *)sps_rel, (void *)sps_getcount, (void *)sps_getat, (void *)sps_getvalue };

typedef struct BadBag {
    const void *const *lpVtbl;
    int mode; /* 0=return bogus VT_UNKNOWN, 1=null Read slot */
} BadBag;
static HRESULT STDMETHODCALLTYPE bag_read_badunk(void *s, LPCWSTR n, VARIANT *v, void *e)
{
    (void)s; (void)n; (void)e;
    v->vt = VT_UNKNOWN;
    v->punkVal = (IUnknown *)g_noaccess;
    return S_OK;
}
static const void *const g_bag_badunk_vtbl[] = { (void *)sps_qi, (void *)sps_ar, (void *)sps_rel, (void *)bag_read_badunk, NULL };
static const void *const g_bag_nullread_vtbl[] = { (void *)sps_qi, (void *)sps_ar, (void *)sps_rel, NULL, NULL };

static void test_propsys_probes_caps(HMODULE hPropsys)
{
    /* H12S-3: InitWithStream / PropertyStoreFactory bogus COM pointers */
    IPropertyStore *ps = NULL;
    CHECKHR(PSCreateMemoryPropertyStore(&IID_IPropertyStore, (void **)&ps), S_OK);
    if (ps) {
        typedef struct IInitStm_t {
            struct {
                HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
                ULONG (STDMETHODCALLTYPE *AR)(void *);
                ULONG (STDMETHODCALLTYPE *Rel)(void *);
                HRESULT (STDMETHODCALLTYPE *Initialize)(void *, IUnknown *, DWORD);
            } *lpVtbl;
        } IInitStm_t;
        IInitStm_t *iws = NULL;
        if (SUCCEEDED(IPropertyStore_QueryInterface(ps, &MY_IID_IInitializeWithStream, (void **)&iws)) && iws) {
            CHECKHR(iws->lpVtbl->Initialize(iws, (IUnknown *)g_noaccess, 0), E_INVALIDARG);
            iws->lpVtbl->Rel(iws);
        }

        typedef struct IPsFact_t {
            struct {
                HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
                ULONG (STDMETHODCALLTYPE *AR)(void *);
                ULONG (STDMETHODCALLTYPE *Rel)(void *);
                HRESULT (STDMETHODCALLTYPE *GetPropertyStore)(void *, DWORD, IUnknown *, REFIID, void **);
                HRESULT (STDMETHODCALLTYPE *GetPropertyStoreForKeys)(void *, const PROPERTYKEY *, UINT, DWORD, REFIID, void **);
            } *lpVtbl;
        } IPsFact_t;
        IPsFact_t *fac = NULL;
        if (SUCCEEDED(IPropertyStore_QueryInterface(ps, &MY_IID_IPropertyStoreFactory, (void **)&fac)) && fac) {
            void *out = NULL;
            CHECKHR(fac->lpVtbl->GetPropertyStore(fac, 0, (IUnknown *)g_noaccess, &IID_IPropertyStore, &out), E_INVALIDARG);
            /* H12S-6: uncapped cKeys must fail cleanly, not abort */
            PROPERTYKEY k = { { 1, 2, 3, {0} }, 4 };
            CHECK(FAILED(fac->lpVtbl->GetPropertyStoreForKeys(fac, &k, 0x7FFFFFFFu, 0, &IID_IPropertyStore, &out)));
            fac->lpVtbl->Rel(fac);
        }
        IPropertyStore_Release(ps);
    }

    /* H12S-6: PSCreateMultiplexPropertyStore huge cnt, PSCreatePropertyChangeArray huge cChanges, StgSerializePropVariant huge blob */
    typedef HRESULT (WINAPI *pMultiplex)(IUnknown **, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *pChgArr)(const PROPERTYKEY *, const DWORD *, const PROPVARIANT *, UINT, REFIID, void **);
    typedef HRESULT (WINAPI *pStgSer)(const PROPVARIANT *, void **, ULONG *);
    pMultiplex fnMux = (pMultiplex)GetProcAddress(hPropsys, "PSCreateMultiplexPropertyStore");
    pChgArr fnChg = (pChgArr)GetProcAddress(hPropsys, "PSCreatePropertyChangeArray");
    pStgSer fnSer = (pStgSer)GetProcAddress(hPropsys, "StgSerializePropVariant");
    if (fnMux) {
        SparsePS sps = { g_sps_vtbl, 1, 0x7FFFFFFFu };
        IUnknown *arr[1] = { (IUnknown *)&sps };
        void *out = NULL;
        CHECK(FAILED(fnMux(arr, 1, &IID_IPropertyStore, &out)));
        CHECK(sps.refs == 1);
    }
    if (fnChg) {
        PROPERTYKEY k = { { 1, 2, 3, {0} }, 4 };
        DWORD fl = 0;
        PROPVARIANT pv; PropVariantInit(&pv);
        void *out = NULL;
        CHECK(FAILED(fnChg(&k, &fl, &pv, 0x7FFFFFFFu, &IID_IUnknown, &out)));
    }
    if (fnSer) {
        PROPVARIANT pv; PropVariantInit(&pv);
        pv.vt = VT_BLOB;
        pv.blob.cbSize = 0x70000000u;
        pv.blob.pBlobData = (BYTE *)&pv;
        void *out = NULL; ULONG cb = 0;
        CHECK(FAILED(fnSer(&pv, &out, &cb)));
    }

    /* H12S-3: PSPropertyBag_ReadDWORD with NULL Read slot + PSPropertyBag_ReadUnknown with bogus punkVal */
    typedef HRESULT (WINAPI *pPbRdDw)(void *, LPCWSTR, DWORD *);
    typedef HRESULT (WINAPI *pPbRdUnk)(void *, LPCWSTR, REFIID, void **);
    pPbRdDw fnPbDw = (pPbRdDw)GetProcAddress(hPropsys, "PSPropertyBag_ReadDWORD");
    pPbRdUnk fnPbUnk = (pPbRdUnk)GetProcAddress(hPropsys, "PSPropertyBag_ReadUnknown");
    if (fnPbDw) {
        BadBag b = { g_bag_nullread_vtbl, 1 };
        DWORD dw = 0;
        CHECKHR(fnPbDw(&b, L"k", &dw), E_INVALIDARG);
    }
    if (fnPbUnk) {
        BadBag b = { g_bag_badunk_vtbl, 0 };
        void *out = NULL;
        CHECKHR(fnPbUnk(&b, L"k", &IID_IUnknown, &out), E_INVALIDARG);
    }

    /* H12S-3 + H12S-11: PropVariantToVariant / VariantToPropVariant / DllGetClassObject probes & i386 overflow */
    VARIANT v; VariantInit(&v);
    PROPVARIANT pv; PropVariantInit(&pv);
    CHECKHR(PropVariantToVariant((const PROPVARIANT *)g_noaccess, &v), E_INVALIDARG);
    CHECKHR(PropVariantToVariant(&pv, (VARIANT *)g_noaccess), E_INVALIDARG);
    CHECKHR(VariantToPropVariant((const VARIANT *)g_noaccess, &pv), E_INVALIDARG);
    CHECKHR(VariantToPropVariant(&v, (PROPVARIANT *)g_noaccess), E_INVALIDARG);

    pv.vt = VT_UNKNOWN; pv.punkVal = (IUnknown *)g_noaccess;
    CHECKHR(PropVariantToVariant(&pv, &v), E_INVALIDARG);
    v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)g_noaccess;
    CHECKHR(VariantToPropVariant(&v, &pv), E_INVALIDARG);

    pv.vt = VT_LPWSTR; pv.pwszVal = (LPWSTR)g_noaccess;
    CHECKHR(PropVariantToVariant(&pv, &v), E_INVALIDARG);

    /* i386 32-bit cElems * 4 overflow check (0x40000001 * 4 == 4 mod 2^32) */
    DWORD dummy_elem = 123;
    pv.vt = VT_VECTOR | VT_UI4;
    pv.caul.cElems = 0x40000001u;
    pv.caul.pElems = &dummy_elem;
    CHECKHR(PropVariantToVariant(&pv, &v), E_INVALIDARG);

    typedef HRESULT (WINAPI *pDGCO)(REFCLSID, REFIID, void **);
    pDGCO fnDgco = (pDGCO)GetProcAddress(hPropsys, "DllGetClassObject");
    if (fnDgco) {
        void *out = NULL;
        CHECKHR(fnDgco((REFCLSID)g_noaccess, &IID_IClassFactory, &out), E_INVALIDARG);
    }
}

/* ================================================================== H12S-3/5/7/9/11/12: shell_ext */

typedef struct MockFT {
    const void *const *lpVtbl;
    LONG refs;
} MockFT;
static HRESULT STDMETHODCALLTYPE ft_qi(void *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &MY_IID_IForegroundTransfer)) {
        *o = s; InterlockedIncrement(&((MockFT *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ft_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockFT *)s)->refs); }
static ULONG STDMETHODCALLTYPE ft_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockFT *)s)->refs); }
static HRESULT STDMETHODCALLTYPE ft_allow_av(void *s, void *r)
{
    (void)s; (void)r;
    trigger_guest_av();
    return S_OK;
}
static const void *const g_ft_vtbl[] = { (void *)ft_qi, (void *)ft_ar, (void *)ft_rel, (void *)ft_allow_av };

/* R1 finding #2 mocks for AccessibleObjectFromEvent */
typedef struct EvtChildAcc {
    const void *const *lpVtbl;
    LONG refs;
} EvtChildAcc;
static ULONG STDMETHODCALLTYPE eca_rel(void *s) { return (ULONG)InterlockedDecrement(&((EvtChildAcc *)s)->refs); }
/* Intentionally NULL AddRef (slot 1): AccDAWrapper must adopt caller's ref without calling AddRef or double-Releasing */
static const void *const g_eca_sparse_vtbl[3] = { NULL, NULL, (void *)eca_rel };

typedef struct EvtChildDisp {
    const void *const *lpVtbl;
    LONG refs;
    EvtChildAcc *ret_acc;
    int av_on_rel;
} EvtChildDisp;
static HRESULT STDMETHODCALLTYPE ecd_qi(void *s, REFIID r, void **o)
{
    EvtChildDisp *d = (EvtChildDisp *)s;
    if (IsEqualIID(r, &IID_IAccessible) && d->ret_acc) {
        InterlockedIncrement(&d->ret_acc->refs);
        *o = d->ret_acc;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ecd_ar(void *s) { return (ULONG)InterlockedIncrement(&((EvtChildDisp *)s)->refs); }
static ULONG STDMETHODCALLTYPE ecd_rel(void *s)
{
    EvtChildDisp *d = (EvtChildDisp *)s;
    ULONG n = (ULONG)InterlockedDecrement(&d->refs);
    if (d->av_on_rel) { d->av_on_rel = 0; trigger_guest_av(); }
    return n;
}
static const void *const g_ecd_vtbl[3] = { (void *)ecd_qi, (void *)ecd_ar, (void *)ecd_rel };

typedef struct EvtParentAcc {
    const void *const *lpVtbl;
    LONG refs;
    EvtChildDisp *child;
} EvtParentAcc;
static HRESULT STDMETHODCALLTYPE epa_qi(void *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_IAccessible)) {
        InterlockedIncrement(&((EvtParentAcc *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE epa_ar(void *s) { return (ULONG)InterlockedIncrement(&((EvtParentAcc *)s)->refs); }
static ULONG STDMETHODCALLTYPE epa_rel(void *s) { return (ULONG)InterlockedDecrement(&((EvtParentAcc *)s)->refs); }
static HRESULT STDMETHODCALLTYPE epa_get_child(void *s, VARIANT v, IDispatch **out)
{
    (void)v;
    EvtParentAcc *p = (EvtParentAcc *)s;
    InterlockedIncrement(&p->child->refs);
    *out = (IDispatch *)p->child;
    return S_OK;
}
static const void *const g_epa_vtbl[10] = {
    (void *)epa_qi, (void *)epa_ar, (void *)epa_rel,
    NULL, NULL, NULL, NULL, NULL, NULL, (void *)epa_get_child
};

typedef LRESULT (WINAPI *pLresEvt)(REFIID, WPARAM, IUnknown *);
static pLresEvt g_evt_lres;
static EvtParentAcc *g_evt_parent;

static LRESULT CALLBACK evt_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETOBJECT && (DWORD)lp == (DWORD)OBJID_CLIENT && g_evt_lres && g_evt_parent)
        return g_evt_lres(&IID_IAccessible, wp, (IUnknown *)g_evt_parent);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_shell_ext(int do_fifo)
{
    /* H12S-3: ReleaseStgMedium unprobed m & bogus pUnkForRelease */
    ReleaseStgMedium((STGMEDIUM *)g_noaccess);
    STGMEDIUM sm;
    memset(&sm, 0, sizeof(sm));
    sm.tymed = TYMED_ISTREAM;
    sm.pUnkForRelease = (IUnknown *)g_noaccess;
    ReleaseStgMedium(&sm);
    CHECK(sm.tymed == 0 && sm.pUnkForRelease == NULL);

    /* H12S-3: CoAllowSetForegroundWindow bogus unk + SEH AppCall unwind */
    CHECKHR(CoAllowSetForegroundWindow((IUnknown *)g_noaccess, NULL), E_INVALIDARG);
    MockFT mft = { g_ft_vtbl, 1 };
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        CoAllowSetForegroundWindow((IUnknown *)&mft, NULL);
        g_veh_armed = 0;
        CHECK(0 && "expected guest AV from AllowForegroundTransfer");
    } else {
        /* UnwindUndo must have released mft back to refs == 1 */
        CHECK(mft.refs == 1);
    }

    /* H12S-3 + H12S-11: oleacc exports probes & bogus COM */
    HMODULE hAcc = LoadLibraryA("oleacc.dll");
    CHECK(hAcc != NULL);
    if (hAcc) {
        typedef void (WINAPI *pVer)(DWORD *, DWORD *);
        typedef UINT (WINAPI *pRoleA)(DWORD, LPSTR, UINT);
        typedef UINT (WINAPI *pRoleW)(DWORD, LPWSTR, UINT);
        typedef UINT (WINAPI *pStateA)(DWORD, LPSTR, UINT);
        typedef UINT (WINAPI *pStateW)(DWORD, LPWSTR, UINT);
        typedef LRESULT (WINAPI *pLres)(REFIID, WPARAM, IUnknown *);
        typedef HRESULT (WINAPI *pObjLres)(LRESULT, REFIID, WPARAM, void **);
        typedef HRESULT (WINAPI *pAccCh)(IAccessible *, LONG, LONG, VARIANT *, LONG *);
        typedef HRESULT (WINAPI *pWinAcc)(IAccessible *, HWND *);

        pVer fnVer = (pVer)GetProcAddress(hAcc, "GetOleaccVersionInfo");
        pRoleA fnRA = (pRoleA)GetProcAddress(hAcc, "GetRoleTextA");
        pRoleW fnRW = (pRoleW)GetProcAddress(hAcc, "GetRoleTextW");
        pStateA fnSA = (pStateA)GetProcAddress(hAcc, "GetStateTextA");
        pStateW fnSW = (pStateW)GetProcAddress(hAcc, "GetStateTextW");
        pLres fnLres = (pLres)GetProcAddress(hAcc, "LresultFromObject");
        pObjLres fnObj = (pObjLres)GetProcAddress(hAcc, "ObjectFromLresult");
        pAccCh fnCh = (pAccCh)GetProcAddress(hAcc, "AccessibleChildren");
        pWinAcc fnWin = (pWinAcc)GetProcAddress(hAcc, "WindowFromAccessibleObject");

        if (fnVer) fnVer((DWORD *)g_noaccess, (DWORD *)g_noaccess);
        if (fnRA) CHECK(fnRA(999, (LPSTR)g_noaccess, 10) == 0);
        if (fnRW) CHECK(fnRW(999, (LPWSTR)g_noaccess, 10) == 0);
        if (fnSA) CHECK(fnSA(0x80000000u, (LPSTR)g_noaccess, 10) == 0);
        if (fnSW) CHECK(fnSW(0x80000000u, (LPWSTR)g_noaccess, 10) == 0);

        /* Bad vtable code pointer in LresultFromObject */
        const void *bad_vt[3] = { g_noaccess, g_noaccess, g_noaccess };
        struct { const void **lpVtbl; } bad_obj = { bad_vt };
        if (fnLres) CHECK(fnLres(&IID_IUnknown, 0, (IUnknown *)&bad_obj) == (LRESULT)E_INVALIDARG);

        VARIANT rv[1]; LONG got = 0; HWND hw = NULL;
        if (fnCh) {
            CHECKHR(fnCh((IAccessible *)g_noaccess, 0, 1, rv, &got), E_INVALIDARG);
            CHECKHR(fnCh((IAccessible *)&bad_obj, 0, 1, (VARIANT *)g_noaccess, &got), E_INVALIDARG);
        }
        if (fnWin) CHECKHR(fnWin((IAccessible *)g_noaccess, &hw), E_INVALIDARG);

        /* H12S-5: FIFO at lres-00012345.bin must NOT hang and must return E_FAIL */
        if (do_fifo && fnObj) {
            void *out = NULL;
            CHECKHR(fnObj(0x00012345, &IID_IUnknown, 0, &out), E_FAIL);
            CHECK(out == NULL);
        }

        /* R1 finding #2: AccessibleObjectFromEvent child_acc SEH leak & AccDAWrapper adopt-ref (no AddRef/double-Release) */
        typedef HRESULT (WINAPI *pAccFromEvt)(HWND, DWORD, DWORD, IAccessible **, VARIANT *);
        pAccFromEvt fnEvt = (pAccFromEvt)GetProcAddress(hAcc, "AccessibleObjectFromEvent");
        if (fnEvt && fnLres) {
            WNDCLASSW wc;
            memset(&wc, 0, sizeof(wc));
            wc.lpfnWndProc = evt_wndproc;
            wc.hInstance = GetModuleHandleW(NULL);
            wc.lpszClassName = L"TT_H12W1F_AccEvtCls";
            RegisterClassW(&wc);
            HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
            CHECK(hwnd != NULL);
            if (hwnd) {
                EvtChildAcc cacc = { g_eca_sparse_vtbl, 1 };
                EvtChildDisp cdisp = { g_ecd_vtbl, 1, &cacc, 0 };
                EvtParentAcc pacc = { g_epa_vtbl, 1, &cdisp };
                g_evt_lres = fnLres;
                g_evt_parent = &pacc;

                /* (a) Sparse child_acc (NULL slot 1 AddRef): AccDAWrapper adopts caller's ref; single Release returns refs to 1 */
                IAccessible *out_acc = NULL;
                VARIANT vch; VariantInit(&vch);
                CHECKHR(fnEvt(hwnd, (DWORD)OBJID_CLIENT, 1, &out_acc, &vch), S_OK);
                CHECK(out_acc != NULL);
                CHECK(cacc.refs == 2);
                if (out_acc) IAccessible_Release(out_acc);
                CHECK(cacc.refs == 1);

                /* (b) SEH unwind in child->Release() after child->QI succeeded must NOT leak child_acc */
                cdisp.av_on_rel = 1;
                out_acc = NULL;
                VariantInit(&vch);
                if (setjmp(g_veh_jb) == 0) {
                    g_veh_armed = 1;
                    fnEvt(hwnd, (DWORD)OBJID_CLIENT, 1, &out_acc, &vch);
                    g_veh_armed = 0;
                    CHECK(0 && "expected guest AV from child->Release()");
                } else {
                    CHECK(cacc.refs == 1);
                    CHECK(cdisp.refs == 1);
                }

                g_evt_parent = NULL;
                DestroyWindow(hwnd);
            }
        }
        FreeLibrary(hAcc);
    }

    /* H12S-9 + H12S-11: VirtualDesktopManager probes */
    typedef struct IVDM_t {
        struct {
            HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
            ULONG (STDMETHODCALLTYPE *AR)(void *);
            ULONG (STDMETHODCALLTYPE *Rel)(void *);
            HRESULT (STDMETHODCALLTYPE *IsOn)(void *, HWND, BOOL *);
            HRESULT (STDMETHODCALLTYPE *GetId)(void *, HWND, GUID *);
            HRESULT (STDMETHODCALLTYPE *Move)(void *, HWND, REFGUID);
        } *lpVtbl;
    } IVDM_t;
    IVDM_t *vdm = NULL;
    CHECKHR(CoCreateInstance(&MY_CLSID_VirtualDesktopMgr, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IVirtualDesktopMgr, (void **)&vdm), S_OK);
    if (vdm) {
        CHECKHR(vdm->lpVtbl->IsOn(vdm, NULL, (BOOL *)g_noaccess), E_POINTER);
        CHECKHR(vdm->lpVtbl->GetId(vdm, NULL, (GUID *)g_noaccess), E_POINTER);
        CHECKHR(vdm->lpVtbl->Move(vdm, NULL, (REFGUID)g_noaccess), E_INVALIDARG);
        vdm->lpVtbl->Rel(vdm);
    }

    /* H12S-7: AppUserModelID + PifMgr off-lock round-trip & bad ptrs */
    HMODULE hShell = GetModuleHandleA("shell32.dll");
    if (!hShell) hShell = LoadLibraryA("shell32.dll");
    if (hShell) {
        typedef HRESULT (WINAPI *pSetAppId)(PCWSTR);
        typedef HRESULT (WINAPI *pGetAppId)(PWSTR *);
        typedef HANDLE (WINAPI *pPifOpen)(LPCWSTR, LPCWSTR, UINT, UINT);
        typedef int (WINAPI *pPifGet)(HANDLE, LPCSTR, void *, int, UINT);
        typedef int (WINAPI *pPifSet)(HANDLE, LPCSTR, const void *, int, UINT);
        typedef HANDLE (WINAPI *pPifClose)(HANDLE, UINT);
        pSetAppId fnSetA = (pSetAppId)GetProcAddress(hShell, "SetCurrentProcessExplicitAppUserModelID");
        pGetAppId fnGetA = (pGetAppId)GetProcAddress(hShell, "GetCurrentProcessExplicitAppUserModelID");
        if (fnSetA && fnGetA) {
            CHECKHR(fnSetA(L"Titania.H12W1F.Test"), S_OK);
            PWSTR id = NULL;
            CHECKHR(fnGetA(&id), S_OK);
            CHECK(id && wcscmp(id, L"Titania.H12W1F.Test") == 0);
            CoTaskMemFree(id);
            CHECKHR(fnGetA((PWSTR *)g_noaccess), E_INVALIDARG);
        }
        pPifOpen fnPO = (pPifOpen)GetProcAddress(hShell, "PifMgr_OpenProperties");
        pPifGet fnPG = (pPifGet)GetProcAddress(hShell, "PifMgr_GetProperties");
        pPifSet fnPS = (pPifSet)GetProcAddress(hShell, "PifMgr_SetProperties");
        pPifClose fnPC = (pPifClose)GetProcAddress(hShell, "PifMgr_CloseProperties");
        if (fnPO && fnPG && fnPS && fnPC) {
            HANDLE hp = fnPO(L"test.exe", NULL, 0, 0);
            CHECK(hp != NULL);
            if (hp) {
                char data[8] = "ABCDEFG";
                CHECK(fnPS(hp, "GRP", data, 8, 0) == 8);
                CHECK(fnPG(hp, "GRP", (void *)g_noaccess, 8, 0) == 0);
                char out[8] = {0};
                CHECK(fnPG(hp, "GRP", out, 8, 0) == 8 && memcmp(out, data, 8) == 0);
                fnPC(hp, 0);
            }
        }
    }
}

/* ================================================================== H12S-3/7/11: windows.storage */

/* Sparse IShellItemArray mock: ONLY slot 7 (GetCount) populated! */
static HRESULT STDMETHODCALLTYPE sparse_sia_getcount(void *s, DWORD *c) { (void)s; *c = 1; return S_OK; }
static const void *const g_sparse_sia_vtbl[8] = { NULL, NULL, NULL, NULL, NULL, NULL, NULL, (void *)sparse_sia_getcount };

/* Sparse IPropertyStore mock: ONLY slot 6 (SetValue) populated! */
static int g_sparse_ps_set_calls;
static HRESULT STDMETHODCALLTYPE sparse_ps_setval(void *s, const PROPERTYKEY *k, const void *pv)
{
    (void)s; (void)k; (void)pv;
    g_sparse_ps_set_calls++;
    return S_OK;
}
static const void *const g_sparse_ps_vtbl[7] = { NULL, NULL, NULL, NULL, NULL, NULL, (void *)sparse_ps_setval };

/* Mock IShellItem returning unmapped pszPath from GetDisplayName (slot 5) */
static HRESULT STDMETHODCALLTYPE bad_si_getname(void *s, DWORD sigdn, WCHAR **out)
{
    (void)s; (void)sigdn;
    *out = (WCHAR *)g_noaccess;
    return S_OK;
}
static const void *const g_bad_si_vtbl[6] = { NULL, NULL, NULL, NULL, NULL, (void *)bad_si_getname };

/* Mock IShellLinkW filling all 1024 WCHARs WITHOUT NUL terminator! */
typedef struct NoNulLink {
    const void *const *lpVtbl;
    LONG refs;
} NoNulLink;
static HRESULT STDMETHODCALLTYPE nnl_qi(void *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &MY_IID_IShellLinkW)) {
        *o = s; InterlockedIncrement(&((NoNulLink *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE nnl_ar(void *s) { return (ULONG)InterlockedIncrement(&((NoNulLink *)s)->refs); }
static ULONG STDMETHODCALLTYPE nnl_rel(void *s) { return (ULONG)InterlockedDecrement(&((NoNulLink *)s)->refs); }
static HRESULT STDMETHODCALLTYPE nnl_getpath(void *s, WCHAR *buf, int cch, void *fd, DWORD fl)
{
    (void)s; (void)fd; (void)fl;
    for (int i = 0; i < cch; i++) buf[i] = L'A';
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE nnl_getargs(void *s, WCHAR *buf, int cch)
{
    (void)s;
    for (int i = 0; i < cch; i++) buf[i] = L'B';
    return S_OK;
}
static const void *const g_nnl_vtbl[11] = {
    (void *)nnl_qi, (void *)nnl_ar, (void *)nnl_rel,
    (void *)nnl_getpath, NULL, NULL, NULL, NULL, NULL, NULL, (void *)nnl_getargs
};

static void test_windows_storage(void)
{
    HMODULE hWs = LoadLibraryA("windows.storage.dll");
    CHECK(hWs != NULL);
    if (!hWs) return;

    typedef HRESULT (WINAPI *pArrFromOA)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *pEnumFromIdl)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *pShFromSt)(IUnknown *, REFIID, void **);
    typedef HRESULT (WINAPI *pValSt)(IUnknown *, LPCWSTR, REFIID, void **);
    typedef HRESULT (WINAPI *pBroker)(LPCWSTR, IUnknown *, REFIID, void **);
    typedef HRESULT (WINAPI *pFillNull)(void *, const PROPERTYKEY *, UINT);
    typedef DWORD   (WINAPI *pSelState)(void *);
    typedef HRESULT (WINAPI *pMakeDest)(IUnknown *, IUnknown *, LPCWSTR, REFIID, void **);
    typedef HRESULT (WINAPI *pAddFreq)(void *, DWORD);
    typedef HRESULT (WINAPI *pTaskAdd)(void *, LPCWSTR, REFIID, void **);
    typedef HRESULT (WINAPI *pSerLink)(IUnknown *, WCHAR **);

    pArrFromOA fnArr = (pArrFromOA)GetProcAddress(hWs, "CreateItemArrayFromObjectArray");
    pEnumFromIdl fnEnum = (pEnumFromIdl)GetProcAddress(hWs, "EnumShellItemsFromEnumFullIdList");
    pShFromSt fnShSt = (pShFromSt)GetProcAddress(hWs, "STORAGE_GetShellItemFromStorageItem");
    pValSt fnVal = (pValSt)GetProcAddress(hWs, "CStorageItem_GetValidatedStorageItemObject");
    pBroker fnBrk = (pBroker)GetProcAddress(hWs, "BrokerAppSiloShellItemsForApplicationUserModelId");
    pFillNull fnFill = (pFillNull)GetProcAddress(hWs, "STORAGE_FillResultWithNullForKeys");
    pSelState fnSel = (pSelState)GetProcAddress(hWs, "GetSelectionStateFromItemArray");
    pMakeDest fnDest = (pMakeDest)GetProcAddress(hWs, "STORAGE_MakeDestinationItem");
    pAddFreq fnFreq = (pAddFreq)GetProcAddress(hWs, "STORAGE_AddNewFolderToFrequentPlaces");
    pTaskAdd fnTask = (pTaskAdd)GetProcAddress(hWs, "CTaskAddDoc_Create");
    pSerLink fnSerL = (pSerLink)GetProcAddress(hWs, "SerializeLinkToText");

    /* Object with readable pointer, but bogus vtable pointer -> old 1-ptr tt_mem_readable passed and crashed! */
    struct { const void *lpVtbl; } bad_com = { g_noaccess };
    void *out = NULL;
    PROPERTYKEY pk = { { 1, 2, 3, {0} }, 4 };

    if (fnArr)  CHECKHR(fnArr(&bad_com, &IID_IUnknown, &out), E_INVALIDARG);
    if (fnEnum) CHECKHR(fnEnum(&bad_com, &IID_IUnknown, &out), E_INVALIDARG);
    if (fnShSt) CHECKHR(fnShSt((IUnknown *)&bad_com, &IID_IUnknown, &out), E_INVALIDARG);
    if (fnVal)  CHECKHR(fnVal((IUnknown *)&bad_com, L"x", &IID_IUnknown, &out), E_INVALIDARG);
    if (fnBrk)  CHECKHR(fnBrk(L"app", (IUnknown *)&bad_com, &IID_IUnknown, &out), E_INVALIDARG);
    if (fnFill) CHECKHR(fnFill(&bad_com, &pk, 1), E_INVALIDARG);
    if (fnSel)  CHECK(fnSel(&bad_com) == 0u);
    if (fnDest) CHECKHR(fnDest((IUnknown *)&bad_com, NULL, NULL, &IID_IUnknown, &out), E_INVALIDARG);
    if (fnFreq) CHECKHR(fnFreq(&bad_com, 0), E_INVALIDARG);
    if (fnTask) CHECKHR(fnTask(&bad_com, NULL, &IID_IUnknown, &out), E_INVALIDARG);
    WCHAR *txt = NULL;
    if (fnSerL) CHECKHR(fnSerL((IUnknown *)&bad_com, &txt), E_INVALIDARG);

    /* Sparse-mock parity: only called slots populated */
    struct { const void *const *lpVtbl; } sp_sia = { g_sparse_sia_vtbl };
    if (fnSel) CHECK(fnSel(&sp_sia) == 4u);

    struct { const void *const *lpVtbl; } sp_ps = { g_sparse_ps_vtbl };
    g_sparse_ps_set_calls = 0;
    if (fnFill) {
        CHECKHR(fnFill(&sp_ps, &pk, 1), S_OK);
        CHECK(g_sparse_ps_set_calls == 1);
    }

    /* H12S-7 / H12S-11: unmapped pszPath returned from GetDisplayName must NOT crash */
    struct { const void *const *lpVtbl; } bad_si = { g_bad_si_vtbl };
    if (fnFreq) CHECKHR(fnFreq(&bad_si, 0), S_OK);
    if (fnTask) {
        CHECKHR(fnTask(&bad_si, NULL, &IID_IUnknown, &out), S_OK);
        if (out) { IUnknown_Release((IUnknown *)out); out = NULL; }
    }

    /* H12S-11: SerializeLinkToText must force trailing NUL when guest fills all 1024 WCHARs */
    if (fnSerL) {
        NoNulLink nnl = { g_nnl_vtbl, 1 };
        txt = NULL;
        CHECKHR(fnSerL((IUnknown *)&nnl, &txt), S_OK);
        CHECK(txt != NULL);
        if (txt) {
            /* "LNK1|" (5) + 1023 'A' + "|" (1) + 1023 'B' = 2052 */
            size_t len = wcslen(txt);
            CHECK(len == 2052);
            CHECK(wcsncmp(txt, L"LNK1|AAA", 8) == 0);
            CHECK(txt[5 + 1023] == L'|');
            CHECK(txt[2051] == L'B');
            CoTaskMemFree(txt);
        }
        CHECK(nnl.refs == 1);
    }

    FreeLibrary(hWs);
}

int main(int argc, char **argv)
{
    int do_fifo = (argc > 1 && strcmp(argv[1], "--fifo") == 0);
    g_noaccess = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL);
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);

    CHECKHR(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED), S_OK);

    HMODULE hPropsys = LoadLibraryA("propsys.dll");
    CHECK(hPropsys != NULL);
    if (hPropsys) {
        test_h12s_10_propstorage(hPropsys);
        test_propsys_probes_caps(hPropsys);
        FreeLibrary(hPropsys);
    }
    test_h12s_2_self_pin();
    test_shell_ext(do_fifo);
    test_windows_storage();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (fails) {
        printf("TEST_H12_W1F_SHELL_PROP_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H12_W1F_SHELL_PROP_1440 OK\n");
    return 0;
}

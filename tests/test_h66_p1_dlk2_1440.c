/*
 * Regression test for Hunt 66 P1 H66-DLK-04:
 *   Chained-SEH destroy(void*) across all 5 files (22 COM classes):
 *     1. src/ieframe_webbrowser.cpp: WebBrowserImpl (ole_advises_, event_sinks_, site_)
 *     2. src/p2_web_mshtml_classes.cpp: HtmlDocumentObj (prop_sinks_, site_, client_site_),
 *        PropertyPageObj (page_site_, objects_), ProtocolObj (filter_sink_)
 *     3. src/shcore_ext.cpp: RandomAccessStreamObj, PositionedInputStream,
 *        PositionedOutputStream, CompletedBufOp, CompletedU32Op, CompletedBoolOp
 *     4. src/urlmon.cpp: SecurityManager (site_), BindStatusCallbackHolder (sp_, cb_)
 *     5. src/dshow_classes.cpp: SeekingPassThruImpl (pin_), MediaDetImpl (filter_),
 *        WindowsMediaPlayerImpl (client_site_, advises_, cps_[].sinks_)
 *
 * Verifies that when an earlier guest COM Release() unwinds via SEH/longjmp during
 * final COM object destruction, chained-SEH UnwindUndo retry still releases EVERY
 * remaining guest COM reference without leaking.
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define EXC_H66_SEH 0xE0660004u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h66_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H66_SEH) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ---- Common GUIDs ---- */
static const GUID kIID_IUnknown               = { 0x00000000,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IDispatch              = { 0x00020400,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IOleObject             = { 0x00000112,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IOleClientSite         = { 0x00000118,0x0000,0x0000,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IObjectWithSite        = { 0xFC4801A3,0x2BA9,0x11CF,{0xA2,0x29,0x00,0xAA,0x00,0x3D,0x73,0x52} };
static const GUID kIID_IConnPtContainer       = { 0xB196B284,0xBAB4,0x101A,{0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07} };
static const GUID kIID_IPropertyNotifySink    = { 0x9BFBBC02,0xEFF1,0x101A,{0x84,0xED,0x00,0xAA,0x00,0x34,0x1D,0x07} };
static const GUID kIID_IPropertyPage          = { 0xB196B28D,0xBAB4,0x101A,{0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07} };
static const GUID kIID_IServiceProvider       = { 0x6D5140C1,0x7436,0x11CE,{0x80,0x34,0x00,0xAA,0x00,0x60,0x09,0xFA} };
static const GUID kIID_IBindStatusCallback    = { 0x79EAC9C1,0xBAF9,0x11CE,{0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B} };
static const GUID kIID_IInternetProtocolRoot  = { 0x79EAC9E3,0xBAF9,0x11CE,{0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B} };
static const GUID kIID_IInternetProtocolSink  = { 0x79EAC9E5,0xBAF9,0x11CE,{0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B} };
static const GUID kIID_IInternetSecMgr        = { 0x79EAC9EE,0xBAF9,0x11CE,{0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B} };
static const GUID kCLSID_WebBrowser           = { 0x8856F961,0x340A,0x11D0,{0xA9,0x6B,0x00,0xC0,0x4F,0xD7,0x05,0xA2} };
static const GUID kDIID_DWebBrowserEvents2    = { 0x34A715A0,0x6587,0x11D0,{0x92,0x4A,0x00,0x20,0xAF,0xC7,0xAC,0x4D} };
static const GUID kCLSID_HTMLDocument         = { 0x25336920,0x03F9,0x11CF,{0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13} };
static const GUID kCLSID_DeCompMimeFilter     = { 0x8F6B0360,0xB80D,0x11D0,{0xA9,0xB3,0x00,0x60,0x97,0x94,0x23,0x11} };
static const GUID kCLSID_CAnchorBrowsePP      = { 0x3050F3BB,0x98B5,0x11CF,{0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B} };
static const GUID kIID_IBuffer                = { 0x905A0FE0,0xBC53,0x11DF,{0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA} };
static const GUID kIID_IBufferByteAccess      = { 0x905A0FEF,0xBC53,0x11DF,{0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA} };
static const GUID kIID_IRandomAccessStream    = { 0x905A0FE1,0xBC53,0x11DF,{0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA} };
static const GUID kCLSID_SeekingPassThru      = { 0x060AF76C,0x68DD,0x11D0,{0x8F,0xC1,0x00,0xC0,0x4F,0xD9,0x18,0x9D} };
static const GUID kIID_ISeekingPassThru       = { 0x36B73883,0xC2C8,0x11CF,{0x8B,0x46,0x00,0x80,0x5F,0x6C,0xEF,0x60} };
static const GUID kCLSID_MediaDet             = { 0x65BD0711,0x24D2,0x4FF7,{0x93,0x24,0xED,0x2E,0x5D,0x3A,0xBA,0xFA} };
static const GUID kIID_IMediaDet              = { 0x65BD0710,0x24D2,0x4FF7,{0x93,0x24,0xED,0x2E,0x5D,0x3A,0xBA,0xFA} };
static const GUID kIID_IBaseFilter            = { 0x56A86895,0x0AD4,0x11CE,{0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70} };
static const GUID kCLSID_WindowsMediaPlayer   = { 0x6BF52A52,0x394A,0x11D3,{0xB1,0x53,0x00,0xC0,0x4F,0x79,0xFA,0xA6} };
static const GUID kIID_IWMPEvents             = { 0x19A6627B,0xDA9E,0x47C1,{0xBB,0x23,0x00,0xB5,0xE6,0x68,0x23,0x6A} };

/* ---- Generic guest COM object with exact stdcall stubs ---- */
typedef struct DummyObj DummyObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DummyObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DummyObj *);
    ULONG   (WINAPI *Release)(DummyObj *);
    HRESULT (WINAPI *Slot3)(DummyObj *, void *, int); /* Invoke / SaveObject */
    HRESULT (WINAPI *Slot4)(DummyObj *, void **);     /* GetContainer */
    HRESULT (WINAPI *Slot5)(DummyObj *);
    HRESULT (WINAPI *Slot6)(DummyObj *);
    HRESULT (WINAPI *Slot7)(DummyObj *);
    HRESULT (WINAPI *Slot8)(DummyObj *);
    HRESULT (WINAPI *Slot9)(DummyObj *);
    HRESULT (WINAPI *Slot10)(DummyObj *, void **);    /* IBaseFilter::EnumPins */
    HRESULT (WINAPI *Slot11)(DummyObj *);
    HRESULT (WINAPI *Slot12)(DummyObj *);
    HRESULT (WINAPI *Slot13)(DummyObj *);
} DummyVtbl;

struct DummyObj {
    const DummyVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    int throw_on_release;
    const GUID *accept_iid;
    const GUID *alt_iid;
    DummyObj *alt_obj;
};

static HRESULT WINAPI dummy_qi(DummyObj *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0 ||
        (self->accept_iid && memcmp(riid, self->accept_iid, sizeof(GUID)) == 0)) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    if (self->alt_iid && self->alt_obj && memcmp(riid, self->alt_iid, sizeof(GUID)) == 0) {
        self->alt_obj->lpVtbl->AddRef(self->alt_obj);
        *out = self->alt_obj;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(DummyObj *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI dummy_release(DummyObj *self)
{
    InterlockedIncrement(&self->release_calls);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->throw_on_release) {
        self->throw_on_release = 0;
        RaiseException(EXC_H66_SEH, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI dummy_slot3_invoke(DummyObj *self, void *a, int b) { (void)self; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dummy_slot4_out(DummyObj *self, void **out) { (void)self; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dummy_slot_ni(DummyObj *self) { (void)self; return E_NOTIMPL; }

static const DummyVtbl g_dummy_vtbl = {
    dummy_qi, dummy_addref, dummy_release,
    dummy_slot3_invoke, dummy_slot4_out, dummy_slot_ni, dummy_slot_ni,
    dummy_slot_ni, dummy_slot_ni, dummy_slot_ni, dummy_slot4_out,
    dummy_slot_ni, dummy_slot_ni, dummy_slot_ni
};

/* Minimal guest IBaseFilter with exact stdcall arities for MediaDetImpl::put_Filter */
typedef struct GuestFilter GuestFilter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(GuestFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(GuestFilter *);
    ULONG   (WINAPI *Release)(GuestFilter *);
    HRESULT (WINAPI *GetClassID)(GuestFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(GuestFilter *);
    HRESULT (WINAPI *Pause)(GuestFilter *);
    HRESULT (WINAPI *Run)(GuestFilter *, int64_t);
    HRESULT (WINAPI *GetState)(GuestFilter *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(GuestFilter *, IUnknown *);
    HRESULT (WINAPI *GetSyncSource)(GuestFilter *, IUnknown **);
    HRESULT (WINAPI *EnumPins)(GuestFilter *, void **);
    HRESULT (WINAPI *FindPin)(GuestFilter *, LPCWSTR, void **);
    HRESULT (WINAPI *QueryFilterInfo)(GuestFilter *, void *);
    HRESULT (WINAPI *JoinFilterGraph)(GuestFilter *, IUnknown *, LPCWSTR);
    HRESULT (WINAPI *QueryVendorInfo)(GuestFilter *, LPWSTR *);
} GuestFilterVtbl;
struct GuestFilter {
    const GuestFilterVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    int throw_on_release;
};
static HRESULT WINAPI gf_qi(GuestFilter *f, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (memcmp(r, &kIID_IUnknown, sizeof(GUID)) == 0 || memcmp(r, &kIID_IBaseFilter, sizeof(GUID)) == 0) {
        f->lpVtbl->AddRef(f); *o = f; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI gf_addref(GuestFilter *f) { return (ULONG)InterlockedIncrement(&f->refs); }
static ULONG WINAPI gf_release(GuestFilter *f)
{
    InterlockedIncrement(&f->release_calls);
    LONG r = InterlockedDecrement(&f->refs);
    if (f->throw_on_release) {
        f->throw_on_release = 0;
        RaiseException(EXC_H66_SEH, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI gf_getclsid(GuestFilter *f, CLSID *c) { (void)f; if (c) memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI gf_stop(GuestFilter *f) { (void)f; return S_OK; }
static HRESULT WINAPI gf_run(GuestFilter *f, int64_t t) { (void)f; (void)t; return S_OK; }
static HRESULT WINAPI gf_getstate(GuestFilter *f, DWORD ms, DWORD *st) { (void)f; (void)ms; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI gf_setsync(GuestFilter *f, IUnknown *c) { (void)f; (void)c; return S_OK; }
static HRESULT WINAPI gf_getsync(GuestFilter *f, IUnknown **c) { (void)f; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI gf_enumpins(GuestFilter *f, void **e) { (void)f; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gf_findpin(GuestFilter *f, LPCWSTR id, void **p) { (void)f; (void)id; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gf_qfi(GuestFilter *f, void *info) { (void)f; (void)info; return E_NOTIMPL; }
static HRESULT WINAPI gf_join(GuestFilter *f, IUnknown *g, LPCWSTR n) { (void)f; (void)g; (void)n; return S_OK; }
static HRESULT WINAPI gf_qvi(GuestFilter *f, LPWSTR *v) { (void)f; if (v) *v = NULL; return E_NOTIMPL; }
static const GuestFilterVtbl g_gf_vtbl = {
    gf_qi, gf_addref, gf_release, gf_getclsid, gf_stop, gf_stop, gf_run,
    gf_getstate, gf_setsync, gf_getsync, gf_enumpins, gf_findpin, gf_qfi, gf_join, gf_qvi
};

static void dummy_init(DummyObj *o, int throw_on_rel, const GUID *iid)
{
    memset(o, 0, sizeof(*o));
    o->lpVtbl = &g_dummy_vtbl;
    o->refs = 1;
    o->throw_on_release = throw_on_rel;
    o->accept_iid = iid;
}

/* ---- Minimal C COM interface definitions ---- */
typedef struct IObjWithSite_t IObjWithSite_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IObjWithSite_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IObjWithSite_t *);
    ULONG   (WINAPI *Release)(IObjWithSite_t *);
    HRESULT (WINAPI *SetSite)(IObjWithSite_t *, IUnknown *);
    HRESULT (WINAPI *GetSite)(IObjWithSite_t *, REFIID, void **);
} IObjWithSiteVtbl_t;
struct IObjWithSite_t { const IObjWithSiteVtbl_t *lpVtbl; };

typedef struct IOleObj_t IOleObj_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOleObj_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOleObj_t *);
    ULONG   (WINAPI *Release)(IOleObj_t *);
    HRESULT (WINAPI *SetClientSite)(IOleObj_t *, IUnknown *);
    HRESULT (WINAPI *GetClientSite)(IOleObj_t *, IUnknown **);
    HRESULT (WINAPI *SetHostNames)(IOleObj_t *, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *Close)(IOleObj_t *, DWORD);
    HRESULT (WINAPI *SetMoniker)(IOleObj_t *, DWORD, IUnknown *);
    HRESULT (WINAPI *GetMoniker)(IOleObj_t *, DWORD, DWORD, IUnknown **);
    HRESULT (WINAPI *InitFromData)(IOleObj_t *, IUnknown *, BOOL, DWORD);
    HRESULT (WINAPI *GetClipboardData)(IOleObj_t *, DWORD, IUnknown **);
    HRESULT (WINAPI *DoVerb)(IOleObj_t *, LONG, void *, IUnknown *, LONG, HWND, const RECT *);
    HRESULT (WINAPI *EnumVerbs)(IOleObj_t *, IUnknown **);
    HRESULT (WINAPI *Update)(IOleObj_t *);
    HRESULT (WINAPI *IsUpToDate)(IOleObj_t *);
    HRESULT (WINAPI *GetUserClassID)(IOleObj_t *, CLSID *);
    HRESULT (WINAPI *GetUserType)(IOleObj_t *, DWORD, LPOLESTR *);
    HRESULT (WINAPI *SetExtent)(IOleObj_t *, DWORD, SIZE *);
    HRESULT (WINAPI *GetExtent)(IOleObj_t *, DWORD, SIZE *);
    HRESULT (WINAPI *Advise)(IOleObj_t *, IUnknown *, DWORD *);
} IOleObjVtbl_t;
struct IOleObj_t { const IOleObjVtbl_t *lpVtbl; };

typedef struct IConnPt_t IConnPt_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IConnPt_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IConnPt_t *);
    ULONG   (WINAPI *Release)(IConnPt_t *);
    HRESULT (WINAPI *GetConnectionInterface)(IConnPt_t *, IID *);
    HRESULT (WINAPI *GetConnectionPointContainer)(IConnPt_t *, void **);
    HRESULT (WINAPI *Advise)(IConnPt_t *, IUnknown *, DWORD *);
    HRESULT (WINAPI *Unadvise)(IConnPt_t *, DWORD);
} IConnPtVtbl_t;
struct IConnPt_t { const IConnPtVtbl_t *lpVtbl; };

typedef struct IConnPtCont_t IConnPtCont_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IConnPtCont_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IConnPtCont_t *);
    ULONG   (WINAPI *Release)(IConnPtCont_t *);
    HRESULT (WINAPI *EnumConnectionPoints)(IConnPtCont_t *, void **);
    HRESULT (WINAPI *FindConnectionPoint)(IConnPtCont_t *, REFIID, IConnPt_t **);
} IConnPtContVtbl_t;
struct IConnPtCont_t { const IConnPtContVtbl_t *lpVtbl; };

typedef struct IPropPage_t IPropPage_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPropPage_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPropPage_t *);
    ULONG   (WINAPI *Release)(IPropPage_t *);
    HRESULT (WINAPI *SetPageSite)(IPropPage_t *, IUnknown *);
    HRESULT (WINAPI *Activate)(IPropPage_t *, HWND, const RECT *, BOOL);
    HRESULT (WINAPI *Deactivate)(IPropPage_t *);
    HRESULT (WINAPI *GetPageInfo)(IPropPage_t *, void *);
    HRESULT (WINAPI *SetObjects)(IPropPage_t *, ULONG, IUnknown **);
} IPropPageVtbl_t;
struct IPropPage_t { const IPropPageVtbl_t *lpVtbl; };

typedef struct IProtoRoot_t IProtoRoot_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IProtoRoot_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IProtoRoot_t *);
    ULONG   (WINAPI *Release)(IProtoRoot_t *);
    HRESULT (WINAPI *Start)(IProtoRoot_t *, LPCWSTR, IUnknown *, IUnknown *, DWORD, ULONG_PTR);
} IProtoRootVtbl_t;
struct IProtoRoot_t { const IProtoRootVtbl_t *lpVtbl; };

typedef struct ISecMgr_t ISecMgr_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISecMgr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISecMgr_t *);
    ULONG   (WINAPI *Release)(ISecMgr_t *);
    HRESULT (WINAPI *SetSecuritySite)(ISecMgr_t *, IUnknown *);
} ISecMgrVtbl_t;
struct ISecMgr_t { const ISecMgrVtbl_t *lpVtbl; };

typedef struct ISeekPT_t ISeekPT_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISeekPT_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISeekPT_t *);
    ULONG   (WINAPI *Release)(ISeekPT_t *);
    HRESULT (WINAPI *Init)(ISeekPT_t *, BOOL, IUnknown *);
} ISeekPTVtbl_t;
struct ISeekPT_t { const ISeekPTVtbl_t *lpVtbl; };

typedef struct IMediaDet_t IMediaDet_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaDet_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMediaDet_t *);
    ULONG   (WINAPI *Release)(IMediaDet_t *);
    HRESULT (WINAPI *get_Filter)(IMediaDet_t *, IUnknown **);
    HRESULT (WINAPI *put_Filter)(IMediaDet_t *, IUnknown *);
} IMediaDetVtbl_t;
struct IMediaDet_t { const IMediaDetVtbl_t *lpVtbl; };

/* ---- WinRT shcore interfaces + dummy IStream / IBuffer ---- */
typedef struct IAsyncBool_t IAsyncBool_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAsyncBool_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAsyncBool_t *);
    ULONG   (WINAPI *Release)(IAsyncBool_t *);
    HRESULT (WINAPI *GetIids)(IAsyncBool_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IAsyncBool_t *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IAsyncBool_t *, int *);
    HRESULT (WINAPI *put_Completed)(IAsyncBool_t *, IUnknown *);
} IAsyncBoolVtbl_t;
struct IAsyncBool_t { const IAsyncBoolVtbl_t *lpVtbl; };

typedef struct IAsyncProg_t IAsyncProg_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAsyncProg_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAsyncProg_t *);
    ULONG   (WINAPI *Release)(IAsyncProg_t *);
    HRESULT (WINAPI *GetIids)(IAsyncProg_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IAsyncProg_t *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IAsyncProg_t *, int *);
    HRESULT (WINAPI *put_Progress)(IAsyncProg_t *, IUnknown *);
    HRESULT (WINAPI *get_Progress)(IAsyncProg_t *, IUnknown **);
    HRESULT (WINAPI *put_Completed)(IAsyncProg_t *, IUnknown *);
} IAsyncProgVtbl_t;
struct IAsyncProg_t { const IAsyncProgVtbl_t *lpVtbl; };

typedef struct IInStm_t IInStm_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IInStm_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IInStm_t *);
    ULONG   (WINAPI *Release)(IInStm_t *);
    HRESULT (WINAPI *GetIids)(IInStm_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IInStm_t *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IInStm_t *, int *);
    HRESULT (WINAPI *ReadAsync)(IInStm_t *, IUnknown *, uint32_t, uint32_t, IAsyncProg_t **);
} IInStmVtbl_t;
struct IInStm_t { const IInStmVtbl_t *lpVtbl; };

typedef struct IOutStm_t IOutStm_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOutStm_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOutStm_t *);
    ULONG   (WINAPI *Release)(IOutStm_t *);
    HRESULT (WINAPI *GetIids)(IOutStm_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IOutStm_t *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IOutStm_t *, int *);
    HRESULT (WINAPI *WriteAsync)(IOutStm_t *, IUnknown *, IAsyncProg_t **);
    HRESULT (WINAPI *FlushAsync)(IOutStm_t *, IAsyncBool_t **);
} IOutStmVtbl_t;
struct IOutStm_t { const IOutStmVtbl_t *lpVtbl; };

typedef struct IRas_t IRas_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRas_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRas_t *);
    ULONG   (WINAPI *Release)(IRas_t *);
    HRESULT (WINAPI *GetIids)(IRas_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IRas_t *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IRas_t *, int *);
    HRESULT (WINAPI *get_Size)(IRas_t *, uint64_t *);
    HRESULT (WINAPI *put_Size)(IRas_t *, uint64_t);
    HRESULT (WINAPI *GetInputStreamAt)(IRas_t *, uint64_t, IInStm_t **);
    HRESULT (WINAPI *GetOutputStreamAt)(IRas_t *, uint64_t, IOutStm_t **);
} IRasVtbl_t;
struct IRas_t { const IRasVtbl_t *lpVtbl; };

/* Guest IStream for shcore */
typedef struct GuestStream GuestStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(GuestStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(GuestStream *);
    ULONG   (WINAPI *Release)(GuestStream *);
    HRESULT (WINAPI *Read)(GuestStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(GuestStream *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(GuestStream *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(GuestStream *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(GuestStream *, IStream *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (WINAPI *Commit)(GuestStream *, DWORD);
    HRESULT (WINAPI *Revert)(GuestStream *);
    HRESULT (WINAPI *LockRegion)(GuestStream *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(GuestStream *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(GuestStream *, STATSTG *, DWORD);
    HRESULT (WINAPI *Clone)(GuestStream *, IStream **);
} GuestStreamVtbl;

struct GuestStream {
    const GuestStreamVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    int throw_on_release;
};

static HRESULT WINAPI gs_qi(GuestStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0) { s->lpVtbl->AddRef(s); *out = s; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI gs_addref(GuestStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI gs_release(GuestStream *s)
{
    InterlockedIncrement(&s->release_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_on_release) {
        s->throw_on_release = 0;
        RaiseException(EXC_H66_SEH, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI gs_read(GuestStream *s, void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; if (pcb) *pcb = 0; return S_OK; }
static HRESULT WINAPI gs_write(GuestStream *s, const void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; if (pcb) *pcb = cb; return S_OK; }
static HRESULT WINAPI gs_seek(GuestStream *s, LARGE_INTEGER move, DWORD orig, ULARGE_INTEGER *np) { (void)s; (void)orig; if (np) np->QuadPart = (ULONGLONG)move.QuadPart; return S_OK; }
static HRESULT WINAPI gs_setsize(GuestStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return S_OK; }
static HRESULT WINAPI gs_copyto(GuestStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI gs_commit(GuestStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI gs_revert(GuestStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI gs_lock(GuestStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI gs_stat(GuestStream *s, STATSTG *st, DWORD f)
{
    (void)s; (void)f;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->grfMode = 2; /* STGM_READWRITE */
    return S_OK;
}
static HRESULT WINAPI gs_clone(GuestStream *s, IStream **out) { (void)s; if (out) *out = NULL; return E_NOTIMPL; }
static const GuestStreamVtbl g_gs_vtbl = {
    gs_qi, gs_addref, gs_release, gs_read, gs_write, gs_seek, gs_setsize,
    gs_copyto, gs_commit, gs_revert, gs_lock, gs_lock, gs_stat, gs_clone
};

/* Guest IBuffer + IBufferByteAccess for shcore ReadAsync / WriteAsync */
typedef struct GuestBuf GuestBuf;
typedef struct GuestBufBA GuestBufBA;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(GuestBufBA *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(GuestBufBA *);
    ULONG   (WINAPI *Release)(GuestBufBA *);
    HRESULT (WINAPI *Buffer)(GuestBufBA *, BYTE **);
} GuestBufBAVtbl;
struct GuestBufBA { const GuestBufBAVtbl *lpVtbl; GuestBuf *parent; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(GuestBuf *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(GuestBuf *);
    ULONG   (WINAPI *Release)(GuestBuf *);
    HRESULT (WINAPI *GetIids)(GuestBuf *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(GuestBuf *, void **);
    HRESULT (WINAPI *GetTrustLevel)(GuestBuf *, int *);
    HRESULT (WINAPI *get_Capacity)(GuestBuf *, uint32_t *);
    HRESULT (WINAPI *get_Length)(GuestBuf *, uint32_t *);
    HRESULT (WINAPI *put_Length)(GuestBuf *, uint32_t);
} GuestBufVtbl;

struct GuestBuf {
    const GuestBufVtbl *lpVtbl;
    GuestBufBA ba;
    volatile LONG refs;
    volatile LONG release_calls;
    int throw_on_release;
    BYTE data[16];
};

static HRESULT WINAPI gb_qi(GuestBuf *b, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0 || memcmp(riid, &kIID_IBuffer, sizeof(GUID)) == 0) {
        b->lpVtbl->AddRef(b); *out = b; return S_OK;
    }
    if (memcmp(riid, &kIID_IBufferByteAccess, sizeof(GUID)) == 0) {
        b->lpVtbl->AddRef(b); *out = &b->ba; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI gb_addref(GuestBuf *b) { return (ULONG)InterlockedIncrement(&b->refs); }
static ULONG WINAPI gb_release(GuestBuf *b)
{
    InterlockedIncrement(&b->release_calls);
    LONG r = InterlockedDecrement(&b->refs);
    if (b->throw_on_release) {
        b->throw_on_release = 0;
        RaiseException(EXC_H66_SEH, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI gb_getiids(GuestBuf *b, ULONG *c, GUID **i) { (void)b; if (c) *c = 0; if (i) *i = NULL; return S_OK; }
static HRESULT WINAPI gb_getrcn(GuestBuf *b, void **n) { (void)b; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI gb_gettl(GuestBuf *b, int *l) { (void)b; if (l) *l = 0; return S_OK; }
static HRESULT WINAPI gb_cap(GuestBuf *b, uint32_t *v) { (void)b; *v = 16; return S_OK; }
static HRESULT WINAPI gb_len(GuestBuf *b, uint32_t *v) { (void)b; *v = 0; return S_OK; }
static HRESULT WINAPI gb_putlen(GuestBuf *b, uint32_t v) { (void)b; (void)v; return S_OK; }
static const GuestBufVtbl g_gb_vtbl = { gb_qi, gb_addref, gb_release, gb_getiids, gb_getrcn, gb_gettl, gb_cap, gb_len, gb_putlen };

static HRESULT WINAPI gbba_qi(GuestBufBA *ba, REFIID r, void **o) { return gb_qi(ba->parent, r, o); }
static ULONG WINAPI gbba_addref(GuestBufBA *ba) { return gb_addref(ba->parent); }
static ULONG WINAPI gbba_release(GuestBufBA *ba) { return gb_release(ba->parent); }
static HRESULT WINAPI gbba_buf(GuestBufBA *ba, BYTE **o) { *o = ba->parent->data; return S_OK; }
static const GuestBufBAVtbl g_gbba_vtbl = { gbba_qi, gbba_addref, gbba_release, gbba_buf };

/* ---- Loaded DLL entry points ---- */
typedef HRESULT (WINAPI *pCoInitializeEx)(LPVOID, DWORD);
typedef void    (WINAPI *pCoUninitialize)(void);
typedef HRESULT (WINAPI *pCoCreateInstance)(REFCLSID, IUnknown *, DWORD, REFIID, void **);
typedef HRESULT (WINAPI *pCreateBindCtx)(DWORD, IBindCtx **);
typedef HRESULT (WINAPI *pCoInternetCreateSecurityManager)(IUnknown *, ISecMgr_t **, DWORD);
typedef HRESULT (WINAPI *pRegisterBindStatusCallback)(IBindCtx *, IUnknown *, IUnknown **, DWORD);
typedef HRESULT (WINAPI *pCreateRandomAccessStreamOverStream)(IStream *, int, REFIID, void **);

static pCoInitializeEx fn_CoInitializeEx;
static pCoUninitialize fn_CoUninitialize;
static pCoCreateInstance fn_CoCreateInstance;
static pCreateBindCtx fn_CreateBindCtx;
static pCoInternetCreateSecurityManager fn_CoInternetCreateSecurityManager;
static pRegisterBindStatusCallback fn_RegisterBindStatusCallback;
static pCreateRandomAccessStreamOverStream fn_CreateRandomAccessStreamOverStream;

/* ============================================================================
 * 1. ieframe_webbrowser.cpp: WebBrowserImpl
 * ============================================================================ */
static void test_ieframe_webbrowser(void)
{
    IOleObj_t *ole = NULL;
    HRESULT hr = fn_CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &kIID_IOleObject, (void **)&ole);
    CHECK(SUCCEEDED(hr) && ole != NULL, "CoCreateInstance(WebBrowser) hr=0x%08lx", (unsigned long)hr);
    if (!ole) return;

    DummyObj site, adv1, adv2, ev1, ev2;
    dummy_init(&site, 0, &kIID_IOleClientSite);
    dummy_init(&adv1, 0, NULL);
    dummy_init(&adv2, 0, NULL);
    dummy_init(&ev1,  0, &kDIID_DWebBrowserEvents2);
    dummy_init(&ev2,  0, &kDIID_DWebBrowserEvents2);

    DWORD c1 = 0, c2 = 0, ce1 = 0, ce2 = 0;
    CHECK(SUCCEEDED(ole->lpVtbl->SetClientSite(ole, (IUnknown *)&site)), "WB::SetClientSite");
    CHECK(SUCCEEDED(ole->lpVtbl->Advise(ole, (IUnknown *)&adv1, &c1)), "WB::Advise 1");
    CHECK(SUCCEEDED(ole->lpVtbl->Advise(ole, (IUnknown *)&adv2, &c2)), "WB::Advise 2");

    IConnPtCont_t *cpc = NULL;
    hr = ole->lpVtbl->QueryInterface(ole, &kIID_IConnPtContainer, (void **)&cpc);
    CHECK(SUCCEEDED(hr) && cpc != NULL, "WB::QI(ICPC) hr=0x%08lx", (unsigned long)hr);
    if (cpc) {
        IConnPt_t *cp = NULL;
        hr = cpc->lpVtbl->FindConnectionPoint(cpc, &kDIID_DWebBrowserEvents2, &cp);
        CHECK(SUCCEEDED(hr) && cp != NULL, "WB::FindCP(Events2) hr=0x%08lx", (unsigned long)hr);
        if (cp) {
            CHECK(SUCCEEDED(cp->lpVtbl->Advise(cp, (IUnknown *)&ev1, &ce1)), "WB::CP::Advise 1");
            CHECK(SUCCEEDED(cp->lpVtbl->Advise(cp, (IUnknown *)&ev2, &ce2)), "WB::CP::Advise 2");
            cp->lpVtbl->Release(cp);
        }
        cpc->lpVtbl->Release(cpc);
    }

    site.throw_on_release = 1;
    adv2.throw_on_release = 1;
    ev2.throw_on_release = 1;
    int caught = 0;
    RUN_CATCH(caught, ole->lpVtbl->Release(ole));
    CHECK(caught == 1, "WebBrowserImpl: SEH unwind caught");
    CHECK(adv2.refs == 1 && adv2.release_calls >= 1, "WebBrowserImpl: adv2 released (refs=%ld)", (long)adv2.refs);
    CHECK(adv1.refs == 1 && adv1.release_calls >= 1, "WebBrowserImpl: adv1 released after adv2 threw (refs=%ld)", (long)adv1.refs);
    CHECK(ev2.refs == 1 && ev2.release_calls >= 1, "WebBrowserImpl: ev2 released (refs=%ld)", (long)ev2.refs);
    CHECK(ev1.refs == 1 && ev1.release_calls >= 1, "WebBrowserImpl: ev1 released after ev2 threw (refs=%ld)", (long)ev1.refs);
    CHECK(site.refs == 1 && site.release_calls >= 1, "WebBrowserImpl: site released after sinks threw (refs=%ld)", (long)site.refs);
}

/* ============================================================================
 * 2. p2_web_mshtml_classes.cpp: HtmlDocumentObj, PropertyPageObj, ProtocolObj
 * ============================================================================ */
static void test_mshtml_classes(void)
{
    /* 2a. HtmlDocumentObj */
    IObjWithSite_t *ows = NULL;
    HRESULT hr = fn_CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IObjectWithSite, (void **)&ows);
    CHECK(SUCCEEDED(hr) && ows != NULL, "CoCreateInstance(HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (ows) {
        DummyObj site, csite, pns1, pns2;
        dummy_init(&site,  0, NULL);
        dummy_init(&csite, 0, &kIID_IOleClientSite);
        dummy_init(&pns1,  0, &kIID_IPropertyNotifySink);
        dummy_init(&pns2,  0, &kIID_IPropertyNotifySink);

        CHECK(SUCCEEDED(ows->lpVtbl->SetSite(ows, (IUnknown *)&site)), "HtmlDoc::SetSite");
        IOleObj_t *ole = NULL;
        hr = ows->lpVtbl->QueryInterface(ows, &kIID_IOleObject, (void **)&ole);
        CHECK(SUCCEEDED(hr) && ole != NULL, "HtmlDoc::QI(IOleObject) hr=0x%08lx", (unsigned long)hr);
        if (ole) {
            CHECK(SUCCEEDED(ole->lpVtbl->SetClientSite(ole, (IUnknown *)&csite)), "HtmlDoc::SetClientSite");
            ole->lpVtbl->Release(ole);
        }
        IConnPtCont_t *cpc = NULL;
        hr = ows->lpVtbl->QueryInterface(ows, &kIID_IConnPtContainer, (void **)&cpc);
        CHECK(SUCCEEDED(hr) && cpc != NULL, "HtmlDoc::QI(ICPC) hr=0x%08lx", (unsigned long)hr);
        if (cpc) {
            IConnPt_t *cp = NULL;
            hr = cpc->lpVtbl->FindConnectionPoint(cpc, &kIID_IPropertyNotifySink, &cp);
            CHECK(SUCCEEDED(hr) && cp != NULL, "HtmlDoc::FindCP(PNS) hr=0x%08lx", (unsigned long)hr);
            if (cp) {
                DWORD c1 = 0, c2 = 0;
                CHECK(SUCCEEDED(cp->lpVtbl->Advise(cp, (IUnknown *)&pns1, &c1)), "HtmlDoc::PNS::Advise 1");
                CHECK(SUCCEEDED(cp->lpVtbl->Advise(cp, (IUnknown *)&pns2, &c2)), "HtmlDoc::PNS::Advise 2");
                cp->lpVtbl->Release(cp);
            }
            cpc->lpVtbl->Release(cpc);
        }

        site.throw_on_release = 1;
        pns2.throw_on_release = 1;
        int caught = 0;
        RUN_CATCH(caught, ows->lpVtbl->Release(ows));
        CHECK(caught == 1, "HtmlDocumentObj: SEH unwind caught");
        CHECK(pns2.refs == 1 && pns2.release_calls >= 1, "HtmlDocumentObj: pns2 released (refs=%ld)", (long)pns2.refs);
        CHECK(pns1.refs == 1 && pns1.release_calls >= 1, "HtmlDocumentObj: pns1 released after pns2 threw (refs=%ld)", (long)pns1.refs);
        CHECK(site.refs == 1 && site.release_calls >= 1, "HtmlDocumentObj: site released (refs=%ld)", (long)site.refs);
        CHECK(csite.refs == 1 && csite.release_calls >= 1, "HtmlDocumentObj: client_site released after site threw (refs=%ld)", (long)csite.refs);
    }

    /* 2b. PropertyPageObj */
    IPropPage_t *pp = NULL;
    hr = fn_CoCreateInstance(&kCLSID_CAnchorBrowsePP, NULL, CLSCTX_INPROC_SERVER, &kIID_IPropertyPage, (void **)&pp);
    CHECK(SUCCEEDED(hr) && pp != NULL, "CoCreateInstance(PropertyPage) hr=0x%08lx", (unsigned long)hr);
    if (pp) {
        DummyObj psite, o1, o2;
        dummy_init(&psite, 0, NULL);
        dummy_init(&o1,    0, NULL);
        dummy_init(&o2,    0, NULL);
        IUnknown *objs[2] = { (IUnknown *)&o1, (IUnknown *)&o2 };
        CHECK(SUCCEEDED(pp->lpVtbl->SetPageSite(pp, (IUnknown *)&psite)), "PropPage::SetPageSite");
        CHECK(SUCCEEDED(pp->lpVtbl->SetObjects(pp, 2, objs)), "PropPage::SetObjects");

        psite.throw_on_release = 1;
        o2.throw_on_release = 1;
        int caught = 0;
        RUN_CATCH(caught, pp->lpVtbl->Release(pp));
        CHECK(caught == 1, "PropertyPageObj: SEH unwind caught");
        CHECK(psite.refs == 1 && psite.release_calls >= 1, "PropertyPageObj: page_site released (refs=%ld)", (long)psite.refs);
        CHECK(o2.refs == 1 && o2.release_calls >= 1, "PropertyPageObj: o2 released after psite threw (refs=%ld)", (long)o2.refs);
        CHECK(o1.refs == 1 && o1.release_calls >= 1, "PropertyPageObj: o1 released after o2 threw (refs=%ld)", (long)o1.refs);
    }

    /* 2c. ProtocolObj (DeCompMimeFilter) */
    IProtoRoot_t *proto = NULL;
    hr = fn_CoCreateInstance(&kCLSID_DeCompMimeFilter, NULL, CLSCTX_INPROC_SERVER, &kIID_IInternetProtocolRoot, (void **)&proto);
    CHECK(SUCCEEDED(hr) && proto != NULL, "CoCreateInstance(DeCompMimeFilter) hr=0x%08lx", (unsigned long)hr);
    if (proto) {
        DummyObj sink;
        dummy_init(&sink, 0, &kIID_IInternetProtocolSink);
        CHECK(SUCCEEDED(proto->lpVtbl->Start(proto, L"http://example.invalid/", (IUnknown *)&sink, NULL, 0, 0)), "ProtocolObj::Start");
        sink.throw_on_release = 1;
        int caught = 0;
        RUN_CATCH(caught, proto->lpVtbl->Release(proto));
        CHECK(caught == 1, "ProtocolObj: SEH unwind caught");
        CHECK(sink.refs == 1 && sink.release_calls >= 1, "ProtocolObj: filter_sink released (refs=%ld)", (long)sink.refs);
    }
}

/* ============================================================================
 * 3. shcore_ext.cpp: RandomAccessStreamObj, PositionedIn/Out, Completed*Op
 * ============================================================================ */
static void test_shcore_classes(void)
{
    if (!fn_CreateRandomAccessStreamOverStream) {
        CHECK(0, "CreateRandomAccessStreamOverStream not found");
        return;
    }

    GuestStream gs;
    memset(&gs, 0, sizeof(gs));
    gs.lpVtbl = &g_gs_vtbl;
    gs.refs = 1;

    GuestBuf gb;
    memset(&gb, 0, sizeof(gb));
    gb.lpVtbl = &g_gb_vtbl;
    gb.ba.lpVtbl = &g_gbba_vtbl;
    gb.ba.parent = &gb;
    gb.refs = 1;

    IRas_t *ras = NULL;
    HRESULT hr = fn_CreateRandomAccessStreamOverStream((IStream *)&gs, 0, &kIID_IRandomAccessStream, (void **)&ras);
    CHECK(SUCCEEDED(hr) && ras != NULL, "CreateRandomAccessStreamOverStream hr=0x%08lx", (unsigned long)hr);
    if (!ras) return;

    IInStm_t *instm = NULL;
    IOutStm_t *outstm = NULL;
    CHECK(SUCCEEDED(ras->lpVtbl->GetInputStreamAt(ras, 0, &instm)) && instm, "GetInputStreamAt");
    CHECK(SUCCEEDED(ras->lpVtbl->GetOutputStreamAt(ras, 0, &outstm)) && outstm, "GetOutputStreamAt");

    /* 3a. CompletedBufOp: result (gb), progress (pbuf), completed (cbuf) */
    if (instm) {
        IAsyncProg_t *bop = NULL;
        CHECK(SUCCEEDED(instm->lpVtbl->ReadAsync(instm, (IUnknown *)&gb, 0, 0, &bop)) && bop, "ReadAsync");
        if (bop) {
            DummyObj pbuf, cbuf;
            dummy_init(&pbuf, 0, NULL);
            dummy_init(&cbuf, 0, NULL);
            CHECK(SUCCEEDED(bop->lpVtbl->put_Progress(bop, (IUnknown *)&pbuf)), "BufOp::put_Progress");
            CHECK(SUCCEEDED(bop->lpVtbl->put_Completed(bop, (IUnknown *)&cbuf)), "BufOp::put_Completed");
            gb.throw_on_release = 1;
            pbuf.throw_on_release = 1;
            int caught = 0;
            RUN_CATCH(caught, bop->lpVtbl->Release(bop));
            CHECK(caught == 1, "CompletedBufOp: SEH unwind caught");
            CHECK(gb.refs == 1 && gb.release_calls >= 1, "CompletedBufOp: result buffer released (refs=%ld)", (long)gb.refs);
            CHECK(pbuf.refs == 1 && pbuf.release_calls >= 1, "CompletedBufOp: progress released after result threw (refs=%ld)", (long)pbuf.refs);
            CHECK(cbuf.refs == 1 && cbuf.release_calls >= 1, "CompletedBufOp: completed released after progress threw (refs=%ld)", (long)cbuf.refs);
        }
    }

    /* 3b. CompletedU32Op & CompletedBoolOp */
    if (outstm) {
        IAsyncProg_t *uop = NULL;
        CHECK(SUCCEEDED(outstm->lpVtbl->WriteAsync(outstm, (IUnknown *)&gb, &uop)) && uop, "WriteAsync");
        if (uop) {
            DummyObj pu32, cu32;
            dummy_init(&pu32, 0, NULL);
            dummy_init(&cu32, 0, NULL);
            CHECK(SUCCEEDED(uop->lpVtbl->put_Progress(uop, (IUnknown *)&pu32)), "U32Op::put_Progress");
            CHECK(SUCCEEDED(uop->lpVtbl->put_Completed(uop, (IUnknown *)&cu32)), "U32Op::put_Completed");
            pu32.throw_on_release = 1;
            int caught = 0;
            RUN_CATCH(caught, uop->lpVtbl->Release(uop));
            CHECK(caught == 1, "CompletedU32Op: SEH unwind caught");
            CHECK(pu32.refs == 1 && pu32.release_calls >= 1, "CompletedU32Op: progress released (refs=%ld)", (long)pu32.refs);
            CHECK(cu32.refs == 1 && cu32.release_calls >= 1, "CompletedU32Op: completed released after progress threw (refs=%ld)", (long)cu32.refs);
        }

        IAsyncBool_t *flop = NULL;
        CHECK(SUCCEEDED(outstm->lpVtbl->FlushAsync(outstm, &flop)) && flop, "FlushAsync");
        if (flop) {
            DummyObj cbool;
            dummy_init(&cbool, 0, NULL);
            CHECK(SUCCEEDED(flop->lpVtbl->put_Completed(flop, (IUnknown *)&cbool)), "BoolOp::put_Completed");
            cbool.throw_on_release = 1;
            int caught = 0;
            RUN_CATCH(caught, flop->lpVtbl->Release(flop));
            CHECK(caught == 1, "CompletedBoolOp: SEH unwind caught");
            CHECK(cbool.refs == 1 && cbool.release_calls >= 1, "CompletedBoolOp: completed released (refs=%ld)", (long)cbool.refs);
        }
    }

    /* 3c. PositionedInputStream, PositionedOutputStream, RandomAccessStreamObj */
    if (instm) {
        gs.throw_on_release = 1;
        int caught = 0;
        RUN_CATCH(caught, instm->lpVtbl->Release(instm));
        CHECK(caught == 1, "PositionedInputStream: SEH unwind caught");
    }
    if (outstm) {
        gs.throw_on_release = 1;
        int caught = 0;
        RUN_CATCH(caught, outstm->lpVtbl->Release(outstm));
        CHECK(caught == 1, "PositionedOutputStream: SEH unwind caught");
    }
    {
        gs.throw_on_release = 1;
        int caught = 0;
        RUN_CATCH(caught, ras->lpVtbl->Release(ras));
        CHECK(caught == 1, "RandomAccessStreamObj: SEH unwind caught");
    }
    CHECK(gs.refs == 1 && gs.release_calls >= 3, "shcore streams: underlying IStream fully released (refs=%ld calls=%ld)", (long)gs.refs, (long)gs.release_calls);
}

/* ============================================================================
 * 4. urlmon.cpp: SecurityManager & BindStatusCallbackHolder
 * ============================================================================ */
static void test_urlmon_classes(void)
{
    /* 4a. SecurityManager */
    if (fn_CoInternetCreateSecurityManager) {
        ISecMgr_t *sm = NULL;
        HRESULT hr = fn_CoInternetCreateSecurityManager(NULL, &sm, 0);
        CHECK(SUCCEEDED(hr) && sm != NULL, "CoInternetCreateSecurityManager hr=0x%08lx", (unsigned long)hr);
        if (sm) {
            DummyObj site;
            dummy_init(&site, 0, NULL);
            CHECK(SUCCEEDED(sm->lpVtbl->SetSecuritySite(sm, (IUnknown *)&site)), "SecMgr::SetSecuritySite");
            site.throw_on_release = 1;
            int caught = 0;
            RUN_CATCH(caught, sm->lpVtbl->Release(sm));
            CHECK(caught == 1, "SecurityManager: SEH unwind caught");
            CHECK(site.refs == 1 && site.release_calls >= 1, "SecurityManager: site released (refs=%ld)", (long)site.refs);
        }
    }

    /* 4b. BindStatusCallbackHolder (holds sp_ and cb_; sp_ throws -> cb_ MUST still release!) */
    if (fn_CreateBindCtx && fn_RegisterBindStatusCallback) {
        IBindCtx *pbc = NULL;
        HRESULT hr = fn_CreateBindCtx(0, &pbc);
        CHECK(SUCCEEDED(hr) && pbc != NULL, "CreateBindCtx hr=0x%08lx", (unsigned long)hr);
        if (pbc) {
            DummyObj bsc, sp;
            dummy_init(&sp, 0, &kIID_IServiceProvider);
            dummy_init(&bsc, 0, &kIID_IBindStatusCallback);
            bsc.alt_iid = &kIID_IServiceProvider;
            bsc.alt_obj = &sp;

            hr = fn_RegisterBindStatusCallback(pbc, (IUnknown *)&bsc, NULL, 0);
            CHECK(SUCCEEDED(hr), "RegisterBindStatusCallback hr=0x%08lx", (unsigned long)hr);
            CHECK(sp.refs > 1 && bsc.refs > 1, "BSCHolder acquired both sp (%ld) and cb (%ld)", (long)sp.refs, (long)bsc.refs);

            sp.throw_on_release = 1;
            int caught = 0;
            RUN_CATCH(caught, IBindCtx_Release(pbc));
            CHECK(caught == 1, "BindStatusCallbackHolder: SEH unwind caught from sp_");
            CHECK(sp.refs == 1 && sp.release_calls >= 1, "BindStatusCallbackHolder: sp_ released (refs=%ld)", (long)sp.refs);
            CHECK(bsc.refs == 1 && bsc.release_calls >= 1, "BindStatusCallbackHolder: cb_ released after sp_ threw (refs=%ld)", (long)bsc.refs);
        }
    }
}

/* ============================================================================
 * 5. dshow_classes.cpp: SeekingPassThruImpl, MediaDetImpl, WindowsMediaPlayerImpl
 * ============================================================================ */
static void test_dshow_classes(void)
{
    /* 5a. SeekingPassThruImpl */
    ISeekPT_t *spt = NULL;
    HRESULT hr = fn_CoCreateInstance(&kCLSID_SeekingPassThru, NULL, CLSCTX_INPROC_SERVER, &kIID_ISeekingPassThru, (void **)&spt);
    CHECK(SUCCEEDED(hr) && spt != NULL, "CoCreateInstance(SeekingPassThru) hr=0x%08lx", (unsigned long)hr);
    if (spt) {
        DummyObj pin;
        dummy_init(&pin, 0, NULL);
        CHECK(SUCCEEDED(spt->lpVtbl->Init(spt, FALSE, (IUnknown *)&pin)), "SeekingPassThru::Init");
        pin.throw_on_release = 1;
        int caught = 0;
        RUN_CATCH(caught, spt->lpVtbl->Release(spt));
        CHECK(caught == 1, "SeekingPassThruImpl: SEH unwind caught");
        CHECK(pin.refs == 1 && pin.release_calls >= 1, "SeekingPassThruImpl: pin released (refs=%ld)", (long)pin.refs);
    }

    /* 5b. MediaDetImpl */
    IMediaDet_t *md = NULL;
    hr = fn_CoCreateInstance(&kCLSID_MediaDet, NULL, CLSCTX_INPROC_SERVER, &kIID_IMediaDet, (void **)&md);
    CHECK(SUCCEEDED(hr) && md != NULL, "CoCreateInstance(MediaDet) hr=0x%08lx", (unsigned long)hr);
    if (md) {
        GuestFilter flt = { &g_gf_vtbl, 1, 0, 0 };
        CHECK(SUCCEEDED(md->lpVtbl->put_Filter(md, (IUnknown *)&flt)), "MediaDet::put_Filter");
        flt.throw_on_release = 1;
        int caught = 0;
        RUN_CATCH(caught, md->lpVtbl->Release(md));
        CHECK(caught == 1, "MediaDetImpl: SEH unwind caught");
        CHECK(flt.refs == 1 && flt.release_calls >= 1, "MediaDetImpl: filter released (refs=%ld)", (long)flt.refs);
    }

    /* 5c. WindowsMediaPlayerImpl (client_site_, advises_, cps_[].sinks_) */
    IOleObj_t *wmp = NULL;
    hr = fn_CoCreateInstance(&kCLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &kIID_IOleObject, (void **)&wmp);
    CHECK(SUCCEEDED(hr) && wmp != NULL, "CoCreateInstance(WindowsMediaPlayer) hr=0x%08lx", (unsigned long)hr);
    if (wmp) {
        DummyObj csite, adv1, adv2, ev1, ev2;
        dummy_init(&csite, 0, &kIID_IOleClientSite);
        dummy_init(&adv1,  0, NULL);
        dummy_init(&adv2,  0, NULL);
        dummy_init(&ev1,   0, &kIID_IWMPEvents);
        dummy_init(&ev2,   0, &kIID_IWMPEvents);

        DWORD c1 = 0, c2 = 0, ce1 = 0, ce2 = 0;
        CHECK(SUCCEEDED(wmp->lpVtbl->SetClientSite(wmp, (IUnknown *)&csite)), "WMP::SetClientSite");
        CHECK(SUCCEEDED(wmp->lpVtbl->Advise(wmp, (IUnknown *)&adv1, &c1)), "WMP::Advise 1");
        CHECK(SUCCEEDED(wmp->lpVtbl->Advise(wmp, (IUnknown *)&adv2, &c2)), "WMP::Advise 2");

        IConnPtCont_t *cpc = NULL;
        hr = wmp->lpVtbl->QueryInterface(wmp, &kIID_IConnPtContainer, (void **)&cpc);
        CHECK(SUCCEEDED(hr) && cpc != NULL, "WMP::QI(ICPC) hr=0x%08lx", (unsigned long)hr);
        if (cpc) {
            IConnPt_t *cp = NULL;
            hr = cpc->lpVtbl->FindConnectionPoint(cpc, &kIID_IWMPEvents, &cp);
            CHECK(SUCCEEDED(hr) && cp != NULL, "WMP::FindCP(IWMPEvents) hr=0x%08lx", (unsigned long)hr);
            if (cp) {
                CHECK(SUCCEEDED(cp->lpVtbl->Advise(cp, (IUnknown *)&ev1, &ce1)), "WMP::CP::Advise 1");
                CHECK(SUCCEEDED(cp->lpVtbl->Advise(cp, (IUnknown *)&ev2, &ce2)), "WMP::CP::Advise 2");
                cp->lpVtbl->Release(cp);
            }
            cpc->lpVtbl->Release(cpc);
        }

        csite.throw_on_release = 1;
        adv2.throw_on_release = 1;
        ev1.throw_on_release = 1;
        int caught = 0;
        RUN_CATCH(caught, wmp->lpVtbl->Release(wmp));
        CHECK(caught == 1, "WindowsMediaPlayerImpl: SEH unwind caught");
        CHECK(csite.refs == 1 && csite.release_calls >= 1, "WindowsMediaPlayerImpl: csite released (refs=%ld)", (long)csite.refs);
        CHECK(adv2.refs == 1 && adv2.release_calls >= 1, "WindowsMediaPlayerImpl: adv2 released after csite threw (refs=%ld)", (long)adv2.refs);
        CHECK(adv1.refs == 1 && adv1.release_calls >= 1, "WindowsMediaPlayerImpl: adv1 released after adv2 threw (refs=%ld)", (long)adv1.refs);
        CHECK(ev1.refs == 1 && ev1.release_calls >= 1, "WindowsMediaPlayerImpl: ev1 released (refs=%ld)", (long)ev1.refs);
        CHECK(ev2.refs == 1 && ev2.release_calls >= 1, "WindowsMediaPlayerImpl: ev2 released after ev1 threw (refs=%ld)", (long)ev2.refs);
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h66_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HMODULE hOle32 = LoadLibraryA("ole32.dll");
    HMODULE hUrlmon = LoadLibraryA("urlmon.dll");
    HMODULE hShcore = LoadLibraryA("shcore.dll");
    CHECK(hOle32 && hUrlmon && hShcore, "LoadLibrary ole32/urlmon/shcore");

    if (hOle32) {
        fn_CoInitializeEx = (pCoInitializeEx)(void *)GetProcAddress(hOle32, "CoInitializeEx");
        fn_CoUninitialize = (pCoUninitialize)(void *)GetProcAddress(hOle32, "CoUninitialize");
        fn_CoCreateInstance = (pCoCreateInstance)(void *)GetProcAddress(hOle32, "CoCreateInstance");
        fn_CreateBindCtx = (pCreateBindCtx)(void *)GetProcAddress(hOle32, "CreateBindCtx");
    }
    if (hUrlmon) {
        fn_CoInternetCreateSecurityManager = (pCoInternetCreateSecurityManager)(void *)GetProcAddress(hUrlmon, "CoInternetCreateSecurityManager");
        fn_RegisterBindStatusCallback = (pRegisterBindStatusCallback)(void *)GetProcAddress(hUrlmon, "RegisterBindStatusCallback");
    }
    if (hShcore) {
        fn_CreateRandomAccessStreamOverStream = (pCreateRandomAccessStreamOverStream)(void *)GetProcAddress(hShcore, "CreateRandomAccessStreamOverStream");
    }

    CHECK(fn_CoInitializeEx && fn_CoCreateInstance, "ole32 exports");
    if (fn_CoInitializeEx && fn_CoCreateInstance) {
        fn_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        test_ieframe_webbrowser();
        test_mshtml_classes();
        test_shcore_classes();
        test_urlmon_classes();
        test_dshow_classes();
        if (fn_CoUninitialize) fn_CoUninitialize();
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H66_P1_DLK2_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H66_P1_DLK2_1440 OK (%d checks)\n", g_checks);
    return 0;
}

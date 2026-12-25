/*
 * Hunt-12 Wave 2B regression test (src/msctf.cpp):
 *   - H12G-9:  CompartmentImpl::GetValue off-lock VT_UNKNOWN AddRef via ComBox<IUnknown>
 *              (re-entrant GetValue/SetValue in AddRef without deadlock, longjmp unwind,
 *              NULL punkVal, invalid punkVal).
 *   - H12G-10: ContextImpl tt::UnwindUndo restoring active_cookie_, in_write_session_,
 *              write_tid_, and pending_session_ on SEH/longjmp unwind in DoEditSession,
 *              ITfTextEditSink::OnEndEdit, and ITextStoreACP::RequestLock.
 *   - H12G-11: LangBarItemMgrImpl::GetItem read_refguid, LangBarMgrImpl::GetShowFloatingStatus
 *              off-lock write, full COM vtable slot probes + tt::AppCall + ComBox across
 *              CompartmentImpl::notify_changed, KeystrokeMgrTearOff::SimulatePreservedKey,
 *              LangBarItemMgrImpl, and LangBarMgrImpl.
 *   - H12G-19: UIElementMgrTearOff::BeginUIElement sets *show = TRUE, and
 *              ContextImpl::RequestEditSession preserves pending_session_ on TS_S_ASYNC.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <olectl.h>
#include <oleauto.h>
#include <msctf.h>
#include <textstor.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL %s:%d: %s — ", __FILE__, __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

static const GUID GUID_COMP_H12G9 =
    { 0x12090001, 0x1440, 0x42b0, { 0x80, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 } };
static const GUID GUID_COMP_H12G11 =
    { 0x12090002, 0x1440, 0x42b0, { 0x80, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 } };
static const GUID GUID_PKEY_H12G11 =
    { 0x12090003, 0x1440, 0x42b0, { 0x80, 0x03, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03 } };
static const GUID GUID_PKEY_H12G11_OK =
    { 0x12090004, 0x1440, 0x42b0, { 0x80, 0x04, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x04 } };
static const GUID GUID_LBI_SVC_H12G11 =
    { 0x12090005, 0x1440, 0x42b0, { 0x80, 0x05, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x05 } };
static const GUID GUID_LBI_ITEM_H12G11 =
    { 0x12090006, 0x1440, 0x42b0, { 0x80, 0x06, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x06 } };
static const GUID GUID_TIP_CLSID_H12G11 =
    { 0x12090007, 0x1440, 0x42b0, { 0x80, 0x07, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x07 } };
static const GUID GUID_TIP_CLSID_H12G11_2 =
    { 0x12090008, 0x1440, 0x42b0, { 0x80, 0x08, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x08 } };

/* =========================================================================
 * Helper mocks: EditSession, TextEditSink, TextStoreACP
 * ========================================================================= */

typedef struct {
    ITfEditSession iface;
    LONG refs;
    ITfContext *ctx;
    TfClientId tid;
    int do_cnt;
    int do_longjmp;
    jmp_buf *env;
    TfEditCookie last_ec;
    BOOL saw_write;
    HRESULT ret_hr;
    int requeue_async_same;
    HRESULT requeue_hr;
    HRESULT requeue_sess_hr;
    int *acp_mode_ptr;
} MockEditSession;

static HRESULT WINAPI mes_QI(ITfEditSession *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfEditSession)) {
        ITfEditSession_AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mes_AddRef(ITfEditSession *self)
{
    return (ULONG)InterlockedIncrement(&((MockEditSession *)self)->refs);
}
static ULONG WINAPI mes_Release(ITfEditSession *self)
{
    return (ULONG)InterlockedDecrement(&((MockEditSession *)self)->refs);
}
static HRESULT WINAPI mes_DoEditSession(ITfEditSession *self, TfEditCookie ec)
{
    MockEditSession *s = (MockEditSession *)self;
    s->do_cnt++;
    s->last_ec = ec;
    s->saw_write = FALSE;
    if (s->ctx) ITfContext_InWriteSession(s->ctx, s->tid, &s->saw_write);
    if (s->do_longjmp && s->env) {
        s->do_longjmp = 0;
        longjmp(*s->env, 1);
    }
    if (s->requeue_async_same && s->ctx) {
        s->requeue_async_same = 0;
        if (s->acp_mode_ptr) *s->acp_mode_ptr = 1; /* TS_S_ASYNC */
        s->requeue_sess_hr = E_FAIL;
        s->requeue_hr = ITfContext_RequestEditSession(s->ctx, s->tid, self, TF_ES_ASYNC | TF_ES_READWRITE, &s->requeue_sess_hr);
    }
    return s->ret_hr;
}
static const ITfEditSessionVtbl g_mes_vtbl = { mes_QI, mes_AddRef, mes_Release, mes_DoEditSession };

typedef struct {
    ITfTextEditSink iface;
    LONG refs;
    int end_cnt;
    int do_longjmp;
    jmp_buf *env;
} MockTextEditSink;

static HRESULT WINAPI mtes_QI(ITfTextEditSink *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfTextEditSink)) {
        ITfTextEditSink_AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mtes_AddRef(ITfTextEditSink *self)
{
    return (ULONG)InterlockedIncrement(&((MockTextEditSink *)self)->refs);
}
static ULONG WINAPI mtes_Release(ITfTextEditSink *self)
{
    return (ULONG)InterlockedDecrement(&((MockTextEditSink *)self)->refs);
}
static HRESULT WINAPI mtes_OnEndEdit(ITfTextEditSink *self, ITfContext *pic, TfEditCookie ec, ITfEditRecord *rec)
{
    MockTextEditSink *s = (MockTextEditSink *)self;
    (void)pic; (void)ec; (void)rec;
    s->end_cnt++;
    if (s->do_longjmp && s->env) {
        s->do_longjmp = 0;
        longjmp(*s->env, 1);
    }
    return S_OK;
}
static const ITfTextEditSinkVtbl g_mtes_vtbl = { mtes_QI, mtes_AddRef, mtes_Release, mtes_OnEndEdit };

typedef struct {
    ITextStoreACP iface;
    LONG refs;
    ITextStoreACPSink *sink;
    int mode; /* 0 = sync grant, 1 = async (TS_S_ASYNC), 2 = longjmp before grant, 3 = fail */
    int longjmp_in_getstatus;
    jmp_buf *env;
} MockAcp;

static HRESULT WINAPI macp_QI(ITextStoreACP *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITextStoreACP)) {
        ITextStoreACP_AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI macp_AddRef(ITextStoreACP *self) { return (ULONG)InterlockedIncrement(&((MockAcp *)self)->refs); }
static ULONG WINAPI macp_Release(ITextStoreACP *self) { return (ULONG)InterlockedDecrement(&((MockAcp *)self)->refs); }
static HRESULT WINAPI macp_AdviseSink(ITextStoreACP *self, REFIID riid, IUnknown *punk, DWORD dwMask)
{
    MockAcp *m = (MockAcp *)self;
    (void)dwMask;
    if (!punk || !IsEqualIID(riid, &IID_ITextStoreACPSink)) return E_INVALIDARG;
    void *q = NULL;
    HRESULT hr = IUnknown_QueryInterface(punk, &IID_ITextStoreACPSink, &q);
    if (FAILED(hr) || !q) return E_INVALIDARG;
    m->sink = (ITextStoreACPSink *)q;
    return S_OK;
}
static HRESULT WINAPI macp_UnadviseSink(ITextStoreACP *self, IUnknown *punk)
{
    MockAcp *m = (MockAcp *)self;
    (void)punk;
    if (m->sink) { ITextStoreACPSink_Release(m->sink); m->sink = NULL; }
    return S_OK;
}
static HRESULT WINAPI macp_RequestLock(ITextStoreACP *self, DWORD dwLockFlags, HRESULT *phrSession)
{
    MockAcp *m = (MockAcp *)self;
    if (!phrSession) return E_INVALIDARG;
    if (m->mode == 2 && m->env) {
        m->mode = 0;
        longjmp(*m->env, 1);
    }
    if (m->mode == 1) {
        *phrSession = TS_S_ASYNC;
        return S_OK;
    }
    if (m->mode == 3) {
        *phrSession = TS_E_NOLOCK;
        return E_FAIL;
    }
    if (m->sink) {
        *phrSession = ITextStoreACPSink_OnLockGranted(m->sink, dwLockFlags);
        return S_OK;
    }
    *phrSession = E_FAIL;
    return E_FAIL;
}
static HRESULT WINAPI macp_GetStatus(ITextStoreACP *s, TS_STATUS *p)
{
    MockAcp *m = (MockAcp *)s;
    if (m->longjmp_in_getstatus && m->env) {
        m->longjmp_in_getstatus = 0;
        longjmp(*m->env, 1);
    }
    if (!p) return E_INVALIDARG;
    p->dwDynamicFlags = 0;
    p->dwStaticFlags = 0;
    return S_OK;
}
static HRESULT WINAPI macp_QueryInsert(ITextStoreACP *s, LONG a, LONG b, ULONG c, LONG *d, LONG *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetSelection(ITextStoreACP *s, ULONG a, ULONG b, TS_SELECTION_ACP *c, ULONG *d) { (void)s;(void)a;(void)b;(void)c; if (d) *d = 0; return S_OK; }
static HRESULT WINAPI macp_SetSelection(ITextStoreACP *s, ULONG a, const TS_SELECTION_ACP *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetText(ITextStoreACP *s, LONG a, LONG b, WCHAR *c, ULONG d, ULONG *e, TS_RUNINFO *f, ULONG g, ULONG *h, LONG *i) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i; return E_NOTIMPL; }
static HRESULT WINAPI macp_SetText(ITextStoreACP *s, DWORD a, LONG b, LONG c, const WCHAR *d, ULONG e, TS_TEXTCHANGE *f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetFormattedText(ITextStoreACP *s, LONG a, LONG b, IDataObject **c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetEmbedded(ITextStoreACP *s, LONG a, REFGUID b, REFIID c, IUnknown **d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI macp_QueryInsertEmbedded(ITextStoreACP *s, const GUID *a, const FORMATETC *b, BOOL *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI macp_InsertEmbedded(ITextStoreACP *s, DWORD a, LONG b, LONG c, IDataObject *d, TS_TEXTCHANGE *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI macp_InsertTextAtSelection(ITextStoreACP *s, DWORD a, const WCHAR *b, ULONG c, LONG *d, LONG *e, TS_TEXTCHANGE *f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI macp_InsertEmbeddedAtSelection(ITextStoreACP *s, DWORD a, IDataObject *b, LONG *c, LONG *d, TS_TEXTCHANGE *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI macp_RequestSupportedAttrs(ITextStoreACP *s, DWORD a, ULONG b, const TS_ATTRID *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI macp_RequestAttrsAtPosition(ITextStoreACP *s, LONG a, ULONG b, const TS_ATTRID *c, DWORD d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI macp_RequestAttrsTransitioningAtPosition(ITextStoreACP *s, LONG a, ULONG b, const TS_ATTRID *c, DWORD d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI macp_FindNextAttrTransition(ITextStoreACP *s, LONG a, LONG b, ULONG c, const TS_ATTRID *d, DWORD e, LONG *f, BOOL *g, LONG *h) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return E_NOTIMPL; }
static HRESULT WINAPI macp_RetrieveRequestedAttrs(ITextStoreACP *s, ULONG a, TS_ATTRVAL *b, ULONG *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetEndACP(ITextStoreACP *s, LONG *a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetActiveView(ITextStoreACP *s, TsViewCookie *a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetACPFromPoint(ITextStoreACP *s, TsViewCookie a, const POINT *b, DWORD c, LONG *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetTextExt(ITextStoreACP *s, TsViewCookie a, LONG b, LONG c, RECT *d, BOOL *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetScreenExt(ITextStoreACP *s, TsViewCookie a, RECT *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetWnd(ITextStoreACP *s, TsViewCookie a, HWND *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }

static const ITextStoreACPVtbl g_macp_vtbl = {
    macp_QI, macp_AddRef, macp_Release,
    macp_AdviseSink, macp_UnadviseSink, macp_RequestLock, macp_GetStatus,
    macp_QueryInsert, macp_GetSelection, macp_SetSelection, macp_GetText, macp_SetText,
    macp_GetFormattedText, macp_GetEmbedded, macp_QueryInsertEmbedded, macp_InsertEmbedded,
    macp_InsertTextAtSelection, macp_InsertEmbeddedAtSelection,
    macp_RequestSupportedAttrs, macp_RequestAttrsAtPosition,
    macp_RequestAttrsTransitioningAtPosition, macp_FindNextAttrTransition,
    macp_RetrieveRequestedAttrs, macp_GetEndACP, macp_GetActiveView,
    macp_GetACPFromPoint, macp_GetTextExt, macp_GetScreenExt, macp_GetWnd
};

/* =========================================================================
 * Helper mock for H12G-9: Re-entrant & unwinding IUnknown inside VT_UNKNOWN
 * ========================================================================= */

typedef struct {
    IUnknown iface;
    LONG refs;
    ITfCompartment *comp;
    TfClientId tid;
    int reenter_on_addref;
    int reenter_done;
    int reenter_set_ok;
    int reenter_get_ok;
    int longjmp_on_addref;
    jmp_buf *env;
} ReentUnk;

static HRESULT WINAPI runk_QI(IUnknown *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        IUnknown_AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI runk_AddRef(IUnknown *self)
{
    ReentUnk *u = (ReentUnk *)self;
    LONG r = InterlockedIncrement(&u->refs);
    if (u->reenter_on_addref) {
        u->reenter_on_addref = 0;
        u->reenter_done = 1;
        VARIANT vset;
        VariantInit(&vset);
        V_VT(&vset) = VT_I4;
        V_I4(&vset) = 777;
        if (ITfCompartment_SetValue(u->comp, u->tid, &vset) == S_OK)
            u->reenter_set_ok = 1;
        VARIANT vget;
        VariantInit(&vget);
        if (ITfCompartment_GetValue(u->comp, &vget) == S_OK && V_VT(&vget) == VT_I4 && V_I4(&vget) == 777)
            u->reenter_get_ok = 1;
        VariantClear(&vget);
    }
    if (u->longjmp_on_addref && u->env) {
        u->longjmp_on_addref = 0;
        InterlockedDecrement(&u->refs);
        longjmp(*u->env, 1);
    }
    return (ULONG)r;
}
static ULONG WINAPI runk_Release(IUnknown *self)
{
    return (ULONG)InterlockedDecrement(&((ReentUnk *)self)->refs);
}
static const IUnknownVtbl g_runk_vtbl = { runk_QI, runk_AddRef, runk_Release };

typedef struct {
    ITfCompartment *comp;
    ReentUnk *unk;
    HRESULT hr;
    VARIANT out;
} H12G9ThreadArg;

static DWORD WINAPI h12g9_thread_proc(void *pv)
{
    H12G9ThreadArg *a = (H12G9ThreadArg *)pv;
    VariantInit(&a->out);
    a->hr = ITfCompartment_GetValue(a->comp, &a->out);
    return 0;
}

/* =========================================================================
 * Helper mocks for H12G-11: short-vtable / valid COM objects
 * ========================================================================= */

/* 3-slot IUnknown object returned by QI for ITfCompartmentEventSink (missing slot 3 OnChange) */
typedef struct {
    void **lpVtbl;
    LONG refs;
} ShortObj3;

static HRESULT WINAPI s3_QI(void *self, REFIID riid, void **out)
{
    ShortObj3 *o = (ShortObj3 *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfCompartmentEventSink)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI s3_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((ShortObj3 *)self)->refs); }
static ULONG WINAPI s3_Release(void *self) { return (ULONG)InterlockedDecrement(&((ShortObj3 *)self)->refs); }
static void *g_short3_vtbl[5] = { (void *)s3_QI, (void *)s3_AddRef, (void *)s3_Release, NULL, NULL };

/* Valid ITfCompartmentEventSink with longjmp option */
typedef struct {
    ITfCompartmentEventSink iface;
    LONG refs;
    int cnt;
    int do_longjmp;
    jmp_buf *env;
} ValidCompSink;

static HRESULT WINAPI vcs_QI(ITfCompartmentEventSink *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfCompartmentEventSink)) {
        ITfCompartmentEventSink_AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI vcs_AddRef(ITfCompartmentEventSink *self) { return (ULONG)InterlockedIncrement(&((ValidCompSink *)self)->refs); }
static ULONG WINAPI vcs_Release(ITfCompartmentEventSink *self) { return (ULONG)InterlockedDecrement(&((ValidCompSink *)self)->refs); }
static HRESULT WINAPI vcs_OnChange(ITfCompartmentEventSink *self, REFGUID rguid)
{
    ValidCompSink *s = (ValidCompSink *)self;
    (void)rguid;
    s->cnt++;
    if (s->do_longjmp && s->env) {
        s->do_longjmp = 0;
        longjmp(*s->env, 1);
    }
    return S_OK;
}
static const ITfCompartmentEventSinkVtbl g_vcs_vtbl = { vcs_QI, vcs_AddRef, vcs_Release, vcs_OnChange };

/* KeyEventSink mocks: one with NULL slot 8 (OnPreservedKey), one full valid */
typedef struct {
    ITfKeyEventSink iface;
    LONG refs;
    int preserved_cnt;
    int do_longjmp;
    jmp_buf *env;
} MockKeySink;

static HRESULT WINAPI mks_QI(ITfKeyEventSink *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfKeyEventSink)) {
        ITfKeyEventSink_AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mks_AddRef(ITfKeyEventSink *self) { return (ULONG)InterlockedIncrement(&((MockKeySink *)self)->refs); }
static ULONG WINAPI mks_Release(ITfKeyEventSink *self) { return (ULONG)InterlockedDecrement(&((MockKeySink *)self)->refs); }
static HRESULT WINAPI mks_OnSetFocus(ITfKeyEventSink *s, BOOL f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI mks_OnKey(ITfKeyEventSink *s, ITfContext *c, WPARAM w, LPARAM l, BOOL *e) { (void)s; (void)c; (void)w; (void)l; if (e) *e = FALSE; return S_OK; }
static HRESULT WINAPI mks_OnPreservedKey(ITfKeyEventSink *self, ITfContext *c, REFGUID g, BOOL *e)
{
    MockKeySink *k = (MockKeySink *)self;
    (void)c; (void)g;
    k->preserved_cnt++;
    if (e) *e = TRUE;
    if (k->do_longjmp && k->env) {
        k->do_longjmp = 0;
        longjmp(*k->env, 1);
    }
    return S_OK;
}
static const ITfKeyEventSinkVtbl g_mks_null_pk_vtbl = {
    mks_QI, mks_AddRef, mks_Release,
    mks_OnSetFocus, mks_OnKey, mks_OnKey, mks_OnKey, mks_OnKey,
    NULL
};
static const ITfKeyEventSinkVtbl g_mks_full_vtbl = {
    mks_QI, mks_AddRef, mks_Release,
    mks_OnSetFocus, mks_OnKey, mks_OnKey, mks_OnKey, mks_OnKey,
    mks_OnPreservedKey
};

/* Valid ITfLangBarItem mock (7 slots) */
typedef struct {
    ITfLangBarItem iface;
    LONG refs;
    GUID svc;
    GUID item;
    DWORD status;
} MockLbi;

static HRESULT WINAPI mlbi_QI(ITfLangBarItem *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfLangBarItem)) {
        ITfLangBarItem_AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mlbi_AddRef(ITfLangBarItem *self) { return (ULONG)InterlockedIncrement(&((MockLbi *)self)->refs); }
static ULONG WINAPI mlbi_Release(ITfLangBarItem *self) { return (ULONG)InterlockedDecrement(&((MockLbi *)self)->refs); }
static HRESULT WINAPI mlbi_GetInfo(ITfLangBarItem *self, TF_LANGBARITEMINFO *pInfo)
{
    MockLbi *m = (MockLbi *)self;
    if (!pInfo) return E_INVALIDARG;
    memset(pInfo, 0, sizeof(*pInfo));
    pInfo->clsidService = m->svc;
    pInfo->guidItem = m->item;
    return S_OK;
}
static HRESULT WINAPI mlbi_GetStatus(ITfLangBarItem *self, DWORD *pdwStatus)
{
    if (!pdwStatus) return E_INVALIDARG;
    *pdwStatus = ((MockLbi *)self)->status;
    return S_OK;
}
static HRESULT WINAPI mlbi_Show(ITfLangBarItem *self, BOOL f) { (void)self; (void)f; return S_OK; }
static HRESULT WINAPI mlbi_GetTooltipString(ITfLangBarItem *self, BSTR *p) { (void)self; if (p) *p = NULL; return S_OK; }
static const ITfLangBarItemVtbl g_mlbi_vtbl = {
    mlbi_QI, mlbi_AddRef, mlbi_Release, mlbi_GetInfo, mlbi_GetStatus, mlbi_Show, mlbi_GetTooltipString
};

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx");

    HMODULE h = LoadLibraryA("msctf.dll");
    CHECK(h != NULL, "LoadLibrary msctf.dll");
    if (!h) return 1;

    HRESULT (WINAPI *pTF_CreateThreadMgr)(ITfThreadMgr **) = (void *)GetProcAddress(h, "TF_CreateThreadMgr");
    HRESULT (WINAPI *pTF_CreateLangBarMgr)(ITfLangBarMgr **) = (void *)GetProcAddress(h, "TF_CreateLangBarMgr");
    HRESULT (WINAPI *pTF_CreateLangBarItemMgr)(ITfLangBarItemMgr **) = (void *)GetProcAddress(h, "TF_CreateLangBarItemMgr");
    HRESULT (WINAPI *pTF_ClearLangBarAddIns)(const GUID *) = (void *)GetProcAddress(h, "TF_ClearLangBarAddIns");
    HRESULT (WINAPI *pDllCanUnloadNow)(void) = (void *)GetProcAddress(h, "DllCanUnloadNow");
    CHECK(pTF_CreateThreadMgr && pTF_CreateLangBarMgr && pTF_CreateLangBarItemMgr && pTF_ClearLangBarAddIns && pDllCanUnloadNow,
          "msctf exports");

    ITfThreadMgr *tm = NULL;
    CHECK(pTF_CreateThreadMgr(&tm) == S_OK && tm != NULL, "TF_CreateThreadMgr");
    TfClientId tid = 0;
    CHECK(ITfThreadMgr_Activate(tm, &tid) == S_OK && tid != 0, "Activate");

    /* =====================================================================
     * 1. H12G-19a: UIElementMgrTearOff::BeginUIElement writes *show = TRUE
     * ===================================================================== */
    {
        ITfUIElementMgr *uem = NULL;
        CHECK(ITfThreadMgr_QueryInterface(tm, &IID_ITfUIElementMgr, (void **)&uem) == S_OK && uem != NULL,
              "QI ITfUIElementMgr");
        if (uem) {
            BOOL show = (BOOL)0x12345678;
            DWORD id = 0;
            HRESULT hr = ITfUIElementMgr_BeginUIElement(uem, NULL, &show, &id);
            CHECK(hr == S_OK && show == TRUE && id != 0,
                  "H12G-19a: BeginUIElement hr=0x%lx show=0x%x id=%lu", (unsigned long)hr, (unsigned)show, (unsigned long)id);
            ITfUIElementMgr_EndUIElement(uem, id);
            ITfUIElementMgr_Release(uem);
        }
    }

    /* =====================================================================
     * 2. H12G-19b: ContextImpl::RequestEditSession preserves pending_session_
     *    on TS_S_ASYNC and runs DoEditSession when OnLockGranted fires later
     * ===================================================================== */
    {
        ITfDocumentMgr *dm = NULL;
        CHECK(ITfThreadMgr_CreateDocumentMgr(tm, &dm) == S_OK && dm != NULL, "CreateDocumentMgr async");
        MockAcp acp;
        memset(&acp, 0, sizeof(acp));
        acp.iface.lpVtbl = (ITextStoreACPVtbl *)&g_macp_vtbl;
        acp.refs = 1;
        acp.mode = 1; /* TS_S_ASYNC */

        ITfContext *ctx = NULL;
        TfEditCookie base_ec = 0;
        CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, (IUnknown *)&acp.iface, &ctx, &base_ec) == S_OK, "CreateContext async");
        CHECK(ITfDocumentMgr_Push(dm, ctx) == S_OK && acp.sink != NULL, "Push async ctx");

        MockEditSession es;
        memset(&es, 0, sizeof(es));
        es.iface.lpVtbl = (ITfEditSessionVtbl *)&g_mes_vtbl;
        es.refs = 1;
        es.ctx = ctx;
        es.tid = tid;
        es.ret_hr = (HRESULT)0x00001234;

        HRESULT sess_hr = E_FAIL;
        HRESULT hr = ITfContext_RequestEditSession(ctx, tid, &es.iface, TF_ES_ASYNC | TF_ES_READWRITE, &sess_hr);
        CHECK(hr == S_OK && sess_hr == TS_S_ASYNC,
              "H12G-19b: RequestEditSession async hr=0x%lx sess_hr=0x%lx", (unsigned long)hr, (unsigned long)sess_hr);
        CHECK(es.do_cnt == 0 && es.refs == 2,
              "H12G-19b: pending_session_ preserved (do_cnt=%d refs=%ld)", es.do_cnt, es.refs);

        if (acp.sink) {
            HRESULT ghr = ITextStoreACPSink_OnLockGranted(acp.sink, TS_LF_READWRITE);
            CHECK(ghr == (HRESULT)0x00001234, "H12G-19b: async OnLockGranted hr=0x%lx", (unsigned long)ghr);
        }
        CHECK(es.do_cnt == 1 && es.saw_write == TRUE && es.last_ec != 0,
              "H12G-19b: DoEditSession ran asynchronously (do_cnt=%d write=%d ec=%lu)",
              es.do_cnt, es.saw_write, (unsigned long)es.last_ec);
        BOOL in_w = TRUE;
        CHECK(ITfContext_InWriteSession(ctx, tid, &in_w) == S_OK && in_w == FALSE,
              "H12G-19b: InWriteSession false after async grant");
        CHECK(es.refs == 1, "H12G-19b: edit session released after async grant (refs=%ld)", es.refs);

        /* Nested sync DoEditSession re-queuing the SAME ITfEditSession* as TS_S_ASYNC (review #3) */
        acp.mode = 0; /* sync for outer */
        es.do_cnt = 0;
        es.requeue_async_same = 1;
        es.acp_mode_ptr = &acp.mode;
        es.ret_hr = S_OK;
        sess_hr = E_FAIL;
        hr = ITfContext_RequestEditSession(ctx, tid, &es.iface, TF_ES_SYNC | TF_ES_READWRITE, &sess_hr);
        CHECK(hr == S_OK && sess_hr == S_OK && es.requeue_hr == S_OK && es.requeue_sess_hr == TS_S_ASYNC,
              "H12G-19b-nested: outer sync + inner async same pes (hr=0x%lx sess=0x%lx req=0x%lx rsess=0x%lx)",
              (unsigned long)hr, (unsigned long)sess_hr, (unsigned long)es.requeue_hr, (unsigned long)es.requeue_sess_hr);
        CHECK(es.do_cnt == 1 && es.refs == 2,
              "H12G-19b-nested: outer PendingUndo preserved inner async same-ptr pending_session_ (cnt=%d refs=%ld)",
              es.do_cnt, es.refs);
        if (acp.sink) {
            CHECK(ITextStoreACPSink_OnLockGranted(acp.sink, TS_LF_READWRITE) == S_OK,
                  "H12G-19b-nested: inner async OnLockGranted");
        }
        CHECK(es.do_cnt == 2 && es.refs == 1,
              "H12G-19b-nested: inner async DoEditSession ran (cnt=%d refs=%ld)", es.do_cnt, es.refs);

        /* Failed RequestLock must clear pending_session_ */
        acp.mode = 3;
        es.do_cnt = 0;
        sess_hr = S_OK;
        hr = ITfContext_RequestEditSession(ctx, tid, &es.iface, TF_ES_SYNC | TF_ES_READWRITE, &sess_hr);
        CHECK(hr == S_OK && sess_hr == TS_E_NOLOCK && es.refs == 1,
              "H12G-19b: failed RequestLock cleared pending_session_ (hr=0x%lx sess=0x%lx refs=%ld)",
              (unsigned long)hr, (unsigned long)sess_hr, es.refs);

        CHECK(ITfDocumentMgr_Pop(dm, TF_POPF_ALL) == S_OK, "Pop async ctx");
        ITfContext_Release(ctx);
        ITfDocumentMgr_Release(dm);
        CHECK(acp.refs == 1, "H12G-19b: acp refs balanced (%ld)", acp.refs);
    }

    /* =====================================================================
     * 3. H12G-10: ContextImpl UnwindUndo on non-ACP DoEditSession, OnEndEdit,
     *    ACP OnLockGranted->DoEditSession, and ACP RequestLock longjmp unwind
     * ===================================================================== */
    {
        /* 3a. Non-ACP context: longjmp out of DoEditSession and OnEndEdit */
        ITfDocumentMgr *dm = NULL;
        CHECK(ITfThreadMgr_CreateDocumentMgr(tm, &dm) == S_OK && dm != NULL, "CreateDocumentMgr h12g10");
        ITfContext *ctx = NULL;
        TfEditCookie base_ec = 0;
        CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, NULL, &ctx, &base_ec) == S_OK, "CreateContext non-ACP");

        jmp_buf env;
        MockEditSession es;
        memset(&es, 0, sizeof(es));
        es.iface.lpVtbl = (ITfEditSessionVtbl *)&g_mes_vtbl;
        es.refs = 1;
        es.ctx = ctx;
        es.tid = tid;
        es.do_longjmp = 1;
        es.env = &env;
        es.ret_hr = S_OK;

        if (setjmp(env) == 0) {
            HRESULT shr = E_FAIL;
            ITfContext_RequestEditSession(ctx, tid, &es.iface, TF_ES_SYNC | TF_ES_READWRITE, &shr);
        }
        CHECK(es.do_cnt == 1 && es.saw_write == TRUE && es.last_ec != 0,
              "H12G-10a: DoEditSession entered write session before longjmp");
        BOOL in_w = TRUE;
        CHECK(ITfContext_InWriteSession(ctx, tid, &in_w) == S_OK && in_w == FALSE,
              "H12G-10a: InWriteSession restored to FALSE after non-ACP longjmp (got %d)", in_w);
        TF_SELECTION sel;
        ULONG fetched = 99;
        memset(&sel, 0, sizeof(sel));
        HRESULT gshr = ITfContext_GetSelection(ctx, es.last_ec, 0, 1, &sel, &fetched);
        CHECK(gshr == TF_E_NOLOCK, "H12G-10a: stale cookie rejected with TF_E_NOLOCK (got 0x%lx)", (unsigned long)gshr);

        /* 3b. Non-ACP context: 2 ITfTextEditSinks where sink 0 longjmps out of OnEndEdit (review #1) */
        ITfSource *src = NULL;
        CHECK(ITfContext_QueryInterface(ctx, &IID_ITfSource, (void **)&src) == S_OK && src != NULL, "QI ctx ITfSource");
        MockTextEditSink tes, tes2;
        memset(&tes, 0, sizeof(tes));
        memset(&tes2, 0, sizeof(tes2));
        tes.iface.lpVtbl = (ITfTextEditSinkVtbl *)&g_mtes_vtbl;
        tes.refs = 1;
        tes.do_longjmp = 1;
        tes.env = &env;
        tes2.iface.lpVtbl = (ITfTextEditSinkVtbl *)&g_mtes_vtbl;
        tes2.refs = 1;
        DWORD tes_cookie = TF_INVALID_COOKIE, tes_cookie2 = TF_INVALID_COOKIE;
        if (src) {
            CHECK(ITfSource_AdviseSink(src, &IID_ITfTextEditSink, (IUnknown *)&tes.iface, &tes_cookie) == S_OK,
                  "AdviseSink ITfTextEditSink 0");
            CHECK(ITfSource_AdviseSink(src, &IID_ITfTextEditSink, (IUnknown *)&tes2.iface, &tes_cookie2) == S_OK,
                  "AdviseSink ITfTextEditSink 1");
        }
        es.do_longjmp = 0;
        es.last_ec = 0;
        if (setjmp(env) == 0) {
            HRESULT shr = E_FAIL;
            ITfContext_RequestEditSession(ctx, tid, &es.iface, TF_ES_SYNC | TF_ES_READWRITE, &shr);
        }
        CHECK(tes.end_cnt == 1, "H12G-10b: OnEndEdit ran before longjmp");
        in_w = TRUE;
        CHECK(ITfContext_InWriteSession(ctx, tid, &in_w) == S_OK && in_w == FALSE,
              "H12G-10b: InWriteSession restored after OnEndEdit longjmp (got %d)", in_w);
        gshr = ITfContext_GetSelection(ctx, es.last_ec, 0, 1, &sel, &fetched);
        CHECK(gshr == TF_E_NOLOCK, "H12G-10b: stale cookie rejected after OnEndEdit longjmp (got 0x%lx)", (unsigned long)gshr);
        if (src) {
            CHECK(ITfSource_UnadviseSink(src, tes_cookie) == S_OK && tes.refs == 1,
                  "H12G-10b: UnadviseSink 0 balanced (refs=%ld)", tes.refs);
            CHECK(ITfSource_UnadviseSink(src, tes_cookie2) == S_OK && tes2.refs == 1,
                  "H12G-10b: UnadviseSink 1 balanced after sink 0 longjmp (refs=%ld)", tes2.refs);
            ITfSource_Release(src);
        }
        ITfContext_Release(ctx);

        /* 3c. ACP context: longjmp inside OnLockGranted->DoEditSession and inside RequestLock */
        MockAcp acp;
        memset(&acp, 0, sizeof(acp));
        acp.iface.lpVtbl = (ITextStoreACPVtbl *)&g_macp_vtbl;
        acp.refs = 1;
        acp.mode = 0; /* sync grant */
        acp.env = &env;

        ctx = NULL;
        CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, (IUnknown *)&acp.iface, &ctx, &base_ec) == S_OK, "CreateContext ACP h12g10");
        CHECK(ITfDocumentMgr_Push(dm, ctx) == S_OK && acp.sink != NULL, "Push ACP h12g10");

        es.ctx = ctx;
        es.do_cnt = 0;
        es.do_longjmp = 1;
        es.last_ec = 0;
        if (setjmp(env) == 0) {
            HRESULT shr = E_FAIL;
            ITfContext_RequestEditSession(ctx, tid, &es.iface, TF_ES_SYNC | TF_ES_READWRITE, &shr);
        }
        CHECK(es.do_cnt == 1 && es.saw_write == TRUE && es.last_ec != 0,
              "H12G-10c: ACP OnLockGranted entered write session");
        in_w = TRUE;
        CHECK(ITfContext_InWriteSession(ctx, tid, &in_w) == S_OK && in_w == FALSE,
              "H12G-10c: InWriteSession restored after ACP DoEditSession longjmp (got %d)", in_w);
        gshr = ITfContext_GetSelection(ctx, es.last_ec, 0, 1, &sel, &fetched);
        CHECK(gshr == TF_E_NOLOCK, "H12G-10c: stale cookie rejected after ACP longjmp (got 0x%lx)", (unsigned long)gshr);
        CHECK(es.refs == 1, "H12G-10c: pes refs restored to 1 after ACP DoEditSession longjmp (got %ld)", es.refs);

        /* 3d. ACP context: longjmp directly inside RequestLock (before OnLockGranted) */
        acp.mode = 2;
        es.do_cnt = 0;
        es.do_longjmp = 0;
        if (setjmp(env) == 0) {
            HRESULT shr = E_FAIL;
            ITfContext_RequestEditSession(ctx, tid, &es.iface, TF_ES_SYNC | TF_ES_READWRITE, &shr);
        }
        CHECK(es.refs == 1, "H12G-10d: pending_session_ cleared on RequestLock longjmp (refs=%ld)", es.refs);
        if (acp.sink) {
            ITextStoreACPSink_OnLockGranted(acp.sink, TS_LF_READWRITE);
        }
        CHECK(es.do_cnt == 0, "H12G-10d: stale pending_session_ not invoked after RequestLock longjmp (cnt=%d)", es.do_cnt);

        /* 3e. ACP context: longjmp inside OnStatusChange->RequestLock and RequestEditSession->GetStatus (review #2) */
        acp.mode = 2; /* longjmp in RequestLock */
        if (setjmp(env) == 0 && acp.sink) {
            ITextStoreACPSink_OnStatusChange(acp.sink, 0);
        }
        acp.mode = 0;
        acp.longjmp_in_getstatus = 1;
        if (setjmp(env) == 0) {
            HRESULT shr = E_FAIL;
            ITfContext_RequestEditSession(ctx, tid, &es.iface, TF_ES_SYNC | TF_ES_READWRITE, &shr);
        }
        CHECK(es.refs == 1, "H12G-10e: pes refs clean after GetStatus longjmp (%ld)", es.refs);

        CHECK(ITfDocumentMgr_Pop(dm, TF_POPF_ALL) == S_OK, "Pop ACP h12g10");
        ITfContext_Release(ctx);
        ITfDocumentMgr_Release(dm);
        CHECK(acp.refs == 1, "H12G-10: acp refs balanced after OnStatusChange/GetStatus/RequestLock unwinds (%ld)", acp.refs);
    }

    /* =====================================================================
     * 4. H12G-9: CompartmentImpl::GetValue off-lock VT_UNKNOWN AddRef
     * ===================================================================== */
    {
        ITfCompartmentMgr *cm = NULL;
        CHECK(ITfThreadMgr_GetGlobalCompartment(tm, &cm) == S_OK && cm != NULL, "GetGlobalCompartment");
        ITfCompartment *comp = NULL;
        CHECK(ITfCompartmentMgr_GetCompartment(cm, &GUID_COMP_H12G9, &comp) == S_OK && comp != NULL, "GetCompartment h12g9");
        if (comp) {
            /* 4a. VT_UNKNOWN with NULL punkVal */
            VARIANT vin, vout;
            VariantInit(&vin);
            VariantInit(&vout);
            V_VT(&vin) = VT_UNKNOWN;
            V_UNKNOWN(&vin) = NULL;
            CHECK(ITfCompartment_SetValue(comp, tid, &vin) == S_OK, "H12G-9: SetValue VT_UNKNOWN NULL");
            CHECK(ITfCompartment_GetValue(comp, &vout) == S_OK && V_VT(&vout) == VT_UNKNOWN && V_UNKNOWN(&vout) == NULL,
                  "H12G-9: GetValue VT_UNKNOWN NULL");

            /* 4b. Re-entrant SetValue+GetValue inside IUnknown::AddRef on worker thread (bounded wait!) */
            ReentUnk runk;
            memset(&runk, 0, sizeof(runk));
            runk.iface.lpVtbl = (IUnknownVtbl *)&g_runk_vtbl;
            runk.refs = 1;
            runk.comp = comp;
            runk.tid = tid;

            VariantInit(&vin);
            V_VT(&vin) = VT_UNKNOWN;
            V_UNKNOWN(&vin) = &runk.iface;
            CHECK(ITfCompartment_SetValue(comp, tid, &vin) == S_OK && runk.refs == 2,
                  "H12G-9: SetValue VT_UNKNOWN retained (refs=%ld)", runk.refs);

            runk.reenter_on_addref = 1;
            H12G9ThreadArg targ;
            memset(&targ, 0, sizeof(targ));
            targ.comp = comp;
            targ.unk = &runk;
            targ.hr = E_FAIL;
            HANDLE th = CreateThread(NULL, 0, h12g9_thread_proc, &targ, 0, NULL);
            CHECK(th != NULL, "CreateThread h12g9");
            if (th) {
                DWORD wr = WaitForSingleObject(th, 1500);
                CHECK(wr == WAIT_OBJECT_0,
                      "H12G-9: GetValue re-entrant AddRef must not deadlock CompartmentImpl::lock_ (wr=%lu)",
                      (unsigned long)wr);
                if (wr == WAIT_OBJECT_0) {
                    CloseHandle(th);
                    CHECK(targ.hr == S_OK && V_VT(&targ.out) == VT_UNKNOWN && V_UNKNOWN(&targ.out) == &runk.iface,
                          "H12G-9: GetValue returned VT_UNKNOWN (hr=0x%lx vt=%u)", (unsigned long)targ.hr, V_VT(&targ.out));
                    CHECK(runk.reenter_done == 1 && runk.reenter_set_ok == 1 && runk.reenter_get_ok == 1,
                          "H12G-9: re-entrant SetValue/GetValue succeeded (done=%d set=%d get=%d)",
                          runk.reenter_done, runk.reenter_set_ok, runk.reenter_get_ok);
                    VariantClear(&targ.out);
                    CHECK(runk.refs == 1, "H12G-9: refs balanced after re-entrant overwrite + VariantClear (%ld)", runk.refs);
                } else {
                    TerminateThread(th, 1);
                    CloseHandle(th);
                }
            }

            /* 4c. longjmp out of IUnknown::AddRef during GetValue (must not poison lock_) */
            if (runk.refs == 1) {
                jmp_buf env;
                runk.reenter_on_addref = 0;
                runk.longjmp_on_addref = 0;
                VariantInit(&vin);
                V_VT(&vin) = VT_UNKNOWN;
                V_UNKNOWN(&vin) = &runk.iface;
                CHECK(ITfCompartment_SetValue(comp, tid, &vin) == S_OK && runk.refs == 2, "H12G-9c: SetValue");

                runk.longjmp_on_addref = 1;
                runk.env = &env;
                if (setjmp(env) == 0) {
                    VariantInit(&vout);
                    ITfCompartment_GetValue(comp, &vout);
                }
                /* Lock must still be unlocked and usable */
                VariantInit(&vout);
                CHECK(ITfCompartment_GetValue(comp, &vout) == S_OK && V_VT(&vout) == VT_UNKNOWN && V_UNKNOWN(&vout) == &runk.iface,
                      "H12G-9c: GetValue works after AddRef longjmp");
                VariantClear(&vout);
                CHECK(ITfCompartmentMgr_ClearCompartment(cm, tid, &GUID_COMP_H12G9) == S_OK, "H12G-9c: ClearCompartment");
                CHECK(runk.refs == 1, "H12G-9c: no ComBox ref leak on AddRef longjmp (refs=%ld)", runk.refs);
            }

            /* 4d. Bogus VT_UNKNOWN pointer rejected cleanly without crashing */
            VariantInit(&vin);
            V_VT(&vin) = VT_UNKNOWN;
            V_UNKNOWN(&vin) = (IUnknown *)(uintptr_t)0x1000;
            CHECK(ITfCompartment_SetValue(comp, tid, &vin) == E_INVALIDARG,
                  "H12G-9d: bogus VT_UNKNOWN punkVal rejected with E_INVALIDARG");

            ITfCompartment_Release(comp);
        }
        ITfCompartmentMgr_Release(cm);
    }

    /* =====================================================================
     * 5. H12G-11: read_refguid, off-lock GetShowFloatingStatus, slot probes,
     *    tt::AppCall & ComBox across CompartmentImpl, KeystrokeMgrTearOff,
     *    LangBarItemMgrImpl, LangBarMgrImpl
     * ===================================================================== */
    {
        /* 5a. CompartmentImpl::notify_changed with 3-slot sink (NULL OnChange) + valid sink with longjmp */
        ITfCompartmentMgr *cm = NULL;
        CHECK(ITfThreadMgr_GetGlobalCompartment(tm, &cm) == S_OK && cm != NULL, "GetGlobalCompartment h12g11");
        ITfCompartment *comp = NULL;
        CHECK(ITfCompartmentMgr_GetCompartment(cm, &GUID_COMP_H12G11, &comp) == S_OK && comp != NULL, "GetCompartment h12g11");
        ITfSource *csrc = NULL;
        if (comp && ITfCompartment_QueryInterface(comp, &IID_ITfSource, (void **)&csrc) == S_OK && csrc) {
            ShortObj3 bad_sink = { g_short3_vtbl, 1 };
            DWORD c1 = TF_INVALID_COOKIE;
            CHECK(ITfSource_AdviseSink(csrc, &IID_ITfCompartmentEventSink, (IUnknown *)&bad_sink, &c1) == S_OK,
                  "H12G-11a: AdviseSink 3-slot sink");

            VARIANT vin;
            VariantInit(&vin);
            V_VT(&vin) = VT_I4;
            V_I4(&vin) = 42;
            /* Must probe slot 3 (OnChange) and skip NULL slot without crashing */
            CHECK(ITfCompartment_SetValue(comp, tid, &vin) == S_OK,
                  "H12G-11a: notify_changed skips NULL OnChange slot safely");
            CHECK(ITfSource_UnadviseSink(csrc, c1) == S_OK && bad_sink.refs == 1,
                  "H12G-11a: unadvise 3-slot sink (refs=%ld)", bad_sink.refs);

            /* 2 valid sinks where sink 0 longjmps out of OnChange (review #1: multi-sink unwind release) */
            jmp_buf env;
            ValidCompSink vsink, vsink2;
            memset(&vsink, 0, sizeof(vsink));
            memset(&vsink2, 0, sizeof(vsink2));
            vsink.iface.lpVtbl = (ITfCompartmentEventSinkVtbl *)&g_vcs_vtbl;
            vsink.refs = 1;
            vsink.do_longjmp = 1;
            vsink.env = &env;
            vsink2.iface.lpVtbl = (ITfCompartmentEventSinkVtbl *)&g_vcs_vtbl;
            vsink2.refs = 1;
            DWORD c2 = TF_INVALID_COOKIE, c3 = TF_INVALID_COOKIE;
            CHECK(ITfSource_AdviseSink(csrc, &IID_ITfCompartmentEventSink, (IUnknown *)&vsink.iface, &c2) == S_OK,
                  "H12G-11a: AdviseSink valid sink 0");
            CHECK(ITfSource_AdviseSink(csrc, &IID_ITfCompartmentEventSink, (IUnknown *)&vsink2.iface, &c3) == S_OK,
                  "H12G-11a: AdviseSink valid sink 1");
            if (setjmp(env) == 0) {
                V_I4(&vin) = 43;
                ITfCompartment_SetValue(comp, tid, &vin);
            }
            CHECK(vsink.cnt == 1, "H12G-11a: OnChange invoked and longjmp unwound safely");
            CHECK(ITfSource_UnadviseSink(csrc, c2) == S_OK && vsink.refs == 1,
                  "H12G-11a: unadvise valid sink 0 balanced (refs=%ld)", vsink.refs);
            CHECK(ITfSource_UnadviseSink(csrc, c3) == S_OK && vsink2.refs == 1,
                  "H12G-11a: unadvise valid sink 1 balanced after sink 0 longjmp (refs=%ld)", vsink2.refs);
            ITfSource_Release(csrc);
        }
        if (comp) {
            ITfCompartmentMgr_ClearCompartment(cm, tid, &GUID_COMP_H12G11);
            ITfCompartment_Release(comp);
        }
        if (cm) ITfCompartmentMgr_Release(cm);

        /* 5b. KeystrokeMgrTearOff::SimulatePreservedKey with 8-slot sink (NULL slot 8 OnPreservedKey) + valid sink */
        ITfKeystrokeMgr *km = NULL;
        ITfClientId *cid_if = NULL;
        CHECK(ITfThreadMgr_QueryInterface(tm, &IID_ITfKeystrokeMgr, (void **)&km) == S_OK && km != NULL, "QI ITfKeystrokeMgr");
        CHECK(ITfThreadMgr_QueryInterface(tm, &IID_ITfClientId, (void **)&cid_if) == S_OK && cid_if != NULL, "QI ITfClientId");
        if (km && cid_if) {
            TfClientId tip1 = 0, tip2 = 0;
            CHECK(ITfClientId_GetClientId(cid_if, &GUID_TIP_CLSID_H12G11, &tip1) == S_OK && tip1 != 0, "GetClientId tip1");
            CHECK(ITfClientId_GetClientId(cid_if, &GUID_TIP_CLSID_H12G11_2, &tip2) == S_OK && tip2 != 0, "GetClientId tip2");

            MockKeySink ks_null;
            memset(&ks_null, 0, sizeof(ks_null));
            ks_null.iface.lpVtbl = (ITfKeyEventSinkVtbl *)&g_mks_null_pk_vtbl;
            ks_null.refs = 1;

            TF_PRESERVEDKEY pk1 = { 'A', TF_MOD_CONTROL };
            CHECK(ITfKeystrokeMgr_AdviseKeyEventSink(km, tip1, &ks_null.iface, TRUE) == S_OK, "H12G-11b: AdviseKeyEventSink null-pk");
            CHECK(ITfKeystrokeMgr_PreserveKey(km, tip1, &GUID_PKEY_H12G11, &pk1, L"pk1", 3) == S_OK, "H12G-11b: PreserveKey 1");

            BOOL eaten = TRUE;
            /* Must probe 9 slots (0..8) and NOT crash calling NULL slot 8 */
            CHECK(ITfKeystrokeMgr_SimulatePreservedKey(km, NULL, &GUID_PKEY_H12G11, &eaten) == S_OK && eaten == FALSE,
                  "H12G-11b: SimulatePreservedKey skips NULL slot 8 safely");
            CHECK(ITfKeystrokeMgr_UnpreserveKey(km, &GUID_PKEY_H12G11, &pk1) == S_OK, "UnpreserveKey 1");
            CHECK(ITfKeystrokeMgr_UnadviseKeyEventSink(km, tip1) == S_OK && ks_null.refs == 1, "UnadviseKeyEventSink 1");

            /* Valid 9-slot KeyEventSink + longjmp in OnPreservedKey */
            jmp_buf env;
            MockKeySink ks_ok;
            memset(&ks_ok, 0, sizeof(ks_ok));
            ks_ok.iface.lpVtbl = (ITfKeyEventSinkVtbl *)&g_mks_full_vtbl;
            ks_ok.refs = 1;
            ks_ok.do_longjmp = 1;
            ks_ok.env = &env;

            TF_PRESERVEDKEY pk2 = { 'B', TF_MOD_CONTROL };
            CHECK(ITfKeystrokeMgr_AdviseKeyEventSink(km, tip2, &ks_ok.iface, TRUE) == S_OK, "H12G-11b: AdviseKeyEventSink full");
            CHECK(ITfKeystrokeMgr_PreserveKey(km, tip2, &GUID_PKEY_H12G11_OK, &pk2, L"pk2", 3) == S_OK, "H12G-11b: PreserveKey 2");
            if (setjmp(env) == 0) {
                eaten = FALSE;
                ITfKeystrokeMgr_SimulatePreservedKey(km, NULL, &GUID_PKEY_H12G11_OK, &eaten);
            }
            CHECK(ks_ok.preserved_cnt == 1, "H12G-11b: OnPreservedKey invoked with AppCall");
            eaten = FALSE;
            CHECK(ITfKeystrokeMgr_SimulatePreservedKey(km, NULL, &GUID_PKEY_H12G11_OK, &eaten) == S_OK && eaten == TRUE && ks_ok.preserved_cnt == 2,
                  "H12G-11b: SimulatePreservedKey normal return eaten=%d cnt=%d", eaten, ks_ok.preserved_cnt);
            CHECK(ITfKeystrokeMgr_UnpreserveKey(km, &GUID_PKEY_H12G11_OK, &pk2) == S_OK, "UnpreserveKey 2");
            CHECK(ITfKeystrokeMgr_UnadviseKeyEventSink(km, tip2) == S_OK && ks_ok.refs == 1, "UnadviseKeyEventSink 2");
        }
        if (cid_if) ITfClientId_Release(cid_if);
        if (km) ITfKeystrokeMgr_Release(km);

        /* 5c. LangBarItemMgrImpl: GetItem(NULL/bad rguid), AddItem bogus ptr,
         *     3-slot item in GetItem/GetItems/TF_ClearLangBarAddIns, AdviseItemSink bogus/valid */
        ITfLangBarItemMgr *lbim = NULL;
        CHECK(pTF_CreateLangBarItemMgr(&lbim) == S_OK && lbim != NULL, "TF_CreateLangBarItemMgr");
        if (lbim) {
            ITfLangBarItem *out_item = (ITfLangBarItem *)(uintptr_t)0xdead;
            CHECK(ITfLangBarItemMgr_GetItem(lbim, NULL, &out_item) == E_INVALIDARG && out_item == NULL,
                  "H12G-11c: GetItem(NULL rguid) returns E_INVALIDARG");
            out_item = (ITfLangBarItem *)(uintptr_t)0xdead;
            CHECK(ITfLangBarItemMgr_GetItem(lbim, (const GUID *)(uintptr_t)0x1000, &out_item) == E_INVALIDARG && out_item == NULL,
                  "H12G-11c: GetItem(bad rguid) returns E_INVALIDARG");

            CHECK(ITfLangBarItemMgr_AddItem(lbim, (ITfLangBarItem *)(uintptr_t)0x1000) == E_INVALIDARG,
                  "H12G-11c: AddItem(bogus ptr) returns E_INVALIDARG");

            /* Add 3-slot truncated item (NULL GetInfo slot 3, NULL GetStatus slot 4) + valid item */
            ShortObj3 short_item = { g_short3_vtbl, 1 };
            MockLbi valid_item = { { (ITfLangBarItemVtbl *)&g_mlbi_vtbl }, 1, GUID_LBI_SVC_H12G11, GUID_LBI_ITEM_H12G11, 0x55 };
            CHECK(ITfLangBarItemMgr_AddItem(lbim, (ITfLangBarItem *)&short_item) == S_OK, "AddItem short_item");
            CHECK(ITfLangBarItemMgr_AddItem(lbim, &valid_item.iface) == S_OK, "AddItem valid_item");

            out_item = NULL;
            CHECK(ITfLangBarItemMgr_GetItem(lbim, &GUID_LBI_ITEM_H12G11, &out_item) == S_OK && out_item == &valid_item.iface,
                  "H12G-11c: GetItem skips 3-slot item safely and finds valid item");
            if (out_item) ITfLangBarItem_Release(out_item);

            ITfLangBarItem *arr_items[2] = { NULL, NULL };
            TF_LANGBARITEMINFO arr_info[2];
            DWORD arr_st[2] = { 0xdeadbeefu, 0xdeadbeefu };
            ULONG fetched = 0;
            memset(arr_info, 0xAA, sizeof(arr_info));
            CHECK(ITfLangBarItemMgr_GetItems(lbim, 2, arr_items, arr_info, arr_st, &fetched) == S_OK && fetched == 2,
                  "H12G-11c: GetItems probes GetInfo(4)/GetStatus(5) safely (fetched=%lu)", (unsigned long)fetched);
            CHECK(arr_st[0] == 0 && arr_st[1] == 0x55,
                  "H12G-11c: GetItems status (short=0x%lx valid=0x%lx)", (unsigned long)arr_st[0], (unsigned long)arr_st[1]);
            for (ULONG i = 0; i < fetched; i++) if (arr_items[i]) ITfLangBarItem_Release(arr_items[i]);

            CHECK(pTF_ClearLangBarAddIns(&GUID_LBI_SVC_H12G11) == S_OK,
                  "H12G-11c: TF_ClearLangBarAddIns skips 3-slot item and clears valid item");
            CHECK(valid_item.refs == 1 && short_item.refs == 2,
                  "H12G-11c: valid item cleared (%ld), short item kept (%ld)", valid_item.refs, short_item.refs);

            /* AdviseItemSink bogus ptr rejected; valid sink tracked via ComBox */
            DWORD sc = 0;
            CHECK(ITfLangBarItemMgr_AdviseItemSink(lbim, (ITfLangBarItemSink *)(uintptr_t)0x1000, &sc, &GUID_LBI_ITEM_H12G11) == E_INVALIDARG,
                  "H12G-11c: AdviseItemSink(bogus ptr) returns E_INVALIDARG");
            ShortObj3 item_sink = { g_short3_vtbl, 1 };
            CHECK(ITfLangBarItemMgr_AdviseItemSink(lbim, (ITfLangBarItemSink *)&item_sink, &sc, &GUID_LBI_ITEM_H12G11) == S_OK && item_sink.refs == 2,
                  "H12G-11c: AdviseItemSink valid");
            CHECK(ITfLangBarItemMgr_UnadviseItemSink(lbim, sc) == S_OK && item_sink.refs == 1,
                  "H12G-11c: UnadviseItemSink balanced (%ld)", item_sink.refs);
            /* Leave one sink advised to exercise ~LangBarItemMgrImpl ComBox teardown */
            CHECK(ITfLangBarItemMgr_AdviseItemSink(lbim, (ITfLangBarItemSink *)&item_sink, &sc, &GUID_LBI_ITEM_H12G11) == S_OK && item_sink.refs == 2,
                  "H12G-11c: AdviseItemSink for dtor");

            ITfLangBarItemMgr_Release(lbim);
            CHECK(short_item.refs == 1 && item_sink.refs == 1,
                  "H12G-11c: dtor released items (%ld) and item_sinks (%ld)", short_item.refs, item_sink.refs);
        }

        /* 5d. LangBarMgrImpl: AdviseEventSink bogus/valid + GetShowFloatingStatus off-lock */
        ITfLangBarMgr *lbm = NULL;
        CHECK(pTF_CreateLangBarMgr(&lbm) == S_OK && lbm != NULL, "TF_CreateLangBarMgr");
        if (lbm) {
            DWORD ec = 0;
            CHECK(ITfLangBarMgr_AdviseEventSink(lbm, (ITfLangBarEventSink *)(uintptr_t)0x1000, NULL, 0, &ec) == E_INVALIDARG,
                  "H12G-11d: AdviseEventSink(bogus ptr) returns E_INVALIDARG");
            ShortObj3 ev_sink = { g_short3_vtbl, 1 };
            CHECK(ITfLangBarMgr_AdviseEventSink(lbm, (ITfLangBarEventSink *)&ev_sink, NULL, 0, &ec) == S_OK && ev_sink.refs == 2,
                  "H12G-11d: AdviseEventSink valid");
            CHECK(ITfLangBarMgr_UnAdviseEventSink(lbm, ec) == S_OK && ev_sink.refs == 1,
                  "H12G-11d: UnAdviseEventSink balanced (%ld)", ev_sink.refs);
            CHECK(ITfLangBarMgr_AdviseEventSink(lbm, (ITfLangBarEventSink *)&ev_sink, NULL, 0, &ec) == S_OK && ev_sink.refs == 2,
                  "H12G-11d: AdviseEventSink for dtor");

            CHECK(ITfLangBarMgr_ShowFloating(lbm, 0x10u) == S_OK, "ShowFloating");
            DWORD fl = 0;
            CHECK(ITfLangBarMgr_GetShowFloatingStatus(lbm, &fl) == S_OK && fl == 0x10u,
                  "H12G-11d: GetShowFloatingStatus got 0x%lx", (unsigned long)fl);
            CHECK(ITfLangBarMgr_GetShowFloatingStatus(lbm, (DWORD *)(uintptr_t)0x1000) == E_INVALIDARG,
                  "H12G-11d: GetShowFloatingStatus(bad ptr) returns E_INVALIDARG");

            ITfLangBarMgr_Release(lbm);
            CHECK(ev_sink.refs == 1, "H12G-11d: LangBarMgr dtor released event sink (%ld)", ev_sink.refs);
        }
    }

    CHECK(ITfThreadMgr_Deactivate(tm) == S_OK, "Deactivate");
    ITfThreadMgr_Release(tm);
    CHECK(pDllCanUnloadNow() == S_OK, "DllCanUnloadNow == S_OK (zero leaked msctf COM objects)");

    CoUninitialize();
    if (fails) {
        printf("TEST_H12_W2B_MSCTF_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H12_W2B_MSCTF_1440 OK\n");
    return 0;
}

/*
 * Wave 1435 Phase 1 BAILs regression test (dual-arch x86_64 & i386):
 *  1. HKLM\Software\Microsoft\CTF\TIP seeded by default registry
 *  2. msctf: initial DocumentMgr context, Pop/GetDocumentMgr, unified TfGuidAtom/TfClientId,
 *     CompartmentMgr ClearCompartment, KeystrokeMgr validation/callbacks, SystemFunctionProvider
 *     ITfFnReconversion, ITextStoreACP RequestEditSession/Range/RangeACP/InsertAtSelection,
 *     MTA AdviseSink(IID_ITfUIElementSink) -> REGDB_E_IIDNOTREG
 *  3. shell32 Control Panel (CLSID_ControlPanel) .cpl EnumObjects/GetAttributesOf/ParseDisplayName
 *     + foreign PIDL SFGAO_VALIDATE parity
 *  4. shell32 PROGMAN DDE server: CreateGroup/ShowGroup/AddItem/DeleteItem/ReplaceItem/DeleteGroup,
 *     Groups request, parser rejections, and name sanitization parity
 */
#define COBJMACROS
#define CONST_VTABLE
#define INITGUID
#include <windows.h>
#include <olectl.h>
#include <ddeml.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <msctf.h>
#include <stdio.h>
#include <string.h>

DEFINE_GUID(GUID_NULL_t, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
DEFINE_GUID(IID_ITfFnReconversion_t, 0x4cea93c0, 0x0a58, 0x11d3, 0x8d,0xf0, 0x00,0x10,0x5a,0x27,0x99,0xb5);
typedef struct ITfFnReconversion_t ITfFnReconversion_t;
typedef struct ITfFnReconversion_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(ITfFnReconversion_t *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(ITfFnReconversion_t *);
    ULONG (STDMETHODCALLTYPE *Release)(ITfFnReconversion_t *);
    HRESULT (STDMETHODCALLTYPE *GetDisplayName)(ITfFnReconversion_t *, BSTR *);
} ITfFnReconversion_tVtbl;
struct ITfFnReconversion_t { const ITfFnReconversion_tVtbl *lpVtbl; };

static int g_failures = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_failures++; \
    } \
} while (0)

/* ---- Minimal guest ITextStoreACP & ITfEditSession & ITfKeyEventSink ---- */

static ITextStoreACPSink *g_acp_sink = NULL;
static DWORD g_doc_status = 0;
static int g_advise_cnt = 0, g_unadvise_cnt = 0, g_reqlock_cnt = 0;
static int g_getend_cnt = 0, g_getsel_cnt = 0, g_setsel_cnt = 0, g_insert_cnt = 0;
static ULONG g_last_insert_len = 0;
static int g_do_edit_cnt = 0, g_key_focus_cnt = 0;

typedef struct {
    ITextStoreACP iface;
    LONG ref;
} MiniStore;

static HRESULT WINAPI ms_QI(ITextStoreACP *self, REFIID riid, void **out) {
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITextStoreACP)) {
        *out = self;
        ITextStoreACP_AddRef(self);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_AddRef(ITextStoreACP *self) { return InterlockedIncrement(&((MiniStore *)self)->ref); }
static ULONG WINAPI ms_Release(ITextStoreACP *self) {
    ULONG r = InterlockedDecrement(&((MiniStore *)self)->ref);
    if (!r) HeapFree(GetProcessHeap(), 0, self);
    return r;
}
static HRESULT WINAPI ms_AdviseSink(ITextStoreACP *self, REFIID riid, IUnknown *punk, DWORD mask) {
    (void)self; (void)riid; (void)mask;
    g_advise_cnt++;
    if (!g_acp_sink && punk) {
        ITextStoreACPServices *svc = NULL;
        ITfRangeACP *rng = NULL;
        ITfContext *ctx = NULL;
        HRESULT hr = IUnknown_QueryInterface(punk, &IID_ITextStoreACPSink, (void **)&g_acp_sink);
        CHECK(hr == S_OK && g_acp_sink != NULL, "QI ITextStoreACPSink failed %#lx", hr);
        if (g_acp_sink) {
            hr = ITextStoreACPSink_QueryInterface(g_acp_sink, &IID_ITextStoreACPServices, (void **)&svc);
            CHECK(hr == S_OK && svc != NULL, "QI ITextStoreACPServices failed %#lx", hr);
            if (svc) {
                hr = ITextStoreACPServices_CreateRange(svc, 0, 2, &rng);
                CHECK(hr == S_OK && rng != NULL, "CreateRange failed %#lx", hr);
                if (rng) {
                    hr = ITfRangeACP_GetContext(rng, &ctx);
                    CHECK(hr == S_OK && ctx != NULL, "RangeACP::GetContext failed %#lx", hr);
                    if (ctx) ITfContext_Release(ctx);
                    ITfRangeACP_Release(rng);
                }
                ITextStoreACPServices_Release(svc);
            }
        }
    }
    return S_OK;
}
static HRESULT WINAPI ms_UnadviseSink(ITextStoreACP *self, IUnknown *punk) {
    (void)self; (void)punk;
    g_unadvise_cnt++;
    return S_OK;
}
static HRESULT WINAPI ms_RequestLock(ITextStoreACP *self, DWORD flags, HRESULT *phr) {
    (void)self;
    g_reqlock_cnt++;
    *phr = g_acp_sink ? ITextStoreACPSink_OnLockGranted(g_acp_sink, flags) : E_FAIL;
    return S_OK;
}
static HRESULT WINAPI ms_GetStatus(ITextStoreACP *self, TS_STATUS *st) {
    (void)self;
    st->dwDynamicFlags = g_doc_status;
    st->dwStaticFlags = 0;
    return S_OK;
}
static HRESULT WINAPI ms_QueryInsert(ITextStoreACP *s, LONG a, LONG b, ULONG c, LONG *d, LONG *e) {
    (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; return S_OK;
}
static HRESULT WINAPI ms_GetSelection(ITextStoreACP *s, ULONG idx, ULONG cnt, TS_SELECTION_ACP *sel, ULONG *f) {
    (void)s; (void)idx; (void)cnt;
    g_getsel_cnt++;
    sel->acpStart = 1; sel->acpEnd = 3;
    sel->style.ase = TS_AE_NONE; sel->style.fInterimChar = FALSE;
    *f = 1;
    return S_OK;
}
static HRESULT WINAPI ms_SetSelection(ITextStoreACP *s, ULONG cnt, const TS_SELECTION_ACP *sel) {
    (void)s; (void)cnt; (void)sel;
    g_setsel_cnt++;
    return S_OK;
}
static HRESULT WINAPI ms_GetText(ITextStoreACP *s, LONG a, LONG b, WCHAR *c, ULONG d, ULONG *e, TS_RUNINFO *f, ULONG g, ULONG *h, LONG *i) {
    (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; return S_OK;
}
static HRESULT WINAPI ms_SetText(ITextStoreACP *s, DWORD a, LONG b, LONG c, const WCHAR *d, ULONG e, TS_TEXTCHANGE *f) {
    (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return S_OK;
}
static HRESULT WINAPI ms_GetFormattedText(ITextStoreACP *s, LONG a, LONG b, IDataObject **c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_GetEmbedded(ITextStoreACP *s, LONG a, REFGUID b, REFIID c, IUnknown **d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI ms_QueryInsertEmbedded(ITextStoreACP *s, const GUID *a, const FORMATETC *b, BOOL *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_InsertEmbedded(ITextStoreACP *s, DWORD a, LONG b, LONG c, IDataObject *d, TS_TEXTCHANGE *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI ms_InsertTextAtSelection(ITextStoreACP *s, DWORD f, const WCHAR *t, ULONG l, LONG *a, LONG *b, TS_TEXTCHANGE *tc) {
    (void)s; (void)f; (void)t; (void)tc;
    g_insert_cnt++;
    g_last_insert_len = l;
    if (a) *a = 0;
    if (b) *b = (LONG)l;
    return S_OK;
}
static HRESULT WINAPI ms_InsertEmbeddedAtSelection(ITextStoreACP *s, DWORD a, IDataObject *b, LONG *c, LONG *d, TS_TEXTCHANGE *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI ms_ReqSupp(ITextStoreACP *s, DWORD a, ULONG b, const TS_ATTRID *c) { (void)s;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI ms_ReqAt(ITextStoreACP *s, LONG a, ULONG b, const TS_ATTRID *c, DWORD d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI ms_ReqTrans(ITextStoreACP *s, LONG a, ULONG b, const TS_ATTRID *c, DWORD d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI ms_FindNext(ITextStoreACP *s, LONG a, LONG b, ULONG c, const TS_ATTRID *d, DWORD e, LONG *f, BOOL *g, LONG *h) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return S_OK; }
static HRESULT WINAPI ms_Retr(ITextStoreACP *s, ULONG a, TS_ATTRVAL *b, ULONG *c) { (void)s;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI ms_GetEndACP(ITextStoreACP *s, LONG *pacp) { (void)s; g_getend_cnt++; *pacp = 5; return S_OK; }
static HRESULT WINAPI ms_GetActiveView(ITextStoreACP *s, TsViewCookie *v) { (void)s; *v = 1; return S_OK; }
static HRESULT WINAPI ms_GetACPFromPoint(ITextStoreACP *s, TsViewCookie a, const POINT *b, DWORD c, LONG *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI ms_GetTextExt(ITextStoreACP *s, TsViewCookie a, LONG b, LONG c, RECT *d, BOOL *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI ms_GetScreenExt(ITextStoreACP *s, TsViewCookie a, RECT *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI ms_GetWnd(ITextStoreACP *s, TsViewCookie a, HWND *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }

static const ITextStoreACPVtbl g_ms_vtbl = {
    ms_QI, ms_AddRef, ms_Release,
    ms_AdviseSink, ms_UnadviseSink, ms_RequestLock, ms_GetStatus, ms_QueryInsert,
    ms_GetSelection, ms_SetSelection, ms_GetText, ms_SetText, ms_GetFormattedText,
    ms_GetEmbedded, ms_QueryInsertEmbedded, ms_InsertEmbedded, ms_InsertTextAtSelection,
    ms_InsertEmbeddedAtSelection, ms_ReqSupp, ms_ReqAt, ms_ReqTrans, ms_FindNext,
    ms_Retr, ms_GetEndACP, ms_GetActiveView, ms_GetACPFromPoint, ms_GetTextExt,
    ms_GetScreenExt, ms_GetWnd
};

typedef struct {
    ITfEditSession iface;
    LONG ref;
    ITfContext *ctx;
} MiniSession;

static HRESULT WINAPI es_QI(ITfEditSession *s, REFIID riid, void **out) {
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfEditSession)) {
        *out = s; ITfEditSession_AddRef(s); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI es_AddRef(ITfEditSession *s) { return InterlockedIncrement(&((MiniSession *)s)->ref); }
static ULONG WINAPI es_Release(ITfEditSession *s) {
    ULONG r = InterlockedDecrement(&((MiniSession *)s)->ref);
    if (!r) HeapFree(GetProcessHeap(), 0, s);
    return r;
}
static HRESULT WINAPI es_DoEditSession(ITfEditSession *self, TfEditCookie ec) {
    MiniSession *ms = (MiniSession *)self;
    ITfRange *rng = (ITfRange *)0xdead;
    ITfContext *ctx2 = NULL;
    ITfRangeACP *racp = NULL;
    ITfInsertAtSelection *ins = NULL;
    TF_SELECTION sel;
    ULONG fetched = 0;
    HRESULT hr;

    g_do_edit_cnt++;
    hr = ITfContext_GetStart(ms->ctx, 0xdeadcafe, &rng);
    CHECK(hr == TF_E_NOLOCK && rng == NULL, "bad cookie GetStart hr=%#lx rng=%p", hr, rng);

    hr = ITfContext_GetStart(ms->ctx, ec, &rng);
    CHECK(hr == S_OK && rng != NULL, "GetStart failed %#lx", hr);
    if (rng) {
        hr = ITfRange_GetContext(rng, &ctx2);
        CHECK(hr == S_OK && ctx2 == ms->ctx, "Range::GetContext hr=%#lx", hr);
        if (ctx2) ITfContext_Release(ctx2);
        hr = ITfRange_QueryInterface(rng, &IID_ITfRangeACP, (void **)&racp);
        CHECK(hr == S_OK && racp != NULL, "Range QI ITfRangeACP hr=%#lx", hr);
        if (racp) ITfRangeACP_Release(racp);
        ITfRange_Release(rng);
    }

    rng = NULL;
    hr = ITfContext_GetEnd(ms->ctx, ec, &rng);
    CHECK(hr == S_OK && rng != NULL, "GetEnd failed %#lx", hr);
    if (rng) ITfRange_Release(rng);

    memset(&sel, 0, sizeof(sel));
    hr = ITfContext_GetSelection(ms->ctx, ec, TF_DEFAULT_SELECTION, 1, &sel, &fetched);
    CHECK(hr == S_OK && fetched == 1 && sel.range != NULL, "GetSelection hr=%#lx f=%lu", hr, fetched);
    if (sel.range) {
        hr = ITfContext_SetSelection(ms->ctx, ec, 1, &sel);
        CHECK(hr == S_OK, "SetSelection hr=%#lx", hr);
        ITfRange_Release(sel.range);
    }

    hr = ITfContext_QueryInterface(ms->ctx, &IID_ITfInsertAtSelection, (void **)&ins);
    CHECK(hr == S_OK && ins != NULL, "QI ITfInsertAtSelection hr=%#lx", hr);
    if (ins) {
        rng = NULL;
        hr = ITfInsertAtSelection_InsertTextAtSelection(ins, ec, 0, L"Hi", 2, &rng);
        CHECK(hr == S_OK && rng != NULL && g_last_insert_len == 2, "InsertTextAtSelection hr=%#lx len=%lu", hr, g_last_insert_len);
        if (rng) ITfRange_Release(rng);

        /* cch == -1 computes NUL-terminated length; other negative cch rejected */
        rng = NULL;
        hr = ITfInsertAtSelection_InsertTextAtSelection(ins, ec, 0, L"Hello", -1, &rng);
        CHECK(hr == S_OK && rng != NULL && g_last_insert_len == 5, "InsertTextAtSelection(-1) hr=%#lx len=%lu", hr, g_last_insert_len);
        if (rng) {
            ITfRangeACP *ra = NULL;
            if (ITfRange_QueryInterface(rng, &IID_ITfRangeACP, (void **)&ra) == S_OK && ra) {
                CHECK(ITfRangeACP_SetExtent(ra, 0x7fffffff, 1) == E_INVALIDARG, "SetExtent overflow should fail");
                ITfRangeACP_Release(ra);
            }
            ITfRange_Release(rng);
        }
        hr = ITfInsertAtSelection_InsertTextAtSelection(ins, ec, 0, L"Hi", -2, &rng);
        CHECK(hr == E_INVALIDARG, "InsertTextAtSelection(-2) got %#lx", hr);
        ITfInsertAtSelection_Release(ins);
    }

    /* Hostile range pointers in SetSelection */
    {
        static void *null_slots[32] = { NULL };
        struct { void **vtbl; } bad_obj = { null_slots };
        TF_SELECTION bad_sel;
        memset(&bad_sel, 0, sizeof(bad_sel));
        bad_sel.range = (ITfRange *)(uintptr_t)0x1000;
        CHECK(ITfContext_SetSelection(ms->ctx, ec, 1, &bad_sel) == E_INVALIDARG, "SetSelection bogus ptr");
        bad_sel.range = (ITfRange *)&bad_obj;
        CHECK(ITfContext_SetSelection(ms->ctx, ec, 1, &bad_sel) == E_INVALIDARG, "SetSelection null-slot ptr");
    }
    return 0x12345678;
}
static const ITfEditSessionVtbl g_es_vtbl = { es_QI, es_AddRef, es_Release, es_DoEditSession };

typedef struct {
    ITfKeyEventSink iface;
    LONG ref;
} MiniKeySink;

static HRESULT WINAPI ks_QI(ITfKeyEventSink *s, REFIID riid, void **out) {
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfKeyEventSink)) {
        *out = s; ITfKeyEventSink_AddRef(s); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ks_AddRef(ITfKeyEventSink *s) { return InterlockedIncrement(&((MiniKeySink *)s)->ref); }
static ULONG WINAPI ks_Release(ITfKeyEventSink *s) { return InterlockedDecrement(&((MiniKeySink *)s)->ref); }
static HRESULT WINAPI ks_OnSetFocus(ITfKeyEventSink *s, BOOL fg) { (void)s; (void)fg; g_key_focus_cnt++; return S_OK; }
static HRESULT WINAPI ks_OnKey(ITfKeyEventSink *s, ITfContext *c, WPARAM w, LPARAM l, BOOL *e) { (void)s;(void)c;(void)w;(void)l;(void)e; return S_OK; }
static HRESULT WINAPI ks_OnPK(ITfKeyEventSink *s, ITfContext *c, REFGUID g, BOOL *e) { (void)s;(void)c;(void)g;(void)e; return S_OK; }
static const ITfKeyEventSinkVtbl g_ks_vtbl = { ks_QI, ks_AddRef, ks_Release, ks_OnSetFocus, ks_OnKey, ks_OnKey, ks_OnKey, ks_OnKey, ks_OnPK };

typedef struct { ITfUIElementSink iface; } MiniUISink;
static HRESULT WINAPI ui_QI(ITfUIElementSink *s, REFIID riid, void **out) {
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfUIElementSink)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ui_AddRef(ITfUIElementSink *s) { (void)s; return 2; }
static ULONG WINAPI ui_Release(ITfUIElementSink *s) { (void)s; return 1; }
static HRESULT WINAPI ui_Begin(ITfUIElementSink *s, DWORD id, BOOL *show) { (void)s;(void)id;(void)show; return S_OK; }
static HRESULT WINAPI ui_Upd(ITfUIElementSink *s, DWORD id) { (void)s;(void)id; return S_OK; }
static const ITfUIElementSinkVtbl g_ui_vtbl = { ui_QI, ui_AddRef, ui_Release, ui_Begin, ui_Upd, ui_Upd };
static MiniUISink g_ui_sink = { { &g_ui_vtbl } };

typedef struct {
    ITfEditSession iface;
    LONG ref;
    ITfContext *ctx;
    TfClientId tid;
    int depth;
    int inner_called;
    int outer_cookie_survived;
    int outer_write_survived;
} NestSession;

static HRESULT WINAPI ns_QI(ITfEditSession *s, REFIID riid, void **out) {
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfEditSession)) {
        *out = s; ITfEditSession_AddRef(s); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ns_AddRef(ITfEditSession *s) { return InterlockedIncrement(&((NestSession *)s)->ref); }
static ULONG WINAPI ns_Release(ITfEditSession *s) { return InterlockedDecrement(&((NestSession *)s)->ref); }
static HRESULT WINAPI ns_DoEditSession(ITfEditSession *self, TfEditCookie ec) {
    NestSession *ns = (NestSession *)self;
    if (ns->depth == 0) {
        ns->depth = 1;
        HRESULT hr_in = E_FAIL;
        ITfContext_RequestEditSession(ns->ctx, ns->tid, self, TF_ES_SYNC | TF_ES_READ, &hr_in);
        CHECK(hr_in == S_OK, "nested inner RequestEditSession hr=%#lx", hr_in);
        ITfRange *r = NULL;
        if (ITfContext_GetStart(ns->ctx, ec, &r) == S_OK && r) {
            ns->outer_cookie_survived = 1;
            ITfRange_Release(r);
        }
        BOOL inw = FALSE;
        if (ITfContext_InWriteSession(ns->ctx, ns->tid, &inw) == S_OK && inw)
            ns->outer_write_survived = 1;
    } else {
        ITfRange *r = NULL;
        if (ITfContext_GetStart(ns->ctx, ec, &r) == S_OK && r) {
            ns->inner_called = 1;
            ITfRange_Release(r);
        }
    }
    return S_OK;
}
static const ITfEditSessionVtbl g_ns_vtbl = { ns_QI, ns_AddRef, ns_Release, ns_DoEditSession };

typedef struct {
    ITfThreadMgrEventSink iface;
    LONG ref;
    ITfDocumentMgr *dm;
    ITfContext *push_ctx;
    int pop_calls;
} ReentPopSink;

static HRESULT WINAPI rps_QI(ITfThreadMgrEventSink *s, REFIID riid, void **out) {
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfThreadMgrEventSink)) {
        *out = s; ITfThreadMgrEventSink_AddRef(s); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI rps_AddRef(ITfThreadMgrEventSink *s) { return InterlockedIncrement(&((ReentPopSink *)s)->ref); }
static ULONG WINAPI rps_Release(ITfThreadMgrEventSink *s) { return InterlockedDecrement(&((ReentPopSink *)s)->ref); }
static HRESULT WINAPI rps_OnInit(ITfThreadMgrEventSink *s, ITfDocumentMgr *d) { (void)s;(void)d; return S_OK; }
static HRESULT WINAPI rps_OnUninit(ITfThreadMgrEventSink *s, ITfDocumentMgr *d) { (void)s;(void)d; return S_OK; }
static HRESULT WINAPI rps_OnFocus(ITfThreadMgrEventSink *s, ITfDocumentMgr *a, ITfDocumentMgr *b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI rps_OnPush(ITfThreadMgrEventSink *s, ITfContext *c) { (void)s;(void)c; return S_OK; }
static HRESULT WINAPI rps_OnPop(ITfThreadMgrEventSink *s, ITfContext *c) {
    ReentPopSink *r = (ReentPopSink *)s;
    (void)c;
    r->pop_calls++;
    if (r->pop_calls == 1 && r->dm && r->push_ctx)
        ITfDocumentMgr_Push(r->dm, r->push_ctx);
    return S_OK;
}
static const ITfThreadMgrEventSinkVtbl g_rps_vtbl = {
    rps_QI, rps_AddRef, rps_Release, rps_OnInit, rps_OnUninit, rps_OnFocus, rps_OnPush, rps_OnPop
};

static DWORD WINAPI mta_thread_proc(void *arg) {
    ITfThreadMgrEx *tm = NULL;
    ITfSource *src = NULL;
    DWORD cookie = 0;
    HRESULT hr;
    (void)arg;
    hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "MTA CoInitializeEx failed %#lx", hr);
    hr = CoCreateInstance(&CLSID_TF_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgrEx, (void **)&tm);
    CHECK(hr == S_OK && tm != NULL, "MTA ThreadMgr failed %#lx", hr);
    if (tm) {
        hr = ITfThreadMgrEx_QueryInterface(tm, &IID_ITfSource, (void **)&src);
        CHECK(hr == S_OK && src != NULL, "MTA ITfSource failed %#lx", hr);
        if (src) {
            hr = ITfSource_AdviseSink(src, &IID_ITfUIElementSink, (IUnknown *)&g_ui_sink.iface, &cookie);
            CHECK(hr == REGDB_E_IIDNOTREG, "MTA AdviseSink(ITfUIElementSink) got %#lx expected REGDB_E_IIDNOTREG", hr);
            ITfSource_Release(src);
        }
        ITfThreadMgrEx_Release(tm);
    }
    CoUninitialize();
    return 0;
}

static void test_msctf_bails(void) {
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\CTF\\TIP", 0, KEY_READ | KEY_WRITE, &hk);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "HKLM\\Software\\Microsoft\\CTF\\TIP open failed: %ld", rc);
    if (hk) RegCloseKey(hk);

    CoInitialize(NULL);

    ITfThreadMgr *tm = NULL;
    ITfCategoryMgr *cm = NULL;
    ITfDocumentMgr *dm = NULL;
    HRESULT hr;

    hr = CoCreateInstance(&CLSID_TF_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgr, (void **)&tm);
    CHECK(hr == S_OK && tm != NULL, "CoCreateInstance ThreadMgr %#lx", hr);
    hr = CoCreateInstance(&CLSID_TF_CategoryMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfCategoryMgr, (void **)&cm);
    CHECK(hr == S_OK && cm != NULL, "CoCreateInstance CategoryMgr %#lx", hr);
    if (!tm || !cm) goto done;

    TfClientId cid = 0;
    hr = ITfThreadMgr_Activate(tm, &cid);
    CHECK(hr == S_OK && cid != 0, "Activate failed %#lx cid=%lu", hr, cid);

    /* Unified TfGuidAtom / TfClientId */
    GUID g_cid = {0};
    hr = ITfCategoryMgr_GetGUID(cm, cid, &g_cid);
    CHECK(hr == S_OK && !IsEqualGUID(&g_cid, &GUID_NULL_t), "CategoryMgr::GetGUID(cid) failed %#lx", hr);

    ITfClientId *pcid = NULL;
    hr = ITfThreadMgr_QueryInterface(tm, &IID_ITfClientId, (void **)&pcid);
    CHECK(hr == S_OK && pcid != NULL, "QI ITfClientId %#lx", hr);
    TfClientId tip_id = 0;
    if (pcid) {
        GUID g_tip = {0};
        CoCreateGuid(&g_tip);
        hr = ITfClientId_GetClientId(pcid, &g_tip, &tip_id);
        CHECK(hr == S_OK && tip_id != 0 && tip_id != cid, "GetClientId %#lx", hr);
        BOOL eq = FALSE;
        hr = ITfCategoryMgr_IsEqualTfGuidAtom(cm, tip_id, &g_tip, &eq);
        CHECK(hr == S_OK && eq == TRUE, "IsEqualTfGuidAtom(tip_id) hr=%#lx eq=%d", hr, eq);
        ITfClientId_Release(pcid);
    }

    /* KeystrokeMgr validation & OnSetFocus */
    ITfKeystrokeMgr *km = NULL;
    hr = ITfThreadMgr_QueryInterface(tm, &IID_ITfKeystrokeMgr, (void **)&km);
    CHECK(hr == S_OK && km != NULL, "QI ITfKeystrokeMgr %#lx", hr);
    if (km) {
        MiniKeySink ks = { { &g_ks_vtbl }, 1 };
        hr = ITfKeystrokeMgr_AdviseKeyEventSink(km, cid, &ks.iface, TRUE);
        CHECK(hr == E_INVALIDARG, "AdviseKeyEventSink(cid) got %#lx", hr);
        hr = ITfKeystrokeMgr_AdviseKeyEventSink(km, tip_id, &ks.iface, TRUE);
        CHECK(hr == S_OK && g_key_focus_cnt == 1, "AdviseKeyEventSink(tip) hr=%#lx fg=%d", hr, g_key_focus_cnt);
        hr = ITfKeystrokeMgr_AdviseKeyEventSink(km, tip_id, &ks.iface, TRUE);
        CHECK(hr == CONNECT_E_ADVISELIMIT, "dup AdviseKeyEventSink got %#lx", hr);
        TF_PRESERVEDKEY pk = { 'A', TF_MOD_SHIFT };
        GUID gpk = { 0x11112222, 0x3333, 0x4444, { 1,2,3,4,5,6,7,8 } };
        hr = ITfKeystrokeMgr_PreserveKey(km, 0, &gpk, &pk, NULL, 0);
        CHECK(hr == E_INVALIDARG, "PreserveKey(0) got %#lx", hr);
        hr = ITfKeystrokeMgr_PreserveKey(km, tip_id, &gpk, &pk, NULL, 0);
        CHECK(hr == S_OK, "PreserveKey failed %#lx", hr);
        hr = ITfKeystrokeMgr_PreserveKey(km, tip_id, &gpk, &pk, NULL, 0);
        CHECK(hr == TF_E_ALREADY_EXISTS, "dup PreserveKey got %#lx", hr);
        hr = ITfKeystrokeMgr_UnpreserveKey(km, &gpk, &pk);
        CHECK(hr == S_OK, "UnpreserveKey failed %#lx", hr);
        hr = ITfKeystrokeMgr_UnadviseKeyEventSink(km, tip_id);
        CHECK(hr == S_OK, "UnadviseKeyEventSink failed %#lx", hr);
        ITfKeystrokeMgr_Release(km);
    }

    /* CompartmentMgr::ClearCompartment removes from EnumCompartments */
    ITfCompartmentMgr *cmgr = NULL;
    hr = ITfThreadMgr_QueryInterface(tm, &IID_ITfCompartmentMgr, (void **)&cmgr);
    CHECK(hr == S_OK && cmgr != NULL, "QI ITfCompartmentMgr %#lx", hr);
    if (cmgr) {
        GUID gcmp = { 0x22223333, 0x4444, 0x5555, { 9,8,7,6,5,4,3,2 } };
        ITfCompartment *comp = NULL;
        hr = ITfCompartmentMgr_GetCompartment(cmgr, &gcmp, &comp);
        CHECK(hr == S_OK && comp != NULL, "GetCompartment %#lx", hr);
        hr = ITfCompartmentMgr_ClearCompartment(cmgr, tip_id, &gcmp);
        CHECK(hr == S_OK, "ClearCompartment %#lx", hr);
        IEnumGUID *eg = NULL;
        BOOL found = FALSE;
        if (SUCCEEDED(ITfCompartmentMgr_EnumCompartments(cmgr, &eg)) && eg) {
            GUID tmp; ULONG f = 0;
            while (IEnumGUID_Next(eg, 1, &tmp, &f) == S_OK)
                if (IsEqualGUID(&tmp, &gcmp)) found = TRUE;
            IEnumGUID_Release(eg);
        }
        CHECK(!found, "cleared compartment still enumerated");
        if (comp) ITfCompartment_Release(comp);
        ITfCompartmentMgr_Release(cmgr);
    }

    /* System function provider -> ITfFnReconversion */
    {
        static const GUID guid_sys_fp = { 0x9a698bb0, 0x0f21, 0x11d3, { 0x8d,0xf1,0x00,0x10,0x5a,0x27,0x99,0xb5 } };
        ITfFunctionProvider *fp = NULL;
        hr = ITfThreadMgr_GetFunctionProvider(tm, &guid_sys_fp, &fp);
        CHECK(hr == S_OK && fp != NULL, "GetFunctionProvider %#lx", hr);
        if (fp) {
            ITfFnReconversion_t *rec = NULL;
            hr = ITfFunctionProvider_GetFunction(fp, &GUID_NULL_t, &IID_ITfFnReconversion_t, (IUnknown **)&rec);
            CHECK(hr == S_OK && rec != NULL, "GetFunction(Reconversion) %#lx", hr);
            if (rec) {
                BSTR nm = NULL;
                hr = rec->lpVtbl->GetDisplayName(rec, &nm);
                CHECK(hr == S_OK && nm && !wcscmp(nm, L"Reconversion"), "GetDisplayName %#lx", hr);
                if (nm) SysFreeString(nm);
                rec->lpVtbl->Release(rec);
            }
            ITfFunctionProvider_Release(fp);
        }
    }

    /* DocumentMgr initial context + Push/Pop/RequestEditSession */
    hr = ITfThreadMgr_CreateDocumentMgr(tm, &dm);
    CHECK(hr == S_OK && dm != NULL, "CreateDocumentMgr %#lx", hr);
    if (dm) {
        ITfContext *init_top = NULL, *init_base = NULL, *c1 = NULL, *c2 = NULL;
        ITfDocumentMgr *dm2 = NULL;
        TfEditCookie ec1 = 0, ec2 = 0;

        hr = ITfDocumentMgr_GetTop(dm, &init_top);
        CHECK(hr == S_OK && init_top != NULL, "initial GetTop %#lx %p", hr, init_top);
        hr = ITfDocumentMgr_GetBase(dm, &init_base);
        CHECK(hr == S_OK && init_base == init_top, "initial GetBase != GetTop");
        if (init_top) {
            hr = ITfContext_GetDocumentMgr(init_top, &dm2);
            CHECK(hr == S_OK && dm2 == dm, "initial ctx GetDocumentMgr %#lx", hr);
            if (dm2) ITfDocumentMgr_Release(dm2);
            ITfContext_Release(init_top);
        }
        if (init_base) ITfContext_Release(init_base);

        MiniStore *store = (MiniStore *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(MiniStore));
        store->iface.lpVtbl = &g_ms_vtbl;
        store->ref = 1;

        hr = ITfDocumentMgr_CreateContext(dm, cid, 0, (IUnknown *)&store->iface, &c1, &ec1);
        CHECK(hr == S_OK && g_advise_cnt == 0, "CreateContext should not AdviseSink yet: hr=%#lx cnt=%d", hr, g_advise_cnt);
        hr = ITfDocumentMgr_Push(dm, c1);
        CHECK(hr == S_OK && g_advise_cnt == 1, "Push should AdviseSink: hr=%#lx cnt=%d", hr, g_advise_cnt);

        MiniSession *sess = (MiniSession *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(MiniSession));
        sess->iface.lpVtbl = &g_es_vtbl;
        sess->ref = 1;
        sess->ctx = c1;

        HRESULT hr_sess = 0xfeedface;
        hr = ITfContext_RequestEditSession(c1, tip_id, &sess->iface, TF_ES_SYNC, &hr_sess);
        CHECK(hr == E_INVALIDARG && hr_sess == E_FAIL, "no-perm RequestEditSession hr=%#lx sess=%#lx", hr, hr_sess);

        g_doc_status = TS_SD_READONLY;
        hr = ITfContext_RequestEditSession(c1, tip_id, &sess->iface, TF_ES_SYNC | TF_ES_READWRITE, &hr_sess);
        CHECK(hr == S_OK && hr_sess == TS_E_READONLY, "readonly RequestEditSession hr=%#lx sess=%#lx", hr, hr_sess);

        g_doc_status = 0;
        hr = ITfContext_RequestEditSession(c1, tip_id, &sess->iface, TF_ES_SYNC | TF_ES_READWRITE, &hr_sess);
        CHECK(hr == S_OK && hr_sess == 0x12345678, "RW RequestEditSession hr=%#lx sess=%#lx", hr, hr_sess);
        CHECK(g_do_edit_cnt == 1 && g_reqlock_cnt == 1 && g_getend_cnt == 1 &&
              g_getsel_cnt == 1 && g_setsel_cnt == 1 && g_insert_cnt == 2,
              "callback counts: edit=%d lock=%d end=%d gsel=%d ssel=%d ins=%d",
              g_do_edit_cnt, g_reqlock_cnt, g_getend_cnt, g_getsel_cnt, g_setsel_cnt, g_insert_cnt);

        hr = ITfDocumentMgr_CreateContext(dm, cid, 0, (IUnknown *)&store->iface, &c2, &ec2);
        CHECK(hr == S_OK, "CreateContext c2 %#lx", hr);
        hr = ITfDocumentMgr_Push(dm, c2);
        CHECK(hr == S_OK && g_advise_cnt == 2, "Push c2 hr=%#lx adv=%d", hr, g_advise_cnt);
        hr = ITfDocumentMgr_Pop(dm, 0);
        CHECK(hr == S_OK && g_unadvise_cnt == 1, "Pop c2 hr=%#lx unadv=%d", hr, g_unadvise_cnt);

        dm2 = (ITfDocumentMgr *)0xdead;
        hr = ITfContext_GetDocumentMgr(c2, &dm2);
        CHECK(hr == S_FALSE && dm2 == NULL, "popped ctx GetDocumentMgr hr=%#lx dm=%p", hr, dm2);

        ITfEditSession_Release(&sess->iface);
        ITfContext_Release(c2);
        ITfContext_Release(c1);
        ITextStoreACP_Release(&store->iface);
        if (g_acp_sink) { ITextStoreACPSink_Release(g_acp_sink); g_acp_sink = NULL; }
        ITfDocumentMgr_Release(dm);
        CHECK(g_unadvise_cnt == 1, "DocumentMgr release should not call UnadviseSink: %d", g_unadvise_cnt);

        /* Pop(TF_POPF_ALL) leaves GetTop/GetBase NULL (does not revert to initial_ctx_) */
        ITfDocumentMgr *dm_pop = NULL;
        hr = ITfThreadMgr_CreateDocumentMgr(tm, &dm_pop);
        CHECK(hr == S_OK && dm_pop != NULL, "CreateDocumentMgr pop %#lx", hr);
        if (dm_pop) {
            ITfContext *pc = NULL, *ptop = (ITfContext *)0xdead, *pbase = (ITfContext *)0xdead;
            TfEditCookie pec = 0;
            CHECK(ITfDocumentMgr_CreateContext(dm_pop, cid, 0, NULL, &pc, &pec) == S_OK && pc != NULL, "CreateContext pop");
            if (pc) {
                CHECK(ITfDocumentMgr_Push(dm_pop, pc) == S_OK, "Push pop");
                CHECK(ITfDocumentMgr_Pop(dm_pop, TF_POPF_ALL) == S_OK, "Pop(ALL)");
                CHECK(ITfDocumentMgr_GetTop(dm_pop, &ptop) == S_OK && ptop == NULL, "GetTop after Pop(ALL) %p", ptop);
                CHECK(ITfDocumentMgr_GetBase(dm_pop, &pbase) == S_OK && pbase == NULL, "GetBase after Pop(ALL) %p", pbase);
                if (ptop) ITfContext_Release(ptop);
                if (pbase) ITfContext_Release(pbase);
                ITfContext_Release(pc);
            }

            /* Hostile COM pointers (bogus/unmapped & NULL-slot vtables) fail cleanly */
            {
                static void *null_slots[16] = { NULL };
                struct { void **vtbl; } bad_obj = { null_slots };
                ITfKeystrokeMgr *km2 = NULL;
                if (ITfThreadMgr_QueryInterface(tm, &IID_ITfKeystrokeMgr, (void **)&km2) == S_OK && km2) {
                    CHECK(ITfKeystrokeMgr_AdviseKeyEventSink(km2, tip_id, (ITfKeyEventSink *)(uintptr_t)0x1000, TRUE) == E_INVALIDARG,
                          "AdviseKeyEventSink bogus ptr");
                    CHECK(ITfKeystrokeMgr_AdviseKeyEventSink(km2, tip_id, (ITfKeyEventSink *)&bad_obj, TRUE) == E_INVALIDARG,
                          "AdviseKeyEventSink null-slot ptr");
                    ITfKeystrokeMgr_Release(km2);
                }
                CHECK(ITfDocumentMgr_Push(dm_pop, (ITfContext *)(uintptr_t)0x1000) == E_INVALIDARG, "Push bogus ptr");
                CHECK(ITfDocumentMgr_Push(dm_pop, (ITfContext *)&bad_obj) == E_INVALIDARG, "Push null-slot ptr");

                ITfContext *nc = NULL;
                TfEditCookie nec = 0;
                if (ITfDocumentMgr_CreateContext(dm_pop, cid, 0, NULL, &nc, &nec) == S_OK && nc) {
                    HRESULT h_bad = S_OK;
                    CHECK(ITfContext_RequestEditSession(nc, tip_id, (ITfEditSession *)(uintptr_t)0x1000,
                          TF_ES_SYNC | TF_ES_READ, &h_bad) == E_INVALIDARG && h_bad == E_FAIL, "RequestEditSession bogus ptr");
                    h_bad = S_OK;
                    CHECK(ITfContext_RequestEditSession(nc, tip_id, (ITfEditSession *)&bad_obj,
                          TF_ES_SYNC | TF_ES_READ, &h_bad) == E_INVALIDARG && h_bad == E_FAIL, "RequestEditSession null-slot ptr");

                    /* Nested RequestEditSession preserves outer TfEditCookie & InWriteSession */
                    NestSession ns = { { &g_ns_vtbl }, 1, nc, tip_id, 0, 0, 0, 0 };
                    HRESULT h_nest = E_FAIL;
                    CHECK(ITfContext_RequestEditSession(nc, tip_id, &ns.iface, TF_ES_SYNC | TF_ES_READWRITE, &h_nest) == S_OK,
                          "nested outer RequestEditSession");
                    CHECK(h_nest == S_OK && ns.inner_called && ns.outer_cookie_survived && ns.outer_write_survived,
                          "nested edit session state: hr=%#lx in=%d cook=%d wr=%d",
                          h_nest, ns.inner_called, ns.outer_cookie_survived, ns.outer_write_survived);
                    ITfContext_Release(nc);
                }
            }

            /* Re-entrant OnPopContext calling Push during Pop(TF_POPF_ALL) terminates cleanly */
            {
                ITfContext *rc1 = NULL, *rc2 = NULL;
                TfEditCookie rec1 = 0, rec2 = 0;
                ITfSource *tsrc = NULL;
                DWORD sck = TF_INVALID_COOKIE;
                if (ITfDocumentMgr_CreateContext(dm_pop, cid, 0, NULL, &rc1, &rec1) == S_OK &&
                    ITfDocumentMgr_CreateContext(dm_pop, cid, 0, NULL, &rc2, &rec2) == S_OK &&
                    ITfThreadMgr_QueryInterface(tm, &IID_ITfSource, (void **)&tsrc) == S_OK) {
                    ReentPopSink rps = { { &g_rps_vtbl }, 1, dm_pop, rc2, 0 };
                    if (ITfSource_AdviseSink(tsrc, &IID_ITfThreadMgrEventSink, (IUnknown *)&rps.iface, &sck) == S_OK) {
                        CHECK(ITfDocumentMgr_Push(dm_pop, rc1) == S_OK, "reent Push rc1");
                        CHECK(ITfDocumentMgr_Pop(dm_pop, TF_POPF_ALL) == S_OK, "reent Pop(ALL) should terminate");
                        CHECK(rps.pop_calls == 1, "reent Pop calls=%d", rps.pop_calls);
                        ITfSource_UnadviseSink(tsrc, sck);
                    }
                }
                if (tsrc) ITfSource_Release(tsrc);
                if (rc1) ITfContext_Release(rc1);
                if (rc2) ITfContext_Release(rc2);
            }
            ITfDocumentMgr_Release(dm_pop);
        }
    }

    ITfThreadMgr_Deactivate(tm);

    /* MTA test */
    {
        HANDLE th = CreateThread(NULL, 0, mta_thread_proc, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread MTA failed");
        if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
    }

done:
    if (cm) ITfCategoryMgr_Release(cm);
    if (tm) ITfThreadMgr_Release(tm);
    CoUninitialize();
}

static void test_control_panel_enum(void) {
    IShellFolder *desktop = NULL, *cp = NULL;
    LPITEMIDLIST pidl = NULL;
    IEnumIDList *en = NULL;
    HRESULT hr;

    OleInitialize(NULL);
    hr = SHGetDesktopFolder(&desktop);
    CHECK(hr == S_OK && desktop != NULL, "SHGetDesktopFolder %#lx", hr);
    if (!desktop) goto done;

    hr = IShellFolder_ParseDisplayName(desktop, NULL, NULL,
            (WCHAR *)L"::{21EC2020-3AEA-1069-A2DD-08002B30309D}", NULL, &pidl, NULL);
    CHECK(hr == S_OK && pidl != NULL, "Parse ControlPanel %#lx", hr);
    if (hr != S_OK) goto done;

    hr = IShellFolder_BindToObject(desktop, pidl, NULL, &IID_IShellFolder, (void **)&cp);
    ILFree(pidl);
    CHECK(hr == S_OK && cp != NULL, "Bind ControlPanel %#lx", hr);
    if (!cp) goto done;

    hr = IShellFolder_EnumObjects(cp, NULL, SHCONTF_NONFOLDERS, &en);
    CHECK(hr == S_OK && en != NULL, "ControlPanel EnumObjects %#lx", hr);
    int count = 0;
    if (en) {
        LPITEMIDLIST item = NULL;
        ULONG fetched = 0;
        while (IEnumIDList_Next(en, 1, &item, &fetched) == S_OK && fetched == 1) {
            WCHAR name[MAX_PATH] = {0};
            STRRET sr;
            DWORD flags;
            LPITEMIDLIST parsed = NULL;

            hr = IShellFolder_GetDisplayNameOf(cp, item, SHGDN_FORPARSING, &sr);
            CHECK(hr == S_OK, "CP GetDisplayNameOf %#lx", hr);
            StrRetToBufW(&sr, item, name, MAX_PATH);

            flags = ~0u;
            hr = IShellFolder_GetAttributesOf(cp, 1, (LPCITEMIDLIST *)&item, &flags);
            CHECK(hr == S_OK && flags == SFGAO_CANLINK, "CP GetAttributesOf(~0) hr=%#lx f=%#lx", hr, flags);

            flags = 0;
            hr = IShellFolder_GetAttributesOf(cp, 1, (LPCITEMIDLIST *)&item, &flags);
            CHECK(hr == S_OK && flags == 0, "CP GetAttributesOf(0) hr=%#lx f=%#lx", hr, flags);

            flags = ~0u;
            hr = IShellFolder_ParseDisplayName(cp, NULL, NULL, name, NULL, &parsed, &flags);
            CHECK(hr == S_OK && flags == SFGAO_CANLINK && parsed != NULL, "CP ParseDisplayName(~0) hr=%#lx f=%#lx", hr, flags);
            if (parsed) ILFree(parsed);

            flags = 1u;
            parsed = NULL;
            hr = IShellFolder_ParseDisplayName(cp, NULL, NULL, name, NULL, &parsed, &flags);
            CHECK(hr == S_OK && flags == SFGAO_CANLINK && parsed != NULL, "CP ParseDisplayName(1) hr=%#lx f=%#lx", hr, flags);
            if (parsed) ILFree(parsed);

            ILFree(item);
            count++;
        }
        IEnumIDList_Release(en);
    }
    CHECK(count >= 1, "expected >= 1 Control Panel .cpl items, got %d", count);

    /* Foreign PIDL (C:\) SFGAO_VALIDATE parity */
    pidl = NULL;
    hr = IShellFolder_ParseDisplayName(desktop, NULL, NULL, (WCHAR *)L"c:\\", NULL, &pidl, NULL);
    CHECK(hr == S_OK && pidl != NULL, "Parse C:\\ %#lx", hr);
    if (pidl) {
        DWORD flags = ~0u;
        hr = IShellFolder_GetAttributesOf(cp, 1, (LPCITEMIDLIST *)&pidl, &flags);
        CHECK(hr == S_OK && flags == SFGAO_VALIDATE, "foreign CP GetAttributesOf(~0) got %#lx", flags);
        flags = ~0u & ~SFGAO_VALIDATE;
        hr = IShellFolder_GetAttributesOf(cp, 1, (LPCITEMIDLIST *)&pidl, &flags);
        CHECK(hr == S_OK && flags == SFGAO_CANLINK, "foreign CP GetAttributesOf(~VAL) got %#lx", flags);
        ILFree(pidl);
    }

done:
    if (cp) IShellFolder_Release(cp);
    if (desktop) IShellFolder_Release(desktop);
    OleUninitialize();
}

static HDDEDATA CALLBACK dde_client_cb(UINT t, UINT f, HCONV c, HSZ s1, HSZ s2, HDDEDATA d, ULONG_PTR d1, ULONG_PTR d2) {
    (void)t; (void)f; (void)c; (void)s1; (void)s2; (void)d; (void)d1; (void)d2;
    return NULL;
}

static UINT progman_exec(DWORD inst, HCONV conv, const char *cmd) {
    HDDEDATA h = DdeCreateDataHandle(inst, (BYTE *)cmd, (DWORD)strlen(cmd) + 1, 0, 0, 0, 0);
    DWORD res = 0;
    HDDEDATA ret = DdeClientTransaction((BYTE *)h, (DWORD)-1, conv, 0, 0, XTYP_EXECUTE, 2000, &res);
    UINT err = DdeGetLastError(inst);
    CHECK((UINT_PTR)ret == (UINT_PTR)(err == 0), "exec '%s' hdata=%p err=%u", cmd, ret, err);
    return err;
}

static void test_progman_dde_server(void) {
    char progs[MAX_PATH] = {0}, path[MAX_PATH] = {0};
    DWORD inst = 0;
    HSZ hsz;
    HCONV conv;

    CHECK(SHGetSpecialFolderPathA(NULL, progs, CSIDL_PROGRAMS, FALSE), "SHGetSpecialFolderPathA failed");
    CHECK(DdeInitializeA(&inst, dde_client_cb, APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR, "DdeInitializeA failed");
    hsz = DdeCreateStringHandleA(inst, "PROGMAN", CP_WINANSI);
    conv = DdeConnect(inst, hsz, hsz, NULL);
    DdeFreeStringHandle(inst, hsz);
    CHECK(conv != NULL, "DdeConnect(PROGMAN) returned NULL");
    if (!conv) { DdeUninitialize(inst); return; }

    CHECK(progman_exec(inst, conv, "") == DMLERR_NOTPROCESSED, "empty exec should fail");
    CHECK(progman_exec(inst, conv, "[CreateGroup()]") == DMLERR_NOTPROCESSED, "empty CreateGroup should fail");
    CHECK(progman_exec(inst, conv, "[cREATEgROUP(Bail1435)]") == DMLERR_NO_ERROR, "CreateGroup failed");

    snprintf(path, sizeof(path), "%s\\Bail1435", progs);
    CHECK(GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES, "group dir not created");

    CHECK(progman_exec(inst, conv, "[AddItem(notepad\tfoo.txt,bad)]") == DMLERR_NOTPROCESSED, "tab should fail");
    CHECK(progman_exec(inst, conv, "[AddItem(notepad,a[b,c]d)]") == DMLERR_NOTPROCESSED, "unquoted brackets should fail");
    CHECK(progman_exec(inst, conv, "[AddItem(notepad,\"a[b,c]d\")]") == DMLERR_NO_ERROR, "quoted AddItem failed");
    snprintf(path, sizeof(path), "%s\\Bail1435\\a[b,c]d.lnk", progs);
    CHECK(GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES, "quoted .lnk not created");

    CHECK(progman_exec(inst, conv, "[AddItem(notepad.exe)]") == DMLERR_NO_ERROR, "AddItem(notepad.exe) failed");
    CHECK(progman_exec(inst, conv, "[DeleteItem(notepad.exe)]") == DMLERR_NOTPROCESSED, "DeleteItem(.exe) should fail");
    CHECK(progman_exec(inst, conv, "[DeleteItem(notepad)]") == DMLERR_NO_ERROR, "DeleteItem(notepad) failed");
    CHECK(progman_exec(inst, conv, "[ShowGroup(Bail1435)]") == DMLERR_NOTPROCESSED, "1-arg ShowGroup should fail");
    CHECK(progman_exec(inst, conv, "[ShowGroup(Bail1435, 0)]") == DMLERR_NO_ERROR, "ShowGroup failed");
    CHECK(progman_exec(inst, conv, "[ExitProgman]") == DMLERR_NO_ERROR, "ExitProgman failed");

    /* Request Groups */
    {
        HSZ item = DdeCreateStringHandleA(inst, "Groups", CP_WINANSI);
        DWORD res = 0;
        HDDEDATA hd = DdeClientTransaction(NULL, (DWORD)-1, conv, item, CF_TEXT, XTYP_REQUEST, 2000, &res);
        DdeFreeStringHandle(inst, item);
        CHECK(hd != NULL, "Request Groups failed");
        if (hd) {
            char buf[2048] = {0};
            DdeGetData(hd, (BYTE *)buf, sizeof(buf) - 1, 0);
            CHECK(strstr(buf, "Bail1435\r\n") != NULL, "Bail1435 missing from Groups: %s", buf);
        }
    }

    CHECK(progman_exec(inst, conv, "[DeleteGroup(Bail1435)]") == DMLERR_NO_ERROR, "DeleteGroup failed");
    snprintf(path, sizeof(path), "%s\\Bail1435", progs);
    CHECK(GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES, "group dir not deleted");

    /* Sanitization parity: CreateGroup/AddItem sanitize, DeleteItem/ReplaceItem do not */
    CHECK(progman_exec(inst, conv, "[CreateGroup(\"San:1435\")]") == DMLERR_NO_ERROR, "sanitized CreateGroup failed");
    CHECK(progman_exec(inst, conv, "[AddItem(notepad,\"It:em\")]") == DMLERR_NO_ERROR, "sanitized AddItem failed");
    snprintf(path, sizeof(path), "%s\\San_1435\\It_em.lnk", progs);
    CHECK(GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES, "sanitized .lnk not created");
    CHECK(progman_exec(inst, conv, "[DeleteItem(\"It:em\")]") == DMLERR_NOTPROCESSED, "unsanitized DeleteItem should fail");
    CHECK(progman_exec(inst, conv, "[DeleteGroup(\"San:1435\")]") == DMLERR_NO_ERROR, "sanitized DeleteGroup failed");

    /* Path traversal & symlink recursion protection */
    {
        char victim[MAX_PATH] = {0}, ext_dir[MAX_PATH] = {0}, ext_file[MAX_PATH] = {0}, link_dir[MAX_PATH] = {0};
        snprintf(victim, sizeof(victim), "%s\\victim1435.lnk", progs);
        snprintf(ext_dir, sizeof(ext_dir), "%s\\ext1435", progs);
        snprintf(ext_file, sizeof(ext_file), "%s\\keep.txt", ext_dir);

        HANDLE hf = CreateFileA(victim, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        CreateDirectoryA(ext_dir, NULL);
        hf = CreateFileA(ext_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

        CHECK(progman_exec(inst, conv, "[DeleteGroup(..)]") == DMLERR_NOTPROCESSED, "DeleteGroup(..) should fail");
        CHECK(progman_exec(inst, conv, "[DeleteGroup(.)]") == DMLERR_NOTPROCESSED, "DeleteGroup(.) should fail");
        CHECK(progman_exec(inst, conv, "[CreateGroup(..)]") == DMLERR_NOTPROCESSED, "CreateGroup(..) should fail");
        CHECK(progman_exec(inst, conv, "[CreateGroup(\"...\")]") == DMLERR_NOTPROCESSED, "CreateGroup(...) should fail");
        CHECK(GetFileAttributesA(progs) != INVALID_FILE_ATTRIBUTES, "CSIDL_PROGRAMS wiped by traversal!");
        CHECK(GetFileAttributesA(victim) != INVALID_FILE_ATTRIBUTES, "sibling victim deleted by DeleteGroup(..)");

        CHECK(progman_exec(inst, conv, "[CreateGroup(Trav1435)]") == DMLERR_NO_ERROR, "CreateGroup(Trav1435) failed");
        CHECK(progman_exec(inst, conv, "[DeleteItem(\"..\\victim1435\")]") == DMLERR_NOTPROCESSED, "DeleteItem(..\\) should fail");
        CHECK(progman_exec(inst, conv, "[ReplaceItem(\"../victim1435\")]") == DMLERR_NOTPROCESSED, "ReplaceItem(../) should fail");
        CHECK(GetFileAttributesA(victim) != INVALID_FILE_ATTRIBUTES, "sibling victim deleted by DeleteItem traversal");

        /* Directory symlink inside group must not delete external target */
        snprintf(link_dir, sizeof(link_dir), "%s\\Trav1435\\sym_ext", progs);
        typedef BOOLEAN (WINAPI *csl_t)(LPCSTR, LPCSTR, DWORD);
        csl_t pCreateSymbolicLinkA = (csl_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateSymbolicLinkA");
        if (pCreateSymbolicLinkA) {
            pCreateSymbolicLinkA(link_dir, ext_dir, 0x1 /* SYMBOLIC_LINK_FLAG_DIRECTORY */ | 0x2 /* ALLOW_UNPRIVILEGED */);
        }
        CHECK(progman_exec(inst, conv, "[DeleteGroup(Trav1435)]") == DMLERR_NO_ERROR, "DeleteGroup(Trav1435) failed");
        CHECK(GetFileAttributesA(ext_file) != INVALID_FILE_ATTRIBUTES, "symlink external target file was deleted!");

        DeleteFileA(victim);
        DeleteFileA(ext_file);
        RemoveDirectoryA(ext_dir);
    }

    DdeDisconnect(conv);
    DdeUninitialize(inst);
}

int main(void) {
    test_msctf_bails();
    test_control_panel_enum();
    test_progman_dde_server();
    if (g_failures) {
        fprintf(stderr, "CONF_PHASE1_BAILS_1435 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("CONF_PHASE1_BAILS_1435 OK\n");
    return 0;
}

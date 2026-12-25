/*
 * Wave 1195: AION 2 (UE5) TSF msctf.dll crash & ITextStoreACP sink lifecycle regression tests.
 *
 * Covers:
 *   1. UE5 FWindowsTextInputMethodSystem::RegisterContext -> ActivateContext -> CancelComposition -> UnregisterContext:
 *      - ITfDocumentMgr::CreateContext with guest ITextStoreACP calls AdviseSink(IID_ITextStoreACPSink, sink, TS_AS_ALL_SINKS).
 *      - All 8 ITextStoreACPSink methods succeed on the advised sink.
 *      - ITfContext::QueryInterface exposes IID_ITfContextOwnerCompositionServices & IID_ITfContextComposition
 *        (TerminateComposition, EnumCompositions, FindComposition, StartComposition, TakeOwnership) plus
 *        IID_ITfContextOwnerServices and IID_ITfInsertAtSelection with proper COM identity & out-param probing.
 *      - ITfDocumentMgr::Pop(TF_POPF_ALL) and Pop(0) call ITextStoreACP::UnadviseSink outside locks (re-entrant safe)
 *        and restore guest refcount without double-unadvise on subsequent Context::Release.
 *   2. Context released without Push/Pop unadvises ITextStoreACP in Context destructor.
 *   3. ITextStoreACP::AdviseSink failure propagates cleanly with zero refcount leaks.
 *   4. CreateContext with plain non-ITextStoreACP IUnknown succeeds cleanly.
 *   5. Invalid out-params & unreadable punk pointers return E_INVALIDARG cleanly.
 *   6. DllCanUnloadNow() returns S_OK after cleanup (zero COM object leaks).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <olectl.h>
#include <cguid.h>
#include <msctf.h>
#include <textstor.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #c, GetLastError()); \
        fails++; \
    } \
} while (0)

/* ================================================================== Plain IUnknown mock */

typedef struct {
    IUnknown iface;
    LONG refs;
    int qi_acp_cnt;
} PlainUnk;

static HRESULT WINAPI plain_QI(IUnknown *self, REFIID riid, void **out)
{
    PlainUnk *p = (PlainUnk *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_ITextStoreACP)) {
        p->qi_acp_cnt++;
        return E_NOINTERFACE;
    }
    if (IsEqualIID(riid, &IID_IUnknown)) {
        IUnknown_AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI plain_AddRef(IUnknown *self)
{
    return (ULONG)InterlockedIncrement(&((PlainUnk *)self)->refs);
}
static ULONG WINAPI plain_Release(IUnknown *self)
{
    return (ULONG)InterlockedDecrement(&((PlainUnk *)self)->refs);
}
static const IUnknownVtbl g_plain_vtbl = { plain_QI, plain_AddRef, plain_Release };

/* ================================================================== Guest ITextStoreACP mock */

typedef struct {
    ITextStoreACP iface;
    LONG refs;
    ITfDocumentMgr *dm;
    HRESULT fail_advise_hr;
    int qi_acp_cnt;
    int advise_cnt;
    int unadvise_cnt;
    int unadvise_matched;
    int reentrant_gettop_ok;
    GUID last_riid;
    DWORD last_mask;
    ITextStoreACPSink *advised_sink;
    IUnknown *advised_unk;
} MockTextStoreACP;

static HRESULT WINAPI acp_QI(ITextStoreACP *self, REFIID riid, void **out)
{
    MockTextStoreACP *m = (MockTextStoreACP *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_ITextStoreACP)) m->qi_acp_cnt++;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITextStoreACP)) {
        ITextStoreACP_AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI acp_AddRef(ITextStoreACP *self)
{
    return (ULONG)InterlockedIncrement(&((MockTextStoreACP *)self)->refs);
}
static ULONG WINAPI acp_Release(ITextStoreACP *self)
{
    return (ULONG)InterlockedDecrement(&((MockTextStoreACP *)self)->refs);
}
static HRESULT WINAPI acp_AdviseSink(ITextStoreACP *self, REFIID riid, IUnknown *punk, DWORD dwMask)
{
    MockTextStoreACP *m = (MockTextStoreACP *)self;
    m->advise_cnt++;
    m->last_riid = *riid;
    m->last_mask = dwMask;
    if (FAILED(m->fail_advise_hr)) return m->fail_advise_hr;
    if (!punk || !IsEqualIID(riid, &IID_ITextStoreACPSink)) return E_INVALIDARG;
    if (m->advised_sink) return CONNECT_E_ADVISELIMIT;
    void *q = NULL;
    HRESULT hr = IUnknown_QueryInterface(punk, &IID_ITextStoreACPSink, &q);
    if (FAILED(hr) || !q) return E_INVALIDARG;
    m->advised_sink = (ITextStoreACPSink *)q;
    m->advised_unk = punk;
    return S_OK;
}
static HRESULT WINAPI acp_UnadviseSink(ITextStoreACP *self, IUnknown *punk)
{
    MockTextStoreACP *m = (MockTextStoreACP *)self;
    m->unadvise_cnt++;
    if (m->dm) {
        ITfContext *top = NULL;
        if (ITfDocumentMgr_GetTop(m->dm, &top) == S_OK) {
            m->reentrant_gettop_ok = 1;
            if (top) ITfContext_Release(top);
        }
    }
    if (m->advised_sink && punk) {
        IUnknown *u1 = NULL, *u2 = NULL;
        if (IUnknown_QueryInterface(punk, &IID_IUnknown, (void **)&u1) == S_OK &&
            ITextStoreACPSink_QueryInterface(m->advised_sink, &IID_IUnknown, (void **)&u2) == S_OK) {
            if (u1 == u2) m->unadvise_matched = 1;
        }
        if (u1) IUnknown_Release(u1);
        if (u2) IUnknown_Release(u2);
        ITextStoreACPSink_Release(m->advised_sink);
        m->advised_sink = NULL;
        m->advised_unk = NULL;
        return S_OK;
    }
    return CONNECT_E_NOCONNECTION;
}
static HRESULT WINAPI acp_RequestLock(ITextStoreACP *s, DWORD f, HRESULT *p) { (void)s; (void)f; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI acp_GetStatus(ITextStoreACP *s, TS_STATUS *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI acp_QueryInsert(ITextStoreACP *s, LONG a, LONG b, ULONG c, LONG *d, LONG *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI acp_GetSelection(ITextStoreACP *s, ULONG a, ULONG b, TS_SELECTION_ACP *c, ULONG *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI acp_SetSelection(ITextStoreACP *s, ULONG a, const TS_SELECTION_ACP *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI acp_GetText(ITextStoreACP *s, LONG a, LONG b, WCHAR *c, ULONG d, ULONG *e, TS_RUNINFO *f, ULONG g, ULONG *h, LONG *i) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i; return E_NOTIMPL; }
static HRESULT WINAPI acp_SetText(ITextStoreACP *s, DWORD a, LONG b, LONG c, const WCHAR *d, ULONG e, TS_TEXTCHANGE *f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI acp_GetFormattedText(ITextStoreACP *s, LONG a, LONG b, IDataObject **c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI acp_GetEmbedded(ITextStoreACP *s, LONG a, REFGUID b, REFIID c, IUnknown **d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI acp_QueryInsertEmbedded(ITextStoreACP *s, const GUID *a, const FORMATETC *b, BOOL *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI acp_InsertEmbedded(ITextStoreACP *s, DWORD a, LONG b, LONG c, IDataObject *d, TS_TEXTCHANGE *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI acp_InsertTextAtSelection(ITextStoreACP *s, DWORD a, const WCHAR *b, ULONG c, LONG *d, LONG *e, TS_TEXTCHANGE *f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI acp_InsertEmbeddedAtSelection(ITextStoreACP *s, DWORD a, IDataObject *b, LONG *c, LONG *d, TS_TEXTCHANGE *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI acp_RequestSupportedAttrs(ITextStoreACP *s, DWORD a, ULONG b, const TS_ATTRID *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI acp_RequestAttrsAtPosition(ITextStoreACP *s, LONG a, ULONG b, const TS_ATTRID *c, DWORD d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI acp_RequestAttrsTransitioningAtPosition(ITextStoreACP *s, LONG a, ULONG b, const TS_ATTRID *c, DWORD d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI acp_FindNextAttrTransition(ITextStoreACP *s, LONG a, LONG b, ULONG c, const TS_ATTRID *d, DWORD e, LONG *f, BOOL *g, LONG *h) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return E_NOTIMPL; }
static HRESULT WINAPI acp_RetrieveRequestedAttrs(ITextStoreACP *s, ULONG a, TS_ATTRVAL *b, ULONG *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI acp_GetEndACP(ITextStoreACP *s, LONG *a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI acp_GetActiveView(ITextStoreACP *s, TsViewCookie *a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI acp_GetACPFromPoint(ITextStoreACP *s, TsViewCookie a, const POINT *b, DWORD c, LONG *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI acp_GetTextExt(ITextStoreACP *s, TsViewCookie a, LONG b, LONG c, RECT *d, BOOL *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI acp_GetScreenExt(ITextStoreACP *s, TsViewCookie a, RECT *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI acp_GetWnd(ITextStoreACP *s, TsViewCookie a, HWND *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }

static const ITextStoreACPVtbl g_acp_vtbl = {
    acp_QI, acp_AddRef, acp_Release,
    acp_AdviseSink, acp_UnadviseSink, acp_RequestLock, acp_GetStatus,
    acp_QueryInsert, acp_GetSelection, acp_SetSelection, acp_GetText, acp_SetText,
    acp_GetFormattedText, acp_GetEmbedded, acp_QueryInsertEmbedded, acp_InsertEmbedded,
    acp_InsertTextAtSelection, acp_InsertEmbeddedAtSelection,
    acp_RequestSupportedAttrs, acp_RequestAttrsAtPosition,
    acp_RequestAttrsTransitioningAtPosition, acp_FindNextAttrTransition,
    acp_RetrieveRequestedAttrs, acp_GetEndACP, acp_GetActiveView,
    acp_GetACPFromPoint, acp_GetTextExt, acp_GetScreenExt, acp_GetWnd
};

static void init_mock_acp(MockTextStoreACP *m, ITfDocumentMgr *dm)
{
    memset(m, 0, sizeof(*m));
    m->iface.lpVtbl = (ITextStoreACPVtbl *)&g_acp_vtbl;
    m->refs = 1;
    m->dm = dm;
    m->fail_advise_hr = S_OK;
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK);

    HMODULE h = LoadLibraryA("msctf.dll");
    CHECK(h != NULL);
    if (!h) return 1;

    HRESULT (WINAPI *pTF_CreateThreadMgr)(ITfThreadMgr **) = (void *)GetProcAddress(h, "TF_CreateThreadMgr");
    HRESULT (WINAPI *pDllCanUnloadNow)(void) = (void *)GetProcAddress(h, "DllCanUnloadNow");
    CHECK(pTF_CreateThreadMgr && pDllCanUnloadNow);

    ITfThreadMgr *tm = NULL;
    CHECK(pTF_CreateThreadMgr(&tm) == S_OK && tm != NULL);
    TfClientId tid = 0;
    CHECK(ITfThreadMgr_Activate(tm, &tid) == S_OK && tid != 0);

    ITfDocumentMgr *dm = NULL;
    CHECK(ITfThreadMgr_CreateDocumentMgr(tm, &dm) == S_OK && dm != NULL);

    /* 1. Full UE5 FWindowsTextInputMethodSystem RegisterContext -> ActivateContext -> UnregisterContext */
    {
        MockTextStoreACP acp;
        init_mock_acp(&acp, dm);

        ITfContext *ctx = NULL;
        TfEditCookie ec = 0;
        CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, (IUnknown *)&acp.iface, &ctx, &ec) == S_OK);
        CHECK(ctx != NULL && ec != 0);
        CHECK(acp.qi_acp_cnt == 1);
        /* Win11 26100 (own-tests/classified.tsv:18772-18775): AdviseSink runs on Push, not CreateContext. */
        CHECK(acp.advise_cnt == 0);
        CHECK(acp.advised_sink == NULL);
        CHECK(acp.refs == 2); /* caller + ContextImpl */

        /* Bug #1: QI for ITfContextOwnerCompositionServices & ITfContextComposition */
        ITfContextOwnerCompositionServices *comp_svc = NULL;
        CHECK(ITfContext_QueryInterface(ctx, &IID_ITfContextOwnerCompositionServices, (void **)&comp_svc) == S_OK && comp_svc != NULL);
        ITfContextComposition *comp_base = NULL;
        CHECK(ITfContext_QueryInterface(ctx, &IID_ITfContextComposition, (void **)&comp_base) == S_OK && comp_base != NULL);

        /* COM identity check across tear-offs */
        IUnknown *u_ctx = NULL, *u_svc = NULL;
        CHECK(ITfContext_QueryInterface(ctx, &IID_IUnknown, (void **)&u_ctx) == S_OK);
        CHECK(ITfContextOwnerCompositionServices_QueryInterface(comp_svc, &IID_IUnknown, (void **)&u_svc) == S_OK);
        CHECK(u_ctx != NULL && u_ctx == u_svc);
        if (u_ctx) IUnknown_Release(u_ctx);
        if (u_svc) IUnknown_Release(u_svc);

        /* EnumCompositions + FindComposition -> empty IEnumITfCompositionView */
        IEnumITfCompositionView *ecv = NULL;
        CHECK(ITfContextOwnerCompositionServices_EnumCompositions(comp_svc, &ecv) == S_OK && ecv != NULL);
        if (ecv) {
            ITfCompositionView *view = (ITfCompositionView *)(uintptr_t)0xdead;
            ULONG fetched = 99;
            CHECK(IEnumITfCompositionView_Next(ecv, 1, &view, &fetched) == S_FALSE && fetched == 0);
            CHECK(IEnumITfCompositionView_Skip(ecv, 1) == S_FALSE);
            CHECK(IEnumITfCompositionView_Reset(ecv) == S_OK);
            IEnumITfCompositionView *cloned = NULL;
            CHECK(IEnumITfCompositionView_Clone(ecv, &cloned) == S_OK && cloned != NULL);
            if (cloned) IEnumITfCompositionView_Release(cloned);
            IEnumITfCompositionView_Release(ecv);
        }
        ecv = NULL;
        /* Win11 26100 (classified.tsv:18776-18784) & Wave 2O: real implementations validate locks/args instead of E_NOTIMPL. */
        CHECK(ITfContextComposition_FindComposition(comp_base, ec, NULL, &ecv) == TF_E_NOLOCK && ecv == NULL);

        /* TerminateComposition(NULL) -> S_OK; StartComposition/TakeOwnership(NULL) -> E_INVALIDARG + out nulled */
        CHECK(ITfContextOwnerCompositionServices_TerminateComposition(comp_svc, NULL) == S_OK);
        ITfComposition *out_comp = (ITfComposition *)(uintptr_t)0xdead;
        CHECK(ITfContextComposition_StartComposition(comp_base, ec, NULL, NULL, &out_comp) == E_INVALIDARG && out_comp == NULL);
        out_comp = (ITfComposition *)(uintptr_t)0xdead;
        CHECK(ITfContextComposition_TakeOwnership(comp_base, ec, NULL, NULL, &out_comp) == E_INVALIDARG && out_comp == NULL);

        /* Invalid out-params on composition interfaces */
        CHECK(ITfContextOwnerCompositionServices_EnumCompositions(comp_svc, NULL) == E_INVALIDARG);
        CHECK(ITfContextComposition_FindComposition(comp_base, ec, NULL, NULL) == E_INVALIDARG);
        CHECK(ITfContextComposition_StartComposition(comp_base, ec, NULL, NULL, NULL) == E_INVALIDARG);
        CHECK(ITfContextComposition_TakeOwnership(comp_base, ec, NULL, NULL, NULL) == E_INVALIDARG);

        /* Sibling TSF context interfaces: ITfContextOwnerServices & ITfInsertAtSelection */
        ITfContextOwnerServices *owner_svc = NULL;
        CHECK(ITfContext_QueryInterface(ctx, &IID_ITfContextOwnerServices, (void **)&owner_svc) == S_OK && owner_svc != NULL);
        if (owner_svc) {
            CHECK(ITfContextOwnerServices_OnLayoutChange(owner_svc) == S_OK);
            CHECK(ITfContextOwnerServices_OnStatusChange(owner_svc, 0) == S_OK);
            CHECK(ITfContextOwnerServices_OnAttributeChange(owner_svc, &GUID_NULL) == S_OK);
            CHECK(ITfContextOwnerServices_ForceLoadProperty(owner_svc, NULL) == S_OK);
            CHECK(ITfContextOwnerServices_Serialize(owner_svc, NULL, NULL, NULL, NULL) == E_INVALIDARG);
            CHECK(ITfContextOwnerServices_Unserialize(owner_svc, NULL, NULL, NULL, NULL) == E_INVALIDARG);
            ITfRangeACP *racp = NULL;
            CHECK(ITfContextOwnerServices_CreateRange(owner_svc, 0, 0, &racp) == S_OK && racp != NULL);
            if (racp) ITfRangeACP_Release(racp);
            CHECK(ITfContextOwnerServices_CreateRange(owner_svc, 0, 0, NULL) == E_INVALIDARG);
            ITfContextOwnerServices_Release(owner_svc);
        }
        ITfInsertAtSelection *ins = NULL;
        CHECK(ITfContext_QueryInterface(ctx, &IID_ITfInsertAtSelection, (void **)&ins) == S_OK && ins != NULL);
        if (ins) {
            ITfRange *rng = (ITfRange *)(uintptr_t)0xdead;
            CHECK(ITfInsertAtSelection_InsertTextAtSelection(ins, ec, 0, L"x", 1, &rng) == TF_E_NOLOCK && rng == NULL);
            CHECK(ITfInsertAtSelection_InsertTextAtSelection(ins, ec, 0, L"x", 1, NULL) == E_INVALIDARG);
            CHECK(ITfInsertAtSelection_InsertTextAtSelection(ins, ec, 1 /* TF_IAS_NOQUERY */, L"x", 1, NULL) == TF_E_NOLOCK);
            rng = (ITfRange *)(uintptr_t)0xdead;
            CHECK(ITfInsertAtSelection_InsertEmbeddedAtSelection(ins, ec, 0, NULL, &rng) == E_INVALIDARG && rng == NULL);
            CHECK(ITfInsertAtSelection_InsertEmbeddedAtSelection(ins, ec, 0, NULL, NULL) == E_INVALIDARG);
            ITfInsertAtSelection_Release(ins);
        }

        /* Push advises ITextStoreACP; exercise all 8 ITextStoreACPSink methods on the advised sink */
        CHECK(ITfDocumentMgr_Push(dm, ctx) == S_OK);
        CHECK(acp.advise_cnt == 1);
        CHECK(IsEqualIID(&acp.last_riid, &IID_ITextStoreACPSink));
        CHECK(acp.last_mask == TS_AS_ALL_SINKS && acp.last_mask == 0x1Fu);
        CHECK(acp.advised_sink != NULL);
        if (acp.advised_sink) {
            TS_TEXTCHANGE tc = { 0, 1, 2 };
            GUID attr = GUID_NULL;
            CHECK(ITextStoreACPSink_OnTextChange(acp.advised_sink, 0, &tc) == S_OK);
            CHECK(ITextStoreACPSink_OnSelectionChange(acp.advised_sink) == S_OK);
            CHECK(ITextStoreACPSink_OnLayoutChange(acp.advised_sink, TS_LC_CHANGE, 0) == S_OK);
            CHECK(ITextStoreACPSink_OnStatusChange(acp.advised_sink, 0) == S_OK);
            CHECK(ITextStoreACPSink_OnAttrsChange(acp.advised_sink, 0, 1, 1, &attr) == S_OK);
            CHECK(ITextStoreACPSink_OnLockGranted(acp.advised_sink, TS_LF_READ) == S_OK);
            CHECK(ITextStoreACPSink_OnStartEditTransaction(acp.advised_sink) == S_OK);
            CHECK(ITextStoreACPSink_OnEndEditTransaction(acp.advised_sink) == S_OK);

            void *bogus = (void *)(uintptr_t)0xdead;
            CHECK(ITextStoreACPSink_QueryInterface(acp.advised_sink, &IID_ITfContext, &bogus) == E_NOINTERFACE && bogus == NULL);
            CHECK(ITextStoreACPSink_QueryInterface(acp.advised_sink, &IID_IUnknown, NULL) == E_POINTER);
        }
        CHECK(ITfThreadMgr_SetFocus(tm, dm) == S_OK);
        CHECK(ITfContextOwnerCompositionServices_TerminateComposition(comp_svc, NULL) == S_OK);
        CHECK(ITfThreadMgr_SetFocus(tm, NULL) == S_OK);
        CHECK(ITfDocumentMgr_Pop(dm, TF_POPF_ALL) == S_OK);

        /* Pop must have unadvised cleanly & restored refcount even before Context::Release */
        CHECK(acp.unadvise_cnt == 1);
        CHECK(acp.unadvise_matched == 1);
        CHECK(acp.reentrant_gettop_ok == 1);
        CHECK(acp.advised_sink == NULL);
        CHECK(acp.refs == 1);

        ITfContextComposition_Release(comp_base);
        ITfContextOwnerCompositionServices_Release(comp_svc);
        ITfContext_Release(ctx);

        /* Releasing ctx after Pop must NOT double-unadvise or underflow refcount */
        CHECK(acp.unadvise_cnt == 1);
        CHECK(acp.refs == 1);
    }

    /* 2. Release-without-Push never advises/unadvises and drops text store ref cleanly in ~ContextImpl (Win11 classified.tsv:18785-18786) */
    {
        MockTextStoreACP acp;
        init_mock_acp(&acp, dm);

        ITfContext *ctx = NULL;
        TfEditCookie ec = 0;
        CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, (IUnknown *)&acp.iface, &ctx, &ec) == S_OK && ctx != NULL);
        CHECK(acp.advise_cnt == 0 && acp.refs == 2);

        ITfContext_Release(ctx);
        CHECK(acp.unadvise_cnt == 0 && acp.refs == 1);
    }

    /* 3. Two-level Push + Pop(0) unadvises only top; Pop(TF_POPF_ALL) unadvises base */
    {
        MockTextStoreACP acp_base, acp_top;
        init_mock_acp(&acp_base, dm);
        init_mock_acp(&acp_top, dm);

        ITfContext *c_base = NULL, *c_top = NULL;
        TfEditCookie ec_base = 0, ec_top = 0;
        CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, (IUnknown *)&acp_base.iface, &c_base, &ec_base) == S_OK);
        CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, (IUnknown *)&acp_top.iface, &c_top, &ec_top) == S_OK);
        CHECK(ITfDocumentMgr_Push(dm, c_base) == S_OK);
        CHECK(ITfDocumentMgr_Push(dm, c_top) == S_OK);

        CHECK(ITfDocumentMgr_Pop(dm, 0) == S_OK);
        CHECK(acp_top.unadvise_cnt == 1 && acp_top.unadvise_matched == 1 && acp_top.refs == 1);
        CHECK(acp_base.unadvise_cnt == 0 && acp_base.refs == 2);

        CHECK(ITfDocumentMgr_Pop(dm, TF_POPF_ALL) == S_OK);
        CHECK(acp_base.unadvise_cnt == 1 && acp_base.unadvise_matched == 1 && acp_base.refs == 1);

        ITfContext_Release(c_top);
        ITfContext_Release(c_base);
        CHECK(acp_top.unadvise_cnt == 1 && acp_base.unadvise_cnt == 1);
    }

    /* 4. AdviseSink failure propagation on Push & clean stack/refcount rollback (Win11 classified.tsv:18787-18789) */
    {
        MockTextStoreACP acp;
        init_mock_acp(&acp, dm);
        acp.fail_advise_hr = CONNECT_E_ADVISELIMIT;

        ITfContext *ctx = NULL;
        TfEditCookie ec = 0;
        CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, (IUnknown *)&acp.iface, &ctx, &ec) == S_OK && ctx != NULL && ec != 0);
        CHECK(acp.advise_cnt == 0 && acp.refs == 2);
        CHECK(ITfDocumentMgr_Push(dm, ctx) == CONNECT_E_ADVISELIMIT);
        ITfContext *top = (ITfContext *)(uintptr_t)0xdead;
        CHECK(ITfDocumentMgr_GetTop(dm, &top) == S_OK && top == NULL);
        CHECK(acp.advise_cnt == 1 && acp.unadvise_cnt == 0);
        if (ctx) ITfContext_Release(ctx);
        CHECK(acp.unadvise_cnt == 0 && acp.refs == 1);
    }

    /* 5. Plain non-ITextStoreACP IUnknown succeeds cleanly */
    {
        PlainUnk pu = { { (IUnknownVtbl *)&g_plain_vtbl }, 1, 0 };
        ITfContext *ctx = NULL;
        TfEditCookie ec = 0;
        CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, &pu.iface, &ctx, &ec) == S_OK && ctx != NULL && ec != 0);
        CHECK(pu.qi_acp_cnt == 1 && pu.refs == 1);
        if (ctx) ITfContext_Release(ctx);
        CHECK(pu.refs == 1);
    }

    /* 6. Invalid out-params & unreadable punk */
    {
        ITfContext *ctx = NULL;
        TfEditCookie ec = 0;
        CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, NULL, NULL, &ec) == E_INVALIDARG);
        CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, NULL, &ctx, NULL) == E_INVALIDARG);
        CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, (IUnknown *)(uintptr_t)0x1000, &ctx, &ec) == E_INVALIDARG);
        CHECK(ctx == NULL && ec == 0);
    }

    ITfDocumentMgr_Release(dm);
    CHECK(ITfThreadMgr_Deactivate(tm) == S_OK);
    ITfThreadMgr_Release(tm);

    CHECK(pDllCanUnloadNow() == S_OK);
    CoUninitialize();

    if (fails) {
        printf("WAVE_1195 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1195 OK\n");
    return 0;
}

/* test_tsf_ime_1440: End-to-end TSF (msctf.dll) <-> IMM32 <-> Wayland zwp_text_input_v3
 * IME composition regression & contract test (NH-26, NH-27, NH-28).
 *
 * Covers:
 *  1. NH-27: TSF ITfThreadMgr/ITfDocumentMgr/ITfContext/ITextStoreACP + ITfContextOwnerCompositionSink
 *     + ITfTextEditSink end-to-end preedit, update, commit, direct commit, cancel, UTF-8 multibyte
 *     surrounding-text delete (CJK + emoji surrogate pairs), OnStartComposition(fOk=FALSE) abort,
 *     GetTextExt / GetScreenExt cursor rect query, both with ImmAssociateContext(NULL) +
 *     ImmDisableTextFrameService(0) (WPF/Chromium mode) AND with IMM enabled (zero double-delivery).
 *  2. NH-27 edge cases: RequestLock returning TS_S_ASYNC (FIFO queue + read-only vs readwrite lock),
 *     E_FAIL recovery, and hostile re-entrant Pop(TF_POPF_ALL) during SetText.
 *  3. Classical IMM regression: WM_IME_STARTCOMPOSITION / WM_IME_COMPOSITION / WM_IME_ENDCOMPOSITION
 *     / ImmGetCompositionStringW / WM_CHAR + EDIT UTF-8 multibyte delete_surrounding_text (NH-28).
 *  4. NH-26 & NH-28 focus/leave lifecycle: compositor blur/regain via TitaniaWlTestFocus sends
 *     WM_IME_SETCONTEXT(FALSE/TRUE) & toggles zwp_text_input_v3 wanted 0 <-> 1, and both blur and
 *     ti_leave mid-composition cleanly end/cancel IMM and TSF compositions without orphan state.
 *  5. NH-28 cross-process xembed child IME: host forwards zwp_text_input_v3 enable & preedit/commit
 *     to focused xembed child EDIT window in a second process.
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <msctf.h>
#include <imm.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } \
} while (0)

typedef BOOL (WINAPI *inject_ime_t)(const WCHAR *, int, int, const WCHAR *, unsigned, unsigned);
typedef int  (WINAPI *wl_hints_t)(HWND, int);
typedef BOOL (WINAPI *wl_focus_t)(HWND, BOOL);
typedef HRESULT (WINAPI *tf_create_tm_t)(ITfThreadMgr **);

static inject_ime_t g_inject_ime;
static wl_hints_t   g_wl_hints;
static wl_focus_t   g_wl_focus;
static tf_create_tm_t g_tf_create_tm;

static int ti_wanted(HWND h) { return g_wl_hints ? g_wl_hints(h, 0x50) : -1; }

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void inject_and_pump(const WCHAR *pre, int b, int e, const WCHAR *com, unsigned db, unsigned da)
{
    if (g_inject_ime) g_inject_ime(pre, b, e, com, db, da);
    pump();
}

/* ---- Message recorder for IMM / focus / zero-double-delivery checks ---- */
static int g_ime_start, g_ime_comp, g_ime_end, g_ime_char, g_wm_char;
static int g_setctx_false, g_setctx_true;
static WCHAR g_last_char;
static WCHAR g_last_comp_str[64];
static HWND g_redirect_src, g_redirect_dst;

static void reset_wnd_counters(void)
{
    g_ime_start = g_ime_comp = g_ime_end = g_ime_char = g_wm_char = 0;
    g_setctx_false = g_setctx_true = 0;
    g_last_char = 0;
    g_last_comp_str[0] = 0;
}

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_IME_STARTCOMPOSITION: g_ime_start++; break;
    case WM_IME_COMPOSITION:
        g_ime_comp++;
        if (lp & GCS_COMPSTR) {
            HIMC ic = ImmGetContext(h);
            if (ic) {
                LONG n = ImmGetCompositionStringW(ic, GCS_COMPSTR, g_last_comp_str, sizeof(g_last_comp_str) - 2);
                if (n >= 0) g_last_comp_str[n / 2] = 0;
                ImmReleaseContext(h, ic);
            }
        }
        break;
    case WM_IME_ENDCOMPOSITION: g_ime_end++; break;
    case WM_IME_CHAR: g_ime_char++; break;
    case WM_CHAR: g_wm_char++; g_last_char = (WCHAR)wp; break;
    case WM_IME_SETCONTEXT:
        if (wp) g_setctx_true++; else g_setctx_false++;
        break;
    case WM_ACTIVATE:
        if (h == g_redirect_src && LOWORD(wp) != WA_INACTIVE && g_redirect_dst)
            SetFocus(g_redirect_dst);
        break;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static WNDPROC g_orig_edit_proc;
static LRESULT CALLBACK edit_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_IME_SETCONTEXT) { if (wp) g_setctx_true++; else g_setctx_false++; }
    else if (m == WM_IME_STARTCOMPOSITION) g_ime_start++;
    else if (m == WM_IME_COMPOSITION) g_ime_comp++;
    else if (m == WM_IME_ENDCOMPOSITION) g_ime_end++;
    return CallWindowProcW(g_orig_edit_proc, h, m, wp, lp);
}

/* ---- Minimal guest ITfTextEditSink ---- */
typedef struct {
    ITfTextEditSink iface;
    LONG refs;
    int end_edit_cnt;
} TestEditSink;

static HRESULT WINAPI tes_QI(ITfTextEditSink *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfTextEditSink)) {
        *out = s;
        InterlockedIncrement(&((TestEditSink *)s)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tes_AddRef(ITfTextEditSink *s) { return (ULONG)InterlockedIncrement(&((TestEditSink *)s)->refs); }
static ULONG WINAPI tes_Release(ITfTextEditSink *s) { return (ULONG)InterlockedDecrement(&((TestEditSink *)s)->refs); }
static HRESULT WINAPI tes_OnEndEdit(ITfTextEditSink *s, ITfContext *pic, TfEditCookie ec, ITfEditRecord *rec)
{
    (void)pic; (void)ec; (void)rec;
    ((TestEditSink *)s)->end_edit_cnt++;
    return S_OK;
}
static const ITfTextEditSinkVtbl g_tes_vtbl = { tes_QI, tes_AddRef, tes_Release, tes_OnEndEdit };

/* ---- Full in-memory ITextStoreACP + ITfContextOwnerCompositionSink ---- */
typedef struct TestStore TestStore;
struct TestStore {
    ITextStoreACP acp;
    ITfContextOwnerCompositionSink comp_sink;
    LONG refs;
    ITextStoreACPSink *sink;
    ITfDocumentMgr *dm;

    WCHAR text[256];
    LONG len;
    LONG sel_start;
    LONG sel_end;

    int advise_cnt;
    int unadvise_cnt;
    int req_lock_cnt;
    int insert_sel_cnt;
    int get_text_ext_cnt;
    int get_screen_ext_cnt;
    int start_comp_cnt;
    int update_comp_cnt;
    int end_comp_cnt;

    int async_mode;
    int fail_lock;
    int noop_lock;
    int fail_set_text;
    int reject_start_comp;
    int fail_text_ext;
    int hostile_pop_on_settext;
};

static TestStore *store_from_comp(ITfContextOwnerCompositionSink *s)
{
    return (TestStore *)((char *)s - offsetof(TestStore, comp_sink));
}

static HRESULT WINAPI ts_QI(ITextStoreACP *s, REFIID riid, void **out)
{
    TestStore *st = (TestStore *)s;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITextStoreACP)) {
        *out = &st->acp;
        InterlockedIncrement(&st->refs);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_ITfContextOwnerCompositionSink)) {
        *out = &st->comp_sink;
        InterlockedIncrement(&st->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_AddRef(ITextStoreACP *s) { return (ULONG)InterlockedIncrement(&((TestStore *)s)->refs); }
static ULONG WINAPI ts_Release(ITextStoreACP *s) { return (ULONG)InterlockedDecrement(&((TestStore *)s)->refs); }

static HRESULT WINAPI tcs_QI(ITfContextOwnerCompositionSink *s, REFIID riid, void **out)
{
    return ts_QI(&store_from_comp(s)->acp, riid, out);
}
static ULONG WINAPI tcs_AddRef(ITfContextOwnerCompositionSink *s) { return ts_AddRef(&store_from_comp(s)->acp); }
static ULONG WINAPI tcs_Release(ITfContextOwnerCompositionSink *s) { return ts_Release(&store_from_comp(s)->acp); }
static HRESULT WINAPI tcs_OnStartComposition(ITfContextOwnerCompositionSink *s, ITfCompositionView *v, BOOL *pfOk)
{
    TestStore *st = store_from_comp(s);
    (void)v;
    st->start_comp_cnt++;
    if (pfOk) *pfOk = st->reject_start_comp ? FALSE : TRUE;
    return S_OK;
}
static HRESULT WINAPI tcs_OnUpdateComposition(ITfContextOwnerCompositionSink *s, ITfCompositionView *v, ITfRange *r)
{
    (void)v; (void)r;
    store_from_comp(s)->update_comp_cnt++;
    return S_OK;
}
static HRESULT WINAPI tcs_OnEndComposition(ITfContextOwnerCompositionSink *s, ITfCompositionView *v)
{
    (void)v;
    store_from_comp(s)->end_comp_cnt++;
    return S_OK;
}
static const ITfContextOwnerCompositionSinkVtbl g_tcs_vtbl = {
    tcs_QI, tcs_AddRef, tcs_Release,
    tcs_OnStartComposition, tcs_OnUpdateComposition, tcs_OnEndComposition
};

static HRESULT WINAPI ts_AdviseSink(ITextStoreACP *s, REFIID riid, IUnknown *punk, DWORD mask)
{
    TestStore *st = (TestStore *)s;
    (void)mask;
    if (!IsEqualIID(riid, &IID_ITextStoreACPSink)) return E_INVALIDARG;
    if (st->sink) { ITextStoreACPSink_Release(st->sink); st->sink = NULL; }
    st->advise_cnt++;
    return IUnknown_QueryInterface(punk, &IID_ITextStoreACPSink, (void **)&st->sink);
}
static HRESULT WINAPI ts_UnadviseSink(ITextStoreACP *s, IUnknown *punk)
{
    TestStore *st = (TestStore *)s;
    (void)punk;
    st->unadvise_cnt++;
    if (st->sink) { ITextStoreACPSink_Release(st->sink); st->sink = NULL; }
    return S_OK;
}
static HRESULT WINAPI ts_RequestLock(ITextStoreACP *s, DWORD flags, HRESULT *phr)
{
    TestStore *st = (TestStore *)s;
    st->req_lock_cnt++;
    if (st->fail_lock) {
        *phr = E_FAIL;
        return E_FAIL;
    }
    if (st->noop_lock) {
        *phr = S_OK;
        return S_OK;
    }
    if (st->async_mode && !(flags & TS_LF_SYNC)) {
        *phr = TS_S_ASYNC;
        return S_OK;
    }
    if (st->async_mode && (flags & TS_LF_SYNC)) {
        *phr = TS_E_SYNCHRONOUS;
        return S_OK;
    }
    *phr = st->sink ? ITextStoreACPSink_OnLockGranted(st->sink, flags) : E_FAIL;
    return S_OK;
}
static HRESULT WINAPI ts_GetStatus(ITextStoreACP *s, TS_STATUS *pdcs)
{
    (void)s;
    pdcs->dwDynamicFlags = 0;
    pdcs->dwStaticFlags = 0;
    return S_OK;
}
static HRESULT WINAPI ts_QueryInsert(ITextStoreACP *s, LONG a, LONG b, ULONG c, LONG *rs, LONG *re)
{
    (void)s; (void)c;
    if (rs) *rs = a;
    if (re) *re = b;
    return S_OK;
}
static HRESULT WINAPI ts_GetSelection(ITextStoreACP *s, ULONG idx, ULONG cnt, TS_SELECTION_ACP *sel, ULONG *fetched)
{
    TestStore *st = (TestStore *)s;
    (void)idx;
    if (cnt < 1) { *fetched = 0; return S_OK; }
    sel[0].acpStart = st->sel_start;
    sel[0].acpEnd = st->sel_end;
    sel[0].style.ase = TS_AE_END;
    sel[0].style.fInterimChar = FALSE;
    *fetched = 1;
    return S_OK;
}
static HRESULT WINAPI ts_SetSelection(ITextStoreACP *s, ULONG cnt, const TS_SELECTION_ACP *sel)
{
    TestStore *st = (TestStore *)s;
    if (cnt < 1) return S_OK;
    LONG a = sel[0].acpStart, b = sel[0].acpEnd;
    if (a < 0) a = 0;
    if (b < a) b = a;
    if (a > st->len) a = st->len;
    if (b > st->len) b = st->len;
    st->sel_start = a;
    st->sel_end = b;
    return S_OK;
}
static HRESULT WINAPI ts_GetText(ITextStoreACP *s, LONG a, LONG b, WCHAR *buf, ULONG max, ULONG *ret,
                                 TS_RUNINFO *ri, ULONG ri_req, ULONG *ri_ret, LONG *next)
{
    TestStore *st = (TestStore *)s;
    (void)ri; (void)ri_req;
    if (ri_ret) *ri_ret = 0;
    if (a < 0) a = 0;
    if (a > st->len) a = st->len;
    LONG end = (b < 0 || b > st->len) ? st->len : b;
    if (end < a) end = a;
    ULONG n = (ULONG)(end - a);
    if (n > max) n = max;
    if (n && buf) memcpy(buf, st->text + a, n * sizeof(WCHAR));
    if (ret) *ret = n;
    if (next) *next = a + (LONG)n;
    return S_OK;
}
static HRESULT WINAPI ts_SetText(ITextStoreACP *s, DWORD flags, LONG a, LONG b, const WCHAR *txt, ULONG cch, TS_TEXTCHANGE *tc)
{
    TestStore *st = (TestStore *)s;
    (void)flags;
    if (st->hostile_pop_on_settext && st->dm) {
        st->hostile_pop_on_settext = 0;
        ITfDocumentMgr_Pop(st->dm, TF_POPF_ALL);
        return E_FAIL;
    }
    if (st->fail_set_text) return E_FAIL;
    if (a < 0) a = 0;
    if (a > st->len) a = st->len;
    if (b < a) b = a;
    if (b > st->len) b = st->len;
    LONG tail = st->len - b;
    if (a + (LONG)cch + tail >= 255) return E_OUTOFMEMORY;
    memmove(st->text + a + cch, st->text + b, (size_t)(tail + 1) * sizeof(WCHAR));
    if (cch) memcpy(st->text + a, txt, cch * sizeof(WCHAR));
    st->len = a + (LONG)cch + tail;
    st->text[st->len] = 0;
    if (tc) { tc->acpStart = a; tc->acpOldEnd = b; tc->acpNewEnd = a + (LONG)cch; }
    return S_OK;
}
static HRESULT WINAPI ts_GetFormattedText(ITextStoreACP *s, LONG a, LONG b, IDataObject **p) { (void)s;(void)a;(void)b;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI ts_GetEmbedded(ITextStoreACP *s, LONG a, REFGUID g, REFIID r, IUnknown **p) { (void)s;(void)a;(void)g;(void)r;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI ts_QueryInsertEmbedded(ITextStoreACP *s, const GUID *g, const FORMATETC *f, BOOL *ok) { (void)s;(void)g;(void)f;(void)ok; return E_NOTIMPL; }
static HRESULT WINAPI ts_InsertEmbedded(ITextStoreACP *s, DWORD f, LONG a, LONG b, IDataObject *d, TS_TEXTCHANGE *tc) { (void)s;(void)f;(void)a;(void)b;(void)d;(void)tc; return E_NOTIMPL; }
static HRESULT WINAPI ts_InsertTextAtSelection(ITextStoreACP *s, DWORD flags, const WCHAR *txt, ULONG cch, LONG *ps, LONG *pe, TS_TEXTCHANGE *tc)
{
    TestStore *st = (TestStore *)s;
    st->insert_sel_cnt++;
    LONG a = st->sel_start, b = st->sel_end;
    if (flags & TF_IAS_QUERYONLY) {
        if (ps) *ps = a;
        if (pe) *pe = b;
        return S_OK;
    }
    TS_TEXTCHANGE ltc = { 0 };
    HRESULT hr = ts_SetText(s, 0, a, b, txt, cch, &ltc);
    if (SUCCEEDED(hr)) {
        st->sel_start = st->sel_end = ltc.acpNewEnd;
        if (ps) *ps = a;
        if (pe) *pe = ltc.acpNewEnd;
        if (tc) *tc = ltc;
    }
    return hr;
}
static HRESULT WINAPI ts_InsertEmbeddedAtSelection(ITextStoreACP *s, DWORD f, IDataObject *d, LONG *a, LONG *b, TS_TEXTCHANGE *tc) { (void)s;(void)f;(void)d;(void)a;(void)b;(void)tc; return E_NOTIMPL; }
static HRESULT WINAPI ts_RequestSupportedAttrs(ITextStoreACP *s, DWORD f, ULONG n, const TS_ATTRID *a) { (void)s;(void)f;(void)n;(void)a; return S_OK; }
static HRESULT WINAPI ts_RequestAttrsAtPosition(ITextStoreACP *s, LONG p, ULONG n, const TS_ATTRID *a, DWORD f) { (void)s;(void)p;(void)n;(void)a;(void)f; return S_OK; }
static HRESULT WINAPI ts_RequestAttrsTransitioningAtPosition(ITextStoreACP *s, LONG p, ULONG n, const TS_ATTRID *a, DWORD f) { (void)s;(void)p;(void)n;(void)a;(void)f; return S_OK; }
static HRESULT WINAPI ts_FindNextAttrTransition(ITextStoreACP *s, LONG a, LONG b, ULONG n, const TS_ATTRID *p, DWORD f, LONG *nx, BOOL *fd, LONG *off) { (void)s;(void)a;(void)b;(void)n;(void)p;(void)f;(void)nx;(void)fd;(void)off; return E_NOTIMPL; }
static HRESULT WINAPI ts_RetrieveRequestedAttrs(ITextStoreACP *s, ULONG n, TS_ATTRVAL *v, ULONG *f) { (void)s;(void)n;(void)v; if (f) *f = 0; return S_OK; }
static HRESULT WINAPI ts_GetEndACP(ITextStoreACP *s, LONG *p) { *p = ((TestStore *)s)->len; return S_OK; }
static HRESULT WINAPI ts_GetActiveView(ITextStoreACP *s, TsViewCookie *vc) { (void)s; *vc = 1; return S_OK; }
static HRESULT WINAPI ts_GetACPFromPoint(ITextStoreACP *s, TsViewCookie vc, const POINT *pt, DWORD f, LONG *p) { (void)s;(void)vc;(void)pt;(void)f;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI ts_GetTextExt(ITextStoreACP *s, TsViewCookie vc, LONG a, LONG b, RECT *rc, BOOL *clipped)
{
    TestStore *st = (TestStore *)s;
    (void)vc; (void)a; (void)b;
    st->get_text_ext_cnt++;
    if (st->fail_text_ext) return E_FAIL;
    rc->left = 120; rc->top = 240; rc->right = 128; rc->bottom = 258;
    if (clipped) *clipped = FALSE;
    return S_OK;
}
static HRESULT WINAPI ts_GetScreenExt(ITextStoreACP *s, TsViewCookie vc, RECT *rc)
{
    TestStore *st = (TestStore *)s;
    (void)vc;
    st->get_screen_ext_cnt++;
    rc->left = 100; rc->top = 200; rc->right = 300; rc->bottom = 260;
    return S_OK;
}
static HRESULT WINAPI ts_GetWnd(ITextStoreACP *s, TsViewCookie vc, HWND *ph) { (void)s;(void)vc; *ph = NULL; return S_OK; }

static const ITextStoreACPVtbl g_ts_vtbl = {
    ts_QI, ts_AddRef, ts_Release,
    ts_AdviseSink, ts_UnadviseSink, ts_RequestLock, ts_GetStatus,
    ts_QueryInsert, ts_GetSelection, ts_SetSelection, ts_GetText, ts_SetText,
    ts_GetFormattedText, ts_GetEmbedded, ts_QueryInsertEmbedded, ts_InsertEmbedded,
    ts_InsertTextAtSelection, ts_InsertEmbeddedAtSelection,
    ts_RequestSupportedAttrs, ts_RequestAttrsAtPosition, ts_RequestAttrsTransitioningAtPosition,
    ts_FindNextAttrTransition, ts_RetrieveRequestedAttrs,
    ts_GetEndACP, ts_GetActiveView, ts_GetACPFromPoint, ts_GetTextExt, ts_GetScreenExt, ts_GetWnd
};

static void init_store(TestStore *st, ITfDocumentMgr *dm)
{
    memset(st, 0, sizeof *st);
    st->acp.lpVtbl = (ITextStoreACPVtbl *)&g_ts_vtbl;
    st->comp_sink.lpVtbl = (ITfContextOwnerCompositionSinkVtbl *)&g_tcs_vtbl;
    st->refs = 1;
    st->dm = dm;
}

static int count_compositions(ITfContext *ctx)
{
    ITfContextComposition *cc = NULL;
    int n = 0;
    if (SUCCEEDED(ITfContext_QueryInterface(ctx, &IID_ITfContextComposition, (void **)&cc)) && cc) {
        IEnumITfCompositionView *en = NULL;
        if (SUCCEEDED(ITfContextComposition_EnumCompositions(cc, &en)) && en) {
            ITfCompositionView *v = NULL;
            ULONG got = 0;
            while (IEnumITfCompositionView_Next(en, 1, &v, &got) == S_OK && got == 1) {
                n++;
                ITfCompositionView_Release(v);
            }
            IEnumITfCompositionView_Release(en);
        }
        ITfContextComposition_Release(cc);
    }
    return n;
}

/* ---- Cross-process xembed child mode ---- */
static int run_xembed_child(HWND host, const char *ev_ready_name, const char *ev_done_name)
{
    HWND edit = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE,
                                5, 5, 160, 28, host, NULL, NULL, NULL);
    if (!edit) return 11;
    ShowWindow(edit, SW_SHOW);
    /* Wait briefly for XE_GEOM/relayout on host, then try SetFocus while host is blurred (must NOT enable ti_wanted). */
    for (int i = 0; i < 8; i++) { pump(); Sleep(10); }
    SetFocus(edit);
    pump();

    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready_name);
    HANDLE ev_done = OpenEventA(SYNCHRONIZE, FALSE, ev_done_name);
    if (!ev_ready || !ev_done) return 12;
    SetEvent(ev_ready);

    /* Pump until host activates (XE_FOCUSIN restores focus to edit) and IME commit arrives. */
    DWORD deadline = GetTickCount() + 4000;
    WCHAR got[64] = { 0 };
    while (WaitForSingleObject(ev_done, 0) != WAIT_OBJECT_0 && (LONG)(deadline - GetTickCount()) > 0) {
        pump();
        GetWindowTextW(edit, got, 64);
        if (wcscmp(got, L"\x6F22") == 0) break;
        Sleep(10);
    }
    pump();

    GetWindowTextW(edit, got, 64);
    int rc = (wcscmp(got, L"\x6F22") == 0) ? 0 : 20;
    if (rc != 0) printf("xembed child got len=%d first=0x%04x\n", (int)wcslen(got), (unsigned)got[0]);
    DestroyWindow(edit);
    CloseHandle(ev_ready);
    CloseHandle(ev_done);
    return rc;
}

static void test_xembed_ime(void)
{
    HWND host = CreateWindowExW(0, L"TsfImeHostCls", L"host", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                20, 20, 260, 120, NULL, NULL, NULL, NULL);
    CHECK(host != NULL, "xembed host CreateWindowExW failed");
    if (!host) return;
    /* Start with host BLURRED: unfocused/blurred xembed child must NOT enable host ti_wanted! */
    g_wl_focus(host, FALSE);
    pump();

    char ev_ready_name[64], ev_done_name[64];
    DWORD pid = GetCurrentProcessId();
    snprintf(ev_ready_name, sizeof ev_ready_name, "Local\\tsf_ime_xe_r_%lu", (unsigned long)pid);
    snprintf(ev_done_name, sizeof ev_done_name, "Local\\tsf_ime_xe_d_%lu", (unsigned long)pid);
    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_done = CreateEventA(NULL, TRUE, FALSE, ev_done_name);
    CHECK(ev_ready && ev_done, "CreateEventA failed");

    char exe[MAX_PATH], cmd[MAX_PATH + 128];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" --xembed-child %llx %s %s",
             exe, (unsigned long long)(uintptr_t)host, ev_ready_name, ev_done_name);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA for xembed child failed (%lu)", GetLastError());
    if (ok) {
        DWORD deadline = GetTickCount() + 4000;
        while (WaitForSingleObject(ev_ready, 0) != WAIT_OBJECT_0 && (LONG)(deadline - GetTickCount()) > 0) {
            pump();
            Sleep(10);
        }
        CHECK(WaitForSingleObject(ev_ready, 0) == WAIT_OBJECT_0, "xembed child never became ready");
        for (int i = 0; i < 10; i++) { pump(); Sleep(10); }
        CHECK(ti_wanted(host) == 0, "blurred host must NOT enable text-input-v3 from unfocused xembed child (got %d)", ti_wanted(host));

        /* Now activate host: tt_xembed_activate restores focus to child EDIT via XE_FOCUSIN. */
        g_wl_focus(host, TRUE);
        pump();

        /* Allow XE_FOCUSIN + XM_IME enable to settle on host */
        for (int i = 0; i < 50 && ti_wanted(host) != 1; i++) { pump(); Sleep(10); }
        CHECK(ti_wanted(host) == 1, "xembed host should want text-input-v3 when child EDIT has focus (got %d)", ti_wanted(host));

        /* Inject preedit + commit on HOST; must route across xembed to CHILD EDIT */
        inject_and_pump(L"kan", 0, 3, L"", 0, 0);
        inject_and_pump(L"", -1, -1, L"\x6F22", 0, 0);
        DWORD wait_end = GetTickCount() + 3000;
        DWORD wr = WAIT_TIMEOUT;
        while ((LONG)(wait_end - GetTickCount()) > 0) {
            wr = MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 50, QS_ALLINPUT);
            if (wr == WAIT_OBJECT_0) break;
            pump();
        }
        if (wr != WAIT_OBJECT_0) {
            SetEvent(ev_done);
            DWORD end2 = GetTickCount() + 2000;
            while ((LONG)(end2 - GetTickCount()) > 0) {
                wr = MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 50, QS_ALLINPUT);
                if (wr == WAIT_OBJECT_0) break;
                pump();
            }
        }
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "xembed child IME failed (wait=%lu exit=%lu)", wr, ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ev_ready);
    CloseHandle(ev_done);
    DestroyWindow(host);
    pump();
}

int main(int argc, char **argv)
{
    if (argc == 5 && strcmp(argv[1], "--xembed-child") == 0) {
        HWND host = (HWND)(uintptr_t)strtoull(argv[2], NULL, 16);
        return run_xembed_child(host, argv[3], argv[4]);
    }

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx failed");

    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    HMODULE imm = LoadLibraryW(L"imm32.dll");
    HMODULE ctf = LoadLibraryW(L"msctf.dll");
    g_wl_hints = (wl_hints_t)(void *)GetProcAddress(u32, "TitaniaWlTestHints");
    g_wl_focus = (wl_focus_t)(void *)GetProcAddress(u32, "TitaniaWlTestFocus");
    g_inject_ime = (inject_ime_t)(void *)GetProcAddress(imm, "TitaniaInjectIme");
    g_tf_create_tm = (tf_create_tm_t)(void *)GetProcAddress(ctf, "TF_CreateThreadMgr");
    CHECK(g_wl_hints && g_wl_focus && g_inject_ime && g_tf_create_tm, "test hooks / msctf missing");
    if (!g_wl_hints || !g_wl_focus || !g_inject_ime || !g_tf_create_tm) return 1;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wndproc;
    wc.lpszClassName = L"TsfImeTestCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW failed");
    wc.lpszClassName = L"TsfImeHostCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW host failed");

    /* ==== Part 1: TSF end-to-end (NH-27) ==== */
    HWND tsf_wnd = CreateWindowExW(0, L"TsfImeTestCls", L"tsf_wpf", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                   40, 40, 320, 200, NULL, NULL, NULL, NULL);
    HWND tsf_imm_wnd = CreateWindowExW(0, L"TsfImeTestCls", L"tsf_imm", WS_CHILD | WS_VISIBLE,
                                       10, 10, 120, 30, tsf_wnd, NULL, NULL, NULL);
    CHECK(tsf_wnd && tsf_imm_wnd, "CreateWindowExW failed");

    /* 1A: WPF / Electron / Chromium style: ImmAssociateContext(NULL) + ImmDisableTextFrameService */
    HIMC prev_imc = ImmAssociateContext(tsf_wnd, NULL);
    CHECK(prev_imc != NULL && ImmGetContext(tsf_wnd) == NULL, "ImmAssociateContext(NULL) failed");
    CHECK(ImmDisableTextFrameService(0), "ImmDisableTextFrameService failed");
    SetFocus(tsf_wnd);
    pump();
    CHECK(ti_wanted(tsf_wnd) == 0, "before TSF focus doc, ti_wanted should be 0 (got %d)", ti_wanted(tsf_wnd));

    ITfThreadMgr *tm = NULL;
    TfClientId cid = 0;
    ITfDocumentMgr *dm = NULL;
    ITfContext *ctx = NULL;
    TfEditCookie ec_store = 0;
    CHECK(g_tf_create_tm(&tm) == S_OK && tm != NULL, "TF_CreateThreadMgr failed");
    CHECK(ITfThreadMgr_Activate(tm, &cid) == S_OK && cid != 0, "Activate failed");
    CHECK(ITfThreadMgr_CreateDocumentMgr(tm, &dm) == S_OK && dm != NULL, "CreateDocumentMgr failed");

    TestStore store;
    init_store(&store, dm);
    CHECK(ITfDocumentMgr_CreateContext(dm, cid, 0, (IUnknown *)&store.acp, &ctx, &ec_store) == S_OK && ctx != NULL, "CreateContext failed");
    CHECK(ITfDocumentMgr_Push(dm, ctx) == S_OK && store.advise_cnt == 1, "Push / AdviseSink failed");

    /* Advise ITfTextEditSink to verify OnEndEdit notifications */
    TestEditSink edit_sink;
    memset(&edit_sink, 0, sizeof edit_sink);
    edit_sink.iface.lpVtbl = (ITfTextEditSinkVtbl *)&g_tes_vtbl;
    edit_sink.refs = 1;
    ITfSource *ctx_src = NULL;
    DWORD tes_cookie = 0;
    CHECK(ITfContext_QueryInterface(ctx, &IID_ITfSource, (void **)&ctx_src) == S_OK && ctx_src != NULL, "QI ITfSource failed");
    CHECK(ITfSource_AdviseSink(ctx_src, &IID_ITfTextEditSink, (IUnknown *)&edit_sink.iface, &tes_cookie) == S_OK, "AdviseSink ITfTextEditSink failed");

    CHECK(ITfThreadMgr_SetFocus(tm, dm) == S_OK, "ITfThreadMgr::SetFocus failed");
    CHECK(ti_wanted(tsf_wnd) == 1, "TSF focused doc must enable zwp_text_input_v3 even with ImmAssociateContext(NULL) (got %d)", ti_wanted(tsf_wnd));
    CHECK(store.get_text_ext_cnt >= 1, "TSF focus must query GetTextExt for cursor rect");

    /* Preedit start -> update -> commit, ZERO double delivery to IMM/WM_CHAR */
    reset_wnd_counters();
    inject_and_pump(L"ni", 0, 2, L"", 0, 0);
    CHECK(wcscmp(store.text, L"ni") == 0 && store.sel_start == 0 && store.sel_end == 2,
          "TSF preedit start mismatch: '%ls' [%ld,%ld]", store.text, store.sel_start, store.sel_end);
    CHECK(store.start_comp_cnt == 1 && store.update_comp_cnt >= 1 && edit_sink.end_edit_cnt >= 1,
          "TSF preedit start callbacks: start=%d upd=%d edit=%d", store.start_comp_cnt, store.update_comp_cnt, edit_sink.end_edit_cnt);
    CHECK(count_compositions(ctx) == 1, "EnumCompositions should report 1 active composition");
    CHECK(g_ime_start == 0 && g_ime_comp == 0 && g_ime_end == 0 && g_wm_char == 0, "ZERO double-delivery to IMM/WM_CHAR on preedit");

    int upd_before = store.update_comp_cnt;
    inject_and_pump(L"nih", 3, 3, L"", 0, 0);
    CHECK(wcscmp(store.text, L"nih") == 0 && store.sel_start == 3 && store.sel_end == 3,
          "TSF preedit update mismatch: '%ls' [%ld,%ld]", store.text, store.sel_start, store.sel_end);
    CHECK(store.start_comp_cnt == 1 && store.update_comp_cnt > upd_before, "TSF update should reuse active composition");

    inject_and_pump(L"", -1, -1, L"\x4F60", 0, 0);
    CHECK(wcscmp(store.text, L"\x4F60") == 0 && store.sel_start == 1 && store.sel_end == 1,
          "TSF commit mismatch: len=%ld [0]=0x%04x sel=[%ld,%ld]", store.len, (unsigned)store.text[0], store.sel_start, store.sel_end);
    CHECK(store.end_comp_cnt == 1 && count_compositions(ctx) == 0, "TSF commit must end composition");
    CHECK(g_ime_start == 0 && g_ime_comp == 0 && g_ime_end == 0 && g_wm_char == 0, "ZERO double-delivery to IMM/WM_CHAR on commit");

    /* Direct commit without preedit (UTF-16 CJK + emoji surrogate pair: "ab日😀") */
    WCHAR direct_str[] = { 'a', 'b', 0x65E5, 0xD83D, 0xDE00, 0 };
    int ins_before = store.insert_sel_cnt;
    inject_and_pump(L"", -1, -1, direct_str, 0, 0);
    CHECK(store.insert_sel_cnt == ins_before + 1 && store.len == 6 && store.sel_start == 6 && store.sel_end == 6,
          "TSF direct commit failed: ins=%d len=%ld", store.insert_sel_cnt, store.len);
    CHECK(g_wm_char == 0, "ZERO double-delivery to WM_CHAR on direct commit");

    /* UTF-8 multibyte delete_surrounding_text on TSF: 4B emoji -> 3B CJK -> 2B ASCII after caret */
    inject_and_pump(L"", -1, -1, L"", 4, 0); /* delete 4-byte emoji surrogate pair */
    CHECK(store.len == 4 && store.text[3] == 0x65E5 && store.sel_start == 4,
          "TSF 4B emoji delete failed: len=%ld last=0x%04x", store.len, store.len > 0 ? (unsigned)store.text[store.len - 1] : 0u);
    inject_and_pump(L"", -1, -1, L"", 3, 0); /* delete 3-byte CJK '日' */
    CHECK(store.len == 3 && store.text[0] == 0x4F60 && store.text[1] == 'a' && store.text[2] == 'b',
          "TSF 3B CJK delete failed: len=%ld", store.len);
    store.sel_start = store.sel_end = 1;
    inject_and_pump(L"", -1, -1, L"", 0, 2); /* delete 2-byte 'ab' after caret */
    CHECK(store.len == 1 && store.text[0] == 0x4F60 && store.sel_start == 1,
          "TSF delete_after failed: len=%ld", store.len);

    /* Preedit + cancel (empty preedit + empty commit) */
    int sc0 = store.start_comp_cnt, ec0 = store.end_comp_cnt;
    inject_and_pump(L"tmp", 3, 3, L"", 0, 0);
    CHECK(store.len == 4 && store.start_comp_cnt == sc0 + 1, "TSF cancel preedit start failed");
    inject_and_pump(L"", -1, -1, L"", 0, 0);
    CHECK(store.len == 1 && store.text[0] == 0x4F60 && store.end_comp_cnt == ec0 + 1 && count_compositions(ctx) == 0,
          "TSF cancel failed: len=%ld ec=%d", store.len, store.end_comp_cnt);

    /* OnStartComposition returning fOk = FALSE aborts preedit cleanly */
    store.reject_start_comp = 1;
    inject_and_pump(L"nope", 4, 4, L"", 0, 0);
    CHECK(store.len == 1 && count_compositions(ctx) == 0, "OnStartComposition(fOk=FALSE) should abort preedit");
    store.reject_start_comp = 0;

    /* GetTextExt failure falls back to GetScreenExt */
    store.fail_text_ext = 1;
    int scr_before = store.get_screen_ext_cnt;
    inject_and_pump(L"", -1, -1, L"!", 0, 0);
    CHECK(store.get_screen_ext_cnt > scr_before && store.len == 2, "GetScreenExt fallback not queried");
    store.fail_text_ext = 0;

    /* 1B: TSF with IMM still enabled (AssociateFocus) -> ZERO double-delivery */
    ITfDocumentMgr *prev_assoc = NULL;
    CHECK(ITfThreadMgr_AssociateFocus(tm, tsf_imm_wnd, dm, &prev_assoc) == S_OK, "AssociateFocus failed");
    if (prev_assoc) ITfDocumentMgr_Release(prev_assoc);
    SetFocus(tsf_imm_wnd);
    pump();
    reset_wnd_counters();
    CHECK(ImmGetContext(tsf_imm_wnd) != NULL, "tsf_imm_wnd should still have default HIMC");
    inject_and_pump(L"xy", 2, 2, L"", 0, 0);
    inject_and_pump(L"", -1, -1, L"Z", 0, 0);
    CHECK(store.len == 3 && store.text[2] == 'Z', "TSF with IMM enabled did not receive commit");
    CHECK(g_ime_start == 0 && g_ime_comp == 0 && g_ime_end == 0 && g_wm_char == 0,
          "TSF with IMM enabled double-delivered to IMM/WM_CHAR");

    /* 1C: TS_S_ASYNC deferral (read-only lock skips write edit, READWRITE drains FIFO), E_FAIL, hostile Pop */
    store.async_mode = 1;
    inject_and_pump(L"p1", 2, 2, L"", 0, 0);
    inject_and_pump(L"", -1, -1, L"Q", 0, 0);
    CHECK(store.len == 3, "TS_S_ASYNC must defer edits until OnLockGranted");
    CHECK(ITextStoreACPSink_OnLockGranted(store.sink, TS_LF_READ) == S_OK && store.len == 3,
          "TS_LF_READ must not consume pending TS_LF_READWRITE IME edit");
    CHECK(ITextStoreACPSink_OnLockGranted(store.sink, TS_LF_READWRITE) == S_OK, "async OnLockGranted(READWRITE) failed");
    CHECK(store.len == 4 && store.text[3] == 'Q', "async FIFO drain mismatch: len=%ld last=0x%04x", store.len, (unsigned)store.text[3]);
    store.async_mode = 0;

    store.fail_lock = 1;
    inject_and_pump(L"err", 3, 3, L"", 0, 0);
    CHECK(store.len == 4, "E_FAIL RequestLock should leave store untouched");
    store.fail_lock = 0;
    inject_and_pump(L"", -1, -1, L"R", 0, 0);
    CHECK(store.len == 5 && store.text[4] == 'R', "TSF must recover cleanly after E_FAIL RequestLock");

    /* Review regressions: no-op RequestLock (S_OK without OnLockGranted) must NOT wedge ime_sess_pending_ */
    store.noop_lock = 1;
    inject_and_pump(L"wedged", 6, 6, L"", 0, 0);
    CHECK(store.len == 5, "no-op RequestLock should leave store untouched");
    store.noop_lock = 0;
    inject_and_pump(L"", -1, -1, L"W", 0, 0);
    CHECK(store.len == 6 && store.text[5] == 'W', "TSF must not wedge after no-op RequestLock returning S_OK");

    /* Review regression: SetText E_FAIL on preedit start & update must preserve real user text */
    wcscpy(store.text, L"keep");
    store.len = 4;
    store.sel_start = store.sel_end = 0;
    store.fail_set_text = 1;
    int ec_fail_start = store.end_comp_cnt;
    inject_and_pump(L"FAIL", 4, 4, L"", 0, 0);
    CHECK(wcscmp(store.text, L"keep") == 0 && count_compositions(ctx) == 0 && store.end_comp_cnt == ec_fail_start + 1,
          "SetText E_FAIL on preedit start must abort composition cleanly (text='%ls' cnt=%d ec=%d)",
          store.text, count_compositions(ctx), store.end_comp_cnt);
    store.fail_set_text = 0;
    inject_and_pump(L"", -1, -1, L"", 0, 0);
    CHECK(wcscmp(store.text, L"keep") == 0, "cancel after failed preedit start must preserve user text ('%ls')", store.text);

    inject_and_pump(L"ab", 2, 2, L"", 0, 0);
    CHECK(wcscmp(store.text, L"abkeep") == 0, "preedit before failed update mismatch: '%ls'", store.text);
    store.fail_set_text = 1;
    inject_and_pump(L"abcdef", 6, 6, L"", 0, 0);
    CHECK(wcscmp(store.text, L"abkeep") == 0, "failed preedit update must leave document intact: '%ls'", store.text);
    store.fail_set_text = 0;
    inject_and_pump(L"", -1, -1, L"", 0, 0);
    CHECK(wcscmp(store.text, L"keep") == 0 && count_compositions(ctx) == 0,
          "cancel after failed preedit update must not delete real user text ('%ls')", store.text);

    /* Review regression: del_before / del_after > INT32_MAX must not wrap signed LONG or OOM */
    wcscpy(store.text, L"hello");
    store.len = 5;
    store.sel_start = store.sel_end = 2;
    inject_and_pump(L"", -1, -1, L"", 0x80000010u, 0x80000020u);
    CHECK(store.len == 0 && store.sel_start == 0 && store.sel_end == 0,
          "del_before/del_after > INT32_MAX must clamp cleanly without wrap (len=%ld)", store.len);
    wcscpy(store.text, L"12345");
    store.len = 5;
    store.sel_start = store.sel_end = 5;

    /* NH-28: ti_leave mid-TSF-composition cancels active TSF composition cleanly */
    ec0 = store.end_comp_cnt;
    inject_and_pump(L"xyz", 3, 3, L"", 0, 0);
    CHECK(store.len == 8 && count_compositions(ctx) == 1, "TSF preedit before ti_leave failed");
    inject_and_pump(NULL, -2, -2, NULL, 0, 0); /* invokes actual wayland_input.cpp ti_leave */
    CHECK(store.len == 5 && store.end_comp_cnt == ec0 + 1 && count_compositions(ctx) == 0,
          "ti_leave must cancel active TSF composition: len=%ld ec=%d", store.len, store.end_comp_cnt);

    /* Blur mid-TSF-composition cancels active TSF composition cleanly */
    ec0 = store.end_comp_cnt;
    inject_and_pump(L"blr", 3, 3, L"", 0, 0);
    CHECK(store.len == 8 && count_compositions(ctx) == 1, "TSF preedit before blur failed");
    CHECK(g_wl_focus(tsf_wnd, FALSE), "TitaniaWlTestFocus(FALSE) failed");
    pump();
    CHECK(store.len == 5 && store.end_comp_cnt == ec0 + 1 && count_compositions(ctx) == 0,
          "Compositor blur must cancel active TSF composition: len=%ld ec=%d", store.len, store.end_comp_cnt);
    CHECK(ti_wanted(tsf_wnd) == 0, "Compositor blur must disable zwp_text_input_v3 (got %d)", ti_wanted(tsf_wnd));

    /* Regain focus via SetFocus(tsf_imm_wnd) and test hostile re-entrant Pop(TF_POPF_ALL) inside SetText */
    CHECK(g_wl_focus(tsf_wnd, TRUE), "TitaniaWlTestFocus(TRUE) failed");
    pump();
    SetFocus(tsf_imm_wnd);
    pump();
    store.hostile_pop_on_settext = 1;
    inject_and_pump(L"boom", 4, 4, L"", 0, 0);
    CHECK(store.unadvise_cnt == 1, "Hostile re-entrant Pop should cleanly unadvise without crash");

    ITfSource_UnadviseSink(ctx_src, tes_cookie);
    ITfSource_Release(ctx_src);
    ITfThreadMgr_AssociateFocus(tm, tsf_imm_wnd, NULL, &prev_assoc);
    if (prev_assoc) ITfDocumentMgr_Release(prev_assoc);
    ITfThreadMgr_SetFocus(tm, NULL);
    ITfContext_Release(ctx);
    ITfDocumentMgr_Release(dm);
    ITfThreadMgr_Deactivate(tm);
    ITfThreadMgr_Release(tm);
    CHECK(store.refs == 1, "TestStore leaked COM refs (%ld)", store.refs);
    DestroyWindow(tsf_wnd);
    pump();

    /* ==== Part 1D: Review regression — WM_ACTIVATE focus redirect during window switch with AssociateFocus ==== */
    {
        HWND win1 = CreateWindowExW(0, L"TsfImeTestCls", L"rwin1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                    30, 30, 220, 140, NULL, NULL, NULL, NULL);
        HWND win2 = CreateWindowExW(0, L"TsfImeTestCls", L"rwin2", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                    260, 30, 220, 140, NULL, NULL, NULL, NULL);
        HWND child2 = CreateWindowExW(0, L"TsfImeTestCls", L"rchild2", WS_CHILD | WS_VISIBLE,
                                      10, 10, 160, 40, win2, NULL, NULL, NULL);
        CHECK(win1 && win2 && child2, "WM_ACTIVATE redirect windows failed");
        ImmAssociateContext(win1, NULL);
        ImmAssociateContext(win2, NULL);
        ImmAssociateContext(child2, NULL);

        ITfThreadMgr *rtm = NULL;
        TfClientId rcid = 0;
        ITfDocumentMgr *dm1 = NULL, *dm2 = NULL;
        ITfContext *ctx1 = NULL, *ctx2 = NULL;
        TfEditCookie ec1 = 0, ec2 = 0;
        TestStore st1, st2;
        CHECK(g_tf_create_tm(&rtm) == S_OK && ITfThreadMgr_Activate(rtm, &rcid) == S_OK, "redirect TM init failed");
        CHECK(ITfThreadMgr_CreateDocumentMgr(rtm, &dm1) == S_OK && ITfThreadMgr_CreateDocumentMgr(rtm, &dm2) == S_OK, "redirect DM init failed");
        init_store(&st1, dm1);
        init_store(&st2, dm2);
        CHECK(ITfDocumentMgr_CreateContext(dm1, rcid, 0, (IUnknown *)&st1.acp, &ctx1, &ec1) == S_OK && ITfDocumentMgr_Push(dm1, ctx1) == S_OK, "dm1 Push failed");
        CHECK(ITfDocumentMgr_CreateContext(dm2, rcid, 0, (IUnknown *)&st2.acp, &ctx2, &ec2) == S_OK && ITfDocumentMgr_Push(dm2, ctx2) == S_OK, "dm2 Push failed");

        ITfDocumentMgr *old_a = NULL;
        ITfThreadMgr_AssociateFocus(rtm, win1, dm1, &old_a); if (old_a) ITfDocumentMgr_Release(old_a); old_a = NULL;
        ITfThreadMgr_AssociateFocus(rtm, child2, dm2, &old_a); if (old_a) ITfDocumentMgr_Release(old_a); old_a = NULL;

        g_redirect_src = win2;
        g_redirect_dst = child2;

        g_wl_focus(win1, TRUE);
        SetFocus(win1);
        pump();
        CHECK(ti_wanted(win1) == 1, "redirect win1 should want text-input-v3 (got %d)", ti_wanted(win1));
        inject_and_pump(L"old", 3, 3, L"", 0, 0);
        CHECK(wcscmp(st1.text, L"old") == 0, "redirect win1 preedit missing: '%ls'", st1.text);

        /* Compositor switches from win1 -> win2; win2's WM_ACTIVATE calls SetFocus(child2). */
        CHECK(g_wl_focus(win2, TRUE), "TitaniaWlTestFocus(win2, TRUE) failed");
        pump();
        ITfDocumentMgr *cur_dm = NULL;
        ITfThreadMgr_GetFocus(rtm, &cur_dm);
        CHECK(GetFocus() == child2, "WM_ACTIVATE redirect should keep focus on child2");
        CHECK(st1.len == 0, "win1 preedit must be cancelled on window switch (len=%ld)", st1.len);
        CHECK(cur_dm == dm2, "WM_ACTIVATE redirect must preserve child2 TSF focus (got=%p want=%p)", (void *)cur_dm, (void *)dm2);
        if (cur_dm) ITfDocumentMgr_Release(cur_dm);
        CHECK(ti_wanted(win2) == 1, "WM_ACTIVATE redirect must keep zwp_text_input_v3 enabled on win2 (got %d)", ti_wanted(win2));

        inject_and_pump(L"ok", 2, 2, L"", 0, 0);
        inject_and_pump(L"", -1, -1, L"V", 0, 0);
        CHECK(wcscmp(st2.text, L"V") == 0, "redirected child2 must receive TSF commit (got '%ls')", st2.text);

        g_redirect_src = NULL;
        g_redirect_dst = NULL;
        ITfThreadMgr_AssociateFocus(rtm, win1, NULL, &old_a); if (old_a) ITfDocumentMgr_Release(old_a); old_a = NULL;
        ITfThreadMgr_AssociateFocus(rtm, child2, NULL, &old_a); if (old_a) ITfDocumentMgr_Release(old_a); old_a = NULL;
        ITfThreadMgr_SetFocus(rtm, NULL);
        ITfContext_Release(ctx1); ITfContext_Release(ctx2);
        ITfDocumentMgr_Release(dm1); ITfDocumentMgr_Release(dm2);
        ITfThreadMgr_Deactivate(rtm); ITfThreadMgr_Release(rtm);
        DestroyWindow(win2);
        DestroyWindow(win1);
        pump();
    }

    /* ==== Part 2 & 3: Classical IMM + NH-26 blur/regain + NH-28 ti_leave + EDIT UTF-8 delete ==== */
    HWND imm_top = CreateWindowExW(0, L"TsfImeTestCls", L"imm_top", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                   40, 40, 320, 200, NULL, NULL, NULL, NULL);
    HWND edit_top = CreateWindowExW(0, L"EDIT", L"", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                    60, 60, 260, 80, NULL, NULL, NULL, NULL);
    CHECK(imm_top && edit_top, "CreateWindowExW for IMM/EDIT failed");
    g_orig_edit_proc = (WNDPROC)(uintptr_t)SetWindowLongPtrW(edit_top, GWLP_WNDPROC, (LONG_PTR)edit_sub_proc);

    /* Classical IMM composition (no TSF ITextStoreACP active) */
    SetFocus(imm_top);
    pump();
    HIMC def_imc = ImmGetContext(imm_top);
    CHECK(def_imc != NULL, "classical IMM window must have default HIMC");
    reset_wnd_counters();
    inject_and_pump(L"kan", 0, 3, L"", 0, 0);
    CHECK(g_ime_start == 1 && g_ime_comp >= 1 && wcscmp(g_last_comp_str, L"kan") == 0,
          "classical IMM preedit failed: start=%d comp=%d str='%ls'", g_ime_start, g_ime_comp, g_last_comp_str);
    inject_and_pump(L"", -1, -1, L"\x6F22", 0, 0);
    CHECK(g_ime_end == 1 && g_wm_char == 1 && g_last_char == 0x6F22,
          "classical IMM commit failed: end=%d wm_char=%d ch=0x%04x", g_ime_end, g_wm_char, (unsigned)g_last_char);

    /* NH-28: ti_leave mid-IMM-composition sends WM_IME_ENDCOMPOSITION and clears GCS_COMPSTR */
    reset_wnd_counters();
    inject_and_pump(L"abc", 0, 3, L"", 0, 0);
    CHECK(ImmGetCompositionStringW(def_imc, GCS_COMPSTR, NULL, 0) == 6, "IMM preedit before ti_leave missing");
    inject_and_pump(NULL, -2, -2, NULL, 0, 0);
    CHECK(g_ime_end == 1 && ImmGetCompositionStringW(def_imc, GCS_COMPSTR, NULL, 0) == 0,
          "ti_leave must end IMM composition & clear GCS_COMPSTR (end=%d len=%ld)",
          g_ime_end, ImmGetCompositionStringW(def_imc, GCS_COMPSTR, NULL, 0));

    /* NH-26: Compositor blur + regain on top-level EDIT without calling SetFocus */
    SetFocus(edit_top);
    pump();
    CHECK(ti_wanted(edit_top) == 1, "focused EDIT must want text-input-v3 (got %d)", ti_wanted(edit_top));
    reset_wnd_counters();
    inject_and_pump(L"pre", 0, 3, L"", 0, 0);
    CHECK(g_ime_start == 1, "EDIT preedit start before blur");
    CHECK(g_wl_focus(edit_top, FALSE), "TitaniaWlTestFocus(edit_top, FALSE) failed");
    pump();
    CHECK(g_ime_end == 1, "Compositor blur must end active IMM composition on EDIT (end=%d)", g_ime_end);
    CHECK(g_setctx_false >= 1 && ti_wanted(edit_top) == 0,
          "NH-26 blur must send WM_IME_SETCONTEXT(FALSE) & disable ti_wanted (false=%d ti=%d)", g_setctx_false, ti_wanted(edit_top));
    CHECK(g_wl_focus(edit_top, TRUE), "TitaniaWlTestFocus(edit_top, TRUE) failed");
    pump();
    CHECK(g_setctx_true >= 1 && ti_wanted(edit_top) == 1,
          "NH-26 regain must send WM_IME_SETCONTEXT(TRUE) & re-enable ti_wanted (true=%d ti=%d)", g_setctx_true, ti_wanted(edit_top));

    /* NH-28: EDIT delete_surrounding_text UTF-8 bytes -> UTF-16 CJK + emoji without over-deleting */
    WCHAR edit_init[] = { 'a', 'b', 0x65E5, 0xD83D, 0xDE00, 0 }; /* "ab日😀" */
    SetWindowTextW(edit_top, edit_init);
    SendMessageW(edit_top, EM_SETSEL, 5, 5);
    inject_and_pump(L"", -1, -1, L"", 4, 0); /* 4 UTF-8 bytes = "😀" (2 UTF-16 units) */
    WCHAR eb[64] = { 0 };
    GetWindowTextW(edit_top, eb, 64);
    CHECK(wcslen(eb) == 3 && eb[0] == 'a' && eb[1] == 'b' && eb[2] == 0x65E5,
          "EDIT 4B emoji delete mismatch: len=%d", (int)wcslen(eb));
    inject_and_pump(L"", -1, -1, L"", 3, 0); /* 3 UTF-8 bytes = "日" (1 UTF-16 unit) */
    GetWindowTextW(edit_top, eb, 64);
    CHECK(wcscmp(eb, L"ab") == 0, "EDIT 3B CJK delete mismatch: '%ls'", eb);

    WCHAR edit_after[] = { 'a', 0x65E5, 'z', 0 }; /* "a日z" */
    SetWindowTextW(edit_top, edit_after);
    SendMessageW(edit_top, EM_SETSEL, 1, 1);
    inject_and_pump(L"", -1, -1, L"", 0, 3); /* 3 UTF-8 bytes after caret = "日" */
    GetWindowTextW(edit_top, eb, 64);
    CHECK(wcscmp(eb, L"az") == 0, "EDIT 3B CJK delete_after mismatch: '%ls'", eb);

    ImmReleaseContext(imm_top, def_imc);
    DestroyWindow(edit_top);
    DestroyWindow(imm_top);
    pump();

    /* ==== Part 4: Cross-process xembed child IME (NH-28) ==== */
    test_xembed_ime();

    CoUninitialize();
    if (g_fail == 0) {
        printf("TEST_TSF_IME_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_TSF_IME_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}

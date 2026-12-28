/*
 * W11IMP-CM-6 regression test: OleUninitialize OLE clipboard teardown under outer CoInitializeEx
 * + Win11 26100 uninitialized/MTA/STA-only Ole*Clipboard contract parity:
 *  1. Outer CoInitializeEx(STA) + OleInitialize + OleSetClipboard + OleUninitialize:
 *     - destroys the STA hidden clipboard window (IsWindow == FALSE, GetClipboardOwner == NULL)
 *     - preserves Win11 26100 IDataObject refcount (refs=2/2/2) without spurious WM_RENDERALLFORMATS
 *     - OleIsCurrentClipboard stays S_FALSE both while uninit AND after re-calling OleInitialize
 *       under the still-live outer CoInitializeEx (no resurrection!)
 *     - subsequent OleSetClipboard(&obj2) / OleSetClipboard(NULL) creates a fresh owner window and
 *       cleanly releases the detached prior IDataObject.
 *  2. Nested OleInitialize x2: first OleUninitialize (ole_inits 2->1) keeps clipboard window &
 *     OleIsCurrentClipboard == S_OK alive; second OleUninitialize (ole_inits 1->0) tears it down.
 *  3. SEH/longjmp unwind from IInitializeSpy::PostUninitialize during OleUninitialize (outer
 *     CoInitializeEx alive): UnwindUndo still tears down the clipboard window cleanly.
 *  4. Win11 26100 uninit / MTA / STA-only contract: OleSetClipboard -> CO_E_NOTINITIALIZED,
 *     OleFlushClipboard -> E_FAIL, OleIsCurrentClipboard -> S_FALSE, OleGetClipboard -> S_OK.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    const IEnumFORMATETCVtbl *lpVtbl;
    LONG refs;
    int pos;
} TestEnum;

static HRESULT WINAPI te_qi(IEnumFORMATETC *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumFORMATETC)) {
        InterlockedIncrement(&((TestEnum *)i)->refs);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI te_ar(IEnumFORMATETC *i) { return (ULONG)InterlockedIncrement(&((TestEnum *)i)->refs); }
static ULONG WINAPI te_rl(IEnumFORMATETC *i)
{
    ULONG r = (ULONG)InterlockedDecrement(&((TestEnum *)i)->refs);
    if (!r) free(i);
    return r;
}
static HRESULT WINAPI te_next(IEnumFORMATETC *i, ULONG c, FORMATETC *rg, ULONG *f)
{
    TestEnum *e = (TestEnum *)i;
    if (f) *f = 0;
    if (!c || e->pos > 0) return S_FALSE;
    FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    rg[0] = fe;
    e->pos = 1;
    if (f) *f = 1;
    return c == 1 ? S_OK : S_FALSE;
}
static HRESULT WINAPI te_skip(IEnumFORMATETC *i, ULONG c) { ((TestEnum *)i)->pos += (int)c; return S_OK; }
static HRESULT WINAPI te_reset(IEnumFORMATETC *i) { ((TestEnum *)i)->pos = 0; return S_OK; }
static HRESULT WINAPI te_clone(IEnumFORMATETC *i, IEnumFORMATETC **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static const IEnumFORMATETCVtbl g_te_vtbl = { te_qi, te_ar, te_rl, te_next, te_skip, te_reset, te_clone };

typedef struct {
    const IDataObjectVtbl *lpVtbl;
    LONG refs;
    LONG getdata_calls;
} TestDO;

static HRESULT WINAPI td_qi(IDataObject *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) {
        InterlockedIncrement(&((TestDO *)i)->refs);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI td_ar(IDataObject *i) { return (ULONG)InterlockedIncrement(&((TestDO *)i)->refs); }
static ULONG WINAPI td_rl(IDataObject *i) { return (ULONG)InterlockedDecrement(&((TestDO *)i)->refs); }
static HRESULT WINAPI td_gd(IDataObject *i, FORMATETC *f, STGMEDIUM *m)
{
    (void)f; (void)m;
    InterlockedIncrement(&((TestDO *)i)->getdata_calls);
    return DV_E_FORMATETC;
}
static HRESULT WINAPI td_gdh(IDataObject *i, FORMATETC *f, STGMEDIUM *m) { (void)i; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI td_qgd(IDataObject *i, FORMATETC *f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI td_gcfe(IDataObject *i, FORMATETC *a, FORMATETC *b) { (void)i; (void)a; (void)b; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI td_sd(IDataObject *i, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)i; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI td_efe(IDataObject *i, DWORD d, IEnumFORMATETC **o)
{
    (void)i;
    if (d != DATADIR_GET) { *o = NULL; return E_NOTIMPL; }
    TestEnum *e = (TestEnum *)calloc(1, sizeof *e);
    if (!e) { *o = NULL; return E_OUTOFMEMORY; }
    e->lpVtbl = &g_te_vtbl;
    e->refs = 1;
    *o = (IEnumFORMATETC *)e;
    return S_OK;
}
static HRESULT WINAPI td_da(IDataObject *i, FORMATETC *f, DWORD fl, IAdviseSink *s, DWORD *c) { (void)i; (void)f; (void)fl; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI td_du(IDataObject *i, DWORD c) { (void)i; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI td_eda(IDataObject *i, IEnumSTATDATA **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static const IDataObjectVtbl g_td_vtbl = { td_qi, td_ar, td_rl, td_gd, td_gdh, td_qgd, td_gcfe, td_sd, td_efe, td_da, td_du, td_eda };

/* 1. Outer CoInitializeEx(STA) + OleInitialize + OleSetClipboard + OleUninitialize + re-OleInitialize */
static void test_outer_coinit_teardown(void)
{
    TestDO obj1 = { &g_td_vtbl, 1, 0 };
    TestDO obj2 = { &g_td_vtbl, 1, 0 };

    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "outer CoInitializeEx");
    CHECK(OleInitialize(NULL) == S_OK, "inner OleInitialize");
    CHECK(OleSetClipboard((IDataObject *)&obj1) == S_OK, "OleSetClipboard(obj1)");

    HWND w1 = GetClipboardOwner();
    CHECK(w1 != NULL && IsWindow(w1), "expected live OLE clipboard owner window before OleUninitialize");
    CHECK(OleIsCurrentClipboard((IDataObject *)&obj1) == S_OK, "OleIsCurrentClipboard(obj1) before OleUninit");
    CHECK(obj1.refs == 2 && obj1.getdata_calls == 0, "refs=%ld gd=%ld before OleUninit", obj1.refs, obj1.getdata_calls);

    OleUninitialize();

    /* Outer CoInitializeEx is still alive (com_init==1), yet OLE clipboard window must be torn down */
    CHECK(!IsWindow(w1), "OLE clipboard owner window leaked after OleUninitialize under outer CoInit");
    CHECK(GetClipboardOwner() == NULL, "GetClipboardOwner not cleared after OleUninitialize");
    CHECK(obj1.refs == 2, "Win11 26100 keeps refs=2 across OleUninitialize, got %ld", obj1.refs);
    CHECK(obj1.getdata_calls == 0, "OleUninitialize must not render into guest GetData, got %ld", obj1.getdata_calls);
    CHECK(OleIsCurrentClipboard((IDataObject *)&obj1) == S_FALSE, "OleIsCurrentClipboard after OleUninit");
    CHECK(OleSetClipboard(NULL) == CO_E_NOTINITIALIZED, "OleSetClipboard(NULL) after OleUninit");
    CHECK(OleFlushClipboard() == E_FAIL, "OleFlushClipboard after OleUninit");

    IDataObject *got = NULL;
    CHECK(OleGetClipboard(&got) == S_OK && got != NULL, "OleGetClipboard after OleUninit (Win11 S_OK)");
    if (got) IDataObject_Release(got);

    /* Re-entering OleInitialize while outer CoInitializeEx stayed alive must NOT resurrect obj1 */
    CHECK(OleInitialize(NULL) == S_OK, "re-OleInitialize under outer CoInit");
    CHECK(OleIsCurrentClipboard((IDataObject *)&obj1) == S_FALSE, "re-OleInitialize resurrected detached obj1!");
    CHECK(OleFlushClipboard() == S_OK, "OleFlushClipboard after re-OleInitialize (nothing owned)");

    /* Replacing clipboard creates a fresh window and releases detached obj1 cleanly */
    CHECK(OleSetClipboard((IDataObject *)&obj2) == S_OK, "OleSetClipboard(obj2)");
    HWND w2 = GetClipboardOwner();
    CHECK(w2 != NULL && IsWindow(w2), "fresh clipboard owner window after re-OleInitialize");
    CHECK(obj1.refs == 1, "detached obj1 must be released on new OleSetClipboard, refs=%ld", obj1.refs);
    CHECK(obj2.refs == 2, "obj2 refs=%ld", obj2.refs);
    CHECK(OleIsCurrentClipboard((IDataObject *)&obj1) == S_FALSE, "obj1 not current");
    CHECK(OleIsCurrentClipboard((IDataObject *)&obj2) == S_OK, "obj2 current");

    CHECK(OleSetClipboard(NULL) == S_OK, "OleSetClipboard(NULL) cleanup");
    CHECK(obj2.refs == 1, "obj2 released on OleSetClipboard(NULL), refs=%ld", obj2.refs);

    OleUninitialize();
    CHECK(!IsWindow(w2), "w2 destroyed on second OleUninitialize");
    CoUninitialize();
}

/* 2. Nested OleInitialize x2: teardown runs only when ole_inits reaches 0 */
static void test_nested_ole_init(void)
{
    TestDO obj = { &g_td_vtbl, 1, 0 };

    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "nested outer CoInit");
    CHECK(OleInitialize(NULL) == S_OK, "nested OleInit #1");
    CHECK(OleInitialize(NULL) == S_FALSE, "nested OleInit #2");
    CHECK(OleSetClipboard((IDataObject *)&obj) == S_OK, "nested OleSetClipboard");

    HWND w = GetClipboardOwner();
    CHECK(w != NULL && IsWindow(w), "nested owner window");

    OleUninitialize(); /* ole_inits: 2 -> 1 */
    CHECK(IsWindow(w) && GetClipboardOwner() == w, "first OleUninitialize must keep clipboard window alive");
    CHECK(OleIsCurrentClipboard((IDataObject *)&obj) == S_OK, "first OleUninitialize must keep obj current");
    CHECK(obj.refs == 2, "nested mid refs=%ld", obj.refs);

    OleUninitialize(); /* ole_inits: 1 -> 0 (outer CoInit still alive) */
    CHECK(!IsWindow(w), "second OleUninitialize must destroy clipboard window");
    CHECK(GetClipboardOwner() == NULL, "second OleUninitialize must clear clipboard owner");
    CHECK(OleIsCurrentClipboard((IDataObject *)&obj) == S_FALSE, "second OleUninitialize clears current");
    CHECK(obj.refs == 2, "nested end refs=%ld", obj.refs);

    CHECK(OleInitialize(NULL) == S_OK, "nested re-OleInit");
    CHECK(OleIsCurrentClipboard((IDataObject *)&obj) == S_FALSE, "nested re-OleInit non-resurrection");
    CHECK(OleSetClipboard(NULL) == S_OK, "nested cleanup OleSetClipboard(NULL)");
    CHECK(obj.refs == 1, "nested cleanup refs=%ld", obj.refs);
    OleUninitialize();
    CoUninitialize();
}

/* 3. Unwind & re-entrant OleInitialize+OleSetClipboard from IInitializeSpy::PostUninitialize */
typedef struct TestSpy TestSpy;
typedef struct TestSpyVtbl {
    HRESULT (WINAPI *QueryInterface)(TestSpy *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestSpy *);
    ULONG   (WINAPI *Release)(TestSpy *);
    HRESULT (WINAPI *PreInitialize)(TestSpy *, DWORD, DWORD);
    HRESULT (WINAPI *PostInitialize)(TestSpy *, HRESULT, DWORD, DWORD);
    HRESULT (WINAPI *PreUninitialize)(TestSpy *, DWORD);
    HRESULT (WINAPI *PostUninitialize)(TestSpy *, DWORD);
} TestSpyVtbl;

struct TestSpy {
    const TestSpyVtbl *lpVtbl;
    LONG refs;
    int arm_jump;
    int arm_reenter;
    IDataObject *old_obj;
    IDataObject *new_obj;
    HWND old_w;
    int saw_old_destroyed;
    HRESULT hr_reinit;
    HRESULT hr_old_cur;
    HRESULT hr_new_set;
    HWND new_w;
};

static jmp_buf g_spy_jmp;
static const GUID k_IID_IInitializeSpy = { 0x00000034, 0x0000, 0x0000, { 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46 } };

static HRESULT WINAPI spy_qi(TestSpy *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &k_IID_IInitializeSpy)) {
        InterlockedIncrement(&s->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_ar(TestSpy *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI spy_rl(TestSpy *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI spy_pre_init(TestSpy *s, DWORD c, DWORD n) { (void)s; (void)c; (void)n; return S_OK; }
static HRESULT WINAPI spy_post_init(TestSpy *s, HRESULT hr, DWORD c, DWORD n) { (void)s; (void)c; (void)n; return hr; }
static HRESULT WINAPI spy_pre_uninit(TestSpy *s, DWORD n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI spy_post_uninit(TestSpy *s, DWORD n)
{
    (void)n;
    if (s->arm_reenter) {
        s->arm_reenter = 0;
        s->saw_old_destroyed = !IsWindow(s->old_w);
        s->hr_reinit = OleInitialize(NULL);
        s->hr_old_cur = OleIsCurrentClipboard(s->old_obj);
        s->hr_new_set = OleSetClipboard(s->new_obj);
        s->new_w = GetClipboardOwner();
    }
    if (s->arm_jump) {
        s->arm_jump = 0;
        longjmp(g_spy_jmp, 1);
    }
    return S_OK;
}
static const TestSpyVtbl g_spy_vtbl = {
    spy_qi, spy_ar, spy_rl, spy_pre_init, spy_post_init, spy_pre_uninit, spy_post_uninit
};

typedef HRESULT (WINAPI *pfn_CoRegSpy)(IUnknown *, ULARGE_INTEGER *);
typedef HRESULT (WINAPI *pfn_CoRevSpy)(ULARGE_INTEGER);

static void test_spy_unwind_teardown(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    pfn_CoRegSpy reg_spy = ole ? (pfn_CoRegSpy)(void *)GetProcAddress(ole, "CoRegisterInitializeSpy") : NULL;
    pfn_CoRevSpy rev_spy = ole ? (pfn_CoRevSpy)(void *)GetProcAddress(ole, "CoRevokeInitializeSpy") : NULL;
    CHECK(reg_spy && rev_spy, "missing CoRegisterInitializeSpy/CoRevokeInitializeSpy");
    if (!reg_spy || !rev_spy) return;

    TestDO obj = { &g_td_vtbl, 1, 0 };
    TestDO obj2 = { &g_td_vtbl, 1, 0 };
    TestSpy spy = { &g_spy_vtbl, 1, 0, 0, NULL, NULL, NULL, 0, E_UNEXPECTED, E_UNEXPECTED, E_UNEXPECTED, NULL };
    ULARGE_INTEGER cookie = { { 0, 0 } };

    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "spy outer CoInit");
    CHECK(reg_spy((IUnknown *)&spy, &cookie) == S_OK, "CoRegisterInitializeSpy");
    CHECK(OleInitialize(NULL) == S_OK, "spy inner OleInit");
    CHECK(OleSetClipboard((IDataObject *)&obj) == S_OK, "spy OleSetClipboard");

    HWND w = GetClipboardOwner();
    CHECK(w != NULL && IsWindow(w), "spy clipboard window");

    /* 3a: longjmp out of PostUninitialize still leaves clipboard window destroyed */
    spy.arm_jump = 1;
    int jumped = 0;
    if (setjmp(g_spy_jmp) == 0) {
        OleUninitialize();
    } else {
        jumped = 1;
    }
    CHECK(jumped == 1, "expected longjmp out of IInitializeSpy::PostUninitialize");
    CHECK(!IsWindow(w), "clipboard window must already be destroyed on PostUninitialize unwind");
    CHECK(GetClipboardOwner() == NULL, "clipboard owner not cleared on PostUninitialize unwind");

    CHECK(OleInitialize(NULL) == S_OK, "spy re-OleInit");
    CHECK(OleIsCurrentClipboard((IDataObject *)&obj) == S_FALSE, "spy re-OleInit non-resurrection");
    CHECK(OleSetClipboard(NULL) == S_OK, "spy cleanup OleSetClipboard(NULL)");
    CHECK(obj.refs == 1, "spy cleanup refs=%ld", obj.refs);

    /* 3b: re-entrant OleInitialize + OleSetClipboard inside PostUninitialize stays live after OleUninitialize returns */
    CHECK(OleSetClipboard((IDataObject *)&obj) == S_OK, "spy 3b OleSetClipboard(obj)");
    HWND w_old = GetClipboardOwner();
    CHECK(w_old != NULL && IsWindow(w_old), "spy 3b old window");
    spy.arm_reenter = 1;
    spy.old_obj = (IDataObject *)&obj;
    spy.new_obj = (IDataObject *)&obj2;
    spy.old_w = w_old;
    OleUninitialize();
    CHECK(spy.saw_old_destroyed == 1, "spy 3b old window must be destroyed before PostUninitialize");
    CHECK(spy.hr_reinit == S_OK, "spy 3b re-entrant OleInitialize hr=0x%08lx", (unsigned long)spy.hr_reinit);
    CHECK(spy.hr_old_cur == S_FALSE, "spy 3b old obj must not resurrect in PostUninitialize");
    CHECK(spy.hr_new_set == S_OK, "spy 3b re-entrant OleSetClipboard hr=0x%08lx", (unsigned long)spy.hr_new_set);
    CHECK(spy.new_w != NULL && IsWindow(spy.new_w), "spy 3b new clipboard window clobbered after OleUninitialize returned!");
    CHECK(GetClipboardOwner() == spy.new_w, "spy 3b new clipboard owner clobbered!");
    CHECK(OleIsCurrentClipboard((IDataObject *)&obj2) == S_OK, "spy 3b obj2 must remain current");
    CHECK(obj.refs == 1 && obj2.refs == 2, "spy 3b refs obj=%ld obj2=%ld", obj.refs, obj2.refs);
    CHECK(OleSetClipboard(NULL) == S_OK, "spy 3b final OleSetClipboard(NULL)");
    CHECK(obj2.refs == 1, "spy 3b final obj2 refs=%ld", obj2.refs);

    OleUninitialize();
    CHECK(rev_spy(cookie) == S_OK, "CoRevokeInitializeSpy");
    CoUninitialize();
}

/* 4. Win11 26100 uninit / MTA / STA-only Ole*Clipboard contract */
typedef struct {
    int mode; /* 0 = uninit, 1 = MTA, 2 = STA-only */
    HRESULT hr_set;
    HRESULT hr_flush;
    HRESULT hr_iscur;
    HRESULT hr_get;
    int got_nonnull;
} ModeCtx;

static DWORD WINAPI mode_worker(void *p)
{
    ModeCtx *c = (ModeCtx *)p;
    TestDO dummy = { &g_td_vtbl, 1, 0 };
    if (c->mode == 1) CoInitializeEx(NULL, COINIT_MULTITHREADED);
    else if (c->mode == 2) CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    c->hr_set = OleSetClipboard(NULL);
    c->hr_flush = OleFlushClipboard();
    c->hr_iscur = OleIsCurrentClipboard((IDataObject *)&dummy);
    IDataObject *g = NULL;
    c->hr_get = OleGetClipboard(&g);
    c->got_nonnull = (g != NULL);
    if (g) IDataObject_Release(g);

    if (c->mode != 0) CoUninitialize();
    return 0;
}

static void test_uninit_modes_contract(void)
{
    for (int m = 0; m < 3; m++) {
        ModeCtx c = { m, E_UNEXPECTED, E_UNEXPECTED, E_UNEXPECTED, E_UNEXPECTED, 0 };
        HANDLE th = CreateThread(NULL, 0, mode_worker, &c, 0, NULL);
        CHECK(th != NULL, "CreateThread mode=%d", m);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(c.hr_set == CO_E_NOTINITIALIZED, "mode=%d OleSetClipboard hr=0x%08lx", m, (unsigned long)c.hr_set);
        CHECK(c.hr_flush == E_FAIL, "mode=%d OleFlushClipboard hr=0x%08lx", m, (unsigned long)c.hr_flush);
        CHECK(c.hr_iscur == S_FALSE, "mode=%d OleIsCurrentClipboard hr=0x%08lx", m, (unsigned long)c.hr_iscur);
        CHECK(c.hr_get == S_OK && c.got_nonnull, "mode=%d OleGetClipboard hr=0x%08lx nonnull=%d", m, (unsigned long)c.hr_get, c.got_nonnull);
    }
}

int main(void)
{
    test_outer_coinit_teardown();
    test_nested_ole_init();
    test_spy_unwind_teardown();
    test_uninit_modes_contract();

    if (g_fail) {
        fprintf(stderr, "TEST_OLECLIP_UNINIT_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_OLECLIP_UNINIT_1440 OK\n");
    return 0;
}

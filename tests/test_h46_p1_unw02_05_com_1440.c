/*
 * Regression test for Hunt 46/47 COM unwind chaining & header cap fixes:
 *   1. H46-UNW-02 + H47-UNI-01 (src/msctf.cpp):
 *      - SinkListUndo::run & SnapGuard::cleanup chained SEH unwind (no COM leak / double-release)
 *      - LangBarItemMgrImpl GetItem / GetItems / EnumItems / AdviseItemsSink chained SEH unwind
 *        and tt::ComBox<T> unification parity
 *   2. H46-UNW-03 + H47-COM-07 (src/wmi.cpp):
 *      - HiPerfEnum AddObjects / RemoveObjects / GetObjects / RemoveAll chained SEH unwind
 *      - Refresher::Refresh (RefreshState::cleanup) chained SEH unwind + active_refreshers unlink
 *      - ClassObject::PutMethod (PutMethodState::cleanup) SEH + chained SEH across SysFreeString/VariantClear
 *   3. H46-UNW-05 + H47-COM-05 (src/uiautomation.cpp, src/uia_patterns.inc, src/wic_meta.cpp):
 *      - ComAndCondition::GetChildrenAsNativeArray (NativeArrState) chained SEH unwind
 *      - WIC CreateMetadataWriterFromReader (PvTriple::cleanup) 3-way chained SEH across sc/id/val
 *   4. H47-UNI-05 (src/p123_com_classes.cpp:2332):
 *      - WinHttpRequest >1 MiB UTF-16 response headers (>600 KiB ASCII) returned intact by
 *        GetAllResponseHeaders() & GetResponseHeader()
 */
#define COBJMACROS
#define INITGUID
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <olectl.h>
#include <oleauto.h>
#include <msctf.h>
#include <wbemidl.h>
#include <httprequest.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_EXC_CODE 0xE0046002u

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_jb;
static volatile LONG g_armed = 0;
static volatile LONG g_exc_count = 0;
static DWORD g_main_tid = 0;

/* Keep g_armed set across chained SEH so RtlUnwind re-arming runs all cleanup stages. */
static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != TEST_EXC_CODE ||
        GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_exc_count);
    longjmp(g_jb, 1);
}

#define CATCH_CHAIN(call) __extension__({ \
    int caught_ = 0; \
    g_exc_count = 0; \
    if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } \
    else caught_ = 1; \
    g_armed = 0; \
    caught_; \
})

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (!p) { fprintf(stderr, "VirtualAlloc RO failed\n"); exit(1); }
    return p;
}

/* ===================================================================== Generic throwing COM mock */
typedef struct {
    IUnknown iface;
    LONG refs;
    int throw_addref;
    int throw_release;
} MockUnk;

static HRESULT WINAPI mu_qi(IUnknown *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *out = self;
        IUnknown_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mu_addref(IUnknown *self)
{
    MockUnk *u = (MockUnk *)self;
    if (u->throw_addref) {
        u->throw_addref = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI mu_release(IUnknown *self)
{
    MockUnk *u = (MockUnk *)self;
    LONG r = InterlockedDecrement(&u->refs);
    if (u->throw_release) {
        u->throw_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static IUnknownVtbl g_mu_vtbl = { mu_qi, mu_addref, mu_release };

/* ===================================================================== 1. MSCTF */
typedef HRESULT (WINAPI *FnTF_CreateThreadMgr)(ITfThreadMgr **);
typedef HRESULT (WINAPI *FnTF_CreateLangBarItemMgr)(ITfLangBarItemMgr **);
typedef HRESULT (WINAPI *FnTF_ClearLangBarAddIns)(REFCLSID);

typedef struct {
    ITfThreadMgrEventSink iface;
    LONG refs;
    int throw_addref;
    int throw_release;
    int throw_init;
    int init_calls;
} MockTmSink;

static HRESULT WINAPI tms_qi(ITfThreadMgrEventSink *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfThreadMgrEventSink)) {
        *out = self;
        ITfThreadMgrEventSink_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tms_addref(ITfThreadMgrEventSink *self)
{
    MockTmSink *s = (MockTmSink *)self;
    if (s->throw_addref) {
        s->throw_addref = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI tms_release(ITfThreadMgrEventSink *self)
{
    MockTmSink *s = (MockTmSink *)self;
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_release) {
        s->throw_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI tms_on_init(ITfThreadMgrEventSink *self, ITfDocumentMgr *dm)
{
    MockTmSink *s = (MockTmSink *)self;
    (void)dm;
    s->init_calls++;
    if (s->throw_init) {
        s->throw_init = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI tms_on_uninit(ITfThreadMgrEventSink *s, ITfDocumentMgr *d) { (void)s; (void)d; return S_OK; }
static HRESULT WINAPI tms_on_focus(ITfThreadMgrEventSink *self, ITfDocumentMgr *a, ITfDocumentMgr *b)
{
    MockTmSink *s = (MockTmSink *)self;
    (void)a; (void)b;
    s->init_calls++;
    if (s->throw_init) {
        s->throw_init = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI tms_on_push(ITfThreadMgrEventSink *s, ITfContext *c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI tms_on_pop(ITfThreadMgrEventSink *s, ITfContext *c) { (void)s; (void)c; return S_OK; }
static ITfThreadMgrEventSinkVtbl g_tms_vtbl = {
    tms_qi, tms_addref, tms_release, tms_on_init, tms_on_uninit, tms_on_focus, tms_on_push, tms_on_pop
};

typedef struct {
    ITfLangBarItem iface;
    LONG refs;
    GUID guid_item;
    GUID clsid_svc;
    int throw_addref;
    int throw_release;
    int throw_getinfo;
} MockLbItem;

static HRESULT WINAPI lbi_qi(ITfLangBarItem *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfLangBarItem)) {
        *out = self;
        ITfLangBarItem_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI lbi_addref(ITfLangBarItem *self)
{
    MockLbItem *it = (MockLbItem *)self;
    if (it->throw_addref) {
        it->throw_addref = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&it->refs);
}
static ULONG WINAPI lbi_release(ITfLangBarItem *self)
{
    MockLbItem *it = (MockLbItem *)self;
    LONG r = InterlockedDecrement(&it->refs);
    if (it->throw_release) {
        it->throw_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI lbi_getinfo(ITfLangBarItem *self, TF_LANGBARITEMINFO *pInfo)
{
    MockLbItem *it = (MockLbItem *)self;
    if (it->throw_getinfo) {
        it->throw_getinfo = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    memset(pInfo, 0, sizeof(*pInfo));
    pInfo->clsidService = it->clsid_svc;
    pInfo->guidItem = it->guid_item;
    return S_OK;
}
static HRESULT WINAPI lbi_getstatus(ITfLangBarItem *s, DWORD *st) { (void)s; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI lbi_show(ITfLangBarItem *s, BOOL f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI lbi_tooltip(ITfLangBarItem *s, BSTR *b) { (void)s; if (b) *b = NULL; return E_NOTIMPL; }
static ITfLangBarItemVtbl g_lbi_vtbl = {
    lbi_qi, lbi_addref, lbi_release, lbi_getinfo, lbi_getstatus, lbi_show, lbi_tooltip
};

typedef struct {
    ITfLangBarItemSink iface;
    LONG refs;
    int throw_addref;
    int throw_release;
} MockLbSink;

static HRESULT WINAPI lbs_qi(ITfLangBarItemSink *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfLangBarItemSink)) {
        *out = self;
        ITfLangBarItemSink_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI lbs_addref(ITfLangBarItemSink *self)
{
    MockLbSink *s = (MockLbSink *)self;
    if (s->throw_addref) {
        s->throw_addref = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI lbs_release(ITfLangBarItemSink *self)
{
    MockLbSink *s = (MockLbSink *)self;
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_release) {
        s->throw_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI lbs_onupdate(ITfLangBarItemSink *s, DWORD f) { (void)s; (void)f; return S_OK; }
static ITfLangBarItemSinkVtbl g_lbs_vtbl = { lbs_qi, lbs_addref, lbs_release, lbs_onupdate };

static void test_msctf_chained_seh(void)
{
    HMODULE hm = LoadLibraryW(L"msctf.dll");
    CHECK(hm != NULL, "LoadLibraryW(msctf.dll)");
    if (!hm) return;
    FnTF_CreateThreadMgr pCreateTM = (FnTF_CreateThreadMgr)GetProcAddress(hm, "TF_CreateThreadMgr");
    FnTF_CreateLangBarItemMgr pCreateLB = (FnTF_CreateLangBarItemMgr)GetProcAddress(hm, "TF_CreateLangBarItemMgr");
    FnTF_ClearLangBarAddIns pClearAddIns = (FnTF_ClearLangBarAddIns)GetProcAddress(hm, "TF_ClearLangBarAddIns");
    CHECK(pCreateTM && pCreateLB && pClearAddIns, "msctf exports");
    if (!pCreateTM || !pCreateLB) return;

    /* 1a & 1b: SinkListUndo::run and SnapGuard::cleanup chained SEH */
    ITfThreadMgr *tm = NULL;
    HRESULT hr = pCreateTM(&tm);
    CHECK(SUCCEEDED(hr) && tm, "TF_CreateThreadMgr hr=0x%08lx", (unsigned long)hr);
    if (tm) {
        ITfSource *src = NULL;
        hr = ITfThreadMgr_QueryInterface(tm, &IID_ITfSource, (void **)&src);
        CHECK(SUCCEEDED(hr) && src, "QI ITfSource hr=0x%08lx", (unsigned long)hr);
        if (src) {
            MockTmSink s1 = { { &g_tms_vtbl }, 1, 0, 0, 0, 0 };
            MockTmSink s2 = { { &g_tms_vtbl }, 1, 0, 0, 0, 0 };
            MockTmSink s3 = { { &g_tms_vtbl }, 1, 0, 0, 0, 0 };
            DWORD c1 = 0, c2 = 0, c3 = 0;
            CHECK(ITfSource_AdviseSink(src, &IID_ITfThreadMgrEventSink, (IUnknown *)&s1.iface, &c1) == S_OK, "Advise s1");
            CHECK(ITfSource_AdviseSink(src, &IID_ITfThreadMgrEventSink, (IUnknown *)&s2.iface, &c2) == S_OK, "Advise s2");
            CHECK(ITfSource_AdviseSink(src, &IID_ITfThreadMgrEventSink, (IUnknown *)&s3.iface, &c3) == S_OK, "Advise s3");
            CHECK(s1.refs == 2 && s2.refs == 2 && s3.refs == 2, "sinks baseline refs=%ld,%ld,%ld", (long)s1.refs, (long)s2.refs, (long)s3.refs);

            ITfDocumentMgr *dm = NULL;
            CHECK(ITfThreadMgr_CreateDocumentMgr(tm, &dm) == S_OK && dm != NULL, "CreateDocumentMgr");

            /* 1a: SinkListUndo chained SEH: s1 throws in OnSetFocus, then s1 and s2 throw in Release */
            s1.throw_init = 1;
            s1.throw_release = 1;
            s2.throw_release = 1;
            int caught = CATCH_CHAIN(ITfThreadMgr_SetFocus(tm, dm));
            s1.throw_init = s1.throw_release = s2.throw_release = s3.throw_addref = 0;
            CHECK(caught && g_exc_count == 3, "msctf SinkListUndo chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
            CHECK(s1.refs == 2 && s2.refs == 2 && s3.refs == 2,
                  "msctf SinkListUndo chained SEH ref leak: %ld,%ld,%ld", (long)s1.refs, (long)s2.refs, (long)s3.refs);

            /* 1b: SnapGuard::cleanup chained SEH: s3 throws in AddRef mid-snapshot, s2 throws in Release */
            s3.throw_addref = 1;
            s2.throw_release = 1;
            caught = CATCH_CHAIN(ITfThreadMgr_SetFocus(tm, NULL));
            s1.throw_init = s1.throw_release = s2.throw_release = s3.throw_addref = 0;
            CHECK(caught && g_exc_count == 2, "msctf SnapGuard chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
            CHECK(s1.refs == 2 && s2.refs == 2 && s3.refs == 2,
                  "msctf SnapGuard chained SEH ref leak: %ld,%ld,%ld", (long)s1.refs, (long)s2.refs, (long)s3.refs);
            if (dm) ITfDocumentMgr_Release(dm);

            ITfSource_UnadviseSink(src, c1);
            ITfSource_UnadviseSink(src, c2);
            ITfSource_UnadviseSink(src, c3);
            CHECK(s1.refs == 1 && s2.refs == 1 && s3.refs == 1, "msctf sinks after unadvise=%ld,%ld,%ld", (long)s1.refs, (long)s2.refs, (long)s3.refs);
            ITfSource_Release(src);
        }
        ITfThreadMgr_Release(tm);
    }

    /* 1c..1f: LangBarItemMgrImpl GetItem / GetItems / EnumItems / AdviseItemsSink chained SEH */
    ITfLangBarItemMgr *lb = NULL;
    hr = pCreateLB(&lb);
    CHECK(SUCCEEDED(hr) && lb, "TF_CreateLangBarItemMgr hr=0x%08lx", (unsigned long)hr);
    if (lb) {
        static const GUID g1 = { 0x46020001, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 1 } };
        static const GUID g2 = { 0x46020002, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 2 } };
        static const GUID g3 = { 0x46020003, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 3 } };
        static const GUID g_svc = { 0x46020055, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 5 } };
        static const GUID g_miss = { 0x46020099, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 9 } };
        MockLbItem i1 = { { &g_lbi_vtbl }, 1, g1, g_svc, 0, 0, 0 };
        MockLbItem i2 = { { &g_lbi_vtbl }, 1, g2, g_svc, 0, 0, 0 };
        MockLbItem i3 = { { &g_lbi_vtbl }, 1, g3, g_svc, 0, 0, 0 };
        CHECK(ITfLangBarItemMgr_AddItem(lb, &i1.iface) == S_OK, "AddItem i1");
        CHECK(ITfLangBarItemMgr_AddItem(lb, &i2.iface) == S_OK, "AddItem i2");
        CHECK(ITfLangBarItemMgr_AddItem(lb, &i3.iface) == S_OK, "AddItem i3");

        /* 1c: GetItem chained SEH (i2 throws in GetInfo; remove/drop drains copy) */
        i2.throw_getinfo = 1;
        ITfLangBarItem *out_item = NULL;
        int caught = CATCH_CHAIN(ITfLangBarItemMgr_GetItem(lb, &g_miss, &out_item));
        CHECK(caught && g_exc_count == 1, "msctf GetItem SEH caught=%d count=%ld", caught, (long)g_exc_count);
        CHECK(i1.refs == 2 && i2.refs == 2 && i3.refs == 2,
              "msctf GetItem ComBox refs=%ld,%ld,%ld", (long)i1.refs, (long)i2.refs, (long)i3.refs);

        /* 1d: GetItems AddedGuard chained SEH: i3 throws in AddRef during AddedGuard loop, i2 throws in Release */
        i3.throw_addref = 1;
        i2.throw_release = 1;
        ITfLangBarItem *arr[3] = { NULL, NULL, NULL };
        ULONG fetched = 0;
        caught = CATCH_CHAIN(ITfLangBarItemMgr_GetItems(lb, 3, arr, NULL, NULL, &fetched));
        CHECK(caught && g_exc_count == 2, "msctf GetItems AddedGuard chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
        CHECK(i1.refs == 2 && i2.refs == 2 && i3.refs == 2,
              "msctf GetItems AddedGuard ref leak: %ld,%ld,%ld", (long)i1.refs, (long)i2.refs, (long)i3.refs);

        /* 1e: EnumItems -> TfObjEnum::Next NextGuard chained SEH */
        IEnumTfLangBarItems *en = NULL;
        CHECK(ITfLangBarItemMgr_EnumItems(lb, &en) == S_OK && en != NULL, "EnumItems");
        if (en) {
            CHECK(i1.refs == 3 && i2.refs == 3 && i3.refs == 3, "EnumItems refs=%ld,%ld,%ld", (long)i1.refs, (long)i2.refs, (long)i3.refs);
            i3.throw_addref = 1;
            i2.throw_release = 1;
            ITfLangBarItem *earr[3] = { NULL, NULL, NULL };
            ULONG ef = 0;
            caught = CATCH_CHAIN(IEnumTfLangBarItems_Next(en, 3, earr, &ef));
            CHECK(caught && g_exc_count == 2, "msctf TfObjEnum::Next chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
            CHECK(i1.refs == 3 && i2.refs == 3 && i3.refs == 3,
                  "msctf TfObjEnum::Next ref leak: %ld,%ld,%ld", (long)i1.refs, (long)i2.refs, (long)i3.refs);
            IEnumTfLangBarItems_Release(en);
        }

        /* 1f: AdviseItemsSink AdviseBatch chained SEH */
        MockLbSink sk1 = { { &g_lbs_vtbl }, 1, 0, 0 };
        MockLbSink sk2 = { { &g_lbs_vtbl }, 1, 0, 1 };
        MockLbSink sk3 = { { &g_lbs_vtbl }, 1, 1, 0 };
        ITfLangBarItemSink *sinks[3] = { &sk1.iface, &sk2.iface, &sk3.iface };
        GUID guids[3] = { g1, g2, g3 };
        DWORD cookies[3] = { 0, 0, 0 };
        caught = CATCH_CHAIN(ITfLangBarItemMgr_AdviseItemsSink(lb, 3, sinks, guids, cookies));
        CHECK(caught && g_exc_count == 2, "msctf AdviseBatch chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
        CHECK(sk1.refs == 1 && sk2.refs == 1 && sk3.refs == 1,
              "msctf AdviseBatch ref leak: %ld,%ld,%ld", (long)sk1.refs, (long)sk2.refs, (long)sk3.refs);

        /* 1g: TF_ClearLangBarAddIns (clear_addins_for_clsid dropped vector) chained SEH */
        if (pClearAddIns) {
            i3.throw_release = 1;
            i2.throw_release = 1;
            caught = CATCH_CHAIN(pClearAddIns(&g_svc));
            i1.throw_release = i2.throw_release = i3.throw_release = 0;
            CHECK(caught && g_exc_count == 2, "msctf TF_ClearLangBarAddIns chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
            CHECK(i1.refs == 1 && i2.refs == 1 && i3.refs == 1,
                  "msctf TF_ClearLangBarAddIns dropped ref leak: %ld,%ld,%ld", (long)i1.refs, (long)i2.refs, (long)i3.refs);
        } else {
            ITfLangBarItemMgr_RemoveItem(lb, &i1.iface);
            ITfLangBarItemMgr_RemoveItem(lb, &i2.iface);
            ITfLangBarItemMgr_RemoveItem(lb, &i3.iface);
            CHECK(i1.refs == 1 && i2.refs == 1 && i3.refs == 1, "msctf items after remove=%ld,%ld,%ld", (long)i1.refs, (long)i2.refs, (long)i3.refs);
        }
        ITfLangBarItemMgr_Release(lb);
    }
}

/* ===================================================================== 2. WMI */
static const CLSID CLSID_WbemRefresher_t = { 0xc71566f2, 0x561e, 0x11d1, { 0xad, 0x87, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
static const IID IID_IWbemConfigureRefresher_t = { 0x49353c92, 0x516b, 0x11d1, { 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };

typedef struct {
    IWbemServices iface;
    LONG refs;
} MockWmiSvc;

static HRESULT WINAPI mws_qi(IWbemServices *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWbemServices)) {
        *out = self;
        IWbemServices_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mws_addref(IWbemServices *self) { return (ULONG)InterlockedIncrement(&((MockWmiSvc *)self)->refs); }
static ULONG WINAPI mws_release(IWbemServices *self) { return (ULONG)InterlockedDecrement(&((MockWmiSvc *)self)->refs); }
static HRESULT WINAPI mws_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI mws_create_enum(IWbemServices *s, const BSTR cls, LONG f, IWbemContext *ctx, IEnumWbemClassObject **out)
{
    (void)s; (void)cls; (void)f; (void)ctx;
    if (out) *out = NULL;
    return WBEM_E_NOT_FOUND;
}
static IWbemServicesVtbl g_mws_vtbl = {
    mws_qi, mws_addref, mws_release,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_create_enum, (void *)mws_stub,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub,
    (void *)mws_stub, (void *)mws_stub
};

typedef struct {
    IWbemRefresher iface;
    LONG refs;
    int throw_refresh;
    int throw_release;
    int refresh_calls;
    IWbemConfigureRefresher *rm_cfg;
    LONG rm_id2;
    LONG rm_id3;
} MockChildRefr;

static HRESULT WINAPI mcr_qi(IWbemRefresher *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWbemRefresher)) {
        *out = self;
        IWbemRefresher_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mcr_addref(IWbemRefresher *self) { return (ULONG)InterlockedIncrement(&((MockChildRefr *)self)->refs); }
static ULONG WINAPI mcr_release(IWbemRefresher *self)
{
    MockChildRefr *c = (MockChildRefr *)self;
    LONG r = InterlockedDecrement(&c->refs);
    if (c->throw_release) {
        c->throw_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mcr_refresh(IWbemRefresher *self, LONG flags)
{
    MockChildRefr *c = (MockChildRefr *)self;
    (void)flags;
    c->refresh_calls++;
    if (c->rm_cfg) {
        IWbemConfigureRefresher *cfg = c->rm_cfg;
        c->rm_cfg = NULL;
        IWbemConfigureRefresher_Remove(cfg, c->rm_id2, 0);
        IWbemConfigureRefresher_Remove(cfg, c->rm_id3, 0);
    }
    if (c->throw_refresh) {
        c->throw_refresh = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static IWbemRefresherVtbl g_mcr_vtbl = { mcr_qi, mcr_addref, mcr_release, mcr_refresh };

/* Mock IWbemClassObject for ClassObject::PutMethod (PutMethodState::cleanup) */
typedef struct {
    IWbemClassObject iface;
    LONG refs;
    int step;
    MockUnk *val_unk;
    int throw_after_fill;
} MockSigObj;

static HRESULT WINAPI mso_qi(IWbemClassObject *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWbemClassObject)) {
        *out = self;
        IWbemClassObject_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mso_addref(IWbemClassObject *self) { return (ULONG)InterlockedIncrement(&((MockSigObj *)self)->refs); }
static ULONG WINAPI mso_release(IWbemClassObject *self) { return (ULONG)InterlockedDecrement(&((MockSigObj *)self)->refs); }
static HRESULT WINAPI mso_begin_enum(IWbemClassObject *self, LONG flags)
{
    (void)flags;
    ((MockSigObj *)self)->step = 0;
    return S_OK;
}
static HRESULT WINAPI mso_next(IWbemClassObject *self, LONG flags, BSTR *strName, VARIANT *pVal, CIMTYPE *pType, LONG *plFlavor)
{
    MockSigObj *o = (MockSigObj *)self;
    (void)flags;
    if (plFlavor) *plFlavor = 0;
    if (o->step == 0) {
        o->step++;
        if (strName) *strName = SysAllocString(L"Arg1");
        if (pVal && o->val_unk) {
            VariantInit(pVal);
            pVal->vt = VT_UNKNOWN;
            pVal->punkVal = &o->val_unk->iface;
            IUnknown_AddRef(pVal->punkVal);
        }
        if (pType) *pType = CIM_STRING;
        if (o->throw_after_fill) {
            o->throw_after_fill = 0;
            RaiseException(TEST_EXC_CODE, 0, 0, NULL);
        }
        return S_OK;
    }
    return WBEM_S_NO_MORE_DATA;
}
static HRESULT WINAPI mso_end_enum(IWbemClassObject *self) { (void)self; return S_OK; }
static IWbemClassObjectVtbl g_mso_vtbl = {
    mso_qi, mso_addref, mso_release,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub,
    mso_begin_enum, mso_next, mso_end_enum,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub
};

static void test_wmi_chained_seh(void)
{
    IWbemLocator *loc = NULL;
    IWbemServices *ws = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc, "CoCreateInstance WbemLocator hr=0x%08lx", (unsigned long)hr);
    if (loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &ws);
        SysFreeString(ns);
        CHECK(SUCCEEDED(hr) && ws, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    }

    IWbemRefresher *refr = NULL;
    IWbemConfigureRefresher *cfg = NULL;
    hr = CoCreateInstance(&CLSID_WbemRefresher_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher, (void **)&refr);
    CHECK(SUCCEEDED(hr) && refr, "CoCreateInstance WbemRefresher hr=0x%08lx", (unsigned long)hr);
    if (!refr) {
        if (ws) IWbemServices_Release(ws);
        if (loc) IWbemLocator_Release(loc);
        return;
    }
    hr = IWbemRefresher_QueryInterface(refr, &IID_IWbemConfigureRefresher_t, (void **)&cfg);
    CHECK(SUCCEEDED(hr) && cfg, "QI IWbemConfigureRefresher hr=0x%08lx", (unsigned long)hr);
    if (cfg) {
        /* 2a: HiPerfEnum AddState / AllState / BoxList / GetObjState chained SEH */
        IWbemHiPerfEnum *he = NULL;
        LONG eid = 0;
        if (ws) {
            hr = IWbemConfigureRefresher_AddEnum(cfg, ws, L"Win32_OperatingSystem", 0, NULL, &he, &eid);
            CHECK(SUCCEEDED(hr) && he, "AddEnum hr=0x%08lx", (unsigned long)hr);
        }
        if (he) {
            IWbemConfigureRefresher_Remove(cfg, eid, 0);
            IWbemHiPerfEnum_RemoveAll(he, 0);

            /* AddState chained SEH: o3 throws in AddRef, o2 throws in Release */
            MockUnk o1 = { { &g_mu_vtbl }, 1, 0, 0 };
            MockUnk o2 = { { &g_mu_vtbl }, 1, 0, 1 };
            MockUnk o3 = { { &g_mu_vtbl }, 1, 1, 0 };
            LONG ids[3] = { 1, 2, 3 };
            IWbemObjectAccess *objs[3] = { (IWbemObjectAccess *)&o1.iface, (IWbemObjectAccess *)&o2.iface, (IWbemObjectAccess *)&o3.iface };
            int caught = CATCH_CHAIN(IWbemHiPerfEnum_AddObjects(he, 0, 3, ids, objs));
            CHECK(caught && g_exc_count == 2, "wmi HiPerfEnum AddState chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
            CHECK(o1.refs == 1 && o2.refs == 1 && o3.refs == 1, "wmi AddState ref leak: %ld,%ld,%ld", (long)o1.refs, (long)o2.refs, (long)o3.refs);

            /* AllState chained SEH: o3 throws in Release, o2 throws in Release */
            o1.throw_addref = o1.throw_release = 0;
            o2.throw_addref = o2.throw_release = 0;
            o3.throw_addref = o3.throw_release = 0;
            CHECK(IWbemHiPerfEnum_AddObjects(he, 0, 3, ids, objs) == S_OK, "AddObjects for RemoveAll");
            o3.throw_release = 1;
            o2.throw_release = 1;
            caught = CATCH_CHAIN(IWbemHiPerfEnum_RemoveAll(he, 0));
            CHECK(caught && g_exc_count == 2, "wmi HiPerfEnum AllState chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
            CHECK(o1.refs == 1 && o2.refs == 1 && o3.refs == 1, "wmi AllState ref leak: %ld,%ld,%ld", (long)o1.refs, (long)o2.refs, (long)o3.refs);

            /* BoxList (RemoveObjects) chained SEH */
            CHECK(IWbemHiPerfEnum_AddObjects(he, 0, 3, ids, objs) == S_OK, "AddObjects for RemoveObjects");
            o3.throw_release = 1;
            o2.throw_release = 1;
            caught = CATCH_CHAIN(IWbemHiPerfEnum_RemoveObjects(he, 0, 3, ids));
            CHECK(caught && g_exc_count == 2, "wmi HiPerfEnum BoxList chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
            CHECK(o1.refs == 1 && o2.refs == 1 && o3.refs == 1, "wmi BoxList ref leak: %ld,%ld,%ld", (long)o1.refs, (long)o2.refs, (long)o3.refs);

            /* GetObjState chained SEH: o3 throws in AddRef, o2 throws in Release during drain */
            CHECK(IWbemHiPerfEnum_AddObjects(he, 0, 3, ids, objs) == S_OK, "AddObjects for GetObjects");
            o3.throw_addref = 1;
            o2.throw_release = 1;
            IWbemObjectAccess *out_objs[3] = { NULL, NULL, NULL };
            ULONG ret_n = 0;
            caught = CATCH_CHAIN(IWbemHiPerfEnum_GetObjects(he, 0, 3, out_objs, &ret_n));
            CHECK(caught && g_exc_count == 2, "wmi HiPerfEnum GetObjState chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
            CHECK(IWbemHiPerfEnum_RemoveAll(he, 0) == S_OK, "RemoveAll after GetObjects");
            CHECK(o1.refs == 1 && o2.refs == 1 && o3.refs == 1, "wmi GetObjState ref leak: %ld,%ld,%ld", (long)o1.refs, (long)o2.refs, (long)o3.refs);

            IWbemHiPerfEnum_Release(he);
        }

        /* 2b: Refresher::Refresh (RefreshState::cleanup) chained SEH + active_refreshers unlink */
        MockChildRefr c1 = { { (IWbemRefresherVtbl *)&g_mcr_vtbl }, 1, 1, 0, 0, NULL, 0, 0 };
        MockChildRefr c2 = { { (IWbemRefresherVtbl *)&g_mcr_vtbl }, 1, 0, 1, 0, NULL, 0, 0 };
        MockChildRefr c3 = { { (IWbemRefresherVtbl *)&g_mcr_vtbl }, 1, 0, 1, 0, NULL, 0, 0 };
        LONG id1 = 0, id2 = 0, id3 = 0;
        CHECK(IWbemConfigureRefresher_AddRefresher(cfg, &c1.iface, 0, &id1) == S_OK, "AddRefresher c1");
        CHECK(IWbemConfigureRefresher_AddRefresher(cfg, &c2.iface, 0, &id2) == S_OK, "AddRefresher c2");
        CHECK(IWbemConfigureRefresher_AddRefresher(cfg, &c3.iface, 0, &id3) == S_OK, "AddRefresher c3");
        /* Remove c2 & c3 during c1->Refresh before raising SEH so RefreshState holds their sole WmiBox refs. */
        c1.rm_cfg = cfg;
        c1.rm_id2 = id2;
        c1.rm_id3 = id3;
        int caught = CATCH_CHAIN(IWbemRefresher_Refresh(refr, 0));
        c1.throw_refresh = c2.throw_release = c3.throw_release = 0;
        CHECK(caught && g_exc_count == 3, "wmi RefreshState chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
        CHECK(c2.refs == 1 && c3.refs == 1, "wmi RefreshState chained SEH ref leak c2=%ld c3=%ld", (long)c2.refs, (long)c3.refs);
        /* Subsequent Refresh must execute (proving active_refreshers was unlinked cleanly) */
        c1.refresh_calls = 0;
        CHECK(IWbemRefresher_Refresh(refr, 0) == S_OK, "wmi Refresh after SEH");
        CHECK(c1.refresh_calls == 1, "wmi Refresh ran child after SEH: %d", c1.refresh_calls);
        IWbemConfigureRefresher_Remove(cfg, id1, 0);
        CHECK(c1.refs == 1, "wmi RefreshState c1 refs=%ld", (long)c1.refs);

        IWbemConfigureRefresher_Release(cfg);
    }
    IWbemRefresher_Release(refr);

    /* 2c: ClassObject::PutMethod (PutMethodState::cleanup) SEH + chained SEH */
    if (ws) {
        BSTR cname = SysAllocString(L"Win32_OperatingSystem");
        IWbemClassObject *base_cls = NULL;
        hr = IWbemServices_GetObject(ws, cname, 0, NULL, &base_cls, NULL);
        SysFreeString(cname);
        CHECK(SUCCEEDED(hr) && base_cls, "GetObject Win32_OperatingSystem hr=0x%08lx", (unsigned long)hr);
        if (base_cls) {
            IWbemClassObject *cls = NULL;
            hr = IWbemClassObject_SpawnDerivedClass(base_cls, 0, &cls);
            CHECK(SUCCEEDED(hr) && cls, "SpawnDerivedClass hr=0x%08lx", (unsigned long)hr);
            if (cls) {
                MockUnk u = { { &g_mu_vtbl }, 1, 0, 1 };
                MockSigObj sig = { { &g_mso_vtbl }, 1, 0, &u, 1 };
                int caught = CATCH_CHAIN(IWbemClassObject_PutMethod(cls, L"TestMethod", 0, &sig.iface, NULL));
                CHECK(caught && g_exc_count == 2, "wmi PutMethodState chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
                CHECK(u.refs == 1, "wmi PutMethodState leaked VARIANT VT_UNKNOWN ref=%ld", (long)u.refs);
                IWbemClassObject_Release(cls);
            }
            IWbemClassObject_Release(base_cls);
        }
        IWbemServices_Release(ws);
    }
    if (loc) IWbemLocator_Release(loc);
}

/* ===================================================================== 3. UIAutomation */
static const CLSID CLSID_CUIAutomation8_t = { 0xe22ad333, 0xb25f, 0x460c, { 0x83, 0xd0, 0x05, 0x81, 0x10, 0x73, 0x95, 0xc9 } };
static const IID IID_IUIAutomation_t = { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee } };
static const IID IID_IUIAutomationCondition_t = { 0x352ffba8, 0x0973, 0x437c, { 0xa6, 0x1f, 0xf6, 0x4c, 0xaf, 0xd8, 0x1d, 0xf9 } };
static const IID IID_IUIAutomationAndCondition_t = { 0xa7d0af36, 0xb912, 0x45fe, { 0x98, 0x55, 0x09, 0x1d, 0xdc, 0x17, 0x4a, 0xec } };

typedef struct {
    IUnknown iface;
    LONG refs;
    int throw_addref;
    int throw_release;
} MockUiaCond;

static HRESULT WINAPI muc_qi(IUnknown *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IUIAutomationCondition_t)) {
        *out = self;
        IUnknown_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI muc_addref(IUnknown *self)
{
    MockUiaCond *c = (MockUiaCond *)self;
    if (c->throw_addref) {
        c->throw_addref = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI muc_release(IUnknown *self)
{
    MockUiaCond *c = (MockUiaCond *)self;
    LONG r = InterlockedDecrement(&c->refs);
    if (c->throw_release) {
        c->throw_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static IUnknownVtbl g_muc_vtbl = { muc_qi, muc_addref, muc_release };

#define VT_CALL(obj, idx, fn_t) ((fn_t)((*(void ***)(obj))[(idx)]))

static void test_uia_chained_seh(void)
{
    void *uia = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CUIAutomation8_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation_t, &uia);
    CHECK(SUCCEEDED(hr) && uia, "CoCreateInstance CUIAutomation8 hr=0x%08lx", (unsigned long)hr);
    if (!uia) return;

    MockUiaCond c1 = { { &g_muc_vtbl }, 1, 0, 0 };
    MockUiaCond c2 = { { &g_muc_vtbl }, 1, 0, 0 };
    MockUiaCond c3 = { { &g_muc_vtbl }, 1, 0, 0 };
    SAFEARRAYBOUND b = { 3, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_UNKNOWN, 1, &b);
    CHECK(sa != NULL, "SafeArrayCreate for AndCondition");
    if (sa) {
        LONG i0 = 0, i1 = 1, i2 = 2;
        SafeArrayPutElement(sa, &i0, &c1.iface);
        SafeArrayPutElement(sa, &i1, &c2.iface);
        SafeArrayPutElement(sa, &i2, &c3.iface);
        typedef HRESULT (STDMETHODCALLTYPE *FnCreateAndArr)(void *, SAFEARRAY *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *FnGetNativeArr)(void *, void ***, int *);
        void *cond = NULL;
        hr = VT_CALL(uia, 26, FnCreateAndArr)(uia, sa, &cond);
        SafeArrayDestroy(sa);
        CHECK(SUCCEEDED(hr) && cond, "CreateAndConditionFromArray hr=0x%08lx", (unsigned long)hr);
        if (cond) {
            void *and_c = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)cond, &IID_IUIAutomationAndCondition_t, &and_c);
            CHECK(SUCCEEDED(hr) && and_c, "QI IUIAutomationAndCondition hr=0x%08lx", (unsigned long)hr);
            if (and_c) {
                /* Trigger NativeArrState::cleanup: c3 throws in AddRef, c1 throws chained SEH in Release */
                c3.throw_addref = 1;
                c1.throw_release = 1;
                void **out_arr = NULL;
                int out_cnt = 0;
                int caught = CATCH_CHAIN(VT_CALL(and_c, 4, FnGetNativeArr)(and_c, &out_arr, &out_cnt));
                CHECK(caught && g_exc_count == 2, "uia NativeArrState chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
                CHECK(c1.refs == 2 && c2.refs == 2 && c3.refs == 2,
                      "uia NativeArrState ref leak: %ld,%ld,%ld", (long)c1.refs, (long)c2.refs, (long)c3.refs);
                IUnknown_Release((IUnknown *)and_c);
            }
            IUnknown_Release((IUnknown *)cond);
        }
    }
    CHECK(c1.refs == 1 && c2.refs == 1 && c3.refs == 1, "uia cond final refs=%ld,%ld,%ld", (long)c1.refs, (long)c2.refs, (long)c3.refs);
    IUnknown_Release((IUnknown *)uia);
}

/* ===================================================================== 4. WIC Metadata */
static const CLSID CLSID_WICImagingFactory_t = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const IID IID_IWICComponentFactory_t = { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf, 0x5b, 0xdd, 0x2a, 0x06, 0xc8, 0xe8, 0xfb } };
static const IID IID_IWICMetadataReader_t = { 0x9204fe99, 0xd8fc, 0x4fd5, { 0xa0, 0x01, 0x95, 0x36, 0xb0, 0x67, 0xa8, 0x99 } };
static const GUID GUID_MetadataFormatExif_t = { 0x1c3c4f9d, 0xb84a, 0x467d, { 0x94, 0x93, 0x36, 0xcf, 0xbd, 0x59, 0xea, 0x57 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetMetadataFormat)(void *, GUID *);
    HRESULT (WINAPI *GetMetadataHandlerInfo)(void *, void **);
    HRESULT (WINAPI *GetCount)(void *, UINT *);
    HRESULT (WINAPI *GetValueByIndex)(void *, UINT, PROPVARIANT *, PROPVARIANT *, PROPVARIANT *);
    HRESULT (WINAPI *GetValue)(void *, const PROPVARIANT *, const PROPVARIANT *, PROPVARIANT *);
    HRESULT (WINAPI *GetEnumerator)(void *, void **);
} WicReaderVtbl;

typedef struct {
    const WicReaderVtbl *lpVtbl;
    LONG refs;
    MockUnk *u_sc;
    MockUnk *u_id;
    MockUnk *u_val;
} MockWicReader;

static HRESULT WINAPI wr_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWICMetadataReader_t)) {
        *out = self;
        InterlockedIncrement(&((MockWicReader *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wr_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockWicReader *)self)->refs); }
static ULONG WINAPI wr_release(void *self) { return (ULONG)InterlockedDecrement(&((MockWicReader *)self)->refs); }
static HRESULT WINAPI wr_fmt(void *self, GUID *g) { (void)self; *g = GUID_MetadataFormatExif_t; return S_OK; }
static HRESULT WINAPI wr_info(void *self, void **o) { (void)self; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wr_count(void *self, UINT *n) { (void)self; *n = 1; return S_OK; }
static HRESULT WINAPI wr_getidx(void *self, UINT idx, PROPVARIANT *sc, PROPVARIANT *id, PROPVARIANT *val)
{
    MockWicReader *r = (MockWicReader *)self;
    (void)idx;
    if (sc && r->u_sc) { sc->vt = VT_UNKNOWN; sc->punkVal = &r->u_sc->iface; IUnknown_AddRef(sc->punkVal); }
    if (id && r->u_id) { id->vt = VT_UNKNOWN; id->punkVal = &r->u_id->iface; IUnknown_AddRef(id->punkVal); }
    if (val && r->u_val) { val->vt = VT_UNKNOWN; val->punkVal = &r->u_val->iface; IUnknown_AddRef(val->punkVal); }
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI wr_getval(void *s, const PROPVARIANT *a, const PROPVARIANT *b, PROPVARIANT *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI wr_enum(void *s, void **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static const WicReaderVtbl g_wr_vtbl = { wr_qi, wr_addref, wr_release, wr_fmt, wr_info, wr_count, wr_getidx, wr_getval, wr_enum };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[25];
    HRESULT (WINAPI *CreateMetadataReader)(void *, REFGUID, const GUID *, DWORD, void *, void **);
    HRESULT (WINAPI *CreateMetadataReaderFromContainer)(void *, REFGUID, const GUID *, DWORD, void *, void **);
    HRESULT (WINAPI *CreateMetadataWriter)(void *, REFGUID, const GUID *, DWORD, void **);
    HRESULT (WINAPI *CreateMetadataWriterFromReader)(void *, void *, const GUID *, void **);
} CompFacVtbl;
typedef struct { const CompFacVtbl *lpVtbl; } CompFac;

static void test_wic_meta_chained_seh(void)
{
    CompFac *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWICComponentFactory_t, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "CoCreateInstance WICComponentFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* 3-way chained SEH across PvTriple::cleanup: GetValueByIndex throws, u_sc->Release throws, u_id->Release throws, u_val->Release must STILL run! */
    MockUnk u_sc = { { &g_mu_vtbl }, 1, 0, 1 };
    MockUnk u_id = { { &g_mu_vtbl }, 1, 0, 1 };
    MockUnk u_val = { { &g_mu_vtbl }, 1, 0, 0 };
    MockWicReader rdr = { &g_wr_vtbl, 1, &u_sc, &u_id, &u_val };
    void *writer = NULL;
    int caught = CATCH_CHAIN(fac->lpVtbl->CreateMetadataWriterFromReader(fac, &rdr, NULL, &writer));
    CHECK(caught && g_exc_count == 3, "wic_meta PvTriple 3-way chained SEH caught=%d count=%ld", caught, (long)g_exc_count);
    CHECK(u_sc.refs == 1 && u_id.refs == 1 && u_val.refs == 1,
          "wic_meta PvTriple leaked PROPVARIANT refs: sc=%ld id=%ld val=%ld", (long)u_sc.refs, (long)u_id.refs, (long)u_val.refs);
    if (writer) IUnknown_Release((IUnknown *)writer);
    fac->lpVtbl->Release(fac);
}

/* ===================================================================== 5. WinHttpRequest >1 MiB headers */
static const GUID CLSID_WinHttpRequest_t = { 0x2087C2F4, 0x2CEF, 0x4953, { 0xA8, 0xAB, 0x66, 0x77, 0x9B, 0x67, 0x04, 0x95 } };
static const GUID IID_IWinHttpRequest_t = { 0x016FE2EC, 0xB2C8, 0x45F8, { 0xB2, 0x3B, 0x39, 0xE5, 0x3A, 0x75, 0x39, 0x6B } };

static DWORD WINAPI big_hdr_server(void *p)
{
    SOCKET ls = (SOCKET)(uintptr_t)p;
    SOCKET c = accept(ls, NULL, NULL);
    if (c == INVALID_SOCKET) return 0;
    char req[4096];
    int n = 0, r;
    while (n < (int)sizeof(req) - 1 && (r = recv(c, req + n, (int)sizeof(req) - 1 - n, 0)) > 0) {
        n += r;
        req[n] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }
    /* Emit 260 headers of ~1014 ASCII bytes each (~263 KiB ASCII -> ~527 KiB UTF-16 rh_bytes,
     * well above the 64 KiB WinHTTP default and within libcurl's 300 KiB raw header ceiling). */
    const char *status = "HTTP/1.1 200 OK\r\n";
    send(c, status, (int)strlen(status), 0);
    char line[1050];
    for (int i = 0; i < 260; i++) {
        int pos = sprintf(line, "X-Big-%04d: ", i);
        memset(line + pos, (i == 259) ? 'Z' : 'A', 1000);
        pos += 1000;
        line[pos++] = '\r';
        line[pos++] = '\n';
        int sent = 0;
        while (sent < pos) {
            int w = send(c, line + sent, pos - sent, 0);
            if (w <= 0) break;
            sent += w;
        }
    }
    const char *tail = "Content-Length: 2\r\nConnection: close\r\n\r\nOK";
    send(c, tail, (int)strlen(tail), 0);
    closesocket(c);
    return 0;
}

static void test_winhttp_big_headers(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { CHECK(0, "WSAStartup"); return; }
    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int al = sizeof(a);
    CHECK(ls != INVALID_SOCKET && !bind(ls, (struct sockaddr *)&a, sizeof(a)) &&
          !listen(ls, 4) && !getsockname(ls, (struct sockaddr *)&a, &al), "big_hdr listen");
    HANDLE th = CreateThread(NULL, 0, big_hdr_server, (void *)(uintptr_t)ls, 0, NULL);
    CHECK(th != NULL, "big_hdr thread");

    IWinHttpRequest *r = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WinHttpRequest_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWinHttpRequest_t, (void **)&r);
    CHECK(SUCCEEDED(hr) && r, "CoCreateInstance WinHttpRequest hr=0x%08lx", (unsigned long)hr);
    if (r) {
        WCHAR url[128];
        swprintf(url, 128, L"http://127.0.0.1:%u/big", (unsigned)ntohs(a.sin_port));
        BSTR verb = SysAllocString(L"GET");
        BSTR burl = SysAllocString(url);
        VARIANT v_async = { .vt = VT_BOOL, .boolVal = VARIANT_FALSE };
        VARIANT v_max = { .vt = VT_I4, .lVal = 2 * 1024 * 1024 };
        VARIANT v_none = { .vt = VT_ERROR, .scode = DISP_E_PARAMNOTFOUND };

        CHECK(IWinHttpRequest_Open(r, verb, burl, v_async) == S_OK, "WinHttpRequest Open");
        CHECK(IWinHttpRequest_put_Option(r, WinHttpRequestOption_MaxResponseHeaderSize, v_max) == S_OK, "put_Option MaxResponseHeaderSize");
        hr = IWinHttpRequest_Send(r, v_none);
        CHECK(hr == S_OK, "WinHttpRequest Send large headers hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) {
            LONG status = 0;
            CHECK(IWinHttpRequest_get_Status(r, &status) == S_OK && status == 200, "status=%ld", (long)status);
            BSTR all = NULL;
            hr = IWinHttpRequest_GetAllResponseHeaders(r, &all);
            UINT all_len = all ? SysStringLen(all) : 0;
            CHECK(hr == S_OK && all != NULL && all_len > 260000u,
                  "H47-UNI-05 GetAllResponseHeaders large headers dropped! hr=0x%08lx len=%u", (unsigned long)hr, all_len);
            if (all) {
                CHECK(wcsstr(all, L"X-Big-0000:") != NULL, "missing X-Big-0000");
                CHECK(wcsstr(all, L"X-Big-0259:") != NULL, "missing X-Big-0259");
                SysFreeString(all);
            }
            BSTR hname = SysAllocString(L"X-Big-0259");
            BSTR hval = NULL;
            hr = IWinHttpRequest_GetResponseHeader(r, hname, &hval);
            CHECK(hr == S_OK && hval && SysStringLen(hval) == 1000u && hval[0] == L'Z' && hval[999] == L'Z',
                  "GetResponseHeader X-Big-0259 hr=0x%08lx len=%u", (unsigned long)hr, hval ? SysStringLen(hval) : 0);
            if (hval) SysFreeString(hval);
            SysFreeString(hname);
        }
        SysFreeString(verb);
        SysFreeString(burl);
        IWinHttpRequest_Release(r);
    }

    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    closesocket(ls);
    WSACleanup();
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *ro = alloc_ro_page();
    (void)ro;

    test_msctf_chained_seh();
    test_wmi_chained_seh();
    test_uia_chained_seh();
    test_wic_meta_chained_seh();
    test_winhttp_big_headers();

    VirtualFree(ro, 0, MEM_RELEASE);
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H46_P1_UNW02_05_COM_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H46_P1_UNW02_05_COM_1440 OK\n");
    return 0;
}

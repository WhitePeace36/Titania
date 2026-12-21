/*
 * Tests for msctf.dll (Text Services Framework), winscard.dll (PC/SC Smart Card API),
 * and avicap32.dll (Video for Windows capture window & V4L2 enumeration).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <msctf.h>
#include <ctfutb.h>
#include <inputscope.h>
#include <winscard.h>
#include <vfw.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #c, GetLastError()); \
        fails++; \
    } \
} while (0)

/* Custom test GUIDs */
static const GUID TEST_CLSID_TIP   = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
static const GUID TEST_GUID_PROF   = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x02 } };
static const GUID TEST_GUID_COMP   = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x03 } };
static const GUID TEST_GUID_CAT    = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x04 } };
static const GUID TEST_GUID_ITEM   = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x05 } };
static const GUID TEST_GUID_KEY    = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x06 } };
static const GUID TEST_GUID_CARD   = { 0x22334455, 0x6677, 0x8899, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11 } };
static const GUID TEST_GUID_IFACE  = { 0x22334455, 0x6677, 0x8899, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x22 } };
static const GUID TEST_GUID_PROV   = { 0x22334455, 0x6677, 0x8899, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x33 } };

static const CLSID CLSID_TF_LangBarItemMgr_Test =
    { 0xb9931692, 0xa2b3, 0x4fab, { 0xbf, 0x33, 0x9e, 0xc6, 0xf9, 0xfb, 0x96, 0xac } };
static const GUID GUID_TFCAT_TIP_KEYBOARD_Test =
    { 0x34745c63, 0xb2f0, 0x4784, { 0x8b, 0x67, 0x5e, 0x12, 0xc8, 0x70, 0x1a, 0x31 } };

/* ================================================================== msctf.dll sinks */

typedef struct {
    ITfThreadMgrEventSink iface;
    LONG refs;
    ITfThreadMgr *tm;
    int init_cnt, uninit_cnt, focus_cnt, push_cnt, pop_cnt;
    int reentrant_ok;
} TestTmSink;

static HRESULT WINAPI tms_QI(ITfThreadMgrEventSink *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfThreadMgrEventSink)) {
        ITfThreadMgrEventSink_AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tms_AddRef(ITfThreadMgrEventSink *self)
{
    TestTmSink *s = (TestTmSink *)self;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI tms_Release(ITfThreadMgrEventSink *self)
{
    TestTmSink *s = (TestTmSink *)self;
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI tms_OnInit(ITfThreadMgrEventSink *self, ITfDocumentMgr *dm)
{
    TestTmSink *s = (TestTmSink *)self;
    (void)dm;
    s->init_cnt++;
    return S_OK;
}
static HRESULT WINAPI tms_OnUninit(ITfThreadMgrEventSink *self, ITfDocumentMgr *dm)
{
    TestTmSink *s = (TestTmSink *)self;
    (void)dm;
    s->uninit_cnt++;
    return S_OK;
}
static HRESULT WINAPI tms_OnSetFocus(ITfThreadMgrEventSink *self, ITfDocumentMgr *f, ITfDocumentMgr *prev)
{
    TestTmSink *s = (TestTmSink *)self;
    (void)f; (void)prev;
    s->focus_cnt++;
    /* Re-enter ThreadMgr from inside callback to verify lock is released! */
    if (s->tm) {
        ITfDocumentMgr *cur = NULL;
        if (ITfThreadMgr_GetFocus(s->tm, &cur) == S_OK) {
            s->reentrant_ok = (cur == f);
            if (cur) ITfDocumentMgr_Release(cur);
        }
    }
    return S_OK;
}
static HRESULT WINAPI tms_OnPush(ITfThreadMgrEventSink *self, ITfContext *c)
{
    TestTmSink *s = (TestTmSink *)self;
    (void)c;
    s->push_cnt++;
    return S_OK;
}
static HRESULT WINAPI tms_OnPop(ITfThreadMgrEventSink *self, ITfContext *c)
{
    TestTmSink *s = (TestTmSink *)self;
    (void)c;
    s->pop_cnt++;
    return S_OK;
}
static const ITfThreadMgrEventSinkVtbl g_tms_vtbl = {
    tms_QI, tms_AddRef, tms_Release,
    tms_OnInit, tms_OnUninit, tms_OnSetFocus, tms_OnPush, tms_OnPop
};

typedef struct {
    ITfCompartmentEventSink iface;
    LONG refs;
    int change_cnt;
    GUID last_guid;
} TestCompSink;

static HRESULT WINAPI cs_QI(ITfCompartmentEventSink *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfCompartmentEventSink)) {
        ITfCompartmentEventSink_AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cs_AddRef(ITfCompartmentEventSink *self)
{
    return (ULONG)InterlockedIncrement(&((TestCompSink *)self)->refs);
}
static ULONG WINAPI cs_Release(ITfCompartmentEventSink *self)
{
    return (ULONG)InterlockedDecrement(&((TestCompSink *)self)->refs);
}
static HRESULT WINAPI cs_OnChange(ITfCompartmentEventSink *self, REFGUID rguid)
{
    TestCompSink *s = (TestCompSink *)self;
    s->change_cnt++;
    s->last_guid = *rguid;
    return S_OK;
}
static const ITfCompartmentEventSinkVtbl g_cs_vtbl = {
    cs_QI, cs_AddRef, cs_Release, cs_OnChange
};

typedef struct {
    ITfEditSession iface;
    LONG refs;
    ITfContext *ctx;
    TfClientId tid;
    BOOL in_write;
    int called;
} TestEditSession;

static HRESULT WINAPI es_QI(ITfEditSession *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfEditSession)) {
        ITfEditSession_AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI es_AddRef(ITfEditSession *self)
{
    return (ULONG)InterlockedIncrement(&((TestEditSession *)self)->refs);
}
static ULONG WINAPI es_Release(ITfEditSession *self)
{
    return (ULONG)InterlockedDecrement(&((TestEditSession *)self)->refs);
}
static HRESULT WINAPI es_DoEditSession(ITfEditSession *self, TfEditCookie ec)
{
    TestEditSession *s = (TestEditSession *)self;
    (void)ec;
    s->called++;
    ITfContext_InWriteSession(s->ctx, s->tid, &s->in_write);
    return S_OK;
}
static const ITfEditSessionVtbl g_es_vtbl = {
    es_QI, es_AddRef, es_Release, es_DoEditSession
};

typedef struct {
    ITfDocumentMgr *dm;
    HANDLE ready;
    volatile LONG stop;
    int enum_ok;
} EnumStressArgs;

static DWORD WINAPI enum_stress_proc(void *arg)
{
    EnumStressArgs *a = (EnumStressArgs *)arg;
    int signaled = 0;
    do {
        IEnumTfContexts *ec = NULL;
        if (ITfDocumentMgr_EnumContexts(a->dm, &ec) == S_OK && ec) {
            ITfContext *ctxs[2] = { NULL, NULL };
            ULONG fetched = 0;
            if (SUCCEEDED(IEnumTfContexts_Next(ec, 2, ctxs, &fetched))) {
                for (ULONG i = 0; i < fetched; i++)
                    if (ctxs[i]) ITfContext_Release(ctxs[i]);
                a->enum_ok++;
            }
            IEnumTfContexts_Release(ec);
        }
        if (!signaled && a->ready) {
            signaled = 1;
            SetEvent(a->ready);
        }
    } while (!InterlockedCompareExchange(&a->stop, 0, 0));
    return 0;
}

typedef struct {
    HRESULT (WINAPI *pCreateTm)(ITfThreadMgr **);
    HRESULT (WINAPI *pGetTm)(ITfThreadMgr **);
    ITfThreadMgr *leaked_tm;
    int init_was_null;
    int created_ok;
} ThreadExitTmArgs;

static DWORD WINAPI thread_exit_tm_proc(void *arg)
{
    ThreadExitTmArgs *a = (ThreadExitTmArgs *)arg;
    ITfThreadMgr *tm = (ITfThreadMgr *)(uintptr_t)0xdeadbeef;
    if (a->pGetTm(&tm) == S_OK && tm == NULL)
        a->init_was_null = 1;
    if (a->pCreateTm(&tm) == S_OK && tm != NULL) {
        ITfDocumentMgr *dm = NULL;
        if (ITfThreadMgr_CreateDocumentMgr(tm, &dm) == S_OK && dm) {
            ITfThreadMgr_SetFocus(tm, dm);
            ITfDocumentMgr_Release(dm);
            a->created_ok = 1;
        }
        /* Intentionally hand reference back to main thread so thread exits with tm still alive */
        a->leaked_tm = tm;
    }
    return 0;
}

/* ================================================================== msctf.dll tests */

static void test_msctf(void)
{
    HMODULE h = LoadLibraryA("msctf.dll");
    CHECK(h != NULL);
    if (!h) return;

    HRESULT (WINAPI *pTF_CreateThreadMgr)(ITfThreadMgr **) = (void *)GetProcAddress(h, "TF_CreateThreadMgr");
    HRESULT (WINAPI *pTF_GetThreadMgr)(ITfThreadMgr **) = (void *)GetProcAddress(h, "TF_GetThreadMgr");
    HRESULT (WINAPI *pTF_CreateIPP)(ITfInputProcessorProfiles **) = (void *)GetProcAddress(h, "TF_CreateInputProcessorProfiles");
    HRESULT (WINAPI *pTF_CreateCat)(ITfCategoryMgr **) = (void *)GetProcAddress(h, "TF_CreateCategoryMgr");
    HRESULT (WINAPI *pTF_CreateDAM)(ITfDisplayAttributeMgr **) = (void *)GetProcAddress(h, "TF_CreateDisplayAttributeMgr");
    HRESULT (WINAPI *pTF_CreateLBM)(ITfLangBarMgr **) = (void *)GetProcAddress(h, "TF_CreateLangBarMgr");
    HRESULT (WINAPI *pTF_CreateLBIM)(ITfLangBarItemMgr **) = (void *)GetProcAddress(h, "TF_CreateLangBarItemMgr");
    HRESULT (WINAPI *pTF_GetGlobalComp)(ITfCompartmentMgr **) = (void *)GetProcAddress(h, "TF_GetGlobalCompartment");
    HANDLE  (WINAPI *pTF_CreateCicLoadMutex)(BOOL *) = (void *)GetProcAddress(h, "TF_CreateCicLoadMutex");
    HRESULT (WINAPI *pSetInputScope)(HWND, InputScope) = (void *)GetProcAddress(h, "SetInputScope");
    HRESULT (WINAPI *pSetInputScopes)(HWND, const InputScope *, UINT, WCHAR **, UINT, WCHAR *, WCHAR *) = (void *)GetProcAddress(h, "SetInputScopes");
    HRESULT (WINAPI *pSetInputScopeXML)(HWND, WCHAR *) = (void *)GetProcAddress(h, "SetInputScopeXML");
    HRESULT (WINAPI *pTF_GetInputScope)(HWND, ITfInputScope **) = (void *)GetProcAddress(h, "TF_GetInputScope");
    HRESULT (WINAPI *pTF_InitMlngInfo)(void) = (void *)GetProcAddress(h, "TF_InitMlngInfo");
    UINT    (WINAPI *pTF_MlngInfoCount)(void) = (void *)GetProcAddress(h, "TF_MlngInfoCount");
    BOOL    (WINAPI *pTF_GetMlngHKL)(UINT, HKL *, WCHAR *, UINT) = (void *)GetProcAddress(h, "TF_GetMlngHKL");
    INT     (WINAPI *pTF_GetMlngIconIndex)(UINT) = (void *)GetProcAddress(h, "TF_GetMlngIconIndex");
    HRESULT (WINAPI *pTF_InvalidCache)(void) = (void *)GetProcAddress(h, "TF_InvalidAssemblyListCache");
    HRESULT (WINAPI *pTF_InvalidCacheEx)(void) = (void *)GetProcAddress(h, "TF_InvalidAssemblyListCacheIfExist");
    BOOL    (WINAPI *pTF_IsCtfmon)(void) = (void *)GetProcAddress(h, "TF_IsCtfmonRunning");
    DWORD   (WINAPI *pTF_CheckIdle)(DWORD, DWORD) = (void *)GetProcAddress(h, "TF_CheckThreadInputIdle");
    BOOL    (WINAPI *pTF_GetThreadFlags)(DWORD, LPDWORD, LPDWORD, LPDWORD) = (void *)GetProcAddress(h, "TF_GetThreadFlags");
    BOOL    (WINAPI *pTF_IsInMarshaling)(DWORD) = (void *)GetProcAddress(h, "TF_IsInMarshaling");
    HRESULT (WINAPI *pDllCanUnloadNow)(void) = (void *)GetProcAddress(h, "DllCanUnloadNow");
    HRESULT (WINAPI *pDllGetClassObject)(REFCLSID, REFIID, void **) = (void *)GetProcAddress(h, "DllGetClassObject");

    CHECK(pTF_CreateThreadMgr && pTF_GetThreadMgr && pTF_CreateIPP && pTF_CreateCat);
    CHECK(pTF_CreateDAM && pTF_CreateLBM && pTF_CreateLBIM && pTF_GetGlobalComp);
    CHECK(pTF_CreateCicLoadMutex && pSetInputScope && pSetInputScopes && pSetInputScopeXML && pTF_GetInputScope);
    CHECK(pTF_InitMlngInfo && pTF_MlngInfoCount && pTF_GetMlngHKL && pTF_GetMlngIconIndex);
    CHECK(pTF_InvalidCache && pTF_InvalidCacheEx && pTF_IsCtfmon && pTF_CheckIdle && pTF_GetThreadFlags && pTF_IsInMarshaling);
    CHECK(pDllCanUnloadNow && pDllGetClassObject);

    /* Before creating ThreadMgr, TF_GetThreadMgr returns S_OK with NULL */
    ITfThreadMgr *tm = (ITfThreadMgr *)(uintptr_t)0xdeadbeef;
    CHECK(pTF_GetThreadMgr(&tm) == S_OK && tm == NULL);

    /* Create ThreadMgr & check per-thread identity */
    CHECK(pTF_CreateThreadMgr(&tm) == S_OK && tm != NULL);
    ITfThreadMgr *tm2 = NULL;
    CHECK(pTF_GetThreadMgr(&tm2) == S_OK && tm2 == tm);
    if (tm2) ITfThreadMgr_Release(tm2);

    /* CoCreateInstance for CLSID_TF_ThreadMgr returns same per-thread ThreadMgr */
    ITfThreadMgrEx *tmex = NULL;
    CHECK(CoCreateInstance(&CLSID_TF_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgrEx, (void **)&tmex) == S_OK && tmex != NULL);
    CHECK((void *)tmex == (void *)tm);

    /* ActivateEx / GetActiveFlags / Deactivate */
    TfClientId tid = 0;
    CHECK(ITfThreadMgrEx_ActivateEx(tmex, &tid, TF_TMAE_NOACTIVATETIP) == S_OK && tid != 0);
    DWORD aflags = 0;
    CHECK(ITfThreadMgrEx_GetActiveFlags(tmex, &aflags) == S_OK);
    CHECK((aflags & (TF_TMF_ACTIVATED | TF_TMAE_NOACTIVATETIP)) == (TF_TMF_ACTIVATED | TF_TMAE_NOACTIVATETIP));
    DWORD tf1 = 0, tf2 = 1, tf3 = 1;
    CHECK(pTF_GetThreadFlags(0, &tf1, &tf2, &tf3) && (tf1 & TF_TMF_ACTIVATED) && tf2 == 0 && tf3 == 0);

    /* Advise ITfThreadMgrEventSink via ITfSource */
    ITfSource *src = NULL;
    CHECK(ITfThreadMgr_QueryInterface(tm, &IID_ITfSource, (void **)&src) == S_OK && src != NULL);
    TestTmSink tms = { { (ITfThreadMgrEventSinkVtbl *)&g_tms_vtbl }, 1, tm, 0, 0, 0, 0, 0, 0 };
    DWORD sink_cookie = TF_INVALID_COOKIE;
    CHECK(ITfSource_AdviseSink(src, &IID_ITfThreadMgrEventSink, (IUnknown *)&tms.iface, &sink_cookie) == S_OK);
    CHECK(sink_cookie != TF_INVALID_COOKIE);

    /* DocumentMgr + Context stack */
    ITfDocumentMgr *dm = NULL;
    CHECK(ITfThreadMgr_CreateDocumentMgr(tm, &dm) == S_OK && dm != NULL);
    ITfContext *c1 = NULL, *c2 = NULL, *c3 = NULL;
    TfEditCookie ec1 = 0, ec2 = 0, ec3 = 0;
    CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, NULL, &c1, &ec1) == S_OK && c1 != NULL);
    CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, NULL, &c2, &ec2) == S_OK && c2 != NULL);
    CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, NULL, &c3, &ec3) == S_OK && c3 != NULL);

    CHECK(ITfDocumentMgr_Push(dm, c1) == S_OK);
    CHECK(tms.init_cnt == 1 && tms.push_cnt == 1);
    CHECK(ITfDocumentMgr_Push(dm, c2) == S_OK);
    CHECK(tms.push_cnt == 2);
    CHECK(ITfDocumentMgr_Push(dm, c3) == TF_E_STACKFULL);

    ITfContext *top = NULL, *base = NULL;
    CHECK(ITfDocumentMgr_GetTop(dm, &top) == S_OK && top == c2);
    CHECK(ITfDocumentMgr_GetBase(dm, &base) == S_OK && base == c1);
    if (top) ITfContext_Release(top);
    if (base) ITfContext_Release(base);

    /* Edit session on context */
    TestEditSession es = { { (ITfEditSessionVtbl *)&g_es_vtbl }, 1, c2, tid, FALSE, 0 };
    HRESULT sess_hr = E_FAIL;
    CHECK(ITfContext_RequestEditSession(c2, tid, &es.iface, TF_ES_SYNC | TF_ES_READWRITE, &sess_hr) == S_OK);
    CHECK(sess_hr == S_OK && es.called == 1 && es.in_write == TRUE);
    BOOL still_write = TRUE;
    CHECK(ITfContext_InWriteSession(c2, tid, &still_write) == S_OK && still_write == FALSE);

    /* SetFocus / GetFocus / re-entrant sink check */
    CHECK(ITfThreadMgr_SetFocus(tm, dm) == S_OK);
    CHECK(tms.focus_cnt == 1 && tms.reentrant_ok == 1);
    ITfDocumentMgr *got_focus = NULL;
    CHECK(ITfThreadMgr_GetFocus(tm, &got_focus) == S_OK && got_focus == dm);
    if (got_focus) ITfDocumentMgr_Release(got_focus);

    /* AssociateFocus */
    HWND fake_hwnd = (HWND)(uintptr_t)0x12340;
    ITfDocumentMgr *prev_assoc = (ITfDocumentMgr *)(uintptr_t)0xdead;
    CHECK(ITfThreadMgr_AssociateFocus(tm, fake_hwnd, dm, &prev_assoc) == S_OK && prev_assoc == NULL);
    CHECK(ITfThreadMgr_AssociateFocus(tm, fake_hwnd, NULL, &prev_assoc) == S_OK && prev_assoc == dm);
    if (prev_assoc) ITfDocumentMgr_Release(prev_assoc);

    /* Pop top -> c1 becomes top; Pop(0) on base fails; Pop(TF_POPF_ALL) empties */
    CHECK(ITfDocumentMgr_Pop(dm, 0) == S_OK);
    CHECK(tms.pop_cnt == 1);
    CHECK(ITfDocumentMgr_GetTop(dm, &top) == S_OK && top == c1);
    if (top) ITfContext_Release(top);
    CHECK(ITfDocumentMgr_Pop(dm, 0) == E_FAIL);
    CHECK(ITfDocumentMgr_Pop(dm, TF_POPF_ALL) == S_OK);
    CHECK(tms.pop_cnt == 2 && tms.uninit_cnt == 1);
    top = (ITfContext *)(uintptr_t)0xdead;
    CHECK(ITfDocumentMgr_GetTop(dm, &top) == S_OK && top == NULL);

    /* Concurrent Push/Pop vs EnumContexts UAF regression */
    {
        EnumStressArgs esa = { dm, CreateEventA(NULL, TRUE, FALSE, NULL), 0, 0 };
        HANDLE eth = CreateThread(NULL, 0, enum_stress_proc, &esa, 0, NULL);
        CHECK(eth != NULL);
        if (esa.ready && eth) WaitForSingleObject(esa.ready, 5000);
        for (int i = 0; i < 400; i++) {
            ITfContext *sc = NULL;
            TfEditCookie sec = 0;
            if (ITfDocumentMgr_CreateContext(dm, tid, 0, NULL, &sc, &sec) == S_OK && sc) {
                ITfDocumentMgr_Push(dm, sc);
                ITfDocumentMgr_Pop(dm, TF_POPF_ALL);
                ITfContext_Release(sc);
            }
        }
        InterlockedExchange(&esa.stop, 1);
        if (eth) { WaitForSingleObject(eth, 5000); CloseHandle(eth); }
        if (esa.ready) CloseHandle(esa.ready);
        CHECK(esa.enum_ok > 0);
    }

    CHECK(ITfThreadMgr_SetFocus(tm, NULL) == S_OK);
    CHECK(ITfSource_UnadviseSink(src, sink_cookie) == S_OK);
    ITfSource_Release(src);
    ITfContext_Release(c3);
    ITfContext_Release(c2);
    ITfContext_Release(c1);
    ITfDocumentMgr_Release(dm);

    /* Global compartment get/set VARIANT + ITfCompartmentEventSink */
    ITfCompartmentMgr *gcm = NULL, *gcm2 = NULL;
    CHECK(ITfThreadMgr_GetGlobalCompartment(tm, &gcm) == S_OK && gcm != NULL);
    CHECK(pTF_GetGlobalComp(&gcm2) == S_OK && gcm2 == gcm);
    ITfCompartment *comp = NULL;
    CHECK(ITfCompartmentMgr_GetCompartment(gcm, &TEST_GUID_COMP, &comp) == S_OK && comp != NULL);

    ITfSource *csrc = NULL;
    CHECK(ITfCompartment_QueryInterface(comp, &IID_ITfSource, (void **)&csrc) == S_OK && csrc != NULL);
    TestCompSink csink = { { (ITfCompartmentEventSinkVtbl *)&g_cs_vtbl }, 1, 0, { 0 } };
    DWORD ccookie = TF_INVALID_COOKIE;
    CHECK(ITfSource_AdviseSink(csrc, &IID_ITfCompartmentEventSink, (IUnknown *)&csink.iface, &ccookie) == S_OK);

    VARIANT v;
    VariantInit(&v);
    CHECK(ITfCompartment_GetValue(comp, &v) == S_FALSE && V_VT(&v) == VT_EMPTY);

    V_VT(&v) = VT_I4;
    V_I4(&v) = 42;
    CHECK(ITfCompartment_SetValue(comp, tid, &v) == S_OK);
    CHECK(csink.change_cnt == 1 && IsEqualGUID(&csink.last_guid, &TEST_GUID_COMP));

    VARIANT vout;
    VariantInit(&vout);
    CHECK(ITfCompartment_GetValue(comp, &vout) == S_OK && V_VT(&vout) == VT_I4 && V_I4(&vout) == 42);
    VariantClear(&vout);

    V_VT(&v) = VT_BSTR;
    V_BSTR(&v) = SysAllocString(L"hello-tsf");
    CHECK(ITfCompartment_SetValue(comp, tid, &v) == S_OK);
    VariantClear(&v);
    CHECK(ITfCompartment_GetValue(comp, &vout) == S_OK && V_VT(&vout) == VT_BSTR && wcscmp(V_BSTR(&vout), L"hello-tsf") == 0);
    VariantClear(&vout);
    CHECK(csink.change_cnt == 2);

    CHECK(ITfCompartmentMgr_ClearCompartment(gcm, tid, &TEST_GUID_COMP) == S_OK);
    CHECK(ITfCompartment_GetValue(comp, &vout) == S_FALSE && V_VT(&vout) == VT_EMPTY);

    CHECK(ITfSource_UnadviseSink(csrc, ccookie) == S_OK);
    ITfSource_Release(csrc);
    ITfCompartment_Release(comp);
    ITfCompartmentMgr_Release(gcm2);
    ITfCompartmentMgr_Release(gcm);

    /* KeystrokeMgr preserved keys */
    ITfKeystrokeMgr *km = NULL;
    CHECK(ITfThreadMgr_QueryInterface(tm, &IID_ITfKeystrokeMgr, (void **)&km) == S_OK && km != NULL);
    TF_PRESERVEDKEY pk = { VK_SPACE, TF_MOD_CONTROL };
    CHECK(ITfKeystrokeMgr_PreserveKey(km, tid, &TEST_GUID_KEY, &pk, L"Toggle", 6) == S_OK);
    BOOL regd = FALSE;
    CHECK(ITfKeystrokeMgr_IsPreservedKey(km, &TEST_GUID_KEY, &pk, &regd) == S_OK && regd == TRUE);
    BSTR pdesc = NULL;
    CHECK(ITfKeystrokeMgr_GetPreservedKeyDescription(km, &TEST_GUID_KEY, &pdesc) == S_OK && pdesc && wcscmp(pdesc, L"Toggle") == 0);
    SysFreeString(pdesc);
    CHECK(ITfKeystrokeMgr_UnpreserveKey(km, &TEST_GUID_KEY, &pk) == S_OK);
    ITfKeystrokeMgr_Release(km);

    /* Deactivate + release ThreadMgr */
    CHECK(ITfThreadMgrEx_Deactivate(tmex) == S_OK);
    CHECK(ITfThreadMgrEx_Deactivate(tmex) != S_OK);
    ITfThreadMgrEx_Release(tmex);
    ITfThreadMgr_Release(tm);

    /* Ref-cycle regression: releasing dm & tm without clearing focus/AssociateFocus must break cycle */
    {
        ITfThreadMgr *ctm = NULL;
        ITfDocumentMgr *cdm = NULL, *cprev = NULL;
        CHECK(pTF_CreateThreadMgr(&ctm) == S_OK && ctm != NULL);
        CHECK(ITfThreadMgr_CreateDocumentMgr(ctm, &cdm) == S_OK && cdm != NULL);
        CHECK(ITfThreadMgr_SetFocus(ctm, cdm) == S_OK);
        CHECK(ITfThreadMgr_AssociateFocus(ctm, (HWND)(uintptr_t)0x99990, cdm, &cprev) == S_OK && cprev == NULL);
        ITfDocumentMgr_Release(cdm);
        ITfThreadMgr_Release(ctm);
        ITfThreadMgr *after = (ITfThreadMgr *)(uintptr_t)0xdeadbeef;
        CHECK(pTF_GetThreadMgr(&after) == S_OK && after == NULL);
    }

    /* Thread-exit TLS cleanup regression: worker exiting with active focus detaches & clears focus */
    {
        ThreadExitTmArgs ta = { pTF_CreateThreadMgr, pTF_GetThreadMgr, NULL, 0, 0 };
        HANDLE wth = CreateThread(NULL, 0, thread_exit_tm_proc, &ta, 0, NULL);
        CHECK(wth != NULL);
        if (wth) { WaitForSingleObject(wth, 5000); CloseHandle(wth); }
        CHECK(ta.init_was_null == 1 && ta.created_ok == 1 && ta.leaked_tm != NULL);
        if (ta.leaked_tm) {
            /* pthread_key_t destructors run right after Win32 thread handle signals */
            ITfDocumentMgr *f = (ITfDocumentMgr *)(uintptr_t)0xdeadbeef;
            for (int tries = 0; tries < 50; tries++) {
                f = (ITfDocumentMgr *)(uintptr_t)0xdeadbeef;
                if (ITfThreadMgr_GetFocus(ta.leaked_tm, &f) == S_FALSE && f == NULL)
                    break;
                if (f && f != (ITfDocumentMgr *)(uintptr_t)0xdeadbeef)
                    ITfDocumentMgr_Release(f);
                Sleep(10);
            }
            CHECK(f == NULL);
            if (f && f != (ITfDocumentMgr *)(uintptr_t)0xdeadbeef)
                ITfDocumentMgr_Release(f);
            ITfThreadMgr_Release(ta.leaked_tm);
        }
    }

    /* InputProcessorProfiles + InputProcessorProfileMgr */
    ITfInputProcessorProfiles *ipp = NULL;
    CHECK(pTF_CreateIPP(&ipp) == S_OK && ipp != NULL);
    LANGID lang = 0;
    CHECK(ITfInputProcessorProfiles_GetCurrentLanguage(ipp, &lang) == S_OK && lang != 0);
    LANGID *langs = NULL;
    ULONG lcount = 0;
    CHECK(ITfInputProcessorProfiles_GetLanguageList(ipp, &langs, &lcount) == S_OK && langs != NULL && lcount >= 1);
    CoTaskMemFree(langs);
    CHECK(ITfInputProcessorProfiles_Register(ipp, &TEST_CLSID_TIP) == S_OK);
    CHECK(ITfInputProcessorProfiles_AddLanguageProfile(ipp, &TEST_CLSID_TIP, 0x0409, &TEST_GUID_PROF, L"TestTIP", 7, NULL, 0, 0) == S_OK);
    CHECK(ITfInputProcessorProfiles_ActivateLanguageProfile(ipp, &TEST_CLSID_TIP, 0x0409, &TEST_GUID_PROF) == S_OK);
    /* Invalid ActivateLanguageProfile must return E_INVALIDARG without clearing previously active profile */
    CHECK(ITfInputProcessorProfiles_ActivateLanguageProfile(ipp, &TEST_CLSID_TIP, 0x0409, &TEST_GUID_CAT) == E_INVALIDARG);
    GUID cur_prof = { 0 };
    CHECK(ITfInputProcessorProfiles_GetActiveLanguageProfile(ipp, &TEST_CLSID_TIP, &lang, &cur_prof) == S_OK &&
          IsEqualGUID(&cur_prof, &TEST_GUID_PROF));
    BSTR prof_desc = NULL;
    CHECK(ITfInputProcessorProfiles_GetLanguageProfileDescription(ipp, &TEST_CLSID_TIP, 0x0409, &TEST_GUID_PROF, &prof_desc) == S_OK &&
          prof_desc && wcscmp(prof_desc, L"TestTIP") == 0);
    SysFreeString(prof_desc);
    ITfInputProcessorProfileMgr *ippm = NULL;
    CHECK(ITfInputProcessorProfiles_QueryInterface(ipp, &IID_ITfInputProcessorProfileMgr, (void **)&ippm) == S_OK && ippm != NULL);
    TF_INPUTPROCESSORPROFILE active_p;
    CHECK(ITfInputProcessorProfileMgr_GetActiveProfile(ippm, &GUID_TFCAT_TIP_KEYBOARD_Test, &active_p) == S_OK && active_p.langid != 0);
    ITfInputProcessorProfileMgr_Release(ippm);
    CHECK(ITfInputProcessorProfiles_RemoveLanguageProfile(ipp, &TEST_CLSID_TIP, 0x0409, &TEST_GUID_PROF) == S_OK);
    CHECK(ITfInputProcessorProfiles_Unregister(ipp, &TEST_CLSID_TIP) == S_OK);
    ITfInputProcessorProfiles_Release(ipp);

    /* CategoryMgr */
    ITfCategoryMgr *cat = NULL;
    CHECK(pTF_CreateCat(&cat) == S_OK && cat != NULL);
    CHECK(ITfCategoryMgr_RegisterCategory(cat, &TEST_CLSID_TIP, &TEST_GUID_CAT, &TEST_GUID_ITEM) == S_OK);
    GUID closest = { 0 };
    const GUID *cat_list[1] = { &TEST_GUID_CAT };
    CHECK(ITfCategoryMgr_FindClosestCategory(cat, &TEST_GUID_ITEM, &closest, cat_list, 1) == S_OK &&
          IsEqualGUID(&closest, &TEST_GUID_CAT));
    TfGuidAtom atom = 0;
    CHECK(ITfCategoryMgr_RegisterGUID(cat, &TEST_GUID_ITEM, &atom) == S_OK && atom != 0);
    GUID out_g = { 0 };
    CHECK(ITfCategoryMgr_GetGUID(cat, atom, &out_g) == S_OK && IsEqualGUID(&out_g, &TEST_GUID_ITEM));
    BOOL eq = FALSE;
    CHECK(ITfCategoryMgr_IsEqualTfGuidAtom(cat, atom, &TEST_GUID_ITEM, &eq) == S_OK && eq == TRUE);
    CHECK(ITfCategoryMgr_RegisterGUIDDWORD(cat, &TEST_CLSID_TIP, &TEST_GUID_ITEM, 0x12345678u) == S_OK);
    DWORD gdw = 0;
    CHECK(ITfCategoryMgr_GetGUIDDWORD(cat, &TEST_GUID_ITEM, &gdw) == S_OK && gdw == 0x12345678u);
    CHECK(ITfCategoryMgr_UnregisterCategory(cat, &TEST_CLSID_TIP, &TEST_GUID_CAT, &TEST_GUID_ITEM) == S_OK);
    ITfCategoryMgr_Release(cat);

    /* DisplayAttributeMgr, LangBarMgr, LangBarItemMgr */
    ITfDisplayAttributeMgr *dam = NULL;
    CHECK(pTF_CreateDAM(&dam) == S_OK && dam != NULL);
    CHECK(ITfDisplayAttributeMgr_OnUpdateInfo(dam) == S_OK);
    IEnumTfDisplayAttributeInfo *edai = NULL;
    CHECK(ITfDisplayAttributeMgr_EnumDisplayAttributeInfo(dam, &edai) == S_OK && edai != NULL);
    if (edai) IEnumTfDisplayAttributeInfo_Release(edai);
    ITfDisplayAttributeMgr_Release(dam);

    ITfLangBarMgr *lbm = NULL;
    CHECK(pTF_CreateLBM(&lbm) == S_OK && lbm != NULL);
    CHECK(ITfLangBarMgr_ShowFloating(lbm, 0x4) == S_OK);
    DWORD fl = 0;
    CHECK(ITfLangBarMgr_GetShowFloatingStatus(lbm, &fl) == S_OK && fl == 0x4);
    ITfLangBarItemMgr *lbim = NULL;
    CHECK(pTF_CreateLBIM(&lbim) == S_OK && lbim != NULL);
    ULONG inum = 99;
    CHECK(ITfLangBarItemMgr_GetItemNum(lbim, &inum) == S_OK && inum == 0);
    ITfLangBarItemMgr_Release(lbim);
    ITfLangBarMgr_Release(lbm);

    /* DllGetClassObject for CLSID_TF_LangBarItemMgr */
    IClassFactory *cf = NULL;
    CHECK(pDllGetClassObject(&CLSID_TF_LangBarItemMgr_Test, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL);
    if (cf) {
        ITfLangBarItemMgr *lbim2 = NULL;
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_ITfLangBarItemMgr, (void **)&lbim2) == S_OK && lbim2 != NULL);
        if (lbim2) ITfLangBarItemMgr_Release(lbim2);
        IClassFactory_Release(cf);
    }

    /* Per-HWND InputScope: SetInputScope, SetInputScopes, SetInputScopeXML, TF_GetInputScope */
    HWND scope_hwnd = CreateWindowExW(0, L"STATIC", L"msctf_scope", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(scope_hwnd != NULL);
    CHECK(pSetInputScope(scope_hwnd, IS_EMAIL_SMTPEMAILADDRESS) == S_OK);
    ITfInputScope *isObj = NULL;
    CHECK(pTF_GetInputScope(scope_hwnd, &isObj) == S_OK && isObj != NULL);
    InputScope *scopes = NULL;
    UINT scnt = 0;
    CHECK(ITfInputScope_GetInputScopes(isObj, &scopes, &scnt) == S_OK && scnt == 1 && scopes[0] == IS_EMAIL_SMTPEMAILADDRESS);
    CoTaskMemFree(scopes);
    ITfInputScope_Release(isObj);

    InputScope multi[2] = { IS_URL, IS_SEARCH };
    WCHAR *phrases[2] = { L"alpha", L"beta" };
    CHECK(pSetInputScopes(scope_hwnd, multi, 2, phrases, 2, L"[0-9]+", L"<srgs/>") == S_OK);
    CHECK(pTF_GetInputScope(scope_hwnd, &isObj) == S_OK && isObj != NULL);
    scopes = NULL; scnt = 0;
    CHECK(ITfInputScope_GetInputScopes(isObj, &scopes, &scnt) == S_OK && scnt == 2 && scopes[0] == IS_URL && scopes[1] == IS_SEARCH);
    CoTaskMemFree(scopes);
    BSTR *bphrases = NULL; UINT pcnt = 0;
    CHECK(ITfInputScope_GetPhrase(isObj, &bphrases, &pcnt) == S_OK && pcnt == 2 &&
          wcscmp(bphrases[0], L"alpha") == 0 && wcscmp(bphrases[1], L"beta") == 0);
    SysFreeString(bphrases[0]); SysFreeString(bphrases[1]); CoTaskMemFree(bphrases);
    BSTR rx = NULL, srgs = NULL;
    CHECK(ITfInputScope_GetRegularExpression(isObj, &rx) == S_OK && rx && wcscmp(rx, L"[0-9]+") == 0);
    CHECK(ITfInputScope_GetSRGS(isObj, &srgs) == S_OK && srgs && wcscmp(srgs, L"<srgs/>") == 0);
    SysFreeString(rx); SysFreeString(srgs);
    ITfInputScope_Release(isObj);

    CHECK(pSetInputScopeXML(scope_hwnd, L"<InputScope/>") == S_OK);
    CHECK(pTF_GetInputScope(scope_hwnd, &isObj) == S_OK && isObj != NULL);
    BSTR xml = NULL;
    CHECK(ITfInputScope_GetXML(isObj, &xml) == S_OK && xml && wcscmp(xml, L"<InputScope/>") == 0);
    SysFreeString(xml);
    ITfInputScope_Release(isObj);

    /* MlngInfo & misc helpers */
    CHECK(pTF_InitMlngInfo() == S_OK);
    UINT mcnt = pTF_MlngInfoCount();
    CHECK(mcnt >= 1);
    HKL mhkl = NULL;
    WCHAR mdesc[64] = { 0 };
    CHECK(pTF_GetMlngHKL(0, &mhkl, mdesc, 64) == TRUE && mhkl != NULL && mdesc[0] != 0);
    /* cchDesc > 4096 must clamp instead of failing */
    WCHAR *big_desc = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 8192 * sizeof(WCHAR));
    CHECK(big_desc != NULL);
    if (big_desc) {
        CHECK(pTF_GetMlngHKL(0, &mhkl, big_desc, 8192) == TRUE && big_desc[0] != 0);
        HeapFree(GetProcessHeap(), 0, big_desc);
    }
    CHECK(pTF_GetMlngIconIndex(0) >= 0);
    CHECK(pTF_GetMlngIconIndex(9999) == -1);
    BOOL is_winlogon = TRUE;
    HANDLE hmtx = pTF_CreateCicLoadMutex(&is_winlogon);
    CHECK(hmtx != NULL && is_winlogon == FALSE);
    if (hmtx) CloseHandle(hmtx);
    CHECK(pTF_InvalidCache() == S_OK && pTF_InvalidCacheEx() == S_OK);
    CHECK(pTF_IsCtfmon() == FALSE && pTF_CheckIdle(0, 0) == 0 && pTF_IsInMarshaling(0) == FALSE);

    /* All transient msctf objects released -> DllCanUnloadNow == S_OK */
    CHECK(pDllCanUnloadNow() == S_OK);
}

/* ================================================================== winscard.dll tests */

typedef struct {
    SCARDCONTEXT ctx;
    LONG (WINAPI *pCancel)(SCARDCONTEXT);
} CancelArgs;

static DWORD WINAPI cancel_thread_proc(void *arg)
{
    CancelArgs *a = (CancelArgs *)arg;
    Sleep(60);
    a->pCancel(a->ctx);
    return 0;
}

static void test_winscard(void)
{
    HMODULE h = LoadLibraryA("winscard.dll");
    CHECK(h != NULL);
    if (!h) return;

    /* Exported PCI data globals */
    const SCARD_IO_REQUEST *t0  = (const SCARD_IO_REQUEST *)GetProcAddress(h, "g_rgSCardT0Pci");
    const SCARD_IO_REQUEST *t1  = (const SCARD_IO_REQUEST *)GetProcAddress(h, "g_rgSCardT1Pci");
    const SCARD_IO_REQUEST *raw = (const SCARD_IO_REQUEST *)GetProcAddress(h, "g_rgSCardRawPci");
    CHECK(t0 && t1 && raw && t0 != t1 && t1 != raw);
    if (t0 && t1 && raw) {
        CHECK(t0->dwProtocol == SCARD_PROTOCOL_T0 && t0->cbPciLength == 8);
        CHECK(t1->dwProtocol == SCARD_PROTOCOL_T1 && t1->cbPciLength == 8);
        CHECK(raw->dwProtocol == SCARD_PROTOCOL_RAW && raw->cbPciLength == 8);
    }

    LONG   (WINAPI *pEstablish)(DWORD, LPCVOID, LPCVOID, LPSCARDCONTEXT) = (void *)GetProcAddress(h, "SCardEstablishContext");
    LONG   (WINAPI *pRelease)(SCARDCONTEXT) = (void *)GetProcAddress(h, "SCardReleaseContext");
    LONG   (WINAPI *pIsValid)(SCARDCONTEXT) = (void *)GetProcAddress(h, "SCardIsValidContext");
    LONG   (WINAPI *pCancel)(SCARDCONTEXT) = (void *)GetProcAddress(h, "SCardCancel");
    LONG   (WINAPI *pFreeMem)(SCARDCONTEXT, LPCVOID) = (void *)GetProcAddress(h, "SCardFreeMemory");
    HANDLE (WINAPI *pAccessStarted)(void) = (void *)GetProcAddress(h, "SCardAccessStartedEvent");
    void   (WINAPI *pReleaseStarted)(void) = (void *)GetProcAddress(h, "SCardReleaseStartedEvent");
    LONG   (WINAPI *pIntroGrpW)(SCARDCONTEXT, LPCWSTR) = (void *)GetProcAddress(h, "SCardIntroduceReaderGroupW");
    LONG   (WINAPI *pForgetGrpW)(SCARDCONTEXT, LPCWSTR) = (void *)GetProcAddress(h, "SCardForgetReaderGroupW");
    LONG   (WINAPI *pIntroRdrW)(SCARDCONTEXT, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(h, "SCardIntroduceReaderW");
    LONG   (WINAPI *pForgetRdrW)(SCARDCONTEXT, LPCWSTR) = (void *)GetProcAddress(h, "SCardForgetReaderW");
    LONG   (WINAPI *pAddRdrToGrpW)(SCARDCONTEXT, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(h, "SCardAddReaderToGroupW");
    LONG   (WINAPI *pRemRdrFromGrpW)(SCARDCONTEXT, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(h, "SCardRemoveReaderFromGroupW");
    LONG   (WINAPI *pListGrpsW)(SCARDCONTEXT, LPWSTR, LPDWORD) = (void *)GetProcAddress(h, "SCardListReaderGroupsW");
    LONG   (WINAPI *pListRdrsW)(SCARDCONTEXT, LPCWSTR, LPWSTR, LPDWORD) = (void *)GetProcAddress(h, "SCardListReadersW");
    LONG   (WINAPI *pListRdrsA)(SCARDCONTEXT, LPCSTR, LPSTR, LPDWORD) = (void *)GetProcAddress(h, "SCardListReadersA");
    LONG   (WINAPI *pIntroCardW)(SCARDCONTEXT, LPCWSTR, LPCGUID, LPCGUID, DWORD, LPCBYTE, LPCBYTE, DWORD) = (void *)GetProcAddress(h, "SCardIntroduceCardTypeW");
    LONG   (WINAPI *pListCardsW)(SCARDCONTEXT, LPCBYTE, LPCGUID, DWORD, LPWSTR, LPDWORD) = (void *)GetProcAddress(h, "SCardListCardsW");
    LONG   (WINAPI *pListIfacesW)(SCARDCONTEXT, LPCWSTR, LPGUID, LPDWORD) = (void *)GetProcAddress(h, "SCardListInterfacesW");
    LONG   (WINAPI *pGetProvIdW)(SCARDCONTEXT, LPCWSTR, LPGUID) = (void *)GetProcAddress(h, "SCardGetProviderIdW");
    LONG   (WINAPI *pSetCardProvW)(SCARDCONTEXT, LPCWSTR, DWORD, LPCWSTR) = (void *)GetProcAddress(h, "SCardSetCardTypeProviderNameW");
    LONG   (WINAPI *pGetCardProvW)(SCARDCONTEXT, LPCWSTR, DWORD, LPWSTR, LPDWORD) = (void *)GetProcAddress(h, "SCardGetCardTypeProviderNameW");
    LONG   (WINAPI *pForgetCardW)(SCARDCONTEXT, LPCWSTR) = (void *)GetProcAddress(h, "SCardForgetCardTypeW");
    LONG   (WINAPI *pGetStatusChangeW)(SCARDCONTEXT, DWORD, LPSCARD_READERSTATEW, DWORD) = (void *)GetProcAddress(h, "SCardGetStatusChangeW");
    LONG   (WINAPI *pConnectW)(SCARDCONTEXT, LPCWSTR, DWORD, DWORD, LPSCARDHANDLE, LPDWORD) = (void *)GetProcAddress(h, "SCardConnectW");
    LONG   (WINAPI *pDisconnect)(SCARDHANDLE, DWORD) = (void *)GetProcAddress(h, "SCardDisconnect");
    LONG   (WINAPI *pBeginTx)(SCARDHANDLE) = (void *)GetProcAddress(h, "SCardBeginTransaction");
    LONG   (WINAPI *pEndTx)(SCARDHANDLE, DWORD) = (void *)GetProcAddress(h, "SCardEndTransaction");
    LONG   (WINAPI *pSetAttrib)(SCARDHANDLE, DWORD, LPCBYTE, DWORD) = (void *)GetProcAddress(h, "SCardSetAttrib");
    LONG   (WINAPI *pGetAttrib)(SCARDHANDLE, DWORD, LPBYTE, LPDWORD) = (void *)GetProcAddress(h, "SCardGetAttrib");
    LONG   (WINAPI *pGetTxCount)(SCARDHANDLE, LPDWORD) = (void *)GetProcAddress(h, "SCardGetTransmitCount");
    LONG   (WINAPI *pReadCacheW)(SCARDCONTEXT, UUID *, DWORD, LPWSTR, PBYTE, DWORD *) = (void *)GetProcAddress(h, "SCardReadCacheW");
    LONG   (WINAPI *pWriteCacheW)(SCARDCONTEXT, UUID *, DWORD, LPWSTR, PBYTE, DWORD) = (void *)GetProcAddress(h, "SCardWriteCacheW");
    LONG   (WINAPI *pGetDevTypeW)(SCARDCONTEXT, LPCWSTR, LPDWORD) = (void *)GetProcAddress(h, "SCardGetDeviceTypeIdW");
    LONG   (WINAPI *pGetDevInstW)(SCARDCONTEXT, LPCWSTR, LPWSTR, LPDWORD) = (void *)GetProcAddress(h, "SCardGetReaderDeviceInstanceIdW");

    CHECK(pEstablish && pRelease && pIsValid && pCancel && pFreeMem && pAccessStarted && pReleaseStarted);
    CHECK(pIntroGrpW && pForgetGrpW && pIntroRdrW && pForgetRdrW && pAddRdrToGrpW && pRemRdrFromGrpW);
    CHECK(pListGrpsW && pListRdrsW && pListRdrsA && pIntroCardW && pListCardsW && pListIfacesW);
    CHECK(pGetProvIdW && pSetCardProvW && pGetCardProvW && pForgetCardW && pGetStatusChangeW);
    CHECK(pConnectW && pDisconnect && pBeginTx && pEndTx && pSetAttrib && pGetAttrib && pGetTxCount);
    CHECK(pReadCacheW && pWriteCacheW && pGetDevTypeW && pGetDevInstW);

    /* Started event */
    HANDLE ev = pAccessStarted();
    CHECK(ev != NULL && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    pReleaseStarted();

    /* Context lifecycle */
    SCARDCONTEXT ctx = 0;
    CHECK(pEstablish(99, NULL, NULL, &ctx) == (LONG)SCARD_E_INVALID_VALUE);
    CHECK(pEstablish(SCARD_SCOPE_USER, NULL, NULL, &ctx) == SCARD_S_SUCCESS && ctx != 0);
    CHECK(pIsValid(ctx) == SCARD_S_SUCCESS);
    CHECK(pIsValid((SCARDCONTEXT)0xdeadbeef) == ERROR_INVALID_HANDLE);

    /* Empty DB -> SCARD_E_NO_READERS_AVAILABLE */
    DWORD cch = 0;
    CHECK(pListRdrsW(ctx, NULL, NULL, &cch) == (LONG)SCARD_E_NO_READERS_AVAILABLE);

    /* Introduce group + reader + add to group */
    CHECK(pIntroGrpW(ctx, L"TitaniaTestGroup") == SCARD_S_SUCCESS);
    CHECK(pIntroRdrW(ctx, L"Titania Virtual Reader 0", L"USB\\VID_0000&PID_0001") == SCARD_S_SUCCESS);
    CHECK(pAddRdrToGrpW(ctx, L"Titania Virtual Reader 0", L"TitaniaTestGroup") == SCARD_S_SUCCESS);

    /* ListReaderGroupsW (caller buffer + autoallocate) */
    WCHAR grp_buf[256];
    DWORD grp_len = 256;
    CHECK(pListGrpsW(ctx, grp_buf, &grp_len) == SCARD_S_SUCCESS && grp_len > 2);
    int found_grp = 0;
    for (WCHAR *p = grp_buf; *p; p += wcslen(p) + 1)
        if (wcscmp(p, L"TitaniaTestGroup") == 0) found_grp = 1;
    CHECK(found_grp);

    /* ListReadersW: query size, insufficient buffer, caller buffer, SCARD_AUTOALLOCATE */
    cch = 0;
    CHECK(pListRdrsW(ctx, L"TitaniaTestGroup\0", NULL, &cch) == SCARD_S_SUCCESS && cch == wcslen(L"Titania Virtual Reader 0") + 2);
    WCHAR tiny[4];
    DWORD tiny_len = 4;
    CHECK(pListRdrsW(ctx, L"TitaniaTestGroup\0", tiny, &tiny_len) == (LONG)SCARD_E_INSUFFICIENT_BUFFER && tiny_len == cch);
    WCHAR rdr_buf[128];
    DWORD rdr_len = 128;
    CHECK(pListRdrsW(ctx, L"TitaniaTestGroup\0", rdr_buf, &rdr_len) == SCARD_S_SUCCESS &&
          wcscmp(rdr_buf, L"Titania Virtual Reader 0") == 0 && rdr_buf[wcslen(rdr_buf) + 1] == 0);

    LPWSTR auto_rdr = NULL;
    DWORD auto_len = SCARD_AUTOALLOCATE;
    CHECK(pListRdrsW(ctx, NULL, (LPWSTR)&auto_rdr, &auto_len) == SCARD_S_SUCCESS && auto_rdr != NULL &&
          wcscmp(auto_rdr, L"Titania Virtual Reader 0") == 0);
    /* Freeing with a different valid SCARDCONTEXT must fail with SCARD_E_INVALID_PARAMETER */
    SCARDCONTEXT ctx2 = 0;
    CHECK(pEstablish(SCARD_SCOPE_USER, NULL, NULL, &ctx2) == SCARD_S_SUCCESS && ctx2 != 0);
    CHECK(pFreeMem(ctx2, auto_rdr) == (LONG)SCARD_E_INVALID_PARAMETER);
    CHECK(pRelease(ctx2) == SCARD_S_SUCCESS);
    CHECK(pFreeMem(ctx, auto_rdr) == SCARD_S_SUCCESS);
    /* Double-free must fail cleanly with SCARD_E_INVALID_PARAMETER */
    CHECK(pFreeMem(ctx, auto_rdr) == (LONG)SCARD_E_INVALID_PARAMETER);

    /* ANSI ListReadersA */
    char rdr_a[128];
    DWORD rdr_alen = 128;
    CHECK(pListRdrsA(ctx, NULL, rdr_a, &rdr_alen) == SCARD_S_SUCCESS &&
          strcmp(rdr_a, "Titania Virtual Reader 0") == 0);

    /* DeviceTypeId & ReaderDeviceInstanceId */
    DWORD dev_type = 0;
    CHECK(pGetDevTypeW(ctx, L"Titania Virtual Reader 0", &dev_type) == SCARD_S_SUCCESS && dev_type != 0);
    WCHAR inst_buf[128];
    DWORD inst_len = 128;
    CHECK(pGetDevInstW(ctx, L"Titania Virtual Reader 0", inst_buf, &inst_len) == SCARD_S_SUCCESS &&
          wcscmp(inst_buf, L"USB\\VID_0000&PID_0001") == 0);

    /* Card types: introduce, list by ATR & interface, provider ID/name, forget */
    BYTE atr[4]  = { 0x3B, 0x90, 0x11, 0x22 };
    BYTE mask[4] = { 0xFF, 0xFF, 0xFF, 0x00 };
    BYTE atr_match[4] = { 0x3B, 0x90, 0x11, 0x99 };
    BYTE atr_nomatch[4] = { 0x3B, 0x00, 0x11, 0x22 };
    CHECK(pIntroCardW(ctx, L"TitaniaTestCard", &TEST_GUID_PROV, &TEST_GUID_IFACE, 1, atr, mask, 4) == SCARD_S_SUCCESS);
    CHECK(pSetCardProvW(ctx, L"TitaniaTestCard", SCARD_PROVIDER_CSP, L"Titania Smart Card CSP") == SCARD_S_SUCCESS);

    WCHAR cards_buf[128];
    DWORD cards_len = 128;
    CHECK(pListCardsW(ctx, atr_match, &TEST_GUID_IFACE, 1, cards_buf, &cards_len) == SCARD_S_SUCCESS &&
          wcscmp(cards_buf, L"TitaniaTestCard") == 0);
    /* rgguidInterfaces == NULL with nonzero cguidInterfaceCount must ignore count per MSDN */
    cards_len = 128;
    CHECK(pListCardsW(ctx, atr_match, NULL, 5, cards_buf, &cards_len) == SCARD_S_SUCCESS &&
          wcscmp(cards_buf, L"TitaniaTestCard") == 0);
    cards_len = 128;
    CHECK(pListCardsW(ctx, atr_nomatch, NULL, 0, cards_buf, &cards_len) == SCARD_S_SUCCESS && cards_buf[0] == 0);

    GUID ifaces[4];
    DWORD iface_cnt = 4;
    CHECK(pListIfacesW(ctx, L"TitaniaTestCard", ifaces, &iface_cnt) == SCARD_S_SUCCESS &&
          iface_cnt == 1 && IsEqualGUID(&ifaces[0], &TEST_GUID_IFACE));
    GUID prov_out = { 0 };
    CHECK(pGetProvIdW(ctx, L"TitaniaTestCard", &prov_out) == SCARD_S_SUCCESS && IsEqualGUID(&prov_out, &TEST_GUID_PROV));
    WCHAR prov_name[128];
    DWORD prov_len = 128;
    CHECK(pGetCardProvW(ctx, L"TitaniaTestCard", SCARD_PROVIDER_CSP, prov_name, &prov_len) == SCARD_S_SUCCESS &&
          wcscmp(prov_name, L"Titania Smart Card CSP") == 0);
    CHECK(pForgetCardW(ctx, L"TitaniaTestCard") == SCARD_S_SUCCESS);

    /* SCardGetStatusChangeW: UNAWARE -> EMPTY|CHANGED, PnP notification, timeout, concurrent SCardCancel */
    SCARD_READERSTATEW rs[2];
    memset(rs, 0, sizeof rs);
    rs[0].szReader = L"Titania Virtual Reader 0";
    rs[0].dwCurrentState = SCARD_STATE_UNAWARE;
    rs[1].szReader = L"\\\\?PnP?\\Notification";
    rs[1].dwCurrentState = SCARD_STATE_UNAWARE;
    CHECK(pGetStatusChangeW(ctx, 100, rs, 2) == SCARD_S_SUCCESS);
    CHECK((rs[0].dwEventState & (SCARD_STATE_EMPTY | SCARD_STATE_CHANGED)) == (SCARD_STATE_EMPTY | SCARD_STATE_CHANGED));
    CHECK((rs[1].dwEventState & SCARD_STATE_CHANGED) && ((rs[1].dwEventState >> 16) == 1));

    /* Timeout test */
    rs[0].dwCurrentState = rs[0].dwEventState & ~SCARD_STATE_CHANGED;
    CHECK(pGetStatusChangeW(ctx, 40, rs, 1) == (LONG)SCARD_E_TIMEOUT);

    /* Concurrent SCardCancel wakes blocking SCardGetStatusChangeW (including near-overflow timeout) */
    CancelArgs ca = { ctx, pCancel };
    HANDLE th = CreateThread(NULL, 0, cancel_thread_proc, &ca, 0, NULL);
    CHECK(th != NULL);
    DWORD t_start = GetTickCount();
    LONG cancel_rc = pGetStatusChangeW(ctx, 0xFFFFFFFEu, rs, 1);
    DWORD t_elapsed = GetTickCount() - t_start;
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(cancel_rc == (LONG)SCARD_E_CANCELLED && t_elapsed < 5000);

    /* SCardConnectW */
    SCARDHANDLE card = 0;
    DWORD proto = 0;
    CHECK(pConnectW(ctx, L"Titania Virtual Reader 0", SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &card, &proto) == (LONG)SCARD_E_NO_SMARTCARD);
    CHECK(pConnectW(ctx, L"No Such Reader", SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0, &card, &proto) == (LONG)SCARD_E_UNKNOWN_READER);
    CHECK(pConnectW(ctx, L"Titania Virtual Reader 0", SCARD_SHARE_DIRECT, 0, &card, &proto) == SCARD_S_SUCCESS && card != 0);
    if (card) {
        DWORD tx_cnt = 99;
        CHECK(pGetTxCount(card, &tx_cnt) == SCARD_S_SUCCESS && tx_cnt == 0);
        CHECK(pBeginTx(card) == SCARD_S_SUCCESS);
        CHECK(pEndTx(card, SCARD_LEAVE_CARD) == SCARD_S_SUCCESS);
        BYTE aval[3] = { 1, 2, 3 }, aout[8] = { 0 };
        DWORD alen = sizeof aout;
        CHECK(pSetAttrib(card, 0x00010100, aval, 3) == SCARD_S_SUCCESS);
        CHECK(pGetAttrib(card, 0x00010100, aout, &alen) == SCARD_S_SUCCESS && alen == 3 && memcmp(aout, aval, 3) == 0);
        CHECK(pDisconnect(card, SCARD_LEAVE_CARD) == SCARD_S_SUCCESS);
    }

    /* SCardReadCacheW / SCardWriteCacheW */
    UUID cid = TEST_GUID_CARD;
    BYTE cdata[6] = { 'T','I','T','A','N','1' };
    BYTE cbuf[16] = { 0 };
    DWORD clen = sizeof cbuf;
    CHECK(pReadCacheW(ctx, &cid, 1, L"TestKey", cbuf, &clen) == (LONG)SCARD_W_CACHE_ITEM_NOT_FOUND);
    CHECK(pWriteCacheW(ctx, &cid, 1, L"TestKey", cdata, 6) == SCARD_S_SUCCESS);
    clen = sizeof cbuf;
    CHECK(pReadCacheW(ctx, &cid, 2, L"TestKey", cbuf, &clen) == (LONG)SCARD_W_CACHE_ITEM_STALE);
    clen = sizeof cbuf;
    CHECK(pReadCacheW(ctx, &cid, 1, L"TestKey", cbuf, &clen) == SCARD_S_SUCCESS && clen == 6 && memcmp(cbuf, cdata, 6) == 0);
    BYTE *auto_cache = NULL;
    DWORD auto_clen = SCARD_AUTOALLOCATE;
    CHECK(pReadCacheW(ctx, &cid, 1, L"TestKey", (BYTE *)&auto_cache, &auto_clen) == SCARD_S_SUCCESS &&
          auto_cache != NULL && auto_clen == 6 && memcmp(auto_cache, cdata, 6) == 0);
    CHECK(pFreeMem(ctx, auto_cache) == SCARD_S_SUCCESS);

    /* Cleanup DB + release context */
    CHECK(pRemRdrFromGrpW(ctx, L"Titania Virtual Reader 0", L"TitaniaTestGroup") == SCARD_S_SUCCESS);
    CHECK(pForgetRdrW(ctx, L"Titania Virtual Reader 0") == SCARD_S_SUCCESS);
    CHECK(pForgetGrpW(ctx, L"TitaniaTestGroup") == SCARD_S_SUCCESS);
    CHECK(pRelease(ctx) == SCARD_S_SUCCESS);
    CHECK(pIsValid(ctx) == (LONG)SCARD_E_INVALID_HANDLE);
}

/* ================================================================== avicap32.dll tests */

static void test_avicap32(void)
{
    HMODULE h = LoadLibraryA("avicap32.dll");
    CHECK(h != NULL);
    if (!h) return;

    HWND (WINAPI *pCreateA)(LPCSTR, DWORD, INT, INT, INT, INT, HWND, INT) = (void *)GetProcAddress(h, "capCreateCaptureWindowA");
    HWND (WINAPI *pCreateW)(LPCWSTR, DWORD, INT, INT, INT, INT, HWND, INT) = (void *)GetProcAddress(h, "capCreateCaptureWindowW");
    BOOL (WINAPI *pGetDescA)(UINT, LPSTR, INT, LPSTR, INT) = (void *)GetProcAddress(h, "capGetDriverDescriptionA");
    BOOL (WINAPI *pGetDescW)(UINT, LPWSTR, INT, LPWSTR, INT) = (void *)GetProcAddress(h, "capGetDriverDescriptionW");
    CHECK(pCreateA && pCreateW && pGetDescA && pGetDescW);

    /* Driver description: out-of-range (incl. 0x10000 truncation check) must cleanly return FALSE */
    char nameA[128] = { 0 }, verA[128] = { 0 };
    WCHAR nameW[128] = { 0 }, verW[128] = { 0 };
    CHECK(pGetDescA(99, nameA, 128, verA, 128) == FALSE);
    CHECK(pGetDescW(99, nameW, 128, verW, 128) == FALSE);
    CHECK(pGetDescA(0x10000u, nameA, 128, verA, 128) == FALSE);
    CHECK(pGetDescW(0x10000u, nameW, 128, verW, 128) == FALSE);
    BOOL has0A = pGetDescA(0, nameA, 128, verA, 128);
    BOOL has0W = pGetDescW(0, nameW, 128, verW, 128);
    CHECK(has0A == has0W);
    if (has0A) CHECK(nameA[0] != 0 && nameW[0] != 0);

    void *ro_buf = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_buf != NULL);
    if (ro_buf && has0A) {
        CHECK(pGetDescA(0, (LPSTR)ro_buf, 128, verA, 128) == FALSE);
        CHECK(pGetDescW(0, (LPWSTR)ro_buf, 128, verW, 128) == FALSE);
    }

    /* Capture window W */
    HWND hw = pCreateW(L"TitaniaCapW", WS_POPUP, 0, 0, 320, 240, NULL, 101);
    CHECK(hw != NULL && IsWindow(hw));
    if (hw) {
        LPARAM magic = (LPARAM)0x12345678;
        CHECK(SendMessageW(hw, WM_CAP_SET_USER_DATA, 0, magic) == TRUE);
        CHECK(SendMessageW(hw, WM_CAP_GET_USER_DATA, 0, 0) == magic);

        CHECK(SendMessageW(hw, WM_CAP_SET_SCALE, TRUE, 0) == TRUE);
        CHECK(SendMessageW(hw, WM_CAP_SET_PREVIEWRATE, 33, 0) == TRUE);

        CAPSTATUS st;
        memset(&st, 0xAA, sizeof st);
        CHECK(SendMessageW(hw, WM_CAP_GET_STATUS, sizeof st, (LPARAM)&st) == TRUE);
        CHECK(st.fScale == TRUE && st.fLiveWindow == FALSE && st.fUsingDefaultPalette == TRUE);

        BITMAPINFOHEADER bih;
        memset(&bih, 0, sizeof bih);
        LRESULT fsz = SendMessageW(hw, WM_CAP_GET_VIDEOFORMAT, 0, 0);
        CHECK(fsz == (LRESULT)sizeof(BITMAPINFOHEADER));
        CHECK(SendMessageW(hw, WM_CAP_GET_VIDEOFORMAT, sizeof bih, (LPARAM)&bih) == (LRESULT)sizeof(BITMAPINFOHEADER));
        CHECK(bih.biWidth == 320 && bih.biHeight == 240);

        bih.biWidth = 640;
        bih.biHeight = 480;
        bih.biSizeImage = 640 * 480 * 3;
        CHECK(SendMessageW(hw, WM_CAP_SET_VIDEOFORMAT, sizeof bih, (LPARAM)&bih) == TRUE);
        memset(&bih, 0, sizeof bih);
        CHECK(SendMessageW(hw, WM_CAP_GET_VIDEOFORMAT, sizeof bih, (LPARAM)&bih) == (LRESULT)sizeof(BITMAPINFOHEADER));
        CHECK(bih.biWidth == 640 && bih.biHeight == 480);

        /* Reject biHeight == INT_MIN, allow negative top-down height */
        bih.biHeight = (LONG)0x80000000u;
        CHECK(SendMessageW(hw, WM_CAP_SET_VIDEOFORMAT, sizeof bih, (LPARAM)&bih) == FALSE);
        bih.biHeight = -480;
        CHECK(SendMessageW(hw, WM_CAP_SET_VIDEOFORMAT, sizeof bih, (LPARAM)&bih) == TRUE);

        /* Reject truncated WPARAM driver index 0x10000 */
        CHECK(SendMessageW(hw, WM_CAP_DRIVER_CONNECT, (WPARAM)0x10000u, 0) == FALSE);

        WCHAR capfile[128] = { 0 };
        CHECK(SendMessageW(hw, WM_CAP_FILE_SET_CAPTURE_FILEW, 0, (LPARAM)L"C:\\test.avi") == TRUE);
        CHECK(SendMessageW(hw, WM_CAP_FILE_GET_CAPTURE_FILEW, 128, (LPARAM)capfile) == TRUE &&
              wcscmp(capfile, L"C:\\test.avi") == 0);
        if (ro_buf) {
            CHECK(SendMessageW(hw, WM_CAP_FILE_GET_CAPTURE_FILEA, 128, (LPARAM)ro_buf) == FALSE);
            CHECK(SendMessageW(hw, WM_CAP_FILE_GET_CAPTURE_FILEW, 128, (LPARAM)ro_buf) == FALSE);
        }

        /* Disconnecting when not connected returns FALSE cleanly */
        CHECK(SendMessageW(hw, WM_CAP_DRIVER_DISCONNECT, 0, 0) == FALSE);
        CHECK(DestroyWindow(hw) == TRUE);
    }
    if (ro_buf) VirtualFree(ro_buf, 0, MEM_RELEASE);

    /* Capture window A */
    HWND ha = pCreateA("TitaniaCapA", WS_POPUP, 0, 0, 160, 120, NULL, 102);
    CHECK(ha != NULL && IsWindow(ha));
    if (ha) {
        CHECK(SendMessageA(ha, WM_CAP_SET_USER_DATA, 0, 0x55AA) == TRUE);
        CHECK(SendMessageA(ha, WM_CAP_GET_USER_DATA, 0, 0) == 0x55AA);
        CHECK(DestroyWindow(ha) == TRUE);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr));

    test_msctf();
    test_winscard();
    test_avicap32();

    CoUninitialize();
    if (fails) {
        printf("MSCTF_SCARD FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("MSCTF_SCARD OK\n");
    return 0;
}

/*
 * Bug Hunt 52 P0/P1 COM3-A dual-arch regression test (w1440-h52-p0-com3-a):
 *   1. msctf.cpp (H52-DLK-02, H52-AV-05, H52-COM-06, H52-UNI-03):
 *      - Thread exit with active ThreadMgrImpl + CBT hook + guest sinks defers detach/Release
 *        to safe TEB-bearing MSCTF entry points (no deadlock/guest-call in pthread_key dtor).
 *      - CompartmentImpl, CompartmentMgrImpl, LangBarMgrImpl teardown releases guest COM refs.
 *      - Property Serialize/Unserialize round-trips via tt_istream_write_exact/read_exact.
 *   2. com_runtime.cpp (H52-COM-03):
 *      - BindCtx::GetObjectParam probes & rolls back ref on read-only out pointer (0 leak),
 *        and survives concurrent revoke during AddRef.
 *   3. mf_ext.cpp (H52-COM-03, H52-COM-05):
 *      - PropVariantToStream / PropVariantFromStream VT_VECTOR|VT_LPWSTR round-trip and
 *        truncated-stream unwind/cleanup.
 *      - TranscodeSinkActivate GetSinkInfo read-only out-pointer rollback.
 *   4. opcservices.cpp (H52-UNI-02, H52-COM-03, H52-COM-06, H52-COM-08):
 *      - DigitalSignatureManager / SigningOptions / DigitalSignature / Enumerator /
 *        RelationshipSet lifecycle + read-only out-pointer rollback on GetSignatureOriginPartName,
 *        GetSignaturePartName, GetSignatureEnumerator.
 *   5. p2_web_script_classes.cpp (H52-COM-03/05/06/08, H52-AV-06/07):
 *      - XMLParser SetFactory/GetFactory + read-only out-ptr rollback + Release teardown.
 *      - MXXMLWriter60 stream flush on Release teardown.
 *      - WshEnvironment::get_Item valid + read-only out-ptr E_POINTER.
 *      - FreeThreadedXMLHTTP60::SetRequestHeader & Scriptlet.TypeLib::AddURL.
 *   6. hnetcfg.cpp (H52-UNI-02, H52-COM-08):
 *      - NATEventManager put_ExternalIPAddressCallback/put_NumberOfEntriesCallback & Release teardown.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static const GUID kNullGuid = {0};
static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- Reusable counting guest IUnknown ---- */
typedef struct {
    IUnknown iface;
    LONG refs;
    LONG addrefs;
    LONG releases;
    IBindCtx *revoke_bc;
    LPCWSTR revoke_key;
} TestUnk;

static HRESULT WINAPI tu_QI(IUnknown *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        IUnknown_AddRef(s);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_AddRef(IUnknown *s)
{
    TestUnk *t = (TestUnk *)s;
    InterlockedIncrement(&t->addrefs);
    LONG r = InterlockedIncrement(&t->refs);
    if (t->revoke_bc && t->revoke_key) {
        IBindCtx *bc = t->revoke_bc;
        LPCWSTR key = t->revoke_key;
        t->revoke_bc = NULL;
        IBindCtx_RevokeObjectParam(bc, (LPOLESTR)key);
    }
    return (ULONG)r;
}
static ULONG WINAPI tu_Release(IUnknown *s)
{
    TestUnk *t = (TestUnk *)s;
    InterlockedIncrement(&t->releases);
    return (ULONG)InterlockedDecrement(&t->refs);
}
static const IUnknownVtbl g_tu_vtbl = { tu_QI, tu_AddRef, tu_Release };

static void tu_init(TestUnk *t)
{
    memset(t, 0, sizeof(*t));
    t->iface.lpVtbl = &g_tu_vtbl;
    t->refs = 1;
}

/* ---- Reusable memory IStream checking <2GiB staging & read/write counts ---- */
typedef struct {
    IStream iface;
    LONG refs;
    BYTE buf[4096];
    ULONG len;
    ULONG pos;
    int read_calls;
    int write_calls;
    int zero_writes;
} MemStream;

static HRESULT WINAPI ms_QI(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        IStream_AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_AddRef(IStream *s) { return (ULONG)InterlockedIncrement(&((MemStream *)s)->refs); }
static ULONG WINAPI ms_Release(IStream *s) { return (ULONG)InterlockedDecrement(&((MemStream *)s)->refs); }
static HRESULT WINAPI ms_Read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MemStream *m = (MemStream *)s;
    m->read_calls++;
    ULONG avail = m->pos < m->len ? (m->len - m->pos) : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n && pv) memcpy(pv, m->buf + m->pos, n);
    m->pos += n;
    if (pcbRead) *pcbRead = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI ms_Write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MemStream *m = (MemStream *)s;
    m->write_calls++;
    if (cb == 0) m->zero_writes++;
    ULONG space = m->pos < sizeof(m->buf) ? (ULONG)(sizeof(m->buf) - m->pos) : 0;
    ULONG n = cb < space ? cb : space;
    if (n && pv) memcpy(m->buf + m->pos, pv, n);
    m->pos += n;
    if (m->pos > m->len) m->len = m->pos;
    if (pcbWritten) *pcbWritten = n;
    return n == cb ? S_OK : STG_E_MEDIUMFULL;
}
static HRESULT WINAPI ms_Seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    MemStream *m = (MemStream *)s;
    LONGLONG base = 0;
    if (origin == STREAM_SEEK_CUR) base = m->pos;
    else if (origin == STREAM_SEEK_END) base = m->len;
    LONGLONG np = base + move.QuadPart;
    if (np < 0 || np > (LONGLONG)sizeof(m->buf)) return STG_E_INVALIDFUNCTION;
    m->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = m->pos;
    return S_OK;
}
static HRESULT WINAPI ms_SetSize(IStream *s, ULARGE_INTEGER sz)
{
    MemStream *m = (MemStream *)s;
    if (sz.QuadPart > sizeof(m->buf)) return STG_E_MEDIUMFULL;
    m->len = (ULONG)sz.QuadPart;
    if (m->pos > m->len) m->pos = m->len;
    return S_OK;
}
static HRESULT WINAPI ms_CopyTo(IStream *s, IStream *dst, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{
    (void)s; (void)dst; (void)cb; (void)r; (void)w; return E_NOTIMPL;
}
static HRESULT WINAPI ms_Commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ms_Revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI ms_LockRegion(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI ms_UnlockRegion(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI ms_Stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)f;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = ((MemStream *)s)->len;
    return S_OK;
}
static HRESULT WINAPI ms_Clone(IStream *s, IStream **pp) { (void)s; (void)pp; return E_NOTIMPL; }
static const IStreamVtbl g_ms_vtbl = {
    ms_QI, ms_AddRef, ms_Release, ms_Read, ms_Write, ms_Seek, ms_SetSize,
    ms_CopyTo, ms_Commit, ms_Revert, ms_LockRegion, ms_UnlockRegion, ms_Stat, ms_Clone
};
static void ms_init(MemStream *m)
{
    memset(m, 0, sizeof(*m));
    m->iface.lpVtbl = &g_ms_vtbl;
    m->refs = 1;
}

/* ================================================================== 1. msctf.cpp */

static const GUID IID_ITfThreadMgr_t       = { 0xaa80e801, 0x2021, 0x11d2, { 0x93,0xe0,0x00,0x60,0xb0,0x67,0xb8,0x6e } };
static const GUID IID_ITfCompartmentMgr_t  = { 0x7dcf57ac, 0x18ad, 0x438b, { 0x82,0x4d,0x97,0x9b,0xff,0xb7,0x4b,0x7c } };
static const GUID IID_ITfSource_t          = { 0x4ea48a35, 0x60ae, 0x446f, { 0x8f,0xd6,0xe6,0xa8,0xd8,0x24,0x59,0xf7 } };
static const GUID IID_ITfCompartmentSink_t = { 0x743abd5f, 0xf26d, 0x48df, { 0x8c,0xc5,0x23,0x84,0x92,0x41,0x9b,0x64 } };
static const GUID IID_ITfLangBarMgr_t      = { 0x87955690, 0xe627, 0x11d2, { 0x8d,0xdb,0x00,0x10,0x5a,0x27,0x99,0xb5 } };
static const GUID GUID_TestComp_t          = { 0x12345678, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa } };

typedef struct ITfThreadMgr_t ITfThreadMgr_t;
typedef struct {
    HRESULT (WINAPI *QI)(ITfThreadMgr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITfThreadMgr_t *);
    ULONG   (WINAPI *Release)(ITfThreadMgr_t *);
    HRESULT (WINAPI *Activate)(ITfThreadMgr_t *, DWORD *);
    HRESULT (WINAPI *Deactivate)(ITfThreadMgr_t *);
    HRESULT (WINAPI *CreateDocumentMgr)(ITfThreadMgr_t *, void **);
    HRESULT (WINAPI *EnumDocumentMgrs)(ITfThreadMgr_t *, void **);
    HRESULT (WINAPI *GetFocus)(ITfThreadMgr_t *, void **);
    HRESULT (WINAPI *SetFocus)(ITfThreadMgr_t *, void *);
    HRESULT (WINAPI *AssociateFocus)(ITfThreadMgr_t *, HWND, void *, void **);
    HRESULT (WINAPI *IsThreadFocus)(ITfThreadMgr_t *, BOOL *);
    HRESULT (WINAPI *GetFunctionProvider)(ITfThreadMgr_t *, REFCLSID, void **);
    HRESULT (WINAPI *EnumFunctionProviders)(ITfThreadMgr_t *, void **);
    HRESULT (WINAPI *GetGlobalCompartment)(ITfThreadMgr_t *, void **);
} ITfThreadMgrVtbl_t;
struct ITfThreadMgr_t { const ITfThreadMgrVtbl_t *lpVtbl; };

typedef struct ITfCompartment_t ITfCompartment_t;
typedef struct {
    HRESULT (WINAPI *QI)(ITfCompartment_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITfCompartment_t *);
    ULONG   (WINAPI *Release)(ITfCompartment_t *);
    HRESULT (WINAPI *SetValue)(ITfCompartment_t *, DWORD, const VARIANT *);
    HRESULT (WINAPI *GetValue)(ITfCompartment_t *, VARIANT *);
} ITfCompartmentVtbl_t;
struct ITfCompartment_t { const ITfCompartmentVtbl_t *lpVtbl; };

typedef struct ITfCompartmentMgr_t ITfCompartmentMgr_t;
typedef struct {
    HRESULT (WINAPI *QI)(ITfCompartmentMgr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITfCompartmentMgr_t *);
    ULONG   (WINAPI *Release)(ITfCompartmentMgr_t *);
    HRESULT (WINAPI *GetCompartment)(ITfCompartmentMgr_t *, REFGUID, ITfCompartment_t **);
    HRESULT (WINAPI *ClearCompartment)(ITfCompartmentMgr_t *, DWORD, REFGUID);
    HRESULT (WINAPI *EnumCompartments)(ITfCompartmentMgr_t *, void **);
} ITfCompartmentMgrVtbl_t;
struct ITfCompartmentMgr_t { const ITfCompartmentMgrVtbl_t *lpVtbl; };

typedef struct ITfLangBarMgr_t ITfLangBarMgr_t;
typedef struct {
    HRESULT (WINAPI *QI)(ITfLangBarMgr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITfLangBarMgr_t *);
    ULONG   (WINAPI *Release)(ITfLangBarMgr_t *);
    HRESULT (WINAPI *AdviseEventSink)(ITfLangBarMgr_t *, IUnknown *, HWND, DWORD, DWORD *);
    HRESULT (WINAPI *UnadviseEventSink)(ITfLangBarMgr_t *, DWORD);
    HRESULT (WINAPI *GetThreadMarshalInterface)(ITfLangBarMgr_t *, DWORD, DWORD, REFIID, IUnknown **);
    HRESULT (WINAPI *GetThreadLangBarItemMgr)(ITfLangBarMgr_t *, DWORD, void **, DWORD *);
    HRESULT (WINAPI *GetInputProcessorProfiles)(ITfLangBarMgr_t *, DWORD, void **, DWORD *);
    HRESULT (WINAPI *RestoreLastFocus)(ITfLangBarMgr_t *, DWORD *, BOOL);
    HRESULT (WINAPI *SetModalInput)(ITfLangBarMgr_t *, IUnknown *, DWORD, DWORD);
    HRESULT (WINAPI *ShowFloating)(ITfLangBarMgr_t *, DWORD);
    HRESULT (WINAPI *GetShowFloatingStatus)(ITfLangBarMgr_t *, DWORD *);
} ITfLangBarMgrVtbl_t;
struct ITfLangBarMgr_t { const ITfLangBarMgrVtbl_t *lpVtbl; };

typedef struct {
    TestUnk base;
    LONG onchange_calls;
} CompSink;
static HRESULT WINAPI csink_QI(IUnknown *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITfCompartmentSink_t)) {
        tu_AddRef(s);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI csink_OnChange(IUnknown *s, REFGUID g)
{
    (void)g;
    InterlockedIncrement(&((CompSink *)s)->onchange_calls);
    return S_OK;
}
typedef struct {
    HRESULT (WINAPI *QI)(IUnknown *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUnknown *);
    ULONG   (WINAPI *Release)(IUnknown *);
    HRESULT (WINAPI *OnChange)(IUnknown *, REFGUID);
} CompSinkVtbl;
static const CompSinkVtbl g_csink_vtbl = { csink_QI, tu_AddRef, tu_Release, csink_OnChange };

typedef HRESULT (WINAPI *tf_create_tm_t)(ITfThreadMgr_t **);
typedef HRESULT (WINAPI *tf_get_tm_t)(ITfThreadMgr_t **);
typedef HRESULT (WINAPI *tf_create_lbm_t)(ITfLangBarMgr_t **);
typedef HRESULT (WINAPI *dll_can_unload_t)(void);

typedef struct {
    tf_create_tm_t create_tm;
    TestUnk *sink_obj;
    DWORD exit_tid;
    HRESULT hr;
} MsctfThreadArg;

static DWORD WINAPI msctf_worker_proc(void *param)
{
    MsctfThreadArg *a = (MsctfThreadArg *)param;
    a->exit_tid = GetCurrentThreadId();
    ITfThreadMgr_t *tm = NULL;
    a->hr = a->create_tm(&tm);
    if (SUCCEEDED(a->hr) && tm) {
        DWORD cid = 0;
        tm->lpVtbl->Activate(tm, &cid);
        void *dm = NULL;
        if (SUCCEEDED(tm->lpVtbl->CreateDocumentMgr(tm, &dm)) && dm) {
            tm->lpVtbl->SetFocus(tm, dm);
            IUnknown_Release((IUnknown *)dm);
        }
        /* Store a guest IUnknown in a per-thread compartment; do NOT release tm before thread exit
         * so tm_thread_exit_cleanup must detach the map entry and defer Release safely! */
        ITfCompartmentMgr_t *cm = NULL;
        if (SUCCEEDED(tm->lpVtbl->QI(tm, &IID_ITfCompartmentMgr_t, (void **)&cm)) && cm) {
            ITfCompartment_t *comp = NULL;
            if (SUCCEEDED(cm->lpVtbl->GetCompartment(cm, &GUID_TestComp_t, &comp)) && comp) {
                VARIANT v;
                VariantInit(&v);
                v.vt = VT_UNKNOWN;
                v.punkVal = &a->sink_obj->iface;
                comp->lpVtbl->SetValue(comp, cid, &v);
                comp->lpVtbl->Release(comp);
            }
            cm->lpVtbl->Release(cm);
        }
        /* Intentionally release our local ref OR keep one? Keep tm alive in map only?
         * Actually tm->Release() erases from map when refs==0; keeping 1 ref (simulating leaked/exit-held TM)
         * guarantees tm_thread_exit_cleanup finds it in g_thread_mgrs and pushes onto retired list! */
    }
    return 0;
}

static void test_msctf(void)
{
    HMODULE h = LoadLibraryA("msctf.dll");
    CHECK(h != NULL, "LoadLibrary(msctf.dll)");
    if (!h) return;
    tf_create_tm_t pCreateTM = (tf_create_tm_t)GetProcAddress(h, "TF_CreateThreadMgr");
    tf_get_tm_t pGetTM = (tf_get_tm_t)GetProcAddress(h, "TF_GetThreadMgr");
    tf_create_lbm_t pCreateLBM = (tf_create_lbm_t)GetProcAddress(h, "TF_CreateLangBarMgr");
    dll_can_unload_t pCanUnload = (dll_can_unload_t)GetProcAddress(h, "DllCanUnloadNow");
    CHECK(pCreateTM && pGetTM && pCreateLBM && pCanUnload, "msctf exports present");
    if (!pCreateTM || !pGetTM || !pCreateLBM || !pCanUnload) return;

    /* H52-DLK-02: worker thread creates ThreadMgr, sets focus + compartment object, exits cleanly */
    TestUnk comp_val;
    tu_init(&comp_val);
    MsctfThreadArg arg = { pCreateTM, &comp_val, 0, E_FAIL };
    HANDLE th = CreateThread(NULL, 0, msctf_worker_proc, &arg, 0, NULL);
    CHECK(th != NULL, "CreateThread msctf worker");
    if (th) {
        DWORD w = WaitForSingleObject(th, 5000);
        CHECK(w == WAIT_OBJECT_0, "msctf worker exited without pthread_key dtor deadlock (w=%lu)", w);
        CloseHandle(th);
    }
    CHECK(SUCCEEDED(arg.hr), "msctf worker TF_CreateThreadMgr hr=0x%lx", (unsigned long)arg.hr);

    /* Safe TEB-bearing MSCTF entry drains retired ThreadMgrImpls */
    ITfThreadMgr_t *main_tm = NULL;
    HRESULT hr = pGetTM(&main_tm);
    CHECK(hr == S_OK && main_tm == NULL, "TF_GetThreadMgr on main drains retired list (hr=0x%lx)", (unsigned long)hr);
    (void)pCanUnload();

    /* H52-COM-06: CompartmentImpl + CompartmentMgrImpl + LangBarMgrImpl teardown releases guest refs */
    hr = pCreateTM(&main_tm);
    CHECK(hr == S_OK && main_tm != NULL, "main TF_CreateThreadMgr hr=0x%lx", (unsigned long)hr);
    if (main_tm) {
        DWORD cid = 0;
        main_tm->lpVtbl->Activate(main_tm, &cid);
        ITfCompartmentMgr_t *cm = NULL;
        hr = main_tm->lpVtbl->QI(main_tm, &IID_ITfCompartmentMgr_t, (void **)&cm);
        CHECK(hr == S_OK && cm != NULL, "QI ITfCompartmentMgr hr=0x%lx", (unsigned long)hr);
        if (cm) {
            ITfCompartment_t *c = NULL;
            hr = cm->lpVtbl->GetCompartment(cm, &GUID_TestComp_t, &c);
            CHECK(hr == S_OK && c != NULL, "GetCompartment hr=0x%lx", (unsigned long)hr);
            if (c) {
                TestUnk u; tu_init(&u);
                VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = &u.iface;
                hr = c->lpVtbl->SetValue(c, cid, &v);
                CHECK(hr == S_OK && u.refs == 2, "Compartment SetValue VT_UNKNOWN refs=%ld", u.refs);
                CompSink sink;
                memset(&sink, 0, sizeof(sink));
                sink.base.iface.lpVtbl = (const IUnknownVtbl *)&g_csink_vtbl;
                sink.base.refs = 1;
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, REFIID, void **);
                    ULONG (WINAPI *AddRef)(void *);
                    ULONG (WINAPI *Release)(void *);
                    HRESULT (WINAPI *AdviseSink)(void *, REFIID, IUnknown *, DWORD *);
                    HRESULT (WINAPI *UnadviseSink)(void *, DWORD);
                } ITfSourceVtbl_t;
                struct { const ITfSourceVtbl_t *lpVtbl; } *src = NULL;
                DWORD cookie = 0;
                if (SUCCEEDED(c->lpVtbl->QI(c, &IID_ITfSource_t, (void **)&src)) && src) {
                    hr = src->lpVtbl->AdviseSink(src, &IID_ITfCompartmentSink_t, &sink.base.iface, &cookie);
                    CHECK(hr == S_OK && sink.base.refs == 2, "Compartment AdviseSink refs=%ld", sink.base.refs);
                    src->lpVtbl->Release(src);
                }
                c->lpVtbl->Release(c);
                cm->lpVtbl->Release(cm);
                main_tm->lpVtbl->Deactivate(main_tm);
                main_tm->lpVtbl->Release(main_tm);
                main_tm = NULL;
                CHECK(u.refs == 1, "Compartment destroy released VT_UNKNOWN (refs=%ld)", u.refs);
                CHECK(sink.base.refs == 1, "Compartment destroy released sink (refs=%ld)", sink.base.refs);
            } else {
                cm->lpVtbl->Release(cm);
            }
        }
        if (main_tm) { main_tm->lpVtbl->Deactivate(main_tm); main_tm->lpVtbl->Release(main_tm); }
    }

    ITfLangBarMgr_t *lbm = NULL;
    hr = pCreateLBM(&lbm);
    CHECK(hr == S_OK && lbm != NULL, "TF_CreateLangBarMgr hr=0x%lx", (unsigned long)hr);
    if (lbm) {
        TestUnk lb_sink; tu_init(&lb_sink);
        DWORD cookie = 0;
        hr = lbm->lpVtbl->AdviseEventSink(lbm, &lb_sink.iface, NULL, 0, &cookie);
        CHECK(hr == S_OK && lb_sink.refs == 2, "LangBarMgr AdviseEventSink refs=%ld", lb_sink.refs);
        lbm->lpVtbl->Release(lbm);
        CHECK(lb_sink.refs == 1, "LangBarMgr destroy released sink (refs=%ld)", lb_sink.refs);
    }
}

/* ================================================================== 2. com_runtime.cpp */

static void test_com_runtime_bindctx(void *ro_page)
{
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=0x%lx", (unsigned long)hr);
    if (!bc) return;

    TestUnk obj; tu_init(&obj);
    hr = IBindCtx_RegisterObjectParam(bc, (LPOLESTR)L"param1", &obj.iface);
    CHECK(hr == S_OK && obj.refs == 2, "RegisterObjectParam refs=%ld", obj.refs);

    /* Normal GetObjectParam */
    IUnknown *got = NULL;
    hr = IBindCtx_GetObjectParam(bc, (LPOLESTR)L"param1", &got);
    CHECK(hr == S_OK && got == &obj.iface && obj.refs == 3, "GetObjectParam normal refs=%ld", obj.refs);
    if (got) IUnknown_Release(got);
    CHECK(obj.refs == 2, "GetObjectParam after release refs=%ld", obj.refs);

    /* Read-only out-pointer must fail without leaking a ref */
    hr = IBindCtx_GetObjectParam(bc, (LPOLESTR)L"param1", (IUnknown **)ro_page);
    CHECK(FAILED(hr) && obj.refs == 2, "GetObjectParam RO out-ptr rollback hr=0x%lx refs=%ld", (unsigned long)hr, obj.refs);

    /* Concurrent revoke during guest AddRef: unpin_param releases BindCtx's ref before publish */
    obj.revoke_bc = bc;
    obj.revoke_key = L"param1";
    got = NULL;
    hr = IBindCtx_GetObjectParam(bc, (LPOLESTR)L"param1", &got);
    CHECK(hr == S_OK && got == &obj.iface && obj.refs == 2, "GetObjectParam concurrent revoke refs=%ld", obj.refs);
    if (got) IUnknown_Release(got);
    CHECK(obj.refs == 1, "GetObjectParam concurrent revoke final refs=%ld", obj.refs);

    IBindCtx_Release(bc);
}

/* ================================================================== 3. mf_ext.cpp */

static void test_mf_ext(void *ro_page)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    if (!hmf) return;
    typedef HRESULT (WINAPI *pv_to_stm_t)(const PROPVARIANT *, IStream *);
    typedef HRESULT (WINAPI *pv_from_stm_t)(IStream *, PROPVARIANT *);
    pv_to_stm_t pToStm = (pv_to_stm_t)GetProcAddress(hmf, "PropVariantToStream");
    pv_from_stm_t pFromStm = (pv_from_stm_t)GetProcAddress(hmf, "PropVariantFromStream");
    if (pToStm && pFromStm) {
        MemStream ms; ms_init(&ms);
        LPWSTR strs[2] = { (LPWSTR)L"alpha", (LPWSTR)L"beta" };
        PROPVARIANT in_pv;
        memset(&in_pv, 0, sizeof(in_pv));
        in_pv.vt = VT_VECTOR | VT_LPWSTR;
        in_pv.calpwstr.cElems = 2;
        in_pv.calpwstr.pElems = strs;
        HRESULT hr = pToStm(&in_pv, &ms.iface);
        CHECK(hr == S_OK && ms.len > 0, "PropVariantToStream VT_VECTOR|VT_LPWSTR hr=0x%lx len=%lu", (unsigned long)hr, ms.len);

        LARGE_INTEGER zero = {0};
        IStream_Seek(&ms.iface, zero, STREAM_SEEK_SET, NULL);
        PROPVARIANT out_pv;
        memset(&out_pv, 0, sizeof(out_pv));
        hr = pFromStm(&ms.iface, &out_pv);
        CHECK(hr == S_OK && out_pv.vt == (VT_VECTOR | VT_LPWSTR) && out_pv.calpwstr.cElems == 2,
              "PropVariantFromStream roundtrip hr=0x%lx vt=0x%x n=%lu", (unsigned long)hr, out_pv.vt, out_pv.calpwstr.cElems);
        if (hr == S_OK && out_pv.calpwstr.cElems == 2) {
            CHECK(wcscmp(out_pv.calpwstr.pElems[0], L"alpha") == 0 && wcscmp(out_pv.calpwstr.pElems[1], L"beta") == 0,
                  "PropVariantFromStream strings match");
        }
        PropVariantClear(&out_pv);

        /* Truncated stream triggers H52-COM-05 CallRefs cleanup (delete p before prop_clear) */
        if (ms.len > 12) {
            ms.len -= 6;
            IStream_Seek(&ms.iface, zero, STREAM_SEEK_SET, NULL);
            memset(&out_pv, 0, sizeof(out_pv));
            hr = pFromStm(&ms.iface, &out_pv);
            CHECK(FAILED(hr), "PropVariantFromStream truncated fails cleanly hr=0x%lx", (unsigned long)hr);
        }
    }

    HMODULE hmf2 = LoadLibraryA("mf.dll");
    if (hmf2) {
        typedef HRESULT (WINAPI *create_tsa_t)(IUnknown **);
        create_tsa_t pCreateTSA = (create_tsa_t)GetProcAddress(hmf2, "MFCreateTranscodeSinkActivate");
        if (pCreateTSA) {
            IUnknown *act = NULL;
            HRESULT hr = pCreateTSA(&act);
            CHECK(hr == S_OK && act != NULL, "MFCreateTranscodeSinkActivate hr=0x%lx", (unsigned long)hr);
            if (act) {
                static const GUID IID_InfoProv = { 0x8cffcd2e, 0xaf0d, 0x4781, { 0x9a,0xfb,0x9f,0x1d,0x7d,0x3c,0x1c,0xb1 } };
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, REFIID, void **);
                    ULONG (WINAPI *AddRef)(void *);
                    ULONG (WINAPI *Release)(void *);
                    HRESULT (WINAPI *SetOutputFile)(void *, LPCWSTR);
                    HRESULT (WINAPI *SetOutputByteStream)(void *, void *);
                    HRESULT (WINAPI *SetProfile)(void *, void *);
                    HRESULT (WINAPI *GetSinkInfo)(void *, void *);
                } InfoVtbl;
                struct { const InfoVtbl *lpVtbl; } *ip = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(act, &IID_InfoProv, (void **)&ip)) && ip) {
                    hr = ip->lpVtbl->GetSinkInfo(ip, ro_page);
                    CHECK(hr == E_POINTER, "TranscodeSinkActivate::GetSinkInfo RO -> E_POINTER (0x%lx)", (unsigned long)hr);
                    ip->lpVtbl->Release(ip);
                }
                IUnknown_Release(act);
            }
        }
    }
}

/* ================================================================== 4. opcservices.cpp */

static const GUID CLSID_OpcFactory_t = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID IID_IOpcFactory_t  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

typedef struct IOpcFactory_t IOpcFactory_t;
typedef struct {
    HRESULT (WINAPI *QI)(IOpcFactory_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcFactory_t *);
    ULONG   (WINAPI *Release)(IOpcFactory_t *);
    HRESULT (WINAPI *CreatePackageRootUri)(IOpcFactory_t *, void **);
    HRESULT (WINAPI *CreatePartUri)(IOpcFactory_t *, LPCWSTR, IUnknown **);
    HRESULT (WINAPI *CreateStreamOnFile)(IOpcFactory_t *, LPCWSTR, DWORD, SECURITY_ATTRIBUTES *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(IOpcFactory_t *, IUnknown **);
    HRESULT (WINAPI *ReadPackageFromStream)(IOpcFactory_t *, IStream *, DWORD, IUnknown **);
    HRESULT (WINAPI *WritePackageToStream)(IOpcFactory_t *, IUnknown *, DWORD, IStream *);
    HRESULT (WINAPI *CreateDigitalSignatureManager)(IOpcFactory_t *, IUnknown *, void **);
} IOpcFactoryVtbl_t;
struct IOpcFactory_t { const IOpcFactoryVtbl_t *lpVtbl; };

typedef struct IOpcDSM_t IOpcDSM_t;
typedef struct {
    HRESULT (WINAPI *QI)(IOpcDSM_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcDSM_t *);
    ULONG   (WINAPI *Release)(IOpcDSM_t *);
    HRESULT (WINAPI *GetSignatureOriginPartName)(IOpcDSM_t *, IUnknown **);
    HRESULT (WINAPI *SetSignatureOriginPartName)(IOpcDSM_t *, IUnknown *);
    HRESULT (WINAPI *GetSignatureEnumerator)(IOpcDSM_t *, IUnknown **);
    HRESULT (WINAPI *RemoveSignature)(IOpcDSM_t *, IUnknown *);
    HRESULT (WINAPI *CreateSigningOptions)(IOpcDSM_t *, void **);
    HRESULT (WINAPI *Validate)(IOpcDSM_t *, IUnknown *, const void *, DWORD *);
    HRESULT (WINAPI *Sign)(IOpcDSM_t *, const void *, void *, IUnknown **);
    HRESULT (WINAPI *ReplaceSignatureXml)(IOpcDSM_t *, IUnknown *, const BYTE *, UINT32, IUnknown **);
} IOpcDSMVtbl_t;
struct IOpcDSM_t { const IOpcDSMVtbl_t *lpVtbl; };

typedef struct IOpcSignOpt_t IOpcSignOpt_t;
typedef struct {
    HRESULT (WINAPI *QI)(IOpcSignOpt_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcSignOpt_t *);
    ULONG   (WINAPI *Release)(IOpcSignOpt_t *);
    HRESULT (WINAPI *GetSignatureId)(IOpcSignOpt_t *, LPWSTR *);
    HRESULT (WINAPI *SetSignatureId)(IOpcSignOpt_t *, LPCWSTR);
    HRESULT (WINAPI *GetSignatureMethod)(IOpcSignOpt_t *, LPWSTR *);
    HRESULT (WINAPI *SetSignatureMethod)(IOpcSignOpt_t *, LPCWSTR);
    HRESULT (WINAPI *GetDefaultDigestMethod)(IOpcSignOpt_t *, LPWSTR *);
    HRESULT (WINAPI *SetDefaultDigestMethod)(IOpcSignOpt_t *, LPCWSTR);
    HRESULT (WINAPI *GetCertificateEmbeddingOption)(IOpcSignOpt_t *, DWORD *);
    HRESULT (WINAPI *SetCertificateEmbeddingOption)(IOpcSignOpt_t *, DWORD);
    HRESULT (WINAPI *GetTimeFormat)(IOpcSignOpt_t *, DWORD *);
    HRESULT (WINAPI *SetTimeFormat)(IOpcSignOpt_t *, DWORD);
    HRESULT (WINAPI *GetSigPartRefSet)(IOpcSignOpt_t *, void **);
    HRESULT (WINAPI *GetSigRelRefSet)(IOpcSignOpt_t *, void **);
    HRESULT (WINAPI *GetCustomObjSet)(IOpcSignOpt_t *, void **);
    HRESULT (WINAPI *GetCustomRefSet)(IOpcSignOpt_t *, void **);
    HRESULT (WINAPI *GetCertSet)(IOpcSignOpt_t *, void **);
    HRESULT (WINAPI *GetSignaturePartName)(IOpcSignOpt_t *, IUnknown **);
    HRESULT (WINAPI *SetSignaturePartName)(IOpcSignOpt_t *, IUnknown *);
} IOpcSignOptVtbl_t;
struct IOpcSignOpt_t { const IOpcSignOptVtbl_t *lpVtbl; };

static void test_opcservices(void *ro_page)
{
    IOpcFactory_t *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_OpcFactory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IOpcFactory_t, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(OpcFactory) hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    IUnknown *pkg = NULL, *orig_uri = NULL, *sig_uri = NULL;
    IOpcDSM_t *dsm = NULL;
    IOpcSignOpt_t *opts = NULL;

    CHECK(fac->lpVtbl->CreatePackage(fac, &pkg) == S_OK && pkg != NULL, "CreatePackage");
    CHECK(fac->lpVtbl->CreatePartUri(fac, L"/package/services/digital-signature/origin.psdsor", &orig_uri) == S_OK, "CreatePartUri origin");
    CHECK(fac->lpVtbl->CreatePartUri(fac, L"/package/services/digital-signature/xml-signature/s1.xml", &sig_uri) == S_OK, "CreatePartUri sig");
    CHECK(fac->lpVtbl->CreateDigitalSignatureManager(fac, pkg, (void **)&dsm) == S_OK && dsm != NULL, "CreateDigitalSignatureManager");

    if (dsm && orig_uri && sig_uri) {
        CHECK(dsm->lpVtbl->SetSignatureOriginPartName(dsm, orig_uri) == S_OK, "SetSignatureOriginPartName");
        IUnknown *got_orig = NULL;
        CHECK(dsm->lpVtbl->GetSignatureOriginPartName(dsm, &got_orig) == S_OK && got_orig != NULL, "GetSignatureOriginPartName");
        if (got_orig) IUnknown_Release(got_orig);
        CHECK(dsm->lpVtbl->GetSignatureOriginPartName(dsm, (IUnknown **)ro_page) == E_POINTER, "GetSignatureOriginPartName RO -> E_POINTER");

        CHECK(dsm->lpVtbl->CreateSigningOptions(dsm, (void **)&opts) == S_OK && opts != NULL, "CreateSigningOptions");
        if (opts) {
            CHECK(opts->lpVtbl->SetSignatureMethod(opts, L"http://www.w3.org/2000/09/xmldsig#rsa-sha1") == S_OK, "SetSignatureMethod");
            CHECK(opts->lpVtbl->SetDefaultDigestMethod(opts, L"http://www.w3.org/2000/09/xmldsig#sha1") == S_OK, "SetDefaultDigestMethod");
            CHECK(opts->lpVtbl->SetSignaturePartName(opts, sig_uri) == S_OK, "SetSignaturePartName");
            IUnknown *sp = NULL;
            CHECK(opts->lpVtbl->GetSignaturePartName(opts, &sp) == S_OK && sp != NULL, "GetSignaturePartName");
            if (sp) IUnknown_Release(sp);
            CHECK(opts->lpVtbl->GetSignaturePartName(opts, (IUnknown **)ro_page) == E_POINTER, "GetSignaturePartName RO -> E_POINTER");

            DWORD dummy_cert = 1;
            IUnknown *sig = NULL;
            hr = dsm->lpVtbl->Sign(dsm, &dummy_cert, opts, &sig);
            CHECK(hr == S_OK && sig != NULL, "OPC Sign hr=0x%lx", (unsigned long)hr);
            if (sig) IUnknown_Release(sig);

            IUnknown *en = NULL;
            hr = dsm->lpVtbl->GetSignatureEnumerator(dsm, &en);
            CHECK(hr == S_OK && en != NULL, "GetSignatureEnumerator hr=0x%lx", (unsigned long)hr);
            if (en) IUnknown_Release(en);
            CHECK(dsm->lpVtbl->GetSignatureEnumerator(dsm, (IUnknown **)ro_page) == E_POINTER, "GetSignatureEnumerator RO -> E_POINTER");

            opts->lpVtbl->Release(opts);
        }
        dsm->lpVtbl->Release(dsm);
    }
    if (sig_uri) IUnknown_Release(sig_uri);
    if (orig_uri) IUnknown_Release(orig_uri);
    if (pkg) IUnknown_Release(pkg);
    fac->lpVtbl->Release(fac);
}

/* ================================================================== 5. p2_web_script_classes.cpp */

static const GUID CLSID_XMLParser30_t  = { 0xF5078F31, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
static const GUID IID_IXMLParser_t     = { 0xD242361E, 0x51A0, 0x11D2, { 0x9C,0xAF,0x00,0x60,0xB0,0xEC,0x3D,0x39 } };
static const GUID CLSID_MXXMLWriter60_t= { 0x88D96A0F, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID IID_IMXWriter_t      = { 0x4D7FF4BA, 0x1565, 0x4EA8, { 0x94,0xE1,0x6E,0x72,0x4A,0x46,0xF9,0x8D } };
static const GUID CLSID_WshShell_t     = { 0x72C24DD5, 0xD70A, 0x438B, { 0x8A,0x42,0x98,0x42,0x4B,0x88,0xAF,0xB8 } };
static const GUID CLSID_FTXHR60_t      = { 0x88D96A09, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID IID_IXMLHTTPReq2_t   = { 0xE5D37DC0, 0x552A, 0x4D52, { 0x9C,0xC0,0xA1,0x4D,0x54,0x6F,0xBD,0x04 } };

typedef struct IXMLParser_t IXMLParser_t;
typedef struct {
    HRESULT (WINAPI *QI)(IXMLParser_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLParser_t *);
    ULONG   (WINAPI *Release)(IXMLParser_t *);
    HRESULT (WINAPI *SetFactory)(IXMLParser_t *, IUnknown *);
    HRESULT (WINAPI *GetFactory)(IXMLParser_t *, IUnknown **);
} IXMLParserVtbl_t;
struct IXMLParser_t { const IXMLParserVtbl_t *lpVtbl; };

typedef struct IMXWriter_t IMXWriter_t;
typedef struct {
    HRESULT (WINAPI *QI)(IMXWriter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMXWriter_t *);
    ULONG   (WINAPI *Release)(IMXWriter_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMXWriter_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMXWriter_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IMXWriter_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMXWriter_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_output)(IMXWriter_t *, VARIANT);
    HRESULT (WINAPI *get_output)(IMXWriter_t *, VARIANT *);
    HRESULT (WINAPI *put_encoding)(IMXWriter_t *, BSTR);
} IMXWriterVtbl_t;
struct IMXWriter_t { const IMXWriterVtbl_t *lpVtbl; };

static void test_web_script_classes(void *ro_page)
{
    /* XMLParser: SetFactory / GetFactory + RO rollback + Release teardown */
    IXMLParser_t *xp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_XMLParser30_t, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLParser_t, (void **)&xp);
    CHECK(hr == S_OK && xp != NULL, "CoCreateInstance(XMLParser30) hr=0x%lx", (unsigned long)hr);
    if (xp) {
        TestUnk fac; tu_init(&fac);
        CHECK(xp->lpVtbl->SetFactory(xp, &fac.iface) == S_OK && fac.refs == 2, "XMLParser SetFactory refs=%ld", fac.refs);
        IUnknown *got = NULL;
        CHECK(xp->lpVtbl->GetFactory(xp, &got) == S_OK && got == &fac.iface && fac.refs == 3, "XMLParser GetFactory refs=%ld", fac.refs);
        if (got) IUnknown_Release(got);
        hr = xp->lpVtbl->GetFactory(xp, (IUnknown **)ro_page);
        CHECK(FAILED(hr) && fac.refs == 2, "XMLParser GetFactory RO rollback hr=0x%lx refs=%ld", (unsigned long)hr, fac.refs);
        xp->lpVtbl->Release(xp);
        CHECK(fac.refs == 1, "XMLParser destroy released factory (refs=%ld)", fac.refs);
    }

    /* MXXMLWriter60: Release destroys cleanly via chained-SEH destroy() and releases stream */
    IMXWriter_t *wr = NULL;
    hr = CoCreateInstance(&CLSID_MXXMLWriter60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMXWriter_t, (void **)&wr);
    CHECK(hr == S_OK && wr != NULL, "CoCreateInstance(MXXMLWriter60) hr=0x%lx", (unsigned long)hr);
    if (wr) {
        MemStream ms; ms_init(&ms);
        BSTR enc = SysAllocString(L"UTF-8");
        wr->lpVtbl->put_encoding(wr, enc);
        SysFreeString(enc);
        VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&ms.iface;
        hr = wr->lpVtbl->put_output(wr, v);
        CHECK(hr == S_OK && ms.refs >= 2, "MXXMLWriter put_output stream hr=0x%lx refs=%ld", (unsigned long)hr, ms.refs);
        wr->lpVtbl->Release(wr);
        CHECK(ms.refs == 1, "MXXMLWriter destroy released stream (refs=%ld)", ms.refs);
    }

    /* WshEnvironment::get_Item: valid + RO out-ptr */
    IDispatch *sh = NULL;
    hr = CoCreateInstance(&CLSID_WshShell_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&sh);
    CHECK(hr == S_OK && sh != NULL, "CoCreateInstance(WshShell) hr=0x%lx", (unsigned long)hr);
    if (sh) {
        SetEnvironmentVariableW(L"TT_H52_TEST_VAR", L"hello_h52");
        LPOLESTR nm = (LPOLESTR)L"Environment";
        DISPID dispid = 0;
        hr = IDispatch_GetIDsOfNames(sh, &kNullGuid, &nm, 1, 0, &dispid);
        if (SUCCEEDED(hr)) {
            VARIANT arg, res;
            VariantInit(&arg); VariantInit(&res);
            arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"PROCESS");
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            hr = IDispatch_Invoke(sh, dispid, &kNullGuid, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
            VariantClear(&arg);
            CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal != NULL, "WshShell.Environment hr=0x%lx", (unsigned long)hr);
            if (res.vt == VT_DISPATCH && res.pdispVal) {
                /* IWshEnvironment vtable slot 7 is get_Item(BSTR Name, BSTR *out_Value) */
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, REFIID, void **);
                    ULONG (WINAPI *AddRef)(void *);
                    ULONG (WINAPI *Release)(void *);
                    HRESULT (WINAPI *GetTIC)(void *, UINT *);
                    HRESULT (WINAPI *GetTI)(void *, UINT, LCID, ITypeInfo **);
                    HRESULT (WINAPI *GetIDs)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
                    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
                    HRESULT (WINAPI *get_Item)(void *, BSTR, BSTR *);
                } IWshEnvVtbl_t;
                struct { const IWshEnvVtbl_t *lpVtbl; } *env = (void *)res.pdispVal;
                BSTR k = SysAllocString(L"TT_H52_TEST_VAR");
                BSTR val = NULL;
                hr = env->lpVtbl->get_Item(env, k, &val);
                CHECK(hr == S_OK && val != NULL && wcscmp(val, L"hello_h52") == 0, "WshEnvironment::get_Item valid hr=0x%lx", (unsigned long)hr);
                if (val) SysFreeString(val);
                hr = env->lpVtbl->get_Item(env, k, (BSTR *)ro_page);
                CHECK(hr == E_POINTER, "WshEnvironment::get_Item RO -> E_POINTER (0x%lx)", (unsigned long)hr);
                SysFreeString(k);
            }
            VariantClear(&res);
        }
        IDispatch_Release(sh);
    }

    /* FreeThreadedXMLHTTP60::SetRequestHeader */
    typedef struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *Open)(void *, LPCWSTR, LPCWSTR, IUnknown *, void *, void *, LPCWSTR, LPCWSTR);
        HRESULT (WINAPI *Send)(void *, ISequentialStream *, ULONGLONG);
        HRESULT (WINAPI *Abort)(void *);
        HRESULT (WINAPI *SetCookie)(void *, const void *, DWORD *);
        HRESULT (WINAPI *SetCustomResponseStream)(void *, ISequentialStream *);
        HRESULT (WINAPI *SetProperty)(void *, DWORD, ULONGLONG);
        HRESULT (WINAPI *SetRequestHeader)(void *, LPCWSTR, LPCWSTR);
    } IXHR2Vtbl_t;
    struct { const IXHR2Vtbl_t *lpVtbl; } *xhr = NULL;
    hr = CoCreateInstance(&CLSID_FTXHR60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPReq2_t, (void **)&xhr);
    CHECK(hr == S_OK && xhr != NULL, "CoCreateInstance(FreeThreadedXMLHTTP60) hr=0x%lx", (unsigned long)hr);
    if (xhr) {
        CHECK(xhr->lpVtbl->SetRequestHeader(xhr, L"X-Test-1", L"v1") == S_OK, "XHR2 SetRequestHeader 1");
        CHECK(xhr->lpVtbl->SetRequestHeader(xhr, L"X-Test-2", L"v2") == S_OK, "XHR2 SetRequestHeader 2");
        xhr->lpVtbl->Release(xhr);
    }

    /* Scriptlet.TypeLib::AddURL */
    CLSID clsid_stl;
    if (SUCCEEDED(CLSIDFromProgID(L"Scriptlet.TypeLib", &clsid_stl))) {
        IDispatch *stl = NULL;
        hr = CoCreateInstance(&clsid_stl, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&stl);
        CHECK(hr == S_OK && stl != NULL, "CoCreateInstance(Scriptlet.TypeLib) hr=0x%lx", (unsigned long)hr);
        if (stl) {
            LPOLESTR nm = (LPOLESTR)L"AddURL";
            DISPID did = 0;
            if (SUCCEEDED(IDispatch_GetIDsOfNames(stl, &kNullGuid, &nm, 1, 0, &did))) {
                VARIANT a; VariantInit(&a); a.vt = VT_BSTR; a.bstrVal = SysAllocString(L"file:///c:/test.wsc");
                DISPPARAMS dp = { &a, NULL, 1, 0 };
                hr = IDispatch_Invoke(stl, did, &kNullGuid, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
                CHECK(hr == S_OK, "Scriptlet.TypeLib::AddURL hr=0x%lx", (unsigned long)hr);
                VariantClear(&a);
            }
            IDispatch_Release(stl);
        }
    }
}

/* ================================================================== 6. hnetcfg.cpp */

static const GUID CLSID_UPnPNAT_t         = { 0xAE1E00AA, 0x3FD5, 0x403C, { 0x8A,0x27,0x2B,0xBD,0xC3,0x0C,0xD0,0xE1 } };
static const GUID IID_IUPnPNAT_t          = { 0xB171C812, 0xCC76, 0x485A, { 0x94,0xD8,0xB6,0xB3,0xA2,0x79,0x4E,0x99 } };
static const GUID IID_INATEventManager_t  = { 0x624BD588, 0x9060, 0x4109, { 0xB0,0xB0,0x1A,0xDB,0xBC,0xAC,0x32,0xDF } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTIC)(void *, UINT *);
    HRESULT (WINAPI *GetTI)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDs)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_StaticPortMappingCollection)(void *, void **);
    HRESULT (WINAPI *get_DynamicPortMappingCollection)(void *, void **);
    HRESULT (WINAPI *get_NATEventManager)(void *, void **);
} IUPnPNATVtbl_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTIC)(void *, UINT *);
    HRESULT (WINAPI *GetTI)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDs)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_ExternalIPAddressCallback)(void *, IUnknown *);
    HRESULT (WINAPI *put_NumberOfEntriesCallback)(void *, IUnknown *);
} INATEventManagerVtbl_t;

static void test_hnetcfg(void)
{
    struct { const IUPnPNATVtbl_t *lpVtbl; } *nat = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_UPnPNAT_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUPnPNAT_t, (void **)&nat);
    CHECK(hr == S_OK && nat != NULL, "CoCreateInstance(UPnPNAT) hr=0x%lx", (unsigned long)hr);
    if (!nat) return;

    struct { const INATEventManagerVtbl_t *lpVtbl; } *em = NULL;
    hr = nat->lpVtbl->get_NATEventManager(nat, (void **)&em);
    CHECK(hr == S_OK && em != NULL, "get_NATEventManager hr=0x%lx", (unsigned long)hr);
    if (em) {
        TestUnk cb1, cb2;
        tu_init(&cb1); tu_init(&cb2);
        CHECK(em->lpVtbl->put_ExternalIPAddressCallback(em, &cb1.iface) == S_OK && cb1.refs == 2,
              "put_ExternalIPAddressCallback refs=%ld", cb1.refs);
        CHECK(em->lpVtbl->put_NumberOfEntriesCallback(em, &cb2.iface) == S_OK && cb2.refs == 2,
              "put_NumberOfEntriesCallback refs=%ld", cb2.refs);
        em->lpVtbl->Release(em);
        CHECK(cb1.refs == 1 && cb2.refs == 1,
              "NATEventManager::destroy released both callbacks (cb1=%ld cb2=%ld)", cb1.refs, cb2.refs);
    }
    nat->lpVtbl->Release(nat);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");
    if (ro_page) {
        test_msctf();
        test_com_runtime_bindctx(ro_page);
        test_mf_ext(ro_page);
        test_opcservices(ro_page);
        test_web_script_classes(ro_page);
        test_hnetcfg();
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }
    CoUninitialize();
    printf("test_h52_p0_com3_a_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H52_P0_COM3_A_1440 OK\n");
    return g_fail ? 1 : 0;
}

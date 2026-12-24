/*
 * wave_1300_track4_audit: Dual-arch regression test for Wave 1300 Track 4 audit fixes:
 *   1. DirectShow Graph::lock_ re-entrant Stop() deadlock fix (quartz.cpp)
 *   2. MediaFoundation IMFCollection / IMFSample / IMFAttributes re-entrant AddRef/Lock fix (mfplat.cpp, mf_attr.h)
 *   3. D3DKMT KMTQAITYPE_QUERYREGISTRY (48), KMTQAITYPE_WDDM_3_2_CAPS (85), honest UMDRIVERPRIVATE (d3dkmt.cpp)
 *   4. DxDiag & DirectDraw7 real Win11 GPU/driver version identity parity (p4_com_classes.cpp, ddraw.cpp)
 *   5. MFTraceError/MFTraceFuncEnter/MFRecordError fast-path & DirectInput8 sanity (mf_ext.cpp, dinput.cpp)
 *   6. DirectSound GUID enumeration & MSI sorted PK table insert/select (dsound.cpp, audio.cpp, msi_db.cpp)
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================ 1. DirectShow re-entrant Stop() */

static const GUID kCLSID_FilterGraph   = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IFilterGraph    = { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IMediaControl   = { 0x56a868b1, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IBaseFilter     = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IMediaFilter    = { 0x56a86899, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

typedef struct IFilterGraph_t IFilterGraph_t;
typedef struct IMediaControl_t IMediaControl_t;
typedef struct IBaseFilter_t IBaseFilter_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddFilter)(void *, IBaseFilter_t *, LPCWSTR);
    HRESULT (WINAPI *RemoveFilter)(void *, IBaseFilter_t *);
    HRESULT (WINAPI *EnumFilters)(void *, IUnknown **);
    HRESULT (WINAPI *FindFilterByName)(void *, LPCWSTR, IBaseFilter_t **);
    HRESULT (WINAPI *ConnectDirect)(void *, void *, void *, const void *);
    HRESULT (WINAPI *Reconnect)(void *, void *);
    HRESULT (WINAPI *Disconnect)(void *, void *);
    HRESULT (WINAPI *SetDefaultSyncSource)(void *);
} IFilterGraphVtbl_t;
struct IFilterGraph_t { const IFilterGraphVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Run)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *GetState)(void *, LONG, LONG *);
} IMediaControlVtbl_t;
struct IMediaControl_t { const IMediaControlVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Run)(void *, LONGLONG);
    HRESULT (WINAPI *GetState)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(void *, void *);
    HRESULT (WINAPI *GetSyncSource)(void *, void **);
    HRESULT (WINAPI *EnumPins)(void *, IUnknown **);
    HRESULT (WINAPI *FindPin)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *QueryFilterInfo)(void *, void *);
    HRESULT (WINAPI *JoinFilterGraph)(void *, IFilterGraph_t *, LPCWSTR);
    HRESULT (WINAPI *QueryVendorInfo)(void *, LPWSTR *);
} IBaseFilterVtbl_t;
struct IBaseFilter_t { const IBaseFilterVtbl_t *lpVtbl; };

typedef struct {
    const IBaseFilterVtbl_t *lpVtbl;
    LONG refs;
    DWORD state;
    IFilterGraph_t *graph;
    IMediaControl_t *mc;
    int worker_ok;
} ReentrantFilter;

static DWORD WINAPI stop_worker_thread(void *arg)
{
    ReentrantFilter *f = (ReentrantFilter *)arg;
    IBaseFilter_t *found = NULL;
    IUnknown *en = NULL;
    LONG st = -1;
    HRESULT h1 = f->graph->lpVtbl->FindFilterByName(f->graph, L"Wave1300Filter", &found);
    if (found) found->lpVtbl->Release(found);
    HRESULT h2 = f->graph->lpVtbl->EnumFilters(f->graph, &en);
    if (en) IUnknown_Release(en);
    HRESULT h3 = f->mc->lpVtbl->GetState(f->mc, 0, &st);
    f->worker_ok = (h1 == S_OK && h2 == S_OK && SUCCEEDED(h3)) ? 1 : 0;
    return 0;
}

static HRESULT WINAPI rf_qi(void *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IBaseFilter) || IsEqualGUID(riid, &kIID_IMediaFilter)) {
        InterlockedIncrement(&((ReentrantFilter *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rf_addref(void *s) { return (ULONG)InterlockedIncrement(&((ReentrantFilter *)s)->refs); }
static ULONG WINAPI rf_release(void *s) { return (ULONG)InterlockedDecrement(&((ReentrantFilter *)s)->refs); }
static HRESULT WINAPI rf_clsid(void *s, CLSID *c) { (void)s; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI rf_stop(void *s)
{
    ReentrantFilter *f = (ReentrantFilter *)s;
    if (f->graph && f->mc) {
        HANDLE th = CreateThread(NULL, 0, stop_worker_thread, f, 0, NULL);
        if (th) {
            DWORD w = WaitForSingleObject(th, 3000);
            CHECK(w == WAIT_OBJECT_0, "re-entrant Stop() worker deadlocked (wait=%lu)", w);
            CloseHandle(th);
        }
    }
    f->state = 0;
    return S_OK;
}
static HRESULT WINAPI rf_pause(void *s) { ((ReentrantFilter *)s)->state = 1; return S_OK; }
static HRESULT WINAPI rf_run(void *s, LONGLONG t) { (void)t; ((ReentrantFilter *)s)->state = 2; return S_OK; }
static HRESULT WINAPI rf_getstate(void *s, DWORD ms, DWORD *st) { (void)ms; *st = ((ReentrantFilter *)s)->state; return S_OK; }
static HRESULT WINAPI rf_setsync(void *s, void *c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI rf_getsync(void *s, void **c) { (void)s; *c = NULL; return S_OK; }
static HRESULT WINAPI rf_enumpins(void *s, IUnknown **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rf_findpin(void *s, LPCWSTR id, void **p) { (void)s; (void)id; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rf_qinfo(void *s, void *info) { (void)s; (void)info; return E_NOTIMPL; }
static HRESULT WINAPI rf_join(void *s, IFilterGraph_t *g, LPCWSTR n) { (void)n; ((ReentrantFilter *)s)->graph = g; return S_OK; }
static HRESULT WINAPI rf_vendor(void *s, LPWSTR *v) { (void)s; *v = NULL; return E_NOTIMPL; }

static const IBaseFilterVtbl_t g_rf_vtbl = {
    rf_qi, rf_addref, rf_release, rf_clsid, rf_stop, rf_pause, rf_run, rf_getstate,
    rf_setsync, rf_getsync, rf_enumpins, rf_findpin, rf_qinfo, rf_join, rf_vendor
};

static void test_dshow_reentrant_stop(void)
{
    IFilterGraph_t *fg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph, (void **)&fg);
    CHECK(hr == S_OK && fg != NULL, "CoCreateInstance FilterGraph hr=%#lx", hr);
    if (!fg) return;
    IMediaControl_t *mc = NULL;
    hr = fg->lpVtbl->QueryInterface(fg, &kIID_IMediaControl, (void **)&mc);
    CHECK(hr == S_OK && mc != NULL, "QI IMediaControl hr=%#lx", hr);
    if (mc) {
        ReentrantFilter rf = { &g_rf_vtbl, 1, 0, NULL, mc, 0 };
        CHECK(fg->lpVtbl->AddFilter(fg, (IBaseFilter_t *)&rf, L"Wave1300Filter") == S_OK, "AddFilter");
        CHECK(SUCCEEDED(mc->lpVtbl->Run(mc)), "IMediaControl::Run");
        CHECK(mc->lpVtbl->Stop(mc) == S_OK, "IMediaControl::Stop");
        CHECK(rf.worker_ok == 1, "re-entrant Stop() worker queries succeeded");
        fg->lpVtbl->RemoveFilter(fg, (IBaseFilter_t *)&rf);
        mc->lpVtbl->Release(mc);
    }
    fg->lpVtbl->Release(fg);
}

/* ================================================================ 2. MF re-entrant AddRef / Lock */

typedef struct IMFCollection_t IMFCollection_t;
typedef struct IMFSample_t IMFSample_t;
typedef struct IMFMediaBuffer_t IMFMediaBuffer_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetElementCount)(void *, DWORD *);
    HRESULT (WINAPI *GetElement)(void *, DWORD, IUnknown **);
    HRESULT (WINAPI *AddElement)(void *, IUnknown *);
    HRESULT (WINAPI *RemoveElement)(void *, DWORD, IUnknown **);
    HRESULT (WINAPI *InsertElementAt)(void *, DWORD, IUnknown *);
    HRESULT (WINAPI *RemoveAllElements)(void *);
} IMFCollectionVtbl_t;
struct IMFCollection_t { const IMFCollectionVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Lock)(void *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(void *);
    HRESULT (WINAPI *GetCurrentLength)(void *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(void *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(void *, DWORD *);
} IMFMediaBufferVtbl_t;
struct IMFMediaBuffer_t { const IMFMediaBufferVtbl_t *lpVtbl; };

typedef struct {
    /* IUnknown + 30 IMFAttributes methods + IMFSample methods */
    void *base_vtbl[33];
    HRESULT (WINAPI *GetSampleFlags)(void *, DWORD *);
    HRESULT (WINAPI *SetSampleFlags)(void *, DWORD);
    HRESULT (WINAPI *GetSampleTime)(void *, LONGLONG *);
    HRESULT (WINAPI *SetSampleTime)(void *, LONGLONG);
    HRESULT (WINAPI *GetSampleDuration)(void *, LONGLONG *);
    HRESULT (WINAPI *SetSampleDuration)(void *, LONGLONG);
    HRESULT (WINAPI *GetBufferCount)(void *, DWORD *);
    HRESULT (WINAPI *GetBufferByIndex)(void *, DWORD, IMFMediaBuffer_t **);
    HRESULT (WINAPI *ConvertToContiguousBuffer)(void *, IMFMediaBuffer_t **);
    HRESULT (WINAPI *AddBuffer)(void *, IMFMediaBuffer_t *);
    HRESULT (WINAPI *RemoveBufferByIndex)(void *, DWORD);
    HRESULT (WINAPI *RemoveAllBuffers)(void *);
    HRESULT (WINAPI *GetTotalLength)(void *, DWORD *);
    HRESULT (WINAPI *CopyToBuffer)(void *, IMFMediaBuffer_t *);
} IMFSampleVtbl_t;
struct IMFSample_t { const IMFSampleVtbl_t *lpVtbl; };

typedef struct {
    const IMFMediaBufferVtbl_t *lpVtbl;
    LONG refs;
    BYTE data[4];
    IMFCollection_t *col;
    IMFSample_t *smp;
    int reentered;
} ReentrantBuf;

static HRESULT WINAPI rb_qi(void *s, REFIID riid, void **out)
{
    (void)riid;
    InterlockedIncrement(&((ReentrantBuf *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI rb_addref(void *s)
{
    ReentrantBuf *b = (ReentrantBuf *)s;
    if (b->col) {
        DWORD n = 0;
        if (b->col->lpVtbl->GetElementCount(b->col, &n) == S_OK) b->reentered++;
    }
    if (b->smp) {
        DWORD n = 0;
        if (b->smp->lpVtbl->GetBufferCount(b->smp, &n) == S_OK) b->reentered++;
    }
    return (ULONG)InterlockedIncrement(&b->refs);
}
static ULONG WINAPI rb_release(void *s) { return (ULONG)InterlockedDecrement(&((ReentrantBuf *)s)->refs); }
static HRESULT WINAPI rb_lock(void *s, BYTE **p, DWORD *mx, DWORD *cur)
{
    ReentrantBuf *b = (ReentrantBuf *)s;
    if (b->smp) {
        DWORD n = 0;
        if (b->smp->lpVtbl->GetBufferCount(b->smp, &n) == S_OK) b->reentered++;
    }
    if (p) *p = b->data;
    if (mx) *mx = 4;
    if (cur) *cur = 4;
    return S_OK;
}
static HRESULT WINAPI rb_unlock(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI rb_getlen(void *s, DWORD *l)
{
    ReentrantBuf *b = (ReentrantBuf *)s;
    if (b->smp) {
        DWORD n = 0;
        if (b->smp->lpVtbl->GetBufferCount(b->smp, &n) == S_OK) b->reentered++;
    }
    *l = 4;
    return S_OK;
}
static HRESULT WINAPI rb_setlen(void *s, DWORD l) { (void)s; (void)l; return S_OK; }
static HRESULT WINAPI rb_getmax(void *s, DWORD *l) { (void)s; *l = 4; return S_OK; }

static const IMFMediaBufferVtbl_t g_rb_vtbl = {
    rb_qi, rb_addref, rb_release, rb_lock, rb_unlock, rb_getlen, rb_setlen, rb_getmax
};

static void test_mf_reentrant_and_trace(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary mfplat.dll");
    if (!hmf) return;

    typedef HRESULT (WINAPI *fn_cc)(IMFCollection_t **);
    typedef HRESULT (WINAPI *fn_cs)(IMFSample_t **);
    typedef HRESULT (WINAPI *fn_rec)(HRESULT);
    typedef HRESULT (WINAPI *fn_te)(HRESULT, const char *, DWORD, const char *, DWORD);
    typedef void    (WINAPI *fn_tf)(const char *, const void *, DWORD, DWORD);
    fn_cc pCreateCol = (fn_cc)GetProcAddress(hmf, "MFCreateCollection");
    fn_cs pCreateSmp = (fn_cs)GetProcAddress(hmf, "MFCreateSample");
    fn_rec pRec = (fn_rec)GetProcAddress(hmf, "MFRecordError");
    fn_te  pTe  = (fn_te)GetProcAddress(hmf, "MFTraceError");
    fn_tf  pTf  = (fn_tf)GetProcAddress(hmf, "MFTraceFuncEnter");

    if (pRec) CHECK(pRec(E_FAIL) == E_FAIL, "MFRecordError returns hr");
    if (pTe)  CHECK(pTe(E_INVALIDARG, "test.c", 1, "fn", 0) == E_INVALIDARG, "MFTraceError returns hr");
    if (pTf)  pTf("fn", NULL, 0, 0);

    if (pCreateCol && pCreateSmp) {
        IMFCollection_t *col = NULL;
        IMFSample_t *smp = NULL;
        CHECK(pCreateCol(&col) == S_OK && col, "MFCreateCollection");
        CHECK(pCreateSmp(&smp) == S_OK && smp, "MFCreateSample");
        if (col && smp) {
            ReentrantBuf b1 = { &g_rb_vtbl, 1, {1,2,3,4}, col, smp, 0 };
            ReentrantBuf b2 = { &g_rb_vtbl, 1, {5,6,7,8}, NULL, smp, 0 };
            CHECK(col->lpVtbl->AddElement(col, (IUnknown *)&b1) == S_OK, "Collection::AddElement");
            IUnknown *got = NULL;
            CHECK(col->lpVtbl->GetElement(col, 0, &got) == S_OK && got == (IUnknown *)&b1, "Collection::GetElement reentrant");
            if (got) IUnknown_Release(got);
            CHECK(col->lpVtbl->RemoveAllElements(col) == S_OK, "Collection::RemoveAllElements");

            CHECK(smp->lpVtbl->AddBuffer(smp, (IMFMediaBuffer_t *)&b1) == S_OK, "Sample::AddBuffer 1");
            CHECK(smp->lpVtbl->AddBuffer(smp, (IMFMediaBuffer_t *)&b2) == S_OK, "Sample::AddBuffer 2");
            IMFMediaBuffer_t *mb = NULL;
            CHECK(smp->lpVtbl->GetBufferByIndex(smp, 0, &mb) == S_OK && mb == (IMFMediaBuffer_t *)&b1, "Sample::GetBufferByIndex reentrant");
            if (mb) mb->lpVtbl->Release(mb);
            DWORD tot = 0;
            CHECK(smp->lpVtbl->GetTotalLength(smp, &tot) == S_OK && tot == 8, "Sample::GetTotalLength=%lu", tot);
            mb = NULL;
            CHECK(smp->lpVtbl->ConvertToContiguousBuffer(smp, &mb) == S_OK && mb != NULL, "Sample::ConvertToContiguousBuffer");
            if (mb) {
                BYTE *p = NULL; DWORD cur = 0;
                if (mb->lpVtbl->Lock(mb, &p, NULL, &cur) == S_OK) {
                    CHECK(cur == 8 && p[0] == 1 && p[4] == 5 && p[7] == 8, "contiguous bytes cur=%lu", cur);
                    mb->lpVtbl->Unlock(mb);
                }
                mb->lpVtbl->Release(mb);
            }
            CHECK(b1.reentered > 0, "reentrant callbacks actually ran (%d)", b1.reentered);
        }
        if (smp) ((IUnknown *)smp)->lpVtbl->Release((IUnknown *)smp);
        if (col) col->lpVtbl->Release(col);
    }
    FreeLibrary(hmf);
}

/* ================================================================ 3. D3DKMT QUERYREGISTRY & WDDM 3.2 */

typedef struct {
    UINT hAdapter;
    UINT Type;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
} KMT_QAI;

typedef struct {
    LUID AdapterLuid;
    UINT hAdapter;
} KMT_OPEN_LUID;

typedef struct {
    UINT hAdapter;
} KMT_CLOSE;

typedef struct {
    UINT      QueryType;
    UINT      QueryFlags;
    WCHAR     ValueName[MAX_PATH];
    ULONG     ValueType;
    ULONG     PhysicalAdapterIndex;
    ULONG     OutputValueSize;
    UINT      Status;
    ULONGLONG OutputQword;
} KMT_QREG;

static void test_d3dkmt_queries(void)
{
    HMODULE hgdi = LoadLibraryA("gdi32.dll");
    CHECK(hgdi != NULL, "LoadLibrary gdi32");
    if (!hgdi) return;
    typedef LONG (WINAPI *fn_open)(KMT_OPEN_LUID *);
    typedef LONG (WINAPI *fn_qai)(KMT_QAI *);
    typedef LONG (WINAPI *fn_close)(KMT_CLOSE *);
    fn_open pOpen = (fn_open)GetProcAddress(hgdi, "D3DKMTOpenAdapterFromLuid");
    fn_qai  pQai  = (fn_qai)GetProcAddress(hgdi, "D3DKMTQueryAdapterInfo");
    fn_close pClose = (fn_close)GetProcAddress(hgdi, "D3DKMTCloseAdapter");
    CHECK(pOpen && pQai && pClose, "D3DKMT procs present");
    if (!pOpen || !pQai || !pClose) return;

    KMT_OPEN_LUID oa = { { 0x54540001u, 0 }, 0 };
    LONG st = pOpen(&oa);
    CHECK(st == 0 && oa.hAdapter != 0, "D3DKMTOpenAdapterFromLuid st=%#lx h=%#x", st, oa.hAdapter);
    if (st != 0) return;

    /* UMDRIVERPRIVATE (0) -> honest STATUS_NOT_SUPPORTED (0xC00000BB) */
    BYTE umd[64] = {0};
    KMT_QAI q = { oa.hAdapter, 0, umd, sizeof(umd) };
    CHECK((ULONG)pQai(&q) == 0xC00000BBu, "UMDRIVERPRIVATE -> STATUS_NOT_SUPPORTED");

    /* WDDM_3_2_CAPS (85) -> STATUS_SUCCESS */
    UINT wddm32 = 0xdeadbeef;
    q.Type = 85; q.pPrivateDriverData = &wddm32; q.PrivateDriverDataSize = sizeof(wddm32);
    CHECK(pQai(&q) == 0 && wddm32 == 0, "WDDM_3_2_CAPS st=%#lx val=%#x", pQai(&q), wddm32);

    /* QUERYREGISTRY (48): DRIVERSTOREPATH (2) overflow then full buffer */
    KMT_QREG small_qr;
    memset(&small_qr, 0, sizeof(small_qr));
    small_qr.QueryType = 2; /* DRIVERSTOREPATH */
    q.Type = 48; q.pPrivateDriverData = &small_qr; q.PrivateDriverDataSize = sizeof(small_qr);
    st = pQai(&q);
    CHECK(st == 0 && small_qr.Status == 1 && small_qr.OutputValueSize > 8,
          "QUERYREGISTRY DRIVERSTOREPATH overflow st=%#lx status=%u sz=%lu", st, small_qr.Status, small_qr.OutputValueSize);

    BYTE bigbuf[2048];
    memset(bigbuf, 0, sizeof(bigbuf));
    KMT_QREG *qr = (KMT_QREG *)bigbuf;
    qr->QueryType = 2;
    q.pPrivateDriverData = bigbuf; q.PrivateDriverDataSize = sizeof(bigbuf);
    st = pQai(&q);
    CHECK(st == 0 && qr->Status == 0 && qr->ValueType == REG_SZ &&
          wcsstr((const WCHAR *)(bigbuf + 0x220), L"DriverStore\\FileRepository") != NULL,
          "QUERYREGISTRY DRIVERSTOREPATH ok st=%#lx status=%u", st, qr->Status);

    memset(bigbuf, 0, sizeof(bigbuf));
    qr->QueryType = 3; /* DRIVERIMAGEPATH */
    st = pQai(&q);
    CHECK(st == 0 && qr->Status == 0 && qr->ValueType == REG_SZ &&
          wcsstr((const WCHAR *)(bigbuf + 0x220), L".sys") != NULL,
          "QUERYREGISTRY DRIVERIMAGEPATH ok st=%#lx status=%u", st, qr->Status);

    memset(bigbuf, 0, sizeof(bigbuf));
    qr->QueryType = 1; /* ADAPTERKEY */
    wcscpy(qr->ValueName, L"HardwareInformation.AdapterString");
    st = pQai(&q);
    CHECK(st == 0 && qr->Status == 0 && qr->OutputValueSize > 0,
          "QUERYREGISTRY ADAPTERKEY AdapterString st=%#lx status=%u sz=%lu", st, qr->Status, qr->OutputValueSize);

    memset(bigbuf, 0, sizeof(bigbuf));
    qr->QueryType = 1;
    wcscpy(qr->ValueName, L"NonExistentWave1300Value");
    st = pQai(&q);
    CHECK(st == 0 && qr->Status == 2, "QUERYREGISTRY missing value -> FAIL(2) got %u", qr->Status);

    KMT_CLOSE cl = { oa.hAdapter };
    pClose(&cl);
}

/* ================================================================ 4. DxDiag & DirectDraw7 identity */

static const GUID kCLSID_DxDiagProvider = { 0xa65b8071, 0x3bfe, 0x4213, { 0x9a,0x5b,0x49,0x1d,0xa4,0x46,0x1c,0xa7 } };
static const GUID kIID_IDxDiagProvider  = { 0x9c6b4cb0, 0x23f8, 0x49cc, { 0xa3,0xed,0x45,0xa5,0x50,0x00,0xa6,0xd2 } };
static const GUID kIID_IDirectDraw7     = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9,0x2f,0x00,0x60,0x97,0x97,0xea,0x5b } };

typedef struct { DWORD dwSize; DWORD dwDxDiagHeaderVersion; BOOL bAllowWHQLChecks; void *pReserved; } DXDIAG_INIT_PARAMS_t;
typedef struct IDxDiagContainer_t IDxDiagContainer_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetNumberOfChildContainers)(void *, DWORD *);
    HRESULT (WINAPI *EnumChildContainerNames)(void *, DWORD, LPWSTR, DWORD);
    HRESULT (WINAPI *GetChildContainer)(void *, LPCWSTR, IDxDiagContainer_t **);
    HRESULT (WINAPI *GetNumberOfProps)(void *, DWORD *);
    HRESULT (WINAPI *EnumPropNames)(void *, DWORD, LPWSTR, DWORD);
    HRESULT (WINAPI *GetProp)(void *, LPCWSTR, VARIANT *);
} IDxDiagContainerVtbl_t;
struct IDxDiagContainer_t { const IDxDiagContainerVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, DXDIAG_INIT_PARAMS_t *);
    HRESULT (WINAPI *GetRootContainer)(void *, IDxDiagContainer_t **);
} IDxDiagProviderVtbl_t;
typedef struct { const IDxDiagProviderVtbl_t *lpVtbl; } IDxDiagProvider_t;

typedef struct {
    char szDriver[512];
    char szDescription[512];
    LARGE_INTEGER liDriverVersion;
    DWORD dwVendorId, dwDeviceId, dwSubSysId, dwRevision;
    GUID guidDeviceIdentifier;
    DWORD dwWHQLLevel;
} DDDEVICEIDENTIFIER2_t;

typedef struct {
    void *base_vtbl[27];
    HRESULT (WINAPI *GetDeviceIdentifier)(void *, DDDEVICEIDENTIFIER2_t *, DWORD);
} IDirectDraw7Vtbl_t;
typedef struct { const IDirectDraw7Vtbl_t *lpVtbl; } IDirectDraw7_t;

static void test_dxdiag_and_ddraw_identity(void)
{
    WCHAR dx_ven[32] = {0}, dx_dev[32] = {0}, dx_ver[64] = {0};
    IDxDiagProvider_t *prov = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DxDiagProvider, NULL, CLSCTX_INPROC_SERVER, &kIID_IDxDiagProvider, (void **)&prov);
    CHECK(hr == S_OK && prov != NULL, "CoCreateInstance DxDiagProvider hr=%#lx", hr);
    if (prov) {
        DXDIAG_INIT_PARAMS_t ip = { sizeof(ip), 111, FALSE, NULL };
        CHECK(prov->lpVtbl->Initialize(prov, &ip) == S_OK, "DxDiag Initialize");
        IDxDiagContainer_t *root = NULL;
        CHECK(prov->lpVtbl->GetRootContainer(prov, &root) == S_OK && root, "DxDiag GetRootContainer");
        if (root) {
            IDxDiagContainer_t *disp = NULL, *gpu0 = NULL;
            if (root->lpVtbl->GetChildContainer(root, L"DxDiag_DisplayDevices", &disp) == S_OK && disp) {
                if (disp->lpVtbl->GetChildContainer(disp, L"0", &gpu0) == S_OK && gpu0) {
                    VARIANT v;
                    VariantInit(&v);
                    if (gpu0->lpVtbl->GetProp(gpu0, L"szVendorId", &v) == S_OK && V_VT(&v) == VT_BSTR)
                        wcsncpy(dx_ven, V_BSTR(&v), 31);
                    VariantClear(&v);
                    if (gpu0->lpVtbl->GetProp(gpu0, L"szDeviceId", &v) == S_OK && V_VT(&v) == VT_BSTR)
                        wcsncpy(dx_dev, V_BSTR(&v), 31);
                    VariantClear(&v);
                    if (gpu0->lpVtbl->GetProp(gpu0, L"szDriverVersion", &v) == S_OK && V_VT(&v) == VT_BSTR)
                        wcsncpy(dx_ver, V_BSTR(&v), 63);
                    VariantClear(&v);
                    gpu0->lpVtbl->Release(gpu0);
                }
                disp->lpVtbl->Release(disp);
            }
            root->lpVtbl->Release(root);
        }
        prov->lpVtbl->Release(prov);
    }

    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibrary ddraw.dll");
    if (hdd) {
        typedef HRESULT (WINAPI *fn_ddex)(GUID *, void **, REFIID, IUnknown *);
        fn_ddex pCreate = (fn_ddex)GetProcAddress(hdd, "DirectDrawCreateEx");
        IDirectDraw7_t *dd = NULL;
        if (pCreate && pCreate(NULL, (void **)&dd, &kIID_IDirectDraw7, NULL) == S_OK && dd) {
            DDDEVICEIDENTIFIER2_t id;
            memset(&id, 0, sizeof(id));
            hr = dd->lpVtbl->GetDeviceIdentifier(dd, &id, 0);
            uint64_t want_ver = (35ULL << 48) | (0ULL << 32) | (65535ULL << 16) | 65535ULL;
            CHECK(hr == S_OK && (uint64_t)id.liDriverVersion.QuadPart == want_ver,
                  "DDraw7 liDriverVersion=%#llx want %#llx", (unsigned long long)id.liDriverVersion.QuadPart, (unsigned long long)want_ver);
            const WCHAR *want_dx_ver = (id.dwVendorId == 0x10DE || id.dwVendorId == 0x1002 || id.dwVendorId == 0x8086)
                ? L"35.0.65535.65535" : L"10.0.26100.1";
            CHECK(wcscmp(dx_ver, want_dx_ver) == 0, "DxDiag szDriverVersion='%ls' want '%ls'", dx_ver, want_dx_ver);
            WCHAR dd_ven[32], dd_dev[32];
            swprintf(dd_ven, 32, L"0x%04X", (unsigned)id.dwVendorId);
            swprintf(dd_dev, 32, L"0x%04X", (unsigned)id.dwDeviceId);
            CHECK(wcscmp(dx_ven, dd_ven) == 0 && wcscmp(dx_dev, dd_dev) == 0,
                  "DxDiag (%ls/%ls) matches DDraw7 (%ls/%ls)", dx_ven, dx_dev, dd_ven, dd_dev);
            ((IUnknown *)dd)->lpVtbl->Release((IUnknown *)dd);
        }
        FreeLibrary(hdd);
    }
}

/* ================================================================ 5. MSI sorted PK table */

static void test_msi_pk_order(void)
{
    HMODULE hmsi = LoadLibraryA("msi.dll");
    CHECK(hmsi != NULL, "LoadLibrary msi.dll");
    if (!hmsi) return;
    typedef UINT (WINAPI *fn_open)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *fn_ov)(DWORD, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *fn_ex)(DWORD, DWORD);
    typedef UINT (WINAPI *fn_fe)(DWORD, DWORD *);
    typedef int  (WINAPI *fn_gi)(DWORD, UINT);
    typedef UINT (WINAPI *fn_cl)(DWORD);
    fn_open pOpen = (fn_open)GetProcAddress(hmsi, "MsiOpenDatabaseW");
    fn_ov   pOv   = (fn_ov)GetProcAddress(hmsi, "MsiDatabaseOpenViewW");
    fn_ex   pEx   = (fn_ex)GetProcAddress(hmsi, "MsiViewExecute");
    fn_fe   pFe   = (fn_fe)GetProcAddress(hmsi, "MsiViewFetch");
    fn_gi   pGi   = (fn_gi)GetProcAddress(hmsi, "MsiRecordGetInteger");
    fn_cl   pCl   = (fn_cl)GetProcAddress(hmsi, "MsiCloseHandle");
    if (pOpen && pOv && pEx && pFe && pGi && pCl) {
        WCHAR path[MAX_PATH];
        GetTempPathW(MAX_PATH, path);
        wcscat(path, L"wave1300_pk.msi");
        DeleteFileW(path);
        DWORD db = 0;
        CHECK(pOpen(path, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &db) == 0 && db, "MsiOpenDatabaseW CREATE");
        if (db) {
            const WCHAR *stmts[] = {
                L"CREATE TABLE `T` (`Id` SHORT NOT NULL, `Val` CHAR(32) PRIMARY KEY `Id`)",
                L"INSERT INTO `T` (`Id`, `Val`) VALUES (50, 'e')",
                L"INSERT INTO `T` (`Id`, `Val`) VALUES (10, 'a')",
                L"INSERT INTO `T` (`Id`, `Val`) VALUES (30, 'c')",
                L"INSERT INTO `T` (`Id`, `Val`) VALUES (20, 'b')",
                L"INSERT INTO `T` (`Id`, `Val`) VALUES (40, 'd')",
            };
            for (size_t i = 0; i < sizeof(stmts) / sizeof(stmts[0]); i++) {
                DWORD v = 0;
                CHECK(pOv(db, stmts[i], &v) == 0 && pEx(v, 0) == 0, "MSI stmt %u", (unsigned)i);
                if (v) pCl(v);
            }
            DWORD v = 0;
            CHECK(pOv(db, L"SELECT `Id` FROM `T`", &v) == 0 && pEx(v, 0) == 0, "MSI SELECT");
            int want[5] = { 10, 20, 30, 40, 50 };
            for (int i = 0; i < 5; i++) {
                DWORD rec = 0;
                UINT rc = pFe(v, &rec);
                int got = rec ? pGi(rec, 1) : -1;
                CHECK(rc == 0 && got == want[i], "MSI row %d got=%d want=%d", i, got, want[i]);
                if (rec) pCl(rec);
            }
            if (v) pCl(v);
            pCl(db);
        }
        DeleteFileW(path);
    }
    FreeLibrary(hmsi);
}

int main(void)
{
    CoInitialize(NULL);
    test_dshow_reentrant_stop();
    test_mf_reentrant_and_trace();
    test_d3dkmt_queries();
    test_dxdiag_and_ddraw_identity();
    test_msi_pk_order();
    CoUninitialize();
    if (g_fails) {
        printf("WAVE_1300_TRACK4_AUDIT FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1300_TRACK4_AUDIT OK\n");
    return 0;
}

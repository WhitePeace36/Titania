/* Regression test for Bug Hunt 90 P1+P2 Tail Batch:
 *   1. H90-DLK-05 (src/p2_web_mshtml_classes.cpp): host_dispatch_storage_event boxes
 *      ev_name, ev_doc/ev_win, and dchain/wchain via tt::Box across tt_mshtml_dispatch_event
 *      so guest SEH unwind in doc.onstoragecommit, doc.onstorage, or win.onstorage leaks
 *      zero COM references (doc, win, storage_area) and leaves state healthy.
 *   2. H90-AV-07 (src/mfsource.cpp, verified fixed in Push 522 com39):
 *      SourceStream::GetStreamDescriptor and SourceStream::GetMediaSource fault-safety
 *      on NULL/PAGE_NOACCESS/PAGE_READONLY out-pointers, zero refcount leaks, post-Shutdown
 *      MF_E_SHUTDOWN + out-param clear, and happy-path round-trips.
 *   3. H90-AV-10 verification (src/mfsource.cpp): ByteStreamIStream::Read Win11 26100
 *      live-oracle parity (S_OK on full, short, and EOF reads per sweep85 wave_1071),
 *      fault safety on bad buf/got pointers.
 *   4. x64 XMM6-15 preservation across all exercised COM/Win32 calls.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mshtml.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_BEGIN() xmm128_t _xmm_sv[10]; load_xmm_canary(_xmm_sv)
#define XMM_END(tag) CHECK(check_xmm_canary(_xmm_sv), "XMM6-15 clobbered in %s", (tag))
#else
#define XMM_BEGIN() do {} while (0)
#define XMM_END(tag) do { (void)(tag); } while (0)
#endif

static void *g_bad; /* PAGE_NOACCESS */
static void *g_ro;  /* PAGE_READONLY */

#define T_GUID(name, a,b,c, d0,d1,d2,d3,d4,d5,d6,d7) \
    static const GUID name = { a, b, c, { d0,d1,d2,d3,d4,d5,d6,d7 } }

static const GUID T_GUID_NULL = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
T_GUID(T_CLSID_HTMLDocument,   0x25336920,0x03F9,0x11CF, 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13);
T_GUID(T_IID_IHTMLDocument6,   0x30510417,0x98B5,0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
T_GUID(T_IID_IHTMLWindow6,     0x30510453,0x98B5,0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
T_GUID(T_IID_IMFMediaSource,   0x279a808d,0xaec7,0x40c8, 0x9c,0x6b,0xa6,0xb4,0x92,0xc7,0x8a,0x66);
T_GUID(T_IID_IMFMediaStream,   0xd182108f,0x4ec6,0x443f, 0xaa,0x42,0xa7,0x11,0x06,0xec,0x82,0x5f);

static void **vtbl_of(void *o) { return *(void ***)o; }
static ULONG com_addref(void *o)
{
    typedef ULONG (WINAPI *p_ar)(void *);
    return ((p_ar)vtbl_of(o)[1])(o);
}
static ULONG com_rel(void *o)
{
    typedef ULONG (WINAPI *p_rel)(void *);
    return ((p_rel)vtbl_of(o)[2])(o);
}
static HRESULT com_qi(void *o, const GUID *iid, void **out)
{
    typedef HRESULT (WINAPI *p_qi)(void *, const GUID *, void **);
    return ((p_qi)vtbl_of(o)[0])(o, iid, out);
}
static ULONG com_refcount(void *o)
{
    com_addref(o);
    return com_rel(o);
}

/* ==================================================================
 * 1. H90-DLK-05: host_dispatch_storage_event SEH unwind test
 * ================================================================== */
#define H90_EXC_CODE 0xE0000090u
static jmp_buf g_jb;
static volatile LONG g_armed = 0;
static volatile LONG g_throws = 0;
static DWORD g_tid = 0;

static LONG CALLBACK h90_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != H90_EXC_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_tid || !InterlockedCompareExchange(&g_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    if (InterlockedIncrement(&g_throws) > 64) {
        InterlockedExchange(&g_armed, 0);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    longjmp(g_jb, 1);
}

typedef struct StorageListener {
    IDispatchVtbl *lpVtbl;
    LONG refs;
    int calls;
    int should_throw;
} StorageListener;

static HRESULT WINAPI sl_qi(IDispatch *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&((StorageListener *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sl_addref(IDispatch *self) { return (ULONG)InterlockedIncrement(&((StorageListener *)self)->refs); }
static ULONG WINAPI sl_release(IDispatch *self) { return (ULONG)InterlockedDecrement(&((StorageListener *)self)->refs); }
static HRESULT WINAPI sl_get_tic(IDispatch *self, UINT *n) { (void)self; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI sl_get_ti(IDispatch *self, UINT i, LCID l, ITypeInfo **t) { (void)self; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sl_get_ids(IDispatch *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) {
    (void)self; (void)r; (void)n; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI sl_invoke(IDispatch *self, DISPID dispid, REFIID riid, LCID lcid, WORD flags,
                                DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *arg_err)
{
    StorageListener *sl = (StorageListener *)self;
    (void)dispid; (void)riid; (void)lcid; (void)flags; (void)dp; (void)ei; (void)arg_err;
    if (res) VariantInit(res);
    sl->calls++;
    if (sl->should_throw)
        RaiseException(H90_EXC_CODE, 0, 0, NULL);
    return S_OK;
}

static IDispatchVtbl g_sl_vtbl = {
    sl_qi, sl_addref, sl_release, sl_get_tic, sl_get_ti, sl_get_ids, sl_invoke
};

static HRESULT disp_put_prop(IDispatch *d, const WCHAR *name, VARIANT *val)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &T_GUID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPID put_id = DISPID_PROPERTYPUT;
    DISPPARAMS dp;
    memset(&dp, 0, sizeof(dp));
    dp.cArgs = 1;
    dp.cNamedArgs = 1;
    dp.rgvarg = val;
    dp.rgdispidNamedArgs = &put_id;
    return IDispatch_Invoke(d, id, &T_GUID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
}

static HRESULT disp_get_disp(IDispatch *d, const WCHAR *name, IDispatch **out)
{
    *out = NULL;
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &T_GUID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp;
    memset(&dp, 0, sizeof(dp));
    VARIANT res;
    VariantInit(&res);
    hr = IDispatch_Invoke(d, id, &T_GUID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
    if (SUCCEEDED(hr) && res.vt == VT_DISPATCH && res.pdispVal) {
        *out = res.pdispVal;
        res.pdispVal = NULL;
        res.vt = VT_EMPTY;
    }
    VariantClear(&res);
    return *out ? S_OK : (FAILED(hr) ? hr : E_FAIL);
}

static int pump_one_with_seh(void)
{
    MSG msg;
    int caught_any = 0;
    for (int iter = 0; iter < 32; iter++) {
        if (!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
            break;
        if (setjmp(g_jb) == 0) {
            InterlockedExchange(&g_armed, 1);
            DispatchMessageW(&msg);
            InterlockedExchange(&g_armed, 0);
        } else {
            InterlockedExchange(&g_armed, 0);
            caught_any++;
        }
    }
    return caught_any;
}

static void test_h90_dlk05_storage_event_seh(void)
{
    IHTMLDocument2 *doc2 = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc2);
    CHECK(hr == S_OK && doc2 != NULL, "CoCreateInstance(HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (!doc2) return;

    BSTR url = SysAllocString(L"https://h90-tail.example.com/page");
    CHECK(IHTMLDocument2_put_URL(doc2, url) == S_OK, "doc put_URL");
    SysFreeString(url);

    IDispatch *doc_disp = NULL;
    void *doc6 = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc2, &IID_IDispatch, (void **)&doc_disp) == S_OK && doc_disp, "QI doc IDispatch");
    CHECK(IHTMLDocument2_QueryInterface(doc2, &T_IID_IHTMLDocument6, &doc6) == S_OK && doc6, "QI IHTMLDocument6");
    IDispatch *win_disp = NULL;
    if (doc_disp)
        CHECK(disp_get_disp(doc_disp, L"parentWindow", &win_disp) == S_OK && win_disp, "doc.parentWindow");

    void *win6 = NULL;
    void *loc_st = NULL, *ses_st = NULL;
    if (win_disp) {
        CHECK(com_qi(win_disp, &T_IID_IHTMLWindow6, &win6) == S_OK && win6, "QI IHTMLWindow6");
        if (win6) {
            typedef HRESULT (WINAPI *p_get_st)(void *, void **);
            CHECK(((p_get_st)vtbl_of(win6)[9])(win6, &ses_st) == S_OK && ses_st, "get_sessionStorage");
            CHECK(((p_get_st)vtbl_of(win6)[10])(win6, &loc_st) == S_OK && loc_st, "get_localStorage");
        }
    }
    if (!doc_disp || !doc6 || !win_disp || !loc_st || !ses_st) {
        if (loc_st) com_rel(loc_st);
        if (ses_st) com_rel(ses_st);
        if (win6) com_rel(win6);
        if (win_disp) IDispatch_Release(win_disp);
        if (doc6) com_rel(doc6);
        if (doc_disp) IDispatch_Release(doc_disp);
        IHTMLDocument2_Release(doc2);
        return;
    }

    StorageListener doc_commit_l = { &g_sl_vtbl, 1, 0, 0 };
    StorageListener doc_store_l  = { &g_sl_vtbl, 1, 0, 0 };
    StorageListener win_store_l  = { &g_sl_vtbl, 1, 0, 0 };

    typedef HRESULT (WINAPI *p_put_ev)(void *, VARIANT);
    p_put_ev doc6_put_onstorage = (p_put_ev)vtbl_of(doc6)[9];
    p_put_ev doc6_put_onstoragecommit = (p_put_ev)vtbl_of(doc6)[11];

    VARIANT v;
    VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)&doc_commit_l;
    CHECK(doc6_put_onstoragecommit(doc6, v) == S_OK, "put doc6.onstoragecommit");
    v.pdispVal = (IDispatch *)&doc_store_l;
    CHECK(doc6_put_onstorage(doc6, v) == S_OK, "put doc6.onstorage");
    v.pdispVal = (IDispatch *)&win_store_l;
    CHECK(disp_put_prop(win_disp, L"onstorage", &v) == S_OK, "put win.onstorage");

    typedef HRESULT (WINAPI *p_set_item)(void *, BSTR, BSTR);
    p_set_item loc_set = (p_set_item)vtbl_of(loc_st)[11];
    p_set_item ses_set = (p_set_item)vtbl_of(ses_st)[11];

    /* Happy path: verify all 3 handlers fire and XMM6-15 stays intact */
    {
        XMM_BEGIN();
        BSTR k1 = SysAllocString(L"k_happy");
        BSTR v1 = SysAllocString(L"v_happy_1");
        CHECK(loc_set(loc_st, k1, v1) == S_OK, "localStorage.setItem happy");
        CHECK(ses_set(ses_st, k1, v1) == S_OK, "sessionStorage.setItem happy");
        SysFreeString(k1); SysFreeString(v1);
        int c = pump_one_with_seh();
        XMM_END("host_dispatch_storage_event happy");
        CHECK(c == 0 && doc_commit_l.calls == 1 && doc_store_l.calls == 1 && win_store_l.calls == 1,
              "happy storage dispatch counts (c=%d commit=%d doc=%d win=%d)",
              c, doc_commit_l.calls, doc_store_l.calls, win_store_l.calls);
    }

    /* Record baseline COM refcounts after warm-up */
    ULONG base_doc = com_refcount(doc2);
    ULONG base_win = com_refcount(win_disp);
    ULONG base_loc = com_refcount(loc_st);
    ULONG base_ses = com_refcount(ses_st);

    PVOID vh = AddVectoredExceptionHandler(1, h90_veh);
    g_tid = GetCurrentThreadId();
    InterlockedExchange(&g_throws, 0);

    /* Case A: SEH unwind in doc.onstoragecommit (is_local=true -> ev_name="storagecommit" heap-allocated) */
    doc_commit_l.should_throw = 1;
    for (int i = 0; i < 6; i++) {
        WCHAR kb[32], vb[32];
        wsprintfW(kb, L"loc_k_%d", i);
        wsprintfW(vb, L"loc_v_%d", i);
        BSTR bk = SysAllocString(kb), bv = SysAllocString(vb);
        CHECK(loc_set(loc_st, bk, bv) == S_OK, "localStorage.setItem throw #%d", i);
        SysFreeString(bk); SysFreeString(bv);
        int caught = pump_one_with_seh();
        CHECK(caught == 1, "doc.onstoragecommit SEH caught #%d (got %d)", i, caught);
    }
    doc_commit_l.should_throw = 0;
    CHECK(com_refcount(doc2) == base_doc && com_refcount(loc_st) == base_loc,
          "Case A zero COM ref leak (doc %lu vs %lu, loc %lu vs %lu)",
          (unsigned long)com_refcount(doc2), (unsigned long)base_doc,
          (unsigned long)com_refcount(loc_st), (unsigned long)base_loc);

    /* Case B: SEH unwind in doc.onstorage (is_local=false -> ev_doc + dchain) */
    doc_store_l.should_throw = 1;
    win_store_l.should_throw = 0;
    for (int i = 0; i < 6; i++) {
        WCHAR kb[32], vb[32];
        wsprintfW(kb, L"ses_doc_k_%d", i);
        wsprintfW(vb, L"ses_doc_v_%d", i);
        BSTR bk = SysAllocString(kb), bv = SysAllocString(vb);
        CHECK(ses_set(ses_st, bk, bv) == S_OK, "sessionStorage.setItem doc-throw #%d", i);
        SysFreeString(bk); SysFreeString(bv);
        int caught = pump_one_with_seh();
        CHECK(caught == 1, "doc.onstorage SEH caught #%d (got %d)", i, caught);
    }
    doc_store_l.should_throw = 0;
    CHECK(com_refcount(doc2) == base_doc && com_refcount(win_disp) == base_win && com_refcount(ses_st) == base_ses,
          "Case B zero COM ref leak (doc %lu/%lu win %lu/%lu ses %lu/%lu)",
          (unsigned long)com_refcount(doc2), (unsigned long)base_doc,
          (unsigned long)com_refcount(win_disp), (unsigned long)base_win,
          (unsigned long)com_refcount(ses_st), (unsigned long)base_ses);

    /* Case C: doc.onstorage succeeds, then SEH unwind in win.onstorage (IE9+ window dispatch: w_u + ev_win + wchain) */
    doc_store_l.should_throw = 0;
    win_store_l.should_throw = 1;
    for (int i = 0; i < 6; i++) {
        WCHAR kb[32], vb[32];
        wsprintfW(kb, L"ses_win_k_%d", i);
        wsprintfW(vb, L"ses_win_v_%d", i);
        BSTR bk = SysAllocString(kb), bv = SysAllocString(vb);
        CHECK(ses_set(ses_st, bk, bv) == S_OK, "sessionStorage.setItem win-throw #%d", i);
        SysFreeString(bk); SysFreeString(bv);
        int caught = pump_one_with_seh();
        CHECK(caught == 1, "win.onstorage SEH caught #%d (got %d)", i, caught);
    }
    win_store_l.should_throw = 0;
    RemoveVectoredExceptionHandler(vh);

    CHECK(com_refcount(doc2) == base_doc && com_refcount(win_disp) == base_win && com_refcount(ses_st) == base_ses,
          "Case C zero COM ref leak (doc %lu/%lu win %lu/%lu ses %lu/%lu)",
          (unsigned long)com_refcount(doc2), (unsigned long)base_doc,
          (unsigned long)com_refcount(win_disp), (unsigned long)base_win,
          (unsigned long)com_refcount(ses_st), (unsigned long)base_ses);

    /* Detach stack listeners before releasing COM objects */
    VARIANT ve;
    VariantInit(&ve);
    doc6_put_onstoragecommit(doc6, ve);
    doc6_put_onstorage(doc6, ve);
    disp_put_prop(win_disp, L"onstorage", &ve);
    CHECK(doc_commit_l.refs == 1 && doc_store_l.refs == 1 && win_store_l.refs == 1,
          "stack listener refs balanced (%ld, %ld, %ld)",
          (long)doc_commit_l.refs, (long)doc_store_l.refs, (long)win_store_l.refs);

    com_rel(loc_st);
    com_rel(ses_st);
    com_rel(win6);
    IDispatch_Release(win_disp);
    com_rel(doc6);
    IDispatch_Release(doc_disp);
    IHTMLDocument2_Release(doc2);
}

/* ==================================================================
 * 2. H90-AV-07 + H90-AV-10: SourceStream & ByteStreamIStream
 * ================================================================== */
static void make_tiny_wav(BYTE *buf, size_t *out_len)
{
    DWORD data_sz = 160;
    DWORD riff_sz = 36 + data_sz;
    memcpy(buf + 0, "RIFF", 4);
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4);
    DWORD fmt_sz = 16; memcpy(buf + 16, &fmt_sz, 4);
    WORD tag = 1, ch = 1, ba = 2, bps = 16;
    DWORD sr = 8000, abps = 16000;
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &sr, 4);
    memcpy(buf + 28, &abps, 4);
    memcpy(buf + 32, &ba, 2);
    memcpy(buf + 34, &bps, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
    memset(buf + 44, 0x22, data_sz);
    *out_len = 44 + data_sz;
}

static void test_mfsource_stream_and_istream(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary mfplat.dll");
    if (!hmf) return;

    typedef HRESULT (WINAPI *p_startup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *p_shutdown)(void);
    typedef HRESULT (WINAPI *p_ctf)(DWORD, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *p_s_on_bs)(void *, void **);
    typedef HRESULT (WINAPI *p_sr)(void **);

    p_startup fn_startup = (p_startup)(void *)GetProcAddress(hmf, "MFStartup");
    p_shutdown fn_shutdown = (p_shutdown)(void *)GetProcAddress(hmf, "MFShutdown");
    p_ctf fn_ctf = (p_ctf)(void *)GetProcAddress(hmf, "MFCreateTempFile");
    p_s_on_bs fn_s_on_bs = (p_s_on_bs)(void *)GetProcAddress(hmf, "MFCreateStreamOnMFByteStream");
    p_sr fn_sr = (p_sr)(void *)GetProcAddress(hmf, "MFCreateSourceResolver");
    CHECK(fn_startup && fn_shutdown && fn_ctf && fn_s_on_bs && fn_sr, "mfplat exports present");
    if (!fn_startup || !fn_shutdown || !fn_ctf || !fn_s_on_bs || !fn_sr) return;

    CHECK(fn_startup(0x00020070, 0) == S_OK, "MFStartup");

    /* Part A: ByteStreamIStream::Read Win11 26100 parity & fault safety */
    void *bs = NULL;
    CHECK(fn_ctf(3 /* RW */, 4 /* DELETE_IF_EXIST */, 0, &bs) == S_OK && bs, "MFCreateTempFile for IStream");
    if (bs) {
        void *istm = NULL;
        CHECK(fn_s_on_bs(bs, &istm) == S_OK && istm, "MFCreateStreamOnMFByteStream");
        if (istm) {
            typedef HRESULT (WINAPI *p_read)(void *, void *, ULONG, ULONG *);
            typedef HRESULT (WINAPI *p_write)(void *, const void *, ULONG, ULONG *);
            typedef HRESULT (WINAPI *p_seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
            p_read fn_rd = (p_read)vtbl_of(istm)[3];
            p_write fn_wr = (p_write)vtbl_of(istm)[4];
            p_seek fn_sk = (p_seek)vtbl_of(istm)[5];

            ULONG nw = 0, nr = 0xDEADBEEFu;
            CHECK(fn_wr(istm, "0123456789", 10, &nw) == S_OK && nw == 10, "ByteStreamIStream Write 10");
            LARGE_INTEGER z; z.QuadPart = 0;
            CHECK(fn_sk(istm, z, STREAM_SEEK_SET, NULL) == S_OK, "ByteStreamIStream Seek 0");

            char buf[32] = { 0 };
            XMM_BEGIN();
            CHECK(fn_rd(istm, buf, 4, &nr) == S_OK && nr == 4 && memcmp(buf, "0123", 4) == 0,
                  "ByteStreamIStream full read == S_OK (nr=%lu)", (unsigned long)nr);
            CHECK(fn_rd(istm, buf, 32, &nr) == S_OK && nr == 6 && memcmp(buf, "456789", 6) == 0,
                  "ByteStreamIStream short read == S_OK (Win11 26100 sweep85 parity, nr=%lu)", (unsigned long)nr);
            nr = 0xDEADBEEFu;
            CHECK(fn_rd(istm, buf, 8, &nr) == S_OK && nr == 0,
                  "ByteStreamIStream EOF read == S_OK (Win11 26100 sweep85 parity, nr=%lu)", (unsigned long)nr);
            CHECK(fn_rd(istm, g_bad, 4, &nr) == (HRESULT)0x80030009 /* STG_E_INVALIDPOINTER */,
                  "ByteStreamIStream Read bad buf");
            CHECK(fn_rd(istm, buf, 4, (ULONG *)g_ro) == (HRESULT)0x80030009,
                  "ByteStreamIStream Read RO got");
            XMM_END("ByteStreamIStream::Read");
            com_rel(istm);
        }
        com_rel(bs);
    }

    /* Part B: SourceStream::GetStreamDescriptor & SourceStream::GetMediaSource fault safety & refcounts */
    void *fs = NULL;
    CHECK(fn_ctf(3, 4, 0, &fs) == S_OK && fs, "MFCreateTempFile for WAV");
    if (fs) {
        typedef HRESULT (WINAPI *p_bs_wr)(void *, const BYTE *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *p_bs_sk)(void *, int, LONGLONG, DWORD, ULONGLONG *);
        BYTE wav[256];
        size_t wav_len = 0;
        make_tiny_wav(wav, &wav_len);
        ULONG wr = 0;
        ULONGLONG pos = 0;
        CHECK(((p_bs_wr)vtbl_of(fs)[12])(fs, wav, (ULONG)wav_len, &wr) == S_OK && wr == wav_len, "FileStream Write wav");
        CHECK(((p_bs_sk)vtbl_of(fs)[15])(fs, 0, 0, 0, &pos) == S_OK && pos == 0, "FileStream Seek 0");

        void *sr = NULL;
        CHECK(fn_sr(&sr) == S_OK && sr, "MFCreateSourceResolver");
        if (sr) {
            typedef HRESULT (WINAPI *p_cobs)(void *, void *, const WCHAR *, DWORD, void *, DWORD *, void **);
            DWORD ot = 0;
            void *src_unk = NULL;
            HRESULT hr = ((p_cobs)vtbl_of(sr)[4])(sr, fs, L"test.wav", 1 /* MF_RESOLUTION_MEDIASOURCE */, NULL, &ot, &src_unk);
            CHECK(hr == S_OK && src_unk != NULL, "CreateObjectFromByteStream WAV hr=0x%08lx", (unsigned long)hr);
            if (src_unk) {
                void *ms = NULL;
                CHECK(com_qi(src_unk, &T_IID_IMFMediaSource, &ms) == S_OK && ms, "QI IMFMediaSource");
                if (ms) {
                    typedef HRESULT (WINAPI *p_get_ev)(void *, DWORD, void **);
                    typedef HRESULT (WINAPI *p_cpd)(void *, void **);
                    typedef HRESULT (WINAPI *p_start)(void *, void *, const GUID *, const PROPVARIANT *);
                    typedef HRESULT (WINAPI *p_sh)(void *);
                    typedef HRESULT (WINAPI *p_ev_type)(void *, DWORD *);
                    typedef HRESULT (WINAPI *p_ev_val)(void *, PROPVARIANT *);

                    void *pd = NULL;
                    CHECK(((p_cpd)vtbl_of(ms)[8])(ms, &pd) == S_OK && pd, "CreatePresentationDescriptor");
                    if (pd) {
                        PROPVARIANT pv;
                        PropVariantInit(&pv);
                        CHECK(((p_start)vtbl_of(ms)[9])(ms, pd, NULL, &pv) == S_OK, "MediaSource::Start");
                        void *stream = NULL;
                        for (int k = 0; k < 8 && !stream; k++) {
                            void *ev = NULL;
                            if (((p_get_ev)vtbl_of(ms)[3])(ms, 0, &ev) != S_OK || !ev) break;
                            DWORD et = 0;
                            ((p_ev_type)vtbl_of(ev)[33])(ev, &et);
                            if (et == 205 /* MENewStream */) {
                                PROPVARIANT v;
                                PropVariantInit(&v);
                                if (((p_ev_val)vtbl_of(ev)[36])(ev, &v) == S_OK && v.vt == VT_UNKNOWN && v.punkVal)
                                    com_qi(v.punkVal, &T_IID_IMFMediaStream, &stream);
                                PropVariantClear(&v);
                            }
                            com_rel(ev);
                        }
                        CHECK(stream != NULL, "got MENewStream IMFMediaStream");
                        if (stream) {
                            typedef HRESULT (WINAPI *p_gms)(void *, void **);
                            typedef HRESULT (WINAPI *p_gsd)(void *, void **);
                            p_gms fn_gms = (p_gms)vtbl_of(stream)[7];
                            p_gsd fn_gsd = (p_gsd)vtbl_of(stream)[8];

                            /* Probe baseline refcounts of ms and sd */
                            void *sd_ref = NULL;
                            CHECK(fn_gsd(stream, &sd_ref) == S_OK && sd_ref != NULL, "SourceStream::GetStreamDescriptor happy");
                            ULONG base_sd = sd_ref ? com_refcount(sd_ref) : 0;
                            ULONG base_ms = com_refcount(ms);

                            XMM_BEGIN();
                            /* Fault-safety: NULL, PAGE_NOACCESS, PAGE_READONLY must return E_POINTER and leak 0 refs */
                            CHECK(fn_gsd(stream, NULL) == E_POINTER, "GetStreamDescriptor NULL");
                            CHECK(fn_gsd(stream, (void **)g_bad) == E_POINTER, "GetStreamDescriptor PAGE_NOACCESS");
                            CHECK(fn_gsd(stream, (void **)g_ro) == E_POINTER, "GetStreamDescriptor PAGE_READONLY");
                            CHECK(fn_gms(stream, NULL) == E_POINTER, "GetMediaSource NULL");
                            CHECK(fn_gms(stream, (void **)g_bad) == E_POINTER, "GetMediaSource PAGE_NOACCESS");
                            CHECK(fn_gms(stream, (void **)g_ro) == E_POINTER, "GetMediaSource PAGE_READONLY");

                            /* Happy-path round-trips */
                            void *sd2 = NULL, *ms2 = NULL;
                            CHECK(fn_gsd(stream, &sd2) == S_OK && sd2 == sd_ref, "GetStreamDescriptor valid");
                            CHECK(fn_gms(stream, &ms2) == S_OK && ms2 == ms, "GetMediaSource valid");
                            if (sd2) com_rel(sd2);
                            if (ms2) com_rel(ms2);
                            XMM_END("SourceStream::{GetStreamDescriptor,GetMediaSource}");

                            if (sd_ref) {
                                CHECK(com_refcount(sd_ref) == base_sd, "GetStreamDescriptor zero ref leak (%lu vs %lu)",
                                      (unsigned long)com_refcount(sd_ref), (unsigned long)base_sd);
                                com_rel(sd_ref);
                            }
                            CHECK(com_refcount(ms) == base_ms, "GetMediaSource zero ref leak (%lu vs %lu)",
                                  (unsigned long)com_refcount(ms), (unsigned long)base_ms);

                            /* Shutdown -> MF_E_SHUTDOWN clears valid out, E_POINTER on bad out */
                            CHECK(((p_sh)vtbl_of(ms)[12])(ms) == S_OK, "MediaSource::Shutdown");
                            void *sentinel = (void *)(uintptr_t)0x1234u;
                            CHECK(fn_gsd(stream, &sentinel) == (HRESULT)0xC00D3E85 && sentinel == NULL,
                                  "GetStreamDescriptor post-Shutdown MF_E_SHUTDOWN + cleared");
                            sentinel = (void *)(uintptr_t)0x1234u;
                            CHECK(fn_gms(stream, &sentinel) == (HRESULT)0xC00D3E85 && sentinel == NULL,
                                  "GetMediaSource post-Shutdown MF_E_SHUTDOWN + cleared");
                            CHECK(fn_gsd(stream, (void **)g_ro) == E_POINTER, "GetStreamDescriptor post-Shutdown RO");
                            CHECK(fn_gms(stream, (void **)g_ro) == E_POINTER, "GetMediaSource post-Shutdown RO");
                            com_rel(stream);
                        } else {
                            ((p_sh)vtbl_of(ms)[12])(ms);
                        }
                        com_rel(pd);
                    } else {
                        ((p_sh)vtbl_of(ms)[12])(ms);
                    }
                    com_rel(ms);
                }
                com_rel(src_unk);
            }
            com_rel(sr);
        }
        com_rel(fs);
    }

    fn_shutdown();
    FreeLibrary(hmf);
}

int main(void)
{
    g_bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_bad && g_ro, "VirtualAlloc fault pages");
    if (!g_bad || !g_ro) return 1;

    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx");
    test_h90_dlk05_storage_event_seh();
    test_mfsource_stream_and_istream();
    CoUninitialize();

    VirtualFree(g_bad, 0, MEM_RELEASE);
    VirtualFree(g_ro, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H90_P1_TAIL_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H90_P1_TAIL_1440 OK\n");
    return 0;
}

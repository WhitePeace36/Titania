/*
 * Regression tests for Hunt-12 Wave 1D (H12N-17, H12N-18, H12N-19, H12N-20):
 *   - H12N-17 (prntvpt.cpp): PTMergeAndValidatePrintTicket returns
 *     E_DELTA_PRINTTICKET_FORMAT (0x80040005) on invalid delta XML, and
 *     read_stream_all / write_stream_all wrap guest IStream::Read/Write in tt::AppCall.
 *   - H12N-18 (difxapi.cpp, activeds.cpp): emit_log (all 4 callback kinds) and
 *     ADsBuildEnumerator / ADsFreeEnumerator / ADsEnumerateNext / ADsOpenObject
 *     wrap guest callbacks / COM calls in tt::AppCall.
 *   - H12N-19 (wevtapi.cpp): EvtGetObjectArraySize copies size under obj->lock
 *     and writes *size_out after releasing obj->lock (survives concurrent VirtualProtect).
 *   - H12N-20 (activeds.cpp, utildll.cpp): ADsSetLastError per-thread storage
 *     cleaned up on thread exit via pthread_key destructor; util_reg_read_str
 *     (RegGetNetworkDeviceName / RegGetNetworkServiceName) writes required WCHAR
 *     count to *pcchBuffer on ERROR_MORE_DATA.
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ========================================================================= */
/* H12N-17: prntvpt.dll                                                      */
/* ========================================================================= */

typedef struct {
    IStream iface;
    LONG refs;
    char *buf;
    size_t len;
    size_t cap;
    size_t pos;
    LONG read_calls;
    LONG write_calls;
    HANDLE ev_in_cb;
    HANDLE ev_go_cb;
    int pause_on_read;
    int pause_on_write;
} MemStream;

static HRESULT WINAPI ms_qi(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        s->lpVtbl->AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI ms_addref(IStream *s)
{
    MemStream *m = (MemStream *)s;
    return (ULONG)InterlockedIncrement(&m->refs);
}

static ULONG WINAPI ms_release(IStream *s)
{
    MemStream *m = (MemStream *)s;
    return (ULONG)InterlockedDecrement(&m->refs);
}

static HRESULT WINAPI ms_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MemStream *m = (MemStream *)s;
    InterlockedIncrement(&m->read_calls);
    if (m->pause_on_read && m->ev_in_cb && m->ev_go_cb) {
        m->pause_on_read = 0;
        SetEvent(m->ev_in_cb);
        WaitForSingleObject(m->ev_go_cb, 5000);
    }
    if (!pv) return STG_E_INVALIDPOINTER;
    size_t avail = m->pos < m->len ? (m->len - m->pos) : 0;
    ULONG take = cb < avail ? cb : (ULONG)avail;
    if (take) {
        memcpy(pv, m->buf + m->pos, take);
        m->pos += take;
    }
    if (pcbRead) *pcbRead = take;
    return take < cb ? S_FALSE : S_OK;
}

static HRESULT WINAPI ms_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MemStream *m = (MemStream *)s;
    InterlockedIncrement(&m->write_calls);
    if (m->pause_on_write && m->ev_in_cb && m->ev_go_cb) {
        m->pause_on_write = 0;
        SetEvent(m->ev_in_cb);
        WaitForSingleObject(m->ev_go_cb, 5000);
    }
    if (!pv && cb) return STG_E_INVALIDPOINTER;
    if (m->pos + cb > m->cap) {
        size_t ncap = m->cap ? m->cap * 2 : 4096;
        while (ncap < m->pos + cb) ncap *= 2;
        char *nb = (char *)realloc(m->buf, ncap);
        if (!nb) return E_OUTOFMEMORY;
        m->buf = nb;
        m->cap = ncap;
    }
    if (cb) memcpy(m->buf + m->pos, pv, cb);
    m->pos += cb;
    if (m->pos > m->len) m->len = m->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}

static HRESULT WINAPI ms_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    MemStream *m = (MemStream *)s;
    LONGLONG base = origin == STREAM_SEEK_SET ? 0 : (origin == STREAM_SEEK_CUR ? (LONGLONG)m->pos : (LONGLONG)m->len);
    LONGLONG dst = base + move.QuadPart;
    if (dst < 0) return STG_E_INVALIDFUNCTION;
    m->pos = (size_t)dst;
    if (newpos) newpos->QuadPart = (ULONGLONG)m->pos;
    return S_OK;
}

static HRESULT WINAPI ms_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return S_OK; }
static HRESULT WINAPI ms_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ms_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ms_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ms_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ms_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ms_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ms_clone(IStream *s, IStream **pp) { (void)s; (void)pp; return E_NOTIMPL; }

static IStreamVtbl g_ms_vtbl = {
    ms_qi, ms_addref, ms_release,
    ms_read, ms_write, ms_seek, ms_setsize, ms_copyto,
    ms_commit, ms_revert, ms_lock, ms_unlock, ms_stat, ms_clone
};

static void ms_init(MemStream *m, const char *init_data)
{
    memset(m, 0, sizeof(*m));
    m->iface.lpVtbl = &g_ms_vtbl;
    m->refs = 1;
    if (init_data) {
        size_t n = strlen(init_data);
        m->buf = (char *)malloc(n + 1);
        memcpy(m->buf, init_data, n + 1);
        m->len = n;
        m->cap = n + 1;
    }
}

static void ms_free(MemStream *m)
{
    free(m->buf);
    m->buf = NULL;
}

typedef HRESULT (WINAPI *pt_open_t)(LPCWSTR, DWORD, HANDLE *);
typedef HRESULT (WINAPI *pt_close_t)(HANDLE);
typedef HRESULT (WINAPI *pt_rel_t)(void *);
typedef HRESULT (WINAPI *pt_dm2pt_t)(HANDLE, ULONG, DEVMODEW *, DWORD, IStream *);
typedef HRESULT (WINAPI *pt_pt2dm_t)(HANDLE, IStream *, DWORD, DWORD, ULONG *, DEVMODEW **, BSTR *);
typedef HRESULT (WINAPI *pt_merge_t)(HANDLE, IStream *, IStream *, DWORD, IStream *, BSTR *);

typedef struct {
    pt_dm2pt_t pDM2PT;
    pt_pt2dm_t pPT2DM;
    pt_rel_t pRel;
    HANDLE hpt;
    MemStream *stm;
    int do_read;
    HRESULT hr;
} PtWorkerArgs;

static DWORD WINAPI pt_worker(void *arg)
{
    PtWorkerArgs *a = (PtWorkerArgs *)arg;
    if (!a->do_read) {
        DEVMODEW dm;
        memset(&dm, 0, sizeof(dm));
        dm.dmSize = sizeof(dm);
        dm.dmFields = DM_ORIENTATION | DM_COPIES;
        dm.dmOrientation = DMORIENT_LANDSCAPE;
        dm.dmCopies = 2;
        a->hr = a->pDM2PT(a->hpt, sizeof(dm), &dm, 2, &a->stm->iface);
    } else {
        ULONG cb = 0;
        DEVMODEW *out = NULL;
        BSTR err = NULL;
        a->hr = a->pPT2DM(a->hpt, &a->stm->iface, 0, 2, &cb, &out, &err);
        if (out) a->pRel(out);
        if (err) SysFreeString(err);
    }
    return 0;
}

static void test_suspend_during_cb(HANDLE th, HANDLE ev_in, HANDLE ev_go, const char *label)
{
    DWORD w = WaitForSingleObject(ev_in, 5000);
    CHECK(w == WAIT_OBJECT_0, "%s: worker entered callback (w=%lu)", label, (unsigned long)w);
    if (w == WAIT_OBJECT_0) {
        DWORD sc = SuspendThread(th);
        CHECK(sc != (DWORD)-1, "%s: SuspendThread inside callback (gle=%lu)", label, (unsigned long)GetLastError());
        DWORD rc = ResumeThread(th);
        CHECK(rc != (DWORD)-1, "%s: ResumeThread inside callback (gle=%lu)", label, (unsigned long)GetLastError());
    }
    SetEvent(ev_go);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "%s: worker finished", label);
}

static void test_h12n17_prntvpt(void)
{
    HMODULE hm = LoadLibraryA("prntvpt.dll");
    CHECK(hm != NULL, "LoadLibrary(prntvpt.dll)");
    if (!hm) return;

    pt_open_t  pOpen  = (pt_open_t)GetProcAddress(hm, "PTOpenProvider");
    pt_close_t pClose = (pt_close_t)GetProcAddress(hm, "PTCloseProvider");
    pt_rel_t   pRel   = (pt_rel_t)GetProcAddress(hm, "PTReleaseMemory");
    pt_dm2pt_t pDM2PT = (pt_dm2pt_t)GetProcAddress(hm, "PTConvertDevModeToPrintTicket");
    pt_pt2dm_t pPT2DM = (pt_pt2dm_t)GetProcAddress(hm, "PTConvertPrintTicketToDevMode");
    pt_merge_t pMerge = (pt_merge_t)GetProcAddress(hm, "PTMergeAndValidatePrintTicket");
    CHECK(pOpen && pClose && pRel && pDM2PT && pPT2DM && pMerge, "prntvpt exports");
    if (!pOpen || !pClose || !pRel || !pDM2PT || !pPT2DM || !pMerge) return;

    HANDLE hpt = NULL;
    HRESULT hr = pOpen(L"Microsoft Print to PDF", 1, &hpt);
    CHECK(hr == S_OK && hpt != NULL, "PTOpenProvider hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !hpt) return;

    /* 1. Build a valid base PrintTicket into our custom guest IStream */
    MemStream base_stm;
    ms_init(&base_stm, NULL);
    DEVMODEW dm;
    memset(&dm, 0, sizeof(dm));
    dm.dmSize = sizeof(dm);
    dm.dmFields = DM_ORIENTATION | DM_COPIES;
    dm.dmOrientation = DMORIENT_PORTRAIT;
    dm.dmCopies = 1;
    hr = pDM2PT(hpt, sizeof(dm), &dm, 2, &base_stm.iface);
    CHECK(hr == S_OK && base_stm.len > 0 && base_stm.write_calls > 0,
          "PTConvertDevModeToPrintTicket hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)base_stm.len);

    /* 2. Invalid delta XML -> MUST return E_DELTA_PRINTTICKET_FORMAT (0x80040005), NOT 0x80040003 */
    MemStream bad_delta, out_stm;
    ms_init(&bad_delta, "<not-valid-delta-xml");
    ms_init(&out_stm, NULL);
    base_stm.pos = 0;
    BSTR err = NULL;
    hr = pMerge(hpt, &base_stm.iface, &bad_delta.iface, 2, &out_stm.iface, &err);
    CHECK(hr == (HRESULT)0x80040005,
          "H12N-17: PTMergeAndValidatePrintTicket(bad delta) expected 0x80040005, got 0x%08lx", (unsigned long)hr);
    CHECK(err != NULL, "H12N-17: bad delta sets error BSTR");
    if (err) { SysFreeString(err); err = NULL; }

    /* 3. Invalid base XML -> still returns E_PRINTTICKET_FORMAT (0x80040003) */
    MemStream bad_base;
    ms_init(&bad_base, "<not-valid-base-xml");
    hr = pMerge(hpt, &bad_base.iface, NULL, 2, &out_stm.iface, &err);
    CHECK(hr == (HRESULT)0x80040003,
          "H12N-17: PTMergeAndValidatePrintTicket(bad base) expected 0x80040003, got 0x%08lx", (unsigned long)hr);
    if (err) { SysFreeString(err); err = NULL; }

    /* 4. Valid base + valid delta merge succeeds with HR_S_PT_NO_CONFLICT (0x00040001) */
    MemStream good_delta;
    ms_init(&good_delta, NULL);
    dm.dmCopies = 3;
    hr = pDM2PT(hpt, sizeof(dm), &dm, 2, &good_delta.iface);
    CHECK(hr == S_OK, "delta DM2PT hr=0x%08lx", (unsigned long)hr);
    base_stm.pos = 0;
    good_delta.pos = 0;
    out_stm.pos = 0;
    out_stm.len = 0;
    hr = pMerge(hpt, &base_stm.iface, &good_delta.iface, 2, &out_stm.iface, &err);
    CHECK(hr == (HRESULT)0x00040001 && out_stm.len > 0 && out_stm.write_calls > 0 &&
          base_stm.read_calls > 0 && good_delta.read_calls > 0,
          "H12N-17: valid merge hr=0x%08lx out_len=%lu", (unsigned long)hr, (unsigned long)out_stm.len);
    if (err) { SysFreeString(err); err = NULL; }

    /* 5. Suspend/Resume while inside guest IStream::Write and IStream::Read (AppCall) */
    HANDLE ev_in = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE ev_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    MemStream cb_stm;
    ms_init(&cb_stm, NULL);
    cb_stm.ev_in_cb = ev_in;
    cb_stm.ev_go_cb = ev_go;
    cb_stm.pause_on_write = 1;
    PtWorkerArgs wa = { pDM2PT, pPT2DM, pRel, hpt, &cb_stm, 0, E_FAIL };
    HANDLE th = CreateThread(NULL, 0, pt_worker, &wa, 0, NULL);
    CHECK(th != NULL, "CreateThread pt_worker write");
    if (th) {
        test_suspend_during_cb(th, ev_in, ev_go, "prntvpt IStream::Write");
        CloseHandle(th);
        CHECK(wa.hr == S_OK, "pt_worker write hr=0x%08lx", (unsigned long)wa.hr);
    }
    cb_stm.pos = 0;
    cb_stm.pause_on_read = 1;
    wa.do_read = 1;
    wa.hr = E_FAIL;
    th = CreateThread(NULL, 0, pt_worker, &wa, 0, NULL);
    CHECK(th != NULL, "CreateThread pt_worker read");
    if (th) {
        test_suspend_during_cb(th, ev_in, ev_go, "prntvpt IStream::Read");
        CloseHandle(th);
        CHECK(wa.hr == S_OK, "pt_worker read hr=0x%08lx", (unsigned long)wa.hr);
    }
    CloseHandle(ev_in);
    CloseHandle(ev_go);

    ms_free(&cb_stm);
    ms_free(&good_delta);
    ms_free(&bad_base);
    ms_free(&out_stm);
    ms_free(&bad_delta);
    ms_free(&base_stm);
    CHECK(pClose(hpt) == S_OK, "PTCloseProvider");
}

/* ========================================================================= */
/* H12N-18 part 1: difxapi.dll                                               */
/* ========================================================================= */

typedef struct {
    LONG calls;
    DWORD last_type;
    DWORD last_err;
    int got_msg;
    HANDLE ev_in;
    HANDLE ev_go;
    int pause_once;
} DifxCbCtx;

static void difx_cb_common(DifxCbCtx *c, DWORD type, DWORD err, int non_empty)
{
    InterlockedIncrement(&c->calls);
    c->last_type = type;
    c->last_err = err;
    if (non_empty) c->got_msg = 1;
    if (c->pause_once && c->ev_in && c->ev_go) {
        c->pause_once = 0;
        SetEvent(c->ev_in);
        WaitForSingleObject(c->ev_go, 5000);
    }
}

static void __cdecl difx_api_a(DWORD t, DWORD e, const char *d, void *ctx)
{ difx_cb_common((DifxCbCtx *)ctx, t, e, d && d[0] != 0); }

static void __cdecl difx_api_w(DWORD t, DWORD e, const WCHAR *d, void *ctx)
{ difx_cb_common((DifxCbCtx *)ctx, t, e, d && d[0] != 0); }

static void WINAPI difx_std_a(DWORD t, DWORD e, const char *d, void *ctx)
{ difx_cb_common((DifxCbCtx *)ctx, t, e, d && d[0] != 0); }

static void WINAPI difx_std_w(DWORD t, DWORD e, const WCHAR *d, void *ctx)
{ difx_cb_common((DifxCbCtx *)ctx, t, e, d && d[0] != 0); }

typedef DWORD (WINAPI *preinstall_w_t)(LPCWSTR, DWORD);

static DWORD WINAPI difx_worker(void *arg)
{
    preinstall_w_t fn = (preinstall_w_t)arg;
    fn(L"C:\\nonexistent_h12_w1d_1440.inf", 0);
    return 0;
}

static void test_h12n18_difxapi(void)
{
    HMODULE hm = LoadLibraryA("difxapi.dll");
    CHECK(hm != NULL, "LoadLibrary(difxapi.dll)");
    if (!hm) return;

    typedef void (WINAPI *set_cb_t)(void *, void *);
    set_cb_t pApiA = (set_cb_t)GetProcAddress(hm, "DIFXAPISetLogCallbackA");
    set_cb_t pApiW = (set_cb_t)GetProcAddress(hm, "DIFXAPISetLogCallbackW");
    set_cb_t pStdA = (set_cb_t)GetProcAddress(hm, "SetDifxLogCallbackA");
    set_cb_t pStdW = (set_cb_t)GetProcAddress(hm, "SetDifxLogCallbackW");
    preinstall_w_t pPre = (preinstall_w_t)GetProcAddress(hm, "DriverPackagePreinstallW");
    CHECK(pApiA && pApiW && pStdA && pStdW && pPre, "difxapi exports");
    if (!pApiA || !pApiW || !pStdA || !pStdW || !pPre) return;

    HANDLE ev_in = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE ev_go = CreateEventA(NULL, FALSE, FALSE, NULL);

    struct { set_cb_t reg; void *fn; const char *name; } cases[4] = {
        { pApiA, (void *)difx_api_a, "DIFXAPISetLogCallbackA" },
        { pApiW, (void *)difx_api_w, "DIFXAPISetLogCallbackW" },
        { pStdA, (void *)difx_std_a, "SetDifxLogCallbackA" },
        { pStdW, (void *)difx_std_w, "SetDifxLogCallbackW" },
    };
    for (int i = 0; i < 4; i++) {
        DifxCbCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ev_in = ev_in;
        ctx.ev_go = ev_go;
        ctx.pause_once = 1;
        cases[i].reg(cases[i].fn, &ctx);
        HANDLE th = CreateThread(NULL, 0, difx_worker, (void *)pPre, 0, NULL);
        CHECK(th != NULL, "%s: CreateThread", cases[i].name);
        if (th) {
            test_suspend_during_cb(th, ev_in, ev_go, cases[i].name);
            CloseHandle(th);
        }
        CHECK(ctx.calls >= 1 && ctx.got_msg && ctx.last_err == ERROR_FILE_NOT_FOUND,
              "H12N-18 %s: calls=%ld msg=%d err=%lu", cases[i].name, (long)ctx.calls, ctx.got_msg, (unsigned long)ctx.last_err);
        cases[i].reg(NULL, NULL);
    }

    CloseHandle(ev_in);
    CloseHandle(ev_go);
}

/* ========================================================================= */
/* H12N-18 part 2: activeds.dll COM AppCall                                  */
/* ========================================================================= */

static const GUID kIID_IEnumVARIANT =
    { 0x00020404, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IADsOpenDSObject =
    { 0xddf2891e, 0x0f9c, 0x11d0, { 0x8a, 0xd4, 0x00, 0xc0, 0x4f, 0xd8, 0xd5, 0x03 } };
static const GUID kCLSID_H12TestProv =
    { 0x7b21c9a1, 0x4e33, 0x4f91, { 0x9c, 0x12, 0x8a, 0x55, 0x14, 0x40, 0x12, 0x18 } };

typedef struct {
    const void *vtbl;
    LONG refs;
    LONG next_calls;
    LONG qi_calls;
    LONG rel_calls;
    ULONG idx;
    HANDLE ev_in;
    HANDLE ev_go;
    int pause_on_next;
} FakeEnum;

static HRESULT WINAPI fe_qi(void *self, REFIID riid, void **out)
{
    FakeEnum *e = (FakeEnum *)self;
    InterlockedIncrement(&e->qi_calls);
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IEnumVARIANT)) {
        InterlockedIncrement(&e->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fe_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeEnum *)self)->refs); }
static ULONG WINAPI fe_release(void *self)
{
    FakeEnum *e = (FakeEnum *)self;
    InterlockedIncrement(&e->rel_calls);
    return (ULONG)InterlockedDecrement(&e->refs);
}
static HRESULT WINAPI fe_next(void *self, ULONG celt, VARIANT *rgvar, ULONG *fetched)
{
    FakeEnum *e = (FakeEnum *)self;
    InterlockedIncrement(&e->next_calls);
    if (e->pause_on_next && e->ev_in && e->ev_go) {
        e->pause_on_next = 0;
        SetEvent(e->ev_in);
        WaitForSingleObject(e->ev_go, 5000);
    }
    ULONG n = 0;
    while (n < celt && e->idx < 2) {
        VariantInit(&rgvar[n]);
        rgvar[n].vt = VT_I4;
        rgvar[n].lVal = (LONG)(100 + e->idx);
        e->idx++;
        n++;
    }
    if (fetched) *fetched = n;
    return n == celt ? S_OK : S_FALSE;
}
static const void *g_fe_vtbl[] = { (void *)fe_qi, (void *)fe_addref, (void *)fe_release, (void *)fe_next };

typedef struct {
    const void *vtbl;
    FakeEnum *en;
    LONG get_calls;
} FakeContainer;

static HRESULT WINAPI fc_qi(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fc_noop(void *s) { (void)s; return 1; }
static HRESULT WINAPI fc_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fc_get_newenum(void *self, void **out)
{
    FakeContainer *c = (FakeContainer *)self;
    InterlockedIncrement(&c->get_calls);
    InterlockedIncrement(&c->en->refs);
    *out = c->en;
    return S_OK;
}
/* IUnknown (0..2), IDispatch (3..6), IADsContainer::get_Count (7), get__NewEnum (8) */
static const void *g_fc_vtbl[9] = {
    (void *)fc_qi, (void *)fc_noop, (void *)fc_noop,
    (void *)fc_stub, (void *)fc_stub, (void *)fc_stub, (void *)fc_stub,
    (void *)fc_stub, (void *)fc_get_newenum
};

/* Fake returned DS object + IADsOpenDSObject + IClassFactory for ADsOpenObject */
typedef struct {
    const void *vtbl;
    LONG refs;
    LONG qi_calls;
    LONG rel_calls;
} FakeDsObj;

static HRESULT WINAPI fdo_qi(void *self, REFIID riid, void **out)
{
    FakeDsObj *o = (FakeDsObj *)self;
    InterlockedIncrement(&o->qi_calls);
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&o->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fdo_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeDsObj *)self)->refs); }
static ULONG WINAPI fdo_release(void *self)
{
    FakeDsObj *o = (FakeDsObj *)self;
    InterlockedIncrement(&o->rel_calls);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static const void *g_fdo_vtbl[] = { (void *)fdo_qi, (void *)fdo_addref, (void *)fdo_release };

typedef struct {
    const void *vtbl;
    LONG refs;
    LONG open_calls;
    LONG rel_calls;
    FakeDsObj *ds_obj;
} FakeOpener;

static HRESULT WINAPI fo_qi(void *self, REFIID riid, void **out)
{
    FakeOpener *o = (FakeOpener *)self;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IADsOpenDSObject)) {
        InterlockedIncrement(&o->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fo_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeOpener *)self)->refs); }
static ULONG WINAPI fo_release(void *self)
{
    FakeOpener *o = (FakeOpener *)self;
    InterlockedIncrement(&o->rel_calls);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static HRESULT WINAPI fo_open_ds(void *self, BSTR path, BSTR user, BSTR pw, LONG flags, void **out)
{
    (void)path; (void)user; (void)pw; (void)flags;
    FakeOpener *o = (FakeOpener *)self;
    InterlockedIncrement(&o->open_calls);
    InterlockedIncrement(&o->ds_obj->refs);
    *out = o->ds_obj;
    return S_OK;
}
static const void *g_fo_vtbl[8] = {
    (void *)fo_qi, (void *)fo_addref, (void *)fo_release,
    (void *)fc_stub, (void *)fc_stub, (void *)fc_stub, (void *)fc_stub,
    (void *)fo_open_ds
};

typedef struct {
    IClassFactory iface;
    LONG refs;
    FakeOpener *opener;
} FakeFactory;

static HRESULT WINAPI ff_qi(IClassFactory *s, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        s->lpVtbl->AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ff_addref(IClassFactory *s) { return (ULONG)InterlockedIncrement(&((FakeFactory *)s)->refs); }
static ULONG WINAPI ff_release(IClassFactory *s) { return (ULONG)InterlockedDecrement(&((FakeFactory *)s)->refs); }
static HRESULT WINAPI ff_create(IClassFactory *s, IUnknown *outer, REFIID riid, void **out)
{
    FakeFactory *f = (FakeFactory *)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    return fo_qi(f->opener, riid, out);
}
static HRESULT WINAPI ff_lock(IClassFactory *s, BOOL lock) { (void)s; (void)lock; return S_OK; }
static IClassFactoryVtbl g_ff_vtbl = { ff_qi, ff_addref, ff_release, ff_create, ff_lock };

typedef HRESULT (WINAPI *ads_build_t)(void *, void **);
typedef HRESULT (WINAPI *ads_next_t)(void *, ULONG, VARIANT *, ULONG *);
typedef HRESULT (WINAPI *ads_free_t)(void *);
typedef HRESULT (WINAPI *ads_open_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, REFIID, void **);

typedef struct {
    ads_next_t pNext;
    void *en;
    VARIANT vs[2];
    ULONG got;
    HRESULT hr;
} AdsNextArgs;

static DWORD WINAPI ads_next_worker(void *arg)
{
    AdsNextArgs *a = (AdsNextArgs *)arg;
    a->hr = a->pNext(a->en, 2, a->vs, &a->got);
    return 0;
}

static void test_h12n18_activeds(void)
{
    HMODULE hm = LoadLibraryA("activeds.dll");
    CHECK(hm != NULL, "LoadLibrary(activeds.dll)");
    if (!hm) return;

    ads_build_t pBuild = (ads_build_t)GetProcAddress(hm, "ADsBuildEnumerator");
    ads_next_t  pNext  = (ads_next_t)GetProcAddress(hm, "ADsEnumerateNext");
    ads_free_t  pFree  = (ads_free_t)GetProcAddress(hm, "ADsFreeEnumerator");
    ads_open_t  pOpen  = (ads_open_t)GetProcAddress(hm, "ADsOpenObject");
    CHECK(pBuild && pNext && pFree && pOpen, "activeds COM exports");
    if (!pBuild || !pNext || !pFree || !pOpen) return;

    /* 1. ADsBuildEnumerator / ADsEnumerateNext (with SuspendThread) / ADsFreeEnumerator */
    HANDLE ev_in = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE ev_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    FakeEnum en;
    memset(&en, 0, sizeof(en));
    en.vtbl = g_fe_vtbl;
    en.ev_in = ev_in;
    en.ev_go = ev_go;
    en.pause_on_next = 1;
    FakeContainer cont = { g_fc_vtbl, &en, 0 };

    void *enum_out = NULL;
    HRESULT hr = pBuild(&cont, &enum_out);
    CHECK(hr == S_OK && enum_out == &en && cont.get_calls == 1 && en.qi_calls == 1 && en.rel_calls == 1 && en.refs == 1,
          "H12N-18 ADsBuildEnumerator hr=0x%08lx refs=%ld", (unsigned long)hr, (long)en.refs);

    AdsNextArgs na;
    memset(&na, 0, sizeof(na));
    na.pNext = pNext;
    na.en = enum_out;
    na.hr = E_FAIL;
    HANDLE th = CreateThread(NULL, 0, ads_next_worker, &na, 0, NULL);
    CHECK(th != NULL, "CreateThread ads_next_worker");
    if (th) {
        test_suspend_during_cb(th, ev_in, ev_go, "ADsEnumerateNext");
        CloseHandle(th);
    }
    CHECK(na.hr == S_OK && na.got == 2 && na.vs[0].lVal == 100 && na.vs[1].lVal == 101,
          "H12N-18 ADsEnumerateNext hr=0x%08lx got=%lu", (unsigned long)na.hr, (unsigned long)na.got);

    hr = pFree(enum_out);
    CHECK(hr == S_OK && en.refs == 0 && en.rel_calls == 2,
          "H12N-18 ADsFreeEnumerator hr=0x%08lx refs=%ld", (unsigned long)hr, (long)en.refs);

    CloseHandle(ev_in);
    CloseHandle(ev_go);

    /* 2. ADsOpenObject with local COM class via CoRegisterClassObject */
    HRESULT cohr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    FakeDsObj ds_obj = { g_fdo_vtbl, 0, 0, 0 };
    FakeOpener opener = { g_fo_vtbl, 0, 0, 0, &ds_obj };
    FakeFactory fac = { { &g_ff_vtbl }, 1, &opener };
    DWORD cookie = 0;
    HKEY hk_prov = NULL, hk_prog = NULL;
    const WCHAR *kProvKey = L"Software\\Microsoft\\ADs\\Providers\\TTH12W1D";
    const WCHAR *kProgKey = L"TitaniaTest.H12W1D.1\\CLSID";
    const WCHAR *kProgRoot = L"TitaniaTest.H12W1D.1";
    const WCHAR *kClsidStr = L"{7b21c9a1-4e33-4f91-9c12-8a5514401218}";
    const WCHAR *kProgId = L"TitaniaTest.H12W1D.1";

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kProvKey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk_prov, NULL) == ERROR_SUCCESS &&
        RegCreateKeyExW(HKEY_CLASSES_ROOT, kProgKey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk_prog, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(hk_prov, NULL, 0, REG_SZ, (const BYTE *)kProgId, (DWORD)((wcslen(kProgId) + 1) * sizeof(WCHAR)));
        RegSetValueExW(hk_prog, NULL, 0, REG_SZ, (const BYTE *)kClsidStr, (DWORD)((wcslen(kClsidStr) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk_prov);
        RegCloseKey(hk_prog);
        hk_prov = hk_prog = NULL;

        HRESULT rhr = CoRegisterClassObject(&kCLSID_H12TestProv, (IUnknown *)&fac.iface,
                                            CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
        CHECK(rhr == S_OK, "CoRegisterClassObject hr=0x%08lx", (unsigned long)rhr);
        if (rhr == S_OK) {
            void *out_obj = NULL;
            hr = pOpen(L"TTH12W1D://object", L"u", L"p", 0, &IID_IUnknown, &out_obj);
            CHECK(hr == S_OK && out_obj == &ds_obj &&
                  opener.open_calls == 1 && opener.rel_calls == 1 && opener.refs == 0 &&
                  ds_obj.qi_calls == 1 && ds_obj.rel_calls == 1 && ds_obj.refs == 1,
                  "H12N-18 ADsOpenObject hr=0x%08lx open=%ld orel=%ld dqi=%ld drel=%ld drefs=%ld",
                  (unsigned long)hr, (long)opener.open_calls, (long)opener.rel_calls,
                  (long)ds_obj.qi_calls, (long)ds_obj.rel_calls, (long)ds_obj.refs);
            if (out_obj) fdo_release(out_obj);
            CoRevokeClassObject(cookie);
        }
    } else {
        CHECK(0, "create temporary ADs provider registry keys");
        if (hk_prov) RegCloseKey(hk_prov);
        if (hk_prog) RegCloseKey(hk_prog);
    }
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, kProvKey);
    RegDeleteTreeW(HKEY_CLASSES_ROOT, kProgRoot);
    if (SUCCEEDED(cohr)) CoUninitialize();
}

/* ========================================================================= */
/* H12N-19: wevtapi.dll EvtGetObjectArraySize off-lock write                 */
/* ========================================================================= */

typedef HANDLE EVT_HANDLE_;
typedef struct {
    union {
        BOOL BooleanVal;
        HANDLE EvtHandleVal;
        uint64_t U64Val;
    };
    DWORD Count;
    DWORD Type;
} EVT_VARIANT_;

static jmp_buf g_av_jb;
static volatile LONG g_av_armed = 0;
static DWORD g_av_tid = 0;
static volatile LONG g_av_caught = 0;

static LONG CALLBACK h12_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        GetCurrentThreadId() == g_av_tid && g_av_armed) {
        g_av_armed = 0;
        InterlockedIncrement(&g_av_caught);
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    BYTE *page;
    volatile LONG stop;
} FlipArgs;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipArgs *f = (FlipArgs *)arg;
    DWORD oldp = 0;
    while (!f->stop) {
        VirtualProtect(f->page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(f->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(f->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

typedef BOOL (WINAPI *evt_get_oa_sz_t)(EVT_HANDLE_, DWORD *);
typedef BOOL (WINAPI *evt_next_str_t)(EVT_HANDLE_, DWORD, LPWSTR, DWORD *);

typedef struct {
    evt_get_oa_sz_t pGetSz;
    EVT_HANDLE_ arr;
    BOOL ok;
    DWORD sz;
} EvtCheckArgs;

static DWORD WINAPI evt_other_thread(void *arg)
{
    EvtCheckArgs *a = (EvtCheckArgs *)arg;
    a->sz = 0xDEADBEEFu;
    a->ok = a->pGetSz(a->arr, &a->sz);
    return 0;
}

typedef struct {
    evt_next_str_t pNext;
    EVT_HANDLE_ en;
    DWORD used;
    DWORD gle;
    BOOL ok;
} EvtEnumCheckArgs;

static DWORD WINAPI evt_enum_other_thread(void *arg)
{
    EvtEnumCheckArgs *a = (EvtEnumCheckArgs *)arg;
    WCHAR tmp[256];
    a->used = 0;
    SetLastError(0);
    a->ok = a->pNext(a->en, 256, tmp, &a->used);
    a->gle = GetLastError();
    return 0;
}

static void race_evt_next_str(const char *label, evt_next_str_t pNext,
                              EVT_HANDLE_ (WINAPI *pOpen)(EVT_HANDLE_, DWORD),
                              BOOL (WINAPI *pClose)(EVT_HANDLE_), BYTE *pg)
{
    EVT_HANDLE_ en = pOpen(NULL, 0);
    CHECK(en != NULL, "H12N-19 %s: open enum", label);
    if (!en) return;

    /* Verify size-query does not advance cursor */
    DWORD used1 = 0;
    SetLastError(0);
    BOOL ok0 = pNext(en, 0, NULL, &used1);
    CHECK(!ok0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used1 > 1,
          "H12N-19 %s: size-query ok=%d gle=%lu used=%lu", label, ok0, (unsigned long)GetLastError(), (unsigned long)used1);

    /* Concurrent VirtualProtect race on both *buf_used (size-query) and buf (full copy) */
    g_av_tid = GetCurrentThreadId();
    g_av_caught = 0;
    void *veh = AddVectoredExceptionHandler(1, h12_veh);
    FlipArgs fa = { pg, 0 };
    HANDLE ft = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    CHECK(ft != NULL, "H12N-19 %s: CreateThread flip", label);
    if (ft) {
        ULONGLONG t0 = GetTickCount64();
        do {
            for (int i = 0; i < 64; i++) {
                if (!setjmp(g_av_jb)) {
                    g_av_armed = 1;
                    /* 1) Hammer *buf_used write under cursor-preserving size query */
                    (void)pNext(en, 0, NULL, (DWORD *)pg);
                }
                g_av_armed = 0;
                if (!setjmp(g_av_jb)) {
                    g_av_armed = 1;
                    /* 2) Hammer buf memcpy write; reopen if enum exhausted */
                    DWORD u = 0;
                    if (!pNext(en, 256, (LPWSTR)pg, &u) && GetLastError() == ERROR_NO_MORE_ITEMS) {
                        g_av_armed = 0;
                        pClose(en);
                        en = pOpen(NULL, 0);
                        if (!en) break;
                    }
                }
                g_av_armed = 0;
            }
        } while (en && GetTickCount64() - t0 < 80);
        fa.stop = 1;
        CHECK(WaitForSingleObject(ft, 5000) == WAIT_OBJECT_0, "H12N-19 %s: flip exit", label);
        CloseHandle(ft);
    }
    RemoveVectoredExceptionHandler(veh);

    /* Verify obj->lock is NOT wedged by calling from another thread */
    if (en) {
        EvtEnumCheckArgs ca = { pNext, en, 0, 0, FALSE };
        HANDLE ct = CreateThread(NULL, 0, evt_enum_other_thread, &ca, 0, NULL);
        CHECK(ct != NULL, "H12N-19 %s: CreateThread other", label);
        if (ct) {
            CHECK(WaitForSingleObject(ct, 5000) == WAIT_OBJECT_0, "H12N-19 %s: obj->lock not wedged", label);
            CloseHandle(ct);
            CHECK(ca.ok || ca.gle == ERROR_NO_MORE_ITEMS,
                  "H12N-19 %s: other thread ok=%d gle=%lu", label, ca.ok, (unsigned long)ca.gle);
        }
        pClose(en);
    }
}

static void test_h12n19_wevtapi(void)
{
    HMODULE hm = LoadLibraryA("wevtapi.dll");
    CHECK(hm != NULL, "LoadLibrary(wevtapi.dll)");
    if (!hm) return;

    typedef EVT_HANDLE_ (WINAPI *open_pub_t)(EVT_HANDLE_, LPCWSTR, LPCWSTR, LCID, DWORD);
    typedef EVT_HANDLE_ (WINAPI *open_enum_t)(EVT_HANDLE_, DWORD);
    typedef BOOL (WINAPI *get_pub_t)(EVT_HANDLE_, DWORD, DWORD, DWORD, void *, DWORD *);
    typedef BOOL (WINAPI *evt_close_t)(EVT_HANDLE_);

    open_pub_t pOpenPub = (open_pub_t)GetProcAddress(hm, "EvtOpenPublisherMetadata");
    get_pub_t pGetPub = (get_pub_t)GetProcAddress(hm, "EvtGetPublisherMetadataProperty");
    evt_get_oa_sz_t pGetSz = (evt_get_oa_sz_t)GetProcAddress(hm, "EvtGetObjectArraySize");
    open_enum_t pOpenChEnum = (open_enum_t)GetProcAddress(hm, "EvtOpenChannelEnum");
    evt_next_str_t pNextCh = (evt_next_str_t)GetProcAddress(hm, "EvtNextChannelPath");
    open_enum_t pOpenPubEnum = (open_enum_t)GetProcAddress(hm, "EvtOpenPublisherEnum");
    evt_next_str_t pNextPub = (evt_next_str_t)GetProcAddress(hm, "EvtNextPublisherId");
    evt_close_t pClose = (evt_close_t)GetProcAddress(hm, "EvtClose");
    CHECK(pOpenPub && pGetPub && pGetSz && pOpenChEnum && pNextCh && pOpenPubEnum && pNextPub && pClose, "wevtapi exports");
    if (!pOpenPub || !pGetPub || !pGetSz || !pOpenChEnum || !pNextCh || !pOpenPubEnum || !pNextPub || !pClose) return;

    EVT_HANDLE_ pub = pOpenPub(NULL, L"Microsoft-Windows-Eventlog", NULL, 0, 0);
    CHECK(pub != NULL, "EvtOpenPublisherMetadata");
    if (!pub) return;

    BYTE vbuf[128];
    memset(vbuf, 0, sizeof(vbuf));
    DWORD used = 0;
    /* EvtPublisherMetadataChannelReferences = 6, EvtVarTypeEvtHandle = 32 */
    BOOL ok = pGetPub(pub, 6, 0, sizeof(vbuf), vbuf, &used);
    EVT_VARIANT_ *pv = (EVT_VARIANT_ *)vbuf;
    CHECK(ok && pv->Type == 32 && pv->EvtHandleVal != NULL, "EvtGetPublisherMetadataProperty(ChannelReferences)");
    if (!ok || !pv->EvtHandleVal) { pClose(pub); return; }
    EVT_HANDLE_ arr = pv->EvtHandleVal;

    /* Normal call & NOACCESS call */
    DWORD sz = 77;
    CHECK(pGetSz(arr, &sz) && sz == 0, "EvtGetObjectArraySize normal");

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc race page");
    if (pg) {
        DWORD oldp = 0;
        VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp);
        SetLastError(0);
        CHECK(!pGetSz(arr, (DWORD *)pg) && GetLastError() == ERROR_NOACCESS,
              "EvtGetObjectArraySize NOACCESS -> ERROR_NOACCESS (gle=%lu)", (unsigned long)GetLastError());
        VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);

        /* Concurrent VirtualProtect race: must never abort with tt_host_fault_fatal or wedge obj->lock */
        g_av_tid = GetCurrentThreadId();
        g_av_caught = 0;
        void *veh = AddVectoredExceptionHandler(1, h12_veh);
        FlipArgs fa = { pg, 0 };
        HANDLE ft = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        CHECK(ft != NULL, "CreateThread flip_prot_thread");
        if (ft) {
            ULONGLONG t0 = GetTickCount64();
            do {
                for (int i = 0; i < 64; i++) {
                    if (!setjmp(g_av_jb)) {
                        g_av_armed = 1;
                        (void)pGetSz(arr, (DWORD *)pg);
                    }
                    g_av_armed = 0;
                }
            } while (GetTickCount64() - t0 < 80);
            fa.stop = 1;
            CHECK(WaitForSingleObject(ft, 5000) == WAIT_OBJECT_0, "flip_prot_thread exit");
            CloseHandle(ft);
        }
        RemoveVectoredExceptionHandler(veh);

        /* Verify obj->lock is NOT wedged by calling from another thread */
        EvtCheckArgs ca = { pGetSz, arr, FALSE, 99 };
        HANDLE ct = CreateThread(NULL, 0, evt_other_thread, &ca, 0, NULL);
        CHECK(ct != NULL, "CreateThread evt_other_thread");
        if (ct) {
            CHECK(WaitForSingleObject(ct, 5000) == WAIT_OBJECT_0, "H12N-19: obj->lock not wedged");
            CloseHandle(ct);
            CHECK(ca.ok && ca.sz == 0, "H12N-19: other thread EvtGetObjectArraySize ok=%d sz=%lu", ca.ok, (unsigned long)ca.sz);
        }

        /* R1 siblings: EvtNextChannelPath & EvtNextPublisherId off-lock guest writes */
        race_evt_next_str("EvtNextChannelPath", pNextCh, pOpenChEnum, pClose, pg);
        race_evt_next_str("EvtNextPublisherId", pNextPub, pOpenPubEnum, pClose, pg);

        VirtualFree(pg, 0, MEM_RELEASE);
    }

    pClose(arr);
    pClose(pub);
}

/* ========================================================================= */
/* H12N-20: activeds.dll thread-exit TLS cleanup & utildll.dll *cchBuf       */
/* ========================================================================= */

typedef void (WINAPI *ads_set_err_t)(DWORD, LPCWSTR, LPCWSTR);
typedef HRESULT (WINAPI *ads_get_err_t)(DWORD *, LPWSTR, DWORD, LPWSTR, DWORD);

typedef struct {
    ads_set_err_t pSet;
    ads_get_err_t pGet;
    DWORD code;
    int check_default_only;
    int ok;
} AdsTlsWorkerArgs;

static DWORD WINAPI ads_tls_worker(void *arg)
{
    AdsTlsWorkerArgs *a = (AdsTlsWorkerArgs *)arg;
    DWORD err = 0xDEADu;
    WCHAR txt[64], prov[64];
    txt[0] = L'X'; prov[0] = L'Y';
    HRESULT hr = a->pGet(&err, txt, 64, prov, 64);
    if (hr != S_OK || err != 0 || txt[0] != 0 || prov[0] != 0) {
        a->ok = 0;
        return 0;
    }
    if (a->check_default_only) {
        a->ok = 1;
        return 0;
    }
    a->pSet(a->code, L"worker ads error", L"LDAP");
    err = 0;
    txt[0] = 0; prov[0] = 0;
    hr = a->pGet(&err, txt, 64, prov, 64);
    a->ok = (hr == S_OK && err == a->code &&
             wcscmp(txt, L"worker ads error") == 0 &&
             wcscmp(prov, L"LDAP") == 0);
    return 0;
}

static void test_h12n20_activeds_tls(void)
{
    HMODULE hm = LoadLibraryA("activeds.dll");
    CHECK(hm != NULL, "LoadLibrary(activeds.dll) tls");
    if (!hm) return;

    ads_set_err_t pSet = (ads_set_err_t)GetProcAddress(hm, "ADsSetLastError");
    ads_get_err_t pGet = (ads_get_err_t)GetProcAddress(hm, "ADsGetLastError");
    CHECK(pSet && pGet, "ADsSetLastError/ADsGetLastError exports");
    if (!pSet || !pGet) return;

    pSet(0x4242u, L"main thread err", L"MainProv");

    /* Fresh thread that never calls ADsSetLastError must read 0 / empty without allocating */
    AdsTlsWorkerArgs def_a = { pSet, pGet, 0, 1, 0 };
    HANDLE th0 = CreateThread(NULL, 0, ads_tls_worker, &def_a, 0, NULL);
    CHECK(th0 != NULL && WaitForSingleObject(th0, 5000) == WAIT_OBJECT_0 && def_a.ok,
          "H12N-20: fresh thread default ADsGetLastError");
    if (th0) CloseHandle(th0);

    /* 160 short-lived worker threads exercising pthread_key destructor on thread exit */
    int all_ok = 1;
    for (int batch = 0; batch < 16; batch++) {
        HANDLE hs[10];
        AdsTlsWorkerArgs args[10];
        for (int i = 0; i < 10; i++) {
            args[i].pSet = pSet;
            args[i].pGet = pGet;
            args[i].code = (DWORD)(1000 + batch * 10 + i);
            args[i].check_default_only = 0;
            args[i].ok = 0;
            hs[i] = CreateThread(NULL, 0, ads_tls_worker, &args[i], 0, NULL);
        }
        for (int i = 0; i < 10; i++) {
            if (!hs[i] || WaitForSingleObject(hs[i], 5000) != WAIT_OBJECT_0 || !args[i].ok)
                all_ok = 0;
            if (hs[i]) CloseHandle(hs[i]);
        }
    }
    CHECK(all_ok, "H12N-20: 160 worker threads ADsSetLastError/GetLastError + clean exit");

    /* Main thread's own TLS slot must remain untouched */
    DWORD err = 0;
    WCHAR txt[64] = { 0 }, prov[64] = { 0 };
    HRESULT hr = pGet(&err, txt, 64, prov, 64);
    CHECK(hr == S_OK && err == 0x4242u &&
          wcscmp(txt, L"main thread err") == 0 && wcscmp(prov, L"MainProv") == 0,
          "H12N-20: main thread ADsGetLastError preserved (err=0x%lx)", (unsigned long)err);
    pSet(0, NULL, NULL);
}

static void test_h12n20_utildll(void)
{
    HMODULE hm = LoadLibraryA("utildll.dll");
    CHECK(hm != NULL, "LoadLibrary(utildll.dll)");
    if (!hm) return;

    typedef DWORD (WINAPI *reg_net_t)(LPCWSTR, LPWSTR, DWORD *);
    reg_net_t pDev = (reg_net_t)GetProcAddress(hm, "RegGetNetworkDeviceName");
    reg_net_t pSvc = (reg_net_t)GetProcAddress(hm, "RegGetNetworkServiceName");
    CHECK(pDev && pSvc, "utildll RegGetNetwork*Name exports");
    if (!pDev || !pSvc) return;

    const WCHAR *kSub = L"SOFTWARE\\TitaniaTest_H12_W1D_1440";
    const WCHAR *kNonStr = L"SOFTWARE\\TitaniaTest_H12_W1D_1440\\NonStr";
    const WCHAR *kDevVal = L"TestNetAdapter12345";  /* 19 chars + NUL = 20 WCHARs */
    const WCHAR *kSvcVal = L"TestNetService67890";  /* 19 chars + NUL = 20 WCHARs */
    const DWORD kWantCch = 20;

    HKEY hk = NULL, hk_ns = NULL;
    LONG r1 = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kSub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    LONG r2 = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kNonStr, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk_ns, NULL);
    CHECK(r1 == ERROR_SUCCESS && r2 == ERROR_SUCCESS, "create utildll test registry keys");
    if (r1 == ERROR_SUCCESS && r2 == ERROR_SUCCESS) {
        DWORD dw = 0x12345678u;
        RegSetValueExW(hk, L"DeviceName", 0, REG_SZ, (const BYTE *)kDevVal, kWantCch * sizeof(WCHAR));
        RegSetValueExW(hk, L"ServiceName", 0, REG_EXPAND_SZ, (const BYTE *)kSvcVal, kWantCch * sizeof(WCHAR));
        RegSetValueExW(hk_ns, L"DeviceName", 0, REG_DWORD, (const BYTE *)&dw, sizeof(dw));
        RegCloseKey(hk);
        RegCloseKey(hk_ns);
        hk = hk_ns = NULL;

        WCHAR buf[64];
        DWORD cch = 4;
        DWORD rc = pDev(kSub, buf, &cch);
        CHECK(rc == ERROR_MORE_DATA && cch == kWantCch,
              "H12N-20: RegGetNetworkDeviceName small buf rc=%lu cch=%lu (expected %lu/%lu)",
              (unsigned long)rc, (unsigned long)cch, (unsigned long)ERROR_MORE_DATA, (unsigned long)kWantCch);

        /* Zero-length non-NULL buffer also returns ERROR_MORE_DATA + required cch */
        cch = 0;
        rc = pDev(kSub, buf, &cch);
        CHECK(rc == ERROR_MORE_DATA && cch == kWantCch,
              "H12N-20: RegGetNetworkDeviceName cch=0 non-NULL buf rc=%lu cch=%lu",
              (unsigned long)rc, (unsigned long)cch);

        /* Retry with returned cch succeeds */
        memset(buf, 0, sizeof(buf));
        rc = pDev(kSub, buf, &cch);
        CHECK(rc == ERROR_SUCCESS && cch == kWantCch && wcscmp(buf, kDevVal) == 0,
              "H12N-20: RegGetNetworkDeviceName retry rc=%lu cch=%lu", (unsigned long)rc, (unsigned long)cch);

        /* NULL buffer size query returns ERROR_SUCCESS + required cch */
        cch = 0;
        rc = pDev(kSub, NULL, &cch);
        CHECK(rc == ERROR_SUCCESS && cch == kWantCch,
              "H12N-20: RegGetNetworkDeviceName NULL buf size query rc=%lu cch=%lu",
              (unsigned long)rc, (unsigned long)cch);

        /* RegGetNetworkServiceName (REG_EXPAND_SZ) */
        cch = 5;
        rc = pSvc(kSub, buf, &cch);
        CHECK(rc == ERROR_MORE_DATA && cch == kWantCch,
              "H12N-20: RegGetNetworkServiceName small buf rc=%lu cch=%lu (expected %lu/%lu)",
              (unsigned long)rc, (unsigned long)cch, (unsigned long)ERROR_MORE_DATA, (unsigned long)kWantCch);

        memset(buf, 0, sizeof(buf));
        rc = pSvc(kSub, buf, &cch);
        CHECK(rc == ERROR_SUCCESS && cch == kWantCch && wcscmp(buf, kSvcVal) == 0,
              "H12N-20: RegGetNetworkServiceName retry rc=%lu cch=%lu", (unsigned long)rc, (unsigned long)cch);

        /* Non-string value (REG_DWORD): must not write string cch on ERROR_MORE_DATA or succeed */
        cch = 1;
        rc = pDev(kNonStr, buf, &cch);
        CHECK(rc == ERROR_MORE_DATA && cch == 1,
              "H12N-20: RegGetNetworkDeviceName REG_DWORD small buf rc=%lu cch=%lu",
              (unsigned long)rc, (unsigned long)cch);
        cch = 16;
        rc = pDev(kNonStr, buf, &cch);
        CHECK(rc == ERROR_FILE_NOT_FOUND,
              "H12N-20: RegGetNetworkDeviceName REG_DWORD adequate buf rc=%lu", (unsigned long)rc);
    } else {
        if (hk) RegCloseKey(hk);
        if (hk_ns) RegCloseKey(hk_ns);
    }
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, kSub);
}

int main(void)
{
    test_h12n17_prntvpt();
    test_h12n18_difxapi();
    test_h12n18_activeds();
    test_h12n19_wevtapi();
    test_h12n20_activeds_tls();
    test_h12n20_utildll();
    if (g_fails) {
        fprintf(stderr, "TEST_H12_W1D_PRNT_ADS_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H12_W1D_PRNT_ADS_1440 OK\n");
    return 0;
}

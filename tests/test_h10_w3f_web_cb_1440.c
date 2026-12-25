/*
 * Regression tests for Hunt-10 Wave 3F (H10W-10):
 *   tt::AppCall, guest COM vtable probing, and SEH/longjmp unwind safety across:
 *   - src/urlmon.cpp: CopyStgMedium, ReleaseBindInfo, CopyBindInfo,
 *     UriObj IPersistStream/IMarshal, StdURLMoniker IPersistStream,
 *     RegisterMediaTypeClass / FindMediaTypeClass
 *   - src/webservices_channel.cpp: MessageUse unwind, custom channel & listener
 *     callbacks, envelope doneCallback, WsAsyncExecute
 *   - src/webservices_xml.cpp: reader/writer stream, canonicalization, binary
 *     dynamic string, WsPullBytes, WsPushBytes, WS_CUSTOM_TYPE callbacks
 *   - src/webservices.cpp: invoke_async_callback
 *   - src/ws2_32_dns.cpp: GetAddrInfoExW async completion callback + ExitThread unwind
 *   - src/ws2_32_ext.cpp: WahEnumerateHandleContexts AppCall + longjmp unwind
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ole2.h>
#include <urlmon.h>
#include <webservices.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#ifndef WS_E_INVALID_FORMAT
#define WS_E_INVALID_FORMAT    ((HRESULT)0x803d0000L)
#define WS_E_INVALID_OPERATION ((HRESULT)0x803d0003L)
#define WS_E_QUOTA_EXCEEDED    ((HRESULT)0x803d0008L)
#endif

/* WWSAPI types/exports omitted from older MinGW webservices.h */
typedef struct {
    void *internal0;
    void *internal1;
    void *internal2;
    void *internal3;
    void *internal4;
} T_WS_ASYNC_STATE;

struct T_WS_ASYNC_OPERATION;
typedef HRESULT (CALLBACK *T_WS_ASYNC_FUNCTION)(HRESULT hr, WS_CALLBACK_MODEL model, void *state,
                                                struct T_WS_ASYNC_OPERATION *next,
                                                const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error);
typedef struct T_WS_ASYNC_OPERATION {
    T_WS_ASYNC_FUNCTION function;
} T_WS_ASYNC_OPERATION;

typedef HRESULT (CALLBACK *T_WS_READ_TYPE_CALLBACK)(WS_XML_READER *, WS_TYPE_MAPPING, const void *,
                                                    WS_HEAP *, void *, ULONG, WS_ERROR *);
typedef HRESULT (CALLBACK *T_WS_WRITE_TYPE_CALLBACK)(WS_XML_WRITER *, WS_TYPE_MAPPING, const void *,
                                                     const void *, ULONG, WS_ERROR *);
typedef HRESULT (CALLBACK *T_WS_PUSH_BYTES_CALLBACK)(void *, WS_WRITE_CALLBACK, void *,
                                                     const WS_ASYNC_CONTEXT *, WS_ERROR *);
typedef HRESULT (CALLBACK *T_WS_PULL_BYTES_CALLBACK)(void *, void *, ULONG, ULONG *,
                                                     const WS_ASYNC_CONTEXT *, WS_ERROR *);
typedef struct {
    ULONG size;
    ULONG alignment;
    T_WS_READ_TYPE_CALLBACK readCallback;
    T_WS_WRITE_TYPE_CALLBACK writeCallback;
    void *descriptionData;
    void *isDefaultValueCallback;
} T_WS_CUSTOM_TYPE_DESCRIPTION;

typedef HRESULT (WINAPI *pWsStartReaderCanonicalization)(WS_XML_READER *, WS_WRITE_CALLBACK, void *, const void *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *pWsEndReaderCanonicalization)(WS_XML_READER *, WS_ERROR *);
typedef HRESULT (WINAPI *pWsStartWriterCanonicalization)(WS_XML_WRITER *, WS_WRITE_CALLBACK, void *, const void *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *pWsEndWriterCanonicalization)(WS_XML_WRITER *, WS_ERROR *);
typedef HRESULT (WINAPI *pWsPullBytes)(WS_XML_WRITER *, T_WS_PULL_BYTES_CALLBACK, void *, WS_ERROR *);
typedef HRESULT (WINAPI *pWsPushBytes)(WS_XML_WRITER *, T_WS_PUSH_BYTES_CALLBACK, void *, WS_ERROR *);
typedef HRESULT (WINAPI *pWsAbandonMessage)(WS_CHANNEL *, WS_MESSAGE *, WS_ERROR *);
typedef HRESULT (WINAPI *pWsAbortChannel)(WS_CHANNEL *, WS_ERROR *);
typedef HRESULT (WINAPI *pWsAbortListener)(WS_LISTENER *, WS_ERROR *);
typedef HRESULT (WINAPI *pWsAsyncExecute)(T_WS_ASYNC_STATE *, T_WS_ASYNC_FUNCTION, WS_CALLBACK_MODEL, void *, const WS_ASYNC_CONTEXT *, WS_ERROR *);

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- VEH trap for negative COM vtable probe checks ---- */
static volatile LONG g_veh_armed = 0;
static volatile LONG g_veh_hits = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_veh_armed = 0;
        InterlockedIncrement(&g_veh_hits);
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_NO_AV_HR(label, call_expr, expected_hr) do { \
    HRESULT _hr = (HRESULT)0xDEAD1440L; \
    int _av = 0; \
    if (setjmp(g_veh_jmp) == 0) { \
        g_veh_armed = 1; \
        _hr = (call_expr); \
        g_veh_armed = 0; \
    } else { \
        _av = 1; \
    } \
    CHECK(!_av && _hr == (expected_hr), "%s: av=%d hr=0x%08lx (want 0x%08lx)", \
          (label), _av, (unsigned long)_hr, (unsigned long)(expected_hr)); \
} while (0)

/* =========================================================================
 * 1. urlmon.cpp: CopyStgMedium, ReleaseBindInfo, CopyBindInfo,
 *    UriObj/StdURLMoniker IPersistStream & IMarshal, Register/FindMediaTypeClass
 * ========================================================================= */

typedef struct {
    const void *lpVtbl;
    LONG refs;
    LONG addref_calls;
    LONG release_calls;
    DWORD last_tid;
} MockUnk;

static HRESULT WINAPI mock_unk_qi(void *self, REFIID riid, void **out)
{
    (void)self; (void)riid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_unk_addref(void *self)
{
    MockUnk *u = (MockUnk *)self;
    u->last_tid = GetCurrentThreadId();
    InterlockedIncrement(&u->addref_calls);
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI mock_unk_release(void *self)
{
    MockUnk *u = (MockUnk *)self;
    u->last_tid = GetCurrentThreadId();
    InterlockedIncrement(&u->release_calls);
    return (ULONG)InterlockedDecrement(&u->refs);
}
static const void *kMockUnkVtbl[3] = {
    (const void *)mock_unk_qi,
    (const void *)mock_unk_addref,
    (const void *)mock_unk_release,
};

typedef struct {
    const void *lpVtbl;
    BYTE buf[4096];
    ULONG len;
    ULONG pos;
    LONG reads;
    LONG writes;
} MockMemStream;

static HRESULT WINAPI mock_stm_qi(void *self, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = self;
    return S_OK;
}
static ULONG WINAPI mock_stm_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI mock_stm_release(void *self) { (void)self; return 1; }
static HRESULT WINAPI mock_stm_read(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockMemStream *s = (MockMemStream *)self;
    (void)GetTickCount(); /* guest Win32 call inside tt::AppCall */
    InterlockedIncrement(&s->reads);
    ULONG avail = (s->pos <= s->len) ? (s->len - s->pos) : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take > 0) {
        memcpy(pv, s->buf + s->pos, take);
        s->pos += take;
    }
    if (pcbRead) *pcbRead = take;
    return (take == cb) ? S_OK : S_FALSE;
}
static HRESULT WINAPI mock_stm_write(void *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockMemStream *s = (MockMemStream *)self;
    (void)GetTickCount(); /* guest Win32 call inside tt::AppCall */
    InterlockedIncrement(&s->writes);
    if (s->pos + cb > sizeof(s->buf)) return STG_E_MEDIUMFULL;
    memcpy(s->buf + s->pos, pv, cb);
    s->pos += cb;
    if (s->pos > s->len) s->len = s->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static const void *kMockStmVtbl[5] = {
    (const void *)mock_stm_qi,
    (const void *)mock_stm_addref,
    (const void *)mock_stm_release,
    (const void *)mock_stm_read,
    (const void *)mock_stm_write,
};

typedef struct {
    const void *lpVtbl;
    IUnknown *param_obj;
    LONG get_calls;
    LONG reg_calls;
} MockBindCtx;

static HRESULT WINAPI mock_bc_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mock_bc_reg(void *self, LPOLESTR key, IUnknown *punk)
{
    MockBindCtx *bc = (MockBindCtx *)self;
    (void)key;
    (void)GetTickCount();
    InterlockedIncrement(&bc->reg_calls);
    if (bc->param_obj) IUnknown_Release(bc->param_obj);
    bc->param_obj = punk;
    if (punk) IUnknown_AddRef(punk);
    return S_OK;
}
static HRESULT WINAPI mock_bc_get(void *self, LPOLESTR key, IUnknown **ppunk)
{
    MockBindCtx *bc = (MockBindCtx *)self;
    (void)key;
    (void)GetTickCount();
    InterlockedIncrement(&bc->get_calls);
    if (!bc->param_obj) { *ppunk = NULL; return E_FAIL; }
    *ppunk = bc->param_obj;
    IUnknown_AddRef(bc->param_obj);
    return S_OK;
}
static HRESULT WINAPI mock_bc_get_bad_obj(void *self, LPOLESTR key, IUnknown **ppunk)
{
    (void)self; (void)key;
    *ppunk = (IUnknown *)(uintptr_t)0x1234;
    return S_OK;
}

/* ---- Sparse IUri / IUriPriv mocks for IUriPriv::GetCreateFlags slot 34 check ---- */
static const GUID kIID_IUriPriv_test = { 0x50295b0c, 0x6b79, 0x4935, { 0xae,0xd8,0x05,0xd8,0x0e,0xc8,0x6a,0x60 } };

typedef struct {
    const void *lpVtbl;
    LONG refs;
    LONG get_create_flags_calls;
} MockUriPriv;

typedef struct {
    const void *lpVtbl;
    LONG refs;
    MockUriPriv *priv;
} MockUri;

static HRESULT WINAPI mock_up_qi(void *self, REFIID riid, void **out)
{ (void)self; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mock_up_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockUriPriv *)self)->refs); }
static ULONG WINAPI mock_up_release(void *self) { return (ULONG)InterlockedDecrement(&((MockUriPriv *)self)->refs); }
static HRESULT WINAPI mock_up_stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mock_up_get_create_flags(void *self, DWORD *pdwFlags)
{
    MockUriPriv *p = (MockUriPriv *)self;
    InterlockedIncrement(&p->get_create_flags_calls);
    if (pdwFlags) *pdwFlags = Uri_CREATE_NO_CANONICALIZE;
    return S_OK;
}

static HRESULT WINAPI mock_uri_qi(void *self, REFIID riid, void **out)
{
    MockUri *u = (MockUri *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &kIID_IUriPriv_test) && u->priv) {
        InterlockedIncrement(&u->priv->refs);
        *out = u->priv;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_uri_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockUri *)self)->refs); }
static ULONG WINAPI mock_uri_release(void *self) { return (ULONG)InterlockedDecrement(&((MockUri *)self)->refs); }
static HRESULT WINAPI mock_uri_get_prop_bstr(void *self, Uri_PROPERTY prop, BSTR *pbstr, DWORD flags)
{
    (void)self; (void)flags;
    if (!pbstr) return E_POINTER;
    *pbstr = NULL;
    if (prop == Uri_PROPERTY_SCHEME_NAME) { *pbstr = SysAllocString(L"http"); return S_OK; }
    if (prop == Uri_PROPERTY_HOST) { *pbstr = SysAllocString(L"sparse.test"); return S_OK; }
    if (prop == Uri_PROPERTY_PATH) { *pbstr = SysAllocString(L"/a/b/../c"); return S_OK; }
    return S_FALSE;
}
static HRESULT WINAPI mock_uri_has_prop(void *self, Uri_PROPERTY prop, BOOL *pfHas)
{ (void)self; (void)prop; if (pfHas) *pfHas = FALSE; return S_OK; }
static HRESULT WINAPI mock_uri_get_props(void *self, DWORD *pdw)
{ (void)self; if (pdw) *pdw = 0; return S_OK; }
static HRESULT WINAPI mock_uri_stub(void *self) { (void)self; return E_NOTIMPL; }

static void test_urlmon_com_probes_and_appcall(void)
{
    /* ---- CopyStgMedium negative vtable probes ---- */
    void *bad_vtbl_ptr_obj[1] = { (void *)(uintptr_t)0x1234 };
    void *null_addref_vtbl[3] = { (void *)mock_unk_qi, NULL, (void *)mock_unk_release };
    void *null_addref_obj[1] = { (void *)null_addref_vtbl };

    STGMEDIUM src, dst;
    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    src.tymed = TYMED_HGLOBAL;
    src.pUnkForRelease = (IUnknown *)(uintptr_t)0x1234;
    EXPECT_NO_AV_HR("CopyStgMedium bad pUnkForRelease ptr", CopyStgMedium(&src, &dst), E_INVALIDARG);

    src.pUnkForRelease = (IUnknown *)bad_vtbl_ptr_obj;
    EXPECT_NO_AV_HR("CopyStgMedium bad pUnkForRelease vtbl", CopyStgMedium(&src, &dst), E_INVALIDARG);

    src.pUnkForRelease = (IUnknown *)null_addref_obj;
    EXPECT_NO_AV_HR("CopyStgMedium NULL AddRef on pUnkForRelease", CopyStgMedium(&src, &dst), E_INVALIDARG);

    memset(&src, 0, sizeof(src));
    src.tymed = TYMED_ISTREAM;
    src.pstm = (IStream *)null_addref_obj;
    EXPECT_NO_AV_HR("CopyStgMedium NULL AddRef on TYMED_ISTREAM", CopyStgMedium(&src, &dst), E_INVALIDARG);

    memset(&src, 0, sizeof(src));
    src.tymed = TYMED_ISTORAGE;
    src.pstg = (IStorage *)bad_vtbl_ptr_obj;
    EXPECT_NO_AV_HR("CopyStgMedium bad vtbl on TYMED_ISTORAGE", CopyStgMedium(&src, &dst), E_INVALIDARG);

    /* ---- CopyStgMedium + CopyBindInfo + ReleaseBindInfo valid guest COM ---- */
    MockUnk u = { kMockUnkVtbl, 1, 0, 0, 0 };
    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    src.tymed = TYMED_HGLOBAL;
    src.pUnkForRelease = (IUnknown *)&u;
    CHECK(CopyStgMedium(&src, &dst) == S_OK && u.addref_calls == 1 && u.refs == 2,
          "CopyStgMedium valid pUnkForRelease failed: addref=%ld refs=%ld", u.addref_calls, u.refs);
    IUnknown_Release(dst.pUnkForRelease);

    BINDINFO bi_src, bi_dst;
    memset(&bi_src, 0, sizeof(bi_src));
    memset(&bi_dst, 0, sizeof(bi_dst));
    bi_src.cbSize = sizeof(bi_src);
    bi_dst.cbSize = sizeof(bi_dst);
    bi_src.pUnk = (IUnknown *)&u;
    CHECK(CopyBindInfo(&bi_src, &bi_dst) == S_OK && u.addref_calls == 2 && u.refs == 2,
          "CopyBindInfo valid pUnk failed: addref=%ld refs=%ld", u.addref_calls, u.refs);
    ReleaseBindInfo(&bi_dst);
    CHECK(u.release_calls == 2 && u.refs == 1 && u.last_tid == GetCurrentThreadId(),
          "ReleaseBindInfo valid pUnk failed: rel=%ld refs=%ld", u.release_calls, u.refs);

    /* ---- UriObj IPersistStream & IMarshal sparse vtable probes + round-trip ---- */
    IUri *uri = NULL;
    CHECK(CreateUri(L"https://example.test:8443/a/b?k=v#f", 0, 0, &uri) == S_OK && uri != NULL,
          "CreateUri failed");
    if (uri) {
        IPersistStream *pstm = NULL;
        IMarshal *pmarsh = NULL;
        CHECK(IUri_QueryInterface(uri, &IID_IPersistStream, (void **)&pstm) == S_OK && pstm != NULL,
              "IUri QI IPersistStream failed");
        CHECK(IUri_QueryInterface(uri, &IID_IMarshal, (void **)&pmarsh) == S_OK && pmarsh != NULL,
              "IUri QI IMarshal failed");

        void *null_read_vtbl[5]  = { (void *)mock_stm_qi, (void *)mock_stm_addref, (void *)mock_stm_release, NULL, (void *)mock_stm_write };
        void *null_write_vtbl[5] = { (void *)mock_stm_qi, (void *)mock_stm_addref, (void *)mock_stm_release, (void *)mock_stm_read, NULL };
        void *null_read_stm[1]  = { (void *)null_read_vtbl };
        void *null_write_stm[1] = { (void *)null_write_vtbl };

        if (pstm) {
            EXPECT_NO_AV_HR("Uri IPersistStream::Load NULL Read slot",
                            IPersistStream_Load(pstm, (IStream *)null_read_stm), E_POINTER);
            EXPECT_NO_AV_HR("Uri IPersistStream::Save NULL Write slot",
                            IPersistStream_Save(pstm, (IStream *)null_write_stm, FALSE), E_POINTER);

            MockMemStream ms;
            memset(&ms, 0, sizeof(ms));
            ms.lpVtbl = kMockStmVtbl;
            CHECK(IPersistStream_Save(pstm, (IStream *)&ms, FALSE) == S_OK && ms.writes > 0,
                  "Uri IPersistStream::Save valid guest stream failed: writes=%ld", ms.writes);
            ms.pos = 0;
            IUri *uri2 = NULL;
            CHECK(CreateUri(L"http://placeholder.invalid/", 0, 0, &uri2) == S_OK && uri2 != NULL,
                  "CreateUri placeholder failed");
            if (uri2) {
                IPersistStream *pstm2 = NULL;
                CHECK(IUri_QueryInterface(uri2, &IID_IPersistStream, (void **)&pstm2) == S_OK && pstm2,
                      "uri2 QI IPersistStream failed");
                if (pstm2) {
                    CHECK(IPersistStream_Load(pstm2, (IStream *)&ms) == S_OK && ms.reads > 0,
                          "Uri IPersistStream::Load valid guest stream failed: reads=%ld", ms.reads);
                    IPersistStream_Release(pstm2);
                }
                BSTR host = NULL;
                CHECK(IUri_GetHost(uri2, &host) == S_OK && host && wcscmp(host, L"example.test") == 0,
                      "Uri reloaded host mismatch");
                if (host) SysFreeString(host);
                IUri_Release(uri2);
            }
            IPersistStream_Release(pstm);
        }
        if (pmarsh) {
            EXPECT_NO_AV_HR("Uri IMarshal::MarshalInterface NULL Write slot",
                            IMarshal_MarshalInterface(pmarsh, (IStream *)null_write_stm, &IID_IUri, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL),
                            E_POINTER);
            void *unm = NULL;
            EXPECT_NO_AV_HR("Uri IMarshal::UnmarshalInterface NULL Read slot",
                            IMarshal_UnmarshalInterface(pmarsh, (IStream *)null_read_stm, &IID_IUri, &unm),
                            E_POINTER);
            IMarshal_Release(pmarsh);
        }
        IUri_Release(uri);
    }

    /* ---- StdURLMoniker IPersistStream negative probes + valid round-trip ---- */
    IMoniker *mk = NULL;
    CHECK(CreateURLMonikerEx(NULL, L"https://moniker.test/path", &mk, URL_MK_UNIFORM) == S_OK && mk != NULL,
          "CreateURLMonikerEx failed");
    if (mk) {
        IPersistStream *mpstm = NULL;
        CHECK(IMoniker_QueryInterface(mk, &IID_IPersistStream, (void **)&mpstm) == S_OK && mpstm != NULL,
              "Moniker QI IPersistStream failed");
        if (mpstm) {
            void *null_read_vtbl[5]  = { (void *)mock_stm_qi, (void *)mock_stm_addref, (void *)mock_stm_release, NULL, (void *)mock_stm_write };
            void *null_write_vtbl[5] = { (void *)mock_stm_qi, (void *)mock_stm_addref, (void *)mock_stm_release, (void *)mock_stm_read, NULL };
            void *null_read_stm[1]  = { (void *)null_read_vtbl };
            void *null_write_stm[1] = { (void *)null_write_vtbl };

            EXPECT_NO_AV_HR("StdURLMoniker Load unmapped stream",
                            IPersistStream_Load(mpstm, (IStream *)(uintptr_t)0x1234), E_POINTER);
            EXPECT_NO_AV_HR("StdURLMoniker Save unmapped stream",
                            IPersistStream_Save(mpstm, (IStream *)(uintptr_t)0x1234, FALSE), E_POINTER);
            EXPECT_NO_AV_HR("StdURLMoniker Load NULL Read slot",
                            IPersistStream_Load(mpstm, (IStream *)null_read_stm), E_POINTER);
            EXPECT_NO_AV_HR("StdURLMoniker Save NULL Write slot",
                            IPersistStream_Save(mpstm, (IStream *)null_write_stm, FALSE), E_POINTER);

            MockMemStream ms;
            memset(&ms, 0, sizeof(ms));
            ms.lpVtbl = kMockStmVtbl;
            CHECK(IPersistStream_Save(mpstm, (IStream *)&ms, FALSE) == S_OK && ms.writes == 2,
                  "StdURLMoniker Save valid guest stream failed");
            ms.pos = 0;
            CHECK(IPersistStream_Load(mpstm, (IStream *)&ms) == S_OK && ms.reads == 2,
                  "StdURLMoniker Load valid guest stream failed");
            IPersistStream_Release(mpstm);
        }
        IMoniker_Release(mk);
    }

    /* ---- RegisterMediaTypeClass / FindMediaTypeClass probes + guest IBindCtx ---- */
    const char *mtypes[1] = { "application/x-titania-h10w10" };
    CLSID clsid_in = { 0x11223344, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x10 } };
    CLSID clsid_out;
    memset(&clsid_out, 0, sizeof(clsid_out));

    /* Mock IBindCtx with NULL GetObjectParam (slot 10) and NULL RegisterObjectParam (slot 9) */
    const void *null_bc_vtbl[13] = {
        (const void *)mock_unk_qi, (const void *)mock_stm_addref, (const void *)mock_stm_release,
        (const void *)mock_bc_stub, (const void *)mock_bc_stub, (const void *)mock_bc_stub,
        (const void *)mock_bc_stub, (const void *)mock_bc_stub, (const void *)mock_bc_stub,
        NULL, NULL, (const void *)mock_bc_stub, (const void *)mock_bc_stub
    };
    MockBindCtx bad_bc = { null_bc_vtbl, NULL, 0, 0 };
    EXPECT_NO_AV_HR("RegisterMediaTypeClass NULL GetObjectParam/RegisterObjectParam",
                    RegisterMediaTypeClass((IBindCtx *)&bad_bc, 1, mtypes, &clsid_in, 0), E_POINTER);

    /* Mock IBindCtx whose GetObjectParam returns an unmapped IUnknown* */
    const void *bad_obj_bc_vtbl[13] = {
        (const void *)mock_unk_qi, (const void *)mock_stm_addref, (const void *)mock_stm_release,
        (const void *)mock_bc_stub, (const void *)mock_bc_stub, (const void *)mock_bc_stub,
        (const void *)mock_bc_stub, (const void *)mock_bc_stub, (const void *)mock_bc_stub,
        (const void *)mock_bc_reg, (const void *)mock_bc_get_bad_obj, (const void *)mock_bc_stub, (const void *)mock_bc_stub
    };
    MockBindCtx bad_obj_bc = { bad_obj_bc_vtbl, NULL, 0, 0 };
    {
        HRESULT hr = S_OK;
        int av = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            hr = RegisterMediaTypeClass((IBindCtx *)&bad_obj_bc, 1, mtypes, &clsid_in, 0);
            g_veh_armed = 0;
        } else {
            av = 1;
        }
        CHECK(!av && SUCCEEDED(hr), "RegisterMediaTypeClass bad unk from GetObjectParam: av=%d hr=0x%08lx", av, (unsigned long)hr);
        if (bad_obj_bc.param_obj) { IUnknown_Release(bad_obj_bc.param_obj); bad_obj_bc.param_obj = NULL; }
    }

    /* Valid guest IBindCtx round-trip */
    const void *good_bc_vtbl[13] = {
        (const void *)mock_unk_qi, (const void *)mock_stm_addref, (const void *)mock_stm_release,
        (const void *)mock_bc_stub, (const void *)mock_bc_stub, (const void *)mock_bc_stub,
        (const void *)mock_bc_stub, (const void *)mock_bc_stub, (const void *)mock_bc_stub,
        (const void *)mock_bc_reg, (const void *)mock_bc_get, (const void *)mock_bc_stub, (const void *)mock_bc_stub
    };
    MockBindCtx good_bc = { good_bc_vtbl, NULL, 0, 0 };
    CHECK(RegisterMediaTypeClass((IBindCtx *)&good_bc, 1, mtypes, &clsid_in, 0) == S_OK &&
          good_bc.reg_calls == 1,
          "RegisterMediaTypeClass valid guest IBindCtx failed");
    CHECK(FindMediaTypeClass((IBindCtx *)&good_bc, mtypes[0], &clsid_out, 0) == S_OK &&
          memcmp(&clsid_out, &clsid_in, sizeof(CLSID)) == 0 && good_bc.get_calls >= 2,
          "FindMediaTypeClass valid guest IBindCtx failed");

    /* Review #2: sparse IBindCtx with NULL slot 12 (RevokeObjectParam) -> RevokeBindStatusCallback returns S_OK on miss */
    const void *no_revoke_bc_vtbl[13] = {
        (const void *)mock_unk_qi, (const void *)mock_stm_addref, (const void *)mock_stm_release,
        (const void *)mock_bc_stub, (const void *)mock_bc_stub, (const void *)mock_bc_stub,
        (const void *)mock_bc_stub, (const void *)mock_bc_stub, (const void *)mock_bc_stub,
        (const void *)mock_bc_reg, (const void *)mock_bc_get, (const void *)mock_bc_stub, NULL
    };
    MockBindCtx miss_bc = { no_revoke_bc_vtbl, NULL, 0, 0 };
    CHECK(RevokeBindStatusCallback((IBindCtx *)&miss_bc, (IBindStatusCallback *)&u) == S_OK && miss_bc.get_calls == 1,
          "RevokeBindStatusCallback sparse IBindCtx (NULL slot 12 on miss) failed");

    /* Review #2: sparse IBindCtx with existing bag & NULL slot 9 (RegisterObjectParam) -> RegisterMediaTypeClass S_OK */
    const void *no_reg_bc_vtbl[13] = {
        (const void *)mock_unk_qi, (const void *)mock_stm_addref, (const void *)mock_stm_release,
        (const void *)mock_bc_stub, (const void *)mock_bc_stub, (const void *)mock_bc_stub,
        (const void *)mock_bc_stub, (const void *)mock_bc_stub, (const void *)mock_bc_stub,
        NULL, (const void *)mock_bc_get, (const void *)mock_bc_stub, (const void *)mock_bc_stub
    };
    MockBindCtx existing_bag_bc = { no_reg_bc_vtbl, good_bc.param_obj, 0, 0 };
    const char *mtypes2[1] = { "application/x-titania-h10w10-b" };
    CHECK(RegisterMediaTypeClass((IBindCtx *)&existing_bag_bc, 1, mtypes2, &clsid_in, 0) == S_OK,
          "RegisterMediaTypeClass sparse IBindCtx (existing bag, NULL slot 9) failed");
    if (good_bc.param_obj) { IUnknown_Release(good_bc.param_obj); good_bc.param_obj = NULL; }

    /* Review #1: IUriPriv::GetCreateFlags slot 34 exact probe (both NULL slot 34/valid 31 and valid 34/NULL 31) */
    const void *mock_uri_vtbl[28];
    for (int i = 0; i < 28; i++) mock_uri_vtbl[i] = (const void *)mock_uri_stub;
    mock_uri_vtbl[0] = (const void *)mock_uri_qi;
    mock_uri_vtbl[1] = (const void *)mock_uri_addref;
    mock_uri_vtbl[2] = (const void *)mock_uri_release;
    mock_uri_vtbl[3] = (const void *)mock_uri_get_prop_bstr;
    mock_uri_vtbl[6] = (const void *)mock_uri_has_prop;
    mock_uri_vtbl[26] = (const void *)mock_uri_get_props;

    /* Case A: valid slot 31, NULL slot 34 -> CreateIUriBuilder must NOT AV */
    const void *priv_null34_vtbl[35];
    for (int i = 0; i < 35; i++) priv_null34_vtbl[i] = (const void *)mock_up_stub;
    priv_null34_vtbl[0] = (const void *)mock_up_qi;
    priv_null34_vtbl[1] = (const void *)mock_up_addref;
    priv_null34_vtbl[2] = (const void *)mock_up_release;
    priv_null34_vtbl[34] = NULL;
    MockUriPriv priv_null34 = { priv_null34_vtbl, 1, 0 };
    MockUri uri_null34 = { mock_uri_vtbl, 1, &priv_null34 };
    IUriBuilder *ub_a = NULL;
    EXPECT_NO_AV_HR("CreateIUriBuilder IUriPriv NULL slot 34 (valid slot 31)",
                    CreateIUriBuilder((IUri *)&uri_null34, 0, 0, &ub_a), S_OK);
    if (ub_a) IUriBuilder_Release(ub_a);
    CHECK(priv_null34.refs == 1, "priv_null34 refcount leak: %ld", priv_null34.refs);

    /* Case B: NULL slot 31, valid slot 34 -> orig_flags (Uri_CREATE_NO_CANONICALIZE) preserved */
    const void *priv_valid34_vtbl[35];
    for (int i = 0; i < 35; i++) priv_valid34_vtbl[i] = (const void *)mock_up_stub;
    priv_valid34_vtbl[0] = (const void *)mock_up_qi;
    priv_valid34_vtbl[1] = (const void *)mock_up_addref;
    priv_valid34_vtbl[2] = (const void *)mock_up_release;
    priv_valid34_vtbl[31] = NULL;
    priv_valid34_vtbl[34] = (const void *)mock_up_get_create_flags;
    MockUriPriv priv_valid34 = { priv_valid34_vtbl, 1, 0 };
    MockUri uri_valid34 = { mock_uri_vtbl, 1, &priv_valid34 };
    IUriBuilder *ub_b = NULL;
    CHECK(CreateIUriBuilder((IUri *)&uri_valid34, 0, 0, &ub_b) == S_OK && ub_b != NULL &&
          priv_valid34.get_create_flags_calls == 1,
          "CreateIUriBuilder IUriPriv valid slot 34 (NULL slot 31) calls=%ld", priv_valid34.get_create_flags_calls);
    if (ub_b) {
        IUri *built = NULL;
        CHECK(IUriBuilder_SetFragment(ub_b, L"f") == S_OK, "IUriBuilder SetFragment failed");
        CHECK(IUriBuilder_CreateUriWithFlags(ub_b, Uri_CREATE_CANONICALIZE, 0x1 /* UriBuilder_USE_ORIGINAL_FLAGS */, 0, 0, &built) == S_OK && built != NULL,
              "CreateUriWithFlags USE_ORIGINAL_FLAGS failed");
        if (built) {
            BSTR path = NULL;
            CHECK(IUri_GetPath(built, &path) == S_OK && path && wcscmp(path, L"/a/b/../c") == 0,
                  "CreateUriWithFlags did not preserve Uri_CREATE_NO_CANONICALIZE orig_flags");
            if (path) SysFreeString(path);
            IUri_Release(built);
        }
        IUriBuilder_Release(ub_b);
    }
    CHECK(priv_valid34.refs == 1, "priv_valid34 refcount leak: %ld", priv_valid34.refs);
}

/* =========================================================================
 * 2. webservices_xml.cpp: ALL 9 callback sites (stream read/write,
 *    reader/writer canon, binary dynString, PullBytes, PushBytes, CUSTOM_TYPE)
 * ========================================================================= */

typedef struct {
    const char *data;
    ULONG len;
    ULONG pos;
    int calls;
} XmlReadCtx;

static HRESULT CALLBACK xml_stream_read_cb(void *state, void *bytes, ULONG maxSize, ULONG *actualSize,
                                           const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error)
{
    XmlReadCtx *c = (XmlReadCtx *)state;
    (void)asyncContext; (void)error;
    (void)GetTickCount();
    c->calls++;
    ULONG avail = (c->pos < c->len) ? (c->len - c->pos) : 0;
    ULONG take = maxSize < avail ? maxSize : avail;
    if (take > 0) { memcpy(bytes, c->data + c->pos, take); c->pos += take; }
    *actualSize = take;
    return S_OK;
}

static HRESULT CALLBACK xml_collect_write_cb(void *state, const WS_BYTES *buffers, ULONG count,
                                             const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error)
{
    int *calls = (int *)state;
    (void)buffers; (void)count; (void)asyncContext; (void)error;
    (void)GetTickCount();
    (*calls)++;
    return S_OK;
}

static HRESULT CALLBACK xml_dyn_str_cb(void *state, const WS_XML_STRING *s, BOOL *found, ULONG *id, WS_ERROR *error)
{
    int *calls = (int *)state;
    (void)s; (void)error;
    (void)GetTickCount();
    (*calls)++;
    *found = TRUE;
    *id = (ULONG)(*calls);
    return S_OK;
}

static HRESULT CALLBACK xml_pull_cb(void *state, void *buffer, ULONG maxSize, ULONG *actualSize,
                                    const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error)
{
    int *step = (int *)state;
    (void)asyncContext; (void)error;
    (void)GetTickCount();
    if (*step == 0 && maxSize >= 4) {
        memcpy(buffer, "ABCD", 4);
        *actualSize = 4;
        *step = 1;
    } else {
        *actualSize = 0;
    }
    return S_OK;
}

static HRESULT CALLBACK xml_push_cb(void *state, WS_WRITE_CALLBACK writeCallback,
                                    void *writeCallbackState, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error)
{
    int *calls = (int *)state;
    (void)asyncContext;
    (void)GetTickCount();
    (*calls)++;
    WS_BYTES b = { 3, (BYTE *)"XYZ" };
    return writeCallback(writeCallbackState, &b, 1, NULL, error);
}

static HRESULT CALLBACK custom_type_read_cb(WS_XML_READER *reader, WS_TYPE_MAPPING mapping,
                                            const void *descData, WS_HEAP *heap,
                                            void *value, ULONG valueSize, WS_ERROR *error)
{
    int *calls = (int *)descData;
    (void)mapping; (void)heap;
    (void)GetTickCount();
    (*calls)++;
    ULONG total = 0, got = 0;
    HRESULT hr = S_OK;
    while (total < valueSize) {
        hr = WsReadCharsUtf8(reader, (BYTE *)value + total, valueSize - total, &got, error);
        if (FAILED(hr) || got == 0) break;
        total += got;
    }
    if (SUCCEEDED(hr)) {
        BYTE dummy;
        hr = WsReadCharsUtf8(reader, &dummy, 1, &got, error);
    }
    return hr;
}

static HRESULT CALLBACK custom_type_write_cb(WS_XML_WRITER *writer, WS_TYPE_MAPPING mapping,
                                             const void *descData, const void *value,
                                             ULONG valueSize, WS_ERROR *error)
{
    int *calls = (int *)descData;
    (void)mapping;
    (void)GetTickCount();
    (*calls)++;
    return WsWriteCharsUtf8(writer, (const BYTE *)value, valueSize, error);
}

static void test_webservices_xml_callbacks(void)
{
    HMODULE hws = GetModuleHandleA("webservices.dll");
    pWsStartReaderCanonicalization fnStartRCanon = (pWsStartReaderCanonicalization)GetProcAddress(hws, "WsStartReaderCanonicalization");
    pWsEndReaderCanonicalization fnEndRCanon = (pWsEndReaderCanonicalization)GetProcAddress(hws, "WsEndReaderCanonicalization");
    pWsStartWriterCanonicalization fnStartWCanon = (pWsStartWriterCanonicalization)GetProcAddress(hws, "WsStartWriterCanonicalization");
    pWsEndWriterCanonicalization fnEndWCanon = (pWsEndWriterCanonicalization)GetProcAddress(hws, "WsEndWriterCanonicalization");
    pWsPullBytes fnPullBytes = (pWsPullBytes)GetProcAddress(hws, "WsPullBytes");
    pWsPushBytes fnPushBytes = (pWsPushBytes)GetProcAddress(hws, "WsPushBytes");
    CHECK(fnStartRCanon && fnEndRCanon && fnStartWCanon && fnEndWCanon && fnPullBytes && fnPushBytes,
          "webservices.dll XML callback exports missing");

    WS_XML_READER *reader = NULL;
    WS_XML_WRITER *writer = NULL;
    WS_HEAP *heap = NULL;
    CHECK(WsCreateReader(NULL, 0, &reader, NULL) == S_OK, "WsCreateReader failed");
    CHECK(WsCreateWriter(NULL, 0, &writer, NULL) == S_OK, "WsCreateWriter failed");
    CHECK(WsCreateHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK, "WsCreateHeap failed");

    /* 1 & 2: Reader streamReadCb + reader canonCb */
    const char *xml = "<root><val>hi</val></root>";
    XmlReadCtx rctx = { xml, (ULONG)strlen(xml), 0, 0 };
    WS_XML_READER_TEXT_ENCODING renc;
    memset(&renc, 0, sizeof(renc));
    renc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_TEXT;
    renc.charSet = WS_CHARSET_UTF8;
    WS_XML_READER_STREAM_INPUT rsin;
    memset(&rsin, 0, sizeof(rsin));
    rsin.input.inputType = WS_XML_READER_INPUT_TYPE_STREAM;
    rsin.readCallback = xml_stream_read_cb;
    rsin.readCallbackState = &rctx;
    int rcanon_calls = 0;
    CHECK(WsSetInput(reader, &renc.encoding, &rsin.input, NULL, 0, NULL) == S_OK, "WsSetInput stream failed");
    CHECK(fnStartRCanon && fnStartRCanon(reader, xml_collect_write_cb, &rcanon_calls, NULL, 0, NULL) == S_OK,
          "WsStartReaderCanonicalization failed");
    CHECK(WsFillReader(reader, (ULONG)strlen(xml), NULL, NULL) == S_OK && rctx.calls > 0,
          "WsFillReader stream callback failed: calls=%d", rctx.calls);
    CHECK(WsReadToStartElement(reader, NULL, NULL, NULL, NULL) == S_OK, "WsReadToStartElement failed");
    CHECK(WsReadStartElement(reader, NULL) == S_OK, "WsReadStartElement failed");
    CHECK(fnEndRCanon && fnEndRCanon(reader, NULL) == S_OK && rcanon_calls > 0,
          "reader canon callback failed: calls=%d", rcanon_calls);

    /* 3, 4, 5, 6, 7: Writer streamWriteCb, writer canonCb, WsPullBytes, WsPushBytes, CUSTOM_TYPE write */
    int wstream_calls = 0, wcanon_calls = 0, pull_step = 0, push_calls = 0, custom_w_calls = 0;
    WS_XML_WRITER_TEXT_ENCODING wenc;
    memset(&wenc, 0, sizeof(wenc));
    wenc.encoding.encodingType = WS_XML_WRITER_ENCODING_TYPE_TEXT;
    wenc.charSet = WS_CHARSET_UTF8;
    WS_XML_WRITER_STREAM_OUTPUT wsout;
    memset(&wsout, 0, sizeof(wsout));
    wsout.output.outputType = WS_XML_WRITER_OUTPUT_TYPE_STREAM;
    wsout.writeCallback = xml_collect_write_cb;
    wsout.writeCallbackState = &wstream_calls;
    CHECK(WsSetOutput(writer, &wenc.encoding, &wsout.output, NULL, 0, NULL) == S_OK, "WsSetOutput stream failed");
    CHECK(fnStartWCanon && fnStartWCanon(writer, xml_collect_write_cb, &wcanon_calls, NULL, 0, NULL) == S_OK,
          "WsStartWriterCanonicalization failed");
    WS_XML_STRING rootLoc = WS_XML_STRING_VALUE("root");
    WS_XML_STRING custLoc = WS_XML_STRING_VALUE("cust");
    WS_XML_STRING emptyNs = WS_XML_STRING_VALUE("");
    CHECK(WsWriteStartElement(writer, NULL, &rootLoc, &emptyNs, NULL) == S_OK, "WsWriteStartElement failed");
    CHECK(fnPullBytes && fnPullBytes(writer, xml_pull_cb, &pull_step, NULL) == S_OK && pull_step == 1, "WsPullBytes failed");
    CHECK(fnPushBytes && fnPushBytes(writer, xml_push_cb, &push_calls, NULL) == S_OK && push_calls == 1, "WsPushBytes failed");
    T_WS_CUSTOM_TYPE_DESCRIPTION ctd;
    memset(&ctd, 0, sizeof(ctd));
    ctd.size = 2;
    ctd.alignment = 1;
    ctd.readCallback = custom_type_read_cb;
    ctd.writeCallback = custom_type_write_cb;
    ctd.descriptionData = &custom_w_calls;
    WS_ELEMENT_DESCRIPTION ced = { &custLoc, &emptyNs, WS_CUSTOM_TYPE, &ctd };
    CHECK(WsWriteElement(writer, &ced, WS_WRITE_REQUIRED_VALUE, "OK", 2, NULL) == S_OK && custom_w_calls == 1,
          "WS_CUSTOM_TYPE writeCallback failed");
    CHECK(WsWriteEndElement(writer, NULL) == S_OK && wcanon_calls > 0, "writer canonCb failed");
    CHECK(fnEndWCanon && fnEndWCanon(writer, NULL) == S_OK, "WsEndWriterCanonicalization failed");
    CHECK(WsFlushWriter(writer, 0, NULL, NULL) == S_OK && wstream_calls > 0, "writer streamWriteCb failed");

    /* 8: Writer binary dynStringCb */
    int dyn_calls = 0;
    WS_XML_WRITER_BINARY_ENCODING benc;
    memset(&benc, 0, sizeof(benc));
    benc.encoding.encodingType = WS_XML_WRITER_ENCODING_TYPE_BINARY;
    benc.dynamicStringCallback = xml_dyn_str_cb;
    benc.dynamicStringCallbackState = &dyn_calls;
    WS_XML_WRITER_BUFFER_OUTPUT wbout;
    memset(&wbout, 0, sizeof(wbout));
    wbout.output.outputType = WS_XML_WRITER_OUTPUT_TYPE_BUFFER;
    CHECK(WsSetOutput(writer, &benc.encoding, &wbout.output, NULL, 0, NULL) == S_OK, "WsSetOutput binary failed");
    CHECK(WsWriteStartElement(writer, NULL, &rootLoc, &emptyNs, NULL) == S_OK, "bin start failed");
    CHECK(WsWriteEndElement(writer, NULL) == S_OK, "bin end failed");
    CHECK(WsFlushWriter(writer, 0, NULL, NULL) == S_OK && dyn_calls > 0,
          "binary dynStringCb failed: calls=%d", dyn_calls);

    /* 9: CUSTOM_TYPE readCallback */
    const char *cxml = "<cust>HI</cust>";
    WS_XML_READER_BUFFER_INPUT rbin;
    memset(&rbin, 0, sizeof(rbin));
    rbin.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
    rbin.encodedData = (void *)cxml;
    rbin.encodedDataSize = (ULONG)strlen(cxml);
    int custom_r_calls = 0;
    ctd.descriptionData = &custom_r_calls;
    char cbuf[4] = { 0 };
    CHECK(WsSetInput(reader, &renc.encoding, &rbin.input, NULL, 0, NULL) == S_OK, "WsSetInput custom failed");
    CHECK(WsReadElement(reader, &ced, WS_READ_REQUIRED_VALUE, heap, cbuf, 2, NULL) == S_OK &&
          custom_r_calls == 1 && memcmp(cbuf, "HI", 2) == 0,
          "WS_CUSTOM_TYPE readCallback failed: calls=%d", custom_r_calls);

    WsFreeHeap(heap);
    WsFreeWriter(writer);
    WsFreeReader(reader);
}

/* =========================================================================
 * 3. webservices_channel.cpp: MessageUse longjmp unwind (RED-BEFORE!),
 *    doneCallback, custom channel/listener callbacks, WsAsyncExecute
 * ========================================================================= */

static jmp_buf g_ws_unwind_jmp;

static HRESULT CALLBACK unwind_write_cb(void *state, const WS_BYTES *buffers, ULONG count,
                                        const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error)
{
    (void)state; (void)buffers; (void)count; (void)asyncContext; (void)error;
    longjmp(g_ws_unwind_jmp, 1);
    return S_OK;
}

static DWORD WINAPI msg_reset_thread(LPVOID arg)
{
    WS_MESSAGE *msg = (WS_MESSAGE *)arg;
    return (DWORD)WsResetMessage(msg, NULL);
}

static int g_done_cb_hits = 0;
static void CALLBACK msg_done_cb(void *state)
{
    (void)GetTickCount();
    (*(int *)state)++;
}

static int g_custom_hits = 0;
static HRESULT CALLBACK cc_create(WS_CHANNEL_TYPE t, const void *p, ULONG ps, void **inst, WS_ERROR *e)
{ (void)t; (void)p; (void)ps; (void)e; g_custom_hits++; *inst = (void *)(uintptr_t)0xCAFE; return S_OK; }
static HRESULT CALLBACK cc_create_unwind(WS_CHANNEL_TYPE t, const void *p, ULONG ps, void **inst, WS_ERROR *e)
{ (void)t; (void)p; (void)ps; (void)inst; (void)e; longjmp(g_ws_unwind_jmp, 1); return S_OK; }
static void CALLBACK cc_free(void *inst) { (void)inst; g_custom_hits++; }
static HRESULT CALLBACK cc_reset(void *inst, WS_ERROR *e) { (void)inst; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cc_open(void *inst, const WS_ENDPOINT_ADDRESS *ep, const WS_ASYNC_CONTEXT *ac, WS_ERROR *e)
{ (void)inst; (void)ep; (void)ac; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cc_close(void *inst, const WS_ASYNC_CONTEXT *ac, WS_ERROR *e)
{ (void)inst; (void)ac; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cc_abort(void *inst, WS_ERROR *e) { (void)inst; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cc_shutdown(void *inst, const WS_ASYNC_CONTEXT *ac, WS_ERROR *e)
{ (void)inst; (void)ac; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cc_get_prop(void *inst, WS_CHANNEL_PROPERTY_ID id, void *v, ULONG vs, WS_ERROR *e)
{ (void)inst; (void)id; (void)v; (void)vs; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cc_set_prop(void *inst, WS_CHANNEL_PROPERTY_ID id, const void *v, ULONG vs, WS_ERROR *e)
{ (void)inst; (void)id; (void)v; (void)vs; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cc_msg_async(void *inst, WS_MESSAGE *m, const WS_ASYNC_CONTEXT *ac, WS_ERROR *e)
{ (void)inst; (void)m; (void)ac; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cc_abandon(void *inst, WS_MESSAGE *m, WS_ERROR *e)
{ (void)inst; (void)m; (void)e; g_custom_hits++; return S_OK; }

static HRESULT CALLBACK cl_create(WS_CHANNEL_TYPE t, const void *p, ULONG ps, void **inst, WS_ERROR *e)
{ (void)t; (void)p; (void)ps; (void)e; g_custom_hits++; *inst = (void *)(uintptr_t)0xBEEF; return S_OK; }
static void CALLBACK cl_free(void *inst) { (void)inst; g_custom_hits++; }
static HRESULT CALLBACK cl_reset(void *inst, WS_ERROR *e) { (void)inst; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cl_open(void *inst, const WS_STRING *url, const WS_ASYNC_CONTEXT *ac, WS_ERROR *e)
{ (void)inst; (void)url; (void)ac; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cl_close(void *inst, const WS_ASYNC_CONTEXT *ac, WS_ERROR *e)
{ (void)inst; (void)ac; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cl_abort(void *inst, WS_ERROR *e) { (void)inst; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cl_get_prop(void *inst, WS_LISTENER_PROPERTY_ID id, void *v, ULONG vs, WS_ERROR *e)
{ (void)inst; (void)id; (void)v; (void)vs; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cl_set_prop(void *inst, WS_LISTENER_PROPERTY_ID id, const void *v, ULONG vs, WS_ERROR *e)
{ (void)inst; (void)id; (void)v; (void)vs; (void)e; g_custom_hits++; return S_OK; }
static HRESULT CALLBACK cl_create_ch(void *linst, const void *p, ULONG ps, void **cinst, WS_ERROR *e)
{ (void)linst; (void)p; (void)ps; (void)e; g_custom_hits++; *cinst = (void *)(uintptr_t)0xFEED; return S_OK; }
static HRESULT CALLBACK cl_accept(void *linst, void *cinst, const WS_ASYNC_CONTEXT *ac, WS_ERROR *e)
{ (void)linst; (void)cinst; (void)ac; (void)e; g_custom_hits++; return S_OK; }

static HRESULT CALLBACK async_step2(HRESULT hr, WS_CALLBACK_MODEL model, void *state,
                                    T_WS_ASYNC_OPERATION *next, const WS_ASYNC_CONTEXT *ac, WS_ERROR *e)
{
    (void)hr; (void)model; (void)ac; (void)e;
    (*(int *)state) += 10;
    next->function = NULL;
    return S_OK;
}
static HRESULT CALLBACK async_step1(HRESULT hr, WS_CALLBACK_MODEL model, void *state,
                                    T_WS_ASYNC_OPERATION *next, const WS_ASYNC_CONTEXT *ac, WS_ERROR *e)
{
    (void)hr; (void)model; (void)ac; (void)e;
    (*(int *)state) += 1;
    next->function = async_step2;
    return S_OK;
}

static void test_webservices_channel_callbacks(void)
{
    HMODULE hws = GetModuleHandleA("webservices.dll");
    pWsAbandonMessage fnAbandonMsg = (pWsAbandonMessage)GetProcAddress(hws, "WsAbandonMessage");
    pWsAbortChannel fnAbortCh = (pWsAbortChannel)GetProcAddress(hws, "WsAbortChannel");
    pWsAbortListener fnAbortLst = (pWsAbortListener)GetProcAddress(hws, "WsAbortListener");
    pWsAsyncExecute fnAsyncExec = (pWsAsyncExecute)GetProcAddress(hws, "WsAsyncExecute");
    CHECK(fnAbandonMsg && fnAbortCh && fnAbortLst && fnAsyncExec,
          "webservices.dll channel/async exports missing");
    /* ---- MessageUse longjmp unwind (deterministic red-before on golden!) ---- */
    WS_MESSAGE *msg = NULL;
    WS_XML_WRITER *writer = NULL;
    CHECK(WsCreateMessage(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, &msg, NULL) == S_OK,
          "WsCreateMessage failed");
    CHECK(WsCreateWriter(NULL, 0, &writer, NULL) == S_OK, "WsCreateWriter failed");
    CHECK(WsInitializeMessage(msg, WS_BLANK_MESSAGE, NULL, NULL) == S_OK, "WsInitializeMessage failed");

    WS_XML_WRITER_TEXT_ENCODING wenc;
    memset(&wenc, 0, sizeof(wenc));
    wenc.encoding.encodingType = WS_XML_WRITER_ENCODING_TYPE_TEXT;
    wenc.charSet = WS_CHARSET_UTF8;
    WS_XML_WRITER_STREAM_OUTPUT wsout;
    memset(&wsout, 0, sizeof(wsout));
    wsout.output.outputType = WS_XML_WRITER_OUTPUT_TYPE_STREAM;
    wsout.writeCallback = unwind_write_cb;
    wsout.writeCallbackState = NULL;
    CHECK(WsSetOutput(writer, &wenc.encoding, &wsout.output, NULL, 0, NULL) == S_OK, "WsSetOutput unwind failed");
    CHECK(WsWriteEnvelopeStart(msg, writer, msg_done_cb, &g_done_cb_hits, NULL) == S_OK, "WsWriteEnvelopeStart failed");

    int unwound = 0;
    if (setjmp(g_ws_unwind_jmp) == 0) {
        WsFlushBody(msg, 0, NULL, NULL);
    } else {
        unwound = 1;
    }
    CHECK(unwound == 1, "WsFlushBody stream callback did not longjmp");

    /* On golden 978886072, MessageUse never released busyTid/busyDepth -> second thread gets WS_E_INVALID_OPERATION! */
    HANDLE th = CreateThread(NULL, 0, msg_reset_thread, msg, 0, NULL);
    CHECK(th != NULL, "CreateThread for WsResetMessage failed");
    if (th) {
        DWORD wr = WaitForSingleObject(th, 3000);
        DWORD ec = (DWORD)E_FAIL;
        GetExitCodeThread(th, &ec);
        CloseHandle(th);
        CHECK(wr == WAIT_OBJECT_0 && (HRESULT)ec == S_OK,
              "MessageUse unwind stuck busyTid! wait=%lu hr=0x%08lx", (unsigned long)wr, (unsigned long)ec);
    }

    /* ---- doneCallback on WsWriteEnvelopeEnd & WsReadEnvelopeEnd ---- */
    g_done_cb_hits = 0;
    WS_XML_WRITER_BUFFER_OUTPUT wbout;
    memset(&wbout, 0, sizeof(wbout));
    wbout.output.outputType = WS_XML_WRITER_OUTPUT_TYPE_BUFFER;
    CHECK(WsInitializeMessage(msg, WS_BLANK_MESSAGE, NULL, NULL) == S_OK, "WsInitializeMessage 2 failed");
    CHECK(WsSetOutput(writer, &wenc.encoding, &wbout.output, NULL, 0, NULL) == S_OK, "WsSetOutput buf failed");
    CHECK(WsWriteEnvelopeStart(msg, writer, msg_done_cb, &g_done_cb_hits, NULL) == S_OK, "WsWriteEnvelopeStart 2 failed");
    CHECK(WsWriteEnvelopeEnd(msg, NULL) == S_OK && g_done_cb_hits == 1,
          "WsWriteEnvelopeEnd doneCallback failed: hits=%d", g_done_cb_hits);
    WS_BYTES envBytes = { 0, NULL };
    CHECK(WsGetWriterProperty(writer, WS_XML_WRITER_PROPERTY_BYTES, &envBytes, sizeof(envBytes), NULL) == S_OK,
          "WsGetWriterProperty BYTES failed");

    WS_XML_READER *reader = NULL;
    CHECK(WsCreateReader(NULL, 0, &reader, NULL) == S_OK, "WsCreateReader 2 failed");
    WS_XML_READER_TEXT_ENCODING renc;
    memset(&renc, 0, sizeof(renc));
    renc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_TEXT;
    renc.charSet = WS_CHARSET_UTF8;
    WS_XML_READER_BUFFER_INPUT rbin;
    memset(&rbin, 0, sizeof(rbin));
    rbin.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
    rbin.encodedData = envBytes.bytes;
    rbin.encodedDataSize = envBytes.length;
    CHECK(WsResetMessage(msg, NULL) == S_OK, "WsResetMessage 2 failed");
    CHECK(WsSetInput(reader, &renc.encoding, &rbin.input, NULL, 0, NULL) == S_OK, "WsSetInput env failed");
    CHECK(WsReadEnvelopeStart(msg, reader, msg_done_cb, &g_done_cb_hits, NULL) == S_OK, "WsReadEnvelopeStart failed");
    CHECK(WsReadEnvelopeEnd(msg, NULL) == S_OK && g_done_cb_hits == 2,
          "WsReadEnvelopeEnd doneCallback failed: hits=%d", g_done_cb_hits);

    /* ---- Custom channel & listener callbacks + createChannelCallback longjmp unwind ---- */
    g_custom_hits = 0;
    WS_CUSTOM_CHANNEL_CALLBACKS cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.createChannelCallback = cc_create_unwind;
    WS_CHANNEL_PROPERTY cprop_u = { WS_CHANNEL_PROPERTY_CUSTOM_CHANNEL_CALLBACKS, &cbs, sizeof(cbs) };
    WS_CHANNEL *ch_u = NULL;
    unwound = 0;
    if (setjmp(g_ws_unwind_jmp) == 0) {
        WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_CUSTOM_CHANNEL_BINDING, &cprop_u, 1, NULL, &ch_u, NULL);
    } else {
        unwound = 1;
    }
    CHECK(unwound == 1 && ch_u == NULL, "createChannelCallback longjmp unwind failed");

    memset(&cbs, 0, sizeof(cbs));
    cbs.createChannelCallback = cc_create;
    cbs.freeChannelCallback = cc_free;
    cbs.resetChannelCallback = cc_reset;
    cbs.openChannelCallback = cc_open;
    cbs.closeChannelCallback = cc_close;
    cbs.abortChannelCallback = cc_abort;
    cbs.getChannelPropertyCallback = cc_get_prop;
    cbs.setChannelPropertyCallback = cc_set_prop;
    cbs.writeMessageStartCallback = cc_msg_async;
    cbs.writeMessageEndCallback = cc_msg_async;
    cbs.readMessageStartCallback = cc_msg_async;
    cbs.readMessageEndCallback = cc_msg_async;
    cbs.abandonMessageCallback = cc_abandon;
    cbs.shutdownSessionChannelCallback = cc_shutdown;
    WS_CHANNEL_PROPERTY cprop = { WS_CHANNEL_PROPERTY_CUSTOM_CHANNEL_CALLBACKS, &cbs, sizeof(cbs) };
    WS_CHANNEL *ch = NULL;
    CHECK(WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_CUSTOM_CHANNEL_BINDING, &cprop, 1, NULL, &ch, NULL) == S_OK && ch,
          "WsCreateChannel custom failed");
    if (ch) {
        WS_ENDPOINT_ADDRESS ep;
        memset(&ep, 0, sizeof(ep));
        CHECK(WsOpenChannel(ch, &ep, NULL, NULL) == S_OK, "WsOpenChannel custom failed");
        ULONG dummy = 0;
        CHECK(WsGetChannelProperty(ch, (WS_CHANNEL_PROPERTY_ID)999, &dummy, sizeof(dummy), NULL) == S_OK, "WsGetChannelProperty custom failed");
        CHECK(WsSetChannelProperty(ch, (WS_CHANNEL_PROPERTY_ID)999, &dummy, sizeof(dummy), NULL) == S_OK, "WsSetChannelProperty custom failed");
        CHECK(WsWriteMessageStart(ch, msg, NULL, NULL) == S_OK, "WsWriteMessageStart custom failed");
        CHECK(WsWriteMessageEnd(ch, msg, NULL, NULL) == S_OK, "WsWriteMessageEnd custom failed");
        CHECK(WsReadMessageStart(ch, msg, NULL, NULL) == S_OK, "WsReadMessageStart custom failed");
        CHECK(WsReadMessageEnd(ch, msg, NULL, NULL) == S_OK, "WsReadMessageEnd custom failed");
        CHECK(fnAbandonMsg && fnAbandonMsg(ch, msg, NULL) == S_OK, "WsAbandonMessage custom failed");
        CHECK(WsShutdownSessionChannel(ch, NULL, NULL) == S_OK, "WsShutdownSessionChannel custom failed");
        CHECK(fnAbortCh && fnAbortCh(ch, NULL) == S_OK, "WsAbortChannel custom failed");
        CHECK(WsCloseChannel(ch, NULL, NULL) == S_OK, "WsCloseChannel custom failed");
        CHECK(WsResetChannel(ch, NULL) == S_OK, "WsResetChannel custom failed");
        WsFreeChannel(ch);
    }
    CHECK(g_custom_hits == 14, "custom channel callback count mismatch: %d (want 14)", g_custom_hits);

    g_custom_hits = 0;
    WS_CUSTOM_LISTENER_CALLBACKS lcbs;
    memset(&lcbs, 0, sizeof(lcbs));
    lcbs.createListenerCallback = cl_create;
    lcbs.freeListenerCallback = cl_free;
    lcbs.resetListenerCallback = cl_reset;
    lcbs.openListenerCallback = cl_open;
    lcbs.closeListenerCallback = cl_close;
    lcbs.abortListenerCallback = cl_abort;
    lcbs.getListenerPropertyCallback = cl_get_prop;
    lcbs.setListenerPropertyCallback = cl_set_prop;
    lcbs.createChannelForListenerCallback = cl_create_ch;
    lcbs.acceptChannelCallback = cl_accept;
    WS_LISTENER_PROPERTY lprop = { WS_LISTENER_PROPERTY_CUSTOM_LISTENER_CALLBACKS, &lcbs, sizeof(lcbs) };
    WS_LISTENER *lst = NULL;
    CHECK(WsCreateListener(WS_CHANNEL_TYPE_REPLY, WS_CUSTOM_CHANNEL_BINDING, &lprop, 1, NULL, &lst, NULL) == S_OK && lst,
          "WsCreateListener custom failed");
    if (lst) {
        WS_STRING lurl = WS_STRING_VALUE(L"custom://test");
        CHECK(WsOpenListener(lst, &lurl, NULL, NULL) == S_OK, "WsOpenListener custom failed");
        ULONG dummy = 0;
        CHECK(WsGetListenerProperty(lst, (WS_LISTENER_PROPERTY_ID)999, &dummy, sizeof(dummy), NULL) == S_OK, "WsGetListenerProperty custom failed");
        CHECK(WsSetListenerProperty(lst, (WS_LISTENER_PROPERTY_ID)999, &dummy, sizeof(dummy), NULL) == S_OK, "WsSetListenerProperty custom failed");
        WS_CHANNEL *ach = NULL;
        CHECK(WsCreateChannelForListener(lst, NULL, 0, &ach, NULL) == S_OK && ach, "WsCreateChannelForListener custom failed");
        if (ach) {
            CHECK(WsAcceptChannel(lst, ach, NULL, NULL) == S_OK, "WsAcceptChannel custom failed");
            WsFreeChannel(ach);
        }
        CHECK(fnAbortLst && fnAbortLst(lst, NULL) == S_OK, "WsAbortListener custom failed");
        CHECK(WsCloseListener(lst, NULL, NULL) == S_OK, "WsCloseListener custom failed");
        CHECK(WsResetListener(lst, NULL) == S_OK, "WsResetListener custom failed");
        WsFreeListener(lst);
    }
    CHECK(g_custom_hits == 10, "custom listener callback count mismatch: %d (want 10)", g_custom_hits);

    /* ---- WsAsyncExecute ---- */
    T_WS_ASYNC_STATE astate;
    memset(&astate, 0, sizeof(astate));
    int aaccum = 0;
    CHECK(fnAsyncExec && fnAsyncExec(&astate, async_step1, WS_SHORT_CALLBACK, &aaccum, NULL, NULL) == S_OK && aaccum == 11,
          "WsAsyncExecute failed: accum=%d", aaccum);

    WsFreeReader(reader);
    WsFreeWriter(writer);
    WsFreeMessage(msg);
}

/* =========================================================================
 * 4. ws2_32_dns.cpp: GetAddrInfoExW async completion callback (+ ExitThread)
 * ========================================================================= */

static HANDLE g_gai_ev1 = NULL;
static HANDLE g_gai_ev2 = NULL;
static volatile LONG g_gai_cb1_err = -1;
static volatile LONG g_gai_cb2_ran = 0;

static void CALLBACK gai_cb_normal(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov)
{
    (void)bytes; (void)ov;
    (void)GetTickCount();
    InterlockedExchange(&g_gai_cb1_err, (LONG)err);
    SetEvent(g_gai_ev1);
}

static void CALLBACK gai_cb_exit_thread(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov)
{
    (void)err; (void)bytes; (void)ov;
    InterlockedIncrement(&g_gai_cb2_ran);
    SetEvent(g_gai_ev2);
    ExitThread(0);
}

static void test_ws2_dns_gai_callback(void)
{
    g_gai_ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_gai_ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_gai_ev1 && g_gai_ev2, "CreateEvent for GAI failed");

    PADDRINFOEXW res1 = NULL;
    WSAOVERLAPPED ov1;
    memset(&ov1, 0, sizeof(ov1));
    int r1 = GetAddrInfoExW(L"127.0.0.1", L"80", NS_DNS, NULL, NULL, &res1, NULL, &ov1, gai_cb_normal, NULL);
    CHECK(r1 == WSA_IO_PENDING, "GetAddrInfoExW async 1 returned %d", r1);
    if (r1 == WSA_IO_PENDING) {
        CHECK(WaitForSingleObject(g_gai_ev1, 3000) == WAIT_OBJECT_0 && g_gai_cb1_err == 0 && res1 != NULL,
              "GetAddrInfoExW async 1 cb failed: err=%ld res=%p", g_gai_cb1_err, (void *)res1);
        if (res1) FreeAddrInfoExW(res1);
    }

    PADDRINFOEXW res2 = NULL;
    WSAOVERLAPPED ov2;
    memset(&ov2, 0, sizeof(ov2));
    int r2 = GetAddrInfoExW(L"127.0.0.1", L"80", NS_DNS, NULL, NULL, &res2, NULL, &ov2, gai_cb_exit_thread, NULL);
    CHECK(r2 == WSA_IO_PENDING, "GetAddrInfoExW async 2 returned %d", r2);
    if (r2 == WSA_IO_PENDING) {
        CHECK(WaitForSingleObject(g_gai_ev2, 3000) == WAIT_OBJECT_0 && g_gai_cb2_ran == 1 && res2 != NULL,
              "GetAddrInfoExW async 2 ExitThread cb failed: ran=%ld res=%p", g_gai_cb2_ran, (void *)res2);
        if (res2) FreeAddrInfoExW(res2);
    }

    CloseHandle(g_gai_ev1);
    CloseHandle(g_gai_ev2);
}

/* =========================================================================
 * 5. ws2_32_ext.cpp: WahEnumerateHandleContexts AppCall + longjmp unwind
 * ========================================================================= */

typedef struct {
    HANDLE Handle;
    LONG RefCount;
} TestWahCtx;

typedef DWORD (WINAPI *pWahCreateHandleContextTable)(void **table);
typedef DWORD (WINAPI *pWahDestroyHandleContextTable)(void *table);
typedef TestWahCtx *(WINAPI *pWahInsertHandleContext)(void *table, TestWahCtx *ctx);
typedef BOOL (WINAPI *pWahEnumerateHandleContexts)(void *table, BOOL (WINAPI *proc)(void *, TestWahCtx *), void *arg);

static jmp_buf g_wah_jmp;

static BOOL WINAPI wah_enum_count(void *arg, TestWahCtx *ctx)
{
    int *cnt = (int *)arg;
    (void)ctx;
    (void)GetTickCount();
    (*cnt)++;
    return TRUE;
}

static BOOL WINAPI wah_enum_stop5(void *arg, TestWahCtx *ctx)
{
    int *cnt = (int *)arg;
    (void)ctx;
    (*cnt)++;
    return (*cnt < 5) ? TRUE : FALSE;
}

static BOOL WINAPI wah_enum_unwind(void *arg, TestWahCtx *ctx)
{
    int *cnt = (int *)arg;
    (void)ctx;
    (*cnt)++;
    if (*cnt == 3) longjmp(g_wah_jmp, 1);
    return TRUE;
}

static void test_ws2_ext_wah_enum(void)
{
    HMODULE hws = GetModuleHandleA("ws2_32.dll");
    CHECK(hws != NULL, "GetModuleHandleA(ws2_32.dll) failed");
    if (!hws) return;
    pWahCreateHandleContextTable fnCreate = (pWahCreateHandleContextTable)GetProcAddress(hws, "WahCreateHandleContextTable");
    pWahDestroyHandleContextTable fnDestroy = (pWahDestroyHandleContextTable)GetProcAddress(hws, "WahDestroyHandleContextTable");
    pWahInsertHandleContext fnInsert = (pWahInsertHandleContext)GetProcAddress(hws, "WahInsertHandleContext");
    pWahEnumerateHandleContexts fnEnum = (pWahEnumerateHandleContexts)GetProcAddress(hws, "WahEnumerateHandleContexts");
    CHECK(fnCreate && fnDestroy && fnInsert && fnEnum, "Wah* exports missing");
    if (!fnCreate || !fnDestroy || !fnInsert || !fnEnum) return;

    void *table = NULL;
    CHECK(fnCreate(&table) == 0 && table != NULL, "WahCreateHandleContextTable failed");
    if (!table) return;

    /* Insert 24 contexts (> 16 stack threshold) to exercise heap snapshot + UnwindUndo */
    TestWahCtx ctxs[24];
    for (int i = 0; i < 24; i++) {
        ctxs[i].Handle = (HANDLE)(uintptr_t)(0x100 + i * 4);
        ctxs[i].RefCount = 1;
        CHECK(fnInsert(table, &ctxs[i]) == &ctxs[i], "WahInsertHandleContext[%d] failed", i);
    }

    int cnt = 0;
    CHECK(fnEnum(table, wah_enum_count, &cnt) == TRUE && cnt == 24,
          "WahEnumerateHandleContexts full count=%d (want 24)", cnt);

    cnt = 0;
    CHECK(fnEnum(table, wah_enum_stop5, &cnt) == FALSE && cnt == 5,
          "WahEnumerateHandleContexts stop5 count=%d (want 5)", cnt);

    cnt = 0;
    int unwound = 0;
    if (setjmp(g_wah_jmp) == 0) {
        fnEnum(table, wah_enum_unwind, &cnt);
    } else {
        unwound = 1;
    }
    CHECK(unwound == 1 && cnt == 3, "WahEnumerateHandleContexts longjmp unwind failed: unwound=%d cnt=%d", unwound, cnt);

    /* Table must remain unlocked and usable after unwind */
    cnt = 0;
    CHECK(fnEnum(table, wah_enum_count, &cnt) == TRUE && cnt == 24,
          "WahEnumerateHandleContexts post-unwind count=%d (want 24)", cnt);

    CHECK(fnDestroy(table) == 0, "WahDestroyHandleContextTable failed");
}

int main(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "FAIL: WSAStartup failed\n");
        return 1;
    }
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    PVOID vh = AddVectoredExceptionHandler(1, av_veh);

    test_urlmon_com_probes_and_appcall();
    test_webservices_xml_callbacks();
    test_webservices_channel_callbacks();
    test_ws2_dns_gai_callback();
    test_ws2_ext_wah_enum();

    if (vh) RemoveVectoredExceptionHandler(vh);
    CoUninitialize();
    WSACleanup();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H10_W3F_WEB_CB_1440 FAILED (%d failures, %ld VEH AVs)\n", g_fails, g_veh_hits);
        return 1;
    }
    printf("TEST_H10_W3F_WEB_CB_1440 OK\n");
    return 0;
}

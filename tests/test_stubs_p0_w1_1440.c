/*
 * Regression tests for Whole-Codebase P0 Unimplemented Stubs Wave 1:
 *   1. src/mfsource.cpp  : MFSourceResolver https:// resolution (TLS, redirects, chunked, seeking, cancel)
 *   2. src/mfsession.cpp : MF_TOPOLOGY_TEE_NODE resolution + multi-branch & nested fan-out sample delivery
 *   3. src/mfengine.cpp  : IMFMediaEngineEx::EnableWindowlessSwapchainMode & GetVideoSwapchainHandle (+ DComp bind)
 *   4. src/mfdxgi.cpp    : MFCreateDXGISurfaceBuffer(IID_ID3D12Resource) & DxgiBuffer Lock2D/Lock D3D12 (direct + DEFAULT staging)
 *   5. src/ntmarta.cpp   : AccRewriteSet{Handle,Named}Rights + AccConvert* + AccLookup* + AccProv* + EventGuidToName
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mferror.h>
#include <mfmediaengine.h>
#include <d3d12.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

static const GUID kMF_BYTESTREAM_EFFECTIVE_URL =
    { 0x9afa0209, 0x89d1, 0x42af, { 0x84, 0x56, 0x1d, 0xe6, 0xb5, 0x62, 0xd6, 0x91 } };
static const GUID kMF_BYTESTREAM_CONTENT_TYPE =
    { 0xfc358289, 0x3cb6, 0x460c, { 0xa4, 0x24, 0xb6, 0x68, 0x12, 0x60, 0x37, 0x5a } };
static const GUID kMF_BYTESTREAM_LAST_MODIFIED_TIME =
    { 0xfc35828b, 0x3cb6, 0x460c, { 0xa4, 0x24, 0xb6, 0x68, 0x12, 0x60, 0x37, 0x5a } };
static const GUID kIID_ID3D12Resource =
    { 0x696442be, 0xa72e, 0x4059, { 0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad } };
static const GUID kIID_ID3D12Device =
    { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID kIID_ID3D12CommandQueue =
    { 0x0ec870a6, 0x5d7e, 0x4c22, { 0x8c, 0xfc, 0x5b, 0xaa, 0xe0, 0x76, 0x16, 0xed } };
static const GUID kIID_ID3D12CommandAllocator =
    { 0x6102dee4, 0xaf59, 0x4b09, { 0xb9, 0x99, 0xb4, 0x4d, 0x73, 0xf0, 0x9b, 0x24 } };
static const GUID kIID_ID3D12GraphicsCommandList =
    { 0x5b160d0f, 0xac1b, 0x4185, { 0x8b, 0xa8, 0xb3, 0xae, 0x42, 0xa5, 0xa4, 0x55 } };
static const GUID kIID_ID3D12Fence =
    { 0x0a753dcf, 0xc4d8, 0x4b91, { 0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76 } };

/* ==================================================================
 * 1. MFSourceResolver https:// resolution
 * ================================================================== */

typedef struct {
    IMFAsyncCallback iface;
    LONG ref;
    HANDLE ev;
    IMFAsyncResult *res;
} CancelCb;

static HRESULT WINAPI ccb_qi(IMFAsyncCallback *t, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        *out = t;
        IMFAsyncCallback_AddRef(t);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ccb_addref(IMFAsyncCallback *t) { return InterlockedIncrement(&((CancelCb *)t)->ref); }
static ULONG WINAPI ccb_release(IMFAsyncCallback *t)
{
    CancelCb *c = (CancelCb *)t;
    LONG r = InterlockedDecrement(&c->ref);
    if (!r) {
        if (c->res) IMFAsyncResult_Release(c->res);
        if (c->ev) CloseHandle(c->ev);
        free(c);
    }
    return (ULONG)r;
}
static HRESULT WINAPI ccb_getparams(IMFAsyncCallback *t, DWORD *f, DWORD *q) { (void)t; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI ccb_invoke(IMFAsyncCallback *t, IMFAsyncResult *r)
{
    CancelCb *c = (CancelCb *)t;
    if (r) {
        IMFAsyncResult_AddRef(r);
        c->res = r;
    }
    SetEvent(c->ev);
    return S_OK;
}
static IMFAsyncCallbackVtbl ccb_vtbl = { ccb_qi, ccb_addref, ccb_release, ccb_getparams, ccb_invoke };

static PCCERT_CONTEXT fetch_server_ca(INTERNET_PORT port)
{
    PCCERT_CONTEXT ca = NULL;
    DWORD f = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
    HINTERNET s = WinHttpOpen(L"mf_https_test", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET c = s ? WinHttpConnect(s, L"127.0.0.1", port, 0) : NULL;
    HINTERNET r = c ? WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE) : NULL;
    if (r && WinHttpSetOption(r, WINHTTP_OPTION_SECURITY_FLAGS, &f, sizeof(f)) &&
        WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL)) {
        const CERT_CHAIN_CONTEXT *ch = NULL;
        DWORD len = sizeof(ch);
        if (WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, &ch, &len) && ch) {
            const CERT_SIMPLE_CHAIN *sc = ch->rgpChain[0];
            if (sc && sc->cElement >= 2)
                ca = CertDuplicateCertificateContext(sc->rgpElement[1]->pCertContext);
            CertFreeCertificateChain(ch);
        }
    }
    if (r) WinHttpCloseHandle(r);
    if (c) WinHttpCloseHandle(c);
    if (s) WinHttpCloseHandle(s);
    return ca;
}

static void test_mfsource_https(INTERNET_PORT https_port)
{
    IMFSourceResolver *sr = NULL;
    CHECK(MFCreateSourceResolver(&sr) == S_OK && sr, "MFCreateSourceResolver");
    if (!sr) return;

    /* 1a. https:// must NEVER return MF_E_UNSUPPORTED_SCHEME (even on bad/unreachable host) */
    MF_OBJECT_TYPE otype = MF_OBJECT_MEDIASOURCE;
    IUnknown *obj = NULL;
    HRESULT hr = IMFSourceResolver_CreateObjectFromURL(
        sr, L"https://nonexistent.invalid/test.bin", MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
    CHECK(hr != MF_E_UNSUPPORTED_SCHEME && FAILED(hr) && !obj,
          "https:// bad host must not return MF_E_UNSUPPORTED_SCHEME (hr=0x%08lx)", (unsigned long)hr);

    otype = MF_OBJECT_MEDIASOURCE; obj = NULL;
    hr = IMFSourceResolver_CreateObjectFromURL(
        sr, L"https://127.0.0.1:0/bad", MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
    CHECK(hr == (HRESULT)0xC00D0035u && !obj,
          "https:// bad port -> NS_E_SERVER_NOT_FOUND (hr=0x%08lx)", (unsigned long)hr);

    if (https_port) {
        WCHAR url[128];

        /* 1b. Untrusted CA -> rejected (TLS error, NOT MF_E_UNSUPPORTED_SCHEME and NOT S_OK) */
        swprintf(url, 128, L"https://127.0.0.1:%u/hello", (unsigned)https_port);
        otype = MF_OBJECT_INVALID; obj = NULL;
        hr = IMFSourceResolver_CreateObjectFromURL(sr, url, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
        CHECK(FAILED(hr) && hr != MF_E_UNSUPPORTED_SCHEME && !obj,
              "https:// untrusted CA rejected cleanly (hr=0x%08lx)", (unsigned long)hr);

        /* Install test server's CA into Root store */
        PCCERT_CONTEXT ca = fetch_server_ca(https_port);
        HCERTSTORE root = CertOpenSystemStoreW(0, L"Root");
        PCCERT_CONTEXT added = NULL;
        CHECK(ca && root && CertAddCertificateContextToStore(root, ca, CERT_STORE_ADD_REPLACE_EXISTING, &added),
              "install test HTTPS CA into Root");
        if (ca && added) {
            /* 1c. Trusted https:// /hello round-trip + attrs + seeking */
            otype = MF_OBJECT_INVALID; obj = NULL;
            hr = IMFSourceResolver_CreateObjectFromURL(sr, url, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
            CHECK(hr == S_OK && otype == MF_OBJECT_BYTESTREAM && obj != NULL,
                  "https:// /hello -> S_OK BYTESTREAM (hr=0x%08lx type=%d)", (unsigned long)hr, (int)otype);
            if (obj) {
                IMFAttributes *attrs = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(obj, &IID_IMFAttributes, (void **)&attrs)) && attrs) {
                    WCHAR sbuf[128] = {0};
                    UINT32 slen = 0;
                    CHECK(IMFAttributes_GetString(attrs, &kMF_BYTESTREAM_EFFECTIVE_URL, sbuf, 128, &slen) == S_OK &&
                          wcscmp(sbuf, url) == 0, "https effective URL matches (%ls)", sbuf);
                    memset(sbuf, 0, sizeof(sbuf));
                    CHECK(IMFAttributes_GetString(attrs, &kMF_BYTESTREAM_CONTENT_TYPE, sbuf, 128, &slen) == S_OK &&
                          wcscmp(sbuf, L"text/plain") == 0, "https Content-Type == text/plain (%ls)", sbuf);
                    UINT64 ft = 0;
                    UINT32 blen = 0;
                    CHECK(IMFAttributes_GetBlob(attrs, &kMF_BYTESTREAM_LAST_MODIFIED_TIME, (UINT8 *)&ft, sizeof(ft), &blen) == S_OK &&
                          blen == 8 && ft != 0, "https Last-Modified present");
                    IMFAttributes_Release(attrs);
                }
                IMFByteStream *bs = NULL;
                CHECK(IUnknown_QueryInterface(obj, &IID_IMFByteStream, (void **)&bs) == S_OK && bs, "https QI IMFByteStream");
                if (bs) {
                    DWORD caps = 0;
                    QWORD len = 0;
                    CHECK(IMFByteStream_GetCapabilities(bs, &caps) == S_OK &&
                          (caps & (MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE)) == (MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE),
                          "https BS readable+seekable (caps=0x%lx)", (unsigned long)caps);
                    CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len == 11, "https BS len==11 (%llu)", (unsigned long long)len);
                    BYTE buf[32] = {0};
                    ULONG got = 0;
                    CHECK(IMFByteStream_Read(bs, buf, 11, &got) == S_OK && got == 11 && memcmp(buf, "hello world", 11) == 0,
                          "https BS read 'hello world' (got=%lu)", (unsigned long)got);
                    /* Seek back to offset 6 and read "world" */
                    CHECK(IMFByteStream_SetCurrentPosition(bs, 6) == S_OK, "https BS seek 6");
                    memset(buf, 0, sizeof(buf));
                    CHECK(IMFByteStream_Read(bs, buf, 5, &got) == S_OK && got == 5 && memcmp(buf, "world", 5) == 0,
                          "https BS seek+read 'world'");
                    IMFByteStream_Release(bs);
                }
                IUnknown_Release(obj);
            }

            /* 1d. https:// 302 redirect (/redirect -> /hello) updates Effective URL */
            WCHAR rurl[128];
            swprintf(rurl, 128, L"https://127.0.0.1:%u/redirect", (unsigned)https_port);
            otype = MF_OBJECT_INVALID; obj = NULL;
            hr = IMFSourceResolver_CreateObjectFromURL(sr, rurl, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
            CHECK(hr == S_OK && otype == MF_OBJECT_BYTESTREAM && obj != NULL,
                  "https:// /redirect -> S_OK (hr=0x%08lx)", (unsigned long)hr);
            if (obj) {
                IMFAttributes *attrs = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(obj, &IID_IMFAttributes, (void **)&attrs)) && attrs) {
                    WCHAR sbuf[128] = {0};
                    UINT32 slen = 0;
                    CHECK(IMFAttributes_GetString(attrs, &kMF_BYTESTREAM_EFFECTIVE_URL, sbuf, 128, &slen) == S_OK &&
                          wcscmp(sbuf, url) == 0, "https redirect Effective URL -> /hello (%ls)", sbuf);
                    IMFAttributes_Release(attrs);
                }
                IUnknown_Release(obj);
            }

            /* 1e. https:// chunked transfer encoding (/chunked -> "part1part2") */
            WCHAR curl[128];
            swprintf(curl, 128, L"https://127.0.0.1:%u/chunked", (unsigned)https_port);
            otype = MF_OBJECT_INVALID; obj = NULL;
            hr = IMFSourceResolver_CreateObjectFromURL(sr, curl, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
            CHECK(hr == S_OK && otype == MF_OBJECT_BYTESTREAM && obj != NULL,
                  "https:// /chunked -> S_OK (hr=0x%08lx)", (unsigned long)hr);
            if (obj) {
                IMFByteStream *bs = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(obj, &IID_IMFByteStream, (void **)&bs)) && bs) {
                    BYTE buf[16] = {0}; ULONG got = 0;
                    CHECK(IMFByteStream_Read(bs, buf, 10, &got) == S_OK && got == 10 && memcmp(buf, "part1part2", 10) == 0,
                          "https /chunked body == part1part2 (got=%lu)", (unsigned long)got);
                    IMFByteStream_Release(bs);
                }
                IUnknown_Release(obj);
            }

            /* 1f. https:// 404 -> NS_E_FILE_NOT_FOUND */
            WCHAR murl[128];
            swprintf(murl, 128, L"https://127.0.0.1:%u/no-such-file", (unsigned)https_port);
            otype = MF_OBJECT_INVALID; obj = NULL;
            hr = IMFSourceResolver_CreateObjectFromURL(sr, murl, MF_RESOLUTION_BYTESTREAM, NULL, &otype, &obj);
            CHECK(hr == (HRESULT)0xC00D001Au && !obj, "https:// 404 -> NS_E_FILE_NOT_FOUND (hr=0x%08lx)", (unsigned long)hr);

            /* 1g. Async BeginCreateObjectFromURL + CancelObjectCreation on /slow?5 completes fast (<2s) */
            WCHAR surl[128];
            swprintf(surl, 128, L"https://127.0.0.1:%u/slow?5", (unsigned)https_port);
            CancelCb *cb = (CancelCb *)calloc(1, sizeof(*cb));
            cb->iface.lpVtbl = &ccb_vtbl;
            cb->ref = 1;
            cb->ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            IUnknown *cancel_cookie = NULL;
            ULONGLONG t0 = GetTickCount64();
            hr = IMFSourceResolver_BeginCreateObjectFromURL(
                sr, surl, MF_RESOLUTION_BYTESTREAM, NULL, &cancel_cookie, &cb->iface, NULL);
            CHECK(hr == S_OK && cancel_cookie != NULL, "BeginCreateObjectFromURL(https /slow?5) hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && cancel_cookie) {
                Sleep(50);
                CHECK(IMFSourceResolver_CancelObjectCreation(sr, cancel_cookie) == S_OK, "CancelObjectCreation");
                IUnknown_Release(cancel_cookie);
                DWORD wr = WaitForSingleObject(cb->ev, 2500);
                ULONGLONG dt = GetTickCount64() - t0;
                CHECK(wr == WAIT_OBJECT_0 && dt < 2000, "https cancel woke fast (wr=%lu dt=%llu ms)",
                      (unsigned long)wr, (unsigned long long)dt);
                if (cb->res) {
                    otype = MF_OBJECT_INVALID; obj = NULL;
                    HRESULT ehr = IMFSourceResolver_EndCreateObjectFromURL(sr, cb->res, &otype, &obj);
                    CHECK(ehr == MF_E_OPERATION_CANCELLED && !obj,
                          "EndCreateObjectFromURL after cancel -> MF_E_OPERATION_CANCELLED (hr=0x%08lx)", (unsigned long)ehr);
                }
            }
            IMFAsyncCallback_Release(&cb->iface);

            /* 1h. Review #4: immediate 0ms CancelObjectCreation race on /slow?5 */
            {
                CancelCb *cb2 = (CancelCb *)calloc(1, sizeof(*cb2));
                cb2->iface.lpVtbl = &ccb_vtbl;
                cb2->ref = 1;
                cb2->ev = CreateEventA(NULL, TRUE, FALSE, NULL);
                IUnknown *cc2 = NULL;
                ULONGLONG t1 = GetTickCount64();
                hr = IMFSourceResolver_BeginCreateObjectFromURL(
                    sr, surl, MF_RESOLUTION_BYTESTREAM, NULL, &cc2, &cb2->iface, NULL);
                if (hr == S_OK && cc2) {
                    CHECK(IMFSourceResolver_CancelObjectCreation(sr, cc2) == S_OK, "immediate CancelObjectCreation");
                    IUnknown_Release(cc2);
                    DWORD wr2 = WaitForSingleObject(cb2->ev, 2500);
                    ULONGLONG dt2 = GetTickCount64() - t1;
                    CHECK(wr2 == WAIT_OBJECT_0 && dt2 < 2000, "immediate https cancel woke fast (wr=%lu dt=%llu ms)",
                          (unsigned long)wr2, (unsigned long long)dt2);
                    if (cb2->res) {
                        otype = MF_OBJECT_INVALID; obj = NULL;
                        HRESULT ehr2 = IMFSourceResolver_EndCreateObjectFromURL(sr, cb2->res, &otype, &obj);
                        CHECK(ehr2 == MF_E_OPERATION_CANCELLED && !obj,
                              "immediate cancel -> MF_E_OPERATION_CANCELLED (hr=0x%08lx)", (unsigned long)ehr2);
                    }
                }
                IMFAsyncCallback_Release(&cb2->iface);
            }

            CertDeleteCertificateFromStore(added);
        }
        if (ca) CertFreeCertificateContext(ca);
        if (root) CertCloseStore(root, 0);
    }

    IMFSourceResolver_Release(sr);
}

/* ==================================================================
 * 2. MF_TOPOLOGY_TEE_NODE resolution + 3-way nested fan-out delivery
 * ================================================================== */

enum { TEE_SAMPLE_COUNT = 5 };

typedef struct TeeStream TeeStream;
typedef struct TeeSource TeeSource;

struct TeeStream {
    IMFMediaStream iface;
    LONG ref;
    TeeSource *src;
    IMFMediaEventQueue *q;
    IMFStreamDescriptor *sd;
    int sent;
};

struct TeeSource {
    IMFMediaSource iface;
    LONG ref;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    TeeStream *stream;
};

static HRESULT WINAPI ts_qi(IMFMediaStream *t, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEventGenerator) ||
        IsEqualIID(riid, &IID_IMFMediaStream)) {
        *out = t; IMFMediaStream_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IMFMediaStream *t) { return InterlockedIncrement(&((TeeStream *)t)->ref); }
static ULONG WINAPI ts_release(IMFMediaStream *t)
{
    TeeStream *s = (TeeStream *)t;
    LONG r = InterlockedDecrement(&s->ref);
    if (!r) {
        if (s->q) IMFMediaEventQueue_Release(s->q);
        if (s->sd) IMFStreamDescriptor_Release(s->sd);
        free(s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI ts_getev(IMFMediaStream *t, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((TeeStream *)t)->q, f, e); }
static HRESULT WINAPI ts_begin(IMFMediaStream *t, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((TeeStream *)t)->q, cb, st); }
static HRESULT WINAPI ts_end(IMFMediaStream *t, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((TeeStream *)t)->q, r, e); }
static HRESULT WINAPI ts_qev(IMFMediaStream *t, MediaEventType ty, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((TeeStream *)t)->q, ty, g, hr, v); }
static HRESULT WINAPI ts_getsrc(IMFMediaStream *t, IMFMediaSource **out)
{
    TeeStream *s = (TeeStream *)t;
    *out = &s->src->iface;
    IMFMediaSource_AddRef(*out);
    return S_OK;
}
static HRESULT WINAPI ts_getsd(IMFMediaStream *t, IMFStreamDescriptor **out)
{
    TeeStream *s = (TeeStream *)t;
    *out = s->sd;
    IMFStreamDescriptor_AddRef(*out);
    return S_OK;
}
static HRESULT WINAPI ts_req(IMFMediaStream *t, IUnknown *tok)
{
    (void)tok;
    TeeStream *s = (TeeStream *)t;
    if (s->sent < TEE_SAMPLE_COUNT) {
        int idx = s->sent++;
        IMFSample *samp = NULL;
        IMFMediaBuffer *mb = NULL;
        if (SUCCEEDED(MFCreateSample(&samp)) && SUCCEEDED(MFCreateMemoryBuffer(16, &mb))) {
            BYTE *p = NULL;
            if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &p, NULL, NULL))) {
                for (int i = 0; i < 16; i++) p[i] = (BYTE)(0x40 + idx * 16 + i);
                IMFMediaBuffer_Unlock(mb);
            }
            IMFMediaBuffer_SetCurrentLength(mb, 16);
            IMFSample_AddBuffer(samp, mb);
            IMFSample_SetSampleTime(samp, (LONGLONG)idx * 100000LL);
            IMFSample_SetSampleDuration(samp, 100000LL);
            IMFMediaEventQueue_QueueEventParamUnk(s->q, MEMediaSample, &GUID_NULL, S_OK, (IUnknown *)samp);
            IMFMediaBuffer_Release(mb);
            IMFSample_Release(samp);
        }
        return S_OK;
    }
    IMFMediaEventQueue_QueueEventParamVar(s->q, MEEndOfStream, &GUID_NULL, S_OK, NULL);
    IMFMediaEventQueue_QueueEventParamVar(s->src->q, MEEndOfPresentation, &GUID_NULL, S_OK, NULL);
    return S_OK;
}
static IMFMediaStreamVtbl ts_vtbl = {
    ts_qi, ts_addref, ts_release, ts_getev, ts_begin, ts_end, ts_qev, ts_getsrc, ts_getsd, ts_req
};

static HRESULT WINAPI tsrc_qi(IMFMediaSource *t, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEventGenerator) ||
        IsEqualIID(riid, &IID_IMFMediaSource)) {
        *out = t; IMFMediaSource_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tsrc_addref(IMFMediaSource *t) { return InterlockedIncrement(&((TeeSource *)t)->ref); }
static ULONG WINAPI tsrc_release(IMFMediaSource *t)
{
    TeeSource *s = (TeeSource *)t;
    LONG r = InterlockedDecrement(&s->ref);
    if (!r) {
        if (s->stream) IMFMediaStream_Release(&s->stream->iface);
        if (s->pd) IMFPresentationDescriptor_Release(s->pd);
        if (s->q) IMFMediaEventQueue_Release(s->q);
        free(s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI tsrc_getev(IMFMediaSource *t, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((TeeSource *)t)->q, f, e); }
static HRESULT WINAPI tsrc_begin(IMFMediaSource *t, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((TeeSource *)t)->q, cb, st); }
static HRESULT WINAPI tsrc_end(IMFMediaSource *t, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((TeeSource *)t)->q, r, e); }
static HRESULT WINAPI tsrc_qev(IMFMediaSource *t, MediaEventType ty, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((TeeSource *)t)->q, ty, g, hr, v); }
static HRESULT WINAPI tsrc_chars(IMFMediaSource *t, DWORD *c) { (void)t; *c = MFMEDIASOURCE_CAN_PAUSE | MFMEDIASOURCE_CAN_SEEK; return S_OK; }
static HRESULT WINAPI tsrc_pd(IMFMediaSource *t, IMFPresentationDescriptor **out) { return IMFPresentationDescriptor_Clone(((TeeSource *)t)->pd, out); }
static HRESULT WINAPI tsrc_start(IMFMediaSource *t, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    (void)pd; (void)fmt;
    TeeSource *s = (TeeSource *)t;
    if (pos && pos->vt == VT_I8 && pos->hVal.QuadPart == 0) s->stream->sent = 0;
    IMFMediaEventQueue_QueueEventParamUnk(s->q, MENewStream, &GUID_NULL, S_OK, (IUnknown *)&s->stream->iface);
    IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceStarted, &GUID_NULL, S_OK, pos);
    IMFMediaEventQueue_QueueEventParamVar(s->stream->q, MEStreamStarted, &GUID_NULL, S_OK, pos);
    return S_OK;
}
static HRESULT WINAPI tsrc_stop(IMFMediaSource *t)
{
    TeeSource *s = (TeeSource *)t;
    IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceStopped, &GUID_NULL, S_OK, NULL);
    IMFMediaEventQueue_QueueEventParamVar(s->stream->q, MEStreamStopped, &GUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI tsrc_pause(IMFMediaSource *t)
{
    TeeSource *s = (TeeSource *)t;
    IMFMediaEventQueue_QueueEventParamVar(s->q, MESourcePaused, &GUID_NULL, S_OK, NULL);
    IMFMediaEventQueue_QueueEventParamVar(s->stream->q, MEStreamPaused, &GUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI tsrc_shut(IMFMediaSource *t)
{
    TeeSource *s = (TeeSource *)t;
    IMFMediaEventQueue_Shutdown(s->stream->q);
    IMFMediaEventQueue_Shutdown(s->q);
    return S_OK;
}
static IMFMediaSourceVtbl tsrc_vtbl = {
    tsrc_qi, tsrc_addref, tsrc_release, tsrc_getev, tsrc_begin, tsrc_end, tsrc_qev,
    tsrc_chars, tsrc_pd, tsrc_start, tsrc_stop, tsrc_pause, tsrc_shut
};

typedef struct {
    IMFSampleGrabberSinkCallback iface;
    LONG ref;
    int count;
    LONGLONG times[16];
    BYTE first_bytes[16];
} GrabSink;

static HRESULT WINAPI gs_qi(IMFSampleGrabberSinkCallback *t, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFClockStateSink) ||
        IsEqualIID(riid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = t; IMFSampleGrabberSinkCallback_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gs_addref(IMFSampleGrabberSinkCallback *t) { return InterlockedIncrement(&((GrabSink *)t)->ref); }
static ULONG WINAPI gs_release(IMFSampleGrabberSinkCallback *t) { return InterlockedDecrement(&((GrabSink *)t)->ref); }
static HRESULT WINAPI gs_on_start(IMFSampleGrabberSinkCallback *t, MFTIME s, LONGLONG o) { (void)t; (void)s; (void)o; return S_OK; }
static HRESULT WINAPI gs_on_stop(IMFSampleGrabberSinkCallback *t, MFTIME s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI gs_on_pause(IMFSampleGrabberSinkCallback *t, MFTIME s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI gs_on_restart(IMFSampleGrabberSinkCallback *t, MFTIME s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI gs_on_rate(IMFSampleGrabberSinkCallback *t, MFTIME s, float r) { (void)t; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI gs_set_clock(IMFSampleGrabberSinkCallback *t, IMFPresentationClock *c) { (void)t; (void)c; return S_OK; }
static HRESULT WINAPI gs_on_sample(IMFSampleGrabberSinkCallback *t, REFGUID maj, DWORD fl, LONGLONG ts, LONGLONG dur, const BYTE *buf, DWORD sz)
{
    (void)maj; (void)fl; (void)dur;
    GrabSink *g = (GrabSink *)t;
    int i = InterlockedIncrement((LONG *)&g->count) - 1;
    if (i < 16) {
        g->times[i] = ts;
        g->first_bytes[i] = (buf && sz > 0) ? buf[0] : 0;
    }
    return S_OK;
}
static HRESULT WINAPI gs_on_shutdown(IMFSampleGrabberSinkCallback *t) { (void)t; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl gs_vtbl = {
    gs_qi, gs_addref, gs_release, gs_on_start, gs_on_stop, gs_on_pause, gs_on_restart, gs_on_rate,
    gs_set_clock, gs_on_sample, gs_on_shutdown
};

/* Minimal pass-through MFT returning MF_E_TRANSFORM_STREAM_CHANGE once (Review #1) */
typedef struct {
    IMFTransform iface;
    LONG ref;
    IMFMediaType *mt;
    IMFSample *held;
    BOOL sent_stream_change;
} StreamChangeMft;

static HRESULT WINAPI scm_qi(IMFTransform *t, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFTransform)) {
        *out = t; IMFTransform_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI scm_addref(IMFTransform *t) { return InterlockedIncrement(&((StreamChangeMft *)t)->ref); }
static ULONG WINAPI scm_release(IMFTransform *t)
{
    StreamChangeMft *m = (StreamChangeMft *)t;
    LONG r = InterlockedDecrement(&m->ref);
    if (!r) {
        if (m->held) IMFSample_Release(m->held);
        if (m->mt) IMFMediaType_Release(m->mt);
        free(m);
    }
    return (ULONG)r;
}
static HRESULT WINAPI scm_get_limits(IMFTransform *t, DWORD *a, DWORD *b, DWORD *c, DWORD *d)
{ (void)t; *a = *b = *c = *d = 1; return S_OK; }
static HRESULT WINAPI scm_get_cnt(IMFTransform *t, DWORD *in, DWORD *out) { (void)t; *in = *out = 1; return S_OK; }
static HRESULT WINAPI scm_get_ids(IMFTransform *t, DWORD a, DWORD *b, DWORD c, DWORD *d) { (void)t; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI scm_get_in_info(IMFTransform *t, DWORD id, MFT_INPUT_STREAM_INFO *i) { (void)t; (void)id; memset(i, 0, sizeof(*i)); return S_OK; }
static HRESULT WINAPI scm_get_out_info(IMFTransform *t, DWORD id, MFT_OUTPUT_STREAM_INFO *i)
{ (void)t; (void)id; memset(i, 0, sizeof(*i)); i->dwFlags = MFT_OUTPUT_STREAM_PROVIDES_SAMPLES; return S_OK; }
static HRESULT WINAPI scm_get_attrs(IMFTransform *t, IMFAttributes **a) { (void)t; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI scm_get_in_attrs(IMFTransform *t, DWORD id, IMFAttributes **a) { (void)t; (void)id; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI scm_get_out_attrs(IMFTransform *t, DWORD id, IMFAttributes **a) { (void)t; (void)id; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI scm_del_in(IMFTransform *t, DWORD id) { (void)t; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI scm_add_in(IMFTransform *t, DWORD c, DWORD *ids) { (void)t; (void)c; (void)ids; return E_NOTIMPL; }
static HRESULT WINAPI scm_get_in_avail(IMFTransform *t, DWORD id, DWORD idx, IMFMediaType **out)
{
    (void)id; StreamChangeMft *m = (StreamChangeMft *)t;
    if (idx > 0 || !m->mt) return MF_E_NO_MORE_TYPES;
    *out = m->mt; IMFMediaType_AddRef(*out); return S_OK;
}
static HRESULT WINAPI scm_get_out_avail(IMFTransform *t, DWORD id, DWORD idx, IMFMediaType **out)
{ return scm_get_in_avail(t, id, idx, out); }
static HRESULT WINAPI scm_set_in_type(IMFTransform *t, DWORD id, IMFMediaType *mt, DWORD fl)
{
    (void)id; (void)fl; StreamChangeMft *m = (StreamChangeMft *)t;
    if (!mt) return S_OK;
    if (!(fl & MFT_SET_TYPE_TEST_ONLY)) {
        if (m->mt) IMFMediaType_Release(m->mt);
        m->mt = mt; IMFMediaType_AddRef(mt);
    }
    return S_OK;
}
static HRESULT WINAPI scm_set_out_type(IMFTransform *t, DWORD id, IMFMediaType *mt, DWORD fl)
{ return scm_set_in_type(t, id, mt, fl); }
static HRESULT WINAPI scm_get_in_cur(IMFTransform *t, DWORD id, IMFMediaType **out) { return scm_get_in_avail(t, id, 0, out); }
static HRESULT WINAPI scm_get_out_cur(IMFTransform *t, DWORD id, IMFMediaType **out) { return scm_get_in_avail(t, id, 0, out); }
static HRESULT WINAPI scm_get_in_status(IMFTransform *t, DWORD id, DWORD *fl) { (void)t; (void)id; *fl = MFT_INPUT_STATUS_ACCEPT_DATA; return S_OK; }
static HRESULT WINAPI scm_get_out_status(IMFTransform *t, DWORD *fl) { *fl = ((StreamChangeMft *)t)->held ? MFT_OUTPUT_STATUS_SAMPLE_READY : 0; return S_OK; }
static HRESULT WINAPI scm_set_out_bounds(IMFTransform *t, LONGLONG a, LONGLONG b) { (void)t; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI scm_proc_ev(IMFTransform *t, DWORD id, IMFMediaEvent *e) { (void)t; (void)id; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI scm_proc_msg(IMFTransform *t, MFT_MESSAGE_TYPE msg, ULONG_PTR p)
{
    (void)p; StreamChangeMft *m = (StreamChangeMft *)t;
    if (msg == MFT_MESSAGE_COMMAND_FLUSH && m->held) { IMFSample_Release(m->held); m->held = NULL; }
    return S_OK;
}
static HRESULT WINAPI scm_proc_in(IMFTransform *t, DWORD id, IMFSample *s, DWORD fl)
{
    (void)id; (void)fl; StreamChangeMft *m = (StreamChangeMft *)t;
    if (m->held) return MF_E_NOTACCEPTING;
    m->held = s; IMFSample_AddRef(s);
    return S_OK;
}
static HRESULT WINAPI scm_proc_out(IMFTransform *t, DWORD fl, DWORD c, MFT_OUTPUT_DATA_BUFFER *bufs, DWORD *st)
{
    (void)fl; (void)c; *st = 0;
    StreamChangeMft *m = (StreamChangeMft *)t;
    if (!m->held) return MF_E_TRANSFORM_NEED_MORE_INPUT;
    if (!m->sent_stream_change) {
        m->sent_stream_change = TRUE;
        return MF_E_TRANSFORM_STREAM_CHANGE;
    }
    bufs[0].pSample = m->held;
    m->held = NULL;
    return S_OK;
}
static IMFTransformVtbl scm_vtbl = {
    scm_qi, scm_addref, scm_release, scm_get_limits, scm_get_cnt, scm_get_ids,
    scm_get_in_info, scm_get_out_info, scm_get_attrs, scm_get_in_attrs, scm_get_out_attrs,
    scm_del_in, scm_add_in, scm_get_in_avail, scm_get_out_avail, scm_set_in_type, scm_set_out_type,
    scm_get_in_cur, scm_get_out_cur, scm_get_in_status, scm_get_out_status, scm_set_out_bounds,
    scm_proc_ev, scm_proc_msg, scm_proc_in, scm_proc_out
};

static void test_mfsession_tee_edge_cases(IMFMediaType *mt, IMFStreamDescriptor *sd, IMFPresentationDescriptor *pd)
{
    /* Review #1, #2, #3:
     * Source (MEDIASTOP=200000) -> StreamChangeMft -> Tee -> (Sink0, Sink1, DeadEndTee)
     * Verifies: (a) STREAM_CHANGE upstream of tee does not NULL-deref b.sink,
     *           (b) MEDIASTOP cuts tee playback and emits MESessionEnded cleanly,
     *           (c) dead-end tee child is popped cleanly without hanging. */
    TeeSource *src = (TeeSource *)calloc(1, sizeof(*src));
    TeeStream *stm = (TeeStream *)calloc(1, sizeof(*stm));
    src->iface.lpVtbl = &tsrc_vtbl; src->ref = 1; src->pd = pd; src->stream = stm;
    IMFPresentationDescriptor_AddRef(pd);
    stm->iface.lpVtbl = &ts_vtbl; stm->ref = 1; stm->src = src; stm->sd = sd;
    IMFStreamDescriptor_AddRef(sd);
    MFCreateEventQueue(&src->q);
    MFCreateEventQueue(&stm->q);

    StreamChangeMft *mft = (StreamChangeMft *)calloc(1, sizeof(*mft));
    mft->iface.lpVtbl = &scm_vtbl; mft->ref = 1; mft->mt = mt; IMFMediaType_AddRef(mt);

    GrabSink ga = { { &gs_vtbl }, 1, 0, {0}, {0} };
    GrabSink gb = { { &gs_vtbl }, 1, 0, {0}, {0} };
    IMFActivate *aa = NULL, *ab = NULL;
    MFCreateSampleGrabberSinkActivate(mt, &ga.iface, &aa);
    MFCreateSampleGrabberSinkActivate(mt, &gb.iface, &ab);

    IMFTopology *topo = NULL;
    IMFTopologyNode *n_src = NULL, *n_mft = NULL, *n_tee = NULL, *n_dead = NULL, *n_oa = NULL, *n_ob = NULL;
    MFCreateTopology(&topo);
    MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &n_src);
    MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &n_mft);
    MFCreateTopologyNode(MF_TOPOLOGY_TEE_NODE, &n_tee);
    MFCreateTopologyNode(MF_TOPOLOGY_TEE_NODE, &n_dead);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &n_oa);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &n_ob);

    IMFTopologyNode_SetUnknown(n_src, &MF_TOPONODE_SOURCE, (IUnknown *)&src->iface);
    IMFTopologyNode_SetUnknown(n_src, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
    IMFTopologyNode_SetUnknown(n_src, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
    IMFTopologyNode_SetUINT64(n_src, &MF_TOPONODE_MEDIASTOP, 200000ULL);
    IMFTopologyNode_SetObject(n_mft, (IUnknown *)&mft->iface);
    IMFTopologyNode_SetObject(n_oa, (IUnknown *)aa);
    IMFTopologyNode_SetObject(n_ob, (IUnknown *)ab);
    /* Mark dead-end tee branch as optional so TopoLoader disconnects or build_chain pops it */
    IMFTopologyNode_SetUINT32(n_dead, &MF_TOPONODE_CONNECT_METHOD, MF_CONNECT_AS_OPTIONAL_BRANCH);

    IMFTopology_AddNode(topo, n_src);
    IMFTopology_AddNode(topo, n_mft);
    IMFTopology_AddNode(topo, n_tee);
    IMFTopology_AddNode(topo, n_dead);
    IMFTopology_AddNode(topo, n_oa);
    IMFTopology_AddNode(topo, n_ob);

    IMFTopologyNode_ConnectOutput(n_src, 0, n_mft, 0);
    IMFTopologyNode_ConnectOutput(n_mft, 0, n_tee, 0);
    IMFTopologyNode_ConnectOutput(n_tee, 0, n_oa, 0);
    IMFTopologyNode_ConnectOutput(n_tee, 1, n_ob, 0);
    IMFTopologyNode_ConnectOutput(n_tee, 2, n_dead, 0);

    IMFMediaSession *sess = NULL;
    if (SUCCEEDED(MFCreateMediaSession(NULL, &sess)) && sess) {
        CHECK(IMFMediaSession_SetTopology(sess, 0, topo) == S_OK, "SetTopology(tee+stream_change+mediastop)");
        BOOL ended = FALSE;
        PROPVARIANT pv; PropVariantInit(&pv);
        for (int step = 0; step < 64 && !ended; step++) {
            IMFMediaEvent *ev = NULL;
            if (FAILED(IMFMediaSession_GetEvent(sess, 0, &ev)) || !ev) break;
            MediaEventType et = 0; HRESULT st = S_OK;
            IMFMediaEvent_GetType(ev, &et);
            IMFMediaEvent_GetStatus(ev, &st);
            if (et == MESessionTopologySet && FAILED(st)) {
                CHECK(0, "tee+mediastop MESessionTopologySet failed 0x%08lx", (unsigned long)st);
                IMFMediaEvent_Release(ev); break;
            } else if (et == MESessionTopologyStatus) {
                UINT32 v = 0; IMFMediaEvent_GetUINT32(ev, &MF_EVENT_TOPOLOGY_STATUS, &v);
                if (v == MF_TOPOSTATUS_READY) IMFMediaSession_Start(sess, &GUID_NULL, &pv);
            } else if (et == MESessionEnded) {
                ended = TRUE;
            }
            IMFMediaEvent_Release(ev);
        }
        CHECK(ended && mft->sent_stream_change && ga.count == 2 && gb.count == 2,
              "tee+STREAM_CHANGE+MEDIASTOP ended=%d sc=%d ga=%d gb=%d",
              ended, mft->sent_stream_change, ga.count, gb.count);
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
    }

    IMFMediaSource_Shutdown(&src->iface);
    IMFTopology_Release(topo);
    IMFTopologyNode_Release(n_src); IMFTopologyNode_Release(n_mft);
    IMFTopologyNode_Release(n_tee); IMFTopologyNode_Release(n_dead);
    IMFTopologyNode_Release(n_oa);  IMFTopologyNode_Release(n_ob);
    if (aa) IMFActivate_Release(aa);
    if (ab) IMFActivate_Release(ab);
    IMFTransform_Release(&mft->iface);
    IMFMediaSource_Release(&src->iface);
}

static void test_mfsession_tee_node(void)
{
    /* Build synthetic PCM audio media type + mock source */
    IMFMediaType *mt = NULL;
    CHECK(MFCreateMediaType(&mt) == S_OK && mt, "MFCreateMediaType");
    if (!mt) return;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 192000);

    IMFStreamDescriptor *sd = NULL;
    CHECK(MFCreateStreamDescriptor(0, 1, &mt, &sd) == S_OK && sd, "MFCreateStreamDescriptor");
    IMFMediaTypeHandler *th = NULL;
    if (sd && SUCCEEDED(IMFStreamDescriptor_GetMediaTypeHandler(sd, &th)) && th) {
        IMFMediaTypeHandler_SetCurrentMediaType(th, mt);
        IMFMediaTypeHandler_Release(th);
    }
    IMFPresentationDescriptor *pd = NULL;
    CHECK(sd && MFCreatePresentationDescriptor(1, &sd, &pd) == S_OK && pd, "MFCreatePresentationDescriptor");
    if (pd) IMFPresentationDescriptor_SelectStream(pd, 0);

    TeeSource *src = (TeeSource *)calloc(1, sizeof(*src));
    TeeStream *stm = (TeeStream *)calloc(1, sizeof(*stm));
    src->iface.lpVtbl = &tsrc_vtbl; src->ref = 1; src->pd = pd; src->stream = stm;
    stm->iface.lpVtbl = &ts_vtbl; stm->ref = 1; stm->src = src; stm->sd = sd;
    if (sd) IMFStreamDescriptor_AddRef(sd);
    MFCreateEventQueue(&src->q);
    MFCreateEventQueue(&stm->q);

    /* Create 3 sample-grabber sinks wired via nested Tee1 -> (Sink0, Tee2 -> (Sink1, Sink2)) */
    GrabSink g0 = { { &gs_vtbl }, 1, 0, {0}, {0} };
    GrabSink g1 = { { &gs_vtbl }, 1, 0, {0}, {0} };
    GrabSink g2 = { { &gs_vtbl }, 1, 0, {0}, {0} };
    IMFActivate *a0 = NULL, *a1 = NULL, *a2 = NULL;
    CHECK(MFCreateSampleGrabberSinkActivate(mt, &g0.iface, &a0) == S_OK, "grabber activate 0");
    CHECK(MFCreateSampleGrabberSinkActivate(mt, &g1.iface, &a1) == S_OK, "grabber activate 1");
    CHECK(MFCreateSampleGrabberSinkActivate(mt, &g2.iface, &a2) == S_OK, "grabber activate 2");

    IMFTopology *topo = NULL;
    IMFTopologyNode *n_src = NULL, *n_tee1 = NULL, *n_tee2 = NULL, *n_o0 = NULL, *n_o1 = NULL, *n_o2 = NULL;
    CHECK(MFCreateTopology(&topo) == S_OK, "MFCreateTopology");
    MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &n_src);
    MFCreateTopologyNode(MF_TOPOLOGY_TEE_NODE, &n_tee1);
    MFCreateTopologyNode(MF_TOPOLOGY_TEE_NODE, &n_tee2);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &n_o0);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &n_o1);
    MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &n_o2);

    IMFTopologyNode_SetUnknown(n_src, &MF_TOPONODE_SOURCE, (IUnknown *)&src->iface);
    IMFTopologyNode_SetUnknown(n_src, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
    IMFTopologyNode_SetUnknown(n_src, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
    IMFTopologyNode_SetObject(n_o0, (IUnknown *)a0);
    IMFTopologyNode_SetObject(n_o1, (IUnknown *)a1);
    IMFTopologyNode_SetObject(n_o2, (IUnknown *)a2);

    IMFTopology_AddNode(topo, n_src);
    IMFTopology_AddNode(topo, n_tee1);
    IMFTopology_AddNode(topo, n_tee2);
    IMFTopology_AddNode(topo, n_o0);
    IMFTopology_AddNode(topo, n_o1);
    IMFTopology_AddNode(topo, n_o2);

    /* Wire Source -> Tee1 -> (Out0, Tee2 -> (Out1, Out2)) */
    CHECK(IMFTopologyNode_ConnectOutput(n_src, 0, n_tee1, 0) == S_OK, "src -> tee1");
    CHECK(IMFTopologyNode_ConnectOutput(n_tee1, 0, n_o0, 0) == S_OK, "tee1[0] -> out0");
    CHECK(IMFTopologyNode_ConnectOutput(n_tee1, 1, n_tee2, 0) == S_OK, "tee1[1] -> tee2");
    CHECK(IMFTopologyNode_ConnectOutput(n_tee2, 0, n_o1, 0) == S_OK, "tee2[0] -> out1");
    CHECK(IMFTopologyNode_ConnectOutput(n_tee2, 1, n_o2, 0) == S_OK, "tee2[1] -> out2");

    IMFMediaSession *sess = NULL;
    CHECK(MFCreateMediaSession(NULL, &sess) == S_OK && sess, "MFCreateMediaSession");
    if (sess) {
        CHECK(IMFMediaSession_SetTopology(sess, 0, topo) == S_OK, "SetTopology(tee)");
        BOOL topo_ready = FALSE, started = FALSE, ended = FALSE;
        PROPVARIANT pv;
        PropVariantInit(&pv);
        for (int step = 0; step < 64 && !ended; step++) {
            IMFMediaEvent *ev = NULL;
            HRESULT ehr = IMFMediaSession_GetEvent(sess, 0, &ev);
            if (FAILED(ehr) || !ev) break;
            MediaEventType et = 0;
            HRESULT st = S_OK;
            IMFMediaEvent_GetType(ev, &et);
            IMFMediaEvent_GetStatus(ev, &st);
            if (et == MESessionTopologySet) {
                CHECK(st == S_OK, "MESessionTopologySet(tee) expected S_OK got 0x%08lx", (unsigned long)st);
                if (FAILED(st)) { IMFMediaEvent_Release(ev); break; }
            } else if (et == MESessionTopologyStatus) {
                UINT32 ts_val = 0;
                IMFMediaEvent_GetUINT32(ev, &MF_EVENT_TOPOLOGY_STATUS, &ts_val);
                if (ts_val == MF_TOPOSTATUS_READY && !topo_ready) {
                    topo_ready = TRUE;
                    CHECK(IMFMediaSession_Start(sess, &GUID_NULL, &pv) == S_OK, "Session::Start(tee)");
                }
            } else if (et == MESessionStarted) {
                CHECK(st == S_OK, "MESessionStarted(tee) hr=0x%08lx", (unsigned long)st);
                started = TRUE;
            } else if (et == MESessionEnded) {
                ended = TRUE;
            }
            IMFMediaEvent_Release(ev);
        }
        CHECK(topo_ready && started && ended, "tee session lifecycle ready=%d started=%d ended=%d",
              topo_ready, started, ended);

        GrabSink *sinks[3] = { &g0, &g1, &g2 };
        for (int k = 0; k < 3; k++) {
            CHECK(sinks[k]->count == TEE_SAMPLE_COUNT, "tee sink[%d] got %d/%d samples",
                  k, sinks[k]->count, TEE_SAMPLE_COUNT);
            for (int i = 0; i < TEE_SAMPLE_COUNT && i < sinks[k]->count; i++) {
                CHECK(sinks[k]->times[i] == (LONGLONG)i * 100000LL &&
                      sinks[k]->first_bytes[i] == (BYTE)(0x40 + i * 16),
                      "tee sink[%d] sample[%d] ts=%lld b0=0x%02x",
                      k, i, (long long)sinks[k]->times[i], sinks[k]->first_bytes[i]);
            }
        }

        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
    }

    IMFMediaSource_Shutdown(&src->iface);
    IMFTopology_Release(topo);
    IMFTopologyNode_Release(n_src);
    IMFTopologyNode_Release(n_tee1);
    IMFTopologyNode_Release(n_tee2);
    IMFTopologyNode_Release(n_o0);
    IMFTopologyNode_Release(n_o1);
    IMFTopologyNode_Release(n_o2);
    if (a0) IMFActivate_Release(a0);
    if (a1) IMFActivate_Release(a1);
    if (a2) IMFActivate_Release(a2);
    test_mfsession_tee_edge_cases(mt, sd, pd);
    IMFMediaSource_Release(&src->iface);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(mt);
}

/* ==================================================================
 * 3. IMFMediaEngineEx::EnableWindowlessSwapchainMode / GetVideoSwapchainHandle
 * ================================================================== */

typedef struct {
    IMFMediaEngineNotify iface;
    LONG ref;
} DummyEngineNotify;

static HRESULT WINAPI dn_qi(IMFMediaEngineNotify *t, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEngineNotify)) {
        *out = t; IMFMediaEngineNotify_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dn_addref(IMFMediaEngineNotify *t) { return InterlockedIncrement(&((DummyEngineNotify *)t)->ref); }
static ULONG WINAPI dn_release(IMFMediaEngineNotify *t) { return InterlockedDecrement(&((DummyEngineNotify *)t)->ref); }
static HRESULT WINAPI dn_notify(IMFMediaEngineNotify *t, DWORD ev, DWORD_PTR p1, DWORD p2)
{ (void)t; (void)ev; (void)p1; (void)p2; return S_OK; }
static IMFMediaEngineNotifyVtbl dn_vtbl = { dn_qi, dn_addref, dn_release, dn_notify };

/* Minimal IDCompositionDevice vtable just to verify CreateSurfaceFromHandle(h, &surf) */
typedef struct IDCompDevMinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Commit)(void *);
    HRESULT (WINAPI *WaitForCommitCompletion)(void *);
    HRESULT (WINAPI *GetFrameStatistics)(void *, void *);
    HRESULT (WINAPI *CreateTargetForHwnd)(void *, HWND, BOOL, void **);
    HRESULT (WINAPI *CreateVisual)(void *, void **);
    HRESULT (WINAPI *CreateSurface)(void *, UINT, UINT, UINT, UINT, void **);
    HRESULT (WINAPI *CreateVirtualSurface)(void *, UINT, UINT, UINT, UINT, void **);
    HRESULT (WINAPI *CreateSurfaceFromHandle)(void *, HANDLE, IUnknown **);
} IDCompDevMinVtbl;
typedef struct { const IDCompDevMinVtbl *lpVtbl; } IDCompDevMin;

static const GUID kIID_IDCompositionDevice =
    { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };

static void test_mfengine_windowless(void)
{
    IMFMediaEngineClassFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMFMediaEngineClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf, "CoCreateInstance(MFMediaEngineClassFactory) hr=0x%08lx", (unsigned long)hr);
    if (!cf) return;

    IMFAttributes *attrs = NULL;
    CHECK(MFCreateAttributes(&attrs, 4) == S_OK && attrs, "MFCreateAttributes");
    DummyEngineNotify notify = { { &dn_vtbl }, 1 };
    IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&notify.iface);

    IMFMediaEngine *me = NULL;
    hr = IMFMediaEngineClassFactory_CreateInstance(cf, 0, attrs, &me);
    CHECK(hr == S_OK && me, "MFMediaEngineClassFactory::CreateInstance hr=0x%08lx", (unsigned long)hr);
    IMFMediaEngineEx *ex = NULL;
    if (me) {
        CHECK(IMFMediaEngine_QueryInterface(me, &IID_IMFMediaEngineEx, (void **)&ex) == S_OK && ex, "QI IMFMediaEngineEx");
    }
    if (ex) {
        HANDLE h = (HANDLE)(uintptr_t)0xdeadbeef;
        CHECK(IMFMediaEngineEx_GetVideoSwapchainHandle(ex, NULL) == E_POINTER, "GetVideoSwapchainHandle(NULL) -> E_POINTER");
        CHECK(IMFMediaEngineEx_GetVideoSwapchainHandle(ex, (HANDLE *)(uintptr_t)1) == E_POINTER, "GetVideoSwapchainHandle(bad ptr) -> E_POINTER");
        hr = IMFMediaEngineEx_GetVideoSwapchainHandle(ex, &h);
        CHECK(FAILED(hr) && hr != E_NOTIMPL && h == NULL,
              "GetVideoSwapchainHandle before enable -> error & NULL (hr=0x%08lx h=%p)", (unsigned long)hr, h);

        hr = IMFMediaEngineEx_EnableWindowlessSwapchainMode(ex, TRUE);
        CHECK(hr == S_OK, "EnableWindowlessSwapchainMode(TRUE) -> S_OK (hr=0x%08lx)", (unsigned long)hr);

        HANDLE h1 = NULL, h2 = NULL;
        CHECK(IMFMediaEngineEx_GetVideoSwapchainHandle(ex, &h1) == S_OK && h1 != NULL,
              "GetVideoSwapchainHandle #1 -> S_OK valid handle (%p)", h1);
        CHECK(IMFMediaEngineEx_GetVideoSwapchainHandle(ex, &h2) == S_OK && h2 != NULL && h2 != h1,
              "GetVideoSwapchainHandle #2 -> distinct duplicated handle (%p vs %p)", h2, h1);

        /* Bind h1 into DirectComposition via DCompositionCreateDevice + CreateSurfaceFromHandle */
        HMODULE hdcomp = LoadLibraryA("dcomp.dll");
        if (hdcomp && h1) {
            typedef HRESULT (WINAPI *pDCompCreate)(void *, const GUID *, void **);
            pDCompCreate fn = (pDCompCreate)(void *)GetProcAddress(hdcomp, "DCompositionCreateDevice");
            if (fn) {
                IDCompDevMin *dev = NULL;
                HRESULT dhr = fn(NULL, &kIID_IDCompositionDevice, (void **)&dev);
                if (SUCCEEDED(dhr) && dev) {
                    IUnknown *surf = NULL;
                    HRESULT shr = dev->lpVtbl->CreateSurfaceFromHandle(dev, h1, &surf);
                    CHECK(shr == S_OK && surf != NULL,
                          "IDCompositionDevice::CreateSurfaceFromHandle(swapchain) -> S_OK (hr=0x%08lx)", (unsigned long)shr);
                    if (surf) IUnknown_Release(surf);
                    dev->lpVtbl->Release(dev);
                }
            }
        }
        if (h1) CHECK(CloseHandle(h1), "CloseHandle(h1)");
        if (h2) CHECK(CloseHandle(h2), "CloseHandle(h2)");

        CHECK(IMFMediaEngineEx_EnableWindowlessSwapchainMode(ex, FALSE) == S_OK, "EnableWindowlessSwapchainMode(FALSE)");
        h = (HANDLE)(uintptr_t)0x1234;
        hr = IMFMediaEngineEx_GetVideoSwapchainHandle(ex, &h);
        CHECK(FAILED(hr) && hr != E_NOTIMPL && h == NULL, "GetVideoSwapchainHandle after disable -> error & NULL");

        IMFMediaEngine_Shutdown(me);
        CHECK(IMFMediaEngineEx_EnableWindowlessSwapchainMode(ex, TRUE) == MF_E_SHUTDOWN, "EnableWindowless after Shutdown");
        CHECK(IMFMediaEngineEx_GetVideoSwapchainHandle(ex, &h) == MF_E_SHUTDOWN, "GetVideoSwapchainHandle after Shutdown");
        IMFMediaEngineEx_Release(ex);
    }
    if (me) IMFMediaEngine_Release(me);
    if (attrs) IMFAttributes_Release(attrs);
    IMFMediaEngineClassFactory_Release(cf);
}

/* ==================================================================
 * 4. MFCreateDXGISurfaceBuffer(IID_ID3D12Resource) & DxgiBuffer D3D12 Map/Unmap
 * ================================================================== */

typedef struct MockD12Res MockD12Res;
typedef struct MockD12Dev MockD12Dev;
typedef struct MockD12Queue MockD12Queue;
typedef struct MockD12Alloc MockD12Alloc;
typedef struct MockD12CmdList MockD12CmdList;
typedef struct MockD12Fence MockD12Fence;

struct MockD12Res {
    const ID3D12ResourceVtbl *lpVtbl;
    LONG ref;
    MockD12Dev *dev;
    D3D12_RESOURCE_DESC desc;
    D3D12_HEAP_TYPE heap_type;
    BYTE *pixels;
    UINT pitch;
    UINT rows;
    int map_count;
    int unmap_count;
};

struct MockD12Fence {
    const ID3D12FenceVtbl *lpVtbl;
    LONG ref;
    UINT64 value;
};

struct MockD12Alloc {
    const ID3D12CommandAllocatorVtbl *lpVtbl;
    LONG ref;
};

typedef struct {
    MockD12Res *dst;
    UINT dst_type;
    UINT dst_pitch;
    MockD12Res *src;
    UINT src_type;
    UINT src_pitch;
    UINT w, h;
} PendingCopy;

struct MockD12CmdList {
    const ID3D12GraphicsCommandListVtbl *lpVtbl;
    LONG ref;
    PendingCopy copies[8];
    int ncopies;
};

struct MockD12Queue {
    const ID3D12CommandQueueVtbl *lpVtbl;
    LONG ref;
    int exec_count;
    BOOL stall_fence;
};

struct MockD12Dev {
    const ID3D12DeviceVtbl *lpVtbl;
    LONG ref;
    BOOL stall_fence;
};

static HRESULT WINAPI m12res_qi(ID3D12Resource *t, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_ID3D12Resource)) {
        *out = t; ID3D12Resource_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m12res_addref(ID3D12Resource *t) { return InterlockedIncrement(&((MockD12Res *)t)->ref); }
static ULONG WINAPI m12res_release(ID3D12Resource *t)
{
    MockD12Res *r = (MockD12Res *)t;
    LONG n = InterlockedDecrement(&r->ref);
    if (!n) {
        free(r->pixels);
        free(r);
    }
    return (ULONG)n;
}
static HRESULT WINAPI m12res_getdev(ID3D12Resource *t, REFIID riid, void **out)
{
    MockD12Res *r = (MockD12Res *)t;
    if (!r->dev || !IsEqualIID(riid, &kIID_ID3D12Device)) { *out = NULL; return E_NOINTERFACE; }
    *out = r->dev;
    InterlockedIncrement(&r->dev->ref);
    return S_OK;
}
static HRESULT WINAPI m12res_map(ID3D12Resource *t, UINT sub, const D3D12_RANGE *rng, void **data)
{
    (void)sub; (void)rng;
    MockD12Res *r = (MockD12Res *)t;
    if (r->heap_type == D3D12_HEAP_TYPE_DEFAULT) return E_INVALIDARG;
    r->map_count++;
    *data = r->pixels;
    return S_OK;
}
static void WINAPI m12res_unmap(ID3D12Resource *t, UINT sub, const D3D12_RANGE *rng)
{
    (void)sub; (void)rng;
    ((MockD12Res *)t)->unmap_count++;
}
static D3D12_RESOURCE_DESC *WINAPI m12res_getdesc(ID3D12Resource *t, D3D12_RESOURCE_DESC *out)
{
    *out = ((MockD12Res *)t)->desc;
    return out;
}
static HRESULT WINAPI m12res_heapprop(ID3D12Resource *t, D3D12_HEAP_PROPERTIES *hp, D3D12_HEAP_FLAGS *fl)
{
    MockD12Res *r = (MockD12Res *)t;
    if (hp) {
        memset(hp, 0, sizeof(*hp));
        hp->Type = r->heap_type;
    }
    if (fl) *fl = D3D12_HEAP_FLAG_NONE;
    return S_OK;
}
static const ID3D12ResourceVtbl m12res_vtbl = {
    .QueryInterface = m12res_qi,
    .AddRef = m12res_addref,
    .Release = m12res_release,
    .GetDevice = m12res_getdev,
    .Map = m12res_map,
    .Unmap = m12res_unmap,
    .GetDesc = m12res_getdesc,
    .GetHeapProperties = m12res_heapprop,
};

static HRESULT WINAPI m12fence_qi(ID3D12Fence *t, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ID3D12Fence)) { *o = t; InterlockedIncrement(&((MockD12Fence *)t)->ref); return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m12fence_addref(ID3D12Fence *t) { return InterlockedIncrement(&((MockD12Fence *)t)->ref); }
static ULONG WINAPI m12fence_release(ID3D12Fence *t) { LONG n = InterlockedDecrement(&((MockD12Fence *)t)->ref); if (!n) free(t); return (ULONG)n; }
static UINT64 WINAPI m12fence_getval(ID3D12Fence *t) { return ((MockD12Fence *)t)->value; }
static HRESULT WINAPI m12fence_setev(ID3D12Fence *t, UINT64 v, HANDLE ev) { (void)t; (void)v; if (ev) SetEvent(ev); return S_OK; }
static const ID3D12FenceVtbl m12fence_vtbl = {
    .QueryInterface = m12fence_qi, .AddRef = m12fence_addref, .Release = m12fence_release,
    .GetCompletedValue = m12fence_getval, .SetEventOnCompletion = m12fence_setev,
};

static HRESULT WINAPI m12alloc_qi(ID3D12CommandAllocator *t, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ID3D12CommandAllocator)) { *o = t; InterlockedIncrement(&((MockD12Alloc *)t)->ref); return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m12alloc_addref(ID3D12CommandAllocator *t) { return InterlockedIncrement(&((MockD12Alloc *)t)->ref); }
static ULONG WINAPI m12alloc_release(ID3D12CommandAllocator *t) { LONG n = InterlockedDecrement(&((MockD12Alloc *)t)->ref); if (!n) free(t); return (ULONG)n; }
static HRESULT WINAPI m12alloc_reset(ID3D12CommandAllocator *t) { (void)t; return S_OK; }
static const ID3D12CommandAllocatorVtbl m12alloc_vtbl = {
    .QueryInterface = m12alloc_qi, .AddRef = m12alloc_addref, .Release = m12alloc_release, .Reset = m12alloc_reset,
};

static HRESULT WINAPI m12cl_qi(ID3D12GraphicsCommandList *t, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ID3D12GraphicsCommandList)) { *o = t; InterlockedIncrement(&((MockD12CmdList *)t)->ref); return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m12cl_addref(ID3D12GraphicsCommandList *t) { return InterlockedIncrement(&((MockD12CmdList *)t)->ref); }
static ULONG WINAPI m12cl_release(ID3D12GraphicsCommandList *t) { LONG n = InterlockedDecrement(&((MockD12CmdList *)t)->ref); if (!n) free(t); return (ULONG)n; }
static HRESULT WINAPI m12cl_close(ID3D12GraphicsCommandList *t) { (void)t; return S_OK; }
static HRESULT WINAPI m12cl_reset(ID3D12GraphicsCommandList *t, ID3D12CommandAllocator *a, ID3D12PipelineState *p)
{ (void)a; (void)p; ((MockD12CmdList *)t)->ncopies = 0; return S_OK; }
static void WINAPI m12cl_copytex(ID3D12GraphicsCommandList *t, const D3D12_TEXTURE_COPY_LOCATION *dst,
                                 UINT x, UINT y, UINT z, const D3D12_TEXTURE_COPY_LOCATION *src, const D3D12_BOX *box)
{
    (void)x; (void)y; (void)z; (void)box;
    MockD12CmdList *cl = (MockD12CmdList *)t;
    if (cl->ncopies >= 8) return;
    PendingCopy *c = &cl->copies[cl->ncopies++];
    c->dst = (MockD12Res *)dst->pResource;
    c->dst_type = dst->Type;
    c->dst_pitch = (dst->Type == D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT) ? dst->PlacedFootprint.Footprint.RowPitch : c->dst->pitch;
    c->src = (MockD12Res *)src->pResource;
    c->src_type = src->Type;
    c->src_pitch = (src->Type == D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT) ? src->PlacedFootprint.Footprint.RowPitch : c->src->pitch;
    c->w = (dst->Type == D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT) ? dst->PlacedFootprint.Footprint.Width : src->PlacedFootprint.Footprint.Width;
    c->h = (dst->Type == D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT) ? dst->PlacedFootprint.Footprint.Height : src->PlacedFootprint.Footprint.Height;
}
static void WINAPI m12cl_barrier(ID3D12GraphicsCommandList *t, UINT n, const D3D12_RESOURCE_BARRIER *b) { (void)t; (void)n; (void)b; }
static const ID3D12GraphicsCommandListVtbl m12cl_vtbl = {
    .QueryInterface = m12cl_qi, .AddRef = m12cl_addref, .Release = m12cl_release,
    .Close = m12cl_close, .Reset = m12cl_reset, .CopyTextureRegion = m12cl_copytex, .ResourceBarrier = m12cl_barrier,
};

static HRESULT WINAPI m12q_qi(ID3D12CommandQueue *t, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ID3D12CommandQueue)) { *o = t; InterlockedIncrement(&((MockD12Queue *)t)->ref); return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m12q_addref(ID3D12CommandQueue *t) { return InterlockedIncrement(&((MockD12Queue *)t)->ref); }
static ULONG WINAPI m12q_release(ID3D12CommandQueue *t) { LONG n = InterlockedDecrement(&((MockD12Queue *)t)->ref); if (!n) free(t); return (ULONG)n; }
static void WINAPI m12q_exec(ID3D12CommandQueue *t, UINT n, ID3D12CommandList *const *lists)
{
    MockD12Queue *q = (MockD12Queue *)t;
    q->exec_count++;
    for (UINT i = 0; i < n; i++) {
        MockD12CmdList *cl = (MockD12CmdList *)lists[i];
        for (int j = 0; j < cl->ncopies; j++) {
            PendingCopy *c = &cl->copies[j];
            UINT rb = c->w * 4;
            for (UINT row = 0; row < c->h; row++)
                memcpy(c->dst->pixels + row * c->dst_pitch, c->src->pixels + row * c->src_pitch, rb);
        }
    }
}
static HRESULT WINAPI m12q_signal(ID3D12CommandQueue *t, ID3D12Fence *f, UINT64 v)
{
    MockD12Queue *q = (MockD12Queue *)t;
    if (!q->stall_fence) ((MockD12Fence *)f)->value = v;
    return S_OK;
}
static const ID3D12CommandQueueVtbl m12q_vtbl = {
    .QueryInterface = m12q_qi, .AddRef = m12q_addref, .Release = m12q_release,
    .ExecuteCommandLists = m12q_exec, .Signal = m12q_signal,
};

static HRESULT WINAPI m12dev_qi(ID3D12Device *t, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ID3D12Device)) { *o = t; InterlockedIncrement(&((MockD12Dev *)t)->ref); return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI m12dev_addref(ID3D12Device *t) { return InterlockedIncrement(&((MockD12Dev *)t)->ref); }
static ULONG WINAPI m12dev_release(ID3D12Device *t) { LONG n = InterlockedDecrement(&((MockD12Dev *)t)->ref); if (!n) free(t); return (ULONG)n; }
static HRESULT WINAPI m12dev_createq(ID3D12Device *t, const D3D12_COMMAND_QUEUE_DESC *d, REFIID r, void **o)
{
    (void)d; (void)r;
    MockD12Queue *q = (MockD12Queue *)calloc(1, sizeof(*q));
    q->lpVtbl = &m12q_vtbl; q->ref = 1;
    q->stall_fence = ((MockD12Dev *)t)->stall_fence;
    *o = q;
    return S_OK;
}
static HRESULT WINAPI m12dev_createalloc(ID3D12Device *t, D3D12_COMMAND_LIST_TYPE ty, REFIID r, void **o)
{ (void)t; (void)ty; (void)r; MockD12Alloc *a = (MockD12Alloc *)calloc(1, sizeof(*a)); a->lpVtbl = &m12alloc_vtbl; a->ref = 1; *o = a; return S_OK; }
static HRESULT WINAPI m12dev_createcl(ID3D12Device *t, UINT mask, D3D12_COMMAND_LIST_TYPE ty, ID3D12CommandAllocator *a, ID3D12PipelineState *p, REFIID r, void **o)
{ (void)t; (void)mask; (void)ty; (void)a; (void)p; (void)r; MockD12CmdList *c = (MockD12CmdList *)calloc(1, sizeof(*c)); c->lpVtbl = &m12cl_vtbl; c->ref = 1; *o = c; return S_OK; }
static HRESULT WINAPI m12dev_createres(ID3D12Device *t, const D3D12_HEAP_PROPERTIES *hp, D3D12_HEAP_FLAGS hf,
                                       const D3D12_RESOURCE_DESC *rd, D3D12_RESOURCE_STATES st, const D3D12_CLEAR_VALUE *cv,
                                       REFIID riid, void **out)
{
    (void)hf; (void)st; (void)cv; (void)riid;
    MockD12Res *r = (MockD12Res *)calloc(1, sizeof(*r));
    r->lpVtbl = &m12res_vtbl;
    r->ref = 1;
    r->dev = (MockD12Dev *)t;
    r->desc = *rd;
    r->heap_type = hp->Type;
    size_t sz = (rd->Dimension == D3D12_RESOURCE_DIMENSION_BUFFER) ? (size_t)rd->Width : (size_t)rd->Width * 4 * rd->Height;
    r->pixels = (BYTE *)calloc(1, sz ? sz : 1);
    r->pitch = (UINT)rd->Width * 4;
    r->rows = rd->Height;
    *out = r;
    return S_OK;
}
static HRESULT WINAPI m12dev_createfence(ID3D12Device *t, UINT64 init, D3D12_FENCE_FLAGS fl, REFIID r, void **o)
{ (void)t; (void)fl; (void)r; MockD12Fence *f = (MockD12Fence *)calloc(1, sizeof(*f)); f->lpVtbl = &m12fence_vtbl; f->ref = 1; f->value = init; *o = f; return S_OK; }
static void WINAPI m12dev_footprints(ID3D12Device *t, const D3D12_RESOURCE_DESC *rd, UINT first, UINT count, UINT64 base,
                                     D3D12_PLACED_SUBRESOURCE_FOOTPRINT *layouts, UINT *nrows, UINT64 *rowsize, UINT64 *total)
{
    (void)t; (void)first; (void)count;
    UINT w = (UINT)rd->Width, h = rd->Height;
    UINT rb = w * 4;
    UINT pitch = (rb + 255u) & ~255u; /* D3D12_TEXTURE_DATA_PITCH_ALIGNMENT = 256 */
    if (layouts) {
        layouts->Offset = base;
        layouts->Footprint.Format = rd->Format;
        layouts->Footprint.Width = w;
        layouts->Footprint.Height = h;
        layouts->Footprint.Depth = 1;
        layouts->Footprint.RowPitch = pitch;
    }
    if (nrows) *nrows = h;
    if (rowsize) *rowsize = rb;
    /* Review #5: real D3D12/VKD3D-Proton GetCopyableFootprints leaves the last row unpadded */
    if (total) *total = (h > 0) ? (UINT64)(h - 1) * pitch + rb : 0;
}
static const ID3D12DeviceVtbl m12dev_vtbl = {
    .QueryInterface = m12dev_qi, .AddRef = m12dev_addref, .Release = m12dev_release,
    .CreateCommandQueue = m12dev_createq, .CreateCommandAllocator = m12dev_createalloc,
    .CreateCommandList = m12dev_createcl, .CreateCommittedResource = m12dev_createres,
    .CreateFence = m12dev_createfence, .GetCopyableFootprints = m12dev_footprints,
};

static void test_mfdxgi_d3d12(void)
{
    typedef HRESULT (WINAPI *pMFCreateDXGISurfaceBuffer)(REFIID, IUnknown *, UINT, BOOL, IMFMediaBuffer **);
    HMODULE hmfplat = GetModuleHandleA("mfplat.dll");
    pMFCreateDXGISurfaceBuffer fn = (pMFCreateDXGISurfaceBuffer)(void *)GetProcAddress(hmfplat, "MFCreateDXGISurfaceBuffer");
    CHECK(fn != NULL, "MFCreateDXGISurfaceBuffer export");
    if (!fn) return;

    MockD12Dev *dev = (MockD12Dev *)calloc(1, sizeof(*dev));
    dev->lpVtbl = &m12dev_vtbl;
    dev->ref = 1;

    /* 4a. GPU DEFAULT heap D3D12 2D texture -> staging readback + upload writeback */
    const UINT W = 4, H = 3;
    MockD12Res *tex = (MockD12Res *)calloc(1, sizeof(*tex));
    tex->lpVtbl = &m12res_vtbl;
    tex->ref = 1;
    tex->dev = dev;
    tex->heap_type = D3D12_HEAP_TYPE_DEFAULT;
    tex->desc.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    tex->desc.Width = W;
    tex->desc.Height = H;
    tex->desc.DepthOrArraySize = 1;
    tex->desc.MipLevels = 1;
    tex->desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    tex->desc.SampleDesc.Count = 1;
    tex->pitch = W * 4;
    tex->rows = H;
    tex->pixels = (BYTE *)calloc(1, (size_t)tex->pitch * H);
    for (UINT y = 0; y < H; y++)
        for (UINT x = 0; x < W * 4; x++)
            tex->pixels[y * tex->pitch + x] = (BYTE)(0x10 + y * 32 + x);

    IMFMediaBuffer *mb = NULL;
    HRESULT hr = fn(&kIID_ID3D12Resource, (IUnknown *)tex, 0, FALSE, &mb);
    CHECK(hr == S_OK && mb != NULL, "MFCreateDXGISurfaceBuffer(ID3D12Resource DEFAULT) hr=0x%08lx", (unsigned long)hr);
    if (mb) {
        IMF2DBuffer *b2d = NULL;
        CHECK(IMFMediaBuffer_QueryInterface(mb, &IID_IMF2DBuffer, (void **)&b2d) == S_OK && b2d, "QI IMF2DBuffer");
        if (b2d) {
            BYTE *scan0 = NULL;
            LONG pitch = 0;
            hr = IMF2DBuffer_Lock2D(b2d, &scan0, &pitch);
            CHECK(hr == S_OK && scan0 != NULL && pitch >= (LONG)(W * 4),
                  "D3D12 DEFAULT Lock2D hr=0x%08lx pitch=%ld", (unsigned long)hr, (long)pitch);
            if (hr == S_OK && scan0) {
                /* Verify GPU pixels were read back accurately */
                BOOL match = TRUE;
                for (UINT y = 0; y < H; y++)
                    for (UINT x = 0; x < W * 4; x++)
                        if (scan0[y * (UINT)pitch + x] != (BYTE)(0x10 + y * 32 + x)) match = FALSE;
                CHECK(match, "D3D12 DEFAULT Lock2D readback pixels match");
                /* Modify pixels and unlock -> must write back to GPU resource */
                for (UINT y = 0; y < H; y++)
                    for (UINT x = 0; x < W * 4; x++)
                        scan0[y * (UINT)pitch + x] = (BYTE)(0xA0 + y * 16 + x);
                CHECK(IMF2DBuffer_Unlock2D(b2d) == S_OK, "D3D12 DEFAULT Unlock2D");
                match = TRUE;
                for (UINT y = 0; y < H; y++)
                    for (UINT x = 0; x < W * 4; x++)
                        if (tex->pixels[y * tex->pitch + x] != (BYTE)(0xA0 + y * 16 + x)) match = FALSE;
                CHECK(match, "D3D12 DEFAULT Unlock2D wrote modified pixels back to GPU resource");
            }
            IMF2DBuffer_Release(b2d);
        }

        /* IMFMediaBuffer::Lock / Unlock linear round-trip */
        BYTE *lin = NULL;
        DWORD maxl = 0, curl = 0;
        hr = IMFMediaBuffer_Lock(mb, &lin, &maxl, &curl);
        CHECK(hr == S_OK && lin != NULL && maxl == W * 4 * H,
              "D3D12 DEFAULT Lock hr=0x%08lx max=%lu", (unsigned long)hr, (unsigned long)maxl);
        if (hr == S_OK && lin) {
            CHECK(lin[0] == 0xA0 && lin[W * 4] == 0xB0, "D3D12 Lock reads updated pixels (0x%02x, 0x%02x)", lin[0], lin[W * 4]);
            lin[0] = 0x55;
            lin[W * 4 + 1] = 0x66;
            CHECK(IMFMediaBuffer_Unlock(mb) == S_OK, "D3D12 DEFAULT Unlock");
            CHECK(tex->pixels[0] == 0x55 && tex->pixels[tex->pitch + 1] == 0x66,
                  "D3D12 Unlock wrote linear changes back (0x%02x, 0x%02x)", tex->pixels[0], tex->pixels[tex->pitch + 1]);
        }

        /* IMFDXGIBuffer::GetResource(&IID_ID3D12Resource) */
        IMFDXGIBuffer *db = NULL;
        if (SUCCEEDED(IMFMediaBuffer_QueryInterface(mb, &IID_IMFDXGIBuffer, (void **)&db)) && db) {
            void *res_out = NULL;
            CHECK(IMFDXGIBuffer_GetResource(db, &kIID_ID3D12Resource, &res_out) == S_OK && res_out == tex,
                  "IMFDXGIBuffer::GetResource(ID3D12Resource)");
            if (res_out) ID3D12Resource_Release((ID3D12Resource *)res_out);
            IMFDXGIBuffer_Release(db);
        }

        /* Review #5: Lock2DSize reports full RowPitch * rows span and cpu_buf covers it safely */
        IMF2DBuffer2 *b2d2 = NULL;
        if (SUCCEEDED(IMFMediaBuffer_QueryInterface(mb, &IID_IMF2DBuffer2, (void **)&b2d2)) && b2d2) {
            BYTE *s0 = NULL, *start = NULL; LONG p = 0; DWORD len = 0;
            hr = IMF2DBuffer2_Lock2DSize(b2d2, MF2DBuffer_LockFlags_Read, &s0, &p, &start, &len);
            CHECK(hr == S_OK && s0 && start == s0 && len == (DWORD)(p * (LONG)H) && s0[len - 1] == 0,
                  "D3D12 Lock2DSize full span readable & zero-padded (hr=0x%08lx len=%lu)", (unsigned long)hr, (unsigned long)len);
            if (hr == S_OK) IMF2DBuffer2_Unlock2D(b2d2);
            IMF2DBuffer2_Release(b2d2);
        }

        IMFMediaBuffer_Release(mb);
    }

    /* Review #5b: Stalled GPU fence (GetCompletedValue < fence_val) must fail Lock2D with E_FAIL */
    {
        MockD12Dev *sdev = (MockD12Dev *)calloc(1, sizeof(*sdev));
        sdev->lpVtbl = &m12dev_vtbl; sdev->ref = 1; sdev->stall_fence = TRUE;
        MockD12Res *stex = (MockD12Res *)calloc(1, sizeof(*stex));
        stex->lpVtbl = &m12res_vtbl; stex->ref = 1; stex->dev = sdev;
        stex->heap_type = D3D12_HEAP_TYPE_DEFAULT;
        stex->desc = tex->desc; stex->pitch = W * 4; stex->rows = H;
        stex->pixels = (BYTE *)calloc(1, (size_t)stex->pitch * H);
        IMFMediaBuffer *smb = NULL;
        if (SUCCEEDED(fn(&kIID_ID3D12Resource, (IUnknown *)stex, 0, FALSE, &smb)) && smb) {
            IMF2DBuffer *sb2d = NULL;
            if (SUCCEEDED(IMFMediaBuffer_QueryInterface(smb, &IID_IMF2DBuffer, (void **)&sb2d)) && sb2d) {
                BYTE *s0 = NULL; LONG p = 0;
                CHECK(IMF2DBuffer_Lock2D(sb2d, &s0, &p) == E_FAIL, "D3D12 stalled fence Lock2D -> E_FAIL");
                IMF2DBuffer_Release(sb2d);
            }
            IMFMediaBuffer_Release(smb);
        }
        ID3D12Resource_Release((ID3D12Resource *)stex);
        ID3D12Device_Release((ID3D12Device *)sdev);
    }

    /* 4b. CPU-mappable D3D12 resource (CUSTOM/READBACK) -> direct Map/Unmap round-trip */
    MockD12Res *ctex = (MockD12Res *)calloc(1, sizeof(*ctex));
    ctex->lpVtbl = &m12res_vtbl;
    ctex->ref = 1;
    ctex->dev = NULL; /* prove direct Map works even without staging device */
    ctex->heap_type = D3D12_HEAP_TYPE_READBACK;
    ctex->desc = tex->desc;
    ctex->pitch = W * 4;
    ctex->rows = H;
    ctex->pixels = (BYTE *)calloc(1, (size_t)ctex->pitch * H);
    ctex->pixels[0] = 0x77;

    mb = NULL;
    hr = fn(&kIID_ID3D12Resource, (IUnknown *)ctex, 0, FALSE, &mb);
    CHECK(hr == S_OK && mb != NULL, "MFCreateDXGISurfaceBuffer(ID3D12Resource READBACK) hr=0x%08lx", (unsigned long)hr);
    if (mb) {
        IMF2DBuffer *b2d = NULL;
        if (SUCCEEDED(IMFMediaBuffer_QueryInterface(mb, &IID_IMF2DBuffer, (void **)&b2d)) && b2d) {
            BYTE *s0 = NULL; LONG p = 0;
            CHECK(IMF2DBuffer_Lock2D(b2d, &s0, &p) == S_OK && s0 && s0[0] == 0x77 && ctex->map_count == 1,
                  "D3D12 direct Map Lock2D");
            if (s0) {
                s0[1] = 0x88;
                CHECK(IMF2DBuffer_Unlock2D(b2d) == S_OK && ctex->unmap_count == 1 && ctex->pixels[1] == 0x88,
                      "D3D12 direct Unmap Unlock2D");
            }
            IMF2DBuffer_Release(b2d);
        }
        /* Review #5: Lock2DSize reports full RowPitch * rows span and cpu_buf covers it safely */
        IMF2DBuffer2 *b2d2 = NULL;
        if (SUCCEEDED(IMFMediaBuffer_QueryInterface(mb, &IID_IMF2DBuffer2, (void **)&b2d2)) && b2d2) {
            BYTE *s0 = NULL, *start = NULL; LONG p = 0; DWORD len = 0;
            hr = IMF2DBuffer2_Lock2DSize(b2d2, MF2DBuffer_LockFlags_Read, &s0, &p, &start, &len);
            CHECK(hr == S_OK && s0 && start == s0 && len == (DWORD)(p * (LONG)H) && s0[len - 1] == 0,
                  "D3D12 Lock2DSize full span readable & zero-padded (hr=0x%08lx len=%lu)", (unsigned long)hr, (unsigned long)len);
            if (hr == S_OK) IMF2DBuffer2_Unlock2D(b2d2);
            IMF2DBuffer2_Release(b2d2);
        }

        IMFMediaBuffer_Release(mb);
    }

    /* Review #5b: Stalled GPU fence (GetCompletedValue < fence_val) must fail Lock2D with E_FAIL */
    {
        MockD12Dev *sdev = (MockD12Dev *)calloc(1, sizeof(*sdev));
        sdev->lpVtbl = &m12dev_vtbl; sdev->ref = 1; sdev->stall_fence = TRUE;
        MockD12Res *stex = (MockD12Res *)calloc(1, sizeof(*stex));
        stex->lpVtbl = &m12res_vtbl; stex->ref = 1; stex->dev = sdev;
        stex->heap_type = D3D12_HEAP_TYPE_DEFAULT;
        stex->desc = tex->desc; stex->pitch = W * 4; stex->rows = H;
        stex->pixels = (BYTE *)calloc(1, (size_t)stex->pitch * H);
        IMFMediaBuffer *smb = NULL;
        if (SUCCEEDED(fn(&kIID_ID3D12Resource, (IUnknown *)stex, 0, FALSE, &smb)) && smb) {
            IMF2DBuffer *sb2d = NULL;
            if (SUCCEEDED(IMFMediaBuffer_QueryInterface(smb, &IID_IMF2DBuffer, (void **)&sb2d)) && sb2d) {
                BYTE *s0 = NULL; LONG p = 0;
                CHECK(IMF2DBuffer_Lock2D(sb2d, &s0, &p) == E_FAIL, "D3D12 stalled fence Lock2D -> E_FAIL");
                IMF2DBuffer_Release(sb2d);
            }
            IMFMediaBuffer_Release(smb);
        }
        ID3D12Resource_Release((ID3D12Resource *)stex);
        ID3D12Device_Release((ID3D12Device *)sdev);
    }

    ID3D12Resource_Release((ID3D12Resource *)ctex);
    ID3D12Resource_Release((ID3D12Resource *)tex);
    ID3D12Device_Release((ID3D12Device *)dev);
}

/* ==================================================================
 * 5. ntmarta.dll AccRewrite* + AccConvert* + AccLookup* + AccProv* + EventGuidToName
 * ================================================================== */

static void test_ntmarta(void)
{
    HMODULE hm = LoadLibraryA("ntmarta.dll");
    CHECK(hm != NULL, "LoadLibraryA(ntmarta.dll)");
    if (!hm) return;

    typedef DWORD (WINAPI *pAccRewriteSetHandleRights)(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
    typedef DWORD (WINAPI *pAccRewriteGetHandleRights)(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
    typedef DWORD (WINAPI *pAccRewriteSetNamedRights)(LPWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, BOOL);
    typedef DWORD (WINAPI *pAccRewriteGetNamedRights)(LPCWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
    typedef DWORD (WINAPI *pAccRewriteSetEntriesInAcl)(ULONG, PEXPLICIT_ACCESS_W, PACL, PACL *);
    typedef DWORD (WINAPI *pAccRewriteGetExplicitEntriesFromAcl)(PACL, PULONG, PEXPLICIT_ACCESS_W *);
    typedef DWORD (WINAPI *pAccConvertAccessMaskToActrlAccess)(ACCESS_MASK, SE_OBJECT_TYPE, BOOL, ACCESS_RIGHTS *);
    typedef DWORD (WINAPI *pAccConvertAccessToSecurityDescriptor)(PACTRL_ACCESSW, PACTRL_AUDITW, LPCWSTR, LPCWSTR, PSECURITY_DESCRIPTOR *);
    typedef DWORD (WINAPI *pAccConvertSDToAccess)(SE_OBJECT_TYPE, PSECURITY_DESCRIPTOR, PACTRL_ACCESSW *, PACTRL_AUDITW *, LPWSTR *, LPWSTR *);
    typedef DWORD (WINAPI *pAccConvertAclToAccess)(PACL, LPCWSTR, PACTRL_ACCESSW *);
    typedef DWORD (WINAPI *pAccLookupAccountName)(LPCWSTR, LPCWSTR, PSID, LPDWORD, PSID_NAME_USE);
    typedef DWORD (WINAPI *pAccLookupAccountSid)(LPCWSTR, PSID, LPWSTR *, PSID_NAME_USE);
    typedef DWORD (WINAPI *pAccGetAccessForTrustee)(PACTRL_ACCESSW, PTRUSTEE_W, void *, void *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *pAccGetExplicitEntries)(PACTRL_ACCESSW, void *, void *, void *, PULONG, PEXPLICIT_ACCESS_W *);
    typedef DWORD (WINAPI *pAccProvIsObjectAccessible)(LPCWSTR, SE_OBJECT_TYPE);
    typedef DWORD (WINAPI *pAccProvHandleIsObjectAccessible)(HANDLE, SE_OBJECT_TYPE);
    typedef DWORD (WINAPI *pAccProvGetAllRights)(LPCWSTR, SE_OBJECT_TYPE, LPCWSTR, PACTRL_ACCESSW *, PACTRL_AUDITW *, LPWSTR *, LPWSTR *);
    typedef DWORD (WINAPI *pAccProvHandleGetAllRights)(HANDLE, SE_OBJECT_TYPE, LPCWSTR, PACTRL_ACCESSW *, PACTRL_AUDITW *, LPWSTR *, LPWSTR *);
    typedef DWORD (WINAPI *pAccProvGetTrusteesAccess)(LPCWSTR, SE_OBJECT_TYPE, PTRUSTEE_W, DWORD *);
    typedef DWORD (WINAPI *pAccProvHandleGetTrusteesAccess)(HANDLE, SE_OBJECT_TYPE, PTRUSTEE_W, DWORD *);
    typedef DWORD (WINAPI *pEventGuidToName)(const GUID *, void *, LPWSTR *);
    typedef void  (WINAPI *pEventNameFree)(LPWSTR);

    pAccRewriteSetHandleRights fn_set_h = (pAccRewriteSetHandleRights)(void *)GetProcAddress(hm, "AccRewriteSetHandleRights");
    pAccRewriteGetHandleRights fn_get_h = (pAccRewriteGetHandleRights)(void *)GetProcAddress(hm, "AccRewriteGetHandleRights");
    pAccRewriteSetNamedRights  fn_set_n = (pAccRewriteSetNamedRights)(void *)GetProcAddress(hm, "AccRewriteSetNamedRights");
    pAccRewriteGetNamedRights  fn_get_n = (pAccRewriteGetNamedRights)(void *)GetProcAddress(hm, "AccRewriteGetNamedRights");
    pAccRewriteSetEntriesInAcl fn_set_acl = (pAccRewriteSetEntriesInAcl)(void *)GetProcAddress(hm, "AccRewriteSetEntriesInAcl");
    pAccRewriteGetExplicitEntriesFromAcl fn_get_acl = (pAccRewriteGetExplicitEntriesFromAcl)(void *)GetProcAddress(hm, "AccRewriteGetExplicitEntriesFromAcl");
    pAccConvertAccessMaskToActrlAccess fn_mask2actrl = (pAccConvertAccessMaskToActrlAccess)(void *)GetProcAddress(hm, "AccConvertAccessMaskToActrlAccess");
    pAccConvertAccessToSecurityDescriptor fn_acc2sd = (pAccConvertAccessToSecurityDescriptor)(void *)GetProcAddress(hm, "AccConvertAccessToSecurityDescriptor");
    pAccConvertSDToAccess fn_sd2acc = (pAccConvertSDToAccess)(void *)GetProcAddress(hm, "AccConvertSDToAccess");
    pAccConvertAclToAccess fn_acl2acc = (pAccConvertAclToAccess)(void *)GetProcAddress(hm, "AccConvertAclToAccess");
    pAccLookupAccountName fn_lkn = (pAccLookupAccountName)(void *)GetProcAddress(hm, "AccLookupAccountName");
    pAccLookupAccountSid  fn_lks = (pAccLookupAccountSid)(void *)GetProcAddress(hm, "AccLookupAccountSid");
    pAccGetAccessForTrustee fn_tr_acc = (pAccGetAccessForTrustee)(void *)GetProcAddress(hm, "AccGetAccessForTrustee");
    pAccGetExplicitEntries fn_get_ee = (pAccGetExplicitEntries)(void *)GetProcAddress(hm, "AccGetExplicitEntries");
    pAccProvIsObjectAccessible fn_prov_acc = (pAccProvIsObjectAccessible)(void *)GetProcAddress(hm, "AccProvIsObjectAccessible");
    pAccProvHandleIsObjectAccessible fn_prov_hacc = (pAccProvHandleIsObjectAccessible)(void *)GetProcAddress(hm, "AccProvHandleIsObjectAccessible");
    pAccProvGetAllRights fn_prov_all = (pAccProvGetAllRights)(void *)GetProcAddress(hm, "AccProvGetAllRights");
    pAccProvHandleGetAllRights fn_prov_hall = (pAccProvHandleGetAllRights)(void *)GetProcAddress(hm, "AccProvHandleGetAllRights");
    pAccProvGetTrusteesAccess fn_prov_tr = (pAccProvGetTrusteesAccess)(void *)GetProcAddress(hm, "AccProvGetTrusteesAccess");
    pAccProvHandleGetTrusteesAccess fn_prov_htr = (pAccProvHandleGetTrusteesAccess)(void *)GetProcAddress(hm, "AccProvHandleGetTrusteesAccess");
    pEventGuidToName fn_evg2n = (pEventGuidToName)(void *)GetProcAddress(hm, "EventGuidToName");
    pEventNameFree   fn_evfree = (pEventNameFree)(void *)GetProcAddress(hm, "EventNameFree");

    CHECK(fn_set_h && fn_get_h && fn_set_n && fn_get_n && fn_set_acl && fn_get_acl &&
          fn_mask2actrl && fn_acc2sd && fn_sd2acc && fn_acl2acc && fn_lkn && fn_lks &&
          fn_tr_acc && fn_get_ee && fn_prov_acc && fn_prov_hacc && fn_prov_all && fn_prov_hall &&
          fn_prov_tr && fn_prov_htr && fn_evg2n && fn_evfree, "all ntmarta exports resolved");

    /* 5a. Error codes on NULL / bad pointers / invalid handle */
    CHECK(fn_set_h(NULL, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL) == ERROR_INVALID_PARAMETER ||
          fn_set_h(NULL, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL) == ERROR_INVALID_HANDLE,
          "AccRewriteSetHandleRights(NULL) error");
    CHECK(fn_set_n(NULL, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, FALSE) == ERROR_INVALID_PARAMETER,
          "AccRewriteSetNamedRights(NULL) -> ERROR_INVALID_PARAMETER");

    /* 5b. Build an ACL with Everyone = GENERIC_READ | FILE_GENERIC_READ via AccRewriteSetEntriesInAcl */
    PSID everyone = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-1-0", &everyone) && everyone, "ConvertStringSidToSidW(S-1-1-0)");
    EXPLICIT_ACCESS_W ea;
    memset(&ea, 0, sizeof(ea));
    ea.grfAccessPermissions = FILE_READ_DATA | FILE_WRITE_DATA | READ_CONTROL;
    ea.grfAccessMode = SET_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    BuildTrusteeWithSidW(&ea.Trustee, everyone);

    PACL dacl = NULL;
    DWORD err = fn_set_acl(1, &ea, NULL, &dacl);
    CHECK(err == ERROR_SUCCESS && dacl != NULL, "AccRewriteSetEntriesInAcl err=%lu", (unsigned long)err);
    if (dacl) {
        ULONG cnt = 0;
        PEXPLICIT_ACCESS_W out_ea = NULL;
        err = fn_get_acl(dacl, &cnt, &out_ea);
        CHECK(err == ERROR_SUCCESS && cnt == 1 && out_ea &&
              (out_ea[0].grfAccessPermissions & (FILE_READ_DATA | FILE_WRITE_DATA)) == (FILE_READ_DATA | FILE_WRITE_DATA),
              "AccRewriteGetExplicitEntriesFromAcl round-trip err=%lu cnt=%lu", (unsigned long)err, (unsigned long)cnt);
        if (out_ea) LocalFree(out_ea);
    }

    /* Build an absolute SD containing our DACL */
    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION) &&
          SetSecurityDescriptorDacl(&abs_sd, TRUE, dacl, FALSE), "init abs_sd");

    /* 5c. Create temp file and round-trip AccRewriteSetHandleRights / GetHandleRights & SetNamedRights / GetNamedRights */
    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"ntm", 0, tfile);
    HANDLE hf = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE | WRITE_DAC | READ_CONTROL,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open temp file");
    if (hf != INVALID_HANDLE_VALUE) {
        err = fn_set_h(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, &abs_sd);
        CHECK(err == ERROR_SUCCESS, "AccRewriteSetHandleRights err=%lu", (unsigned long)err);

        PACL rd_dacl = NULL;
        PSECURITY_DESCRIPTOR rd_sd = NULL;
        err = fn_get_h(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &rd_dacl, NULL, &rd_sd);
        CHECK(err == ERROR_SUCCESS && rd_dacl != NULL && rd_sd != NULL,
              "AccRewriteGetHandleRights err=%lu", (unsigned long)err);
        if (rd_dacl) {
            ULONG cnt = 0; PEXPLICIT_ACCESS_W r_ea = NULL;
            CHECK(fn_get_acl(rd_dacl, &cnt, &r_ea) == ERROR_SUCCESS && cnt >= 1,
                  "handle DACL has explicit entry (cnt=%lu)", (unsigned long)cnt);
            if (r_ea) LocalFree(r_ea);
        }
        if (rd_sd) LocalFree(rd_sd);

        /* AccProvHandle* checks */
        CHECK(fn_prov_hacc(hf, SE_FILE_OBJECT) == ERROR_SUCCESS, "AccProvHandleIsObjectAccessible");
        PACTRL_ACCESSW pal = NULL;
        CHECK(fn_prov_hall(hf, SE_FILE_OBJECT, NULL, &pal, NULL, NULL, NULL) == ERROR_SUCCESS && pal != NULL,
              "AccProvHandleGetAllRights");
        if (pal) LocalFree(pal);
        DWORD eff = 0;
        CHECK(fn_prov_htr(hf, SE_FILE_OBJECT, &ea.Trustee, &eff) == ERROR_SUCCESS &&
              (eff & FILE_READ_DATA) == FILE_READ_DATA, "AccProvHandleGetTrusteesAccess eff=0x%lx", (unsigned long)eff);

        CloseHandle(hf);
    }

    /* Named rights round-trip */
    err = fn_set_n(tfile, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, &abs_sd, FALSE);
    CHECK(err == ERROR_SUCCESS, "AccRewriteSetNamedRights err=%lu", (unsigned long)err);
    {
        PACL rd_dacl = NULL; PSECURITY_DESCRIPTOR rd_sd = NULL;
        err = fn_get_n(tfile, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &rd_dacl, NULL, &rd_sd);
        CHECK(err == ERROR_SUCCESS && rd_dacl && rd_sd, "AccRewriteGetNamedRights err=%lu", (unsigned long)err);
        if (rd_sd) LocalFree(rd_sd);
    }
    CHECK(fn_prov_acc(tfile, SE_FILE_OBJECT) == ERROR_SUCCESS, "AccProvIsObjectAccessible");
    {
        PACTRL_ACCESSW pal = NULL;
        CHECK(fn_prov_all(tfile, SE_FILE_OBJECT, NULL, &pal, NULL, NULL, NULL) == ERROR_SUCCESS && pal,
              "AccProvGetAllRights");
        if (pal) LocalFree(pal);
        DWORD eff = 0;
        CHECK(fn_prov_tr(tfile, SE_FILE_OBJECT, &ea.Trustee, &eff) == ERROR_SUCCESS &&
              (eff & FILE_READ_DATA) == FILE_READ_DATA, "AccProvGetTrusteesAccess eff=0x%lx", (unsigned long)eff);
    }

    /* 5d. AccConvert* + AccGetAccessForTrustee + AccGetExplicitEntries */
    /* Win11 26100: AccConvertAccessMaskToActrlAccess returns mapped ACCESS_RIGHTS directly in EAX/RAX. */
    ACCESS_RIGHTS ar = 0;
    CHECK(fn_mask2actrl(GENERIC_READ, SE_FILE_OBJECT, FALSE, &ar) == 0x90000000u && ar == 0,
          "AccConvertAccessMaskToActrlAccess(GENERIC_READ)");
    CHECK(fn_mask2actrl(GENERIC_ALL, SE_FILE_OBJECT, FALSE, &ar) == 0xF8000000u && ar == 0,
          "AccConvertAccessMaskToActrlAccess(GENERIC_ALL)");
    PACTRL_ACCESSW al = NULL;
    err = fn_sd2acc(SE_FILE_OBJECT, &abs_sd, &al, NULL, NULL, NULL);
    CHECK(err == ERROR_SUCCESS && al != NULL, "AccConvertSDToAccess err=%lu", (unsigned long)err);
    if (al) {
        PSECURITY_DESCRIPTOR conv_sd = NULL;
        err = fn_acc2sd(al, NULL, NULL, NULL, &conv_sd);
        CHECK(err == ERROR_SUCCESS && conv_sd && IsValidSecurityDescriptor(conv_sd),
              "AccConvertAccessToSecurityDescriptor err=%lu", (unsigned long)err);
        if (conv_sd) LocalFree(conv_sd);

        DWORD allowed = 0, denied = 0;
        err = fn_tr_acc(al, &ea.Trustee, NULL, NULL, &allowed, &denied);
        CHECK(err == ERROR_SUCCESS && (allowed & FILE_READ_DATA) == FILE_READ_DATA,
              "AccGetAccessForTrustee err=%lu allowed=0x%lx", (unsigned long)err, (unsigned long)allowed);

        ULONG ecnt = 0; PEXPLICIT_ACCESS_W ee = NULL;
        err = fn_get_ee(al, NULL, NULL, NULL, &ecnt, &ee);
        CHECK(err == ERROR_SUCCESS && ecnt >= 1 && ee != NULL,
              "AccGetExplicitEntries err=%lu cnt=%lu", (unsigned long)err, (unsigned long)ecnt);
        if (ee) LocalFree(ee);
        LocalFree(al);
    }
    if (dacl) {
        PACTRL_ACCESSW al2 = NULL;
        CHECK(fn_acl2acc(dacl, NULL, &al2) == ERROR_INVALID_PARAMETER && al2 == NULL,
              "AccConvertAclToAccess(NULL arg2) -> ERROR_INVALID_PARAMETER");
        err = fn_acl2acc(dacl, (void *)L"", &al2);
        CHECK(err == ERROR_SUCCESS && al2 != NULL, "AccConvertAclToAccess err=%lu", (unsigned long)err);
        if (al2) LocalFree(al2);
    }

    /* Review #6: 32-bit multiplication overflow counts must fail cleanly with ERROR_INVALID_PARAMETER */
    {
        typedef DWORD (WINAPI *pAccSetEntriesInAList)(ULONG, void *, ULONG, LPCWSTR, void *, void *, void *, void **);
        typedef DWORD (WINAPI *pAccProvRevokeAccessRights)(LPCWSTR, SE_OBJECT_TYPE, LPCWSTR, ULONG, void *, void *);
        pAccSetEntriesInAList fn_set_al = (pAccSetEntriesInAList)(void *)GetProcAddress(hm, "AccSetEntriesInAList");
        pAccProvRevokeAccessRights fn_rev = (pAccProvRevokeAccessRights)(void *)GetProcAddress(hm, "AccProvRevokeAccessRights");
        void *al_ovf = NULL;
        CHECK(fn_set_al && fn_set_al(0x06666667u, (void *)&ea, 1, NULL, NULL, NULL, NULL, &al_ovf) == ERROR_INVALID_PARAMETER && !al_ovf,
              "AccSetEntriesInAList overflow count -> ERROR_INVALID_PARAMETER");
        CHECK(fn_rev && fn_rev(tfile, SE_FILE_OBJECT, NULL, 0x0CCCCCD0u, (void *)&ea.Trustee, NULL) == ERROR_INVALID_PARAMETER,
              "AccProvRevokeAccessRights overflow count -> ERROR_INVALID_PARAMETER");
    }

    /* Review #7: AccProvGrantAccessRights merges onto existing DACL rather than replacing it */
    {
        typedef DWORD (WINAPI *pAccProvGrantAccessRights)(LPCWSTR, SE_OBJECT_TYPE, PACTRL_ACCESSW, PACTRL_AUDITW, void *);
        pAccProvGrantAccessRights fn_grant = (pAccProvGrantAccessRights)(void *)GetProcAddress(hm, "AccProvGrantAccessRights");
        PSID sys_sid = NULL;
        CHECK(ConvertStringSidToSidW(L"S-1-5-18", &sys_sid) && sys_sid, "S-1-5-18 SID");
        if (fn_grant && sys_sid) {
            ACTRL_ACCESS_ENTRYW aent;
            memset(&aent, 0, sizeof(aent));
            BuildTrusteeWithSidW(&aent.Trustee, sys_sid);
            aent.fAccessFlags = ACTRL_ACCESS_ALLOWED;
            aent.Access = FILE_APPEND_DATA;
            ACTRL_ACCESS_ENTRY_LISTW ael = { 1, &aent };
            ACTRL_PROPERTY_ENTRYW ape = { NULL, &ael, 0 };
            ACTRL_ACCESSW grant_al = { 1, &ape };
            CHECK(fn_grant(tfile, SE_FILE_OBJECT, &grant_al, NULL, NULL) == ERROR_SUCCESS,
                  "AccProvGrantAccessRights(SYSTEM)");
            /* Both original Everyone(FILE_READ_DATA) AND newly granted SYSTEM(FILE_APPEND_DATA) must remain */
            DWORD eff_ev = 0, eff_sys = 0;
            CHECK(fn_prov_tr(tfile, SE_FILE_OBJECT, &ea.Trustee, &eff_ev) == ERROR_SUCCESS &&
                  (eff_ev & FILE_READ_DATA) == FILE_READ_DATA,
                  "AccProvGrantAccessRights preserved Everyone ACE (eff=0x%lx)", (unsigned long)eff_ev);
            CHECK(fn_prov_tr(tfile, SE_FILE_OBJECT, &aent.Trustee, &eff_sys) == ERROR_SUCCESS &&
                  (eff_sys & FILE_APPEND_DATA) == FILE_APPEND_DATA,
                  "AccProvGrantAccessRights added SYSTEM ACE (eff=0x%lx)", (unsigned long)eff_sys);
        }
        if (sys_sid) LocalFree(sys_sid);
    }

    /* Review #8: AccGetAccessForTrustee populates *denied for ACTRL_ACCESS_DENIED entries */
    {
        ACTRL_ACCESS_ENTRYW ents2[2];
        memset(ents2, 0, sizeof(ents2));
        BuildTrusteeWithSidW(&ents2[0].Trustee, everyone);
        ents2[0].fAccessFlags = ACTRL_ACCESS_DENIED;
        ents2[0].Access = FILE_WRITE_DATA;
        BuildTrusteeWithSidW(&ents2[1].Trustee, everyone);
        ents2[1].fAccessFlags = ACTRL_ACCESS_ALLOWED;
        ents2[1].Access = FILE_READ_DATA;
        ACTRL_ACCESS_ENTRY_LISTW el2 = { 2, ents2 };
        ACTRL_PROPERTY_ENTRYW pe2 = { NULL, &el2, 0 };
        ACTRL_ACCESSW al_mix = { 1, &pe2 };
        DWORD alw = 0, den = 0;
        CHECK(fn_tr_acc(&al_mix, &ea.Trustee, NULL, NULL, &alw, &den) == ERROR_SUCCESS &&
              (alw & FILE_READ_DATA) == FILE_READ_DATA && (den & FILE_WRITE_DATA) == FILE_WRITE_DATA,
              "AccGetAccessForTrustee allowed=0x%lx denied=0x%lx", (unsigned long)alw, (unsigned long)den);
    }

    /* 5e. AccLookupAccountName + AccLookupAccountSid */
    BYTE sid_out[64];
    DWORD sid_sz = sizeof(sid_out);
    SID_NAME_USE snu = SidTypeUnknown;
    err = fn_lkn(NULL, L"Everyone", sid_out, &sid_sz, &snu);
    CHECK(err == ERROR_SUCCESS && EqualSid(sid_out, everyone), "AccLookupAccountName(Everyone) err=%lu", (unsigned long)err);
    LPWSTR acc_name = NULL;
    snu = SidTypeUnknown;
    err = fn_lks(NULL, everyone, &acc_name, &snu);
    CHECK(err == ERROR_SUCCESS && acc_name && wcslen(acc_name) > 0, "AccLookupAccountSid(Everyone) err=%lu", (unsigned long)err);
    if (acc_name) LocalFree(acc_name);

    /* 5f. EventGuidToName + EventNameFree */
    LPWSTR gname = NULL;
    err = fn_evg2n(&kIID_ID3D12Resource, NULL, &gname);
    CHECK(err == ERROR_SUCCESS && gname && gname[0] == L'{' && wcslen(gname) == 38,
          "EventGuidToName err=%lu (%ls)", (unsigned long)err, gname ? gname : L"(null)");
    if (gname) fn_evfree(gname);

    DeleteFileW(tfile);
    if (dacl) LocalFree(dacl);
    if (everyone) LocalFree(everyone);
}

int main(int argc, char **argv)
{
    INTERNET_PORT https_port = (argc >= 2) ? (INTERNET_PORT)atoi(argv[1]) : 0;

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");

    test_mfsource_https(https_port);
    test_mfsession_tee_node();
    test_mfengine_windowless();
    test_mfdxgi_d3d12();
    test_ntmarta();

    MFShutdown();
    CoUninitialize();

    if (g_fails) {
        printf("TEST_STUBS_P0_W1_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_STUBS_P0_W1_1440 OK\n");
    return 0;
}
